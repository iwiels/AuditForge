package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// handleHTTP2 handles an HTTP/2 connection (h2 or h2c) with MITM.
func (p *ProxyServer) handleHTTP2(clientConn net.Conn, connectHost string) {
	// Create upstream connection
	serverConn, err := p.dialUpstreamTLS(connectHost)
	if err != nil {
		p.logger.Printf("HTTP/2 upstream dial failed for %s: %v", connectHost, err)
		return
	}
	defer serverConn.Close()

	// Check if upstream supports h2 via ALPN
	upstreamH2 := false
	if tlsConn, ok := serverConn.(*tls.Conn); ok {
		if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
			upstreamH2 = true
		}
	}

	var upstreamTransport *http2.Transport
	if upstreamH2 {
		upstreamTransport = &http2.Transport{
			DialTLS: func(network, addr string, cfg *tls.Config) (net.Conn, error) {
				return serverConn, nil
			},
		}
	}

	// Create HTTP/2 server to handle client requests
	h2Server := &http2.Server{}

	// Use h2c for cleartext (non-TLS) or just h2 for TLS
	var handler http.Handler
	if tlsConn, ok := clientConn.(*tls.Conn); ok && tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		handler = p.createHTTP2Handler(connectHost, serverConn, upstreamTransport, upstreamH2)
	} else {
		handler = h2c.NewHandler(p.createHTTP2Handler(connectHost, serverConn, upstreamTransport, upstreamH2), &http2.Server{})
	}

	h2Server.ServeConn(clientConn, &http2.ServeConnOpts{
		Handler: handler,
	})
}

// createHTTP2Handler returns an http.Handler that MITMs each HTTP/2 stream.
func (p *ProxyServer) createHTTP2Handler(connectHost string, serverConn net.Conn, upstreamTransport *http2.Transport, upstreamH2 bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Create request response for capture
		reqResp := p.createRequestResponse(r)

		// Scope check
		if !p.scope.IsInScope(r.Host, r.URL.Path) {
			p.scope.Hit(r.Host, r.URL.Path)
			// Transparent proxy: forward upstream and pipe response
			if upstreamH2 && upstreamTransport != nil {
				resp, err := upstreamTransport.RoundTrip(r)
				if err != nil {
					http.Error(w, "Bad Gateway", http.StatusBadGateway)
					return
				}
				defer resp.Body.Close()
				for k, vals := range resp.Header {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(resp.StatusCode)
				io.Copy(w, resp.Body)
			} else {
				p.proxyH2ToH1(w, r, connectHost)
			}
			return
		}

		// Apply Search/Replace rules to request
		newHeaders, newBody, newPath := p.sr.ApplyRequest(reqResp.RequestHeaders, reqResp.RequestBody, r.Host, r.URL.Path)
		if newPath != r.URL.Path {
			r.URL.Path = newPath
		}
		if string(newBody) != string(reqResp.RequestBody) {
			r.Body = io.NopCloser(bytes.NewReader(newBody))
			r.ContentLength = int64(len(newBody))
		}
		for k, v := range newHeaders {
			r.Header.Set(k, v)
		}

		// Auto-inject cookies
		cookieHeader := p.session.BuildCookieHeader(r.Host, r.URL.Path)
		if cookieHeader != "" {
			if existing := r.Header.Get("Cookie"); existing != "" {
				r.Header.Set("Cookie", existing+"; "+cookieHeader)
			} else {
				r.Header.Set("Cookie", cookieHeader)
			}
		}

		// Forward request upstream
		var resp *http.Response
		var err error

		if upstreamH2 && upstreamTransport != nil {
			resp, err = upstreamTransport.RoundTrip(r)
		} else {
			resp, err = p.forwardH2ToH1(r, connectHost)
		}

		if err != nil {
			p.logger.Printf("HTTP/2 upstream error: %v", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		// Read response body
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		// Build response headers
		respHeaders := make(map[string]string)
		for k, vals := range resp.Header {
			respHeaders[k] = strings.Join(vals, ", ")
		}

		// Apply Search/Replace to response
		modifiedRespHeaders, modifiedBody := p.sr.ApplyResponse(respHeaders, body, r.Host)
		for k, v := range modifiedRespHeaders {
			resp.Header.Set(k, v)
		}

		// Extract cookies and run extractors
		p.session.ExtractAndStoreCookies(r.Host, modifiedRespHeaders)
		p.session.ExtractFromResponse(modifiedRespHeaders, modifiedBody)

		// Send response to client via HTTP/2
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(modifiedBody)

		// Save to storage
		reqResp.ResponseStatus = resp.StatusCode
		reqResp.ResponseBody = body
		reqResp.Duration = time.Since(start)
		respHeadersMap := make(map[string]string)
		for k, vals := range resp.Header {
			respHeadersMap[k] = strings.Join(vals, ", ")
		}
		reqResp.ResponseHeaders = respHeadersMap
		if err := p.storage.SaveRequest(reqResp); err != nil {
			p.logger.Printf("failed to save HTTP/2 request: %v", err)
		} else if p.scanner != nil {
			go p.scanner.Scan(reqResp)
		}
	})
}

// proxyH2ToH1 proxies an HTTP/2 request through HTTP/1.1 upstream.
func (p *ProxyServer) forwardH2ToH1(r *http.Request, connectHost string) (*http.Response, error) {
	// Convert to a writeable HTTP/1.1 request
	host := connectHost
	if !strings.Contains(host, ":") {
		host += ":80"
	}

	serverConn, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("upstream dial failed: %w", err)
	}
	defer serverConn.Close()

	// Remove HTTP/2 pseudo-headers and connection-specific headers
	removeHopHeaders(r.Header)

	// Write the request as HTTP/1.1
	if err := r.Write(serverConn); err != nil {
		return nil, fmt.Errorf("failed to write request: %w", err)
	}

	// Read response as HTTP/1.1
	respReader := bufio.NewReader(serverConn)
	resp, err := http.ReadResponse(respReader, r)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	return resp, nil
}

// proxyH2ToH1 transparent proxy helper for out-of-scope requests
func (p *ProxyServer) proxyH2ToH1(w http.ResponseWriter, r *http.Request, connectHost string) {
	host := connectHost
	if !strings.Contains(host, ":") {
		host += ":80"
	}

	serverConn, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer serverConn.Close()

	removeHopHeaders(r.Header)
	if err := r.Write(serverConn); err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	respReader := bufio.NewReader(serverConn)
	resp, err := http.ReadResponse(respReader, r)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
