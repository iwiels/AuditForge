package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

type ReplayResult struct {
	ID                string            `json:"id"`
	OriginalRequestID string            `json:"original_request_id"`
	Timestamp         time.Time         `json:"timestamp"`
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	RequestHeaders    map[string]string `json:"request_headers"`
	RequestBody       []byte            `json:"request_body"`
	ResponseStatus    int               `json:"response_status"`
	ResponseHeaders   map[string]string `json:"response_headers"`
	ResponseBody      []byte            `json:"response_body"`
	Duration          time.Duration     `json:"duration"`
}

type Repeater struct {
	proxy *ProxyServer
}

func NewRepeater(proxy *ProxyServer) *Repeater {
	return &Repeater{proxy: proxy}
}

// Replay sends a modified version of a captured request and returns the result.
// Headers and body are optional overrides. Empty means use original.
func (r *Repeater) Replay(originalID string, headers map[string]string, body []byte) (*ReplayResult, error) {
	// 1. Load original request from storage
	original, err := r.proxy.storage.GetRequest(originalID)
	if err != nil {
		return nil, fmt.Errorf("original request not found: %w", err)
	}

	// 2. Build modified request
	method := original.Method
	urlStr := original.URL

	// Clone original headers, then apply overrides
	reqHeaders := make(map[string]string)
	for k, v := range original.RequestHeaders {
		reqHeaders[k] = v
	}
	for k, v := range headers {
		reqHeaders[k] = v
	}

	reqBody := original.RequestBody
	if body != nil {
		reqBody = body
	}

	// 3. Parse URL
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	host := parsedURL.Host
	if !strings.Contains(host, ":") {
		if parsedURL.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	// 4. Build http.Request
	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	httpReq, err := http.NewRequest(method, urlStr, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	for k, v := range reqHeaders {
		httpReq.Header.Set(k, v)
	}
	httpReq.Host = parsedURL.Host

	// 5. Connect to upstream
	var serverConn net.Conn
	start := time.Now()

	isTLS := parsedURL.Scheme == "https" || strings.EqualFold(parsedURL.Scheme, "https")
	if isTLS {
		serverName := parsedURL.Host
		if h, _, err := net.SplitHostPort(serverName); err == nil {
			serverName = h
		}
		serverConn, err = tls.DialWithDialer(&net.Dialer{Timeout: 30 * time.Second}, "tcp", host, &tls.Config{
			ServerName: serverName,
		})
	} else {
		serverConn, err = net.DialTimeout("tcp", host, 30*time.Second)
	}
	if err != nil {
		return nil, fmt.Errorf("upstream connection failed: %w", err)
	}
	defer serverConn.Close()

	// 6. Send request
	removeHopHeaders(httpReq.Header)
	if err := httpReq.Write(serverConn); err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}

	// 7. Read response
	respReader := bufio.NewReader(serverConn)
	resp, err := http.ReadResponse(respReader, httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	duration := time.Since(start)

	// 8. Build response headers map
	respHeaders := make(map[string]string)
	for k, vals := range resp.Header {
		respHeaders[k] = strings.Join(vals, ", ")
	}

	result := &ReplayResult{
		ID:                uuid.New().String(),
		OriginalRequestID: originalID,
		Timestamp:         time.Now(),
		Method:            method,
		URL:               urlStr,
		RequestHeaders:    reqHeaders,
		RequestBody:       reqBody,
		ResponseStatus:    resp.StatusCode,
		ResponseHeaders:   respHeaders,
		ResponseBody:      respBody,
		Duration:          duration,
	}

	// 9. Save to storage
	if err := r.proxy.storage.SaveReplay(result); err != nil {
		return result, fmt.Errorf("replay saved but storage error: %w", err)
	}

	return result, nil
}
