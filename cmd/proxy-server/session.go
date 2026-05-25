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
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type CookieEntry struct {
	Domain   string    `json:"domain"`
	Path     string    `json:"path"`
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Secure   bool      `json:"secure"`
	HTTPOnly bool      `json:"httponly"`
	Expires  time.Time `json:"expires"`
}

type TokenExtractor struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Source       string `json:"source"`        // "header" or "body"
	SourceName   string `json:"source_name"`   // header name or JSON path / regex
	Pattern      string `json:"pattern"`       // regex for body extraction
	VariableName string `json:"variable_name"`
}

type MacroStep struct {
	RequestID       string            `json:"request_id"` // captured request to replay
	HeaderOverrides map[string]string `json:"header_overrides,omitempty"`
	BodyOverride    string            `json:"body_override,omitempty"`
	Extractors      []string          `json:"extractors,omitempty"` // extractor IDs to run after this step
}

type Macro struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Steps     []MacroStep `json:"steps"`
	CreatedAt time.Time   `json:"created_at"`
}

type MacroResult struct {
	StepIndex int               `json:"step_index"`
	RequestID string            `json:"request_id"`
	Status    int               `json:"status"`
	Variables map[string]string `json:"variables"`
	Error     string            `json:"error,omitempty"`
}

type SessionEngine struct {
	mu         sync.RWMutex
	cookies    map[string][]*CookieEntry // domain -> cookies
	extractors map[string]*TokenExtractor
	variables  map[string]string
	macros     map[string]*Macro
	proxy      *ProxyServer
}

func NewSessionEngine(proxy *ProxyServer) *SessionEngine {
	return &SessionEngine{
		cookies:    make(map[string][]*CookieEntry),
		extractors: make(map[string]*TokenExtractor),
		variables:  make(map[string]string),
		macros:     make(map[string]*Macro),
		proxy:      proxy,
	}
}

// === Cookie Jar ===

// ExtractAndStoreCookies parses Set-Cookie headers and stores them.
func (s *SessionEngine) ExtractAndStoreCookies(host string, headers map[string]string) {
	for name, value := range headers {
		if strings.EqualFold(name, "Set-Cookie") {
			s.parseAndStoreCookie(host, value)
		}
	}
}

func (s *SessionEngine) parseAndStoreCookie(domain, setCookie string) {
	parts := strings.Split(setCookie, ";")
	if len(parts) == 0 {
		return
	}

	kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(kv) != 2 {
		return
	}

	entry := &CookieEntry{
		Domain: domain,
		Path:   "/",
		Name:   strings.TrimSpace(kv[0]),
		Value:  strings.TrimSpace(kv[1]),
	}

	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		kv2 := strings.SplitN(part, "=", 2)
		key := strings.ToLower(strings.TrimSpace(kv2[0]))
		switch key {
		case "path":
			if len(kv2) > 1 {
				entry.Path = strings.TrimSpace(kv2[1])
			}
		case "domain":
			if len(kv2) > 1 {
				entry.Domain = strings.TrimSpace(kv2[1])
			}
		case "secure":
			entry.Secure = true
		case "httponly":
			entry.HTTPOnly = true
		case "expires":
			if len(kv2) > 1 {
				entry.Expires, _ = time.Parse(time.RFC1123, strings.TrimSpace(kv2[1]))
			}
		}
	}

	s.mu.Lock()
	cookieKey := normalizeDomain(entry.Domain)
	s.cookies[cookieKey] = append(s.cookies[cookieKey], entry)
	s.mu.Unlock()
}

// GetCookiesForHost returns all valid (non-expired) cookies for a given host.
func (s *SessionEngine) GetCookiesForHost(host string, path string) []*CookieEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	domain := normalizeDomain(host)
	var result []*CookieEntry

	for d, cookies := range s.cookies {
		if strings.HasSuffix(domain, d) || strings.HasSuffix(d, domain) {
			now := time.Now()
			for _, c := range cookies {
				if !c.Expires.IsZero() && now.After(c.Expires) {
					continue
				}
				if path != "" && !strings.HasPrefix(path, c.Path) {
					continue
				}
				result = append(result, c)
			}
		}
	}
	return result
}

// BuildCookieHeader builds a Cookie header value from stored cookies for a host.
func (s *SessionEngine) BuildCookieHeader(host, path string) string {
	cookies := s.GetCookiesForHost(host, path)
	if len(cookies) == 0 {
		return ""
	}
	var parts []string
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// ListCookies returns all stored cookies.
func (s *SessionEngine) ListCookies(host string) []*CookieEntry {
	if host != "" {
		return s.GetCookiesForHost(host, "/")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var all []*CookieEntry
	for _, cookies := range s.cookies {
		all = append(all, cookies...)
	}
	return all
}

// === Token Extractors ===

// AddExtractor registers a token extraction rule.
func (s *SessionEngine) AddExtractor(name, source, sourceName, pattern, variableName string) (*TokenExtractor, error) {
	if name == "" || variableName == "" {
		return nil, fmt.Errorf("name and variable_name are required")
	}
	if source == "body" && pattern != "" {
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("invalid regex pattern: %w", err)
		}
	}
	ext := &TokenExtractor{
		ID:           uuid.New().String(),
		Name:         name,
		Source:       source,
		SourceName:   sourceName,
		Pattern:      pattern,
		VariableName: variableName,
	}
	s.mu.Lock()
	s.extractors[name] = ext
	s.mu.Unlock()
	return ext, nil
}

// ExtractFromResponse runs extractors against a response.
func (s *SessionEngine) ExtractFromResponse(headers map[string]string, body []byte) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	extracted := make(map[string]string)
	for _, ext := range s.extractors {
		var value string

		switch ext.Source {
		case "header":
			for hk, hv := range headers {
				if strings.EqualFold(hk, ext.SourceName) {
					value = hv
					break
				}
			}
		case "body":
			if ext.Pattern != "" {
				re := regexp.MustCompile(ext.Pattern)
				matches := re.FindStringSubmatch(string(body))
				if len(matches) > 1 {
					value = matches[1]
				} else if len(matches) == 1 {
					value = matches[0]
				}
			}
		}

		if value != "" {
			s.mu.RUnlock()
			s.mu.Lock()
			s.variables[ext.VariableName] = value
			s.mu.Unlock()
			s.mu.RLock()
			extracted[ext.VariableName] = value
		}
	}
	return extracted
}

// SetVariable sets a session variable manually.
func (s *SessionEngine) SetVariable(name, value string) {
	s.mu.Lock()
	s.variables[name] = value
	s.mu.Unlock()
}

// GetVariable gets a session variable.
func (s *SessionEngine) GetVariable(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.variables[name]
	return v, ok
}

// ListVariables returns all session variables.
func (s *SessionEngine) ListVariables() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]string)
	for k, v := range s.variables {
		result[k] = v
	}
	return result
}

// === Variable Substitution ===

// Substitute replaces {{variable}} patterns in a string with session variables.
func (s *SessionEngine) Substitute(input string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := input
	for name, value := range s.variables {
		result = strings.ReplaceAll(result, "{{"+name+"}}", value)
	}
	return result
}

// SubstituteHeaders applies variable substitution to all header values.
func (s *SessionEngine) SubstituteHeaders(headers map[string]string) map[string]string {
	result := make(map[string]string)
	for k, v := range headers {
		result[k] = s.Substitute(v)
	}
	return result
}

// SubstituteBody applies variable substitution to body.
func (s *SessionEngine) SubstituteBody(body []byte) []byte {
	return []byte(s.Substitute(string(body)))
}

// === Macros ===

// CreateMacro creates a new macro from a list of steps.
func (s *SessionEngine) CreateMacro(name string, steps []MacroStep) (*Macro, error) {
	if name == "" {
		return nil, fmt.Errorf("macro name is required")
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("macro must have at least one step")
	}

	macro := &Macro{
		ID:        uuid.New().String(),
		Name:      name,
		Steps:     steps,
		CreatedAt: time.Now(),
	}

	s.mu.Lock()
	s.macros[name] = macro
	s.mu.Unlock()

	if err := s.proxy.storage.SaveMacro(macro); err != nil {
		return macro, fmt.Errorf("macro saved but storage error: %w", err)
	}

	return macro, nil
}

// RunMacro executes a macro step by step.
func (s *SessionEngine) RunMacro(name string) ([]*MacroResult, error) {
	s.mu.RLock()
	macro, ok := s.macros[name]
	s.mu.RUnlock()
	if !ok {
		// Try loading from storage
		var err error
		macro, err = s.proxy.storage.GetMacro(name)
		if err != nil {
			return nil, fmt.Errorf("macro not found: %s", name)
		}
		s.mu.Lock()
		s.macros[name] = macro
		s.mu.Unlock()
	}

	var results []*MacroResult

	for i, step := range macro.Steps {
		result := &MacroResult{
			StepIndex: i,
			Variables: make(map[string]string),
		}

		// Load original request
		original, err := s.proxy.storage.GetRequest(step.RequestID)
		if err != nil {
			result.Error = fmt.Sprintf("request not found: %v", err)
			results = append(results, result)
			continue
		}

		// Build modified request with variable substitution
		method := original.Method
		urlStr := original.URL

		reqHeaders := make(map[string]string)
		for k, v := range original.RequestHeaders {
			reqHeaders[k] = v
		}
		for k, v := range step.HeaderOverrides {
			reqHeaders[k] = s.Substitute(v)
		}

		// Auto-inject cookies
		parsedURL, _ := url.Parse(urlStr)
		if parsedURL != nil {
			cookieHeader := s.BuildCookieHeader(parsedURL.Host, parsedURL.Path)
			if cookieHeader != "" {
				reqHeaders["Cookie"] = cookieHeader
			}
		}

		reqBody := original.RequestBody
		if step.BodyOverride != "" {
			reqBody = []byte(s.Substitute(step.BodyOverride))
		}
		reqBody = s.SubstituteBody(reqBody)

		// Execute the request
		replayResult, err := s.executeMacroStep(method, urlStr, reqHeaders, reqBody)
		if err != nil {
			result.Error = fmt.Sprintf("execution failed: %v", err)
			results = append(results, result)
			continue
		}

		result.RequestID = replayResult.ID
		result.Status = replayResult.ResponseStatus

		// Extract cookies from response
		s.ExtractAndStoreCookies(parsedURL.Host, replayResult.ResponseHeaders)

		// Run extractors
		for _, extName := range step.Extractors {
			s.mu.RLock()
			ext, exists := s.extractors[extName]
			s.mu.RUnlock()
			if !exists {
				continue
			}

			var value string
			switch ext.Source {
			case "header":
				for hk, hv := range replayResult.ResponseHeaders {
					if strings.EqualFold(hk, ext.SourceName) {
						value = hv
						break
					}
				}
			case "body":
				if ext.Pattern != "" {
					re := regexp.MustCompile(ext.Pattern)
					matches := re.FindStringSubmatch(string(replayResult.ResponseBody))
					if len(matches) > 1 {
						value = matches[1]
					}
				}
			}

			if value != "" {
				s.SetVariable(ext.VariableName, value)
				result.Variables[ext.VariableName] = value
			}
		}

		results = append(results, result)
	}

	return results, nil
}

func (s *SessionEngine) executeMacroStep(method, urlStr string, headers map[string]string, body []byte) (*ReplayResult, error) {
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

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}

	httpReq, err := http.NewRequest(method, urlStr, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	httpReq.Host = parsedURL.Host

	var serverConn net.Conn
	start := time.Now()
	isTLS := parsedURL.Scheme == "https"
	if isTLS {
		serverName := parsedURL.Host
		if h, _, e := net.SplitHostPort(serverName); e == nil {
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

	if err := httpReq.Write(serverConn); err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}

	respReader := bufio.NewReader(serverConn)
	resp, err := http.ReadResponse(respReader, httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	duration := time.Since(start)

	respHeaders := make(map[string]string)
	for k, vals := range resp.Header {
		respHeaders[k] = strings.Join(vals, ", ")
	}

	result := &ReplayResult{
		ID:                uuid.New().String(),
		Timestamp:         time.Now(),
		Method:            method,
		URL:               urlStr,
		RequestHeaders:    headers,
		RequestBody:       body,
		ResponseStatus:    resp.StatusCode,
		ResponseHeaders:   respHeaders,
		ResponseBody:      respBody,
		Duration:          duration,
	}

	return result, nil
}

// normalizeDomain strips port and leading dots for matching.
func normalizeDomain(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, ".")
	return host
}
