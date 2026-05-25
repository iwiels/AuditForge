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
	"sync"
	"time"

	"github.com/google/uuid"
)

type IntruderAttackType string

const (
	IntruderSniper IntruderAttackType = "sniper"
)

type IntruderPositionType string

const (
	IntruderPositionHeader IntruderPositionType = "header"
	IntruderPositionBody   IntruderPositionType = "body"
	IntruderPositionPath   IntruderPositionType = "path"
	IntruderPositionQuery  IntruderPositionType = "query"
)

type IntruderPosition struct {
	Type  IntruderPositionType `json:"type"`
	Name  string               `json:"name"`  // header name or query param name
	Value string               `json:"value"` // template with §payload§ marker
}

type IntruderRun struct {
	ID         string              `json:"id"`
	RequestID  string              `json:"request_id"`
	AttackType IntruderAttackType  `json:"attack_type"`
	Positions  []IntruderPosition  `json:"positions"`
	Wordlist   []string            `json:"-"`
	Status     string              `json:"status"` // running, completed, failed
	Total      int                 `json:"total"`
	Completed  int                 `json:"completed"`
	Found      int                 `json:"found"`
	StartedAt  time.Time           `json:"started_at"`
	CompletedAt *time.Time         `json:"completed_at,omitempty"`
	Error      string              `json:"error,omitempty"`
}

type IntruderResult struct {
	ID             string            `json:"id"`
	RunID          string            `json:"run_id"`
	Payload        string            `json:"payload"`
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	RequestHeaders map[string]string `json:"request_headers"`
	RequestBody    []byte            `json:"request_body"`
	ResponseStatus int               `json:"response_status"`
	ResponseLength int               `json:"response_length"`
	Duration       time.Duration     `json:"duration"`
	Error          string            `json:"error,omitempty"`
}

type Intruder struct {
	mu     sync.RWMutex
	runs   map[string]*IntruderRun
	proxy  *ProxyServer
}

func NewIntruder(proxy *ProxyServer) *Intruder {
	return &Intruder{
		runs:  make(map[string]*IntruderRun),
		proxy: proxy,
	}
}

// StartRun starts a new intruder attack asynchronously.
func (i *Intruder) StartRun(requestID string, positions []IntruderPosition, wordlist []string) (*IntruderRun, error) {
	if len(wordlist) == 0 {
		return nil, fmt.Errorf("wordlist is empty")
	}
	if len(positions) == 0 {
		return nil, fmt.Errorf("no positions defined")
	}

	run := &IntruderRun{
		ID:         uuid.New().String(),
		RequestID:  requestID,
		AttackType: IntruderSniper,
		Positions:  positions,
		Wordlist:   wordlist,
		Status:     "running",
		Total:      len(wordlist),
		StartedAt:  time.Now(),
	}

	i.mu.Lock()
	i.runs[run.ID] = run
	i.mu.Unlock()

	// Persist run
	if err := i.proxy.storage.SaveIntruderRun(run); err != nil {
		i.proxy.logger.Printf("failed to save intruder run: %v", err)
	}

	go i.executeRun(run)

	return run, nil
}

// GetRun returns the current state of a run.
func (i *Intruder) GetRun(runID string) (*IntruderRun, error) {
	i.mu.RLock()
	run, ok := i.runs[runID]
	i.mu.RUnlock()
	if !ok {
		// Try loading from storage
		var err error
		run, err = i.proxy.storage.GetIntruderRun(runID)
		if err != nil {
			return nil, fmt.Errorf("run not found: %w", err)
		}
		i.mu.Lock()
		i.runs[runID] = run
		i.mu.Unlock()
	}
	return run, nil
}

// GetResults returns results for a run.
func (i *Intruder) GetResults(runID string, filterStatus int) ([]*IntruderResult, error) {
	return i.proxy.storage.GetIntruderResults(runID, filterStatus)
}

func (i *Intruder) executeRun(run *IntruderRun) {
	defer func() {
		now := time.Now()
		run.CompletedAt = &now
		i.mu.Lock()
		run.Status = "completed"
		i.mu.Unlock()
		i.proxy.storage.UpdateIntruderRunStatus(run.ID, "completed")
	}()

	// Load original request
	original, err := i.proxy.storage.GetRequest(run.RequestID)
	if err != nil {
		run.Error = fmt.Sprintf("failed to load original request: %v", err)
		return
	}

	// Parse original URL
	parsedURL, err := url.Parse(original.URL)
	if err != nil {
		run.Error = fmt.Sprintf("invalid original URL: %v", err)
		return
	}

	sem := make(chan struct{}, 10) // max 10 concurrent goroutines
	var wg sync.WaitGroup
	resultMu := sync.Mutex{}

	for _, payload := range run.Wordlist {
		wg.Add(1)
		sem <- struct{}{} // acquire

		go func(payload string) {
			defer wg.Done()
			defer func() { <-sem }() // release

			result := i.executePayload(run, original, parsedURL, payload)
			if result == nil {
				return
			}

			// Save result
			if err := i.proxy.storage.SaveIntruderResult(result); err != nil {
				i.proxy.logger.Printf("failed to save intruder result: %v", err)
			}

			resultMu.Lock()
			i.mu.Lock()
			run.Completed++
			if result.ResponseStatus == 0 || result.ResponseStatus >= 200 && result.ResponseStatus < 300 || result.ResponseStatus >= 500 {
				run.Found++
			}
			i.mu.Unlock()
			resultMu.Unlock()
		}(payload)
	}

	wg.Wait()
}

func (i *Intruder) executePayload(run *IntruderRun, original *RequestResponse, parsedURL *url.URL, payload string) *IntruderResult {
	result := &IntruderResult{
		ID:      uuid.New().String(),
		RunID:   run.ID,
		Payload: payload,
	}

	// Apply payload to all positions
	method := original.Method
	urlStr := original.URL
	reqHeaders := make(map[string]string)
	for k, v := range original.RequestHeaders {
		reqHeaders[k] = v
	}
	reqBody := make([]byte, len(original.RequestBody))
	copy(reqBody, original.RequestBody)

	for _, pos := range run.Positions {
		replaced := strings.ReplaceAll(pos.Value, "§payload§", payload)

		switch pos.Type {
		case IntruderPositionHeader:
			reqHeaders[pos.Name] = replaced
		case IntruderPositionBody:
			bodyStr := string(reqBody)
			bodyStr = strings.ReplaceAll(bodyStr, pos.Value, replaced)
			reqBody = []byte(bodyStr)
		case IntruderPositionPath:
			newPath := strings.ReplaceAll(parsedURL.Path, pos.Value, replaced)
			parsedURL.Path = newPath
			urlStr = parsedURL.String()
		case IntruderPositionQuery:
			q := parsedURL.Query()
			q.Set(pos.Name, replaced)
			parsedURL.RawQuery = q.Encode()
			urlStr = parsedURL.String()
		}
	}

	result.Method = method
	result.URL = urlStr
	result.RequestHeaders = reqHeaders
	result.RequestBody = reqBody

	// Build HTTP request
	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	httpReq, err := http.NewRequest(method, urlStr, bodyReader)
	if err != nil {
		result.Error = fmt.Sprintf("failed to create request: %v", err)
		i.proxy.storage.SaveIntruderResult(result)
		return result
	}
	for k, v := range reqHeaders {
		httpReq.Header.Set(k, v)
	}
	httpReq.Host = parsedURL.Host

	// Connect to upstream
	host := parsedURL.Host
	if !strings.Contains(host, ":") {
		if parsedURL.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	start := time.Now()

	var serverConn net.Conn
	isTLS := parsedURL.Scheme == "https"
	if isTLS {
		serverName := parsedURL.Host
		if h, _, e := net.SplitHostPort(serverName); e == nil {
			serverName = h
		}
		serverConn, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", host, &tls.Config{
			ServerName: serverName,
		})
	} else {
		serverConn, err = net.DialTimeout("tcp", host, 10*time.Second)
	}
	if err != nil {
		result.Error = fmt.Sprintf("upstream connection failed: %v", err)
		i.proxy.storage.SaveIntruderResult(result)
		return result
	}
	defer serverConn.Close()

	// Send request
	if err := httpReq.Write(serverConn); err != nil {
		result.Error = fmt.Sprintf("failed to send request: %v", err)
		i.proxy.storage.SaveIntruderResult(result)
		return result
	}

	// Read response
	respReader := bufio.NewReader(serverConn)
	resp, err := http.ReadResponse(respReader, httpReq)
	if err != nil {
		result.Error = fmt.Sprintf("failed to read response: %v", err)
		i.proxy.storage.SaveIntruderResult(result)
		return result
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	result.ResponseStatus = resp.StatusCode
	result.ResponseLength = len(respBody)
	result.Duration = time.Since(start)

	return result
}
