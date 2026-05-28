package main

import (
	"encoding/base64"
	"testing"
)

// jwtNone builds a syntactically valid JWT whose header declares alg "none".
func jwtNone() string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","role":"admin"}`))
	return header + "." + payload + "."
}

func TestPassiveScannerEmitsFindings(t *testing.T) {
	storage := newTestStorage(t, "test_passive_scan.db")
	scanner := NewPassiveScanner(storage, nil)

	rr := &RequestResponse{
		ID:     "scan-req-1",
		Method: "GET",
		URL:    "https://victim.example/api/profile",
		Host:   "victim.example",
		Path:   "/api/profile",
		RequestHeaders: map[string]string{
			"Authorization": "Bearer " + jwtNone(),
		},
		ResponseStatus: 200,
		ResponseHeaders: map[string]string{
			"Content-Type": "application/json",
			"Set-Cookie":   "session=abc123; Path=/",
			"Server":       "nginx/1.18.0",
		},
		// Contains the canonical AWS example access key (AKIA + 16 chars).
		ResponseBody: []byte(`{"ok":true,"aws_key":"AKIAIOSFODNN7EXAMPLE"}`),
	}

	// The request row must exist before findings can reference it (FK).
	if err := storage.SaveRequest(rr); err != nil {
		t.Fatalf("save request: %v", err)
	}

	scanner.Scan(rr)

	findings, err := storage.GetFindings(FindingFilters{})
	if err != nil {
		t.Fatalf("get findings: %v", err)
	}
	if len(findings) == 0 {
		t.Fatalf("expected passive findings, got none")
	}

	got := make(map[string]bool)
	for _, f := range findings {
		got[f.Type] = true
	}

	for _, want := range []string{
		"missing-security-header",
		"insecure-cookie",
		"information-disclosure",
		"jwt-alg-none",
		"sensitive-data-exposure",
	} {
		if !got[want] {
			t.Errorf("expected a %q finding, but it was not generated (got types: %v)", want, got)
		}
	}
}

func TestPassiveScannerDeduplicates(t *testing.T) {
	storage := newTestStorage(t, "test_passive_dedupe.db")
	scanner := NewPassiveScanner(storage, nil)

	newReq := func(id string) *RequestResponse {
		rr := &RequestResponse{
			ID:              id,
			Method:          "GET",
			URL:             "https://dup.example/",
			Host:            "dup.example",
			Path:            "/",
			ResponseStatus:  200,
			ResponseHeaders: map[string]string{"Content-Type": "text/html"},
			ResponseBody:    []byte("<html></html>"),
		}
		if err := storage.SaveRequest(rr); err != nil {
			t.Fatalf("save request %s: %v", id, err)
		}
		return rr
	}

	// Same host scanned twice: missing-header findings should not duplicate.
	scanner.Scan(newReq("dup-1"))
	scanner.Scan(newReq("dup-2"))

	findings, err := storage.GetFindings(FindingFilters{Type: "missing-security-header"})
	if err != nil {
		t.Fatalf("get findings: %v", err)
	}

	// Three distinct missing headers (CSP, X-Content-Type-Options, X-Frame-Options),
	// each recorded exactly once despite two scans.
	if len(findings) != 3 {
		t.Fatalf("expected 3 de-duplicated missing-header findings, got %d", len(findings))
	}
}
