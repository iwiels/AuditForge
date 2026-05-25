package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExportHAR(t *testing.T) {
	storage := newTestStorage(t, "har_test.db")

	record := &RequestResponse{
		ID:              "req-1",
		Timestamp:       time.Date(2026, time.May, 25, 12, 0, 0, 0, time.UTC),
		Method:          "POST",
		URL:             "https://example.com/api?foo=bar",
		Host:            "example.com",
		Path:            "/api",
		Query:           "foo=bar",
		RequestHeaders:  map[string]string{"Content-Type": "application/json", "X-Test": "one"},
		RequestBody:     []byte(`{"hello":"world"}`),
		ResponseStatus:  200,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		ResponseBody:    []byte(`{"ok":true}`),
		Duration:        250 * time.Millisecond,
	}

	if err := storage.SaveRequest(record); err != nil {
		t.Fatalf("save request: %v", err)
	}

	outputPath := filepath.Join(t.TempDir(), "capture.har")
	count, err := storage.ExportHAR(outputPath, RequestFilters{Host: "example.com"})
	if err != nil {
		t.Fatalf("export har: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 exported request, got %d", count)
	}

	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read har: %v", err)
	}

	var doc struct {
		Log struct {
			Version string `json:"version"`
			Entries []struct {
				StartedDateTime string  `json:"startedDateTime"`
				Time            float64 `json:"time"`
				Request         struct {
					Method   string `json:"method"`
					URL      string `json:"url"`
					PostData *struct {
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status  int `json:"status"`
					Content struct {
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}

	if err := json.Unmarshal(content, &doc); err != nil {
		t.Fatalf("unmarshal har: %v", err)
	}
	if doc.Log.Version != "1.2" {
		t.Fatalf("expected HAR version 1.2, got %q", doc.Log.Version)
	}
	if len(doc.Log.Entries) != 1 {
		t.Fatalf("expected 1 HAR entry, got %d", len(doc.Log.Entries))
	}
	entry := doc.Log.Entries[0]
	if entry.Request.Method != "POST" || entry.Request.URL == "" {
		t.Fatalf("unexpected request entry: %+v", entry.Request)
	}
	if entry.Request.PostData == nil || entry.Request.PostData.Text != `{"hello":"world"}` {
		t.Fatalf("expected request body in HAR, got %+v", entry.Request.PostData)
	}
	if entry.Response.Status != 200 || entry.Response.Content.Text != `{"ok":true}` {
		t.Fatalf("unexpected response entry: %+v", entry.Response)
	}
}
