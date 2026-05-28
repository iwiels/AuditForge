package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type harArchive struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string         `json:"startedDateTime"`
	Time            float64        `json:"time"`
	Request         harRequest     `json:"request"`
	Response        harResponse    `json:"response"`
	Cache           map[string]any `json:"cache"`
	Timings         harTimings     `json:"timings"`
	ServerIPAddress string         `json:"serverIPAddress,omitempty"`
	Connection      string         `json:"connection,omitempty"`
}

type harRequest struct {
	Method      string          `json:"method"`
	URL         string          `json:"url"`
	HTTPVersion string          `json:"httpVersion"`
	Headers     []harHeader     `json:"headers"`
	QueryString []harQueryParam `json:"queryString"`
	Cookies     []harCookie     `json:"cookies"`
	HeadersSize int             `json:"headersSize"`
	BodySize    int             `json:"bodySize"`
	PostData    *harPostData    `json:"postData,omitempty"`
}

type harResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Headers     []harHeader `json:"headers"`
	Cookies     []harCookie `json:"cookies"`
	Content     harContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harContent struct {
	Size        int    `json:"size"`
	MimeType    string `json:"mimeType"`
	Text        string `json:"text,omitempty"`
	Encoding    string `json:"encoding,omitempty"`
	Compression int    `json:"compression,omitempty"`
}

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harQueryParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harTimings struct {
	Blocked float64 `json:"blocked"`
	DNS     float64 `json:"dns"`
	Connect float64 `json:"connect"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
	SSL     float64 `json:"ssl"`
}

func (s *ProxyStorage) ExportHAR(outputPath string, filters RequestFilters) (int, error) {
	outputPath = strings.TrimSpace(outputPath)
	if outputPath == "" {
		return 0, fmt.Errorf("output path is required")
	}

	requests, err := s.SearchRequests(filters)
	if err != nil {
		return 0, err
	}

	fullRequests := make([]*RequestResponse, 0, len(requests))
	for _, request := range requests {
		fullRequest, err := s.GetRequest(request.ID)
		if err != nil {
			return 0, fmt.Errorf("load request %s: %w", request.ID, err)
		}
		fullRequests = append(fullRequests, fullRequest)
	}

	sort.SliceStable(fullRequests, func(i, j int) bool {
		return fullRequests[i].Timestamp.Before(fullRequests[j].Timestamp)
	})

	archive := buildHARArchive(fullRequests)
	content, err := json.MarshalIndent(archive, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(outputPath, content, 0o644); err != nil {
		return 0, err
	}

	return len(fullRequests), nil
}

func buildHARArchive(requests []*RequestResponse) harArchive {
	entries := make([]harEntry, 0, len(requests))
	for _, request := range requests {
		entries = append(entries, buildHAREntry(request))
	}

	return harArchive{
		Log: harLog{
			Version: "1.2",
			Creator: harCreator{
				Name:    "AuditForge Proxy",
				Version: "1.0.0",
			},
			Entries: entries,
		},
	}
}

func buildHAREntry(request *RequestResponse) harEntry {
	started := request.Timestamp.UTC().Format(time.RFC3339Nano)
	durationMillis := float64(request.Duration) / float64(time.Millisecond)

	requestBodyText, requestBodyEncoding := textOrBase64(request.RequestBody)
	requestContentType := headerValue(request.RequestHeaders, "Content-Type")
	responseContentType := headerValue(request.ResponseHeaders, "Content-Type")

	var postData *harPostData
	if len(request.RequestBody) > 0 {
		postData = &harPostData{
			MimeType: chooseMimeType(requestContentType, request.RequestBody),
			Text:     requestBodyText,
			Encoding: requestBodyEncoding,
		}
	}

	responseText, responseEncoding := textOrBase64(request.ResponseBody)
	responseContent := harContent{
		Size:     len(request.ResponseBody),
		MimeType: chooseMimeType(responseContentType, request.ResponseBody),
	}
	if len(request.ResponseBody) > 0 {
		responseContent.Text = responseText
		responseContent.Encoding = responseEncoding
	}

	return harEntry{
		StartedDateTime: started,
		Time:            durationMillis,
		Request: harRequest{
			Method:      request.Method,
			URL:         requestURL(request),
			HTTPVersion: "HTTP/1.1",
			Headers:     headerEntries(request.RequestHeaders),
			QueryString: queryEntries(request.Query),
			Cookies:     []harCookie{},
			HeadersSize: -1,
			BodySize:    len(request.RequestBody),
			PostData:    postData,
		},
		Response: harResponse{
			Status:      request.ResponseStatus,
			StatusText:  http.StatusText(request.ResponseStatus),
			HTTPVersion: "HTTP/1.1",
			Headers:     headerEntries(request.ResponseHeaders),
			Cookies:     []harCookie{},
			Content:     responseContent,
			RedirectURL: "",
			HeadersSize: -1,
			BodySize:    len(request.ResponseBody),
		},
		Cache: map[string]any{},
		Timings: harTimings{
			Blocked: -1,
			DNS:     -1,
			Connect: -1,
			Send:    -1,
			Wait:    durationMillis,
			Receive: -1,
			SSL:     -1,
		},
		ServerIPAddress: request.Host,
		Connection:      request.Host,
	}
}

func headerEntries(headers map[string]string) []harHeader {
	if len(headers) == 0 {
		return []harHeader{}
	}

	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)

	entries := make([]harHeader, 0, len(headers))
	for _, name := range names {
		entries = append(entries, harHeader{Name: name, Value: headers[name]})
	}
	return entries
}

func queryEntries(rawQuery string) []harQueryParam {
	rawQuery = strings.TrimSpace(rawQuery)
	if rawQuery == "" {
		return []harQueryParam{}
	}

	parsed, err := url.ParseQuery(rawQuery)
	if err != nil {
		return []harQueryParam{{Name: "", Value: rawQuery}}
	}

	keys := make([]string, 0, len(parsed))
	for key := range parsed {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	entries := make([]harQueryParam, 0)
	for _, key := range keys {
		for _, value := range parsed[key] {
			entries = append(entries, harQueryParam{Name: key, Value: value})
		}
	}
	return entries
}

func requestURL(request *RequestResponse) string {
	trimmed := strings.TrimSpace(request.URL)
	if trimmed != "" {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			return trimmed
		}
	}

	path := request.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if request.Query != "" {
		path += "?" + request.Query
	}
	if request.Host == "" {
		if trimmed != "" {
			return trimmed
		}
		return path
	}

	scheme := "http"
	if strings.HasSuffix(request.Host, ":443") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, request.Host, path)
}

func headerValue(headers map[string]string, target string) string {
	for name, value := range headers {
		if strings.EqualFold(name, target) {
			return value
		}
	}
	return ""
}

func chooseMimeType(contentType string, body []byte) string {
	contentType = strings.TrimSpace(contentType)
	if contentType != "" {
		return contentType
	}
	if utf8.Valid(body) {
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

func textOrBase64(body []byte) (string, string) {
	if len(body) == 0 {
		return "", ""
	}
	if utf8.Valid(body) {
		return string(body), ""
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}
