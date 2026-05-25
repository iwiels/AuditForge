package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// TransformAction defines what transformation to apply.
type TransformAction string

const (
	TransformB64Encode    TransformAction = "b64encode"
	TransformB64Decode    TransformAction = "b64decode"
	TransformHexEncode    TransformAction = "hexencode"
	TransformHexDecode    TransformAction = "hexdecode"
	TransformURLEncode    TransformAction = "urlencode"
	TransformURLDecode    TransformAction = "urldecode"
	TransformHTMLEncode   TransformAction = "htmlencode"
	TransformHTMLDecode   TransformAction = "htmldecode"
	TransformJSONBeautify TransformAction = "jsonbeautify"
	TransformJSONMinify   TransformAction = "jsonminify"
	TransformJWTDescribe  TransformAction = "jwtdescribe"
)

// TransformResult holds the result of a transformation.
type TransformResult struct {
	Action  TransformAction `json:"action"`
	Input   string          `json:"input"`
	Output  string          `json:"output"`
	Error   string          `json:"error,omitempty"`
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Transform applies a single transformation to the input string.
func Transform(input string, action TransformAction) TransformResult {
	result := TransformResult{Action: action, Input: input}

	switch action {
	case TransformB64Encode:
		result.Output = base64.StdEncoding.EncodeToString([]byte(input))

	case TransformB64Decode:
		decoded, err := base64.StdEncoding.DecodeString(input)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(input)
		}
		if err != nil {
			result.Error = fmt.Sprintf("invalid base64: %v", err)
			return result
		}
		result.Output = string(decoded)

	case TransformHexEncode:
		result.Output = hex.EncodeToString([]byte(input))

	case TransformHexDecode:
		decoded, err := hex.DecodeString(input)
		if err != nil {
			result.Error = fmt.Sprintf("invalid hex: %v", err)
			return result
		}
		result.Output = string(decoded)

	case TransformURLEncode:
		result.Output = url.QueryEscape(input)

	case TransformURLDecode:
		decoded, err := url.QueryUnescape(input)
		if err != nil {
			result.Error = fmt.Sprintf("invalid URL encoding: %v", err)
			return result
		}
		result.Output = decoded

	case TransformHTMLEncode:
		replacer := strings.NewReplacer(
			"&", "&amp;",
			"<", "&lt;",
			">", "&gt;",
			"\"", "&quot;",
			"'", "&#39;",
		)
		result.Output = replacer.Replace(input)

	case TransformHTMLDecode:
		replacer := strings.NewReplacer(
			"&amp;", "&",
			"&lt;", "<",
			"&gt;", ">",
			"&quot;", "\"",
			"&#39;", "'",
			"&#x27;", "'",
			"&#x2F;", "/",
		)
		result.Output = replacer.Replace(input)

	case TransformJSONBeautify:
		var parsed interface{}
		if err := json.Unmarshal([]byte(input), &parsed); err != nil {
			result.Error = fmt.Sprintf("invalid JSON: %v", err)
			return result
		}
		beautified, err := json.MarshalIndent(parsed, "", "  ")
		if err != nil {
			result.Error = fmt.Sprintf("failed to format JSON: %v", err)
			return result
		}
		result.Output = string(beautified)

	case TransformJSONMinify:
		var parsed interface{}
		if err := json.Unmarshal([]byte(input), &parsed); err != nil {
			result.Error = fmt.Sprintf("invalid JSON: %v", err)
			return result
		}
		minified, err := json.Marshal(parsed)
		if err != nil {
			result.Error = fmt.Sprintf("failed to minify JSON: %v", err)
			return result
		}
		result.Output = string(minified)

	case TransformJWTDescribe:
		parts := strings.Split(strings.TrimSpace(input), ".")
		if len(parts) != 3 {
			result.Error = "invalid JWT: expected 3 dot-separated segments"
			return result
		}
		headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			result.Error = fmt.Sprintf("invalid JWT header: %v", err)
			return result
		}
		var headerPretty bytes.Buffer
		if err := json.Indent(&headerPretty, headerJSON, "", "  "); err != nil {
			result.Error = fmt.Sprintf("invalid JWT header JSON: %v", err)
			return result
		}

		payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			result.Error = fmt.Sprintf("invalid JWT payload: %v", err)
			return result
		}
		var payloadPretty bytes.Buffer
		if err := json.Indent(&payloadPretty, payloadJSON, "", "  "); err != nil {
			result.Error = fmt.Sprintf("invalid JWT payload JSON: %v", err)
			return result
		}

		sigPreview := parts[2]
		if len(sigPreview) > 20 {
			sigPreview = sigPreview[:20]
		}

		result.Output = fmt.Sprintf("HEADER:\n%s\n\nPAYLOAD:\n%s\n\nSIGNATURE: %s...",
			headerPretty.String(), payloadPretty.String(), sigPreview)

	default:
		result.Error = fmt.Sprintf("unknown transform action: %s", action)
	}

	return result
}

// ListTransforms returns all available transform actions with descriptions.
func ListTransforms() []map[string]string {
	return []map[string]string{
		{"action": "b64encode", "description": "Base64 encode"},
		{"action": "b64decode", "description": "Base64 decode"},
		{"action": "hexencode", "description": "Hexadecimal encode"},
		{"action": "hexdecode", "description": "Hexadecimal decode"},
		{"action": "urlencode", "description": "URL encode"},
		{"action": "urldecode", "description": "URL decode"},
		{"action": "htmlencode", "description": "HTML entity encode"},
		{"action": "htmldecode", "description": "HTML entity decode"},
		{"action": "jsonbeautify", "description": "Pretty-print JSON"},
		{"action": "jsonminify", "description": "Minify JSON"},
		{"action": "jwtdescribe", "description": "Decode JWT header and payload"},
	}
}
