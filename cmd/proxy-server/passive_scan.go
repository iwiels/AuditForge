package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"

	"github.com/google/uuid"
)

// PassiveScanner inspects captured request/response pairs and records
// SecurityFindings WITHOUT issuing any new traffic.
//
// It is deliberately conservative (high-signal, low false-positive checks
// only) and aligned with the project's Defensive-by-Default principle: it
// never crafts payloads nor exploits anything — it only observes what already
// crossed the wire and flags problems for the operator to validate.
//
// Findings are de-duplicated per host so a noisy site does not flood the
// findings table with thousands of identical entries.
type PassiveScanner struct {
	storage *ProxyStorage
	logger  *log.Logger

	mu   sync.Mutex
	seen map[string]struct{}
}

// NewPassiveScanner builds a scanner bound to the given storage.
func NewPassiveScanner(storage *ProxyStorage, logger *log.Logger) *PassiveScanner {
	return &PassiveScanner{
		storage: storage,
		logger:  logger,
		seen:    make(map[string]struct{}),
	}
}

// maxPassiveBodyScan caps how much of a response body we regex-scan, to keep
// the scanner cheap even on large responses.
const maxPassiveBodyScan = 256 * 1024

// secretPatterns are high-signal credential shapes. Each pattern is chosen to
// have an extremely low false-positive rate (fixed prefixes + length).
var secretPatterns = []struct {
	name    string
	cwe     string
	pattern *regexp.Regexp
}{
	{"AWS Access Key ID", "CWE-798", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"Google API Key", "CWE-798", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"Slack Token", "CWE-798", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
	{"GitHub Token", "CWE-798", regexp.MustCompile(`gh[pousr]_[0-9A-Za-z]{36,}`)},
	{"Stripe Secret Key", "CWE-798", regexp.MustCompile(`sk_live_[0-9A-Za-z]{16,}`)},
	{"Private Key Block", "CWE-312", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
}

// stackTraceSignatures indicate verbose server-side error disclosure.
var stackTraceSignatures = []string{
	"Traceback (most recent call last)",
	"java.lang.",
	"org.springframework",
	"at System.",
	"System.NullReferenceException",
	"ORA-0",
	"SQLSTATE[",
	"You have an error in your SQL syntax",
	"Fatal error:",
	"Warning: include(",
	"Microsoft OLE DB Provider",
	"Exception in thread",
}

// Scan runs every passive check against a captured request/response. It is
// safe to call from a goroutine and never panics out to the caller.
func (s *PassiveScanner) Scan(rr *RequestResponse) {
	if rr == nil || s.storage == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil && s.logger != nil {
			s.logger.Printf("passive scan panic on %s: %v", rr.ID, r)
		}
	}()

	s.scanSecurityHeaders(rr)
	s.scanCookies(rr)
	s.scanCORS(rr)
	s.scanInfoDisclosure(rr)
	s.scanJWT(rr)

	if !isTextResponse(rr.ResponseHeaders) {
		return
	}
	body := rr.ResponseBody
	if len(body) > maxPassiveBodyScan {
		body = body[:maxPassiveBodyScan]
	}
	s.scanSecrets(rr, body)
	s.scanErrorDisclosure(rr, body)
}

func (s *PassiveScanner) scanSecurityHeaders(rr *RequestResponse) {
	if rr.ResponseStatus == 0 {
		return
	}

	if headerValue(rr.ResponseHeaders, "Content-Security-Policy") == "" {
		s.maybeRecord(rr, "missing-security-header", "low", "CWE-693", "csp",
			"Respuesta sin Content-Security-Policy: amplía el impacto de XSS e inyección de contenido.",
			map[string]interface{}{"missing_header": "Content-Security-Policy"})
	}
	if headerValue(rr.ResponseHeaders, "X-Content-Type-Options") == "" {
		s.maybeRecord(rr, "missing-security-header", "low", "CWE-693", "xcto",
			"Falta X-Content-Type-Options: nosniff — habilita MIME sniffing del navegador.",
			map[string]interface{}{"missing_header": "X-Content-Type-Options"})
	}

	// X-Frame-Options is redundant if CSP already sets frame-ancestors.
	csp := strings.ToLower(headerValue(rr.ResponseHeaders, "Content-Security-Policy"))
	if headerValue(rr.ResponseHeaders, "X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
		s.maybeRecord(rr, "missing-security-header", "low", "CWE-1021", "xfo",
			"Sin X-Frame-Options ni CSP frame-ancestors: la página puede embeberse (clickjacking).",
			map[string]interface{}{"missing_header": "X-Frame-Options"})
	}
}

func (s *PassiveScanner) scanCookies(rr *RequestResponse) {
	setCookie := strings.ToLower(headerValue(rr.ResponseHeaders, "Set-Cookie"))
	if setCookie == "" {
		return
	}
	if !strings.Contains(setCookie, "httponly") {
		s.maybeRecord(rr, "insecure-cookie", "low", "CWE-1004", "httponly",
			"Cookie sin flag HttpOnly: accesible desde JavaScript (robo de sesión vía XSS).", nil)
	}
	if !strings.Contains(setCookie, "secure") {
		s.maybeRecord(rr, "insecure-cookie", "low", "CWE-614", "secure",
			"Cookie sin flag Secure: puede transmitirse por un canal no cifrado.", nil)
	}
	if !strings.Contains(setCookie, "samesite") {
		s.maybeRecord(rr, "insecure-cookie", "low", "CWE-352", "samesite",
			"Cookie sin atributo SameSite: incrementa la exposición a CSRF.", nil)
	}
}

func (s *PassiveScanner) scanCORS(rr *RequestResponse) {
	acao := strings.TrimSpace(headerValue(rr.ResponseHeaders, "Access-Control-Allow-Origin"))
	if acao == "" {
		return
	}
	credentials := strings.EqualFold(strings.TrimSpace(headerValue(rr.ResponseHeaders, "Access-Control-Allow-Credentials")), "true")
	origin := strings.TrimSpace(headerValue(rr.RequestHeaders, "Origin"))

	// Reflected Origin + credentials = exfiltration of authenticated data.
	if credentials && origin != "" && strings.EqualFold(acao, origin) {
		s.maybeRecord(rr, "cors-misconfiguration", "high", "CWE-942", "reflected",
			"CORS refleja el Origin del solicitante junto con Allow-Credentials: permite exfiltrar datos autenticados cross-origin.",
			map[string]interface{}{"acao": acao, "origin": origin})
		return
	}
	if acao == "*" && credentials {
		s.maybeRecord(rr, "cors-misconfiguration", "medium", "CWE-942", "wildcard",
			"CORS con Access-Control-Allow-Origin '*' y Allow-Credentials 'true': configuración insegura.",
			map[string]interface{}{"acao": acao})
	}
}

func (s *PassiveScanner) scanInfoDisclosure(rr *RequestResponse) {
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		v := strings.TrimSpace(headerValue(rr.ResponseHeaders, h))
		if v == "" {
			continue
		}
		// For the generic Server header, only flag when a version leaks, to cut noise.
		if h == "Server" && !strings.ContainsAny(v, "0123456789") {
			continue
		}
		s.maybeRecord(rr, "information-disclosure", "info", "CWE-200", h+"|"+v,
			fmt.Sprintf("El header %q revela tecnología/versión: %q", h, v),
			map[string]interface{}{"header": h, "value": v})
	}
}

func (s *PassiveScanner) scanJWT(rr *RequestResponse) {
	auth := strings.TrimSpace(headerValue(rr.RequestHeaders, "Authorization"))
	if auth == "" {
		return
	}
	token := auth
	if idx := strings.IndexByte(token, ' '); idx != -1 && strings.EqualFold(token[:idx], "bearer") {
		token = strings.TrimSpace(token[idx+1:])
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "eyJ") {
		return
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return
	}
	if strings.EqualFold(hdr.Alg, "none") {
		s.maybeRecord(rr, "jwt-alg-none", "critical", "CWE-347", "none",
			"JWT con alg 'none' en Authorization: la firma no se valida, lo que permite falsificar tokens.",
			map[string]interface{}{"alg": hdr.Alg})
	}
}

func (s *PassiveScanner) scanSecrets(rr *RequestResponse, body []byte) {
	if len(body) == 0 {
		return
	}
	for _, p := range secretPatterns {
		if loc := p.pattern.FindIndex(body); loc != nil {
			match := string(body[loc[0]:loc[1]])
			s.maybeRecord(rr, "sensitive-data-exposure", "high", p.cwe, p.name,
				fmt.Sprintf("Posible secreto expuesto en la respuesta: %s.", p.name),
				map[string]interface{}{"kind": p.name, "snippet": redactSecret(match)})
		}
	}
}

func (s *PassiveScanner) scanErrorDisclosure(rr *RequestResponse, body []byte) {
	bodyStr := string(body)
	for _, sig := range stackTraceSignatures {
		if strings.Contains(bodyStr, sig) {
			s.maybeRecord(rr, "verbose-error-disclosure", "medium", "CWE-209", "stacktrace",
				"La respuesta contiene un stack trace o error detallado que revela internals del servidor.",
				map[string]interface{}{"signature": sig})
			return
		}
	}
}

// maybeRecord stores a finding once per (host, type, detail) combination.
func (s *PassiveScanner) maybeRecord(rr *RequestResponse, ftype, severity, cwe, detail, description string, evidence map[string]interface{}) {
	key := rr.Host + "|" + ftype + "|" + detail
	s.mu.Lock()
	if _, ok := s.seen[key]; ok {
		s.mu.Unlock()
		return
	}
	s.seen[key] = struct{}{}
	s.mu.Unlock()

	if evidence == nil {
		evidence = map[string]interface{}{}
	}
	evidence["host"] = rr.Host
	evidence["path"] = rr.Path

	finding := &SecurityFinding{
		ID:          uuid.New().String(),
		RequestID:   rr.ID,
		Type:        ftype,
		Severity:    severity,
		Description: description,
		Evidence:    evidence,
		CWE:         cwe,
	}
	if err := s.storage.SaveFinding(finding); err != nil && s.logger != nil {
		s.logger.Printf("passive scan: failed to save finding %s: %v", ftype, err)
	}
}

// isTextResponse reports whether a body is worth regex-scanning.
func isTextResponse(headers map[string]string) bool {
	ct := strings.ToLower(headerValue(headers, "Content-Type"))
	if ct == "" {
		return true // unknown type: scan anyway
	}
	for _, bin := range []string{"image/", "video/", "audio/", "font/", "application/octet-stream", "application/pdf", "application/zip", "application/gzip"} {
		if strings.Contains(ct, bin) {
			return false
		}
	}
	return true
}

// redactSecret keeps just enough of a match to be recognizable without
// re-leaking the credential in the findings store.
func redactSecret(v string) string {
	if len(v) <= 8 {
		return "********"
	}
	return v[:4] + "…" + v[len(v)-2:]
}
