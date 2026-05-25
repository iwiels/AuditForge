package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// MCPServerTools expone los tools MCP para el proxy
type MCPServerTools struct {
	proxy      *ProxyServer
	repeater   *Repeater
	scope      *ScopeEngine
	intruder   *Intruder
	sr         *SearchReplaceEngine
	ws         *WebSocketEngine
	session    *SessionEngine
}

// NewMCPServerTools crea una nueva instancia
func NewMCPServerTools(proxy *ProxyServer) *MCPServerTools {
	return &MCPServerTools{
		proxy:    proxy,
		repeater: NewRepeater(proxy),
		scope:    NewScopeEngine(proxy),
		intruder: NewIntruder(proxy),
		sr:       NewSearchReplaceEngine(proxy),
		ws:       NewWebSocketEngine(proxy),
		session:  NewSessionEngine(proxy),
	}
}

// RegisterTools registra todos los tools en el servidor MCP
func (m *MCPServerTools) RegisterTools(s *server.MCPServer) {
	// Load persisted rules from storage
	if err := m.scope.LoadRules(); err != nil {
		m.proxy.logger.Printf("warning: failed to load scope rules: %v", err)
	}
	if err := m.sr.LoadRules(); err != nil {
		m.proxy.logger.Printf("warning: failed to load search/replace rules: %v", err)
	}

	// Tool: proxy.intercept.enable
	s.AddTool(mcp.NewTool("proxy.intercept.enable",
		mcp.WithDescription("Enable request interception with optional filters"),
		mcp.WithObject("filters", mcp.Description("Optional filters to limit interception")),
	), m.handleInterceptEnable)

	// Tool: proxy.intercept.disable
	s.AddTool(mcp.NewTool("proxy.intercept.disable",
		mcp.WithDescription("Disable request interception"),
	), m.handleInterceptDisable)

	// Tool: proxy.history.search
	s.AddTool(mcp.NewTool("proxy.history.search",
		mcp.WithDescription("Search captured request/response history"),
		mcp.WithString("host", mcp.Description("Filter by host pattern")),
		mcp.WithString("path", mcp.Description("Filter by path pattern")),
		mcp.WithString("method", mcp.Description("Filter by HTTP method")),
		mcp.WithNumber("status_code", mcp.Description("Filter by response status code")),
		mcp.WithNumber("limit", mcp.Description("Maximum results to return"), mcp.DefaultNumber(50)),
	), m.handleHistorySearch)

	// Tool: proxy.request.get
	s.AddTool(mcp.NewTool("proxy.request.get",
		mcp.WithDescription("Get full details of a captured request by ID"),
		mcp.WithString("request_id", mcp.Required(), mcp.Description("The request ID")),
	), m.handleRequestGet)

	// Tool: proxy.request.pause
	s.AddTool(mcp.NewTool("proxy.request.pause",
		mcp.WithDescription("Pause a specific request for manual review (only works if interception is enabled)"),
		mcp.WithString("request_id", mcp.Required(), mcp.Description("The request ID to pause")),
	), m.handleRequestPause)

	// Tool: proxy.request.modify
	s.AddTool(mcp.NewTool("proxy.request.modify",
		mcp.WithDescription("Modify a paused request before forwarding"),
		mcp.WithString("request_id", mcp.Required()),
		mcp.WithObject("headers", mcp.Description("New headers (replaces existing)")),
		mcp.WithString("body", mcp.Description("New request body (base64 encoded)")),
	), m.handleRequestModify)

	// Tool: proxy.request.forward
	s.AddTool(mcp.NewTool("proxy.request.forward",
		mcp.WithDescription("Forward a paused request to the server"),
		mcp.WithString("request_id", mcp.Required()),
	), m.handleRequestForward)

	// Tool: proxy.request.drop
	s.AddTool(mcp.NewTool("proxy.request.drop",
		mcp.WithDescription("Drop a paused request (send error to client)"),
		mcp.WithString("request_id", mcp.Required()),
		mcp.WithNumber("status_code", mcp.Description("HTTP status to return"), mcp.DefaultNumber(403)),
	), m.handleRequestDrop)

	// Tool: proxy.response.intercept
	s.AddTool(mcp.NewTool("proxy.response.intercept",
		mcp.WithDescription("Enable response interception for matching requests"),
		mcp.WithObject("filters", mcp.Description("Filters for which responses to intercept")),
	), m.handleResponseIntercept)

	// Tool: proxy.stats.get
	s.AddTool(mcp.NewTool("proxy.stats.get",
		mcp.WithDescription("Get proxy statistics and metrics"),
	), m.handleStatsGet)

	// Tool: proxy.findings.list
	s.AddTool(mcp.NewTool("proxy.findings.list",
		mcp.WithDescription("List security findings detected by the proxy"),
		mcp.WithString("severity", mcp.Description("Filter by severity level")),
		mcp.WithString("type", mcp.Description("Filter by finding type")),
	), m.handleFindingsList)

	// Tool: proxy.export.har
	s.AddTool(mcp.NewTool("proxy.export.har",
		mcp.WithDescription("Export captured traffic as HAR format"),
		mcp.WithString("output_path", mcp.Required()),
		mcp.WithObject("filters", mcp.Description("Optional filters for export")),
	), m.handleExportHAR)

	// Tool: proxy.replay.send
	s.AddTool(mcp.NewTool("proxy.replay.send",
		mcp.WithDescription("Replay a captured request with optional modifications"),
		mcp.WithString("request_id", mcp.Required(), mcp.Description("Original request ID to replay")),
		mcp.WithObject("headers", mcp.Description("Optional header overrides (key-value pairs)")),
		mcp.WithString("body", mcp.Description("Optional request body (plain text, not encoded)")),
	), m.handleReplaySend)

	// Tool: proxy.replay.history
	s.AddTool(mcp.NewTool("proxy.replay.history",
		mcp.WithDescription("List replay history for a request or all replays"),
		mcp.WithString("request_id", mcp.Description("Filter by original request ID")),
		mcp.WithNumber("limit", mcp.Description("Maximum results"), mcp.DefaultNumber(50)),
	), m.handleReplayHistory)

	// Tool: proxy.scope.include
	s.AddTool(mcp.NewTool("proxy.scope.include",
		mcp.WithDescription("Add an include scope rule"),
		mcp.WithString("host_pattern", mcp.Required(), mcp.Description("Glob pattern for host (e.g., *.example.com)")),
		mcp.WithString("path_pattern", mcp.Description("Glob pattern for path (e.g., /api/*)")),
		mcp.WithString("reason", mcp.Description("Optional reason for this rule")),
	), m.handleScopeInclude)

	// Tool: proxy.scope.exclude
	s.AddTool(mcp.NewTool("proxy.scope.exclude",
		mcp.WithDescription("Add an exclude scope rule (overrides include)"),
		mcp.WithString("host_pattern", mcp.Required(), mcp.Description("Glob pattern for host")),
		mcp.WithString("path_pattern", mcp.Description("Glob pattern for path")),
		mcp.WithString("reason", mcp.Description("Optional reason for this rule")),
	), m.handleScopeExclude)

	// Tool: proxy.scope.list
	s.AddTool(mcp.NewTool("proxy.scope.list",
		mcp.WithDescription("List all scope rules"),
	), m.handleScopeList)

	// Tool: proxy.scope.remove
	s.AddTool(mcp.NewTool("proxy.scope.remove",
		mcp.WithDescription("Remove a scope rule by ID"),
		mcp.WithString("rule_id", mcp.Required(), mcp.Description("Rule ID to remove")),
	), m.handleScopeRemove)

	// Tool: proxy.traffic.poll
	s.AddTool(mcp.NewTool("proxy.traffic.poll",
		mcp.WithDescription("Poll new requests since a cursor ID (for live traffic view)"),
		mcp.WithNumber("cursor_id", mcp.Description("Last seen row ID (0 to start)"), mcp.DefaultNumber(0)),
		mcp.WithNumber("limit", mcp.Description("Max results"), mcp.DefaultNumber(50)),
	), m.handleTrafficPoll)

	// Tool: utility.transform
	s.AddTool(mcp.NewTool("utility.transform",
		mcp.WithDescription("Encode, decode, or transform text (base64, hex, URL, HTML, JSON, JWT)"),
		mcp.WithString("input", mcp.Required(), mcp.Description("Text to transform")),
		mcp.WithString("action", mcp.Required(), mcp.Description("Transform action: b64encode, b64decode, hexencode, hexdecode, urlencode, urldecode, htmlencode, htmldecode, jsonbeautify, jsonminify, jwtdescribe")),
	), m.handleTransform)

	// Tool: proxy.intruder.run
	s.AddTool(mcp.NewTool("proxy.intruder.run",
		mcp.WithDescription("Start an intruder attack (fuzzing) on a captured request"),
		mcp.WithString("request_id", mcp.Required(), mcp.Description("Original request ID to fuzz")),
		mcp.WithArray("positions", mcp.Description(`Array of position objects: [{"type":"header|body|path|query","name":"Header-Name","value":"§payload§"}]`)),
		mcp.WithArray("wordlist", mcp.Required(), mcp.Description("Array of payload strings to iterate")),
	), m.handleIntruderRun)

	// Tool: proxy.intruder.status
	s.AddTool(mcp.NewTool("proxy.intruder.status",
		mcp.WithDescription("Get the status of an intruder attack"),
		mcp.WithString("run_id", mcp.Required(), mcp.Description("Intruder run ID")),
	), m.handleIntruderStatus)

	// Tool: proxy.intruder.results
	s.AddTool(mcp.NewTool("proxy.intruder.results",
		mcp.WithDescription("Get results from an intruder attack"),
		mcp.WithString("run_id", mcp.Required(), mcp.Description("Intruder run ID")),
		mcp.WithNumber("filter_status", mcp.Description("Optional: only show results with this HTTP status")),
	), m.handleIntruderResults)

	// Tool: proxy.rules.add
	s.AddTool(mcp.NewTool("proxy.rules.add",
		mcp.WithDescription("Add a search/replace rule that modifies requests or responses in transit"),
		mcp.WithString("scope", mcp.Required(), mcp.Description("'request', 'response', or 'both'")),
		mcp.WithString("match_type", mcp.Required(), mcp.Description("'header', 'body', or 'path'")),
		mcp.WithString("match_name", mcp.Description("Header name if match_type=header")),
		mcp.WithString("match_pattern", mcp.Required(), mcp.Description("Regex pattern to match")),
		mcp.WithString("replace_with", mcp.Description("Replacement string (can use $1, etc.)")),
		mcp.WithString("host_pattern", mcp.Description("Optional: only apply to matching hosts (glob)")),
	), m.handleRuleAdd)

	// Tool: proxy.rules.list
	s.AddTool(mcp.NewTool("proxy.rules.list",
		mcp.WithDescription("List all search/replace rules"),
	), m.handleRuleList)

	// Tool: proxy.rules.remove
	s.AddTool(mcp.NewTool("proxy.rules.remove",
		mcp.WithDescription("Remove a search/replace rule"),
		mcp.WithString("rule_id", mcp.Required(), mcp.Description("Rule ID to remove")),
	), m.handleRuleRemove)

	// Tool: proxy.rules.toggle
	s.AddTool(mcp.NewTool("proxy.rules.toggle",
		mcp.WithDescription("Enable or disable a search/replace rule"),
		mcp.WithString("rule_id", mcp.Required(), mcp.Description("Rule ID")),
		mcp.WithBoolean("enabled", mcp.Required(), mcp.Description("true to enable, false to disable")),
	), m.handleRuleToggle)

	// Tool: proxy.websocket.history
	s.AddTool(mcp.NewTool("proxy.websocket.history",
		mcp.WithDescription("List WebSocket frames captured for a request"),
		mcp.WithString("request_id", mcp.Description("Filter by request ID")),
		mcp.WithNumber("limit", mcp.Description("Max results"), mcp.DefaultNumber(100)),
	), m.handleWebSocketHistory)

	// Tool: proxy.websocket.intercept
	s.AddTool(mcp.NewTool("proxy.websocket.intercept",
		mcp.WithDescription("Enable WebSocket frame interception for a request ID pattern"),
		mcp.WithString("request_id_pattern", mcp.Required(), mcp.Description("Request ID pattern to intercept (glob)")),
	), m.handleWebSocketIntercept)

	// Tool: proxy.session.cookies
	s.AddTool(mcp.NewTool("proxy.session.cookies",
		mcp.WithDescription("List cookies in the session cookie jar"),
		mcp.WithString("host", mcp.Description("Optional: filter by host")),
	), m.handleSessionCookies)

	// Tool: proxy.session.extract
	s.AddTool(mcp.NewTool("proxy.session.extract",
		mcp.WithDescription("Register a token extractor to capture values from responses"),
		mcp.WithString("name", mcp.Required(), mcp.Description("Extractor name")),
		mcp.WithString("source", mcp.Required(), mcp.Description("'header' or 'body'")),
		mcp.WithString("source_name", mcp.Description("Header name or regex pattern for body extraction")),
		mcp.WithString("pattern", mcp.Description("Regex pattern (for source=body)")),
		mcp.WithString("variable_name", mcp.Required(), mcp.Description("Session variable to store result in")),
	), m.handleSessionExtract)

	// Tool: proxy.session.set
	s.AddTool(mcp.NewTool("proxy.session.set",
		mcp.WithDescription("Set a session variable manually"),
		mcp.WithString("name", mcp.Required(), mcp.Description("Variable name")),
		mcp.WithString("value", mcp.Required(), mcp.Description("Variable value")),
	), m.handleSessionSet)

	// Tool: proxy.session.vars
	s.AddTool(mcp.NewTool("proxy.session.vars",
		mcp.WithDescription("List all session variables"),
	), m.handleSessionVars)

	// Tool: proxy.session.macro.create
	s.AddTool(mcp.NewTool("proxy.session.macro.create",
		mcp.WithDescription("Create a macro from a sequence of request steps"),
		mcp.WithString("name", mcp.Required(), mcp.Description("Macro name")),
		mcp.WithArray("steps", mcp.Description(`Array of step objects: [{"request_id":"...","header_overrides":{},"body_override":"","extractors":["ext1"]}]`)),
	), m.handleMacroCreate)

	// Tool: proxy.session.macro.run
	s.AddTool(mcp.NewTool("proxy.session.macro.run",
		mcp.WithDescription("Execute a macro by name"),
		mcp.WithString("name", mcp.Required(), mcp.Description("Macro name")),
	), m.handleMacroRun)

	// Tool: proxy.session.macro.list
	s.AddTool(mcp.NewTool("proxy.session.macro.list",
		mcp.WithDescription("List all saved macros"),
	), m.handleMacroList)
}

// === Replay Handlers ===

func (m *MCPServerTools) handleReplaySend(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID, ok := args["request_id"].(string)
	if !ok || requestID == "" {
		return nil, fmt.Errorf("request_id is required")
	}

	var headers map[string]string
	if h, ok := args["headers"].(map[string]interface{}); ok {
		headers = make(map[string]string)
		for k, v := range h {
			headers[k] = fmt.Sprint(v)
		}
	}

	var body []byte
	if b, ok := args["body"].(string); ok && b != "" {
		body = []byte(b)
	}

	result, err := m.repeater.Replay(requestID, headers, body)
	if err != nil {
		return nil, fmt.Errorf("replay failed: %w", err)
	}

	output := fmt.Sprintf(`✅ REPLAY COMPLETE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🆔 Replay ID: %s
🔄 Original: %s
⏱️  Duration: %v

📤 REQUEST
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
%s %s

📥 RESPONSE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Status: %d

Headers:
`, result.ID, shortID(result.OriginalRequestID), result.Duration, result.Method, result.URL, result.ResponseStatus)

	for name, value := range result.ResponseHeaders {
		output += fmt.Sprintf("  %s: %s\n", name, value)
	}

	if len(result.ResponseBody) > 0 {
		preview := string(result.ResponseBody)
		if len(preview) > 1000 {
			preview = preview[:1000] + "... [truncated]"
		}
		output += fmt.Sprintf("\nBody (%d bytes):\n%s\n", len(result.ResponseBody), preview)
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleReplayHistory(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID, _ := args["request_id"].(string)
	limit := 50
	if l, ok := numericArg(args["limit"]); ok && int(l) > 0 {
		limit = int(l)
	}

	replays, err := m.proxy.storage.ListReplays(requestID, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list replays: %w", err)
	}

	if len(replays) == 0 {
		return mcp.NewToolResultText("No replays found"), nil
	}

	output := fmt.Sprintf("📋 REPLAY HISTORY (%d)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(replays))
	for _, r := range replays {
		output += fmt.Sprintf("\n🆔 %s | %s %s | Status: %d | %s",
			shortID(r.ID), r.Method, r.URL, r.ResponseStatus, r.Timestamp.Format("15:04:05"))
	}

	return mcp.NewToolResultText(output), nil
}

// === Scope Handlers ===

func (m *MCPServerTools) handleScopeInclude(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	hostPattern, _ := args["host_pattern"].(string)
	if hostPattern == "" {
		return nil, fmt.Errorf("host_pattern is required")
	}
	pathPattern, _ := args["path_pattern"].(string)
	reason, _ := args["reason"].(string)

	rule, err := m.scope.AddRule(ScopeRuleInclude, hostPattern, pathPattern, reason)
	if err != nil {
		return nil, fmt.Errorf("failed to add include rule: %w", err)
	}

	return mcp.NewToolResultText(fmt.Sprintf("✅ Include rule added: %s (host: %s, path: %s)", shortID(rule.ID), hostPattern, pathPattern)), nil
}

func (m *MCPServerTools) handleScopeExclude(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	hostPattern, _ := args["host_pattern"].(string)
	if hostPattern == "" {
		return nil, fmt.Errorf("host_pattern is required")
	}
	pathPattern, _ := args["path_pattern"].(string)
	reason, _ := args["reason"].(string)

	rule, err := m.scope.AddRule(ScopeRuleExclude, hostPattern, pathPattern, reason)
	if err != nil {
		return nil, fmt.Errorf("failed to add exclude rule: %w", err)
	}

	return mcp.NewToolResultText(fmt.Sprintf("✅ Exclude rule added: %s (host: %s, path: %s)", shortID(rule.ID), hostPattern, pathPattern)), nil
}

func (m *MCPServerTools) handleScopeList(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rules := m.scope.ListRules()

	if len(rules) == 0 {
		return mcp.NewToolResultText("No scope rules defined — all traffic is in scope"), nil
	}

	output := "📋 SCOPE RULES\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
	for _, rule := range rules {
		status := "✅"
		if !rule.Enabled {
			status = "⛔"
		}
		output += fmt.Sprintf("\n%s [%s] %s\n", status, rule.RuleType, shortID(rule.ID))
		output += fmt.Sprintf("   Host: %s\n", rule.HostPattern)
		if rule.PathPattern != "" {
			output += fmt.Sprintf("   Path: %s\n", rule.PathPattern)
		}
		if rule.Reason != "" {
			output += fmt.Sprintf("   Reason: %s\n", rule.Reason)
		}
		output += fmt.Sprintf("   Hits: %d | Created: %s\n", rule.Hits, rule.CreatedAt.Format("2006-01-02"))
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleScopeRemove(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	ruleID, ok := args["rule_id"].(string)
	if !ok || ruleID == "" {
		return nil, fmt.Errorf("rule_id is required")
	}

	if err := m.scope.RemoveRule(ruleID); err != nil {
		return nil, fmt.Errorf("failed to remove rule: %w", err)
	}

	return mcp.NewToolResultText(fmt.Sprintf("🗑️ Rule removed: %s", shortID(ruleID))), nil
}

// === Traffic Poll Handler ===

func (m *MCPServerTools) handleTrafficPoll(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	cursorID := int64(0)
	if c, ok := numericArg(args["cursor_id"]); ok && c > 0 {
		cursorID = int64(c)
	}
	limit := 50
	if l, ok := numericArg(args["limit"]); ok && int(l) > 0 {
		limit = int(l)
	}

	results, newCursor, err := m.proxy.storage.PollRequests(cursorID, limit)
	if err != nil {
		return nil, fmt.Errorf("poll failed: %w", err)
	}

	if len(results) == 0 {
		output := fmt.Sprintf(`{"cursor_id": %d, "requests": [], "count": 0}`, newCursor)
		return mcp.NewToolResultText(output), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`{"cursor_id": %d, "requests": [`, newCursor))
	for i, r := range results {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(fmt.Sprintf(`{"id":"%s","method":"%s","host":"%s","path":"%s","status":%d,"duration":"%v"}`,
			r.ID, r.Method, r.Host, r.Path, r.ResponseStatus, r.Duration))
	}
	sb.WriteString(fmt.Sprintf(`], "count": %d}`, len(results)))

	return mcp.NewToolResultText(sb.String()), nil
}

// === Transform Handler ===

func (m *MCPServerTools) handleTransform(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	input, _ := args["input"].(string)
	actionStr, _ := args["action"].(string)

	if input == "" {
		return nil, fmt.Errorf("input is required")
	}
	if actionStr == "" {
		return nil, fmt.Errorf("action is required")
	}

	result := Transform(input, TransformAction(actionStr))
	if result.Error != "" {
		return mcp.NewToolResultText(fmt.Sprintf("❌ Error: %s", result.Error)), nil
	}

	output := fmt.Sprintf("📐 TRANSFORM: %s\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n%s", actionStr, result.Output)
	return mcp.NewToolResultText(output), nil
}

// === Intruder Handlers ===

func (m *MCPServerTools) handleIntruderRun(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID, _ := args["request_id"].(string)
	if requestID == "" {
		return nil, fmt.Errorf("request_id is required")
	}

	wordlistRaw, ok := args["wordlist"].([]interface{})
	if !ok || len(wordlistRaw) == 0 {
		return nil, fmt.Errorf("wordlist is required and must be an array of strings")
	}
	wordlist := make([]string, len(wordlistRaw))
	for i, v := range wordlistRaw {
		wordlist[i] = fmt.Sprint(v)
	}

	var positions []IntruderPosition
	if posRaw, ok := args["positions"].([]interface{}); ok {
		for _, p := range posRaw {
			if posMap, ok := p.(map[string]interface{}); ok {
				pos := IntruderPosition{
					Type:  IntruderPositionType(fmt.Sprint(posMap["type"])),
					Name:  fmt.Sprint(posMap["name"]),
					Value: fmt.Sprint(posMap["value"]),
				}
				positions = append(positions, pos)
			}
		}
	}

	run, err := m.intruder.StartRun(requestID, positions, wordlist)
	if err != nil {
		return nil, fmt.Errorf("failed to start intruder: %w", err)
	}

	output := fmt.Sprintf(`🚀 INTRUDER ATTACK STARTED
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🆔 Run ID: %s
🎯 Request: %s
📊 Payloads: %d
⚡ Positions: %d
🏁 Attack: %s

Use proxy.intruder.status(run_id="%s") to track progress
Use proxy.intruder.results(run_id="%s") to get results`,
		run.ID, shortID(run.RequestID), run.Total, len(positions), run.AttackType,
		run.ID, run.ID)

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleIntruderStatus(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	runID, _ := args["run_id"].(string)
	if runID == "" {
		return nil, fmt.Errorf("run_id is required")
	}

	run, err := m.intruder.GetRun(runID)
	if err != nil {
		return nil, fmt.Errorf("run not found: %w", err)
	}

	progress := 0
	if run.Total > 0 {
		progress = run.Completed * 100 / run.Total
	}

	status := "🔄 Running"
	switch run.Status {
	case "completed":
		status = "✅ Completed"
	case "failed":
		status = "❌ Failed"
	}

	output := fmt.Sprintf(`📊 INTRUDER STATUS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🆔 Run: %s
📌 Status: %s
📊 Progress: %d / %d (%d%%)
🎯 Found: %d
⏱️  Started: %s
%s`,
		shortID(run.ID), status, run.Completed, run.Total, progress, run.Found,
		run.StartedAt.Format("15:04:05"),
		map[bool]string{true: fmt.Sprintf("\n❌ Error: %s", run.Error), false: ""}[run.Error != ""])

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleIntruderResults(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	runID, _ := args["run_id"].(string)
	if runID == "" {
		return nil, fmt.Errorf("run_id is required")
	}

	filterStatus := 0
	if s, ok := numericArg(args["filter_status"]); ok && int(s) > 0 {
		filterStatus = int(s)
	}

	results, err := m.intruder.GetResults(runID, filterStatus)
	if err != nil {
		return nil, fmt.Errorf("failed to get results: %w", err)
	}

	if len(results) == 0 {
		return mcp.NewToolResultText("No results yet. Use proxy.intruder.status to check progress."), nil
	}

	output := fmt.Sprintf("🎯 INTRUDER RESULTS (%d)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(results))
	for _, r := range results {
		icon := "⚪"
		if r.ResponseStatus >= 200 && r.ResponseStatus < 300 {
			icon = "🟢"
		} else if r.ResponseStatus >= 300 && r.ResponseStatus < 400 {
			icon = "🟡"
		} else if r.ResponseStatus >= 400 && r.ResponseStatus < 500 {
			icon = "🟠"
		} else if r.ResponseStatus >= 500 {
			icon = "🔴"
		}
		if r.Error != "" {
			output += fmt.Sprintf("\n%s %s | ERROR: %s\n", icon, r.Payload, r.Error)
		} else {
			output += fmt.Sprintf("\n%s %s | Status: %d | Len: %d | %v\n",
				icon, r.Payload, r.ResponseStatus, r.ResponseLength, r.Duration)
		}
	}

	return mcp.NewToolResultText(output), nil
}

// === Search/Replace Handlers ===

func (m *MCPServerTools) handleRuleAdd(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	scopeStr, _ := args["scope"].(string)
	matchTypeStr, _ := args["match_type"].(string)
	matchName, _ := args["match_name"].(string)
	matchPattern, _ := args["match_pattern"].(string)
	replaceWith, _ := args["replace_with"].(string)
	hostPattern, _ := args["host_pattern"].(string)

	if matchPattern == "" {
		return nil, fmt.Errorf("match_pattern is required")
	}

	scope := RuleScope(scopeStr)
	matchType := RuleMatchType(matchTypeStr)

	rule, err := m.sr.AddRule(scope, matchType, matchName, matchPattern, replaceWith, hostPattern)
	if err != nil {
		return nil, fmt.Errorf("failed to add rule: %w", err)
	}

	return mcp.NewToolResultText(fmt.Sprintf("✅ Rule added: %s | %s %s → '%s' on %s",
		shortID(rule.ID), rule.Scope, rule.MatchType, rule.ReplaceWith, rule.HostPattern)), nil
}

func (m *MCPServerTools) handleRuleList(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rules := m.sr.ListRules()
	if len(rules) == 0 {
		return mcp.NewToolResultText("No search/replace rules defined"), nil
	}

	output := "📋 SEARCH/REPLACE RULES\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
	for _, r := range rules {
		icon := "✅"
		if !r.Enabled {
			icon = "⛔"
		}
		output += fmt.Sprintf("\n%s %s [%s/%s]\n", icon, shortID(r.ID), r.Scope, r.MatchType)
		output += fmt.Sprintf("   Match: %s\n", r.MatchPattern)
		output += fmt.Sprintf("   Replace: %s\n", r.ReplaceWith)
		if r.MatchName != "" {
			output += fmt.Sprintf("   Name: %s\n", r.MatchName)
		}
		if r.HostPattern != "" {
			output += fmt.Sprintf("   Host: %s\n", r.HostPattern)
		}
		output += fmt.Sprintf("   Hits: %d\n", r.Hits)
	}
	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleRuleRemove(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	ruleID, _ := args["rule_id"].(string)
	if ruleID == "" {
		return nil, fmt.Errorf("rule_id is required")
	}
	if err := m.sr.RemoveRule(ruleID); err != nil {
		return nil, fmt.Errorf("failed to remove rule: %w", err)
	}
	return mcp.NewToolResultText(fmt.Sprintf("🗑️ Rule removed: %s", shortID(ruleID))), nil
}

func (m *MCPServerTools) handleRuleToggle(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	ruleID, _ := args["rule_id"].(string)
	enabled, ok := args["enabled"].(bool)
	if ruleID == "" {
		return nil, fmt.Errorf("rule_id is required")
	}
	if !ok {
		return nil, fmt.Errorf("enabled (boolean) is required")
	}
	rule, err := m.sr.ToggleRule(ruleID, enabled)
	if err != nil {
		return nil, fmt.Errorf("failed to toggle rule: %w", err)
	}
	status := "enabled"
	if !rule.Enabled {
		status = "disabled"
	}
	return mcp.NewToolResultText(fmt.Sprintf("✅ Rule %s: %s", shortID(ruleID), status)), nil
}

// === WebSocket Handlers ===

func (m *MCPServerTools) handleWebSocketHistory(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID, _ := args["request_id"].(string)
	limit := 100
	if l, ok := numericArg(args["limit"]); ok && int(l) > 0 {
		limit = int(l)
	}

	frames, err := m.ws.GetFrames(requestID, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to get WS frames: %w", err)
	}

	if len(frames) == 0 {
		return mcp.NewToolResultText("No WebSocket frames found"), nil
	}

	output := fmt.Sprintf("🔌 WEBSOCKET FRAMES (%d)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(frames))
	for _, f := range frames {
		direction := "⬆️ Sent"
		if f.Direction == WSFrameReceived {
			direction = "⬇️ Received"
		}
		payloadPreview := ""
		if len(f.Payload) > 0 {
			payloadPreview = string(f.Payload)
			if len(payloadPreview) > 100 {
				payloadPreview = payloadPreview[:100] + "..."
			}
		}
		output += fmt.Sprintf("\n%s | Opcode: %d | %s | Len: %d\n   %s",
			direction, f.Opcode, f.Timestamp.Format("15:04:05.000"), len(f.Payload), payloadPreview)
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleWebSocketIntercept(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	pattern, _ := args["request_id_pattern"].(string)
	if pattern == "" {
		return nil, fmt.Errorf("request_id_pattern is required")
	}

	m.ws.EnableInterception(pattern)
	return mcp.NewToolResultText(fmt.Sprintf("✅ WebSocket intercept enabled for request pattern: %s", pattern)), nil
}

// === Session Handlers ===

func (m *MCPServerTools) handleSessionCookies(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	host, _ := args["host"].(string)

	cookies := m.session.ListCookies(host)
	if len(cookies) == 0 {
		return mcp.NewToolResultText("No cookies stored"), nil
	}

	output := fmt.Sprintf("🍪 SESSION COOKIES (%d)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(cookies))
	for _, c := range cookies {
		output += fmt.Sprintf("\n%s=%s\n", c.Name, c.Value)
		output += fmt.Sprintf("   Domain: %s | Path: %s\n", c.Domain, c.Path)
	}
	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleSessionExtract(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	name, _ := args["name"].(string)
	source, _ := args["source"].(string)
	sourceName, _ := args["source_name"].(string)
	pattern, _ := args["pattern"].(string)
	varName, _ := args["variable_name"].(string)

	ext, err := m.session.AddExtractor(name, source, sourceName, pattern, varName)
	if err != nil {
		return nil, fmt.Errorf("failed to add extractor: %w", err)
	}
	return mcp.NewToolResultText(fmt.Sprintf("✅ Extractor '%s' → $%s", ext.Name, ext.VariableName)), nil
}

func (m *MCPServerTools) handleSessionSet(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	name, _ := args["name"].(string)
	value, _ := args["value"].(string)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	m.session.SetVariable(name, value)
	return mcp.NewToolResultText(fmt.Sprintf("✅ $%s = %s", name, value)), nil
}

func (m *MCPServerTools) handleSessionVars(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	vars := m.session.ListVariables()
	if len(vars) == 0 {
		return mcp.NewToolResultText("No session variables set"), nil
	}
	output := "📋 SESSION VARIABLES\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
	for k, v := range vars {
		output += fmt.Sprintf("\n$%s = %s\n", k, v)
	}
	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleMacroCreate(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	name, _ := args["name"].(string)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}

	stepsRaw, ok := args["steps"].([]interface{})
	if !ok || len(stepsRaw) == 0 {
		return nil, fmt.Errorf("steps array is required")
	}

	var steps []MacroStep
	for _, s := range stepsRaw {
		stepMap, ok := s.(map[string]interface{})
		if !ok {
			continue
		}
		step := MacroStep{
			RequestID: fmt.Sprint(stepMap["request_id"]),
		}
		if ho, ok := stepMap["header_overrides"].(map[string]interface{}); ok {
			step.HeaderOverrides = make(map[string]string)
			for k, v := range ho {
				step.HeaderOverrides[k] = fmt.Sprint(v)
			}
		}
		if bo, ok := stepMap["body_override"].(string); ok {
			step.BodyOverride = bo
		}
		if ex, ok := stepMap["extractors"].([]interface{}); ok {
			for _, e := range ex {
				step.Extractors = append(step.Extractors, fmt.Sprint(e))
			}
		}
		steps = append(steps, step)
	}

	macro, err := m.session.CreateMacro(name, steps)
	if err != nil {
		return nil, fmt.Errorf("failed to create macro: %w", err)
	}

	return mcp.NewToolResultText(fmt.Sprintf("✅ Macro '%s' created (ID: %s, %d steps)", macro.Name, shortID(macro.ID), len(macro.Steps))), nil
}

func (m *MCPServerTools) handleMacroRun(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	name, _ := args["name"].(string)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}

	results, err := m.session.RunMacro(name)
	if err != nil {
		return nil, fmt.Errorf("macro execution failed: %w", err)
	}

	output := fmt.Sprintf("⚡ MACRO EXECUTION: %s\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", name)
	for _, r := range results {
		icon := "✅"
		if r.Error != "" {
			icon = "❌"
		}
		output += fmt.Sprintf("\n%s Step %d | Status: %d\n", icon, r.StepIndex, r.Status)
		if r.Error != "" {
			output += fmt.Sprintf("   Error: %s\n", r.Error)
		}
		for k, v := range r.Variables {
			output += fmt.Sprintf("   $%s = %s\n", k, v)
		}
	}
	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleMacroList(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	macros, err := m.proxy.storage.ListMacros()
	if err != nil {
		return nil, fmt.Errorf("failed to list macros: %w", err)
	}
	if len(macros) == 0 {
		return mcp.NewToolResultText("No macros defined"), nil
	}
	output := "📋 MACROS\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
	for _, m := range macros {
		output += fmt.Sprintf("\n📌 %s (ID: %s, %d steps)\n", m.Name, shortID(m.ID), len(m.Steps))
	}
	return mcp.NewToolResultText(output), nil
}

func requestArgs(request mcp.CallToolRequest) map[string]any {
	args, ok := request.Params.Arguments.(map[string]any)
	if !ok || args == nil {
		return map[string]any{}
	}
	return args
}

// Handlers

func (m *MCPServerTools) handleInterceptEnable(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)

	filters := interceptFiltersFromArgs(args)

	m.proxy.interceptor.SetFilters(filters)
	m.proxy.interceptor.Enable()

	return mcp.NewToolResultText("✅ Request interception enabled"), nil
}

func (m *MCPServerTools) handleInterceptDisable(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	m.proxy.interceptor.Disable()
	return mcp.NewToolResultText("🛑 Request interception disabled"), nil
}

func (m *MCPServerTools) handleHistorySearch(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	filters := requestFiltersFromArgs(args, 50)

	results, err := m.proxy.storage.SearchRequests(filters)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	output := fmt.Sprintf("Found %d requests:\n\n", len(results))
	for _, r := range results {
		intercepted := ""
		if r.IsIntercepted {
			intercepted = " [INTERCEPTED]"
		}
		output += fmt.Sprintf("🆔 %s | %s %s%s | Status: %d | %s\n",
			shortID(r.ID), r.Method, r.Path, intercepted, r.ResponseStatus, r.Timestamp.Format("15:04:05"))
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleRequestGet(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID := args["request_id"].(string)

	rr, err := m.proxy.storage.GetRequest(requestID)
	if err != nil {
		return nil, fmt.Errorf("request not found: %w", err)
	}

	// Construir output detallado
	output := fmt.Sprintf(`📋 REQUEST DETAILS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🆔 ID: %s
🕐 Timestamp: %s
⏱️  Duration: %v

📤 REQUEST
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
%s %s
Host: %s

Headers:
`, rr.ID, rr.Timestamp.Format("2006-01-02 15:04:05"), rr.Duration, rr.Method, rr.URL, rr.Host)

	for name, value := range rr.RequestHeaders {
		output += fmt.Sprintf("  %s: %s\n", name, value)
	}

	if len(rr.RequestBody) > 0 {
		output += fmt.Sprintf("\nBody (%d bytes):\n%s\n", len(rr.RequestBody), string(rr.RequestBody))
	}

	output += fmt.Sprintf(`
📥 RESPONSE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Status: %d

Headers:
`, rr.ResponseStatus)

	for name, value := range rr.ResponseHeaders {
		output += fmt.Sprintf("  %s: %s\n", name, value)
	}

	if len(rr.ResponseBody) > 0 {
		preview := string(rr.ResponseBody)
		if len(preview) > 2000 {
			preview = preview[:2000] + "... [truncated]"
		}
		output += fmt.Sprintf("\nBody (%d bytes):\n%s\n", len(rr.ResponseBody), preview)
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleRequestPause(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// Los requests se pausan automáticamente cuando la interceptación está activa
	return mcp.NewToolResultText("ℹ️ Requests are automatically paused when interception is enabled. Use proxy.request.modify, proxy.request.forward, or proxy.request.drop to act on intercepted requests."), nil
}

func (m *MCPServerTools) handleRequestModify(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID := args["request_id"].(string)

	action := &InterceptAction{
		RequestID: requestID,
		Action:    "forward",
	}

	if headers, ok := args["headers"].(map[string]interface{}); ok {
		action.ModifiedHeaders = make(map[string]string)
		for k, v := range headers {
			action.ModifiedHeaders[k] = fmt.Sprint(v)
		}
	}

	if body, ok := args["body"].(string); ok {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
		if err != nil {
			action.ModifiedBody = []byte(body)
		} else {
			action.ModifiedBody = decoded
		}
	}

	if err := m.proxy.interceptor.SendAction(requestID, action); err != nil {
		return nil, err
	}

	return mcp.NewToolResultText("✅ Request modified and forwarded"), nil
}

func (m *MCPServerTools) handleRequestForward(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID := args["request_id"].(string)

	action := &InterceptAction{
		RequestID: requestID,
		Action:    "forward",
	}

	if err := m.proxy.interceptor.SendAction(requestID, action); err != nil {
		return nil, err
	}

	return mcp.NewToolResultText("✅ Request forwarded to server"), nil
}

func (m *MCPServerTools) handleRequestDrop(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	requestID := args["request_id"].(string)
	statusCode := http.StatusForbidden
	if status, ok := numericArg(args["status_code"]); ok && status > 0 {
		statusCode = int(status)
	}

	action := &InterceptAction{
		RequestID:      requestID,
		Action:         "drop",
		DropStatusCode: statusCode,
	}

	if err := m.proxy.interceptor.SendAction(requestID, action); err != nil {
		return nil, err
	}

	return mcp.NewToolResultText("🗑️ Request dropped"), nil
}

func (m *MCPServerTools) handleResponseIntercept(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	filters := interceptFiltersFromArgs(args)

	m.proxy.interceptor.SetResponseFilters(filters)
	m.proxy.interceptor.EnableResponse()

	return mcp.NewToolResultText("✅ Response interception enabled for matching requests"), nil
}

func (m *MCPServerTools) handleStatsGet(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	stats, err := m.proxy.storage.GetStats()
	if err != nil {
		return nil, err
	}

	output := fmt.Sprintf(`📊 PROXY STATISTICS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📨 Total Requests: %d
⏸️  Intercepted: %d
🌐 Unique Hosts: %d
🚨 Security Findings: %d

Severity Distribution:
`, stats.TotalRequests, stats.InterceptedRequests, stats.UniqueHosts, stats.TotalFindings)

	for severity, count := range stats.FindingsBySeverity {
		output += fmt.Sprintf("   %s: %d\n", severity, count)
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleFindingsList(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	filters := FindingFilters{}

	if severity, ok := args["severity"].(string); ok {
		filters.Severity = severity
	}
	if findingType, ok := args["type"].(string); ok {
		filters.Type = findingType
	}

	findings, err := m.proxy.storage.GetFindings(filters)
	if err != nil {
		return nil, err
	}

	output := fmt.Sprintf("🚨 SECURITY FINDINGS (%d)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(findings))

	for _, f := range findings {
		output += fmt.Sprintf("\n[%s] %s\n", f.Severity, f.Type)
		output += fmt.Sprintf("   Request: %s\n", shortID(f.RequestID))
		output += fmt.Sprintf("   %s\n", f.Description)
		if f.CWE != "" {
			output += fmt.Sprintf("   CWE: %s\n", f.CWE)
		}
	}

	return mcp.NewToolResultText(output), nil
}

func (m *MCPServerTools) handleExportHAR(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := requestArgs(request)
	outputPath, _ := args["output_path"].(string)
	filters := requestFiltersFromArgsFromObject(args["filters"])

	count, err := m.proxy.storage.ExportHAR(outputPath, filters)
	if err != nil {
		return nil, err
	}

	return mcp.NewToolResultText(fmt.Sprintf("📁 Exported %d requests to: %s", count, outputPath)), nil
}

func interceptFiltersFromArgs(args map[string]any) []InterceptFilter {
	filters := []InterceptFilter{}
	filtersData, ok := args["filters"].(map[string]any)
	if !ok || len(filtersData) == 0 {
		return filters
	}

	filter := InterceptFilter{}
	if host, ok := filtersData["host_pattern"].(string); ok {
		filter.HostPattern = host
	}
	if path, ok := filtersData["path_pattern"].(string); ok {
		filter.PathPattern = path
	}
	if method, ok := filtersData["method_pattern"].(string); ok {
		filter.MethodPattern = method
	}
	if status, ok := numericArg(filtersData["status_code"]); ok && status > 0 {
		filter.StatusCode = int(status)
	}
	filters = append(filters, filter)
	return filters
}

func requestFiltersFromArgs(args map[string]any, defaultLimit int) RequestFilters {
	filters := RequestFilters{Limit: defaultLimit}
	if host, ok := args["host"].(string); ok {
		filters.Host = host
	}
	if path, ok := args["path"].(string); ok {
		filters.Path = path
	}
	if method, ok := args["method"].(string); ok {
		filters.Method = method
	}
	if status, ok := numericArg(args["status_code"]); ok {
		filters.StatusCode = int(status)
	}
	if limit, ok := numericArg(args["limit"]); ok && int(limit) > 0 {
		filters.Limit = int(limit)
	}
	if interceptedOnly, ok := args["intercepted_only"].(bool); ok {
		filters.InterceptedOnly = interceptedOnly
	}
	if containsBody, ok := args["contains_body"].(bool); ok {
		filters.ContainsBody = &containsBody
	}
	if since, ok := parseTimeArg(args["since"]); ok {
		filters.Since = &since
	}
	return filters
}

func requestFiltersFromArgsFromObject(value any) RequestFilters {
	filters := RequestFilters{}
	args, ok := value.(map[string]any)
	if !ok || len(args) == 0 {
		return filters
	}
	return requestFiltersFromArgs(args, 0)
}

func numericArg(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case float32:
		return float64(typed), true
	case int:
		return float64(typed), true
	case int32:
		return float64(typed), true
	case int64:
		return float64(typed), true
	default:
		return 0, false
	}
}

func parseTimeArg(value any) (time.Time, bool) {
	valueString, ok := value.(string)
	if !ok {
		return time.Time{}, false
	}
	valueString = strings.TrimSpace(valueString)
	if valueString == "" {
		return time.Time{}, false
	}
	if parsed, err := time.Parse(time.RFC3339Nano, valueString); err == nil {
		return parsed, true
	}
	if parsed, err := time.Parse(time.RFC3339, valueString); err == nil {
		return parsed, true
	}
	return time.Time{}, false
}

func shortID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
