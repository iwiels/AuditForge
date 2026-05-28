package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ProxyStorage maneja la persistencia en SQLite
type ProxyStorage struct {
	db *sql.DB
}

// NewProxyStorage crea una nueva instancia de storage
func NewProxyStorage(dbPath string) (*ProxyStorage, error) {
	cleanPath := filepath.Clean(dbPath)
	db, err := sql.Open("sqlite", cleanPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}

	// Set connection limits
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(25)
	db.SetConnMaxLifetime(5 * time.Minute)

	storage := &ProxyStorage{db: db}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := storage.createTables(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return storage, nil
}

// createTables crea las tablas necesarias
func (s *ProxyStorage) createTables() error {
	schema := `
	PRAGMA foreign_keys = ON;

	CREATE TABLE IF NOT EXISTS requests (
		id TEXT PRIMARY KEY,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		method TEXT,
		url TEXT,
		host TEXT,
		path TEXT,
		query TEXT,
		request_headers TEXT,
		request_body BLOB,
		response_status INTEGER,
		response_headers TEXT,
		response_body BLOB,
		duration_ms INTEGER,
		is_intercepted BOOLEAN DEFAULT 0,
		intercept_action TEXT,
		tags TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_requests_host ON requests(host);
	CREATE INDEX IF NOT EXISTS idx_requests_path ON requests(path);
	CREATE INDEX IF NOT EXISTS idx_requests_method ON requests(method);
	CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp);
	CREATE INDEX IF NOT EXISTS idx_requests_intercepted ON requests(is_intercepted);

	CREATE TABLE IF NOT EXISTS findings (
		id TEXT PRIMARY KEY,
		request_id TEXT,
		finding_type TEXT,
		severity TEXT,
		description TEXT,
		evidence TEXT,
		cwe TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (request_id) REFERENCES requests(id)
	);

	CREATE INDEX IF NOT EXISTS idx_findings_type ON findings(finding_type);
	CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

	CREATE TABLE IF NOT EXISTS replays (
		id TEXT PRIMARY KEY,
		original_request_id TEXT NOT NULL REFERENCES requests(id),
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		method TEXT,
		url TEXT,
		request_headers TEXT,
		request_body BLOB,
		response_status INTEGER,
		response_headers TEXT,
		response_body BLOB,
		duration_ms INTEGER
	);

	CREATE INDEX IF NOT EXISTS idx_replays_original ON replays(original_request_id);

	CREATE TABLE IF NOT EXISTS intruder_runs (
		id TEXT PRIMARY KEY,
		request_id TEXT NOT NULL REFERENCES requests(id),
		attack_type TEXT NOT NULL DEFAULT 'sniper',
		positions TEXT,
		status TEXT DEFAULT 'running',
		total INTEGER DEFAULT 0,
		completed INTEGER DEFAULT 0,
		found INTEGER DEFAULT 0,
		error TEXT DEFAULT '',
		started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		completed_at DATETIME
	);

	CREATE TABLE IF NOT EXISTS intruder_results (
		id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL REFERENCES intruder_runs(id),
		payload TEXT,
		method TEXT,
		url TEXT,
		request_headers TEXT,
		request_body BLOB,
		response_status INTEGER,
		response_length INTEGER DEFAULT 0,
		duration_ms INTEGER,
		error TEXT DEFAULT ''
	);

	CREATE INDEX IF NOT EXISTS idx_intruder_results_run ON intruder_results(run_id);

	CREATE TABLE IF NOT EXISTS websocket_frames (
		id TEXT PRIMARY KEY,
		request_id TEXT NOT NULL REFERENCES requests(id),
		direction TEXT CHECK(direction IN ('sent','received')),
		opcode INTEGER,
		payload BLOB,
		masked BOOLEAN DEFAULT 0,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		is_intercepted BOOLEAN DEFAULT 0,
		intercept_action TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_ws_frames_request ON websocket_frames(request_id);

	CREATE TABLE IF NOT EXISTS macros (
		id TEXT PRIMARY KEY,
		name TEXT UNIQUE,
		steps TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS search_replace_rules (
		id TEXT PRIMARY KEY,
		scope TEXT CHECK(scope IN ('request','response','both')),
		match_type TEXT CHECK(match_type IN ('header','body','path')),
		match_name TEXT DEFAULT '',
		match_pattern TEXT NOT NULL,
		replace_with TEXT NOT NULL DEFAULT '',
		host_pattern TEXT DEFAULT '',
		enabled BOOLEAN DEFAULT 1,
		hits INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS scope_rules (
		id TEXT PRIMARY KEY,
		rule_type TEXT NOT NULL CHECK(rule_type IN ('include', 'exclude')),
		host_pattern TEXT NOT NULL,
		path_pattern TEXT DEFAULT '',
		reason TEXT DEFAULT '',
		hits INTEGER DEFAULT 0,
		enabled BOOLEAN DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	`

	_, err := s.db.Exec(schema)
	return err
}

// SaveRequest guarda un request/response
func (s *ProxyStorage) SaveRequest(rr *RequestResponse) error {
	if rr == nil {
		return fmt.Errorf("request response is nil")
	}
	reqHeaders, err := json.Marshal(rr.RequestHeaders)
	if err != nil {
		return fmt.Errorf("marshal request headers: %w", err)
	}
	respHeaders, err := json.Marshal(rr.ResponseHeaders)
	if err != nil {
		return fmt.Errorf("marshal response headers: %w", err)
	}
	tags, err := json.Marshal(rr.Tags)
	if err != nil {
		return fmt.Errorf("marshal request tags: %w", err)
	}

	_, err = s.db.Exec(`
		INSERT OR REPLACE INTO requests 
		(id, timestamp, method, url, host, path, query, request_headers, request_body,
		 response_status, response_headers, response_body, duration_ms, is_intercepted, intercept_action, tags)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rr.ID, rr.Timestamp, rr.Method, rr.URL, rr.Host, rr.Path, rr.Query,
		reqHeaders, rr.RequestBody, rr.ResponseStatus, respHeaders, rr.ResponseBody,
		rr.Duration.Milliseconds(), rr.IsIntercepted, rr.InterceptAction, tags,
	)

	return err
}

// GetRequest obtiene un request por ID
func (s *ProxyStorage) GetRequest(id string) (*RequestResponse, error) {
	var rr RequestResponse
	var reqHeaders, respHeaders, tags string
	var durationMillis int64

	err := s.db.QueryRow(`
		SELECT id, timestamp, method, url, host, path, query, request_headers, request_body,
		       response_status, response_headers, response_body, duration_ms, is_intercepted, intercept_action, tags
		FROM requests WHERE id = ?`, id).Scan(
		&rr.ID, &rr.Timestamp, &rr.Method, &rr.URL, &rr.Host, &rr.Path, &rr.Query,
		&reqHeaders, &rr.RequestBody, &rr.ResponseStatus, &respHeaders, &rr.ResponseBody,
		&durationMillis, &rr.IsIntercepted, &rr.InterceptAction, &tags,
	)

	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal([]byte(reqHeaders), &rr.RequestHeaders); err != nil {
		return nil, fmt.Errorf("unmarshal request headers: %w", err)
	}
	if err := json.Unmarshal([]byte(respHeaders), &rr.ResponseHeaders); err != nil {
		return nil, fmt.Errorf("unmarshal response headers: %w", err)
	}
	if err := json.Unmarshal([]byte(tags), &rr.Tags); err != nil {
		return nil, fmt.Errorf("unmarshal request tags: %w", err)
	}
	rr.Duration = time.Duration(durationMillis) * time.Millisecond

	return &rr, nil
}

// SearchRequests busca requests con filtros
func (s *ProxyStorage) SearchRequests(filters RequestFilters) ([]*RequestResponse, error) {
	query := `SELECT id, timestamp, method, url, host, path, response_status, duration_ms, is_intercepted 
	          FROM requests WHERE 1=1`
	args := []interface{}{}

	if filters.Host != "" {
		query += " AND host LIKE ?"
		args = append(args, "%"+filters.Host+"%")
	}
	if filters.Path != "" {
		query += " AND path LIKE ?"
		args = append(args, "%"+filters.Path+"%")
	}
	if filters.Method != "" {
		query += " AND method = ?"
		args = append(args, filters.Method)
	}
	if filters.StatusCode > 0 {
		query += " AND response_status = ?"
		args = append(args, filters.StatusCode)
	}
	if filters.ContainsBody != nil && *filters.ContainsBody {
		query += " AND LENGTH(request_body) > 0"
	}
	if filters.InterceptedOnly {
		query += " AND is_intercepted = 1"
	}
	if filters.Since != nil {
		query += " AND timestamp > ?"
		args = append(args, *filters.Since)
	}

	query += " ORDER BY timestamp DESC"

	if filters.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filters.Limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*RequestResponse
	for rows.Next() {
		var rr RequestResponse
		var durationMillis int64
		err := rows.Scan(&rr.ID, &rr.Timestamp, &rr.Method, &rr.URL, &rr.Host, &rr.Path,
			&rr.ResponseStatus, &durationMillis, &rr.IsIntercepted)
		if err != nil {
			return nil, err
		}
		rr.Duration = time.Duration(durationMillis) * time.Millisecond
		results = append(results, &rr)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// GetInterceptedRequests obtiene requests actualmente interceptados
func (s *ProxyStorage) GetInterceptedRequests() ([]*RequestResponse, error) {
	return s.SearchRequests(RequestFilters{
		InterceptedOnly: true,
		Limit:           100,
	})
}

// DeleteOldRequests elimina requests antiguos
func (s *ProxyStorage) DeleteOldRequests(olderThan time.Duration) error {
	cutoff := time.Now().Add(-olderThan)
	_, err := s.db.Exec("DELETE FROM requests WHERE timestamp < ?", cutoff)
	return err
}

// SaveFinding guarda un hallazgo de seguridad
func (s *ProxyStorage) SaveFinding(finding *SecurityFinding) error {
	if finding == nil {
		return fmt.Errorf("finding is nil")
	}
	evidence, err := json.Marshal(finding.Evidence)
	if err != nil {
		return fmt.Errorf("marshal evidence: %w", err)
	}

	_, err = s.db.Exec(`
		INSERT INTO findings (id, request_id, finding_type, severity, description, evidence, cwe)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		finding.ID, finding.RequestID, finding.Type, finding.Severity,
		finding.Description, evidence, finding.CWE,
	)

	return err
}

// GetFindings obtiene hallazgos filtrados
func (s *ProxyStorage) GetFindings(filters FindingFilters) ([]*SecurityFinding, error) {
	query := `SELECT id, request_id, finding_type, severity, description, evidence, cwe, created_at 
	          FROM findings WHERE 1=1`
	args := []interface{}{}

	if filters.Type != "" {
		query += " AND finding_type = ?"
		args = append(args, filters.Type)
	}
	if filters.Severity != "" {
		query += " AND severity = ?"
		args = append(args, filters.Severity)
	}
	if filters.MinSeverity != "" {
		query += " AND " + severityClause(filters.MinSeverity)
	}

	query += " ORDER BY created_at DESC"

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*SecurityFinding
	for rows.Next() {
		var f SecurityFinding
		var evidence string
		err := rows.Scan(&f.ID, &f.RequestID, &f.Type, &f.Severity, &f.Description, &evidence, &f.CWE, &f.CreatedAt)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(evidence), &f.Evidence); err != nil {
			return nil, err
		}
		results = append(results, &f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// GetStats retorna estadísticas del tráfico
func (s *ProxyStorage) GetStats() (*ProxyStats, error) {
	stats := &ProxyStats{}

	// Total requests
	err := s.db.QueryRow("SELECT COUNT(*) FROM requests").Scan(&stats.TotalRequests)
	if err != nil {
		return nil, err
	}

	// Intercepted requests
	err = s.db.QueryRow("SELECT COUNT(*) FROM requests WHERE is_intercepted = 1").Scan(&stats.InterceptedRequests)
	if err != nil {
		return nil, err
	}

	// Unique hosts
	err = s.db.QueryRow("SELECT COUNT(DISTINCT host) FROM requests").Scan(&stats.UniqueHosts)
	if err != nil {
		return nil, err
	}

	// Total findings
	err = s.db.QueryRow("SELECT COUNT(*) FROM findings").Scan(&stats.TotalFindings)
	if err != nil {
		return nil, err
	}

	// Findings by severity
	rows, err := s.db.Query("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats.FindingsBySeverity = make(map[string]int)
	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, err
		}
		stats.FindingsBySeverity[severity] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return stats, nil
}

// PollRequests returns requests with rowid > cursor, ordered ascending.
func (s *ProxyStorage) PollRequests(cursorID int64, limit int) ([]*RequestResponse, int64, error) {
	query := `SELECT rowid, id, timestamp, method, url, host, path, response_status, duration_ms, is_intercepted
	          FROM requests WHERE rowid > ? ORDER BY rowid ASC LIMIT ?`

	rows, err := s.db.Query(query, cursorID, limit)
	if err != nil {
		return nil, cursorID, err
	}
	defer rows.Close()

	var results []*RequestResponse
	lastRowID := cursorID
	for rows.Next() {
		var rr RequestResponse
		var rowID int64
		var durationMillis int64
		err := rows.Scan(&rowID, &rr.ID, &rr.Timestamp, &rr.Method, &rr.URL, &rr.Host, &rr.Path,
			&rr.ResponseStatus, &durationMillis, &rr.IsIntercepted)
		if err != nil {
			return nil, cursorID, err
		}
		rr.Duration = time.Duration(durationMillis) * time.Millisecond
		results = append(results, &rr)
		if rowID > lastRowID {
			lastRowID = rowID
		}
	}
	if err := rows.Err(); err != nil {
		return nil, cursorID, err
	}

	return results, lastRowID, nil
}

// === Replay Storage ===

// SaveReplay guarda un resultado de replay
func (s *ProxyStorage) SaveReplay(rr *ReplayResult) error {
	if rr == nil {
		return fmt.Errorf("replay result is nil")
	}
	reqHeaders, err := json.Marshal(rr.RequestHeaders)
	if err != nil {
		return fmt.Errorf("marshal request headers: %w", err)
	}
	respHeaders, err := json.Marshal(rr.ResponseHeaders)
	if err != nil {
		return fmt.Errorf("marshal response headers: %w", err)
	}

	_, err = s.db.Exec(`
		INSERT INTO replays
		(id, original_request_id, timestamp, method, url, request_headers, request_body,
		 response_status, response_headers, response_body, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rr.ID, rr.OriginalRequestID, rr.Timestamp, rr.Method, rr.URL,
		reqHeaders, rr.RequestBody, rr.ResponseStatus, respHeaders, rr.ResponseBody,
		rr.Duration.Milliseconds(),
	)

	return err
}

// GetReplay obtiene un replay por ID
func (s *ProxyStorage) GetReplay(id string) (*ReplayResult, error) {
	var rr ReplayResult
	var reqHeaders, respHeaders string
	var durationMillis int64

	err := s.db.QueryRow(`
		SELECT id, original_request_id, timestamp, method, url, request_headers, request_body,
		       response_status, response_headers, response_body, duration_ms
		FROM replays WHERE id = ?`, id).Scan(
		&rr.ID, &rr.OriginalRequestID, &rr.Timestamp, &rr.Method, &rr.URL,
		&reqHeaders, &rr.RequestBody, &rr.ResponseStatus, &respHeaders, &rr.ResponseBody,
		&durationMillis,
	)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal([]byte(reqHeaders), &rr.RequestHeaders); err != nil {
		return nil, fmt.Errorf("unmarshal request headers: %w", err)
	}
	if err := json.Unmarshal([]byte(respHeaders), &rr.ResponseHeaders); err != nil {
		return nil, fmt.Errorf("unmarshal response headers: %w", err)
	}
	rr.Duration = time.Duration(durationMillis) * time.Millisecond

	return &rr, nil
}

// ListReplays lista replays, opcionalmente filtrados por request original
func (s *ProxyStorage) ListReplays(originalRequestID string, limit int) ([]*ReplayResult, error) {
	query := `SELECT id, original_request_id, timestamp, method, url, response_status, duration_ms
	          FROM replays WHERE 1=1`
	args := []interface{}{}

	if originalRequestID != "" {
		query += " AND original_request_id = ?"
		args = append(args, originalRequestID)
	}

	query += " ORDER BY timestamp DESC"

	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*ReplayResult
	for rows.Next() {
		var rr ReplayResult
		var durationMillis int64
		err := rows.Scan(&rr.ID, &rr.OriginalRequestID, &rr.Timestamp, &rr.Method, &rr.URL,
			&rr.ResponseStatus, &durationMillis)
		if err != nil {
			return nil, err
		}
		rr.Duration = time.Duration(durationMillis) * time.Millisecond
		results = append(results, &rr)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// DeleteReplay elimina un replay por ID
func (s *ProxyStorage) DeleteReplay(id string) error {
	_, err := s.db.Exec("DELETE FROM replays WHERE id = ?", id)
	return err
}

// === Intruder Storage ===

// SaveIntruderRun guarda un run de intruder
func (s *ProxyStorage) SaveIntruderRun(run *IntruderRun) error {
	if run == nil {
		return fmt.Errorf("intruder run is nil")
	}
	positions, err := json.Marshal(run.Positions)
	if err != nil {
		return fmt.Errorf("marshal positions: %w", err)
	}
	_, err = s.db.Exec(`
		INSERT INTO intruder_runs (id, request_id, attack_type, positions, status, total, completed, found, error, started_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.ID, run.RequestID, run.AttackType, positions, run.Status, run.Total,
		run.Completed, run.Found, run.Error, run.StartedAt,
	)
	return err
}

// UpdateIntruderRunStatus actualiza el estado de un run
func (s *ProxyStorage) UpdateIntruderRunStatus(runID, status string) error {
	_, err := s.db.Exec("UPDATE intruder_runs SET status = ?, completed_at = CURRENT_TIMESTAMP WHERE id = ?",
		status, runID)
	return err
}

// GetIntruderRun obtiene un run por ID
func (s *ProxyStorage) GetIntruderRun(runID string) (*IntruderRun, error) {
	var run IntruderRun
	var positions string
	var completedAt *time.Time

	err := s.db.QueryRow(`
		SELECT id, request_id, attack_type, positions, status, total, completed, found, error, started_at, completed_at
		FROM intruder_runs WHERE id = ?`, runID).Scan(
		&run.ID, &run.RequestID, &run.AttackType, &positions, &run.Status,
		&run.Total, &run.Completed, &run.Found, &run.Error, &run.StartedAt, &completedAt,
	)
	if err != nil {
		return nil, err
	}

	if completedAt != nil {
		run.CompletedAt = completedAt
	}
	if err := json.Unmarshal([]byte(positions), &run.Positions); err != nil {
		return nil, fmt.Errorf("unmarshal positions: %w", err)
	}

	return &run, nil
}

// SaveIntruderResult guarda un resultado de intruder
func (s *ProxyStorage) SaveIntruderResult(result *IntruderResult) error {
	if result == nil {
		return fmt.Errorf("intruder result is nil")
	}
	reqHeaders, err := json.Marshal(result.RequestHeaders)
	if err != nil {
		return fmt.Errorf("marshal request headers: %w", err)
	}
	_, err = s.db.Exec(`
		INSERT INTO intruder_results (id, run_id, payload, method, url, request_headers, request_body,
			response_status, response_length, duration_ms, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		result.ID, result.RunID, result.Payload, result.Method, result.URL, reqHeaders,
		result.RequestBody, result.ResponseStatus, result.ResponseLength,
		result.Duration.Milliseconds(), result.Error,
	)
	return err
}

// GetIntruderResults obtiene resultados de un run, opcionalmente filtrados por status code
func (s *ProxyStorage) GetIntruderResults(runID string, filterStatus int) ([]*IntruderResult, error) {
	query := `SELECT id, run_id, payload, method, url, response_status, response_length, duration_ms, error
	          FROM intruder_results WHERE run_id = ?`
	args := []interface{}{runID}

	if filterStatus > 0 {
		query += " AND response_status = ?"
		args = append(args, filterStatus)
	}

	query += " ORDER BY response_status ASC, duration_ms ASC"

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*IntruderResult
	for rows.Next() {
		var r IntruderResult
		var durationMillis int64
		err := rows.Scan(&r.ID, &r.RunID, &r.Payload, &r.Method, &r.URL,
			&r.ResponseStatus, &r.ResponseLength, &durationMillis, &r.Error)
		if err != nil {
			return nil, err
		}
		r.Duration = time.Duration(durationMillis) * time.Millisecond
		results = append(results, &r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// === WebSocket Frame Storage ===

// SaveWebSocketFrame guarda un frame WebSocket
func (s *ProxyStorage) SaveWebSocketFrame(frame *WSFrame) error {
	if frame == nil {
		return fmt.Errorf("websocket frame is nil")
	}
	_, err := s.db.Exec(`
		INSERT INTO websocket_frames (id, request_id, direction, opcode, payload, masked, timestamp, is_intercepted, intercept_action)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		frame.ID, frame.RequestID, frame.Direction, frame.Opcode, frame.Payload,
		frame.Masked, frame.Timestamp, frame.IsIntercepted, frame.InterceptAction,
	)
	return err
}

// GetWebSocketFrames obtiene frames WebSocket, opcionalmente filtrados por request
func (s *ProxyStorage) GetWebSocketFrames(requestID string, limit int) ([]*WSFrame, error) {
	query := `SELECT id, request_id, direction, opcode, payload, masked, timestamp, is_intercepted, intercept_action
	          FROM websocket_frames WHERE 1=1`
	args := []interface{}{}

	if requestID != "" {
		query += " AND request_id = ?"
		args = append(args, requestID)
	}

	query += " ORDER BY timestamp ASC"

	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*WSFrame
	for rows.Next() {
		var f WSFrame
		err := rows.Scan(&f.ID, &f.RequestID, &f.Direction, &f.Opcode, &f.Payload,
			&f.Masked, &f.Timestamp, &f.IsIntercepted, &f.InterceptAction)
		if err != nil {
			return nil, err
		}
		results = append(results, &f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// === Macro Storage ===

// SaveMacro guarda un macro
func (s *ProxyStorage) SaveMacro(macro *Macro) error {
	if macro == nil {
		return fmt.Errorf("macro is nil")
	}
	steps, err := json.Marshal(macro.Steps)
	if err != nil {
		return fmt.Errorf("marshal steps: %w", err)
	}
	_, err = s.db.Exec("INSERT INTO macros (id, name, steps, created_at) VALUES (?, ?, ?, ?)",
		macro.ID, macro.Name, steps, macro.CreatedAt)
	return err
}

// GetMacro obtiene un macro por nombre o ID
func (s *ProxyStorage) GetMacro(nameOrID string) (*Macro, error) {
	var macro Macro
	var steps string
	err := s.db.QueryRow(`
		SELECT id, name, steps, created_at FROM macros WHERE id = ? OR name = ? LIMIT 1`,
		nameOrID, nameOrID).Scan(&macro.ID, &macro.Name, &steps, &macro.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(steps), &macro.Steps); err != nil {
		return nil, fmt.Errorf("unmarshal steps: %w", err)
	}
	return &macro, nil
}

// ListMacros lista todos los macros
func (s *ProxyStorage) ListMacros() ([]*Macro, error) {
	rows, err := s.db.Query("SELECT id, name, steps, created_at FROM macros ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*Macro
	for rows.Next() {
		var m Macro
		var steps string
		if err := rows.Scan(&m.ID, &m.Name, &steps, &m.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(steps), &m.Steps); err != nil {
			return nil, fmt.Errorf("unmarshal steps: %w", err)
		}
		results = append(results, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return results, nil
}

// === Search/Replace Rule Storage ===

// SaveSearchReplaceRule guarda una regla de search/replace
func (s *ProxyStorage) SaveSearchReplaceRule(rule *SearchReplaceRule) error {
	if rule == nil {
		return fmt.Errorf("search replace rule is nil")
	}
	_, err := s.db.Exec(`
		INSERT INTO search_replace_rules (id, scope, match_type, match_name, match_pattern, replace_with, host_pattern, enabled, hits, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID, rule.Scope, rule.MatchType, rule.MatchName, rule.MatchPattern,
		rule.ReplaceWith, rule.HostPattern, rule.Enabled, rule.Hits, rule.CreatedAt,
	)
	return err
}

// ListSearchReplaceRules lista todas las reglas de search/replace
func (s *ProxyStorage) ListSearchReplaceRules() ([]*SearchReplaceRule, error) {
	rows, err := s.db.Query(`
		SELECT id, scope, match_type, match_name, match_pattern, replace_with, host_pattern, enabled, hits, created_at
		FROM search_replace_rules ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*SearchReplaceRule
	for rows.Next() {
		var r SearchReplaceRule
		err := rows.Scan(&r.ID, &r.Scope, &r.MatchType, &r.MatchName, &r.MatchPattern,
			&r.ReplaceWith, &r.HostPattern, &r.Enabled, &r.Hits, &r.CreatedAt)
		if err != nil {
			return nil, err
		}
		results = append(results, &r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// DeleteSearchReplaceRule elimina una regla de search/replace
func (s *ProxyStorage) DeleteSearchReplaceRule(id string) error {
	_, err := s.db.Exec("DELETE FROM search_replace_rules WHERE id = ?", id)
	return err
}

// UpdateSearchReplaceRuleEnabled actualiza el estado enabled de una regla
func (s *ProxyStorage) UpdateSearchReplaceRuleEnabled(id string, enabled bool) error {
	_, err := s.db.Exec("UPDATE search_replace_rules SET enabled = ? WHERE id = ?", enabled, id)
	return err
}

// === Scope Rule Storage ===

// SaveScopeRule guarda una regla de scope
func (s *ProxyStorage) SaveScopeRule(rule *ScopeRule) error {
	if rule == nil {
		return fmt.Errorf("scope rule is nil")
	}
	_, err := s.db.Exec(`
		INSERT INTO scope_rules (id, rule_type, host_pattern, path_pattern, reason, hits, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID, rule.RuleType, rule.HostPattern, rule.PathPattern, rule.Reason,
		rule.Hits, rule.Enabled, rule.CreatedAt,
	)
	return err
}

// ListScopeRules lista todas las reglas de scope
func (s *ProxyStorage) ListScopeRules() ([]*ScopeRule, error) {
	rows, err := s.db.Query(`
		SELECT id, rule_type, host_pattern, path_pattern, reason, hits, enabled, created_at
		FROM scope_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*ScopeRule
	for rows.Next() {
		var rule ScopeRule
		err := rows.Scan(&rule.ID, &rule.RuleType, &rule.HostPattern, &rule.PathPattern,
			&rule.Reason, &rule.Hits, &rule.Enabled, &rule.CreatedAt)
		if err != nil {
			return nil, err
		}
		results = append(results, &rule)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

// DeleteScopeRule elimina una regla de scope por ID
func (s *ProxyStorage) DeleteScopeRule(id string) error {
	_, err := s.db.Exec("DELETE FROM scope_rules WHERE id = ?", id)
	return err
}

// Close cierra la conexión a la base de datos
func (s *ProxyStorage) Close() error {
	return s.db.Close()
}

func severityClause(minSeverity string) string {
	levels := []string{"info", "low", "medium", "high", "critical"}
	min := normalizeSeverity(minSeverity)
	if min == "" {
		return "1=1"
	}
	start := 0
	for i, level := range levels {
		if level == min {
			start = i
			break
		}
	}
	quoted := make([]string, 0, len(levels)-start)
	for _, level := range levels[start:] {
		quoted = append(quoted, fmt.Sprintf("'%s'", level))
	}
	return fmt.Sprintf("LOWER(severity) IN (%s)", strings.Join(quoted, ", "))
}

func normalizeSeverity(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	switch value {
	case "info", "informational":
		return "info"
	case "low", "medium", "high", "critical":
		return value
	default:
		return ""
	}
}

// RequestFilters define filtros para búsqueda
type RequestFilters struct {
	Host            string
	Path            string
	Method          string
	StatusCode      int
	ContainsBody    *bool
	InterceptedOnly bool
	Since           *time.Time
	Limit           int
}

// SecurityFinding representa un hallazgo de seguridad
type SecurityFinding struct {
	ID          string                 `json:"id"`
	RequestID   string                 `json:"request_id"`
	Type        string                 `json:"type"`
	Severity    string                 `json:"severity"`
	Description string                 `json:"description"`
	Evidence    map[string]interface{} `json:"evidence"`
	CWE         string                 `json:"cwe"`
	CreatedAt   time.Time              `json:"created_at"`
}

// FindingFilters define filtros para hallazgos
type FindingFilters struct {
	Type        string
	Severity    string
	MinSeverity string
}

// ProxyStats contiene estadísticas del proxy
type ProxyStats struct {
	TotalRequests       int            `json:"total_requests"`
	InterceptedRequests int            `json:"intercepted_requests"`
	UniqueHosts         int            `json:"unique_hosts"`
	TotalFindings       int            `json:"total_findings"`
	FindingsBySeverity  map[string]int `json:"findings_by_severity"`
}
