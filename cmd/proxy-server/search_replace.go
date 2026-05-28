package main

import (
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/google/uuid"
)

type RuleScope string

const (
	RuleScopeRequest  RuleScope = "request"
	RuleScopeResponse RuleScope = "response"
	RuleScopeBoth     RuleScope = "both"
)

type RuleMatchType string

const (
	RuleMatchHeader RuleMatchType = "header"
	RuleMatchBody   RuleMatchType = "body"
	RuleMatchPath   RuleMatchType = "path"
)

type SearchReplaceRule struct {
	ID           string        `json:"id"`
	Scope        RuleScope     `json:"scope"`
	MatchType    RuleMatchType `json:"match_type"`
	MatchName    string        `json:"match_name"`    // header name if MatchType=header
	MatchPattern string        `json:"match_pattern"` // regex pattern to match
	ReplaceWith  string        `json:"replace_with"`
	HostPattern  string        `json:"host_pattern"` // optional host filter (glob)
	Enabled      bool          `json:"enabled"`
	Hits         int           `json:"hits"`
	CreatedAt    time.Time     `json:"created_at"`
}

type SearchReplaceEngine struct {
	mu    sync.RWMutex
	rules []*SearchReplaceRule
	proxy *ProxyServer
}

func NewSearchReplaceEngine(proxy *ProxyServer) *SearchReplaceEngine {
	return &SearchReplaceEngine{proxy: proxy}
}

// AddRule adds a new search/replace rule.
func (e *SearchReplaceEngine) AddRule(scope RuleScope, matchType RuleMatchType, matchName, matchPattern, replaceWith, hostPattern string) (*SearchReplaceRule, error) {
	if matchPattern == "" {
		return nil, fmt.Errorf("match_pattern is required")
	}
	if _, err := regexp.Compile(matchPattern); err != nil {
		return nil, fmt.Errorf("invalid regex pattern: %w", err)
	}

	rule := &SearchReplaceRule{
		ID:           uuid.New().String(),
		Scope:        scope,
		MatchType:    matchType,
		MatchName:    matchName,
		MatchPattern: matchPattern,
		ReplaceWith:  replaceWith,
		HostPattern:  hostPattern,
		Enabled:      true,
		CreatedAt:    time.Now(),
	}

	if err := e.proxy.storage.SaveSearchReplaceRule(rule); err != nil {
		return nil, err
	}

	e.mu.Lock()
	e.rules = append(e.rules, rule)
	e.mu.Unlock()

	return rule, nil
}

// RemoveRule removes a rule by ID.
func (e *SearchReplaceEngine) RemoveRule(id string) error {
	if err := e.proxy.storage.DeleteSearchReplaceRule(id); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, r := range e.rules {
		if r.ID == id {
			e.rules = append(e.rules[:i], e.rules[i+1:]...)
			break
		}
	}
	return nil
}

// ToggleRule enables or disables a rule.
func (e *SearchReplaceEngine) ToggleRule(id string, enabled bool) (*SearchReplaceRule, error) {
	if err := e.proxy.storage.UpdateSearchReplaceRuleEnabled(id, enabled); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.rules {
		if r.ID == id {
			r.Enabled = enabled
			return r, nil
		}
	}
	return nil, fmt.Errorf("rule not found: %s", id)
}

// ListRules returns all rules.
func (e *SearchReplaceEngine) ListRules() []*SearchReplaceRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	result := make([]*SearchReplaceRule, len(e.rules))
	copy(result, e.rules)
	return result
}

// LoadRules loads all rules from storage into memory.
func (e *SearchReplaceEngine) LoadRules() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	rules, err := e.proxy.storage.ListSearchReplaceRules()
	if err != nil {
		return err
	}
	e.rules = rules
	return nil
}

// ApplyRequest applies matching rules to a request (headers, body, path).
// Returns modified headers, body, and path.
func (e *SearchReplaceEngine) ApplyRequest(headers map[string]string, body []byte, host, path string) (map[string]string, []byte, string) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	outHeaders := make(map[string]string)
	for k, v := range headers {
		outHeaders[k] = v
	}
	outBody := make([]byte, len(body))
	copy(outBody, body)
	outPath := path

	for _, rule := range e.rules {
		if !rule.Enabled || rule.Scope == RuleScopeResponse {
			continue
		}
		if rule.HostPattern != "" && !matchPattern(rule.HostPattern, host) {
			continue
		}

		re := regexp.MustCompile(rule.MatchPattern)

		switch rule.MatchType {
		case RuleMatchHeader:
			if rule.MatchName != "" {
				if val, ok := outHeaders[rule.MatchName]; ok {
					replaced := re.ReplaceAllString(val, rule.ReplaceWith)
					if replaced != val {
						outHeaders[rule.MatchName] = replaced
						rule.Hits++
					}
				}
			}
		case RuleMatchBody:
			bodyStr := string(outBody)
			replaced := re.ReplaceAllString(bodyStr, rule.ReplaceWith)
			if replaced != bodyStr {
				outBody = []byte(replaced)
				rule.Hits++
			}
		case RuleMatchPath:
			replaced := re.ReplaceAllString(outPath, rule.ReplaceWith)
			if replaced != outPath {
				outPath = replaced
				rule.Hits++
			}
		}
	}

	return outHeaders, outBody, outPath
}

// ApplyResponse applies matching rules to a response body.
func (e *SearchReplaceEngine) ApplyResponse(headers map[string]string, body []byte, host string) (map[string]string, []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	outHeaders := make(map[string]string)
	for k, v := range headers {
		outHeaders[k] = v
	}
	outBody := make([]byte, len(body))
	copy(outBody, body)

	for _, rule := range e.rules {
		if !rule.Enabled || rule.Scope == RuleScopeRequest {
			continue
		}
		if rule.HostPattern != "" && !matchPattern(rule.HostPattern, host) {
			continue
		}

		re := regexp.MustCompile(rule.MatchPattern)

		switch rule.MatchType {
		case RuleMatchHeader:
			if rule.MatchName != "" {
				if val, ok := outHeaders[rule.MatchName]; ok {
					replaced := re.ReplaceAllString(val, rule.ReplaceWith)
					if replaced != val {
						outHeaders[rule.MatchName] = replaced
						rule.Hits++
					}
				}
			}
		case RuleMatchBody:
			bodyStr := string(outBody)
			replaced := re.ReplaceAllString(bodyStr, rule.ReplaceWith)
			if replaced != bodyStr {
				outBody = []byte(replaced)
				rule.Hits++
			}
		}
	}

	return outHeaders, outBody
}
