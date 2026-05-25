package main

import (
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type ScopeRuleType string

const (
	ScopeRuleInclude ScopeRuleType = "include"
	ScopeRuleExclude ScopeRuleType = "exclude"
)

type ScopeRule struct {
	ID          string        `json:"id"`
	RuleType    ScopeRuleType `json:"rule_type"`
	HostPattern string        `json:"host_pattern"`
	PathPattern string        `json:"path_pattern"`
	Reason      string        `json:"reason"`
	Hits        int           `json:"hits"`
	Enabled     bool          `json:"enabled"`
	CreatedAt   time.Time     `json:"created_at"`
}

type ScopeEngine struct {
	mu    sync.RWMutex
	rules []*ScopeRule
	proxy *ProxyServer
}

func NewScopeEngine(proxy *ProxyServer) *ScopeEngine {
	return &ScopeEngine{
		proxy: proxy,
	}
}

// LoadRules loads all enabled scope rules from storage.
func (s *ScopeEngine) LoadRules() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rules, err := s.proxy.storage.ListScopeRules()
	if err != nil {
		return err
	}

	// Only keep enabled rules in memory
	s.rules = nil
	for _, rule := range rules {
		if rule.Enabled {
			s.rules = append(s.rules, rule)
		}
	}
	return nil
}

// AddRule adds a new scope rule and persists it.
func (s *ScopeEngine) AddRule(ruleType ScopeRuleType, hostPattern, pathPattern, reason string) (*ScopeRule, error) {
	rule := &ScopeRule{
		ID:          uuid.New().String(),
		RuleType:    ruleType,
		HostPattern: hostPattern,
		PathPattern: pathPattern,
		Reason:      reason,
		Enabled:     true,
		CreatedAt:   time.Now(),
	}

	if err := s.proxy.storage.SaveScopeRule(rule); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.rules = append(s.rules, rule)
	s.mu.Unlock()

	return rule, nil
}

// RemoveRule removes a scope rule by ID.
func (s *ScopeEngine) RemoveRule(id string) error {
	if err := s.proxy.storage.DeleteScopeRule(id); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, rule := range s.rules {
		if rule.ID == id {
			s.rules = append(s.rules[:i], s.rules[i+1:]...)
			break
		}
	}
	return nil
}

// IsInScope checks if a host+path is in scope.
// Rules are evaluated in order: excludes override includes.
// If no include rules match, the request is OUT of scope.
// If include rules match and no exclude rules match, it's IN scope.
func (s *ScopeEngine) IsInScope(host, path string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.rules) == 0 {
		return true // no scope = everything allowed
	}

	hasInclude := false
	for _, rule := range s.rules {
		if !rule.Enabled {
			continue
		}
		if !matchPattern(rule.HostPattern, host) {
			continue
		}
		if rule.PathPattern != "" && !matchPattern(rule.PathPattern, path) {
			continue
		}
		if rule.RuleType == ScopeRuleExclude {
			return false
		}
		if rule.RuleType == ScopeRuleInclude {
			hasInclude = true
		}
	}

	return hasInclude
}

// ListRules returns all rules (from in-memory cache).
func (s *ScopeEngine) ListRules() []*ScopeRule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]*ScopeRule, len(s.rules))
	copy(result, s.rules)
	return result
}

// Hit increments the hit counter for a matching rule.
func (s *ScopeEngine) Hit(host, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, rule := range s.rules {
		if !rule.Enabled {
			continue
		}
		if matchPattern(rule.HostPattern, host) {
			if rule.PathPattern == "" || matchPattern(rule.PathPattern, path) {
				rule.Hits++
			}
		}
	}
}

// matchPattern checks if a value matches a simple glob pattern.
// Supports: *, ?, and literal matching on lowercased strings.
func matchPattern(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}

	pattern = strings.ToLower(pattern)
	value = strings.ToLower(value)

	// Simple glob: * matches any sequence, ? matches single char
	// Convert glob to simple matching
	px := 0 // pattern index
	vx := 0 // value index
	nextPx := 0
	nextVx := 0

	for vx < len(value) || px < len(pattern) {
		if px < len(pattern) && (pattern[px] == value[vx] || pattern[px] == '?') {
			px++
			vx++
			continue
		}
		if px < len(pattern) && pattern[px] == '*' {
			nextPx = px
			nextVx = vx + 1
			px++
			continue
		}
		if nextVx > 0 && nextVx < len(value)+1 {
			px = nextPx
			vx = nextVx
			nextVx++
			continue
		}
		return false
	}

	// If pattern ends with *, allow trailing unmatched chars
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}

	return px >= len(pattern) && vx >= len(value)
}
