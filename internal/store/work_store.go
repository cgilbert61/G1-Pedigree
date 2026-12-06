package store

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/work"
)

// WorkRuleCitation is returned by ArtifactsByRule (§6).
type WorkRuleCitation struct {
	RecordID    string          `json:"record_id"`
	Artifact    work.ArtifactRef `json:"artifact"`
	Operation   work.Operation  `json:"operation"`
	Worker      work.Worker     `json:"worker"`
	RuleID      string          `json:"rule_id"`
	RuleVersion int             `json:"rule_version"`
	Effect      work.RuleEffect `json:"effect"`
	IssuedAt    time.Time       `json:"issued_at"`
}

type walV2PutRule struct {
	Envelope crypto.DSSEEnvelope `json:"envelope"`
	Rule     work.RuleRecord     `json:"rule"`
}

type walV2RuleStatus struct {
	Envelope   crypto.DSSEEnvelope       `json:"envelope"`
	Transition work.RuleStatusTransition `json:"transition"`
}

type walV2PutWork struct {
	Envelope crypto.DSSEEnvelope `json:"envelope"`
	Payload  work.WorkPayload    `json:"payload"`
}

func ruleVersionKey(ruleID string, version int) string {
	return fmt.Sprintf("%s:%d", ruleID, version)
}

func (s *WALStore) applyV2EntryLocked(entry walEntry) error {
	switch entry.Op {
	case "v2_put_rule":
		var d walV2PutRule
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		if s.rules[d.Rule.RuleID] == nil {
			s.rules[d.Rule.RuleID] = make(map[int]*work.StoredRule)
		}
		s.rules[d.Rule.RuleID][d.Rule.Version] = &work.StoredRule{
			Envelope:      d.Envelope,
			Rule:          d.Rule,
			RuleHash:      d.Rule.RuleHash(),
			CurrentStatus: d.Rule.Status,
		}
	case "v2_rule_status":
		var d walV2RuleStatus
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		tr := d.Transition
		env := d.Envelope
		key := ruleVersionKey(tr.RuleID, tr.Version)
		s.ruleTransitions[key] = append(s.ruleTransitions[key], tr)
		if vers, ok := s.rules[tr.RuleID]; ok {
			if sr, ok2 := vers[tr.Version]; ok2 {
				sr.CurrentStatus = tr.NewStatus
				trCopy := tr
				envCopy := env
				sr.LatestTransition = &trCopy
				sr.TransitionEnv = &envCopy
			}
		}
	case "v2_put_work":
		var d walV2PutWork
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		sw := &work.StoredWorkRecord{
			Envelope:     d.Envelope,
			Payload:      d.Payload,
			RegisteredAt: entry.Timestamp,
		}
		s.workRecords[d.Payload.RecordID] = sw
		fp := d.Payload.Artifact.Fingerprint
		s.workByArtifact[fp] = append(s.workByArtifact[fp], d.Payload.RecordID)
		for _, ar := range d.Payload.AuthorityRefs {
			s.workByRule[ar.RuleID] = append(s.workByRule[ar.RuleID], d.Payload.RecordID)
			rvk := ruleVersionKey(ar.RuleID, ar.RuleVersion)
			s.workByRuleVersion[rvk] = append(s.workByRuleVersion[rvk], d.Payload.RecordID)
		}
	default:
		return fmt.Errorf("unknown v2 wal op %q", entry.Op)
	}
	return nil
}

func (s *WALStore) PutRule(env crypto.DSSEEnvelope, r work.RuleRecord) (*work.StoredRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vers, ok := s.rules[r.RuleID]; ok {
		if _, exists := vers[r.Version]; exists {
			return nil, ErrAlreadyExists
		}
	}
	if err := s.appendWALocked("v2_put_rule", walV2PutRule{Envelope: env, Rule: r}); err != nil {
		return nil, err
	}
	return cloneStoredRule(s.rules[r.RuleID][r.Version]), nil
}

func (s *WALStore) ApplyRuleStatus(env crypto.DSSEEnvelope, tr work.RuleStatusTransition) (*work.StoredRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vers, ok := s.rules[tr.RuleID]
	if !ok {
		return nil, ErrNotFound
	}
	if _, ok2 := vers[tr.Version]; !ok2 {
		return nil, ErrNotFound
	}
	if err := s.appendWALocked("v2_rule_status", walV2RuleStatus{Envelope: env, Transition: tr}); err != nil {
		return nil, err
	}
	return cloneStoredRule(s.rules[tr.RuleID][tr.Version]), nil
}

func (s *WALStore) ResolveRule(ruleID string, version int) (*work.StoredRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vers, ok := s.rules[ruleID]
	if !ok {
		return nil, ErrNotFound
	}
	sr, ok2 := vers[version]
	if !ok2 {
		return nil, ErrNotFound
	}
	return cloneStoredRule(sr), nil
}

func (s *WALStore) LatestRuleVersion(ruleID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	maxV := 0
	for v := range s.rules[ruleID] {
		if v > maxV {
			maxV = v
		}
	}
	return maxV
}

func (s *WALStore) ListRules() []*work.StoredRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*work.StoredRule
	for _, vers := range s.rules {
		for _, sr := range vers {
			out = append(out, cloneStoredRule(sr))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rule.RuleID != out[j].Rule.RuleID {
			return out[i].Rule.RuleID < out[j].Rule.RuleID
		}
		return out[i].Rule.Version < out[j].Rule.Version
	})
	return out
}

// InForceRules returns all rule versions active for scope at timestamp `at` (§4.2).
func (s *WALStore) InForceRules(at time.Time, scope string) []*work.StoredRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	scopeNorm := strings.TrimSpace(strings.ToLower(scope))
	var out []*work.StoredRule

	for _, vers := range s.rules {
		for _, sr := range vers {
			// Must have been issued at or before `at`
			if sr.Rule.IssuedAt.After(at) {
				continue
			}
			// Must match scope (or wildcard "*") if scope is specified
			if scopeNorm != "" && !ruleMatchesScope(sr.Rule.Scope, scopeNorm) {
				continue
			}
			// Must not have expired at or before `at`
			if sr.Rule.Expiry != nil && !at.Before(*sr.Rule.Expiry) {
				continue
			}
			// Must not have been superseded or revoked at or before `at`
			key := ruleVersionKey(sr.Rule.RuleID, sr.Rule.Version)
			inactiveAtTime := false
			for _, tr := range s.ruleTransitions[key] {
				if (tr.NewStatus == "revoked" || tr.NewStatus == "superseded") && !tr.IssuedAt.After(at) {
					inactiveAtTime = true
					break
				}
			}
			if inactiveAtTime {
				continue
			}
			out = append(out, cloneStoredRule(sr))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rule.RuleID != out[j].Rule.RuleID {
			return out[i].Rule.RuleID < out[j].Rule.RuleID
		}
		return out[i].Rule.Version < out[j].Rule.Version
	})
	return out
}

func ruleMatchesScope(scopes []string, target string) bool {
	for _, sc := range scopes {
		s := strings.TrimSpace(strings.ToLower(sc))
		if s == "*" || s == target {
			return true
		}
	}
	return false
}

func (s *WALStore) PutWorkRecord(env crypto.DSSEEnvelope, payload work.WorkPayload) (*work.StoredWorkRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.workRecords[payload.RecordID]; exists {
		return nil, ErrAlreadyExists
	}
	if err := s.appendWALocked("v2_put_work", walV2PutWork{Envelope: env, Payload: payload}); err != nil {
		return nil, err
	}
	return cloneStoredWork(s.workRecords[payload.RecordID]), nil
}

func (s *WALStore) GetWorkRecord(recordID string) (*work.StoredWorkRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sw, ok := s.workRecords[recordID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneStoredWork(sw), nil
}

func (s *WALStore) ListWorkRecords() []*work.StoredWorkRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*work.StoredWorkRecord, 0, len(s.workRecords))
	for _, sw := range s.workRecords {
		out = append(out, cloneStoredWork(sw))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Payload.RecordID > out[j].Payload.RecordID
	})
	return out
}

// ArtifactsByRule returns every governed-work record citing ruleID (and optional version) with its effect (§6).
func (s *WALStore) ArtifactsByRule(ruleID string, version *int) []WorkRuleCitation {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var ids []string
	if version != nil {
		ids = s.workByRuleVersion[ruleVersionKey(ruleID, *version)]
	} else {
		ids = s.workByRule[ruleID]
	}

	out := make([]WorkRuleCitation, 0, len(ids))
	for _, rid := range ids {
		sw, ok := s.workRecords[rid]
		if !ok {
			continue
		}
		var matchedVer int
		for _, ar := range sw.Payload.AuthorityRefs {
			if ar.RuleID == ruleID {
				matchedVer = ar.RuleVersion
				break
			}
		}
		var matchedEff work.RuleEffect
		for _, ef := range sw.Payload.Effects {
			if ef.RuleID == ruleID {
				matchedEff = ef
				break
			}
		}
		out = append(out, WorkRuleCitation{
			RecordID:    sw.Payload.RecordID,
			Artifact:    sw.Payload.Artifact,
			Operation:   sw.Payload.Operation,
			Worker:      sw.Payload.Worker,
			RuleID:      ruleID,
			RuleVersion: matchedVer,
			Effect:      matchedEff,
			IssuedAt:    sw.Payload.IssuedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].IssuedAt.After(out[j].IssuedAt)
	})
	return out
}

// PapersFor returns all governed-work records for an artifact fingerprint (§6).
func (s *WALStore) PapersFor(fingerprint string) []*work.StoredWorkRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.workByArtifact[fingerprint]
	out := make([]*work.StoredWorkRecord, 0, len(ids))
	for _, rid := range ids {
		if sw, ok := s.workRecords[rid]; ok {
			out = append(out, cloneStoredWork(sw))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Payload.IssuedAt.After(out[j].Payload.IssuedAt)
	})
	return out
}

func (s *WALStore) GetLastWorkVerdict(recordID string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.lastWorkVerdict[recordID]
	return v, ok
}

func (s *WALStore) SetLastWorkVerdict(recordID, verdict string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastWorkVerdict[recordID] = verdict
}

func cloneStoredRule(sr *work.StoredRule) *work.StoredRule {
	if sr == nil {
		return nil
	}
	cp := *sr
	if sr.LatestTransition != nil {
		t := *sr.LatestTransition
		cp.LatestTransition = &t
	}
	if sr.TransitionEnv != nil {
		e := *sr.TransitionEnv
		cp.TransitionEnv = &e
	}
	return &cp
}

func cloneStoredWork(sw *work.StoredWorkRecord) *work.StoredWorkRecord {
	if sw == nil {
		return nil
	}
	cp := *sw
	return &cp
}
