package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/verifier"
	"github.com/g1163rt/g1-pedigree/pkg/work"
)

const DefaultSnapshotFreshnessSeconds = 5

func (s *Server) registerWorkRoutes() {
	// Rule Registry (§4)
	s.mux.HandleFunc("POST /v2/rules", s.requireRoles([]string{"admin", "operator"}, s.handleIssueRule))
	s.mux.HandleFunc("POST /v2/rules/{rule_id}/supersede", s.requireRoles([]string{"admin", "operator"}, s.handleSupersedeRule))
	s.mux.HandleFunc("POST /v2/rules/{rule_id}/{version}/revoke", s.requireRoles([]string{"admin", "operator"}, s.handleRevokeRule))
	s.mux.HandleFunc("GET /v2/rules", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleListRules))
	s.mux.HandleFunc("GET /v2/rules/in-force", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleInForceRules))
	s.mux.HandleFunc("GET /v2/rules/{rule_id}/{version}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleResolveRule))

	// Governed-Work Signing, Registration & Verification (§3, §5, §7)
	s.mux.HandleFunc("POST /v2/work/sign", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleSignWork))
	s.mux.HandleFunc("POST /v2/work", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleRegisterWork))
	s.mux.HandleFunc("POST /v2/work/verify", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleVerifyWork))
	s.mux.HandleFunc("GET /v2/work", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleListWork))

	// Reverse Index Queries (§6) & Request-Time Papers View (§8)
	s.mux.HandleFunc("GET /v2/index/artifacts-by-rule/{rule_id}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleArtifactsByRule))
	s.mux.HandleFunc("GET /v2/index/papers-for/{fingerprint}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handlePapersFor))
	s.mux.HandleFunc("GET /v2/papers/{fingerprint}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handlePapersView))
}

type IssueRuleRequest struct {
	RuleID         string           `json:"rule_id"`
	Statement      string           `json:"statement"`
	IssuedBy       work.HumanIssuer `json:"issued_by"`
	IssuedAt       *time.Time       `json:"issued_at,omitempty"`
	Scope          []string         `json:"scope"`
	Expiry         *time.Time       `json:"expiry,omitempty"`
	Classification string           `json:"classification,omitempty"`
	HandlingTerms  []string         `json:"handling_terms,omitempty"`
}

func (s *Server) handleIssueRule(w http.ResponseWriter, r *http.Request, p Principal) {
	var req IssueRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.store.LatestRuleVersion(req.RuleID) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("rule %q already exists; use supersede to issue a new version", req.RuleID)})
		return
	}
	issuedAt := time.Now().UTC()
	if req.IssuedAt != nil {
		issuedAt = req.IssuedAt.UTC()
	}
	rule := work.RuleRecord{
		RuleID:         strings.TrimSpace(req.RuleID),
		Version:        1,
		SigningProfile: crypto.SigningProfileDual,
		Statement:      req.Statement,
		IssuedBy:       req.IssuedBy,
		IssuedAt:       issuedAt,
		Scope:          req.Scope,
		Status:         "active",
		Expiry:         req.Expiry,
		Classification: strings.ToUpper(req.Classification),
		HandlingTerms:  record.UnionHandlingTerms(req.HandlingTerms),
	}
	if err := rule.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	raw, err := crypto.CanonicalJSON(rule)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	env, err := s.kr.SignDSSEDual(work.PayloadTypeRuleV2, raw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	sr, err := s.store.PutRule(env, rule)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_, _ = s.worm.Append("rule_issued", map[string]any{
		"rule_id":   rule.RuleID,
		"version":   rule.Version,
		"rule_hash": sr.RuleHash,
		"issued_by": rule.IssuedBy,
		"scope":     rule.Scope,
		"actor":     p.ID,
	})
	writeJSON(w, http.StatusCreated, sr)
}

type SupersedeRuleRequest struct {
	Statement      string           `json:"statement"`
	IssuedBy       work.HumanIssuer `json:"issued_by"`
	Scope          []string         `json:"scope,omitempty"`
	Expiry         *time.Time       `json:"expiry,omitempty"`
	Classification string           `json:"classification,omitempty"`
	HandlingTerms  []string         `json:"handling_terms,omitempty"`
	Reason         string           `json:"reason,omitempty"`
}

func (s *Server) handleSupersedeRule(w http.ResponseWriter, r *http.Request, p Principal) {
	ruleID := r.PathValue("rule_id")
	prevVer := s.store.LatestRuleVersion(ruleID)
	if prevVer == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("rule %q not found", ruleID)})
		return
	}
	prevRule, err := s.store.ResolveRule(ruleID, prevVer)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}

	var req SupersedeRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := req.IssuedBy.ValidateHuman(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	scope := req.Scope
	if len(scope) == 0 {
		scope = prevRule.Rule.Scope
	}
	classLevel := strings.ToUpper(req.Classification)
	if classLevel == "" {
		classLevel = prevRule.Rule.EffectiveClassification()
	}
	now := time.Now().UTC()
	newVer := prevVer + 1
	newRule := work.RuleRecord{
		RuleID:         ruleID,
		Version:        newVer,
		SigningProfile: crypto.SigningProfileDual,
		Statement:      req.Statement,
		IssuedBy:       req.IssuedBy,
		IssuedAt:       now,
		Scope:          scope,
		Supersedes:     &work.RuleVersionRef{RuleID: ruleID, Version: prevVer},
		Status:         "active",
		Expiry:         req.Expiry,
		Classification: classLevel,
		HandlingTerms:  record.UnionHandlingTerms(req.HandlingTerms),
	}
	if err := newRule.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	newRaw, err := crypto.CanonicalJSON(newRule)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	newEnv, err := s.kr.SignDSSEDual(work.PayloadTypeRuleV2, newRaw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	created, err := s.store.PutRule(newEnv, newRule)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("superseded by %s@v%d", ruleID, newVer)
	}
	tr := work.RuleStatusTransition{
		TransitionID:   crypto.UUIDv7(),
		RuleID:         ruleID,
		Version:        prevVer,
		SigningProfile: crypto.SigningProfileDual,
		NewStatus:      "superseded",
		SupersededBy:   &work.RuleVersionRef{RuleID: ruleID, Version: newVer},
		Reason:         reason,
		IssuedBy:       req.IssuedBy,
		IssuedAt:       now,
	}
	trRaw, _ := crypto.CanonicalJSON(tr)
	trEnv, err := s.kr.SignDSSEDual(work.PayloadTypeRuleStatusV2, trRaw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	prevUpdated, err := s.store.ApplyRuleStatus(trEnv, tr)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	_, _ = s.worm.Append("rule_superseded", map[string]any{
		"rule_id":       ruleID,
		"old_version":   prevVer,
		"new_version":   newVer,
		"transition_id": tr.TransitionID,
		"reason":        reason,
		"issued_by":     req.IssuedBy,
		"actor":         p.ID,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"new_rule":        created,
		"superseded_rule": prevUpdated,
		"transition":      tr,
	})
}

type RevokeRuleRequest struct {
	Reason   string           `json:"reason"`
	IssuedBy work.HumanIssuer `json:"issued_by"`
}

func (s *Server) handleRevokeRule(w http.ResponseWriter, r *http.Request, p Principal) {
	ruleID := r.PathValue("rule_id")
	ver, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || ver < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid rule version"})
		return
	}
	var req RevokeRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reason is required"})
		return
	}
	if err := req.IssuedBy.ValidateHuman(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tr := work.RuleStatusTransition{
		TransitionID:   crypto.UUIDv7(),
		RuleID:         ruleID,
		Version:        ver,
		SigningProfile: crypto.SigningProfileDual,
		NewStatus:      "revoked",
		Reason:         req.Reason,
		IssuedBy:       req.IssuedBy,
		IssuedAt:       time.Now().UTC(),
	}
	trRaw, _ := crypto.CanonicalJSON(tr)
	trEnv, err := s.kr.SignDSSEDual(work.PayloadTypeRuleStatusV2, trRaw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	updated, err := s.store.ApplyRuleStatus(trEnv, tr)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	_, _ = s.worm.Append("rule_revoked", map[string]any{
		"rule_id":       ruleID,
		"version":       ver,
		"transition_id": tr.TransitionID,
		"reason":        req.Reason,
		"issued_by":     req.IssuedBy,
		"actor":         p.ID,
	})
	// Note §7: No deletion machinery is invoked; staleness is computed at verify time.
	writeJSON(w, http.StatusOK, map[string]any{
		"rule":       updated,
		"transition": tr,
	})
}

func (s *Server) handleResolveRule(w http.ResponseWriter, r *http.Request, p Principal) {
	ruleID := r.PathValue("rule_id")
	ver, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || ver < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid rule version"})
		return
	}
	sr, err := s.store.ResolveRule(ruleID, ver)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sr)
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request, p Principal) {
	rules := s.store.ListRules()
	writeJSON(w, http.StatusOK, map[string]any{"count": len(rules), "rules": rules})
}

func (s *Server) handleInForceRules(w http.ResponseWriter, r *http.Request, p Principal) {
	scope := r.URL.Query().Get("scope")
	at := time.Now().UTC()
	if atStr := r.URL.Query().Get("at"); atStr != "" {
		parsed, err := time.Parse(time.RFC3339, atStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid RFC3339 'at' timestamp"})
			return
		}
		at = parsed.UTC()
	}
	rules := s.store.InForceRules(at, scope)
	writeJSON(w, http.StatusOK, map[string]any{
		"at":                         at,
		"scope":                      scope,
		"snapshot_freshness_seconds": DefaultSnapshotFreshnessSeconds,
		"count":                      len(rules),
		"rules":                      rules,
	})
}

type SignWorkRequest struct {
	Artifact      work.ArtifactRef     `json:"artifact"`
	ExtraSources  []work.WorkSource    `json:"sources,omitempty"` // non-rule sources (artifact, external)
	Scope         string               `json:"scope,omitempty"`   // resolves in_force(now, scope)
	Rules         []work.RuleVersionRef `json:"rules,omitempty"`  // OR explicit rule list
	Operation     work.Operation       `json:"operation"`
	Worker        work.Worker          `json:"worker"`
	Effects       []work.RuleEffect    `json:"effects"`
	IssuedAt      *time.Time           `json:"issued_at,omitempty"`
}

func (s *Server) handleSignWork(w http.ResponseWriter, r *http.Request, p Principal) {
	var req SignWorkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	mintTime := time.Now().UTC()
	if req.IssuedAt != nil {
		mintTime = req.IssuedAt.UTC()
	}

	var resolvedRules []*work.StoredRule
	if len(req.Rules) > 0 {
		for _, rr := range req.Rules {
			sr, err := s.store.ResolveRule(rr.RuleID, rr.Version)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error": fmt.Sprintf("rule %s@v%d not found in registry", rr.RuleID, rr.Version),
					"code":  verifier.WorkCodeRuleNotFound,
				})
				return
			}
			resolvedRules = append(resolvedRules, sr)
		}
	} else if strings.TrimSpace(req.Scope) != "" {
		resolvedRules = s.store.InForceRules(mintTime, req.Scope)
	}

	if len(resolvedRules) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "at least one rule is required (via 'rules' or 'scope')"})
		return
	}

	sources := make([]work.WorkSource, 0, len(req.ExtraSources)+len(resolvedRules))
	hasExternal := false
	computedClass := "PUBLIC"
	var handlingSets [][]string
	var earliestExpiry *time.Time

	for _, es := range req.ExtraSources {
		if es.Kind == "rule" {
			continue // rule sources are constructed canonically from resolvedRules
		}
		sources = append(sources, es)
		if es.Kind == "external" {
			hasExternal = true
			if es.DeclaredClassification != "" {
				if c, err := record.MaxClassification(computedClass, es.DeclaredClassification); err == nil {
					computedClass = c
				}
			}
			handlingSets = append(handlingSets, es.DeclaredHandlingTerms)
		} else if es.Kind == "artifact" {
			if pw, err := s.store.GetWorkRecord(es.SourceID); err == nil && pw != nil {
				if c, err := record.MaxClassification(computedClass, pw.Payload.Classification.Level); err == nil {
					computedClass = c
				}
				handlingSets = append(handlingSets, pw.Payload.Classification.HandlingTerms)
				if earliestExpiry == nil || pw.Payload.Expiry.Before(*earliestExpiry) {
					t := pw.Payload.Expiry
					earliestExpiry = &t
				}
			} else if pv1, err := s.store.GetRecord(es.SourceID); err == nil && pv1 != nil {
				if c, err := record.MaxClassification(computedClass, pv1.Payload.Classification.Level); err == nil {
					computedClass = c
				}
				handlingSets = append(handlingSets, pv1.Payload.Classification.HandlingTerms)
				if earliestExpiry == nil || pv1.Payload.Validity.ExpiresAt.Before(*earliestExpiry) {
					t := pv1.Payload.Validity.ExpiresAt
					earliestExpiry = &t
				}
			}
		}
	}

	authRefs := make([]work.AuthorityRef, 0, len(resolvedRules))
	for _, sr := range resolvedRules {
		sources = append(sources, work.WorkSource{
			SourceID:   sr.Rule.RuleID,
			SourceHash: sr.RuleHash,
			Kind:       "rule",
		})
		authRefs = append(authRefs, work.AuthorityRef{
			RuleID:      sr.Rule.RuleID,
			RuleVersion: sr.Rule.Version,
			RuleHash:    sr.RuleHash,
			InstructionRef: work.InstructionRef{
				IssuerID:        sr.Rule.IssuedBy.PrincipalID,
				IssuedAt:        sr.Rule.IssuedAt,
				RegistryLocator: sr.Rule.RegistryLocator(),
			},
		})
		if c, err := record.MaxClassification(computedClass, sr.Rule.EffectiveClassification()); err == nil {
			computedClass = c
		}
		handlingSets = append(handlingSets, sr.Rule.HandlingTerms)
		if sr.Rule.Expiry != nil {
			if earliestExpiry == nil || sr.Rule.Expiry.Before(*earliestExpiry) {
				t := *sr.Rule.Expiry
				earliestExpiry = &t
			}
		}
	}

	expiry := mintTime.Add(s.cfg.DefaultExpiryTTL)
	if earliestExpiry != nil {
		expiry = *earliestExpiry
	}
	provBasis := "examined"
	if hasExternal {
		provBasis = "declared"
	}

	payload := work.WorkPayload{
		RecordID:       crypto.UUIDv7(),
		Profile:        work.ProfileGovernedWork,
		SigningProfile: crypto.SigningProfileDual,
		Artifact:       req.Artifact,
		Sources:       sources,
		SourceRoot:    work.ComputeSourceRoot(sources),
		Operation:     req.Operation,
		Worker:        req.Worker,
		AuthorityRefs: authRefs,
		Effects:       req.Effects,
		IssuedAt:      mintTime,
		Expiry:        expiry,
		Classification: record.Classification{
			Level:           computedClass,
			HandlingTerms:   record.UnionHandlingTerms(handlingSets...),
			ProvenanceBasis: provBasis,
		},
	}

	if err := payload.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	raw, err := crypto.CanonicalJSON(payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	env, err := s.kr.SignDSSEDual(work.PayloadTypeWorkV2, raw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	// Enforce all §3.3 invariants fail-closed before persisting (catches backdating / AUTHORITY_POSTDATES_WORK!)
	verdict := s.verifier.VerifyWorkEnvelope(env, time.Now().UTC())
	if verdict.Status != verifier.WorkStatusVerified {
		_, _ = s.worm.Append("work_verification_failed", map[string]any{
			"record_id":   payload.RecordID,
			"status":      verdict.Status,
			"failed_link": verdict.FailedLink,
			"actor":       p.ID,
		})
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":   verdict.FailedLink.Detail,
			"status":  verdict.Status,
			"verdict": verdict,
		})
		return
	}

	sw, err := s.store.PutWorkRecord(env, payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.SetLastWorkVerdict(payload.RecordID, verifier.WorkStatusVerified)
	_, _ = s.worm.Append("work_minted", map[string]any{
		"record_id":   payload.RecordID,
		"fingerprint": payload.Artifact.Fingerprint,
		"operation":   payload.Operation.Class,
		"worker":      payload.Worker,
		"rule_count":  len(payload.AuthorityRefs),
		"actor":       p.ID,
	})
	writeJSON(w, http.StatusCreated, sw)
}

func (s *Server) handleRegisterWork(w http.ResponseWriter, r *http.Request, p Principal) {
	var env crypto.DSSEEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid DSSE envelope: " + err.Error()})
		return
	}
	verdict := s.verifier.VerifyWorkEnvelope(env, time.Now().UTC())
	if verdict.Status != verifier.WorkStatusVerified {
		_, _ = s.worm.Append("work_verification_failed", map[string]any{
			"record_id":   verdict.RecordID,
			"status":      verdict.Status,
			"failed_link": verdict.FailedLink,
			"actor":       p.ID,
		})
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":   verdict.FailedLink.Detail,
			"status":  verdict.Status,
			"verdict": verdict,
		})
		return
	}
	payload, err := work.ParseWorkEnvelope(env)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	sw, err := s.store.PutWorkRecord(env, payload)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrAlreadyExists) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.store.SetLastWorkVerdict(payload.RecordID, verifier.WorkStatusVerified)
	_, _ = s.worm.Append("work_registered", map[string]any{
		"record_id":   payload.RecordID,
		"fingerprint": payload.Artifact.Fingerprint,
		"worker":      payload.Worker,
		"actor":       p.ID,
	})
	writeJSON(w, http.StatusCreated, sw)
}

func (s *Server) handleVerifyWork(w http.ResponseWriter, r *http.Request, p Principal) {
	var req verifier.WorkVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.EnforcementMode == "" {
		req.EnforcementMode = s.cfg.DefaultVerifyMode
	}
	if s.cfg.RequireDual {
		req.RequireDual = true
	}
	verdict := s.verifier.VerifyWork(req)

	// §7: Record verdict changes (e.g. VERIFIED -> STALE) and failures in the WORM evidence log
	if verdict.RecordID != "" {
		prev, existed := s.store.GetLastWorkVerdict(verdict.RecordID)
		if !existed || prev != verdict.Status {
			s.store.SetLastWorkVerdict(verdict.RecordID, verdict.Status)
			if existed && prev != verdict.Status {
				_, _ = s.worm.Append("work_verdict_changed", map[string]any{
					"record_id":     verdict.RecordID,
					"fingerprint":   verdict.Fingerprint,
					"previous":      prev,
					"current":       verdict.Status,
					"stale_causes":  verdict.StaleCauses,
					"actor":         p.ID,
				})
			}
		}
	}
	if !verdict.Valid {
		_, _ = s.worm.Append("work_verification_failed", map[string]any{
			"record_id":        verdict.RecordID,
			"fingerprint":      verdict.Fingerprint,
			"status":           verdict.Status,
			"enforcement_mode": verdict.EnforcementMode,
			"stale_causes":     verdict.StaleCauses,
			"failed_link":      verdict.FailedLink,
			"actor":            p.ID,
		})
	}
	writeJSON(w, http.StatusOK, verdict)
}

func (s *Server) handleListWork(w http.ResponseWriter, r *http.Request, p Principal) {
	recs := s.store.ListWorkRecords()
	writeJSON(w, http.StatusOK, map[string]any{"count": len(recs), "records": recs})
}

func (s *Server) handleArtifactsByRule(w http.ResponseWriter, r *http.Request, p Principal) {
	ruleID := r.PathValue("rule_id")
	var verPtr *int
	if vStr := r.URL.Query().Get("version"); vStr != "" {
		v, err := strconv.Atoi(vStr)
		if err != nil || v < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid version query parameter"})
			return
		}
		verPtr = &v
	}
	citations := s.store.ArtifactsByRule(ruleID, verPtr)
	type citationView struct {
		store.WorkRuleCitation
		Standing string                `json:"standing"`
		Causes   []verifier.StaleCause `json:"stale_causes,omitempty"`
	}
	out := make([]citationView, 0, len(citations))
	for _, c := range citations {
		v := s.verifier.VerifyWork(verifier.WorkVerifyRequest{RecordID: c.RecordID})
		out = append(out, citationView{
			WorkRuleCitation: c,
			Standing:         v.Status,
			Causes:           v.StaleCauses,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rule_id":   ruleID,
		"version":   verPtr,
		"count":     len(out),
		"artifacts": out,
	})
}

func (s *Server) handlePapersFor(w http.ResponseWriter, r *http.Request, p Principal) {
	fp := r.PathValue("fingerprint")
	papers := s.buildResolvedPapers(fp)
	writeJSON(w, http.StatusOK, papers)
}

type resolvedRuleSource struct {
	RuleID         string    `json:"rule_id"`
	RuleVersion    int       `json:"rule_version"`
	Statement      string    `json:"statement"`
	IssuedBy       work.HumanIssuer `json:"issued_by"`
	IssuedAt       time.Time `json:"issued_at"`
	CurrentStatus  string    `json:"current_status"`
	Effect         string    `json:"effect"`
	EffectDetail   string    `json:"effect_detail"`
}

type resolvedPaperItem struct {
	RecordID    string               `json:"record_id"`
	Artifact    work.ArtifactRef     `json:"artifact"`
	Operation   work.Operation       `json:"operation"`
	Worker      work.Worker          `json:"worker"`
	IssuedAt    time.Time            `json:"issued_at"`
	Sources     []work.WorkSource    `json:"sources"`
	Rules       []resolvedRuleSource `json:"rules"`
	Verdict     verifier.WorkVerdict `json:"verdict"`
}

type papersResponse struct {
	Fingerprint string              `json:"artifact_fingerprint"`
	Standing    string              `json:"standing"`
	Count       int                 `json:"count"`
	Papers      []resolvedPaperItem `json:"papers"`
}

func (s *Server) buildResolvedPapers(fp string) papersResponse {
	recs := s.store.PapersFor(fp)
	if len(recs) == 0 {
		return papersResponse{
			Fingerprint: fp,
			Standing:    verifier.WorkStatusUnpapered,
			Count:       0,
			Papers:      []resolvedPaperItem{},
		}
	}
	items := make([]resolvedPaperItem, 0, len(recs))
	for _, sw := range recs {
		v := s.verifier.VerifyWork(verifier.WorkVerifyRequest{RecordID: sw.Payload.RecordID})
		effByRule := make(map[string]work.RuleEffect, len(sw.Payload.Effects))
		for _, ef := range sw.Payload.Effects {
			effByRule[ef.RuleID] = ef
		}
		ruleItems := make([]resolvedRuleSource, 0, len(sw.Payload.AuthorityRefs))
		for _, ar := range sw.Payload.AuthorityRefs {
			ef := effByRule[ar.RuleID]
			rs := resolvedRuleSource{
				RuleID:       ar.RuleID,
				RuleVersion:  ar.RuleVersion,
				IssuedAt:     ar.InstructionRef.IssuedAt,
				Effect:       ef.Effect,
				EffectDetail: ef.Detail,
			}
			if sr, err := s.store.ResolveRule(ar.RuleID, ar.RuleVersion); err == nil && sr != nil {
				rs.Statement = sr.Rule.Statement
				rs.IssuedBy = sr.Rule.IssuedBy
				rs.CurrentStatus = sr.CurrentStatus
			}
			ruleItems = append(ruleItems, rs)
		}
		items = append(items, resolvedPaperItem{
			RecordID:  sw.Payload.RecordID,
			Artifact:  sw.Payload.Artifact,
			Operation: sw.Payload.Operation,
			Worker:    sw.Payload.Worker,
			IssuedAt:  sw.Payload.IssuedAt,
			Sources:   sw.Payload.Sources,
			Rules:     ruleItems,
			Verdict:   v,
		})
	}
	return papersResponse{
		Fingerprint: fp,
		Standing:    items[0].Verdict.Status,
		Count:       len(items),
		Papers:      items,
	}
}

// handlePapersView renders papers_for at request time in HTML fragment or plain-text form (§8).
func (s *Server) handlePapersView(w http.ResponseWriter, r *http.Request, p Principal) {
	fp := r.PathValue("fingerprint")
	res := s.buildResolvedPapers(fp)

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		accept := strings.ToLower(r.Header.Get("Accept"))
		if strings.Contains(accept, "text/html") {
			format = "html"
		} else if strings.Contains(accept, "application/json") {
			format = "json"
		} else {
			format = "text"
		}
	}

	switch format {
	case "json":
		writeJSON(w, http.StatusOK, res)
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(renderPapersHTML(res)))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(renderPapersText(res)))
	}
}

func renderPapersText(res papersResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "G1 PEDIGREE — GOVERNED-WORK PAPERS VIEW\n")
	fmt.Fprintf(&b, "Artifact Fingerprint: %s\n", res.Fingerprint)
	fmt.Fprintf(&b, "Standing: %s\n", res.Standing)
	if res.Count == 0 {
		fmt.Fprintf(&b, "No governed-work record exists for this artifact (UNPAPERED).\n")
		return b.String()
	}
	for _, item := range res.Papers {
		fmt.Fprintf(&b, "\n--- Record %s ---\n", item.RecordID)
		fmt.Fprintf(&b, "Locator:    %s (%s)\n", item.Artifact.Locator, item.Artifact.MediaType)
		fmt.Fprintf(&b, "Operation:  %s — %s\n", item.Operation.Class, item.Operation.Summary)
		fmt.Fprintf(&b, "Worker:     %s (%s: %s)\n", item.Worker.DisplayName, item.Worker.WorkerKind, item.Worker.WorkerID)
		fmt.Fprintf(&b, "Minted At:  %s\n", item.IssuedAt.Format(time.RFC3339))
		fmt.Fprintf(&b, "Standing:   %s\n", item.Verdict.Status)
		for _, c := range item.Verdict.StaleCauses {
			fmt.Fprintf(&b, "  Cause:    %s (rule=%s@v%d, reason=%s)\n", c.Type, c.RuleID, c.RuleVersion, c.Reason)
		}
		fmt.Fprintf(&b, "Rules & Effects:\n")
		for _, rs := range item.Rules {
			fmt.Fprintf(&b, "  * %s@v%d [%s] — \"%s\"\n", rs.RuleID, rs.RuleVersion, rs.CurrentStatus, rs.Statement)
			fmt.Fprintf(&b, "    Issued By: %s (%s) on %s\n", rs.IssuedBy.DisplayName, rs.IssuedBy.PrincipalID, rs.IssuedAt.Format(time.RFC3339))
			fmt.Fprintf(&b, "    Effect:    %s — %s\n", rs.Effect, rs.EffectDetail)
		}
	}
	return b.String()
}

func renderPapersHTML(res papersResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<section class="g1-papers-view" data-standing="%s">`, html.EscapeString(res.Standing))
	fmt.Fprintf(&b, `<h4>G1 Pedigree Papers — <code>%s</code> <span class="badge">%s</span></h4>`,
		html.EscapeString(res.Fingerprint), html.EscapeString(res.Standing))
	if res.Count == 0 {
		b.WriteString(`<p>No governed-work record exists for this artifact (<strong>UNPAPERED</strong>).</p></section>`)
		return b.String()
	}
	for _, item := range res.Papers {
		fmt.Fprintf(&b, `<article class="g1-paper-record">`)
		fmt.Fprintf(&b, `<p><strong>Locator:</strong> <code>%s</code> (%s)</p>`,
			html.EscapeString(item.Artifact.Locator), html.EscapeString(item.Artifact.MediaType))
		fmt.Fprintf(&b, `<p><strong>Operation:</strong> %s — %s</p>`,
			html.EscapeString(item.Operation.Class), html.EscapeString(item.Operation.Summary))
		fmt.Fprintf(&b, `<p><strong>Worker:</strong> %s (%s: <code>%s</code>) · <strong>Minted:</strong> %s</p>`,
			html.EscapeString(item.Worker.DisplayName), html.EscapeString(item.Worker.WorkerKind),
			html.EscapeString(item.Worker.WorkerID), html.EscapeString(item.IssuedAt.Format(time.RFC3339)))
		fmt.Fprintf(&b, `<p><strong>Standing:</strong> <strong>%s</strong></p>`, html.EscapeString(item.Verdict.Status))
		if len(item.Verdict.StaleCauses) > 0 {
			b.WriteString(`<ul class="g1-stale-causes">`)
			for _, c := range item.Verdict.StaleCauses {
				fmt.Fprintf(&b, `<li><strong>%s</strong>: <code>%s@v%d</code> — %s</li>`,
					html.EscapeString(c.Type), html.EscapeString(c.RuleID), c.RuleVersion, html.EscapeString(c.Reason))
			}
			b.WriteString(`</ul>`)
		}
		b.WriteString(`<ul class="g1-rules-effects">`)
		for _, rs := range item.Rules {
			fmt.Fprintf(&b, `<li><strong>%s@v%d</strong> (%s): &ldquo;%s&rdquo;<br/><em>Issued by %s (%s) on %s</em><br/><strong>Effect (%s):</strong> %s</li>`,
				html.EscapeString(rs.RuleID), rs.RuleVersion, html.EscapeString(rs.CurrentStatus),
				html.EscapeString(rs.Statement), html.EscapeString(rs.IssuedBy.DisplayName),
				html.EscapeString(rs.IssuedBy.PrincipalID), html.EscapeString(rs.IssuedAt.Format(time.RFC3339)),
				html.EscapeString(rs.Effect), html.EscapeString(rs.EffectDetail))
		}
		b.WriteString(`</ul></article>`)
	}
	b.WriteString(`</section>`)
	return b.String()
}
