package verifier

import (
	"fmt"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/work"
)

const (
	WorkStatusVerified              = "VERIFIED"
	WorkStatusStale                 = "STALE"
	WorkStatusUnpapered             = "UNPAPERED"
	WorkCodeAuthorityPostdatesWork  = "AUTHORITY_POSTDATES_WORK"
	WorkCodeRuleNotInForceAtMint    = "RULE_NOT_IN_FORCE_AT_MINT"
	WorkCodeRuleNotFound            = "RULE_NOT_FOUND"
	WorkCodeRuleHashMismatch        = "RULE_HASH_MISMATCH"
	WorkCodeRuleInvalidSignature    = "RULE_INVALID_SIGNATURE"
	WorkCodeInvalidPayload          = "INVALID_PAYLOAD"
	WorkCodeInvalidSignature        = "INVALID_SIGNATURE"
	WorkCodeArtifactHashMismatch    = "ARTIFACT_HASH_MISMATCH"
)

// StaleCause names the exact rule revocation, supersession, or expiry that made an artifact stale (§7).
type StaleCause struct {
	Type         string               `json:"type"` // rule_revoked, rule_superseded, rule_expired, record_expired
	RuleID       string               `json:"rule_id,omitempty"`
	RuleVersion  int                  `json:"rule_version,omitempty"`
	SupersededBy *work.RuleVersionRef `json:"superseded_by,omitempty"`
	TransitionID string               `json:"transition_id,omitempty"`
	Reason       string               `json:"reason,omitempty"`
	IssuedBy     *work.HumanIssuer    `json:"issued_by,omitempty"`
	OccurredAt   *time.Time           `json:"occurred_at,omitempty"`
}

// WorkVerifyRequest requests verification of a V2 governed-work record or artifact fingerprint.
type WorkVerifyRequest struct {
	RecordID            string     `json:"record_id,omitempty"`
	ArtifactFingerprint string     `json:"artifact_fingerprint,omitempty"`
	EnforcementMode     string     `json:"enforcement_mode,omitempty"` // "enforce" (default) or "audit"
	RequireDual         bool       `json:"require_dual,omitempty"`
	Now                 *time.Time `json:"-"`
}

// WorkVerdict is the fail-closed verification verdict for the governed-work profile (§3.3, §7).
type WorkVerdict struct {
	Status          string          `json:"status"` // VERIFIED, STALE, UNPAPERED, AUTHORITY_POSTDATES_WORK, RULE_NOT_IN_FORCE_AT_MINT, ...
	Valid           bool            `json:"valid"`
	Allowed         bool            `json:"allowed"`
	EnforcementMode string          `json:"enforcement_mode"`
	SignatureBasis  string          `json:"signature_basis,omitempty"` // dual-verified, single-verified, or failure code
	RecordID        string          `json:"record_id,omitempty"`
	Fingerprint     string          `json:"artifact_fingerprint,omitempty"`
	Profile         string          `json:"profile"`
	ProvenanceBasis string          `json:"provenance_basis,omitempty"`
	HasExternal     bool            `json:"has_external_claim"`
	StaleCauses     []StaleCause    `json:"stale_causes,omitempty"`
	FailedLink      *FailedLink     `json:"failed_link,omitempty"`
	CheckedAt       time.Time       `json:"checked_at"`
}

// DispatchEnvelope verifies a DSSE envelope by dispatching strictly on PayloadType (§3.1).
func (e *Engine) DispatchEnvelope(env crypto.DSSEEnvelope, now time.Time) (string, error) {
	switch env.PayloadType {
	case record.PayloadTypeDerivationV1:
		if _, err := e.kr.VerifyDSSE(env); err != nil {
			return "v1", err
		}
		_, err := record.ParseDerivationEnvelope(env)
		return "v1", err
	case work.PayloadTypeWorkV2:
		v := e.VerifyWorkEnvelope(env, now)
		if v.Status != WorkStatusVerified && v.Status != WorkStatusStale {
			return "v2", fmt.Errorf("%s: %s", v.Status, v.FailedLink.Detail)
		}
		return "v2", nil
	default:
		return "", fmt.Errorf("unsupported DSSE payloadType %q", env.PayloadType)
	}
}

// VerifyWork verifies a governed-work record by record_id or artifact_fingerprint (§3.3, §7).
func (e *Engine) VerifyWork(req WorkVerifyRequest) WorkVerdict {
	now := time.Now().UTC()
	if req.Now != nil {
		now = req.Now.UTC()
	}
	mode := strings.ToLower(req.EnforcementMode)
	if mode != "audit" {
		mode = "enforce"
	}

	var sw *work.StoredWorkRecord
	var err error
	if req.RecordID != "" {
		sw, err = e.store.GetWorkRecord(req.RecordID)
	} else if req.ArtifactFingerprint != "" {
		papers := e.store.PapersFor(req.ArtifactFingerprint)
		if len(papers) > 0 {
			sw = papers[0]
		} else {
			err = fmt.Errorf("no governed-work record for artifact %s", req.ArtifactFingerprint)
		}
	} else {
		return WorkVerdict{
			Status:          WorkStatusUnpapered,
			Valid:           false,
			Allowed:         mode == "audit",
			EnforcementMode: mode,
			Profile:         work.ProfileGovernedWork,
			FailedLink: &FailedLink{
				RefType: "work_record",
				RefID:   "",
				Code:    WorkStatusUnpapered,
				Detail:  "record_id or artifact_fingerprint is required",
			},
			CheckedAt: now,
		}
	}

	if err != nil || sw == nil {
		ref := req.RecordID
		if ref == "" {
			ref = req.ArtifactFingerprint
		}
		return WorkVerdict{
			Status:          WorkStatusUnpapered,
			Valid:           false,
			Allowed:         mode == "audit",
			EnforcementMode: mode,
			Fingerprint:     req.ArtifactFingerprint,
			Profile:         work.ProfileGovernedWork,
			FailedLink: &FailedLink{
				RefType: "artifact",
				RefID:   ref,
				Code:    WorkStatusUnpapered,
				Detail:  "no governed-work record exists for this artifact (fail-closed)",
			},
			CheckedAt: now,
		}
	}

	v := e.VerifyWorkEnvelopeWithPolicy(sw.Envelope, now, req.RequireDual)
	v.EnforcementMode = mode
	if req.ArtifactFingerprint != "" && sw.Payload.Artifact.Fingerprint != req.ArtifactFingerprint {
		v.Status = WorkCodeArtifactHashMismatch
		v.Valid = false
		v.Allowed = (mode == "audit")
		v.FailedLink = &FailedLink{
			RefType: "artifact",
			RefID:   req.ArtifactFingerprint,
			Code:    WorkCodeArtifactHashMismatch,
			Detail:  "presented artifact_fingerprint does not match signed record",
		}
		return v
	}
	if !v.Valid {
		v.Allowed = (mode == "audit")
	}
	return v
}

// VerifyWorkEnvelope validates a V2 governed-work DSSE envelope against §3.3 invariants & §7 staleness.
func (e *Engine) VerifyWorkEnvelope(env crypto.DSSEEnvelope, now time.Time) WorkVerdict {
	return e.VerifyWorkEnvelopeWithPolicy(env, now, false)
}

// VerifyWorkEnvelopeWithPolicy validates a V2 governed-work DSSE envelope with optional requireDual enforcement.
func (e *Engine) VerifyWorkEnvelopeWithPolicy(env crypto.DSSEEnvelope, now time.Time, requireDual bool) WorkVerdict {
	v := WorkVerdict{
		Profile:         work.ProfileGovernedWork,
		EnforcementMode: "enforce",
		CheckedAt:       now,
	}
	fail := func(status, refType, refID string, depth int, detail string) WorkVerdict {
		v.Status = status
		v.Valid = false
		v.Allowed = false
		v.FailedLink = &FailedLink{
			RefType: refType,
			RefID:   refID,
			Depth:   depth,
			Code:    status,
			Detail:  detail,
		}
		return v
	}

	sigRes, err := e.kr.VerifyDSSEWithPolicy(env, requireDual)
	if err != nil {
		v.SignatureBasis = sigRes.SignatureBasis
		return fail(WorkCodeInvalidSignature, "work_record", "", 0, err.Error())
	}
	v.SignatureBasis = sigRes.SignatureBasis
	payload, err := work.ParseWorkEnvelope(env)
	if err != nil {
		return fail(WorkCodeInvalidPayload, "work_record", "", 0, err.Error())
	}

	v.RecordID = payload.RecordID
	v.Fingerprint = payload.Artifact.Fingerprint
	v.ProvenanceBasis = payload.Classification.ProvenanceBasis

	// Index authority_refs by rule_id (bijection already verified by payload.Validate)
	authByRule := make(map[string]work.AuthorityRef, len(payload.AuthorityRefs))
	for _, ar := range payload.AuthorityRefs {
		authByRule[ar.RuleID] = ar
	}

	var staleCauses []StaleCause

	// Check every source & enforce §3.3 invariants 1–5
	for _, src := range payload.Sources {
		switch src.Kind {
		case "external":
			v.HasExternal = true
			v.ProvenanceBasis = "declared"

		case "rule":
			ar := authByRule[src.SourceID]
			sr, err := e.store.ResolveRule(ar.RuleID, ar.RuleVersion)
			if err != nil {
				return fail(WorkCodeRuleNotFound, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					"cited rule version not found in rule registry")
			}
			ruleSigRes, err := e.kr.VerifyDSSEWithPolicy(sr.Envelope, requireDual)
			if err != nil {
				v.SignatureBasis = ruleSigRes.SignatureBasis
				return fail(WorkCodeRuleInvalidSignature, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					"rule record DSSE signature invalid: "+err.Error())
			}
			v.SignatureBasis = combineSignatureBasis(v.SignatureBasis, ruleSigRes.SignatureBasis)
			// §3.3 Invariant 1: hash and version match
			if sr.RuleHash != ar.RuleHash || sr.RuleHash != src.SourceHash {
				return fail(WorkCodeRuleHashMismatch, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					fmt.Sprintf("rule hash mismatch: registry=%s record=%s", sr.RuleHash, ar.RuleHash))
			}
			// §3.3 Invariant 3: instruction_ref resolves to issuance record timestamped BEFORE issued_at
			if ar.InstructionRef.RegistryLocator != sr.Rule.RegistryLocator() ||
				ar.InstructionRef.IssuerID != sr.Rule.IssuedBy.PrincipalID {
				return fail(WorkCodeInvalidPayload, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					"instruction_ref does not match registry rule issuance record")
			}
			if !ar.InstructionRef.IssuedAt.Before(payload.IssuedAt) || !sr.Rule.IssuedAt.Before(payload.IssuedAt) {
				// Distinguish AUTHORITY_POSTDATES_WORK vs RULE_NOT_IN_FORCE_AT_MINT:
				// If instruction_ref itself postdates issued_at -> AUTHORITY_POSTDATES_WORK
				if ar.InstructionRef.IssuedAt.After(payload.IssuedAt) || sr.Rule.IssuedAt.After(payload.IssuedAt) {
					return fail(WorkCodeAuthorityPostdatesWork, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
						fmt.Sprintf("rule issuance (%s) postdates work issued_at (%s)",
							sr.Rule.IssuedAt.Format(time.RFC3339), payload.IssuedAt.Format(time.RFC3339)))
				}
				return fail(WorkCodeRuleNotInForceAtMint, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					fmt.Sprintf("rule %s@v%d was not yet in force at mint time %s",
						ar.RuleID, ar.RuleVersion, payload.IssuedAt.Format(time.RFC3339)))
			}
			// §3.3 Invariant 4: rule must have been in force at mint time (not already revoked/superseded/expired at mint)
			if sr.Rule.Expiry != nil && !payload.IssuedAt.Before(*sr.Rule.Expiry) {
				return fail(WorkCodeRuleNotInForceAtMint, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					fmt.Sprintf("rule %s@v%d was already expired at mint time %s",
						ar.RuleID, ar.RuleVersion, payload.IssuedAt.Format(time.RFC3339)))
			}
			if sr.LatestTransition != nil && !sr.LatestTransition.IssuedAt.After(payload.IssuedAt) {
				return fail(WorkCodeRuleNotInForceAtMint, "rule", fmt.Sprintf("%s@v%d", ar.RuleID, ar.RuleVersion), 1,
					fmt.Sprintf("rule %s@v%d was already %s before mint time %s",
						ar.RuleID, ar.RuleVersion, sr.LatestTransition.NewStatus, payload.IssuedAt.Format(time.RFC3339)))
			}

			// §7 Staleness check at verify time (computed from registry log, never mutating signed records)
			if sr.CurrentStatus == "revoked" && sr.LatestTransition != nil {
				ts := sr.LatestTransition.IssuedAt
				issuer := sr.LatestTransition.IssuedBy
				staleCauses = append(staleCauses, StaleCause{
					Type:         "rule_revoked",
					RuleID:       ar.RuleID,
					RuleVersion:  ar.RuleVersion,
					TransitionID: sr.LatestTransition.TransitionID,
					Reason:       sr.LatestTransition.Reason,
					IssuedBy:     &issuer,
					OccurredAt:   &ts,
				})
			} else if sr.CurrentStatus == "superseded" && sr.LatestTransition != nil {
				ts := sr.LatestTransition.IssuedAt
				issuer := sr.LatestTransition.IssuedBy
				staleCauses = append(staleCauses, StaleCause{
					Type:         "rule_superseded",
					RuleID:       ar.RuleID,
					RuleVersion:  ar.RuleVersion,
					SupersededBy: sr.LatestTransition.SupersededBy,
					TransitionID: sr.LatestTransition.TransitionID,
					Reason:       sr.LatestTransition.Reason,
					IssuedBy:     &issuer,
					OccurredAt:   &ts,
				})
			} else if sr.Rule.Expiry != nil && !now.Before(*sr.Rule.Expiry) {
				exp := *sr.Rule.Expiry
				staleCauses = append(staleCauses, StaleCause{
					Type:        "rule_expired",
					RuleID:      ar.RuleID,
					RuleVersion: ar.RuleVersion,
					Reason:      "rule expired at " + exp.Format(time.RFC3339),
					OccurredAt:  &exp,
				})
			}

		case "artifact":
			// §3.3 Invariant 5: V1 depth and ancestry rules apply where a governed-work artifact cites an earlier record
			if parentWork, err := e.store.GetWorkRecord(src.SourceID); err == nil && parentWork != nil {
				if parentWork.Payload.Artifact.Fingerprint != src.SourceHash {
					return fail("SOURCE_FINGERPRINT_MISMATCH", "artifact", src.SourceID, 1,
						"source_hash does not match parent governed-work artifact fingerprint")
				}
				pv := e.verifyWorkAncestry(parentWork, 1, now, map[string]bool{payload.RecordID: true})
				if pv != nil {
					return fail(pv.Code, pv.RefType, pv.RefID, pv.Depth, pv.Detail)
				}
			} else if parentV1, err := e.store.GetRecord(src.SourceID); err == nil && parentV1 != nil {
				v1Verdict := e.Verify(VerifyRequest{
					RecordID:        src.SourceID,
					ContentSHA256:   src.SourceHash,
					EnforcementMode: "enforce",
					Now:             &now,
				})
				if !v1Verdict.Valid {
					fl := v1Verdict.FailedLink
					return fail(fl.Code, fl.RefType, fl.RefID, fl.Depth+1, fl.Detail)
				}
			}
		}
	}

	if !now.Before(payload.Expiry) {
		exp := payload.Expiry
		staleCauses = append(staleCauses, StaleCause{
			Type:       "record_expired",
			Reason:     "governed-work record expired at " + exp.Format(time.RFC3339),
			OccurredAt: &exp,
		})
	}

	if len(staleCauses) > 0 {
		v.Status = WorkStatusStale
		v.Valid = false
		v.Allowed = false
		v.StaleCauses = staleCauses
		c := staleCauses[0]
		v.FailedLink = &FailedLink{
			RefType: "rule",
			RefID:   fmt.Sprintf("%s@v%d", c.RuleID, c.RuleVersion),
			Depth:   1,
			Code:    WorkStatusStale,
			Detail:  fmt.Sprintf("%s: %s", c.Type, c.Reason),
		}
		return v
	}

	v.Status = WorkStatusVerified
	v.Valid = true
	v.Allowed = true
	return v
}

func (e *Engine) verifyWorkAncestry(sw *work.StoredWorkRecord, depth int, now time.Time, visited map[string]bool) *FailedLink {
	if depth > e.maxDepth {
		return &FailedLink{RefType: "work_record", RefID: sw.Payload.RecordID, Depth: depth, Code: "MAX_DEPTH_EXCEEDED", Detail: "max ancestry depth exceeded"}
	}
	if visited[sw.Payload.RecordID] {
		return &FailedLink{RefType: "work_record", RefID: sw.Payload.RecordID, Depth: depth, Code: "CYCLE_DETECTED", Detail: "cycle detected in governed-work ancestry"}
	}
	visited[sw.Payload.RecordID] = true
	defer delete(visited, sw.Payload.RecordID)

	if _, err := e.kr.VerifyDSSE(sw.Envelope); err != nil {
		return &FailedLink{RefType: "work_record", RefID: sw.Payload.RecordID, Depth: depth, Code: WorkCodeInvalidSignature, Detail: err.Error()}
	}
	for _, src := range sw.Payload.Sources {
		if src.Kind == "artifact" {
			if p, err := e.store.GetWorkRecord(src.SourceID); err == nil && p != nil {
				if fl := e.verifyWorkAncestry(p, depth+1, now, visited); fl != nil {
					return fl
				}
			}
		}
	}
	return nil
}
