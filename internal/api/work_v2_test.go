package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/api"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/verifier"
	"github.com/g1163rt/g1-pedigree/pkg/work"
)

func TestV2GovernedWorkAllAcceptanceQuestions(t *testing.T) {
	dir := t.TempDir()
	srv, st, wl, _ := newTestServer(t, dir)
	defer st.Close()
	defer wl.Close()

	// Reject non-human rule issuer (§4.1, §10)
	rr := doJSON(t, srv, "POST", "/v2/rules", "operator-tok", api.IssueRuleRequest{
		RuleID:    "R-BAD",
		Statement: "Agent-issued rule should fail",
		IssuedBy:  work.HumanIssuer{PrincipalID: "agent:editorial-bot", DisplayName: "Editorial Bot"},
		Scope:     []string{"article"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for agent issued_by, got %d: %s", rr.Code, rr.Body.String())
	}

	// Issue two standing rules by a named human (Chuck Gilbert)
	ruleIssuedAt := time.Now().UTC().Add(-10 * time.Minute)
	rr = doJSON(t, srv, "POST", "/v2/rules", "operator-tok", api.IssueRuleRequest{
		RuleID:    "R-001",
		Statement: "Vendor prices out of the body; links in the sources.",
		IssuedBy:  work.HumanIssuer{PrincipalID: "chuck@g1163rt.ai", DisplayName: "Chuck Gilbert"},
		IssuedAt:  &ruleIssuedAt,
		Scope:     []string{"article"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("issue R-001 failed: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(t, srv, "POST", "/v2/rules", "operator-tok", api.IssueRuleRequest{
		RuleID:    "R-002",
		Statement: "No patent footer on Pedigree documents.",
		IssuedBy:  work.HumanIssuer{PrincipalID: "chuck@g1163rt.ai", DisplayName: "Chuck Gilbert"},
		IssuedAt:  &ruleIssuedAt,
		Scope:     []string{"article"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("issue R-002 failed: %d %s", rr.Code, rr.Body.String())
	}

	// Q5 (Phase 0 — No backdating): Attempt to mint a record whose issued_at precedes R-001 issuance
	backdated := ruleIssuedAt.Add(-5 * time.Minute)
	art1Hash := crypto.SHA256Hex([]byte("article-v1-rebuilt"))
	rr = doJSON(t, srv, "POST", "/v2/work/sign", "pipeline-tok", api.SignWorkRequest{
		Artifact:  work.ArtifactRef{Fingerprint: art1Hash, MediaType: "text/markdown", Locator: "articles/2026-12-06/article.md"},
		Rules:     []work.RuleVersionRef{{RuleID: "R-001", Version: 1}},
		Operation: work.Operation{Class: "edit", Summary: "Backdated attempt"},
		Worker:    work.Worker{WorkerID: "agent-1", WorkerKind: "agent", DisplayName: "Editorial Agent"},
		Effects:   []work.RuleEffect{{RuleID: "R-001", Effect: "removed", Detail: "Removed pricing from section 2"}},
		IssuedAt:  &backdated,
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("Q5 failed: expected 422 on backdated mint, got %d: %s", rr.Code, rr.Body.String())
	}
	var q5Resp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &q5Resp)
	if q5Resp["status"] != verifier.WorkCodeAuthorityPostdatesWork && q5Resp["status"] != verifier.WorkCodeRuleNotInForceAtMint {
		t.Fatalf("Q5 failed: expected AUTHORITY_POSTDATES_WORK or RULE_NOT_IN_FORCE_AT_MINT, got %v", q5Resp["status"])
	}

	// Reject public URL in artifact.locator (§3.2)
	rr = doJSON(t, srv, "POST", "/v2/work/sign", "pipeline-tok", api.SignWorkRequest{
		Artifact:  work.ArtifactRef{Fingerprint: art1Hash, MediaType: "text/markdown", Locator: "https://public.example.com/article.md"},
		Scope:     "article",
		Operation: work.Operation{Class: "edit", Summary: "Bad locator"},
		Worker:    work.Worker{WorkerID: "agent-1", WorkerKind: "agent", DisplayName: "Editorial Agent"},
		Effects: []work.RuleEffect{
			{RuleID: "R-001", Effect: "removed", Detail: "Removed vendor pricing"},
			{RuleID: "R-002", Effect: "no-effect", Detail: "No patent footer present"},
		},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for public URL locator, got %d", rr.Code)
	}

	// Mint governed-work artifact #1 using --scope (resolves R-001 & R-002 automatically) by an agent worker
	rr = doJSON(t, srv, "POST", "/v2/work/sign", "pipeline-tok", api.SignWorkRequest{
		Artifact:  work.ArtifactRef{Fingerprint: art1Hash, MediaType: "text/markdown", Locator: "articles/2026-12-06/article.md"},
		Scope:     "article",
		Operation: work.Operation{Class: "edit", Summary: "Rebuilt article under standing editorial rules"},
		Worker:    work.Worker{WorkerID: "agent-writer-1", WorkerKind: "agent", DisplayName: "Editorial Agent"},
		Effects: []work.RuleEffect{
			{RuleID: "R-001", Effect: "removed", Detail: "Removed vendor pricing table from section 3; moved links to Sources"},
			{RuleID: "R-002", Effect: "no-effect", Detail: "Checked footer; no patent notice present"},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("mint art1 failed: %d %s", rr.Code, rr.Body.String())
	}
	var art1Rec work.StoredWorkRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &art1Rec)
	origEnvelopeBytes, _ := json.Marshal(art1Rec.Envelope)

	// Mint governed-work artifact #2 citing R-001 by a different (human) worker
	art2Hash := crypto.SHA256Hex([]byte("briefing-doc-v2"))
	rr = doJSON(t, srv, "POST", "/v2/work/sign", "pipeline-tok", api.SignWorkRequest{
		Artifact:  work.ArtifactRef{Fingerprint: art2Hash, MediaType: "text/markdown", Locator: "briefings/2026-12-06/brief.md"},
		Rules:     []work.RuleVersionRef{{RuleID: "R-001", Version: 1}},
		Operation: work.Operation{Class: "generation", Summary: "Generated executive brief"},
		Worker:    work.Worker{WorkerID: "alice@g1163rt.ai", WorkerKind: "human", DisplayName: "Alice Analyst"},
		Effects:   []work.RuleEffect{{RuleID: "R-001", Effect: "constrained", Detail: "Omitted vendor pricing throughout"}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("mint art2 failed: %d %s", rr.Code, rr.Body.String())
	}

	// Q1 (Phase 1 — Provenance): Papers view (HTML + plain text) lists every rule, human issuer, and effect
	rrText := doJSON(t, srv, "GET", "/v2/papers/"+art1Hash+"?format=text", "auditor-tok", nil)
	if rrText.Code != http.StatusOK {
		t.Fatalf("Q1 text papers view failed: %d", rrText.Code)
	}
	textBody := rrText.Body.String()
	for _, want := range []string{"R-001@v1", "R-002@v1", "Chuck Gilbert", "Vendor prices out of the body", "Removed vendor pricing table", "no-effect", "VERIFIED"} {
		if !strings.Contains(textBody, want) {
			t.Fatalf("Q1 text papers view missing %q:\n%s", want, textBody)
		}
	}
	rrHTML := doJSON(t, srv, "GET", "/v2/papers/"+art1Hash+"?format=html", "auditor-tok", nil)
	if rrHTML.Code != http.StatusOK || !strings.Contains(rrHTML.Body.String(), "g1-papers-view") || !strings.Contains(rrHTML.Body.String(), "Chuck Gilbert") {
		t.Fatalf("Q1 HTML papers view invalid: %d %s", rrHTML.Code, rrHTML.Body.String())
	}

	// Q2 (Phase 1 — Enumeration): artifacts_by_rule lists every artifact touched by R-001 across workers
	rr = doJSON(t, srv, "GET", "/v2/index/artifacts-by-rule/R-001", "auditor-tok", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("Q2 artifacts_by_rule failed: %d", rr.Code)
	}
	var byRule struct {
		Count     int `json:"count"`
		Artifacts []struct {
			Worker work.Worker `json:"worker"`
		} `json:"artifacts"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &byRule)
	if byRule.Count != 2 {
		t.Fatalf("Q2 failed: expected 2 artifacts for R-001 across workers, got %d", byRule.Count)
	}

	// Q4 (Phase 1 — Fail-closed): Present an unpapered artifact -> UNPAPERED (allowed=false)
	unpaperedHash := crypto.SHA256Hex([]byte("uninstrumented-shadow-doc"))
	rr = doJSON(t, srv, "POST", "/v2/work/verify", "verifier-tok", verifier.WorkVerifyRequest{
		ArtifactFingerprint: unpaperedHash,
		EnforcementMode:     "enforce",
	})
	var vUnp verifier.WorkVerdict
	_ = json.Unmarshal(rr.Body.Bytes(), &vUnp)
	if vUnp.Status != verifier.WorkStatusUnpapered || vUnp.Valid || vUnp.Allowed {
		t.Fatalf("Q4 failed: expected UNPAPERED/denied, got %+v", vUnp)
	}

	// Q3 (Phase 2 — Cascade / Staleness): Revoke R-001@v1 -> all citing artifacts verify as STALE naming cause, zero mutation!
	rr = doJSON(t, srv, "POST", "/v2/rules/R-001/1/revoke", "operator-tok", api.RevokeRuleRequest{
		Reason:   "Policy retired by editorial owner",
		IssuedBy: work.HumanIssuer{PrincipalID: "chuck@g1163rt.ai", DisplayName: "Chuck Gilbert"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("Q3 revoke rule failed: %d %s", rr.Code, rr.Body.String())
	}

	for _, fp := range []string{art1Hash, art2Hash} {
		rr = doJSON(t, srv, "POST", "/v2/work/verify", "verifier-tok", verifier.WorkVerifyRequest{
			ArtifactFingerprint: fp,
			EnforcementMode:     "enforce",
		})
		var vStale verifier.WorkVerdict
		_ = json.Unmarshal(rr.Body.Bytes(), &vStale)
		if vStale.Status != verifier.WorkStatusStale || vStale.Valid || vStale.Allowed || len(vStale.StaleCauses) == 0 {
			t.Fatalf("Q3 failed for %s: expected STALE with cause, got %+v", fp, vStale)
		}
		if vStale.StaleCauses[0].Type != "rule_revoked" || vStale.StaleCauses[0].RuleID != "R-001" {
			t.Fatalf("Q3 cause mismatch: %+v", vStale.StaleCauses[0])
		}
	}

	// Confirm signed work record bytes were NEVER mutated
	reloaded, err := st.GetWorkRecord(art1Rec.Payload.RecordID)
	if err != nil {
		t.Fatal(err)
	}
	afterEnvelopeBytes, _ := json.Marshal(reloaded.Envelope)
	if string(origEnvelopeBytes) != string(afterEnvelopeBytes) {
		t.Fatal("Q3 violation: signed work record was mutated on rule revocation")
	}

	// Confirm Papers View dynamically reflects STALE + cause at request time
	rrTextAfter := doJSON(t, srv, "GET", "/v2/papers/"+art1Hash+"?format=text", "auditor-tok", nil)
	if !strings.Contains(rrTextAfter.Body.String(), "STALE") || !strings.Contains(rrTextAfter.Body.String(), "rule_revoked") {
		t.Fatalf("Q3 papers view did not reflect STALE dynamically:\n%s", rrTextAfter.Body.String())
	}

	// Confirm WORM evidence log recorded work_verdict_changed and verifies intact
	if _, err := wl.VerifyChain(); err != nil {
		t.Fatalf("WORM chain invalid after V2 flow: %v", err)
	}
	foundChange := false
	for _, e := range wl.Entries() {
		if e.EventType == "work_verdict_changed" {
			foundChange = true
			break
		}
	}
	if !foundChange {
		t.Fatal("Q3 failed: work_verdict_changed event not recorded in WORM evidence log")
	}
}
