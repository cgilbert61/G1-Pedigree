package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/api"
	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/internal/worm"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/verifier"
)

func newTestServer(t *testing.T, dir string) (*api.Server, *store.WALStore, *worm.Log, *crypto.KeyRing) {
	t.Helper()
	kr, err := crypto.LoadOrCreateKeyRing(filepath.Join(dir, "keyring.json"), "test-core")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenWALStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	wl, err := worm.Open(dir, kr, st.ListSIEMSinks)
	if err != nil {
		t.Fatal(err)
	}
	cfg := api.Config{
		DefaultExpiryTTL:  24 * time.Hour,
		DefaultVerifyMode: "enforce",
		MaxChainDepth:     32,
		Profile:           "demo",
		DemoBootstrap:     true,
		Tokens: map[string]api.Principal{
			"admin-tok":    {ID: "admin", Role: "admin"},
			"operator-tok": {ID: "op1", Role: "operator"},
			"pipeline-tok": {ID: "pipe1", Role: "pipeline"},
			"verifier-tok": {ID: "ver1", Role: "verifier"},
			"auditor-tok":  {ID: "aud1", Role: "auditor"},
		},
	}
	return api.NewServer(cfg, st, wl, kr), st, wl, kr
}

func doJSON(t *testing.T, srv http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-API-Key", token)
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

func strPtr(s string) *string { return &s }

func TestRBACAndWriteOnlySIEMSecrets(t *testing.T) {
	srv, st, wl, _ := newTestServer(t, t.TempDir())
	defer st.Close()
	defer wl.Close()

	// Unauthenticated -> 401
	rr := doJSON(t, srv, "POST", "/v1/revoke", "", map[string]any{"source_ref": "x", "reason": "r"})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	// Verifier calling revoke -> 403
	rr = doJSON(t, srv, "POST", "/v1/revoke", "verifier-tok", map[string]any{"source_ref": "x", "reason": "r"})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	// Write-only SIEM secret
	rr = doJSON(t, srv, "POST", "/v1/sinks", "admin-tok", map[string]any{
		"name": "splunk", "endpoint_url": "https://siem.example.local/ingest", "secret_token": "super-secret-xyz", "enabled": true,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	if bytes.Contains(rr.Body.Bytes(), []byte("super-secret-xyz")) {
		t.Fatal("SIEM secret leaked in POST response")
	}
	rr = doJSON(t, srv, "GET", "/v1/sinks", "admin-tok", nil)
	if bytes.Contains(rr.Body.Bytes(), []byte("super-secret-xyz")) {
		t.Fatal("SIEM secret leaked in GET response")
	}
}

func TestAllSixAcceptanceCriteria(t *testing.T) {
	dir := t.TempDir()
	srv, st, wl, _ := newTestServer(t, dir)

	now := time.Now().UTC()
	doc1Hash := crypto.SHA256Hex([]byte("clean-policy-doc-1"))
	doc2Hash := crypto.SHA256Hex([]byte("sensitive-hr-doc-2"))

	// Seed two Docket records with different classifications & expiries
	rr := doJSON(t, srv, "POST", "/v1/trust/docket", "admin-tok", map[string]any{
		"docket_id":      "docket-doc-1",
		"content_sha256": doc1Hash,
		"classification": "INTERNAL",
		"handling_terms": []string{"INTERNAL_ONLY"},
		"expires_at":     now.Add(48 * time.Hour),
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("docket 1: %d %s", rr.Code, rr.Body.String())
	}
	earlyExpiry := now.Add(6 * time.Hour).Truncate(time.Second)
	rr = doJSON(t, srv, "POST", "/v1/trust/docket", "admin-tok", map[string]any{
		"docket_id":      "docket-doc-2",
		"content_sha256": doc2Hash,
		"classification": "RESTRICTED",
		"handling_terms": []string{"NO_TRAINING", "PII_MASKED"},
		"expires_at":     earlyExpiry,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("docket 2: %d %s", rr.Code, rr.Body.String())
	}

	// AT-4: Inheritance — derive chunk from both docs with contrary caller assertions
	chunkHash := crypto.SHA256Hex([]byte("chunk-bytes-001"))
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "chunk",
			ContentSHA256: chunkHash,
			SizeBytes:     15,
			Locator:       &record.Locator{System: "chunkstore", Store: "s3", Key: "chunks/001"},
		},
		Sources: []record.SourceRef{
			{RefType: "docket_record", RefID: "docket-doc-1", ContentSHA256: doc1Hash},
			{RefType: "docket_record", RefID: "docket-doc-2", ContentSHA256: doc2Hash},
		},
		Transform: record.Transform{
			Class:          "chunk",
			Transformer:    record.Transformer{ServiceID: "splitter-svc", ServiceVersion: "1.0.0"},
			PipelineRunID:  "run-001",
			ParametersHash: crypto.SHA256Hex([]byte(`{"chunk_size":512}`)),
		},
		Authority:              record.Authority{Type: "human", Ref: "job-1", HumanID: "alice@g1163rt.ai"},
		AssertedClassification: "PUBLIC", // must be ignored!
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("chunk sign failed: %d %s", rr.Code, rr.Body.String())
	}
	var chunkRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &chunkRec)
	if chunkRec.Payload.Classification.Level != "RESTRICTED" {
		t.Fatalf("AT-4 failed: expected RESTRICTED, got %s", chunkRec.Payload.Classification.Level)
	}
	if !chunkRec.Payload.Validity.ExpiresAt.Equal(earlyExpiry) {
		t.Fatalf("AT-4 failed: expected earliest expiry %s, got %s", earlyExpiry, chunkRec.Payload.Validity.ExpiresAt)
	}

	// Embed -> Summary -> Memory Entry chain
	vecHash := crypto.VectorSHA256Hex([]float32{0.1, 0.2, 0.3, 0.4})
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: vecHash,
			SizeBytes:     20,
			Locator:       &record.Locator{System: "qdrant", Store: "docs_col", Key: "vec-001"},
		},
		Sources: []record.SourceRef{
			{RefType: "derivation_record", RefID: chunkRec.Payload.RecordID, ContentSHA256: chunkHash},
		},
		Transform: record.Transform{
			Class: "embed",
			Transformer: record.Transformer{
				ServiceID: "embed-svc", ServiceVersion: "1.0.0",
				ModelID: strPtr("text-embedding-3-large"), ModelVersion: strPtr("2026-01"),
			},
			PipelineRunID:  "run-002",
			ParametersHash: crypto.SHA256Hex([]byte(`{"dim":4}`)),
		},
		Authority: record.Authority{Type: "execution_grant", Ref: "combine-grant-42", HumanID: "alice@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("embed sign failed: %d %s", rr.Code, rr.Body.String())
	}
	var embedRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &embedRec)

	summaryHash := crypto.SHA256Hex([]byte("executive-summary-of-docs"))
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "summary",
			ContentSHA256: summaryHash,
			SizeBytes:     25,
			Locator:       &record.Locator{System: "pgvector", Store: "summaries", Key: "sum-001"},
		},
		Sources: []record.SourceRef{
			{RefType: "derivation_record", RefID: embedRec.Payload.RecordID, ContentSHA256: vecHash},
		},
		Transform: record.Transform{
			Class: "summarize",
			Transformer: record.Transformer{
				ServiceID: "summarizer-svc", ServiceVersion: "2.1.0",
				ModelID: strPtr("gemini-2.5-pro"), ModelVersion: strPtr("2026-05"),
			},
			PipelineRunID:  "run-003",
			ParametersHash: crypto.SHA256Hex([]byte(`{"prompt_v":3}`)),
		},
		Authority: record.Authority{Type: "delegation", Ref: "hb-deleg-99", HumanID: "bob@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("summary sign failed: %d %s", rr.Code, rr.Body.String())
	}
	var sumRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &sumRec)

	memHash := crypto.SHA256Hex([]byte("agent-memory-fact-001"))
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "memory_entry",
			ContentSHA256: memHash,
			SizeBytes:     21,
			Locator:       &record.Locator{System: "langgraph", Store: "agent_mem", Key: "mem-001"},
		},
		Sources: []record.SourceRef{
			{RefType: "derivation_record", RefID: sumRec.Payload.RecordID, ContentSHA256: summaryHash},
		},
		Transform: record.Transform{
			Class: "memory_write",
			Transformer: record.Transformer{
				ServiceID: "mem-writer", ServiceVersion: "1.0.0",
				ModelID: strPtr("gemini-2.5-flash"), ModelVersion: strPtr("2026-05"),
			},
			PipelineRunID:  "run-004",
			ParametersHash: crypto.SHA256Hex([]byte(`{"namespace":"ops"}`)),
		},
		Authority: record.Authority{Type: "delegation", Ref: "hb-deleg-99", HumanID: "bob@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("memory sign failed: %d %s", rr.Code, rr.Body.String())
	}
	var memRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &memRec)

	// AT-2: Auditor's summary — resolve full ancestry from summary record alone
	rr = doJSON(t, srv, "GET", "/v1/ancestry/"+sumRec.Payload.RecordID, "auditor-tok", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("AT-2 ancestry failed: %d", rr.Code)
	}
	var tree verifier.AncestryNode
	_ = json.Unmarshal(rr.Body.Bytes(), &tree)
	if !tree.SignatureValid || tree.Authority.HumanID != "bob@g1163rt.ai" || *tree.Transform.Transformer.ModelID != "gemini-2.5-pro" {
		t.Fatalf("AT-2 mismatch: %+v", tree)
	}

	// AT-1 & AT-3: Poison docket-doc-2 -> revoke cascade -> every descendant (including memory_entry) fails verification
	rr = doJSON(t, srv, "POST", "/v1/revoke", "operator-tok", map[string]any{
		"source_ref":        "docket_record:docket-doc-2",
		"reason":            "poisoned source document discovered",
		"authorizing_human": "secops-lead@g1163rt.ai",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("AT-3 revoke failed: %d %s", rr.Code, rr.Body.String())
	}

	for _, id := range []string{chunkRec.Payload.RecordID, embedRec.Payload.RecordID, sumRec.Payload.RecordID, memRec.Payload.RecordID} {
		rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
			RecordID: id, EnforcementMode: "enforce", CallSite: "use",
		})
		var v verifier.Verdict
		_ = json.Unmarshal(rr.Body.Bytes(), &v)
		if v.Valid || v.Allowed {
			t.Fatalf("AT-1/AT-3 failed: descendant %s should fail verification after cascade", id)
		}
	}

	// AT-6: Unpapered refusal — enforce vs audit mode clearly distinguished
	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: memRec.Payload.RecordID, EnforcementMode: "audit", CallSite: "admission",
	})
	var auditV verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &auditV)
	if auditV.Valid || !auditV.Allowed || auditV.EnforcementMode != "audit" || auditV.FailedLink == nil {
		t.Fatalf("AT-6 audit mode mismatch: %+v", auditV)
	}

	// AT-5: Crash recovery — append a torn trailing WAL line (simulating SIGKILL mid-cascade), reopen store & verify
	st.Close()
	wl.Close()
	walFile, err := os.OpenFile(filepath.Join(dir, "pedigree.wal.ndjson"), os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = walFile.WriteString(`{"seq":999,"op":"cascade_commit","data":{"cascade_id":"torn-half-written`)
	_ = walFile.Close()

	srv2, st2, wl2, _ := newTestServer(t, dir)
	defer st2.Close()
	defer wl2.Close()

	if _, err := wl2.VerifyChain(); err != nil {
		t.Fatalf("AT-5 WORM chain failed after restart: %v", err)
	}
	rr = doJSON(t, srv2, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: memRec.Payload.RecordID, EnforcementMode: "enforce", CallSite: "use",
	})
	var v2 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &v2)
	if v2.Valid || v2.Allowed {
		t.Fatalf("AT-5 failed: cascade state lost after crash recovery")
	}
}
