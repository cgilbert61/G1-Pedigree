package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/g1163rt/g1-pedigree/internal/api"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/verifier"
)

func TestQuantizedVectorVerificationAllAcceptanceCriteria(t *testing.T) {
	srv, st, wl, _ := newTestServer(t, t.TempDir())
	defer st.Close()
	defer wl.Close()

	docHash := crypto.SHA256Hex([]byte("source-architecture-doc"))
	origVec := []float32{0.125, -0.5, 0.75, 0.25}
	diffVec := []float32{0.925, 0.4, -0.15, -0.85} // same dimension (4), genuinely different content

	origVecHash := crypto.VectorSHA256Hex(origVec)
	diffVecHash := crypto.VectorSHA256Hex(diffVec)
	sq8Scale, sq8Offset := float32(0.01), float32(-1.0)
	origSQ8Hash, err := crypto.SQ8VectorSHA256Hex(origVec, sq8Scale, sq8Offset)
	if err != nil {
		t.Fatal(err)
	}
	diffSQ8Hash, err := crypto.SQ8VectorSHA256Hex(diffVec, sq8Scale, sq8Offset)
	if err != nil {
		t.Fatal(err)
	}

	// Base float32 embedding record (no alternates)
	rr := doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: origVecHash,
			SizeBytes:     20,
			Locator:       &record.Locator{System: "qdrant", Store: "vecs", Key: "plain-1"},
		},
		Sources: []record.SourceRef{
			{RefType: "external", RefID: "doc:s3:corp:arch", ContentSHA256: docHash, DeclaredClassification: "INTERNAL"},
		},
		Transform: record.Transform{
			Class: "embed",
			Transformer: record.Transformer{
				ServiceID: "embed-svc", ServiceVersion: "1.0.0",
				ModelID: strPtr("text-embedding-3-large"), ModelVersion: strPtr("2026-01"),
			},
			PipelineRunID:  "run-q-1",
			ParametersHash: crypto.SHA256Hex([]byte(`{"dim":4}`)),
		},
		Authority: record.Authority{Type: "human", Ref: "job-1", HumanID: "alice@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("base embed failed: %d %s", rr.Code, rr.Body.String())
	}
	var baseEmbed record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &baseEmbed)

	// --- Task 1: Quantization as a mechanical transform class ("quantize") ---
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: origSQ8Hash,
			SizeBytes:     16,
			Locator:       &record.Locator{System: "qdrant", Store: "vecs_sq8", Key: "q-1"},
		},
		Sources: []record.SourceRef{
			{RefType: "derivation_record", RefID: baseEmbed.Payload.RecordID, ContentSHA256: origVecHash},
		},
		Transform: record.Transform{
			Class:          "quantize",
			Transformer:    record.Transformer{ServiceID: "quant-svc", ServiceVersion: "1.0.0"},
			PipelineRunID:  "run-q-2",
			ParametersHash: crypto.SHA256Hex([]byte(`{"method":"sq8","scale":0.01,"offset":-1.0}`)),
		},
		Authority: record.Authority{Type: "human", Ref: "job-2", HumanID: "alice@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Task 1 quantize sign failed: %d %s", rr.Code, rr.Body.String())
	}
	var quantRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &quantRec)

	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: quantRec.Payload.RecordID, ContentSHA256: origSQ8Hash, EnforcementMode: "enforce", CallSite: "use",
	})
	var v1 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &v1)
	if !v1.Valid || v1.VerificationBasis != verifier.BasisExactVector {
		t.Fatalf("Task 1 failed: expected valid exact-vector, got %+v", v1)
	}

	// --- Task 2: Declared alternate representations (SQ8 + PQ codebook check) ---
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: origVecHash,
			SizeBytes:     20,
			Locator:       &record.Locator{System: "qdrant", Store: "vecs_alt", Key: "alt-1"},
			AlternateRepresentations: []record.AlternateRepresentation{
				{
					Method:        "sq8",
					Parameters:    map[string]any{"scale": 0.01, "offset": -1.0},
					ContentSHA256: origSQ8Hash,
				},
			},
		},
		Sources: []record.SourceRef{
			{RefType: "external", RefID: "doc:s3:corp:arch", ContentSHA256: docHash, DeclaredClassification: "INTERNAL"},
		},
		Transform: record.Transform{
			Class: "embed",
			Transformer: record.Transformer{
				ServiceID: "embed-svc", ServiceVersion: "1.0.0",
				ModelID: strPtr("text-embedding-3-large"), ModelVersion: strPtr("2026-01"),
			},
			PipelineRunID:  "run-q-3",
			ParametersHash: crypto.SHA256Hex([]byte(`{"dim":4}`)),
		},
		Authority: record.Authority{Type: "human", Ref: "job-3", HumanID: "alice@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Task 2 alt embed failed: %d %s", rr.Code, rr.Body.String())
	}
	var altRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &altRec)

	// SQ8 read against record WITH alternate -> passes with basis alternate-representation
	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: altRec.Payload.RecordID, ContentSHA256: origSQ8Hash, EnforcementMode: "enforce", CallSite: "use",
	})
	var v2 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &v2)
	if !v2.Valid || v2.VerificationBasis != verifier.BasisAlternateRepresentation || v2.MatchedRepresentation != "sq8" {
		t.Fatalf("Task 2 failed: expected alternate-representation (sq8), got %+v", v2)
	}

	// Same SQ8 read against baseEmbed (WITHOUT alternate) -> fails closed!
	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: baseEmbed.Payload.RecordID, ContentSHA256: origSQ8Hash, EnforcementMode: "enforce", CallSite: "use",
	})
	var v2NoAlt verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &v2NoAlt)
	if v2NoAlt.Valid || v2NoAlt.Allowed || v2NoAlt.FailedLink.Code != "CONTENT_HASH_MISMATCH" {
		t.Fatalf("Task 2 negative failed: expected CONTENT_HASH_MISMATCH without alternate, got %+v", v2NoAlt)
	}

	// PQ alternate without codebook_sha256 in sources[] must be rejected
	codebookHash := crypto.SHA256Hex([]byte("pq-codebook-v1"))
	pqHash, _ := crypto.PQVectorSHA256Hex([]uint8{1, 2, 3, 4}, codebookHash)
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: origVecHash,
			SizeBytes:     20,
			AlternateRepresentations: []record.AlternateRepresentation{
				{Method: "pq", Parameters: map[string]any{"m": 4}, ContentSHA256: pqHash, CodebookSHA256: codebookHash},
			},
		},
		Sources: []record.SourceRef{
			{RefType: "external", RefID: "doc:s3:corp:arch", ContentSHA256: docHash, DeclaredClassification: "INTERNAL"},
		},
		Transform: record.Transform{
			Class: "embed",
			Transformer: record.Transformer{
				ServiceID: "embed-svc", ServiceVersion: "1.0.0",
				ModelID: strPtr("text-embedding-3-large"), ModelVersion: strPtr("2026-01"),
			},
			PipelineRunID:  "run-q-pq-bad",
			ParametersHash: crypto.SHA256Hex([]byte(`{"dim":4}`)),
		},
		Authority: record.Authority{Type: "human", Ref: "job-pq", HumanID: "alice@g1163rt.ai"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when PQ codebook_sha256 is missing from sources[], got %d", rr.Code)
	}

	// --- Task 3: Chain-anchored basis for store-internal quantization ---
	chainLoc := record.Locator{System: "qdrant", Store: "vecs_internal_pq", Key: "ipq-1"}
	rr = doJSON(t, srv, "POST", "/v1/sign", "pipeline-tok", api.SignRequest{
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: origVecHash,
			SizeBytes:     20,
			Locator:       &chainLoc,
			StoreQuantization: &record.StoreQuantizationConfig{
				StoreSystem: "qdrant",
				Method:      "pq_internal",
				Parameters:  map[string]any{"compression": "x16"},
			},
		},
		Sources: []record.SourceRef{
			{RefType: "external", RefID: "doc:s3:corp:arch", ContentSHA256: docHash, DeclaredClassification: "INTERNAL"},
		},
		Transform: record.Transform{
			Class: "embed",
			Transformer: record.Transformer{
				ServiceID: "embed-svc", ServiceVersion: "1.0.0",
				ModelID: strPtr("text-embedding-3-large"), ModelVersion: strPtr("2026-01"),
			},
			PipelineRunID:  "run-q-4",
			ParametersHash: crypto.SHA256Hex([]byte(`{"dim":4}`)),
		},
		Authority: record.Authority{Type: "human", Ref: "job-4", HumanID: "alice@g1163rt.ai"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Task 3 chain-anchored embed failed: %d %s", rr.Code, rr.Body.String())
	}
	var chainRec record.StoredRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &chainRec)

	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID:           chainRec.Payload.RecordID,
		Locator:            &chainLoc,
		AllowChainAnchored: true,
		EnforcementMode:    "enforce",
		CallSite:           "use",
	})
	var v3 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &v3)
	if !v3.Valid || v3.VerificationBasis != verifier.BasisChainAnchored || !strings.Contains(v3.BasisNotice, "not the returned vector's bytes") {
		t.Fatalf("Task 3 failed: expected chain-anchored verdict with notice, got %+v", v3)
	}

	// Verify Papers View labels chain-anchored clearly and never renders it as exact
	rrPapersText := doJSON(t, srv, "GET", "/v1/papers/"+chainRec.Payload.RecordID+"?format=text", "auditor-tok", nil)
	if rrPapersText.Code != http.StatusOK || !strings.Contains(rrPapersText.Body.String(), "chain-anchored") || strings.Contains(rrPapersText.Body.String(), "exact-vector") {
		t.Fatalf("Task 3 text papers view invalid:\n%s", rrPapersText.Body.String())
	}
	rrPapersHTML := doJSON(t, srv, "GET", "/v1/papers/"+chainRec.Payload.RecordID+"?format=html", "auditor-tok", nil)
	if rrPapersHTML.Code != http.StatusOK || !strings.Contains(rrPapersHTML.Body.String(), `data-basis="chain-anchored"`) || strings.Contains(rrPapersHTML.Body.String(), "exact-vector") {
		t.Fatalf("Task 3 HTML papers view invalid:\n%s", rrPapersHTML.Body.String())
	}

	// --- Acceptance #4: Genuinely different vector (same dimension, different content) fails on EVERY basis ---
	// 4a. exact-vector basis
	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: quantRec.Payload.RecordID, ContentSHA256: diffSQ8Hash, EnforcementMode: "enforce",
	})
	var vd1 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &vd1)
	if vd1.Valid || vd1.Allowed {
		t.Fatalf("Acceptance #4 failed on exact-vector: %+v", vd1)
	}

	// 4b. alternate-representation basis
	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: altRec.Payload.RecordID, ContentSHA256: diffSQ8Hash, EnforcementMode: "enforce",
	})
	var vd2 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &vd2)
	if vd2.Valid || vd2.Allowed {
		t.Fatalf("Acceptance #4 failed on alternate-representation: %+v", vd2)
	}

	// 4c. chain-anchored basis (mismatched content hash MUST NOT silently fall back to chain-anchored!)
	rr = doJSON(t, srv, "POST", "/v1/verify", "verifier-tok", verifier.VerifyRequest{
		RecordID: chainRec.Payload.RecordID, Locator: &chainLoc, ContentSHA256: diffVecHash, AllowChainAnchored: true, EnforcementMode: "enforce",
	})
	var vd3 verifier.Verdict
	_ = json.Unmarshal(rr.Body.Bytes(), &vd3)
	if vd3.Valid || vd3.Allowed || vd3.FailedLink.Code != "CONTENT_HASH_MISMATCH" {
		t.Fatalf("Acceptance #4 failed on chain-anchored (silent fallback!): %+v", vd3)
	}
}
