package pipeline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
)

func TestPipeline_CleanChain_UnpaperedGate_And_TransitiveRevocation(t *testing.T) {
	dir := t.TempDir()

	// 0. Generate dual signing keypair (Ed25519 + ML-DSA-65 FIPS 204)
	keyPath := filepath.Join(dir, "pedigree-keys.json")
	pubPath := filepath.Join(dir, "pedigree-pub.json")
	kr, err := crypto.LoadOrCreateKeyRing(keyPath, "test-pipeline")
	if err != nil {
		t.Fatalf("LoadOrCreateKeyRing: %v", err)
	}
	if err := SavePublicBundle(kr, pubPath); err != nil {
		t.Fatalf("SavePublicBundle: %v", err)
	}

	// 1. Create source document + papered Docket record (zero runtime dependency on Docket)
	docBytes := []byte("Q4 financial policy document v1")
	docSHA := crypto.SHA256Hex(docBytes)
	docPath := filepath.Join(dir, "docs-q4.txt")
	_ = os.WriteFile(docPath, docBytes, 0o600)

	docketRec := record.DocketRecord{
		DocketID:       "docket-doc-q4-001",
		ContentSHA256:  docSHA,
		Classification: "CONFIDENTIAL",
		HandlingTerms:  []string{"no-external-training", "retention-90d"},
		IssuedAt:       time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(30 * 24 * time.Hour),
	}
	docketPath := filepath.Join(dir, "docket-q4.json")
	db, _ := json.MarshalIndent(docketRec, "", "  ")
	_ = os.WriteFile(docketPath, db, 0o600)

	// 2. Stage 1: documents -> chunks
	chunkBytes := []byte(`["chunk-1: Q4 financial policy"]`)
	chunkSHA := crypto.SHA256Hex(chunkBytes)
	chunkPath := filepath.Join(dir, "chunks.json")
	_ = os.WriteFile(chunkPath, chunkBytes, 0o600)

	m1Path := filepath.Join(dir, "manifest-chunks.json")
	m1, _ := json.MarshalIndent(Manifest{
		Transformation: Transformation{Tool: "doc-chunker", Version: "1.2.0"},
		Inputs: []ManifestInput{{
			Locator:   "docs-q4.txt",
			SHA256:    docSHA,
			RecordRef: "docket-q4.json",
		}},
		Outputs: []ManifestOutput{{
			Locator:       "chunks.json",
			SHA256:        chunkSHA,
			ArtifactClass: "chunk",
		}},
	}, "", "  ")
	_ = os.WriteFile(m1Path, m1, 0o600)

	res1, err := Attest(AttestOptions{
		ManifestPath: m1Path,
		KeyRing:      kr,
		FailOn:       "unpapered",
		RunContext:   RunContext{Repo: "acme/rag-pipeline", Commit: "abc1234", RunID: "101", Human: "alice"},
	})
	if err != nil || res1.GateBreach || !res1.Signed {
		t.Fatalf("Stage 1 attest failed: err=%v breach=%v signed=%v reason=%s", err, res1.GateBreach, res1.Signed, res1.GateReason)
	}
	if res1.Payload.InheritedClassification != "CONFIDENTIAL" {
		t.Fatalf("expected inherited classification CONFIDENTIAL, got %q", res1.Payload.InheritedClassification)
	}
	rec1Path := filepath.Join(dir, "rec-chunks.dsse.json")
	env1Bytes, _ := json.MarshalIndent(res1.Envelope, "", "  ")
	_ = os.WriteFile(rec1Path, env1Bytes, 0o600)

	// 3. Stage 2: chunks -> embeddings (with model name/version)
	embBytes := []byte(`[0.12, -0.45, 0.88]`)
	embSHA := crypto.SHA256Hex(embBytes)
	embPath := filepath.Join(dir, "embeddings.json")
	_ = os.WriteFile(embPath, embBytes, 0o600)

	m2Path := filepath.Join(dir, "manifest-embeddings.json")
	m2, _ := json.MarshalIndent(Manifest{
		Transformation: Transformation{
			Tool:         "embed-runner",
			Version:      "2.0.0",
			ModelName:    "text-embedding-3-large",
			ModelVersion: "2026-01",
		},
		Inputs: []ManifestInput{{
			Locator:   "chunks.json",
			SHA256:    chunkSHA,
			RecordRef: "rec-chunks.dsse.json",
			Terms:     []string{"internal-rag-only"},
		}},
		Outputs: []ManifestOutput{{
			Locator:       "embeddings.json",
			SHA256:        embSHA,
			ArtifactClass: "embedding",
		}},
	}, "", "  ")
	_ = os.WriteFile(m2Path, m2, 0o600)

	res2, err := Attest(AttestOptions{
		ManifestPath: m2Path,
		KeyRing:      kr,
		FailOn:       "unpapered",
		RunContext:   RunContext{Repo: "acme/rag-pipeline", Commit: "abc1234", RunID: "102", Human: "alice"},
	})
	if err != nil || res2.GateBreach || !res2.Signed {
		t.Fatalf("Stage 2 attest failed: err=%v breach=%v signed=%v", err, res2.GateBreach, res2.Signed)
	}
	// Terms inherited monotonically (never freer than sources)
	termsJoined := strings.Join(res2.Payload.InheritedTerms, ",")
	if !strings.Contains(termsJoined, "no-external-training") || !strings.Contains(termsJoined, "internal-rag-only") {
		t.Fatalf("expected inherited terms from both docket and stage 2, got %v", res2.Payload.InheritedTerms)
	}
	rec2Path := filepath.Join(dir, "rec-embeddings.dsse.json")
	env2Bytes, _ := json.MarshalIndent(res2.Envelope, "", "  ")
	_ = os.WriteFile(rec2Path, env2Bytes, 0o600)

	// Verify Stage 2 record cleanly with named human
	ver2, err := VerifyRecord(rec2Path, pubPath, "")
	if err != nil || !ver2.Valid || ver2.Human != "alice" || ver2.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("expected Stage 2 verification valid with human=alice, got err=%v rep=%+v", err, ver2)
	}

	// 4. Unpapered input test: recorded as unpapered and blocked by --fail-on unpapered
	mUnpPath := filepath.Join(dir, "manifest-unpapered.json")
	mUnp, _ := json.MarshalIndent(Manifest{
		Transformation: Transformation{Tool: "doc-chunker", Version: "1.2.0"},
		Inputs: []ManifestInput{{
			Locator: "docs-q4.txt",
			SHA256:  docSHA, // no record_ref -> unpapered!
		}},
		Outputs: []ManifestOutput{{
			Locator: "chunks.json",
			SHA256:  chunkSHA,
		}},
	}, "", "  ")
	_ = os.WriteFile(mUnpPath, mUnp, 0o600)

	resUnp, err := Attest(AttestOptions{
		ManifestPath: mUnpPath,
		KeyRing:      kr,
		FailOn:       "unpapered",
		RunContext:   RunContext{Human: "bob"},
	})
	if err != nil {
		t.Fatalf("unpapered attest returned unexpected err: %v", err)
	}
	if !resUnp.GateBreach || resUnp.Signed {
		t.Fatalf("expected --fail-on unpapered to breach and NOT sign, got breach=%v signed=%v", resUnp.GateBreach, resUnp.Signed)
	}
	if len(resUnp.Payload.UnpaperedInputs) != 1 || resUnp.Payload.UnpaperedInputs[0] != "docs-q4.txt" {
		t.Fatalf("expected docs-q4.txt recorded as unpapered, got %v", resUnp.Payload.UnpaperedInputs)
	}

	// 5. Revoke original source -> MUST fail verify for EVERY descendant (rec1 AND rec2) AND block next run under --fail-on revoked
	revPath := filepath.Join(dir, "revocations.json")
	revBytes, _ := json.MarshalIndent(RevocationList{
		Revoked: []RevocationEntry{{
			Ref:    "docket-doc-q4-001",
			SHA256: docSHA,
			Reason: "GDPR erasure request #441",
		}},
	}, "", "  ")
	_ = os.WriteFile(revPath, revBytes, 0o600)

	for _, descRec := range []string{rec1Path, rec2Path} {
		vRep, err := VerifyRecord(descRec, pubPath, revPath)
		if err != nil {
			t.Fatalf("VerifyRecord(%s) error: %v", descRec, err)
		}
		if vRep.Valid {
			t.Fatalf("descendant %s MUST fail verification when ancestor source is revoked", descRec)
		}
	}

	resRevRun, err := Attest(AttestOptions{
		ManifestPath:    m2Path,
		RevocationsPath: revPath,
		KeyRing:         kr,
		FailOn:          "revoked",
		RunContext:      RunContext{Human: "alice"},
	})
	if err != nil {
		t.Fatalf("revoked attest unexpected err: %v", err)
	}
	if !resRevRun.GateBreach || resRevRun.Signed {
		t.Fatalf("expected --fail-on revoked to breach and NOT sign, got breach=%v signed=%v", resRevRun.GateBreach, resRevRun.Signed)
	}
}
