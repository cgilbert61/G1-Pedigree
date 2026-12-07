package crypto_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/g1163rt/g1-pedigree/internal/cascade"
	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/internal/worm"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/verifier"
)

func TestStep0GoldenVectorFIPS204(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal pk: %v", err)
	}
	pkHash := sha256.Sum256(pkBytes)
	const expectedPKSHA256 = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
	if hex.EncodeToString(pkHash[:]) != expectedPKSHA256 {
		t.Fatalf("pk sha256 mismatch: got %x want %s", pkHash, expectedPKSHA256)
	}

	pae := crypto.DSSEPAE(
		"application/vnd.g1163rt.dual-signing-vector.v1+json",
		[]byte(`{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}`),
	)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, pae, nil, false, sig); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sigHash := sha256.Sum256(sig)
	const expectedSigSHA256 = "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
	if hex.EncodeToString(sigHash[:]) != expectedSigSHA256 {
		t.Fatalf("det sig sha256 mismatch: got %x want %s", sigHash, expectedSigSHA256)
	}
	if !mldsa65.Verify(pk, pae, nil, sig) {
		t.Fatal("golden vector verify failed")
	}
	if mldsa65.Verify(pk, pae, []byte("non-empty"), sig) {
		t.Fatal("non-empty ctx must fail verification")
	}
}

func TestDualSigningAcceptanceAllChecks(t *testing.T) {
	dir := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyRing(filepath.Join(dir, "keyring.json"), "pedigree-test")
	if err != nil {
		t.Fatalf("LoadOrCreateKeyRing: %v", err)
	}

	// 1. Dual-signed artifact verifies at dual-verified
	payloadDual := []byte(`{"record_id":"r1","signing_profile":"dual:ed25519+ml-dsa-65"}`)
	envDual, err := kr.SignDSSEDual(record.PayloadTypeDerivationV1, payloadDual)
	if err != nil {
		t.Fatalf("SignDSSEDual: %v", err)
	}
	if len(envDual.Signatures) != 2 {
		t.Fatalf("expected 2 signatures, got %d", len(envDual.Signatures))
	}
	res, err := kr.VerifyDSSEWithPolicy(envDual, false)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("dual verify failed: res=%+v err=%v", res, err)
	}

	// 2. Tampering with Ed25519 signature fails
	tamperedEd := envDual
	tamperedEd.Signatures = append([]crypto.DSSESignature(nil), envDual.Signatures...)
	edRaw, _ := base64.StdEncoding.DecodeString(tamperedEd.Signatures[0].Sig)
	edRaw[0] ^= 0x01
	tamperedEd.Signatures[0].Sig = base64.StdEncoding.EncodeToString(edRaw)
	res, err = kr.VerifyDSSEWithPolicy(tamperedEd, false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidEd25519 {
		t.Fatalf("expected dual-invalid-ed25519, got res=%+v err=%v", res, err)
	}

	// 3. Tampering with ML-DSA-65 signature fails
	tamperedPQ := envDual
	tamperedPQ.Signatures = append([]crypto.DSSESignature(nil), envDual.Signatures...)
	pqRaw, _ := base64.StdEncoding.DecodeString(tamperedPQ.Signatures[1].Sig)
	pqRaw[0] ^= 0x01
	tamperedPQ.Signatures[1].Sig = base64.StdEncoding.EncodeToString(pqRaw)
	res, err = kr.VerifyDSSEWithPolicy(tamperedPQ, false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidMLDSA {
		t.Fatalf("expected dual-invalid-mldsa, got res=%+v err=%v", res, err)
	}

	// 4. Artifact claiming dual but missing ML-DSA-65 fails closed
	missingPQ := envDual
	missingPQ.Signatures = []crypto.DSSESignature{envDual.Signatures[0]}
	res, err = kr.VerifyDSSEWithPolicy(missingPQ, false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualMissingMLDSA {
		t.Fatalf("expected dual-missing-mldsa, got res=%+v err=%v", res, err)
	}

	// 5. Legacy single-signed artifact verifies at single-verified
	_, edKID, edPriv := kr.ActiveSigningKey()
	payloadLegacy := []byte(`{"record_id":"r-legacy"}`)
	envLegacy := crypto.SignDSSE(record.PayloadTypeDerivationV1, payloadLegacy, edKID, edPriv)
	res, err = kr.VerifyDSSEWithPolicy(envLegacy, false)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisSingleVerified {
		t.Fatalf("expected single-verified, got res=%+v err=%v", res, err)
	}

	// 6. With require_dual=true, single-signed artifact is rejected
	res, err = kr.VerifyDSSEWithPolicy(envLegacy, true)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualRequired {
		t.Fatalf("expected dual-required, got res=%+v err=%v", res, err)
	}

	// 7. Overlapping dual keypair rotation preserves verification of pre-rotation dual & legacy artifacts
	if _, err := kr.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	res, err = kr.VerifyDSSEWithPolicy(envDual, true)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("pre-rotation dual verify failed after Rotate: res=%+v err=%v", res, err)
	}
	res, err = kr.VerifyDSSEWithPolicy(envLegacy, false)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisSingleVerified {
		t.Fatalf("pre-rotation legacy verify failed after Rotate: res=%+v err=%v", res, err)
	}
}

func TestVerdictSignatureBasisIndependentFromVerificationBasis(t *testing.T) {
	dir := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyRing(filepath.Join(dir, "keyring.json"), "pedigree-test")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	st, err := store.OpenWALStore(dir, kr)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	wl, err := worm.Open(dir, kr, nil)
	if err != nil {
		t.Fatalf("worm: %v", err)
	}
	defer wl.Close()

	now := time.Now().UTC()
	vec := []float32{0.1, 0.2, 0.3, 0.4}
	vecHash := crypto.VectorSHA256Hex(vec)
	sq8Hash, err := crypto.SQ8VectorSHA256Hex(vec, 0.01, 0.0)
	if err != nil {
		t.Fatalf("sq8: %v", err)
	}
	src := record.SourceRef{
		RefType:                "external",
		RefID:                  "doc-1",
		ContentSHA256:          crypto.SHA256Hex([]byte("src")),
		DeclaredClassification: "INTERNAL",
	}
	srcRoot, _ := record.ComputeSourcesRoot([]record.SourceRef{src})
	model := "embed-v1"
	signerID, edKID, _ := kr.ActiveSigningKey()
	payload := record.DerivationPayload{
		RecordID:       crypto.UUIDv7(),
		RecordVersion:  1,
		SigningProfile: crypto.SigningProfileDual,
		Derivative: record.Derivative{
			ArtifactClass: "embedding",
			ContentSHA256: vecHash,
			BatchMode:     "single",
			SizeBytes:     16,
			AlternateRepresentations: []record.AlternateRepresentation{
				{Method: "sq8", Parameters: map[string]any{"scale": 0.01}, ContentSHA256: sq8Hash},
			},
		},
		Sources:     []record.SourceRef{src},
		SourcesRoot: srcRoot,
		SourceCount: 1,
		Transform: record.Transform{
			Class:          "embed",
			Transformer:    record.Transformer{ServiceID: "svc", ServiceVersion: "1.0", ModelID: &model},
			PipelineRunID:  "run-1",
			ParametersHash: crypto.SHA256Hex([]byte("params")),
		},
		Authority:      record.Authority{Type: "human", Ref: "h1", HumanID: "alice"},
		Classification: record.Classification{Level: "INTERNAL", HandlingTerms: []string{}, ProvenanceBasis: "declared"},
		Validity:       record.Validity{IssuedAt: now, ExpiresAt: now.Add(24 * time.Hour), ExpiryBasis: "defaulted"},
		Signer:         record.Signer{SignerID: signerID, KeyID: edKID},
	}
	raw, _ := crypto.CanonicalJSON(payload)
	env, err := kr.SignDSSEDual(record.PayloadTypeDerivationV1, raw)
	if err != nil {
		t.Fatalf("SignDSSEDual: %v", err)
	}
	if _, err := st.PutRecord(env, payload); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	eng := verifier.NewEngine(st, kr, 32)
	// Exact vector -> verification_basis=exact-vector AND signature_basis=dual-verified
	vExact := eng.Verify(verifier.VerifyRequest{RecordID: payload.RecordID, ContentSHA256: vecHash, RequireDual: true})
	if !vExact.Valid || vExact.VerificationBasis != verifier.BasisExactVector || vExact.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("unexpected exact verdict: %+v", vExact)
	}
	// Alternate representation -> verification_basis=alternate-representation AND signature_basis=dual-verified
	vAlt := eng.Verify(verifier.VerifyRequest{RecordID: payload.RecordID, ContentSHA256: sq8Hash, RequireDual: true})
	if !vAlt.Valid || vAlt.VerificationBasis != verifier.BasisAlternateRepresentation || vAlt.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("unexpected alt verdict: %+v", vAlt)
	}

	// Deletion proof is dual-signed too
	cs := cascade.NewService(st, wl, kr)
	cr, err := cs.Revoke("external:doc-1", "test revoke", "alice")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	dpRes, err := kr.VerifyDSSEWithPolicy(cr.DeletionProof, true)
	if err != nil || dpRes.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("deletion proof not dual-verified: res=%+v err=%v", dpRes, err)
	}
}

func TestWORMMixedLegacyAndDualChain(t *testing.T) {
	dir := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyRing(filepath.Join(dir, "keyring.json"), "pedigree-worm-test")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	// Manually write a legacy single-signed WORM entry at seq 1
	wormPath := filepath.Join(dir, "evidence.worm.ndjson")
	now := time.Now().UTC()
	legacyPayload := map[string]any{"event": "legacy_boot"}
	canon, _ := crypto.CanonicalJSON(legacyPayload)
	entryID := crypto.UUIDv7()
	preimage := "1|" + entryID + "|" + now.Format(time.RFC3339Nano) + "|legacy_event|" + worm.GenesisHash + "|" + string(canon)
	entryHash := crypto.SHA256Hex([]byte(preimage))
	edKID, edSig := kr.SignBytes([]byte(entryHash))
	legacyEntry := worm.Entry{
		Seq:       1,
		EntryID:   entryID,
		Timestamp: now,
		EventType: "legacy_event",
		PrevHash:  worm.GenesisHash,
		EntryHash: entryHash,
		KeyID:     edKID,
		Signature: edSig,
		Payload:   legacyPayload,
	}
	raw, _ := json.Marshal(legacyEntry)
	if err := os.WriteFile(wormPath, append(raw, '\n'), 0o640); err != nil {
		t.Fatalf("write legacy worm: %v", err)
	}

	// Open WORM log, append dual-signed entry at seq 2, and verify mixed chain end-to-end
	wl, err := worm.Open(dir, kr, nil)
	if err != nil {
		t.Fatalf("worm.Open on legacy entry: %v", err)
	}
	e2, err := wl.Append("dual_event", map[string]any{"event": "post_quantum_upgrade"})
	if err != nil {
		t.Fatalf("worm.Append: %v", err)
	}
	if e2.SigningProfile != crypto.SigningProfileDual || e2.MLDSASignature == "" {
		t.Fatalf("expected dual-signed WORM entry, got %+v", e2)
	}
	n, bases, err := wl.VerifyChainWithPolicy(false)
	if err != nil || n != 2 || bases[0] != crypto.SignatureBasisSingleVerified || bases[1] != crypto.SignatureBasisDualVerified {
		t.Fatalf("mixed WORM chain verify failed: n=%d bases=%v err=%v", n, bases, err)
	}
	// With require_dual=true, mixed chain containing legacy entry must be rejected
	if _, _, err := wl.VerifyChainWithPolicy(true); err == nil {
		t.Fatal("expected VerifyChainWithPolicy(true) to reject legacy entry")
	}
	_ = wl.Close()

	// Re-open from disk to prove persistence & replay across mixed chain
	wl2, err := worm.Open(dir, kr, nil)
	if err != nil {
		t.Fatalf("reopen mixed WORM: %v", err)
	}
	defer wl2.Close()
	if n2, err := wl2.VerifyChain(); err != nil || n2 != 2 {
		t.Fatalf("reopened mixed WORM chain verify failed: n=%d err=%v", n2, err)
	}
}
