package crypto

import (
	"path/filepath"
	"testing"
)

func TestUUIDv7Format(t *testing.T) {
	id := UUIDv7()
	if len(id) != 36 || id[14] != '7' {
		t.Fatalf("unexpected UUIDv7: %s", id)
	}
}

func TestCanonicalJSONDeterminism(t *testing.T) {
	a := map[string]any{"b": 2, "a": 1, "nested": map[string]any{"z": true, "m": "hi"}}
	b := map[string]any{"nested": map[string]any{"m": "hi", "z": true}, "a": 1, "b": 2}
	ca, err := CanonicalJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := CanonicalJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("canonical JSON mismatch: %s vs %s", ca, cb)
	}
}

func TestMerkleTreeAndInclusionProofs(t *testing.T) {
	leaves := [][]byte{
		[]byte("chunk-0"),
		[]byte("chunk-1"),
		[]byte("chunk-2"),
		[]byte("chunk-3"),
		[]byte("chunk-4"),
	}
	root := MerkleRoot(leaves)
	for i, leaf := range leaves {
		proof, err := MerkleInclusionProof(leaves, i)
		if err != nil {
			t.Fatalf("index %d: %v", i, err)
		}
		if !VerifyMerkleProof(leaf, proof, root) {
			t.Fatalf("proof failed for index %d", i)
		}
		if VerifyMerkleProof([]byte("tampered"), proof, root) {
			t.Fatalf("tampered leaf unexpectedly verified at index %d", i)
		}
	}
}

func TestVectorSHA256Determinism(t *testing.T) {
	h1 := VectorSHA256Hex([]float32{0.25, -0.5, 1.0})
	h2 := VectorSHA256Hex([]float32{0.25, -0.5, 1.0})
	h3 := VectorSHA256Hex([]float32{0.25, -0.5, 1.0001})
	if h1 != h2 {
		t.Fatalf("vector hash not deterministic")
	}
	if h1 == h3 {
		t.Fatalf("different vectors produced identical hash")
	}
}

func TestKeyRingRotationKeepsRetiredKeysVerifying(t *testing.T) {
	dir := t.TempDir()
	kr, err := LoadOrCreateKeyRing(filepath.Join(dir, "keys.json"), "test-core")
	if err != nil {
		t.Fatal(err)
	}
	_, oldKid, oldPriv := kr.ActiveSigningKey()
	env := SignDSSE("application/vnd.g1.derivation.v1+json", []byte(`{"ok":true}`), oldKid, oldPriv)

	newRec, err := kr.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if newRec.KeyID == oldKid {
		t.Fatal("rotation did not produce a new key_id")
	}

	// Reload from disk and verify old envelope still verifies via retired key
	kr2, err := LoadOrCreateKeyRing(filepath.Join(dir, "keys.json"), "test-core")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr2.VerifyDSSE(env); err != nil {
		t.Fatalf("retired key failed to verify old signature: %v", err)
	}
}
