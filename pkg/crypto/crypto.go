package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	AlgEd25519 = "Ed25519"
	AlgMLDSA65 = "ML-DSA-65"

	SigningProfileDual = "dual:ed25519+ml-dsa-65"

	SignatureBasisDualVerified       = "dual-verified"
	SignatureBasisSingleVerified     = "single-verified"
	SignatureBasisDualRequired       = "dual-required"
	SignatureBasisDualMissingMLDSA   = "dual-missing-mldsa"
	SignatureBasisDualMissingEd25519 = "dual-missing-ed25519"
	SignatureBasisDualInvalidMLDSA   = "dual-invalid-mldsa"
	SignatureBasisDualInvalidEd25519 = "dual-invalid-ed25519"
	SignatureBasisSingleInvalid      = "single-invalid"
	SignatureBasisUnsupportedProfile = "unsupported-signing-profile"
)

// UUIDv7 generates a time-ordered RFC 9562 UUIDv7 string.
func UUIDv7() string {
	var b [16]byte
	ms := uint64(time.Now().UTC().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)

	_, _ = rand.Read(b[6:])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// SHA256Hex returns lowercase 64-char hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// VectorSHA256Hex computes the canonical SHA-256 of an IEEE 754 float32 embedding vector:
// uint32_le(dimension) || float32_le(v[0]) || ... || float32_le(v[n-1])
func VectorSHA256Hex(vec []float32) string {
	buf := make([]byte, 4+4*len(vec))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(vec)))
	for i, v := range vec {
		binary.LittleEndian.PutUint32(buf[4+4*i:8+4*i], math.Float32bits(v))
	}
	return SHA256Hex(buf)
}

// QuantizeSQ8 deterministically quantizes a float32 vector to SQ8 canonical bytes:
// uint32_le(dim) || float32_le(scale) || float32_le(offset) || uint8(q[0]) || ... || uint8(q[n-1])
// where q[i] = clamp(round((v[i] - offset) / scale), 0, 255).
func QuantizeSQ8(vec []float32, scale, offset float32) ([]byte, error) {
	if scale <= 0 {
		return nil, errors.New("sq8 scale must be > 0")
	}
	buf := make([]byte, 12+len(vec))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(vec)))
	binary.LittleEndian.PutUint32(buf[4:8], math.Float32bits(scale))
	binary.LittleEndian.PutUint32(buf[8:12], math.Float32bits(offset))
	for i, v := range vec {
		q := math.Round(float64(v-offset) / float64(scale))
		if q < 0 {
			q = 0
		} else if q > 255 {
			q = 255
		}
		buf[12+i] = byte(q)
	}
	return buf, nil
}

// SQ8VectorSHA256Hex returns the exact SHA-256 hex digest of the canonical SQ8 bytes.
func SQ8VectorSHA256Hex(vec []float32, scale, offset float32) (string, error) {
	b, err := QuantizeSQ8(vec, scale, offset)
	if err != nil {
		return "", err
	}
	return SHA256Hex(b), nil
}

// QuantizeBinary deterministically quantizes a float32 vector to packed binary bytes:
// uint32_le(dim) || float32_le(threshold) || packed_bits (LSB-first per byte).
func QuantizeBinary(vec []float32, threshold float32) []byte {
	numBytes := (len(vec) + 7) / 8
	buf := make([]byte, 8+numBytes)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(vec)))
	binary.LittleEndian.PutUint32(buf[4:8], math.Float32bits(threshold))
	for i, v := range vec {
		if v >= threshold {
			buf[8+i/8] |= 1 << uint(i%8)
		}
	}
	return buf
}

// BinaryVectorSHA256Hex returns the exact SHA-256 hex digest of the canonical binary quantized bytes.
func BinaryVectorSHA256Hex(vec []float32, threshold float32) string {
	return SHA256Hex(QuantizeBinary(vec, threshold))
}

// PQVectorSHA256Hex computes the canonical SHA-256 of PQ codes bound to a fixed codebook SHA-256:
// uint32_le(subvectors) || codebook_sha256_raw_32_bytes || uint8(code[0]) || ... || uint8(code[m-1])
func PQVectorSHA256Hex(codes []uint8, codebookSHA256 string) (string, error) {
	cbBytes, err := hex.DecodeString(codebookSHA256)
	if err != nil || len(cbBytes) != 32 {
		return "", errors.New("codebook_sha256 must be 64 lowercase hex chars")
	}
	buf := make([]byte, 4+32+len(codes))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(codes)))
	copy(buf[4:36], cbBytes)
	copy(buf[36:], codes)
	return SHA256Hex(buf), nil
}

// CanonicalJSON serializes any JSON-compatible value into compact RFC 8785-style
// canonical JSON with recursively sorted UTF-8 keys and no insignificant whitespace.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		// Normalize integer vs float representation
		if i, err := val.Int64(); err == nil {
			buf.WriteString(fmt.Sprintf("%d", i))
		} else if f, err := val.Float64(); err == nil {
			b, err := json.Marshal(f)
			if err != nil {
				return err
			}
			buf.Write(b)
		} else {
			buf.WriteString(val.String())
		}
	case string:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

// MerkleProofStep represents one sibling hash in an RFC 6962 Merkle inclusion proof.
type MerkleProofStep struct {
	Position string `json:"position"` // "left" or "right"
	Hash     string `json:"hash"`     // lowercase hex SHA-256
}

func merkleLeafHash(leaf []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func merkleNodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func largestPowerOfTwoLessThan(n int) int {
	k := 1
	for (k << 1) < n {
		k <<= 1
	}
	return k
}

func mth(leaves [][]byte) [32]byte {
	n := len(leaves)
	if n == 0 {
		return sha256.Sum256(nil)
	}
	if n == 1 {
		return merkleLeafHash(leaves[0])
	}
	k := largestPowerOfTwoLessThan(n)
	left := mth(leaves[:k])
	right := mth(leaves[k:])
	return merkleNodeHash(left, right)
}

// MerkleRoot computes the RFC 6962 domain-separated SHA-256 Merkle root hex string.
func MerkleRoot(leaves [][]byte) string {
	root := mth(leaves)
	return hex.EncodeToString(root[:])
}

// MerkleInclusionProof builds an inclusion proof for leaves[index].
func MerkleInclusionProof(leaves [][]byte, index int) ([]MerkleProofStep, error) {
	n := len(leaves)
	if index < 0 || index >= n {
		return nil, fmt.Errorf("merkle index %d out of range [0,%d)", index, n)
	}
	return buildProof(leaves, index), nil
}

func buildProof(leaves [][]byte, index int) []MerkleProofStep {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := largestPowerOfTwoLessThan(n)
	if index < k {
		sub := buildProof(leaves[:k], index)
		right := mth(leaves[k:])
		return append(sub, MerkleProofStep{
			Position: "right",
			Hash:     hex.EncodeToString(right[:]),
		})
	}
	sub := buildProof(leaves[k:], index-k)
	left := mth(leaves[:k])
	return append(sub, MerkleProofStep{
		Position: "left",
		Hash:     hex.EncodeToString(left[:]),
	})
}

// VerifyMerkleProof verifies that leaf belongs to expectedRoot using proof.
func VerifyMerkleProof(leaf []byte, proof []MerkleProofStep, expectedRoot string) bool {
	cur := merkleLeafHash(leaf)
	for _, step := range proof {
		sibBytes, err := hex.DecodeString(step.Hash)
		if err != nil || len(sibBytes) != 32 {
			return false
		}
		var sib [32]byte
		copy(sib[:], sibBytes)
		switch step.Position {
		case "left":
			cur = merkleNodeHash(sib, cur)
		case "right":
			cur = merkleNodeHash(cur, sib)
		default:
			return false
		}
	}
	return hex.EncodeToString(cur[:]) == expectedRoot
}

// DSSESignature is a single signature entry in a DSSE envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Alg   string `json:"alg,omitempty"` // "Ed25519" (default when omitted) or "ML-DSA-65"
	Sig   string `json:"sig"`           // standard base64
}

// DSSEEnvelope is the Dead Simple Signing Envelope (in-toto Statement form).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // standard base64
	Signatures  []DSSESignature `json:"signatures"`
}

// VerifyResult captures the verified key IDs and cryptographic signature basis.
type VerifyResult struct {
	KeyID          string `json:"key_id,omitempty"`
	MLDSAKeyID     string `json:"mldsa_key_id,omitempty"`
	SigningProfile string `json:"signing_profile,omitempty"`
	SignatureBasis string `json:"signature_basis"`
}

// DSSEPAE computes DSSE Pre-Authentication Encoding bytes.
func DSSEPAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, []byte(header)...)
	out = append(out, payload...)
	return out
}

// SignDSSE signs payloadBytes with Ed25519 and returns a legacy single-signed DSSEEnvelope.
func SignDSSE(payloadType string, payloadBytes []byte, keyID string, priv ed25519.PrivateKey) DSSEEnvelope {
	pae := DSSEPAE(payloadType, payloadBytes)
	sig := ed25519.Sign(priv, pae)
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: keyID,
				Alg:   AlgEd25519,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
}

// SignDSSEDual signs payloadBytes with both Ed25519 and final FIPS 204 ML-DSA-65 (ctx = "").
func SignDSSEDual(
	payloadType string,
	payloadBytes []byte,
	edKeyID string,
	edPriv ed25519.PrivateKey,
	pqKeyID string,
	pqPriv *mldsa65.PrivateKey,
) (DSSEEnvelope, error) {
	if len(edPriv) != ed25519.PrivateKeySize {
		return DSSEEnvelope{}, errors.New("invalid Ed25519 private key")
	}
	if pqPriv == nil {
		return DSSEEnvelope{}, errors.New("missing ML-DSA-65 private key")
	}
	pae := DSSEPAE(payloadType, payloadBytes)
	edSig := ed25519.Sign(edPriv, pae)
	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(pqPriv, pae, nil, true, pqSig); err != nil {
		return DSSEEnvelope{}, fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: edKeyID,
				Alg:   AlgEd25519,
				Sig:   base64.StdEncoding.EncodeToString(edSig),
			},
			{
				KeyID: pqKeyID,
				Alg:   AlgMLDSA65,
				Sig:   base64.StdEncoding.EncodeToString(pqSig),
			},
		},
	}, nil
}

// DecodePayload decodes the base64 payload of a DSSE envelope.
func (e DSSEEnvelope) DecodePayload() ([]byte, error) {
	return base64.StdEncoding.DecodeString(e.Payload)
}

// PublicKeyRecord represents a published signing or verifying public key (Ed25519 or ML-DSA-65).
type PublicKeyRecord struct {
	KeyID     string     `json:"key_id"`
	SignerID  string     `json:"signer_id"`
	Algorithm string     `json:"algorithm"`
	PublicKey string     `json:"public_key"` // base64 raw key (32 B Ed25519 or 1952 B ML-DSA-65)
	Status    string     `json:"status"`     // "active" or "retired_verifying"
	CreatedAt time.Time  `json:"created_at"`
	RetiredAt *time.Time `json:"retired_at,omitempty"`
}

type persistedKeyFile struct {
	ActiveKeyID      string            `json:"active_key_id"`
	ActiveMLDSAKeyID string            `json:"active_mldsa_key_id,omitempty"`
	SignerID         string            `json:"signer_id"`
	PrivateKeys      map[string]string `json:"private_keys"`                 // key_id -> base64 Ed25519 priv
	MLDSAPrivateKeys map[string]string `json:"mldsa_private_keys,omitempty"` // key_id -> base64 ML-DSA-65 priv
	PublicKeys       []PublicKeyRecord `json:"public_keys"`
}

// KeyRing manages the core's overlapping dual signing keys (Ed25519 + ML-DSA-65)
// and registered external pipeline public keys.
type KeyRing struct {
	mu               sync.RWMutex
	path             string
	signerID         string
	activeKeyID      string
	activeMLDSAKeyID string
	privateKeys      map[string]ed25519.PrivateKey
	mldsaPrivateKeys map[string]*mldsa65.PrivateKey
	publicKeys       map[string]PublicKeyRecord
}

// LoadOrCreateKeyRing loads an existing key file or generates a new dual (Ed25519 + ML-DSA-65) keypair.
func LoadOrCreateKeyRing(path, signerID string) (*KeyRing, error) {
	kr := &KeyRing{
		path:             path,
		signerID:         signerID,
		privateKeys:      make(map[string]ed25519.PrivateKey),
		mldsaPrivateKeys: make(map[string]*mldsa65.PrivateKey),
		publicKeys:       make(map[string]PublicKeyRecord),
	}
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var pf persistedKeyFile
			if err := json.Unmarshal(data, &pf); err != nil {
				return nil, fmt.Errorf("parse keyring %s: %w", path, err)
			}
			kr.activeKeyID = pf.ActiveKeyID
			kr.activeMLDSAKeyID = pf.ActiveMLDSAKeyID
			if pf.SignerID != "" {
				kr.signerID = pf.SignerID
			}
			for kid, b64 := range pf.PrivateKeys {
				raw, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					return nil, fmt.Errorf("decode private key %s: %w", kid, err)
				}
				kr.privateKeys[kid] = ed25519.PrivateKey(raw)
			}
			for kid, b64 := range pf.MLDSAPrivateKeys {
				raw, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					return nil, fmt.Errorf("decode ml-dsa-65 private key %s: %w", kid, err)
				}
				var sk mldsa65.PrivateKey
				if err := sk.UnmarshalBinary(raw); err != nil {
					return nil, fmt.Errorf("unmarshal ml-dsa-65 private key %s: %w", kid, err)
				}
				kr.mldsaPrivateKeys[kid] = &sk
			}
			for _, pk := range pf.PublicKeys {
				if pk.Algorithm == "" {
					pk.Algorithm = AlgEd25519
				}
				kr.publicKeys[pk.KeyID] = pk
			}
			if kr.activeKeyID != "" && kr.privateKeys[kr.activeKeyID] != nil {
				// Upgrade legacy Ed25519-only keyring additively by generating an ML-DSA-65 keypair.
				if kr.activeMLDSAKeyID == "" || kr.mldsaPrivateKeys[kr.activeMLDSAKeyID] == nil {
					kr.mu.Lock()
					_, err := kr.generateMLDSALocked(time.Now().UTC())
					if err == nil {
						err = kr.persistLocked()
					}
					kr.mu.Unlock()
					if err != nil {
						return nil, err
					}
				}
				return kr, nil
			}
		}
	}
	if _, err := kr.Rotate(); err != nil {
		return nil, err
	}
	return kr, nil
}

func (kr *KeyRing) generateMLDSALocked(now time.Time) (PublicKeyRecord, error) {
	if kr.activeMLDSAKeyID != "" {
		if prev, ok := kr.publicKeys[kr.activeMLDSAKeyID]; ok {
			prev.Status = "retired_verifying"
			prev.RetiredAt = &now
			kr.publicKeys[kr.activeMLDSAKeyID] = prev
		}
	}
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	fp := SHA256Hex(pubBytes)[:12]
	kid := fmt.Sprintf("mldsa65-%s", fp)
	rec := PublicKeyRecord{
		KeyID:     kid,
		SignerID:  kr.signerID,
		Algorithm: AlgMLDSA65,
		PublicKey: base64.StdEncoding.EncodeToString(pubBytes),
		Status:    "active",
		CreatedAt: now,
	}
	kr.activeMLDSAKeyID = kid
	kr.mldsaPrivateKeys[kid] = priv
	kr.publicKeys[kid] = rec
	return rec, nil
}

// Rotate generates new active Ed25519 and ML-DSA-65 keypairs and moves previous active keys to retired_verifying.
func (kr *KeyRing) Rotate() (PublicKeyRecord, error) {
	kr.mu.Lock()
	defer kr.mu.Unlock()

	now := time.Now().UTC()
	if kr.activeKeyID != "" {
		if prev, ok := kr.publicKeys[kr.activeKeyID]; ok {
			prev.Status = "retired_verifying"
			prev.RetiredAt = &now
			kr.publicKeys[kr.activeKeyID] = prev
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	fp := SHA256Hex(pub)[:12]
	kid := fmt.Sprintf("ed25519-%s", fp)
	rec := PublicKeyRecord{
		KeyID:     kid,
		SignerID:  kr.signerID,
		Algorithm: AlgEd25519,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Status:    "active",
		CreatedAt: now,
	}
	kr.activeKeyID = kid
	kr.privateKeys[kid] = priv
	kr.publicKeys[kid] = rec

	if _, err := kr.generateMLDSALocked(now); err != nil {
		return PublicKeyRecord{}, err
	}

	if err := kr.persistLocked(); err != nil {
		return PublicKeyRecord{}, err
	}
	return rec, nil
}

// RegisterPublicKey registers an external pipeline or Docket verifier public key (Ed25519 or ML-DSA-65).
func (kr *KeyRing) RegisterPublicKey(rec PublicKeyRecord) error {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if rec.Algorithm == "" {
		rec.Algorithm = AlgEd25519
	}
	raw, err := base64.StdEncoding.DecodeString(rec.PublicKey)
	if err != nil {
		return errors.New("invalid base64 public key")
	}
	switch rec.Algorithm {
	case AlgEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return errors.New("invalid Ed25519 public key")
		}
	case AlgMLDSA65:
		if len(raw) != mldsa65.PublicKeySize {
			return errors.New("invalid ML-DSA-65 public key")
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(raw); err != nil {
			return fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
		}
	default:
		return fmt.Errorf("unsupported public key algorithm %q", rec.Algorithm)
	}
	if rec.Status == "" {
		rec.Status = "active"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	kr.publicKeys[rec.KeyID] = rec
	return kr.persistLocked()
}

// ActiveSigningKey returns the active signer_id, Ed25519 key_id, and Ed25519 private key.
func (kr *KeyRing) ActiveSigningKey() (string, string, ed25519.PrivateKey) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.signerID, kr.activeKeyID, kr.privateKeys[kr.activeKeyID]
}

// ActiveMLDSASigningKey returns the active signer_id, ML-DSA-65 key_id, and ML-DSA-65 private key.
func (kr *KeyRing) ActiveMLDSASigningKey() (string, string, *mldsa65.PrivateKey) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.signerID, kr.activeMLDSAKeyID, kr.mldsaPrivateKeys[kr.activeMLDSAKeyID]
}

// SignDSSEDual signs payloadBytes with both the active Ed25519 and ML-DSA-65 keys.
func (kr *KeyRing) SignDSSEDual(payloadType string, payloadBytes []byte) (DSSEEnvelope, error) {
	kr.mu.RLock()
	edKID := kr.activeKeyID
	edPriv := kr.privateKeys[edKID]
	pqKID := kr.activeMLDSAKeyID
	pqPriv := kr.mldsaPrivateKeys[pqKID]
	kr.mu.RUnlock()
	return SignDSSEDual(payloadType, payloadBytes, edKID, edPriv, pqKID, pqPriv)
}

// SignBytes signs arbitrary bytes with the active Ed25519 key and returns (keyID, base64Sig).
func (kr *KeyRing) SignBytes(msg []byte) (string, string) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	priv := kr.privateKeys[kr.activeKeyID]
	sig := ed25519.Sign(priv, msg)
	return kr.activeKeyID, base64.StdEncoding.EncodeToString(sig)
}

// SignBytesDual signs arbitrary bytes with both active Ed25519 and ML-DSA-65 keys.
func (kr *KeyRing) SignBytesDual(msg []byte) (edKeyID, edSigB64, pqKeyID, pqSigB64 string, err error) {
	kr.mu.RLock()
	edKeyID = kr.activeKeyID
	edPriv := kr.privateKeys[edKeyID]
	pqKeyID = kr.activeMLDSAKeyID
	pqPriv := kr.mldsaPrivateKeys[pqKeyID]
	kr.mu.RUnlock()

	if len(edPriv) != ed25519.PrivateKeySize {
		return "", "", "", "", errors.New("missing active Ed25519 private key")
	}
	if pqPriv == nil {
		return "", "", "", "", errors.New("missing active ML-DSA-65 private key")
	}
	edSig := ed25519.Sign(edPriv, msg)
	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(pqPriv, msg, nil, true, pqSig); err != nil {
		return "", "", "", "", fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	return edKeyID, base64.StdEncoding.EncodeToString(edSig), pqKeyID, base64.StdEncoding.EncodeToString(pqSig), nil
}

// VerifyBytes verifies an Ed25519 or ML-DSA-65 signature by key_id against active or retired keys.
func (kr *KeyRing) VerifyBytes(keyID string, msg []byte, sigB64 string) bool {
	kr.mu.RLock()
	rec, ok := kr.publicKeys[keyID]
	kr.mu.RUnlock()
	if !ok {
		return false
	}
	alg := rec.Algorithm
	if alg == "" {
		alg = AlgEd25519
	}
	pub, err := base64.StdEncoding.DecodeString(rec.PublicKey)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	switch alg {
	case AlgEd25519:
		if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
	case AlgMLDSA65:
		if len(pub) != mldsa65.PublicKeySize || len(sig) != mldsa65.SignatureSize {
			return false
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pub); err != nil {
			return false
		}
		return mldsa65.Verify(&pk, msg, nil, sig)
	default:
		return false
	}
}

func extractSigningProfile(payloadBytes []byte) string {
	var m map[string]any
	if err := json.Unmarshal(payloadBytes, &m); err != nil {
		return ""
	}
	if v, ok := m["signing_profile"].(string); ok {
		return v
	}
	return ""
}

func (kr *KeyRing) resolveSigAlg(s DSSESignature) string {
	if s.Alg != "" {
		return s.Alg
	}
	kr.mu.RLock()
	rec, ok := kr.publicKeys[s.KeyID]
	kr.mu.RUnlock()
	if ok && rec.Algorithm != "" {
		return rec.Algorithm
	}
	return AlgEd25519
}

// VerifyDSSEWithPolicy verifies a DSSE envelope according to the signed payload's signing_profile
// and the requireDual policy, returning the explicit signature_basis.
func (kr *KeyRing) VerifyDSSEWithPolicy(env DSSEEnvelope, requireDual bool) (VerifyResult, error) {
	if len(env.Signatures) == 0 {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("DSSE envelope has no signatures")
	}
	payloadBytes, err := env.DecodePayload()
	if err != nil {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("invalid base64 payload: %w", err)
	}
	profile := extractSigningProfile(payloadBytes)
	pae := DSSEPAE(env.PayloadType, payloadBytes)

	switch profile {
	case "":
		// Legacy single-signed record (Ed25519).
		for _, s := range env.Signatures {
			if kr.resolveSigAlg(s) != AlgEd25519 {
				continue
			}
			if kr.VerifyBytes(s.KeyID, pae, s.Sig) {
				if requireDual {
					return VerifyResult{
						KeyID:          s.KeyID,
						SignatureBasis: SignatureBasisDualRequired,
					}, errors.New("policy requires dual-signed artifact (dual:ed25519+ml-dsa-65); legacy single-signed artifact rejected")
				}
				return VerifyResult{
					KeyID:          s.KeyID,
					SignatureBasis: SignatureBasisSingleVerified,
				}, nil
			}
		}
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("no valid Ed25519 signature found (checked %d signature(s))", len(env.Signatures))

	case SigningProfileDual:
		var edSigs, pqSigs []DSSESignature
		for _, s := range env.Signatures {
			switch kr.resolveSigAlg(s) {
			case AlgEd25519:
				edSigs = append(edSigs, s)
			case AlgMLDSA65:
				pqSigs = append(pqSigs, s)
			}
		}
		if len(edSigs) == 0 {
			return VerifyResult{
				SigningProfile: profile,
				SignatureBasis: SignatureBasisDualMissingEd25519,
			}, errors.New("artifact claims dual:ed25519+ml-dsa-65 but is missing Ed25519 signature")
		}
		if len(pqSigs) == 0 {
			return VerifyResult{
				SigningProfile: profile,
				SignatureBasis: SignatureBasisDualMissingMLDSA,
			}, errors.New("artifact claims dual:ed25519+ml-dsa-65 but is missing ML-DSA-65 signature")
		}
		var verifiedEdKID string
		for _, s := range edSigs {
			if kr.VerifyBytes(s.KeyID, pae, s.Sig) {
				verifiedEdKID = s.KeyID
				break
			}
		}
		if verifiedEdKID == "" {
			return VerifyResult{
				SigningProfile: profile,
				SignatureBasis: SignatureBasisDualInvalidEd25519,
			}, errors.New("dual-signed artifact failed Ed25519 signature verification")
		}
		var verifiedPQKID string
		for _, s := range pqSigs {
			if kr.VerifyBytes(s.KeyID, pae, s.Sig) {
				verifiedPQKID = s.KeyID
				break
			}
		}
		if verifiedPQKID == "" {
			return VerifyResult{
				KeyID:          verifiedEdKID,
				SigningProfile: profile,
				SignatureBasis: SignatureBasisDualInvalidMLDSA,
			}, errors.New("dual-signed artifact failed ML-DSA-65 signature verification")
		}
		return VerifyResult{
			KeyID:          verifiedEdKID,
			MLDSAKeyID:     verifiedPQKID,
			SigningProfile: profile,
			SignatureBasis: SignatureBasisDualVerified,
		}, nil

	default:
		return VerifyResult{
			SigningProfile: profile,
			SignatureBasis: SignatureBasisUnsupportedProfile,
		}, fmt.Errorf("unsupported signing_profile %q", profile)
	}
}

// VerifyDSSE verifies a DSSE envelope against the keyring (enforcing dual-signing whenever claimed).
func (kr *KeyRing) VerifyDSSE(env DSSEEnvelope) (string, error) {
	res, err := kr.VerifyDSSEWithPolicy(env, false)
	if err != nil {
		return "", err
	}
	return res.KeyID, nil
}

// ListPublicKeys returns all published public keys (active and retired_verifying).
func (kr *KeyRing) ListPublicKeys() []PublicKeyRecord {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	out := make([]PublicKeyRecord, 0, len(kr.publicKeys))
	for _, rec := range kr.publicKeys {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].KeyID < out[j].KeyID
	})
	return out
}

func (kr *KeyRing) persistLocked() error {
	if kr.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(kr.path), 0o750); err != nil {
		return err
	}
	pf := persistedKeyFile{
		ActiveKeyID:      kr.activeKeyID,
		ActiveMLDSAKeyID: kr.activeMLDSAKeyID,
		SignerID:         kr.signerID,
		PrivateKeys:      make(map[string]string, len(kr.privateKeys)),
		MLDSAPrivateKeys: make(map[string]string, len(kr.mldsaPrivateKeys)),
		PublicKeys:       make([]PublicKeyRecord, 0, len(kr.publicKeys)),
	}
	for kid, priv := range kr.privateKeys {
		pf.PrivateKeys[kid] = base64.StdEncoding.EncodeToString(priv)
	}
	for kid, priv := range kr.mldsaPrivateKeys {
		raw, err := priv.MarshalBinary()
		if err != nil {
			return err
		}
		pf.MLDSAPrivateKeys[kid] = base64.StdEncoding.EncodeToString(raw)
	}
	for _, pk := range kr.publicKeys {
		pf.PublicKeys = append(pf.PublicKeys, pk)
	}
	data, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return err
	}
	tmp := kr.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, kr.path)
}
