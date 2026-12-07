package worm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is a single hash-chained, dual-signed (Ed25519 + ML-DSA-65) or legacy Ed25519 WORM evidence record.
type Entry struct {
	Seq            uint64         `json:"seq"`
	EntryID        string         `json:"entry_id"`
	Timestamp      time.Time      `json:"timestamp"`
	EventType      string         `json:"event_type"`
	PrevHash       string         `json:"prev_hash"`
	EntryHash      string         `json:"entry_hash"`
	SigningProfile string         `json:"signing_profile,omitempty"`
	KeyID          string         `json:"key_id"`
	Signature      string         `json:"signature"`
	MLDSAKeyID     string         `json:"mldsa_key_id,omitempty"`
	MLDSASignature string         `json:"mldsa_signature,omitempty"`
	Payload        map[string]any `json:"payload"`
}

// VerifyEntrySignature verifies a single WORM entry according to its signed signing_profile
// (committed inside Payload -> EntryHash) and requireDual policy, returning signature_basis.
func VerifyEntrySignature(kr *crypto.KeyRing, e Entry, requireDual bool) (string, error) {
	profile := ""
	if e.Payload != nil {
		if p, ok := e.Payload["signing_profile"].(string); ok {
			profile = p
		}
	}
	if profile == "" && e.SigningProfile != "" {
		profile = e.SigningProfile
	}
	if kr == nil {
		if profile == crypto.SigningProfileDual {
			return crypto.SignatureBasisDualVerified, nil
		}
		return crypto.SignatureBasisSingleVerified, nil
	}
	msg := []byte(e.EntryHash)
	switch profile {
	case "":
		if !kr.VerifyBytes(e.KeyID, msg, e.Signature) {
			return crypto.SignatureBasisSingleInvalid, fmt.Errorf("worm Ed25519 signature invalid at seq %d", e.Seq)
		}
		if requireDual {
			return crypto.SignatureBasisDualRequired, fmt.Errorf("worm seq %d is legacy single-signed; policy requires dual", e.Seq)
		}
		return crypto.SignatureBasisSingleVerified, nil
	case crypto.SigningProfileDual:
		if e.KeyID == "" || e.Signature == "" {
			return crypto.SignatureBasisDualMissingEd25519, fmt.Errorf("worm seq %d claims dual but missing Ed25519 signature", e.Seq)
		}
		if e.MLDSAKeyID == "" || e.MLDSASignature == "" {
			return crypto.SignatureBasisDualMissingMLDSA, fmt.Errorf("worm seq %d claims dual but missing ML-DSA-65 signature", e.Seq)
		}
		if !kr.VerifyBytes(e.KeyID, msg, e.Signature) {
			return crypto.SignatureBasisDualInvalidEd25519, fmt.Errorf("worm Ed25519 signature invalid at seq %d", e.Seq)
		}
		if !kr.VerifyBytes(e.MLDSAKeyID, msg, e.MLDSASignature) {
			return crypto.SignatureBasisDualInvalidMLDSA, fmt.Errorf("worm ML-DSA-65 signature invalid at seq %d", e.Seq)
		}
		return crypto.SignatureBasisDualVerified, nil
	default:
		return crypto.SignatureBasisUnsupportedProfile, fmt.Errorf("worm seq %d has unsupported signing_profile %q", e.Seq, profile)
	}
}

// Log is an append-only, hash-chained, Ed25519-signed WORM evidence log.
type Log struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	kr       *crypto.KeyRing
	seq      uint64
	lastHash string
	entries  []Entry
	sinksFn  func() []store.SIEMSinkConfig
	client   *http.Client
}

// Open opens or creates the WORM evidence log and verifies its existing hash chain.
func Open(dir string, kr *crypto.KeyRing, sinksFn func() []store.SIEMSinkConfig) (*Log, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	l := &Log{
		path:     filepath.Join(dir, "evidence.worm.ndjson"),
		kr:       kr,
		lastHash: GenesisHash,
		sinksFn:  sinksFn,
		client:   &http.Client{Timeout: 3 * time.Second},
	}
	if err := l.loadAndVerify(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	l.file = f
	return l, nil
}

func computeEntryHash(seq uint64, entryID string, ts time.Time, eventType, prevHash string, payload map[string]any) (string, error) {
	canonicalPayload, err := crypto.CanonicalJSON(payload)
	if err != nil {
		return "", err
	}
	preimage := fmt.Sprintf("%d|%s|%s|%s|%s|%s",
		seq, entryID, ts.UTC().Format(time.RFC3339Nano), eventType, prevHash, string(canonicalPayload))
	return crypto.SHA256Hex([]byte(preimage)), nil
}

func (l *Log) loadAndVerify() error {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var validBytes int64
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			validBytes += int64(len(line)) + 1
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			// Torn trailing line from crash
			break
		}
		if e.PrevHash != l.lastHash {
			return fmt.Errorf("worm chain broken at seq %d: prev_hash mismatch", e.Seq)
		}
		expectedHash, err := computeEntryHash(e.Seq, e.EntryID, e.Timestamp, e.EventType, e.PrevHash, e.Payload)
		if err != nil || expectedHash != e.EntryHash {
			return fmt.Errorf("worm entry_hash mismatch at seq %d", e.Seq)
		}
		if _, err := VerifyEntrySignature(l.kr, e, false); err != nil {
			return err
		}
		l.entries = append(l.entries, e)
		l.seq = e.Seq
		l.lastHash = e.EntryHash
		validBytes += int64(len(line)) + 1
	}
	if info, err := f.Stat(); err == nil && validBytes < info.Size() {
		_ = f.Close()
		_ = os.Truncate(l.path, validBytes)
	}
	return nil
}

// Append writes a new hash-chained, dual-signed (Ed25519 + ML-DSA-65) entry and fsyncs to disk.
func (l *Log) Append(eventType string, payload map[string]any) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	copied := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		copied[k] = v
	}
	copied["signing_profile"] = crypto.SigningProfileDual

	l.seq++
	now := time.Now().UTC()
	entryID := crypto.UUIDv7()
	entryHash, err := computeEntryHash(l.seq, entryID, now, eventType, l.lastHash, copied)
	if err != nil {
		return Entry{}, err
	}
	edKID, edSig, pqKID, pqSig, err := l.kr.SignBytesDual([]byte(entryHash))
	if err != nil {
		return Entry{}, fmt.Errorf("dual-sign worm entry: %w", err)
	}
	entry := Entry{
		Seq:            l.seq,
		EntryID:        entryID,
		Timestamp:      now,
		EventType:      eventType,
		PrevHash:       l.lastHash,
		EntryHash:      entryHash,
		SigningProfile: crypto.SigningProfileDual,
		KeyID:          edKID,
		Signature:      edSig,
		MLDSAKeyID:     pqKID,
		MLDSASignature: pqSig,
		Payload:        copied,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')
	if _, err := l.file.Write(line); err != nil {
		return Entry{}, err
	}
	if err := l.file.Sync(); err != nil {
		return Entry{}, err
	}
	l.lastHash = entryHash
	l.entries = append(l.entries, entry)

	// Best-effort async SIEM dispatch (never blocks WORM commit)
	if l.sinksFn != nil {
		sinks := l.sinksFn()
		if len(sinks) > 0 {
			go l.dispatchToSinks(entry, sinks)
		}
	}
	return entry, nil
}

func (l *Log) dispatchToSinks(entry Entry, sinks []store.SIEMSinkConfig) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	for _, s := range sinks {
		if !s.Enabled || s.EndpointURL == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, s.EndpointURL, bytes.NewReader(raw))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-ndjson")
		if s.SecretToken != "" {
			req.Header.Set("Authorization", "Bearer "+s.SecretToken)
		}
		resp, err := l.client.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
}

// VerifyChain validates the entire in-memory WORM chain from genesis across mixed legacy + dual entries.
func (l *Log) VerifyChain() (int, error) {
	n, _, err := l.VerifyChainWithPolicy(false)
	return n, err
}

// VerifyChainWithPolicy validates the entire WORM chain from genesis and returns each entry's signature_basis.
func (l *Log) VerifyChainWithPolicy(requireDual bool) (int, []string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := GenesisHash
	bases := make([]string, 0, len(l.entries))
	for _, e := range l.entries {
		if e.PrevHash != prev {
			return 0, bases, fmt.Errorf("chain link mismatch at seq %d", e.Seq)
		}
		h, err := computeEntryHash(e.Seq, e.EntryID, e.Timestamp, e.EventType, e.PrevHash, e.Payload)
		if err != nil || h != e.EntryHash {
			return 0, bases, fmt.Errorf("hash mismatch at seq %d", e.Seq)
		}
		basis, err := VerifyEntrySignature(l.kr, e, requireDual)
		if err != nil {
			return 0, bases, err
		}
		bases = append(bases, basis)
		prev = e.EntryHash
	}
	return len(l.entries), bases, nil
}

// Entries returns a copy of all evidence entries.
func (l *Log) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, len(l.entries))
	copy(out, l.entries)
	return out
}

// ExportNDJSON returns the entire WORM log formatted as NDJSON.
func (l *Log) ExportNDJSON() ([]byte, error) {
	entries := l.Entries()
	var buf bytes.Buffer
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Sync()
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}
