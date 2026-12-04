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

// Entry is a single hash-chained, Ed25519-signed WORM evidence record.
type Entry struct {
	Seq       uint64         `json:"seq"`
	EntryID   string         `json:"entry_id"`
	Timestamp time.Time      `json:"timestamp"`
	EventType string         `json:"event_type"`
	PrevHash  string         `json:"prev_hash"`
	EntryHash string         `json:"entry_hash"`
	KeyID     string         `json:"key_id"`
	Signature string         `json:"signature"`
	Payload   map[string]any `json:"payload"`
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
		if l.kr != nil && !l.kr.VerifyBytes(e.KeyID, []byte(e.EntryHash), e.Signature) {
			return fmt.Errorf("worm signature invalid at seq %d", e.Seq)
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

// Append writes a new hash-chained, Ed25519-signed entry and fsyncs to disk.
func (l *Log) Append(eventType string, payload map[string]any) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if payload == nil {
		payload = map[string]any{}
	}
	l.seq++
	now := time.Now().UTC()
	entryID := crypto.UUIDv7()
	entryHash, err := computeEntryHash(l.seq, entryID, now, eventType, l.lastHash, payload)
	if err != nil {
		return Entry{}, err
	}
	kid, sig := l.kr.SignBytes([]byte(entryHash))
	entry := Entry{
		Seq:       l.seq,
		EntryID:   entryID,
		Timestamp: now,
		EventType: eventType,
		PrevHash:  l.lastHash,
		EntryHash: entryHash,
		KeyID:     kid,
		Signature: sig,
		Payload:   payload,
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

// VerifyChain validates the entire in-memory WORM chain from genesis.
func (l *Log) VerifyChain() (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := GenesisHash
	for _, e := range l.entries {
		if e.PrevHash != prev {
			return 0, fmt.Errorf("chain link mismatch at seq %d", e.Seq)
		}
		h, err := computeEntryHash(e.Seq, e.EntryID, e.Timestamp, e.EventType, e.PrevHash, e.Payload)
		if err != nil || h != e.EntryHash {
			return 0, fmt.Errorf("hash mismatch at seq %d", e.Seq)
		}
		if l.kr != nil && !l.kr.VerifyBytes(e.KeyID, []byte(e.EntryHash), e.Signature) {
			return 0, fmt.Errorf("signature invalid at seq %d", e.Seq)
		}
		prev = e.EntryHash
	}
	return len(l.entries), nil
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
