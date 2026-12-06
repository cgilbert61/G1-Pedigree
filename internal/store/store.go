package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/work"
)

var (
	ErrNotFound      = errors.New("record not found")
	ErrAlreadyExists = errors.New("record already exists")
)

// CascadeCommit represents an atomic multi-record revocation event in the WAL.
type CascadeCommit struct {
	CascadeID        string                 `json:"cascade_id"`
	RootRef          string                 `json:"root_ref"`
	Reason           string                 `json:"reason"`
	AuthorizingHuman string                 `json:"authorizing_human"`
	Timestamp        time.Time              `json:"timestamp"`
	AffectedRecords  []AffectedRecordDetail `json:"affected_records"`
}

// AffectedRecordDetail captures a descendant's identity and store locator for deletion proofs.
type AffectedRecordDetail struct {
	RecordID      string          `json:"record_id"`
	ArtifactClass string          `json:"artifact_class"`
	Locator       *record.Locator `json:"locator,omitempty"`
	Depth         int             `json:"depth"`
}

// AbsenceEntry records an unpapered derivative discovered in an integrated store.
type AbsenceEntry struct {
	EntryID    string         `json:"entry_id"`
	Locator    record.Locator `json:"locator"`
	DetectedAt time.Time      `json:"detected_at"`
	StoreType  string         `json:"store_type"`
	Details    string         `json:"details,omitempty"`
}

// SIEMSinkConfig stores a SIEM/export destination. SecretToken is write-only in API responses.
type SIEMSinkConfig struct {
	SinkID      string    `json:"sink_id"`
	Name        string    `json:"name"`
	EndpointURL string    `json:"endpoint_url"`
	Format      string    `json:"format"` // "ndjson" or "cef"
	Enabled     bool      `json:"enabled"`
	SecretToken string    `json:"secret_token,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// SIEMSinkPublic is the sanitized API view of a SIEM sink (secrets are write-only).
type SIEMSinkPublic struct {
	SinkID           string    `json:"sink_id"`
	Name             string    `json:"name"`
	EndpointURL      string    `json:"endpoint_url"`
	Format           string    `json:"format"`
	Enabled          bool      `json:"enabled"`
	SecretConfigured bool      `json:"secret_configured"`
	CreatedAt        time.Time `json:"created_at"`
}

func (s SIEMSinkConfig) PublicView() SIEMSinkPublic {
	return SIEMSinkPublic{
		SinkID:           s.SinkID,
		Name:             s.Name,
		EndpointURL:      s.EndpointURL,
		Format:           s.Format,
		Enabled:          s.Enabled,
		SecretConfigured: s.SecretToken != "",
		CreatedAt:        s.CreatedAt,
	}
}

// Store defines the persistence interface (v1 is single-node WALStore).
type Store interface {
	PutRecord(env crypto.DSSEEnvelope, payload record.DerivationPayload) (*record.StoredRecord, error)
	AttachLocator(recordID string, loc record.Locator) (*record.StoredRecord, error)
	GetRecord(recordID string) (*record.StoredRecord, error)
	GetByLocator(loc record.Locator) (*record.StoredRecord, error)
	ListRecords() []*record.StoredRecord
	GetDescendants(sourceRef string) []AffectedRecordDetail
	ApplyCascade(commit CascadeCommit) error
	GetCascade(cascadeID string) (*CascadeCommit, bool)
	ListCascades() []CascadeCommit
	PutDocketRecord(env crypto.DSSEEnvelope, doc record.DocketRecord) error
	GetDocketRecord(docketID string) (*record.DocketRecord, *crypto.DSSEEnvelope, error)
	RevokeDocketRecord(docketID, reason string) error
	RecordAbsences(entries []AbsenceEntry) error
	ListAbsences() []AbsenceEntry
	PutSIEMSink(cfg SIEMSinkConfig) error
	ListSIEMSinks() []SIEMSinkConfig
	// V2 Governed-Work Profile & Rule Registry partition (additive, zero v1 impact)
	PutRule(env crypto.DSSEEnvelope, r work.RuleRecord) (*work.StoredRule, error)
	ApplyRuleStatus(env crypto.DSSEEnvelope, tr work.RuleStatusTransition) (*work.StoredRule, error)
	ResolveRule(ruleID string, version int) (*work.StoredRule, error)
	LatestRuleVersion(ruleID string) int
	ListRules() []*work.StoredRule
	InForceRules(at time.Time, scope string) []*work.StoredRule
	PutWorkRecord(env crypto.DSSEEnvelope, payload work.WorkPayload) (*work.StoredWorkRecord, error)
	GetWorkRecord(recordID string) (*work.StoredWorkRecord, error)
	ListWorkRecords() []*work.StoredWorkRecord
	ArtifactsByRule(ruleID string, version *int) []WorkRuleCitation
	PapersFor(fingerprint string) []*work.StoredWorkRecord
	GetLastWorkVerdict(recordID string) (string, bool)
	SetLastWorkVerdict(recordID, verdict string)
	Snapshot() error
	Close() error
}

// walEntry is a single checksummed, signed NDJSON WAL frame.
type walEntry struct {
	Seq       uint64          `json:"seq"`
	Op        string          `json:"op"` // put_record, attach_locator, cascade_commit, put_docket, revoke_docket, record_absences, put_sink
	Timestamp time.Time       `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
	DataHash  string          `json:"data_hash"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"`
}

type walPutRecord struct {
	Envelope crypto.DSSEEnvelope      `json:"envelope"`
	Payload  record.DerivationPayload `json:"payload"`
}

type walAttachLocator struct {
	RecordID string         `json:"record_id"`
	Locator  record.Locator `json:"locator"`
}

type walPutDocket struct {
	Envelope crypto.DSSEEnvelope `json:"envelope"`
	Record   record.DocketRecord `json:"record"`
}

type walRevokeDocket struct {
	DocketID string `json:"docket_id"`
	Reason   string `json:"reason"`
}

// WALStore is a single-node, crash-safe, signed append-only NDJSON WAL + in-memory index store.
type WALStore struct {
	mu           sync.RWMutex
	dir          string
	walPath      string
	snapshotPath string
	walFile      *os.File
	kr           *crypto.KeyRing
	seq          uint64

	records     map[string]*record.StoredRecord
	reverseIdx  map[string]map[string]struct{} // source_key -> set of child record_ids
	locatorIdx  map[string]string              // locator.String() -> record_id
	cascades    map[string]CascadeCommit
	dockets     map[string]*record.DocketRecord
	docketEnvs  map[string]*crypto.DSSEEnvelope
	absences    []AbsenceEntry
	sinks       map[string]SIEMSinkConfig
	replayedSeq uint64

	// V2 namespaced partition (rules, transitions, governed-work records & reverse indices)
	rules             map[string]map[int]*work.StoredRule
	ruleTransitions   map[string][]work.RuleStatusTransition // "rule_id:version" -> chronological transitions
	workRecords       map[string]*work.StoredWorkRecord
	workByArtifact    map[string][]string // artifact.fingerprint -> []record_id
	workByRule        map[string][]string // rule_id -> []record_id
	workByRuleVersion map[string][]string // "rule_id:version" -> []record_id
	lastWorkVerdict   map[string]string   // record_id -> last observed verdict (for evidence-log transitions)
}

// OpenWALStore opens or creates a WALStore in dir and deterministically replays its WAL.
func OpenWALStore(dir string, kr *crypto.KeyRing) (*WALStore, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir store dir: %w", err)
	}
	s := &WALStore{
		dir:          dir,
		walPath:      filepath.Join(dir, "pedigree.wal.ndjson"),
		snapshotPath: filepath.Join(dir, "pedigree.snapshot.json"),
		kr:           kr,
		records:      make(map[string]*record.StoredRecord),
		reverseIdx:   make(map[string]map[string]struct{}),
		locatorIdx:   make(map[string]string),
		cascades:     make(map[string]CascadeCommit),
		dockets:           make(map[string]*record.DocketRecord),
		docketEnvs:        make(map[string]*crypto.DSSEEnvelope),
		sinks:             make(map[string]SIEMSinkConfig),
		rules:             make(map[string]map[int]*work.StoredRule),
		ruleTransitions:   make(map[string][]work.RuleStatusTransition),
		workRecords:       make(map[string]*work.StoredWorkRecord),
		workByArtifact:    make(map[string][]string),
		workByRule:        make(map[string][]string),
		workByRuleVersion: make(map[string][]string),
		lastWorkVerdict:   make(map[string]string),
	}

	if err := s.replayWAL(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open wal: %w", err)
	}
	s.walFile = f
	return s, nil
}

func (s *WALStore) replayWAL() error {
	f, err := os.Open(s.walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open wal for replay: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow large cascade frames up to 16MB
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var validBytes int64
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			validBytes += int64(len(line)) + 1
			continue
		}
		var entry walEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			// Torn trailing line from a crash before fsync -> truncate and stop replay cleanly.
			break
		}
		if crypto.SHA256Hex(entry.Data) != entry.DataHash {
			// Corrupted trailing frame -> discard torn tail.
			break
		}
		sigPayload := fmt.Sprintf("%d|%s|%s|%s", entry.Seq, entry.Op, entry.Timestamp.UTC().Format(time.RFC3339Nano), entry.DataHash)
		if s.kr != nil && !s.kr.VerifyBytes(entry.KeyID, []byte(sigPayload), entry.Signature) {
			return fmt.Errorf("wal signature verification failed at seq %d (line %d)", entry.Seq, lineNum)
		}
		if err := s.applyEntryLocked(entry); err != nil {
			return fmt.Errorf("wal replay apply seq %d: %w", entry.Seq, err)
		}
		s.seq = entry.Seq
		s.replayedSeq = entry.Seq
		validBytes += int64(len(line)) + 1
	}
	// If there was a torn trailing frame, truncate the file to the last valid newline.
	if info, err := f.Stat(); err == nil && validBytes < info.Size() {
		_ = f.Close()
		_ = os.Truncate(s.walPath, validBytes)
	}
	return nil
}

func (s *WALStore) appendWALocked(op string, dataObj any) error {
	raw, err := json.Marshal(dataObj)
	if err != nil {
		return err
	}
	s.seq++
	now := time.Now().UTC()
	dataHash := crypto.SHA256Hex(raw)
	sigPayload := fmt.Sprintf("%d|%s|%s|%s", s.seq, op, now.Format(time.RFC3339Nano), dataHash)
	kid, sig := s.kr.SignBytes([]byte(sigPayload))

	entry := walEntry{
		Seq:       s.seq,
		Op:        op,
		Timestamp: now,
		Data:      raw,
		DataHash:  dataHash,
		KeyID:     kid,
		Signature: sig,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := s.walFile.Write(line); err != nil {
		return err
	}
	if err := s.walFile.Sync(); err != nil {
		return err
	}
	return s.applyEntryLocked(entry)
}

func (s *WALStore) applyEntryLocked(entry walEntry) error {
	switch entry.Op {
	case "put_record":
		var d walPutRecord
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		sr := &record.StoredRecord{
			Envelope:     d.Envelope,
			Payload:      d.Payload,
			Locator:      d.Payload.Derivative.Locator,
			RegisteredAt: entry.Timestamp,
		}
		s.records[d.Payload.RecordID] = sr
		if sr.Locator != nil {
			s.locatorIdx[sr.Locator.String()] = d.Payload.RecordID
		}
		for _, src := range d.Payload.Sources {
			s.indexEdgeLocked(src.SourceKey(), d.Payload.RecordID)
			s.indexEdgeLocked(src.RefID, d.Payload.RecordID)
		}
	case "attach_locator":
		var d walAttachLocator
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		if sr, ok := s.records[d.RecordID]; ok {
			loc := d.Locator
			sr.Locator = &loc
			s.locatorIdx[loc.String()] = d.RecordID
		}
	case "cascade_commit":
		var c CascadeCommit
		if err := json.Unmarshal(entry.Data, &c); err != nil {
			return err
		}
		s.cascades[c.CascadeID] = c
		ts := c.Timestamp
		// If root itself is a derivation record or docket record, mark it revoked too.
		if sr, ok := s.records[c.RootRef]; ok {
			sr.Revoked = true
			sr.RevokedAt = &ts
			sr.RevokeReason = c.Reason
			sr.RevokedBy = c.AuthorizingHuman
			sr.CascadeID = c.CascadeID
		}
		rootID := strings.TrimPrefix(strings.TrimPrefix(c.RootRef, "docket_record:"), "derivation_record:")
		if sr, ok := s.records[rootID]; ok {
			sr.Revoked = true
			sr.RevokedAt = &ts
			sr.RevokeReason = c.Reason
			sr.RevokedBy = c.AuthorizingHuman
			sr.CascadeID = c.CascadeID
		}
		if doc, ok := s.dockets[rootID]; ok {
			doc.Revoked = true
			doc.RevokeReason = c.Reason
		}
		for _, aff := range c.AffectedRecords {
			if sr, ok := s.records[aff.RecordID]; ok {
				sr.Revoked = true
				sr.RevokedAt = &ts
				sr.RevokeReason = c.Reason
				sr.RevokedBy = c.AuthorizingHuman
				sr.CascadeID = c.CascadeID
			}
		}
	case "put_docket":
		var d walPutDocket
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		rec := d.Record
		env := d.Envelope
		s.dockets[rec.DocketID] = &rec
		s.docketEnvs[rec.DocketID] = &env
	case "revoke_docket":
		var d walRevokeDocket
		if err := json.Unmarshal(entry.Data, &d); err != nil {
			return err
		}
		if doc, ok := s.dockets[d.DocketID]; ok {
			doc.Revoked = true
			doc.RevokeReason = d.Reason
		}
	case "record_absences":
		var entries []AbsenceEntry
		if err := json.Unmarshal(entry.Data, &entries); err != nil {
			return err
		}
		s.absences = append(s.absences, entries...)
	case "put_sink":
		var cfg SIEMSinkConfig
		if err := json.Unmarshal(entry.Data, &cfg); err != nil {
			return err
		}
		s.sinks[cfg.SinkID] = cfg
	case "v2_put_rule", "v2_rule_status", "v2_put_work":
		return s.applyV2EntryLocked(entry)
	default:
		return fmt.Errorf("unknown wal op %q", entry.Op)
	}
	return nil
}

func (s *WALStore) indexEdgeLocked(sourceKey, childID string) {
	if s.reverseIdx[sourceKey] == nil {
		s.reverseIdx[sourceKey] = make(map[string]struct{})
	}
	s.reverseIdx[sourceKey][childID] = struct{}{}
}

func (s *WALStore) PutRecord(env crypto.DSSEEnvelope, payload record.DerivationPayload) (*record.StoredRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[payload.RecordID]; exists {
		return nil, ErrAlreadyExists
	}
	if err := s.appendWALocked("put_record", walPutRecord{Envelope: env, Payload: payload}); err != nil {
		return nil, err
	}
	return s.cloneRecord(s.records[payload.RecordID]), nil
}

func (s *WALStore) AttachLocator(recordID string, loc record.Locator) (*record.StoredRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[recordID]; !ok {
		return nil, ErrNotFound
	}
	if err := s.appendWALocked("attach_locator", walAttachLocator{RecordID: recordID, Locator: loc}); err != nil {
		return nil, err
	}
	return s.cloneRecord(s.records[recordID]), nil
}

func (s *WALStore) GetRecord(recordID string) (*record.StoredRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sr, ok := s.records[recordID]
	if !ok {
		return nil, ErrNotFound
	}
	return s.cloneRecord(sr), nil
}

func (s *WALStore) GetByLocator(loc record.Locator) (*record.StoredRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.locatorIdx[loc.String()]
	if !ok {
		return nil, ErrNotFound
	}
	return s.cloneRecord(s.records[id]), nil
}

func (s *WALStore) ListRecords() []*record.StoredRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*record.StoredRecord, 0, len(s.records))
	for _, sr := range s.records {
		out = append(out, s.cloneRecord(sr))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Payload.RecordID > out[j].Payload.RecordID
	})
	return out
}

// GetDescendants traverses the reverse index via BFS to enumerate all descendants of sourceRef.
func (s *WALStore) GetDescendants(sourceRef string) []AffectedRecordDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()

	type queueItem struct {
		key   string
		depth int
	}
	visited := make(map[string]bool)
	var result []AffectedRecordDetail

	// Seed queue with sourceRef and stripped/prefixed variants
	seeds := []string{sourceRef}
	if strings.Contains(sourceRef, ":") {
		parts := strings.SplitN(sourceRef, ":", 2)
		seeds = append(seeds, parts[1])
	}
	queue := make([]queueItem, 0, len(seeds))
	for _, seed := range seeds {
		queue = append(queue, queueItem{key: seed, depth: 0})
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		children := s.reverseIdx[cur.key]
		childIDs := make([]string, 0, len(children))
		for cid := range children {
			childIDs = append(childIDs, cid)
		}
		sort.Strings(childIDs)

		for _, cid := range childIDs {
			if visited[cid] {
				continue
			}
			visited[cid] = true
			sr, ok := s.records[cid]
			if !ok {
				continue
			}
			var locCopy *record.Locator
			if sr.Locator != nil {
				l := *sr.Locator
				locCopy = &l
			}
			result = append(result, AffectedRecordDetail{
				RecordID:      cid,
				ArtifactClass: sr.Payload.Derivative.ArtifactClass,
				Locator:       locCopy,
				Depth:         cur.depth + 1,
			})
			queue = append(queue, queueItem{key: cid, depth: cur.depth + 1})
			queue = append(queue, queueItem{key: "derivation_record:" + cid, depth: cur.depth + 1})
		}
	}
	return result
}

func (s *WALStore) ApplyCascade(commit CascadeCommit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendWALocked("cascade_commit", commit)
}

func (s *WALStore) GetCascade(cascadeID string) (*CascadeCommit, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.cascades[cascadeID]
	if !ok {
		return nil, false
	}
	return &c, true
}

func (s *WALStore) ListCascades() []CascadeCommit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CascadeCommit, 0, len(s.cascades))
	for _, c := range s.cascades {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out
}

func (s *WALStore) PutDocketRecord(env crypto.DSSEEnvelope, doc record.DocketRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendWALocked("put_docket", walPutDocket{Envelope: env, Record: doc})
}

func (s *WALStore) GetDocketRecord(docketID string) (*record.DocketRecord, *crypto.DSSEEnvelope, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	doc, ok := s.dockets[docketID]
	if !ok {
		return nil, nil, ErrNotFound
	}
	docCopy := *doc
	var envCopy *crypto.DSSEEnvelope
	if env, ok := s.docketEnvs[docketID]; ok && env != nil {
		e := *env
		envCopy = &e
	}
	return &docCopy, envCopy, nil
}

func (s *WALStore) RevokeDocketRecord(docketID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.dockets[docketID]; !ok {
		return ErrNotFound
	}
	return s.appendWALocked("revoke_docket", walRevokeDocket{DocketID: docketID, Reason: reason})
}

func (s *WALStore) RecordAbsences(entries []AbsenceEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendWALocked("record_absences", entries)
}

func (s *WALStore) ListAbsences() []AbsenceEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AbsenceEntry, len(s.absences))
	copy(out, s.absences)
	return out
}

func (s *WALStore) PutSIEMSink(cfg SIEMSinkConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendWALocked("put_sink", cfg)
}

func (s *WALStore) ListSIEMSinks() []SIEMSinkConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SIEMSinkConfig, 0, len(s.sinks))
	for _, c := range s.sinks {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SinkID < out[j].SinkID
	})
	return out
}

func (s *WALStore) Snapshot() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := map[string]any{
		"seq":           s.seq,
		"timestamp":     time.Now().UTC(),
		"record_count":  len(s.records),
		"cascade_count": len(s.cascades),
		"docket_count":  len(s.dockets),
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.snapshotPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.snapshotPath)
}

func (s *WALStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile != nil {
		_ = s.walFile.Sync()
		err := s.walFile.Close()
		s.walFile = nil
		return err
	}
	return nil
}

func (s *WALStore) cloneRecord(sr *record.StoredRecord) *record.StoredRecord {
	if sr == nil {
		return nil
	}
	cp := *sr
	if sr.Locator != nil {
		l := *sr.Locator
		cp.Locator = &l
	}
	return &cp
}
