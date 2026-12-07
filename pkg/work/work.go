package work

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
)

const (
	PayloadTypeWorkV2       = "application/vnd.g1.work.v2+json"
	PayloadTypeRuleV2       = "application/vnd.g1.rule.v2+json"
	PayloadTypeRuleStatusV2 = "application/vnd.g1.rule-status.v2+json"
	ProfileGovernedWork     = "governed-work"
)

var (
	hex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidV7Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

var ValidSourceKinds = map[string]bool{
	"artifact": true,
	"rule":     true,
	"external": true,
}

var ValidOperationClasses = map[string]bool{
	"generation":    true,
	"edit":          true,
	"redaction":     true,
	"summarization": true,
	"assembly":      true,
	"approval":      true,
	"release":       true,
}

var ValidWorkerKinds = map[string]bool{
	"human":    true,
	"agent":    true,
	"pipeline": true,
}

var ValidEffectTypes = map[string]bool{
	"removed":     true,
	"added":       true,
	"altered":     true,
	"constrained": true,
	"no-effect":   true,
}

var ValidRuleStatuses = map[string]bool{
	"active":     true,
	"superseded": true,
	"revoked":    true,
}

// HumanIssuer identifies the named human who issued a standing rule (§4.1, §10).
type HumanIssuer struct {
	PrincipalID string `json:"principal_id"`
	DisplayName string `json:"display_name"`
}

// ValidateHuman ensures issued_by is a named human (not empty, agent, or generic org).
func (h HumanIssuer) ValidateHuman() error {
	pid := strings.TrimSpace(h.PrincipalID)
	name := strings.TrimSpace(h.DisplayName)
	if pid == "" || name == "" {
		return errors.New("issued_by requires both principal_id and display_name of a named human")
	}
	lowerPID := strings.ToLower(pid)
	if strings.HasPrefix(lowerPID, "agent:") || strings.HasPrefix(lowerPID, "bot:") || strings.HasPrefix(lowerPID, "org:") || strings.HasPrefix(lowerPID, "service:") {
		return fmt.Errorf("issued_by %q must be a named human, not an agent, service, or organization", pid)
	}
	return nil
}

// RuleVersionRef points to a specific immutable version of a rule.
type RuleVersionRef struct {
	RuleID  string `json:"rule_id"`
	Version int    `json:"version"`
}

// RuleRecord is the signed immutable standing instruction record (§4.1).
type RuleRecord struct {
	RuleID         string          `json:"rule_id"`
	Version        int             `json:"version"`
	SigningProfile string          `json:"signing_profile,omitempty"`
	Statement      string          `json:"statement"`
	IssuedBy       HumanIssuer     `json:"issued_by"`
	IssuedAt       time.Time       `json:"issued_at"`
	Scope          []string        `json:"scope"`
	Supersedes     *RuleVersionRef `json:"supersedes,omitempty"`
	Status         string          `json:"status"`
	Expiry         *time.Time      `json:"expiry,omitempty"`
	Classification string          `json:"classification,omitempty"`
	HandlingTerms  []string        `json:"handling_terms,omitempty"`
}

// RuleHash returns the canonical byte-for-byte SHA-256 hash of the rule statement (§4.1).
func (r RuleRecord) RuleHash() string {
	return crypto.SHA256Hex([]byte(r.Statement))
}

// RegistryLocator returns the canonical store-relative locator for this rule version.
func (r RuleRecord) RegistryLocator() string {
	return fmt.Sprintf("rules/%s/v%d", r.RuleID, r.Version)
}

// EffectiveClassification returns the rule's classification (defaulting to INTERNAL).
func (r RuleRecord) EffectiveClassification() string {
	if r.Classification != "" {
		return strings.ToUpper(r.Classification)
	}
	return "INTERNAL"
}

// Validate checks structural invariants of a RuleRecord.
func (r RuleRecord) Validate() error {
	if strings.TrimSpace(r.RuleID) == "" {
		return errors.New("rule_id is required")
	}
	if r.Version < 1 {
		return errors.New("version must be >= 1")
	}
	if strings.TrimSpace(r.Statement) == "" {
		return errors.New("statement is required")
	}
	if err := r.IssuedBy.ValidateHuman(); err != nil {
		return err
	}
	if r.IssuedAt.IsZero() {
		return errors.New("issued_at is required")
	}
	if len(r.Scope) == 0 {
		return errors.New("scope must be non-empty")
	}
	if !ValidRuleStatuses[r.Status] {
		return fmt.Errorf("invalid status %q", r.Status)
	}
	if r.Classification != "" {
		if _, ok := record.ClassificationRank[strings.ToUpper(r.Classification)]; !ok {
			return fmt.Errorf("invalid classification %q", r.Classification)
		}
	}
	return nil
}

// RuleStatusTransition is a signed immutable record appended to the registry log on supersede/revoke (§4.1).
type RuleStatusTransition struct {
	TransitionID   string          `json:"transition_id"`
	RuleID         string          `json:"rule_id"`
	Version        int             `json:"version"`
	SigningProfile string          `json:"signing_profile,omitempty"`
	NewStatus      string          `json:"new_status"` // "superseded" or "revoked"
	SupersededBy   *RuleVersionRef `json:"superseded_by,omitempty"`
	Reason         string          `json:"reason"`
	IssuedBy       HumanIssuer     `json:"issued_by"`
	IssuedAt       time.Time       `json:"issued_at"`
}

// StoredRule wraps a signed rule record with its live computed status and latest transition.
type StoredRule struct {
	Envelope         crypto.DSSEEnvelope   `json:"envelope"`
	Rule             RuleRecord            `json:"rule"`
	RuleHash         string                `json:"rule_hash"`
	CurrentStatus    string                `json:"current_status"`
	LatestTransition *RuleStatusTransition `json:"latest_transition,omitempty"`
	TransitionEnv    *crypto.DSSEEnvelope  `json:"transition_envelope,omitempty"`
}

// ArtifactRef describes the delivered governed artifact (§3.2).
type ArtifactRef struct {
	Fingerprint string `json:"fingerprint"`
	MediaType   string `json:"media_type"`
	Locator     string `json:"locator"` // store-relative reference, never a public URL
}

// WorkSource names one source contributing to the governed work (§3.2).
type WorkSource struct {
	SourceID               string   `json:"source_id"`
	SourceHash             string   `json:"source_hash"`
	Kind                   string   `json:"kind"` // artifact, rule, external
	DeclaredClassification string   `json:"declared_classification,omitempty"`
	DeclaredHandlingTerms  []string `json:"declared_handling_terms,omitempty"`
}

// Operation describes the work performed (§3.2).
type Operation struct {
	Class   string `json:"class"`
	Summary string `json:"summary"`
}

// Worker identifies the human, agent, or pipeline that performed and signed the work (§3.2).
type Worker struct {
	WorkerID    string `json:"worker_id"`
	WorkerKind  string `json:"worker_kind"`
	DisplayName string `json:"display_name"`
}

// InstructionRef identifies the recorded human instruction that issued a rule (§3.2).
type InstructionRef struct {
	IssuerID        string    `json:"issuer_id"`
	IssuedAt        time.Time `json:"issued_at"`
	RegistryLocator string    `json:"registry_locator"`
}

// AuthorityRef binds a cited rule to its version, hash, and issuance instruction (§3.2).
type AuthorityRef struct {
	RuleID         string         `json:"rule_id"`
	RuleVersion    int            `json:"rule_version"`
	RuleHash       string         `json:"rule_hash"`
	InstructionRef InstructionRef `json:"instruction_ref"`
}

// RuleEffect records what a cited rule changed in the artifact (§3.2).
type RuleEffect struct {
	RuleID string `json:"rule_id"`
	Effect string `json:"effect"` // removed, added, altered, constrained, no-effect
	Detail string `json:"detail"` // free-form structural description (§3.2, §11.3)
}

// WorkPayload is the normative payload for application/vnd.g1.work.v2+json (§3.2).
type WorkPayload struct {
	RecordID       string                `json:"record_id"`
	Profile        string                `json:"profile"`
	SigningProfile string                `json:"signing_profile,omitempty"`
	Artifact       ArtifactRef           `json:"artifact"`
	Sources        []WorkSource          `json:"sources"`
	SourceRoot     string                `json:"source_root"`
	Operation      Operation             `json:"operation"`
	Worker         Worker                `json:"worker"`
	AuthorityRefs  []AuthorityRef        `json:"authority_refs"`
	Effects        []RuleEffect          `json:"effects"`
	IssuedAt       time.Time             `json:"issued_at"`
	Expiry         time.Time             `json:"expiry"`
	Classification record.Classification `json:"classification"`
}

// StoredWorkRecord wraps a DSSE envelope with its parsed V2 governed-work payload.
type StoredWorkRecord struct {
	Envelope     crypto.DSSEEnvelope `json:"envelope"`
	Payload      WorkPayload         `json:"payload"`
	RegisteredAt time.Time           `json:"registered_at"`
}

// ComputeSourceRoot computes the RFC 6962 Merkle root over ordered source hashes (§3.2).
func ComputeSourceRoot(sources []WorkSource) string {
	leaves := make([][]byte, len(sources))
	for i, s := range sources {
		leaves[i] = []byte(s.SourceHash)
	}
	return crypto.MerkleRoot(leaves)
}

// Validate checks structural and §3.2 / §3.3(2) bijection invariants of a WorkPayload.
func (p *WorkPayload) Validate() error {
	if !uuidV7Re.MatchString(p.RecordID) {
		return fmt.Errorf("record_id %q is not a valid UUIDv7", p.RecordID)
	}
	if p.Profile != ProfileGovernedWork {
		return fmt.Errorf("profile must be %q, got %q", ProfileGovernedWork, p.Profile)
	}
	if !hex64Re.MatchString(p.Artifact.Fingerprint) {
		return errors.New("artifact.fingerprint must be 64 lowercase hex chars")
	}
	if strings.TrimSpace(p.Artifact.MediaType) == "" {
		return errors.New("artifact.media_type is required")
	}
	loc := strings.TrimSpace(p.Artifact.Locator)
	if loc == "" {
		return errors.New("artifact.locator is required")
	}
	lowerLoc := strings.ToLower(loc)
	if strings.HasPrefix(lowerLoc, "http://") || strings.HasPrefix(lowerLoc, "https://") {
		return errors.New("artifact.locator must be a store-relative reference, never a public URL")
	}
	if len(p.Sources) == 0 {
		return errors.New("sources must be non-empty")
	}
	ruleSources := make(map[string]WorkSource)
	hasExternal := false
	for i, s := range p.Sources {
		if !ValidSourceKinds[s.Kind] {
			return fmt.Errorf("sources[%d]: invalid kind %q", i, s.Kind)
		}
		if strings.TrimSpace(s.SourceID) == "" {
			return fmt.Errorf("sources[%d]: source_id is required", i)
		}
		if !hex64Re.MatchString(s.SourceHash) {
			return fmt.Errorf("sources[%d]: source_hash must be 64 lowercase hex chars", i)
		}
		if s.Kind == "rule" {
			if _, dup := ruleSources[s.SourceID]; dup {
				return fmt.Errorf("sources[%d]: duplicate rule source %q", i, s.SourceID)
			}
			ruleSources[s.SourceID] = s
		}
		if s.Kind == "external" {
			hasExternal = true
		}
	}
	expectedRoot := ComputeSourceRoot(p.Sources)
	if p.SourceRoot != expectedRoot {
		return fmt.Errorf("source_root mismatch: got %s want %s", p.SourceRoot, expectedRoot)
	}
	if !ValidOperationClasses[p.Operation.Class] {
		return fmt.Errorf("invalid operation.class %q", p.Operation.Class)
	}
	if strings.TrimSpace(p.Operation.Summary) == "" {
		return errors.New("operation.summary is required")
	}
	if !ValidWorkerKinds[p.Worker.WorkerKind] {
		return fmt.Errorf("invalid worker.worker_kind %q", p.Worker.WorkerKind)
	}
	if strings.TrimSpace(p.Worker.WorkerID) == "" || strings.TrimSpace(p.Worker.DisplayName) == "" {
		return errors.New("worker.worker_id and worker.display_name are required")
	}
	if len(p.AuthorityRefs) == 0 {
		return errors.New("authority_refs is required and must be non-empty for governed-work profile")
	}

	// §3.3 invariant 2: bijection between rule sources, authority_refs, and effects
	authByRule := make(map[string]AuthorityRef, len(p.AuthorityRefs))
	for i, ar := range p.AuthorityRefs {
		if strings.TrimSpace(ar.RuleID) == "" || ar.RuleVersion < 1 || !hex64Re.MatchString(ar.RuleHash) {
			return fmt.Errorf("authority_refs[%d]: invalid rule_id, rule_version, or rule_hash", i)
		}
		if strings.TrimSpace(ar.InstructionRef.IssuerID) == "" || ar.InstructionRef.IssuedAt.IsZero() || strings.TrimSpace(ar.InstructionRef.RegistryLocator) == "" {
			return fmt.Errorf("authority_refs[%d]: instruction_ref requires issuer_id, issued_at, and registry_locator", i)
		}
		if _, dup := authByRule[ar.RuleID]; dup {
			return fmt.Errorf("authority_refs[%d]: duplicate rule_id %q", i, ar.RuleID)
		}
		authByRule[ar.RuleID] = ar
	}

	effByRule := make(map[string]RuleEffect, len(p.Effects))
	for i, ef := range p.Effects {
		if strings.TrimSpace(ef.RuleID) == "" || !ValidEffectTypes[ef.Effect] || strings.TrimSpace(ef.Detail) == "" {
			return fmt.Errorf("effects[%d]: invalid rule_id, effect, or detail", i)
		}
		if _, dup := effByRule[ef.RuleID]; dup {
			return fmt.Errorf("effects[%d]: duplicate rule_id %q", i, ef.RuleID)
		}
		effByRule[ef.RuleID] = ef
	}

	if len(ruleSources) != len(authByRule) || len(ruleSources) != len(effByRule) {
		return fmt.Errorf("rule bijection violation: %d rule sources, %d authority_refs, %d effects",
			len(ruleSources), len(authByRule), len(effByRule))
	}
	for ruleID, src := range ruleSources {
		ar, okA := authByRule[ruleID]
		if !okA {
			return fmt.Errorf("rule %q in sources missing matching authority_refs entry", ruleID)
		}
		if ar.RuleHash != src.SourceHash {
			return fmt.Errorf("rule %q source_hash %s != authority_refs rule_hash %s", ruleID, src.SourceHash, ar.RuleHash)
		}
		if _, okE := effByRule[ruleID]; !okE {
			return fmt.Errorf("rule %q in sources missing matching effects entry", ruleID)
		}
	}

	if p.IssuedAt.IsZero() || p.Expiry.IsZero() {
		return errors.New("issued_at and expiry are required")
	}
	if _, ok := record.ClassificationRank[strings.ToUpper(p.Classification.Level)]; !ok {
		return fmt.Errorf("invalid classification.level %q", p.Classification.Level)
	}
	if hasExternal && p.Classification.ProvenanceBasis != "declared" {
		return errors.New("records with external sources must have provenance_basis=\"declared\"")
	}
	return nil
}

// ParseWorkEnvelope decodes and validates a V2 governed-work DSSE envelope.
func ParseWorkEnvelope(env crypto.DSSEEnvelope) (WorkPayload, error) {
	if env.PayloadType != PayloadTypeWorkV2 {
		return WorkPayload{}, fmt.Errorf("unexpected payloadType %q", env.PayloadType)
	}
	raw, err := env.DecodePayload()
	if err != nil {
		return WorkPayload{}, err
	}
	var payload WorkPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return WorkPayload{}, fmt.Errorf("unmarshal work payload: %w", err)
	}
	if err := payload.Validate(); err != nil {
		return WorkPayload{}, err
	}
	return payload, nil
}
