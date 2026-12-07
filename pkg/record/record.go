package record

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
)

const (
	PayloadTypeDerivationV1 = "application/vnd.g1.derivation.v1+json"
	PayloadTypeDocketV1     = "application/vnd.g1.docket.v1+json"
)

var (
	hex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidV7Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// ClassificationRank defines the ordered estate classification lattice.
var ClassificationRank = map[string]int{
	"PUBLIC":       0,
	"INTERNAL":     1,
	"CONFIDENTIAL": 2,
	"RESTRICTED":   3,
	"SECRET":       4,
}

var ValidArtifactClasses = map[string]bool{
	"chunk":          true,
	"embedding":      true,
	"summary":        true,
	"extraction":     true,
	"memory_entry":   true,
	"dataset":        true,
	"output":         true,
	"index_snapshot": true,
}

var ValidTransformClasses = map[string]bool{
	"chunk":            true,
	"embed":            true,
	"quantize":         true,
	"summarize":        true,
	"extract":          true,
	"memory_write":     true,
	"dataset_assembly": true,
	"generate":         true,
	"redact":           true,
	"translate":        true,
	"aggregate":        true,
}

// MechanicalTransforms must not invent a model_id.
var MechanicalTransforms = map[string]bool{
	"chunk":            true,
	"quantize":         true,
	"dataset_assembly": true,
	"aggregate":        true,
}

// ModelTransforms require a non-empty model_id.
var ModelTransforms = map[string]bool{
	"embed":     true,
	"summarize": true,
	"extract":   true,
	"generate":  true,
	"translate": true,
}

var ValidAuthorityTypes = map[string]bool{
	"execution_grant": true,
	"delegation":      true,
	"standing_class":  true,
	"human":           true,
}

// Locator identifies where a derivative lives in an external store.
type Locator struct {
	System string `json:"system"`
	Store  string `json:"store"`
	Key    string `json:"key"`
}

func (l Locator) String() string {
	return fmt.Sprintf("%s:%s:%s", l.System, l.Store, l.Key)
}

// AlternateRepresentation declares a deterministic quantized fingerprint for a derivative vector.
type AlternateRepresentation struct {
	Method         string         `json:"method"`
	Parameters     map[string]any `json:"parameters"`
	ContentSHA256  string         `json:"content_sha256"`
	CodebookSHA256 string         `json:"codebook_sha256,omitempty"`
}

// StoreQuantizationConfig declares store-internal quantization for chain-anchored verification.
type StoreQuantizationConfig struct {
	StoreSystem string         `json:"store_system"`
	Method      string         `json:"method"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

// Derivative describes the artifact (or batch) being born.
type Derivative struct {
	ArtifactClass            string                    `json:"artifact_class"`
	ContentSHA256            string                    `json:"content_sha256"`
	BatchMode                string                    `json:"batch_mode,omitempty"` // "single" (default) or "batch"
	ItemsRoot                string                    `json:"items_root,omitempty"`
	ItemCount                int                       `json:"item_count,omitempty"`
	Locator                  *Locator                  `json:"locator,omitempty"`
	SizeBytes                int64                     `json:"size_bytes"`
	AlternateRepresentations []AlternateRepresentation `json:"alternate_representations,omitempty"`
	StoreQuantization        *StoreQuantizationConfig  `json:"store_quantization,omitempty"`
}

// SourceRef names one source artifact contributing to the derivation.
type SourceRef struct {
	RefType                string   `json:"ref_type"` // docket_record, derivation_record, external
	RefID                  string   `json:"ref_id"`
	ContentSHA256          string   `json:"content_sha256"`
	DeclaredClassification string   `json:"declared_classification,omitempty"`
	DeclaredHandlingTerms  []string `json:"declared_handling_terms,omitempty"`
}

// SourceKey returns the canonical reverse-index key "<ref_type>:<ref_id>".
func (s SourceRef) SourceKey() string {
	return fmt.Sprintf("%s:%s", s.RefType, s.RefID)
}

// Transformer identifies the service and optional model performing the transform.
type Transformer struct {
	ServiceID      string  `json:"service_id"`
	ServiceVersion string  `json:"service_version"`
	ModelID        *string `json:"model_id"`
	ModelVersion   *string `json:"model_version"`
}

// Transform describes the transformation event.
type Transform struct {
	Class          string      `json:"class"`
	Transformer    Transformer `json:"transformer"`
	PipelineRunID  string      `json:"pipeline_run_id"`
	ParametersHash string      `json:"parameters_hash"`
}

// Authority binds the transform to a grant, delegation, class, and ultimately a human.
type Authority struct {
	Type    string `json:"type"`
	Ref     string `json:"ref"`
	HumanID string `json:"human_id"`
}

// Classification holds computed classification and handling restrictions.
type Classification struct {
	Level           string   `json:"level"`
	HandlingTerms   []string `json:"handling_terms"`
	ProvenanceBasis string   `json:"provenance_basis"` // "examined" or "declared"
}

// Validity holds issuance, inherited expiry, and live verification flags.
type Validity struct {
	IssuedAt                  time.Time `json:"issued_at"`
	ExpiresAt                 time.Time `json:"expires_at"`
	ExpiryBasis               string    `json:"expiry_basis"` // "inherited" or "defaulted"
	SourcesVerifiedAtIssuance bool      `json:"sources_verified_at_issuance"`
}

// Signer identifies the signing pipeline and key.
type Signer struct {
	SignerID string `json:"signer_id"`
	KeyID    string `json:"key_id"`
}

// DerivationPayload is the signed application/vnd.g1.derivation.v1+json payload.
type DerivationPayload struct {
	RecordID       string         `json:"record_id"`
	RecordVersion  int            `json:"record_version"`
	SigningProfile string         `json:"signing_profile,omitempty"`
	Derivative     Derivative     `json:"derivative"`
	Sources        []SourceRef    `json:"sources"`
	SourcesRoot    string         `json:"sources_root"`
	SourceCount    int            `json:"source_count"`
	Transform      Transform      `json:"transform"`
	Authority      Authority      `json:"authority"`
	Classification Classification `json:"classification"`
	Validity       Validity       `json:"validity"`
	Signer         Signer         `json:"signer"`
}

// StoredRecord wraps a DSSE envelope with its parsed payload and runtime metadata.
type StoredRecord struct {
	Envelope      crypto.DSSEEnvelope `json:"envelope"`
	Payload       DerivationPayload   `json:"payload"`
	Locator       *Locator            `json:"locator,omitempty"`
	Revoked       bool                `json:"revoked"`
	RevokedAt     *time.Time          `json:"revoked_at,omitempty"`
	RevokeReason  string              `json:"revoke_reason,omitempty"`
	RevokedBy     string              `json:"revoked_by,omitempty"`
	CascadeID     string              `json:"cascade_id,omitempty"`
	RegisteredAt  time.Time           `json:"registered_at"`
}

// DocketRecord represents a signed Docket classification attestation for data at rest.
type DocketRecord struct {
	DocketID       string    `json:"docket_id"`
	SigningProfile string    `json:"signing_profile,omitempty"`
	ContentSHA256  string    `json:"content_sha256"`
	Classification string    `json:"classification"`
	HandlingTerms  []string  `json:"handling_terms"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	Revoked        bool      `json:"revoked"`
	RevokeReason   string    `json:"revoke_reason,omitempty"`
	SignerID       string    `json:"signer_id"`
	KeyID          string    `json:"key_id"`
}

// ComputeSourcesRoot computes the RFC 6962 Merkle root over JCS-encoded sources.
func ComputeSourcesRoot(sources []SourceRef) (string, error) {
	leaves := make([][]byte, len(sources))
	for i, s := range sources {
		b, err := crypto.CanonicalJSON(s)
		if err != nil {
			return "", err
		}
		leaves[i] = b
	}
	return crypto.MerkleRoot(leaves), nil
}

// MaxClassification returns the higher classification level in the estate lattice.
func MaxClassification(a, b string) (string, error) {
	ra, okA := ClassificationRank[strings.ToUpper(a)]
	if !okA {
		return "", fmt.Errorf("unknown classification %q", a)
	}
	rb, okB := ClassificationRank[strings.ToUpper(b)]
	if !okB {
		return "", fmt.Errorf("unknown classification %q", b)
	}
	if ra >= rb {
		return strings.ToUpper(a), nil
	}
	return strings.ToUpper(b), nil
}

// UnionHandlingTerms computes the sorted, deduplicated union of restriction terms
// (equivalent to the intersection of allowed actions).
func UnionHandlingTerms(sets ...[]string) []string {
	seen := make(map[string]struct{})
	for _, s := range sets {
		for _, term := range s {
			t := strings.TrimSpace(term)
			if t != "" {
				seen[t] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// IsSupersetHandling returns true if childTerms contains every term in parentTerms.
func IsSupersetHandling(childTerms, parentTerms []string) bool {
	set := make(map[string]struct{}, len(childTerms))
	for _, t := range childTerms {
		set[t] = struct{}{}
	}
	for _, p := range parentTerms {
		if _, ok := set[p]; !ok {
			return false
		}
	}
	return true
}

// Validate checks structural and normative invariants of a DerivationPayload.
func (p *DerivationPayload) Validate() error {
	if !uuidV7Re.MatchString(p.RecordID) {
		return fmt.Errorf("record_id %q is not a valid UUIDv7", p.RecordID)
	}
	if p.RecordVersion != 1 {
		return fmt.Errorf("unsupported record_version %d", p.RecordVersion)
	}
	if !ValidArtifactClasses[p.Derivative.ArtifactClass] {
		return fmt.Errorf("invalid artifact_class %q", p.Derivative.ArtifactClass)
	}
	if !hex64Re.MatchString(p.Derivative.ContentSHA256) {
		return errors.New("derivative.content_sha256 must be 64 lowercase hex chars")
	}
	if p.Derivative.SizeBytes < 0 {
		return errors.New("derivative.size_bytes must be >= 0")
	}
	sourceHashes := make(map[string]bool, len(p.Sources))
	for _, s := range p.Sources {
		sourceHashes[s.ContentSHA256] = true
	}
	for i, alt := range p.Derivative.AlternateRepresentations {
		if strings.TrimSpace(alt.Method) == "" {
			return fmt.Errorf("derivative.alternate_representations[%d]: method is required", i)
		}
		if !hex64Re.MatchString(alt.ContentSHA256) {
			return fmt.Errorf("derivative.alternate_representations[%d]: content_sha256 must be 64 lowercase hex chars", i)
		}
		if strings.EqualFold(alt.Method, "pq") {
			if !hex64Re.MatchString(alt.CodebookSHA256) {
				return fmt.Errorf("derivative.alternate_representations[%d]: pq requires 64-hex codebook_sha256", i)
			}
			if !sourceHashes[alt.CodebookSHA256] {
				return fmt.Errorf("derivative.alternate_representations[%d]: pq codebook_sha256 must be recorded as a source in sources[]", i)
			}
		}
	}
	if p.Derivative.StoreQuantization != nil {
		if strings.TrimSpace(p.Derivative.StoreQuantization.StoreSystem) == "" || strings.TrimSpace(p.Derivative.StoreQuantization.Method) == "" {
			return errors.New("derivative.store_quantization requires store_system and method")
		}
	}
	if p.Derivative.BatchMode == "batch" {
		if !hex64Re.MatchString(p.Derivative.ItemsRoot) {
			return errors.New("batch derivative requires valid items_root")
		}
		if p.Derivative.ItemCount < 1 {
			return errors.New("batch derivative requires item_count >= 1")
		}
		if p.Derivative.ContentSHA256 != p.Derivative.ItemsRoot {
			return errors.New("batch derivative content_sha256 must equal items_root")
		}
	} else if p.Derivative.BatchMode != "" && p.Derivative.BatchMode != "single" {
		return fmt.Errorf("invalid batch_mode %q", p.Derivative.BatchMode)
	}
	if len(p.Sources) == 0 {
		return errors.New("sources must be non-empty")
	}
	if p.SourceCount < len(p.Sources) {
		return errors.New("source_count must be >= len(sources)")
	}
	hasExternal := false
	for i, s := range p.Sources {
		switch s.RefType {
		case "docket_record", "derivation_record":
		case "external":
			hasExternal = true
			if _, ok := ClassificationRank[strings.ToUpper(s.DeclaredClassification)]; !ok {
				return fmt.Errorf("sources[%d]: external source requires valid declared_classification", i)
			}
		default:
			return fmt.Errorf("sources[%d]: invalid ref_type %q", i, s.RefType)
		}
		if strings.TrimSpace(s.RefID) == "" {
			return fmt.Errorf("sources[%d]: ref_id is required", i)
		}
		if !hex64Re.MatchString(s.ContentSHA256) {
			return fmt.Errorf("sources[%d]: content_sha256 must be 64 lowercase hex chars", i)
		}
	}
	expectedRoot, err := ComputeSourcesRoot(p.Sources)
	if err != nil {
		return fmt.Errorf("compute sources_root: %w", err)
	}
	if p.SourceCount == len(p.Sources) && p.SourcesRoot != expectedRoot {
		return fmt.Errorf("sources_root mismatch: got %s want %s", p.SourcesRoot, expectedRoot)
	}
	if !ValidTransformClasses[p.Transform.Class] {
		return fmt.Errorf("invalid transform.class %q", p.Transform.Class)
	}
	if p.Transform.Transformer.ServiceID == "" || p.Transform.Transformer.ServiceVersion == "" {
		return errors.New("transform.transformer service_id and service_version are required")
	}
	if MechanicalTransforms[p.Transform.Class] && p.Transform.Transformer.ModelID != nil && *p.Transform.Transformer.ModelID != "" {
		return fmt.Errorf("mechanical transform %q must not specify model_id", p.Transform.Class)
	}
	if ModelTransforms[p.Transform.Class] && (p.Transform.Transformer.ModelID == nil || *p.Transform.Transformer.ModelID == "") {
		return fmt.Errorf("model transform %q requires model_id", p.Transform.Class)
	}
	if p.Transform.PipelineRunID == "" {
		return errors.New("transform.pipeline_run_id is required")
	}
	if !hex64Re.MatchString(p.Transform.ParametersHash) {
		return errors.New("transform.parameters_hash must be 64 lowercase hex chars")
	}
	if !ValidAuthorityTypes[p.Authority.Type] {
		return fmt.Errorf("invalid authority.type %q", p.Authority.Type)
	}
	if p.Authority.Ref == "" || p.Authority.HumanID == "" {
		return errors.New("authority.ref and authority.human_id are required")
	}
	if _, ok := ClassificationRank[strings.ToUpper(p.Classification.Level)]; !ok {
		return fmt.Errorf("invalid classification.level %q", p.Classification.Level)
	}
	if hasExternal && p.Classification.ProvenanceBasis != "declared" {
		return errors.New("records with external sources must have provenance_basis=\"declared\"")
	}
	if p.Classification.ProvenanceBasis != "examined" && p.Classification.ProvenanceBasis != "declared" {
		return fmt.Errorf("invalid provenance_basis %q", p.Classification.ProvenanceBasis)
	}
	if p.Validity.IssuedAt.IsZero() || p.Validity.ExpiresAt.IsZero() {
		return errors.New("validity.issued_at and expires_at are required")
	}
	if p.Validity.ExpiryBasis != "inherited" && p.Validity.ExpiryBasis != "defaulted" {
		return fmt.Errorf("invalid validity.expiry_basis %q", p.Validity.ExpiryBasis)
	}
	if p.Signer.SignerID == "" || p.Signer.KeyID == "" {
		return errors.New("signer.signer_id and signer.key_id are required")
	}
	return nil
}

// ParseDerivationEnvelope decodes and validates the payload inside a DSSE envelope.
func ParseDerivationEnvelope(env crypto.DSSEEnvelope) (DerivationPayload, error) {
	if env.PayloadType != PayloadTypeDerivationV1 {
		return DerivationPayload{}, fmt.Errorf("unexpected payloadType %q", env.PayloadType)
	}
	raw, err := env.DecodePayload()
	if err != nil {
		return DerivationPayload{}, err
	}
	var payload DerivationPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return DerivationPayload{}, fmt.Errorf("unmarshal derivation payload: %w", err)
	}
	if err := payload.Validate(); err != nil {
		return DerivationPayload{}, err
	}
	return payload, nil
}
