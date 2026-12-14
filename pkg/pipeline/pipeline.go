package pipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
)

const (
	Version             = "1.0.0"
	PayloadTypePipeline = "application/vnd.g1.pedigree.pipeline.v1+json"
)

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ReadFileConfined reads a file using os.OpenRoot (Go 1.24+) confined to its parent
// directory so path traversal escapes are impossible at the OS boundary.
func ReadFileConfined(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// Transformation describes the tool and optional model/version that performed the derivation.
// Pedigree certifies the derivation, never model safety or quality.
type Transformation struct {
	Tool         string `json:"tool"`
	Version      string `json:"version"`
	ModelName    string `json:"model_name,omitempty"`
	ModelVersion string `json:"model_version,omitempty"`
}

// ManifestInput declares one input to a pipeline transformation.
type ManifestInput struct {
	Locator        string   `json:"locator"`
	SHA256         string   `json:"sha256"`
	RecordRef      string   `json:"record_ref,omitempty"` // optional Docket or earlier Pedigree record
	Classification string   `json:"classification,omitempty"`
	Terms          []string `json:"terms,omitempty"`
}

// ManifestOutput declares one output produced by a pipeline transformation.
type ManifestOutput struct {
	Locator       string `json:"locator"`
	SHA256        string `json:"sha256"`
	ArtifactClass string `json:"artifact_class,omitempty"`
}

// Manifest is the operator-declared pedigree-manifest.json intake document.
type Manifest struct {
	SchemaVersion  string           `json:"schema_version,omitempty"`
	Transformation Transformation   `json:"transformation"`
	Inputs         []ManifestInput  `json:"inputs"`
	Outputs        []ManifestOutput `json:"outputs"`
}

// RunContext captures CI/pipeline execution metadata injected at attestation time.
type RunContext struct {
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	RunID  string `json:"run_id,omitempty"`
	RunURL string `json:"run_url,omitempty"`
	Human  string `json:"human,omitempty"`
}

// RevocationEntry identifies a revoked source by record_id, locator, or content sha256.
type RevocationEntry struct {
	Ref    string `json:"ref,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// RevocationList is an optional offline list of revoked sources/records.
type RevocationList struct {
	Revoked []RevocationEntry `json:"revoked"`
}

// ResolvedInput records the verified fingerprint, lineage, and papered/unpapered status of one input.
type ResolvedInput struct {
	Locator         string   `json:"locator"`
	SHA256          string   `json:"sha256"`
	Papered         bool     `json:"papered"`
	RecordRef       string   `json:"record_ref,omitempty"`
	ParentRecordID  string   `json:"parent_record_id,omitempty"`
	AncestorIDs     []string `json:"ancestor_ids,omitempty"`
	AncestorSHA256s []string `json:"ancestor_sha256s,omitempty"`
	Classification  string   `json:"classification,omitempty"`
	InheritedTerms  []string `json:"inherited_terms,omitempty"`
	Revoked         bool     `json:"revoked,omitempty"`
	RevokeReason    string   `json:"revoke_reason,omitempty"`
}

// PipelineDerivationPayload is the canonical payload dual-signed (Ed25519 + ML-DSA-65 FIPS 204).
type PipelineDerivationPayload struct {
	RecordID                string           `json:"record_id"`
	SchemaVersion           string           `json:"schema_version"`
	SigningProfile          string           `json:"signing_profile"`
	IssuedAt                string           `json:"issued_at"`
	Transformation          Transformation   `json:"transformation"`
	RunContext              RunContext       `json:"run_context"`
	Inputs                  []ResolvedInput  `json:"inputs"`
	UnpaperedInputs         []string         `json:"unpapered_inputs,omitempty"`
	RevokedSources          []string         `json:"revoked_sources,omitempty"`
	Outputs                 []ManifestOutput `json:"outputs"`
	InheritedClassification string           `json:"inherited_classification"`
	InheritedTerms          []string         `json:"inherited_terms"`
	SourcesRoot             string           `json:"sources_root"`
	DerivationNotice        string           `json:"derivation_notice"`
}

// AttestOptions configures a pipeline attestation run.
type AttestOptions struct {
	ManifestPath        string
	RevocationsPath     string
	KeyRing             *crypto.KeyRing
	UnsignedSummaryOnly bool
	FailOn              string // "none", "unpapered", "revoked"
	RunContext          RunContext
	Now                 time.Time
}

// AttestResult holds the outcome of Attest().
type AttestResult struct {
	Payload       PipelineDerivationPayload `json:"payload"`
	Envelope      *crypto.DSSEEnvelope      `json:"envelope,omitempty"`
	PayloadSHA256 string                    `json:"payload_sha256,omitempty"`
	Signed        bool                      `json:"signed"`
	GateBreach    bool                      `json:"gate_breach"`
	GateReason    string                    `json:"gate_reason,omitempty"`
	Summary       string                    `json:"summary"`
}

// VerifyReport holds the outcome of VerifyRecord().
type VerifyReport struct {
	Valid          bool                      `json:"valid"`
	SignatureBasis string                    `json:"signature_basis"`
	VerifyError    string                    `json:"verify_error,omitempty"`
	RevokedFound   []string                  `json:"revoked_found,omitempty"`
	RecordID       string                    `json:"record_id,omitempty"`
	PayloadSHA256  string                    `json:"payload_sha256,omitempty"`
	Human          string                    `json:"human,omitempty"`
	Payload        PipelineDerivationPayload `json:"payload"`
}

// PublicKeyBundle is the serializable offline verification key file.
type PublicKeyBundle struct {
	SignerID   string                   `json:"signer_id,omitempty"`
	PublicKeys []crypto.PublicKeyRecord `json:"public_keys"`
}

// LoadPublicKeyRing loads a PublicKeyBundle or full KeyRing JSON into a verify-only KeyRing.
func LoadPublicKeyRing(path string) (*crypto.KeyRing, error) {
	raw, err := ReadFileConfined(path)
	if err != nil {
		return nil, fmt.Errorf("read public keys %s: %w", path, err)
	}
	var bundle PublicKeyBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("parse public keys %s: %w", path, err)
	}
	if len(bundle.PublicKeys) == 0 {
		return nil, fmt.Errorf("no public keys found in %s", path)
	}
	kr, err := crypto.LoadOrCreateKeyRing("", "verifier")
	if err != nil {
		return nil, err
	}
	for _, pk := range bundle.PublicKeys {
		if err := kr.RegisterPublicKey(pk); err != nil {
			return nil, fmt.Errorf("register public key %s: %w", pk.KeyID, err)
		}
	}
	return kr, nil
}

// SavePublicBundle writes a KeyRing's public keys to path as JSON.
func SavePublicBundle(kr *crypto.KeyRing, path string) error {
	sid, _, _ := kr.ActiveSigningKey()
	bundle := PublicKeyBundle{
		SignerID:   sid,
		PublicKeys: kr.ListPublicKeys(),
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	return os.WriteFile(path, data, 0o644)
}

// LoadRevocations reads an optional revocation list JSON file.
func LoadRevocations(path string) (RevocationList, error) {
	if strings.TrimSpace(path) == "" {
		return RevocationList{}, nil
	}
	raw, err := ReadFileConfined(path)
	if err != nil {
		return RevocationList{}, fmt.Errorf("read revocations %s: %w", path, err)
	}
	var rl RevocationList
	if err := json.Unmarshal(raw, &rl); err != nil {
		return RevocationList{}, fmt.Errorf("parse revocations %s: %w", path, err)
	}
	return rl, nil
}

func (rl RevocationList) check(candidates ...string) (bool, string) {
	for _, entry := range rl.Revoked {
		ref := strings.TrimSpace(entry.Ref)
		sha := strings.ToLower(strings.TrimSpace(entry.SHA256))
		reason := entry.Reason
		if reason == "" {
			reason = "source revoked"
		}
		for _, c := range candidates {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if (ref != "" && c == ref) || (sha != "" && strings.ToLower(c) == sha) {
				return true, reason
			}
		}
	}
	return false, ""
}

// Attest validates a pedigree-manifest.json, verifies input fingerprints, resolves any
// parent Docket/Pedigree records, checks revocations, inherits terms (never freer than sources),
// enforces --fail-on, and dual-signs the derivation record (unless unsigned summary-only).
func Attest(opts AttestOptions) (*AttestResult, error) {
	failOn := strings.ToLower(strings.TrimSpace(opts.FailOn))
	if failOn == "" {
		failOn = "none"
	}
	if failOn != "none" && failOn != "unpapered" && failOn != "revoked" {
		return nil, fmt.Errorf("unsupported --fail-on %q (expected none, unpapered, or revoked)", opts.FailOn)
	}
	if strings.TrimSpace(opts.ManifestPath) == "" {
		return nil, errors.New("manifest path is required")
	}

	raw, err := ReadFileConfined(opts.ManifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", opts.ManifestPath, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", opts.ManifestPath, err)
	}
	if strings.TrimSpace(m.Transformation.Tool) == "" || strings.TrimSpace(m.Transformation.Version) == "" {
		return nil, errors.New("manifest transformation requires non-empty tool and version")
	}
	if len(m.Inputs) == 0 {
		return nil, errors.New("manifest requires at least one input")
	}
	if len(m.Outputs) == 0 {
		return nil, errors.New("manifest requires at least one output")
	}

	revs, err := LoadRevocations(opts.RevocationsPath)
	if err != nil {
		return nil, err
	}

	manifestDir := filepath.Dir(filepath.Clean(opts.ManifestPath))
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var resolvedInputs []ResolvedInput
	var unpapered []string
	var revokedSources []string
	var allTermSets [][]string
	maxClass := "PUBLIC"
	var sourceRefs []record.SourceRef

	for idx, inp := range m.Inputs {
		loc := strings.TrimSpace(inp.Locator)
		sha := strings.ToLower(strings.TrimSpace(inp.SHA256))
		if loc == "" {
			return nil, fmt.Errorf("input[%d]: locator is required", idx)
		}
		if !hex64Re.MatchString(sha) {
			return nil, fmt.Errorf("input[%d] (%s): sha256 must be 64 lowercase hex characters", idx, loc)
		}

		// If locator points to an existing local file, verify its actual SHA-256 matches declared sha256.
		if localPath := resolveRelativePath(manifestDir, loc); localPath != "" {
			if fileBytes, rErr := ReadFileConfined(localPath); rErr == nil {
				actual := crypto.SHA256Hex(fileBytes)
				if actual != sha {
					return nil, fmt.Errorf("input[%d] (%s): sha256 mismatch (declared %s, actual %s)", idx, loc, sha, actual)
				}
			}
		}

		ri := ResolvedInput{
			Locator:        loc,
			SHA256:         sha,
			RecordRef:      strings.TrimSpace(inp.RecordRef),
			Classification: strings.ToUpper(strings.TrimSpace(inp.Classification)),
			InheritedTerms: record.UnionHandlingTerms(inp.Terms),
		}
		if ri.Classification != "" {
			if mc, mErr := record.MaxClassification(maxClass, ri.Classification); mErr == nil {
				maxClass = mc
			}
		}
		if len(ri.InheritedTerms) > 0 {
			allTermSets = append(allTermSets, ri.InheritedTerms)
		}

		if ri.RecordRef != "" {
			parentInfo, pErr := resolveParentRecord(manifestDir, ri.RecordRef)
			if pErr != nil {
				return nil, fmt.Errorf("input[%d] (%s): resolve record_ref %q: %w", idx, loc, ri.RecordRef, pErr)
			}
			ri.Papered = true
			ri.ParentRecordID = parentInfo.RecordID
			ri.AncestorIDs = parentInfo.AncestorIDs
			ri.AncestorSHA256s = parentInfo.AncestorSHA256s
			if parentInfo.Classification != "" {
				if ri.Classification == "" {
					ri.Classification = parentInfo.Classification
				} else if mc, mErr := record.MaxClassification(ri.Classification, parentInfo.Classification); mErr == nil {
					ri.Classification = mc
				}
				if mc, mErr := record.MaxClassification(maxClass, ri.Classification); mErr == nil {
					maxClass = mc
				}
			}
			ri.InheritedTerms = record.UnionHandlingTerms(ri.InheritedTerms, parentInfo.Terms)
			if len(ri.InheritedTerms) > 0 {
				allTermSets = append(allTermSets, ri.InheritedTerms)
			}
			if parentInfo.Revoked {
				ri.Revoked = true
				ri.RevokeReason = parentInfo.RevokeReason
			}
		} else {
			// Inputs without papers are explicitly recorded as unpapered — never silently blessed.
			ri.Papered = false
			unpapered = append(unpapered, loc)
		}

		// Check revocation list against this input, its parent record, and all transitive ancestors.
		checkList := []string{loc, sha, ri.RecordRef, ri.ParentRecordID}
		checkList = append(checkList, ri.AncestorIDs...)
		checkList = append(checkList, ri.AncestorSHA256s...)
		if isRev, reason := revs.check(checkList...); isRev {
			ri.Revoked = true
			if ri.RevokeReason == "" {
				ri.RevokeReason = reason
			}
		}
		if ri.Revoked {
			revokedSources = append(revokedSources, fmt.Sprintf("%s (%s)", loc, ri.RevokeReason))
		}

		resolvedInputs = append(resolvedInputs, ri)
		refType := "external"
		refID := loc
		if ri.Papered && ri.ParentRecordID != "" {
			refType = "derivation_record"
			refID = ri.ParentRecordID
		}
		sourceRefs = append(sourceRefs, record.SourceRef{
			RefType:                refType,
			RefID:                  refID,
			ContentSHA256:          sha,
			DeclaredClassification: ri.Classification,
			DeclaredHandlingTerms:  ri.InheritedTerms,
		})
	}

	// Validate outputs (and verify local file SHA-256 if file exists).
	for idx, out := range m.Outputs {
		loc := strings.TrimSpace(out.Locator)
		sha := strings.ToLower(strings.TrimSpace(out.SHA256))
		if loc == "" || !hex64Re.MatchString(sha) {
			return nil, fmt.Errorf("output[%d]: locator and 64-char hex sha256 are required", idx)
		}
		if localPath := resolveRelativePath(manifestDir, loc); localPath != "" {
			if fileBytes, rErr := ReadFileConfined(localPath); rErr == nil {
				actual := crypto.SHA256Hex(fileBytes)
				if actual != sha {
					return nil, fmt.Errorf("output[%d] (%s): sha256 mismatch (declared %s, actual %s)", idx, loc, sha, actual)
				}
			}
		}
		m.Outputs[idx].Locator = loc
		m.Outputs[idx].SHA256 = sha
	}

	sourcesRoot, err := record.ComputeSourcesRoot(sourceRefs)
	if err != nil {
		return nil, fmt.Errorf("compute sources root: %w", err)
	}

	inheritedTerms := record.UnionHandlingTerms(allTermSets...)
	if inheritedTerms == nil {
		inheritedTerms = []string{}
	}

	profile := crypto.SigningProfileDual
	if opts.UnsignedSummaryOnly || opts.KeyRing == nil {
		profile = "unsigned-summary-only"
	}

	payload := PipelineDerivationPayload{
		RecordID:                crypto.UUIDv7(),
		SchemaVersion:           "1.0",
		SigningProfile:          profile,
		IssuedAt:                now.UTC().Format(time.RFC3339),
		Transformation:          m.Transformation,
		RunContext:              opts.RunContext,
		Inputs:                  resolvedInputs,
		UnpaperedInputs:         unpapered,
		RevokedSources:          revokedSources,
		Outputs:                 m.Outputs,
		InheritedClassification: maxClass,
		InheritedTerms:          inheritedTerms,
		SourcesRoot:             sourcesRoot,
		DerivationNotice:        "Pedigree certifies the derivation as declared in this pipeline run under the named human; it does not attest model safety or quality.",
	}

	res := &AttestResult{
		Payload: payload,
	}

	// Enforce --fail-on BEFORE signing so breached runs never emit a signed record.
	if failOn == "unpapered" && len(unpapered) > 0 {
		res.GateBreach = true
		res.GateReason = fmt.Sprintf("policy breach (--fail-on unpapered): %d unpapered input(s): %s", len(unpapered), strings.Join(unpapered, ", "))
		res.Summary = RenderSummary(payload, "", false, res.GateReason)
		return res, nil
	}
	if failOn == "revoked" && len(revokedSources) > 0 {
		res.GateBreach = true
		res.GateReason = fmt.Sprintf("policy breach (--fail-on revoked): %d revoked source(s) in lineage: %s", len(revokedSources), strings.Join(revokedSources, ", "))
		res.Summary = RenderSummary(payload, "", false, res.GateReason)
		return res, nil
	}

	if opts.UnsignedSummaryOnly || opts.KeyRing == nil {
		res.Signed = false
		res.Summary = RenderSummary(payload, "", false, "")
		return res, nil
	}

	canon, err := crypto.CanonicalJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("canonicalize derivation payload: %w", err)
	}
	env, err := opts.KeyRing.SignDSSEDual(PayloadTypePipeline, canon)
	if err != nil {
		return nil, fmt.Errorf("dual-sign derivation record: %w", err)
	}
	sha := crypto.SHA256Hex(canon)
	res.Envelope = &env
	res.PayloadSHA256 = sha
	res.Signed = true
	res.Summary = RenderSummary(payload, sha, true, "")
	return res, nil
}

// VerifyRecord verifies dual Ed25519 + ML-DSA-65 signatures on a pipeline derivation record
// AND checks whether any source in the transitive derivation chain has been revoked.
func VerifyRecord(recordPath, pubPath, revocationsPath string) (*VerifyReport, error) {
	rawEnv, err := ReadFileConfined(recordPath)
	if err != nil {
		return nil, fmt.Errorf("read record %s: %w", recordPath, err)
	}
	var env crypto.DSSEEnvelope
	if err := json.Unmarshal(rawEnv, &env); err != nil {
		return nil, fmt.Errorf("parse DSSE record %s: %w", recordPath, err)
	}
	verifier, err := LoadPublicKeyRing(pubPath)
	if err != nil {
		return nil, err
	}
	revs, err := LoadRevocations(revocationsPath)
	if err != nil {
		return nil, err
	}

	rep := &VerifyReport{}
	vres, vErr := verifier.VerifyDSSEWithPolicy(env, true)
	rep.SignatureBasis = vres.SignatureBasis
	if vErr != nil {
		rep.Valid = false
		rep.VerifyError = vErr.Error()
		return rep, nil
	}

	payloadBytes, err := env.DecodePayload()
	if err != nil {
		rep.Valid = false
		rep.VerifyError = fmt.Sprintf("decode payload: %v", err)
		return rep, nil
	}
	var payload PipelineDerivationPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		rep.Valid = false
		rep.VerifyError = fmt.Sprintf("unmarshal payload: %v", err)
		return rep, nil
	}
	rep.RecordID = payload.RecordID
	rep.PayloadSHA256 = crypto.SHA256Hex(payloadBytes)
	rep.Human = payload.RunContext.Human
	rep.Payload = payload

	// Check revocation across this record, all direct inputs, and all transitive ancestors.
	var revoked []string
	if isRev, reason := revs.check(payload.RecordID); isRev {
		revoked = append(revoked, fmt.Sprintf("%s (%s)", payload.RecordID, reason))
	}
	for _, rs := range payload.RevokedSources {
		revoked = append(revoked, rs)
	}
	for _, inp := range payload.Inputs {
		cands := []string{inp.Locator, inp.SHA256, inp.RecordRef, inp.ParentRecordID}
		cands = append(cands, inp.AncestorIDs...)
		cands = append(cands, inp.AncestorSHA256s...)
		if isRev, reason := revs.check(cands...); isRev {
			revoked = append(revoked, fmt.Sprintf("%s (%s)", inp.Locator, reason))
		}
	}

	if len(revoked) > 0 {
		rep.Valid = false
		rep.RevokedFound = revoked
		rep.VerifyError = fmt.Sprintf("descendant of revoked source(s): %s", strings.Join(revoked, "; "))
		return rep, nil
	}

	rep.Valid = true
	return rep, nil
}

// RenderSummary builds a plain-language Markdown/text summary of the pipeline derivation.
func RenderSummary(p PipelineDerivationPayload, sha string, signed bool, gateReason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## G1 Pedigree — Pipeline Derivation Summary\n\n")
	if gateReason != "" {
		fmt.Fprintf(&b, "**Status:** BLOCKED — %s\n\n", gateReason)
	} else if signed {
		fmt.Fprintf(&b, "**Status:** Dual-Signed (`Ed25519 + ML-DSA-65 FIPS 204`) · Record `%s` · SHA-256 `%s`\n\n", p.RecordID, sha)
	} else {
		fmt.Fprintf(&b, "**Status:** Unsigned Summary Only (no dual-signed derivation record produced)\n\n")
	}

	modelNote := ""
	if p.Transformation.ModelName != "" {
		modelNote = fmt.Sprintf(" (model: `%s` `%s`)", p.Transformation.ModelName, p.Transformation.ModelVersion)
	}
	fmt.Fprintf(&b, "- **Transformation:** `%s` `%s`%s\n", p.Transformation.Tool, p.Transformation.Version, modelNote)
	if p.RunContext.Human != "" {
		fmt.Fprintf(&b, "- **Standing Human / Actor:** `%s`\n", p.RunContext.Human)
	}
	if p.RunContext.Repo != "" {
		fmt.Fprintf(&b, "- **Run Context:** `%s` @ `%s` (run `%s`)\n", p.RunContext.Repo, p.RunContext.Commit, p.RunContext.RunID)
	}
	fmt.Fprintf(&b, "- **Inherited Classification:** `%s`\n", p.InheritedClassification)
	if len(p.InheritedTerms) > 0 {
		fmt.Fprintf(&b, "- **Inherited Terms:** `%s`\n", strings.Join(p.InheritedTerms, "`, `"))
	}

	fmt.Fprintf(&b, "\n### Sources (%d)\n", len(p.Inputs))
	for _, inp := range p.Inputs {
		paperStatus := "papered"
		if !inp.Papered {
			paperStatus = "**UNPAPERED**"
		}
		if inp.Revoked {
			paperStatus += " · **REVOKED**"
		}
		fmt.Fprintf(&b, "- `%s` (`sha256:%s...`) — %s\n", inp.Locator, inp.SHA256[:12], paperStatus)
	}
	if len(p.UnpaperedInputs) > 0 {
		fmt.Fprintf(&b, "\n> **Unpapered inputs (%d):** `%s`\n", len(p.UnpaperedInputs), strings.Join(p.UnpaperedInputs, "`, `"))
	}

	fmt.Fprintf(&b, "\n### Outputs (%d)\n", len(p.Outputs))
	for _, out := range p.Outputs {
		fmt.Fprintf(&b, "- `%s` (`sha256:%s...`)\n", out.Locator, out.SHA256[:12])
	}
	fmt.Fprintf(&b, "\n_%s_\n", p.DerivationNotice)
	return b.String()
}

type resolvedParent struct {
	RecordID        string
	Classification  string
	Terms           []string
	AncestorIDs     []string
	AncestorSHA256s []string
	Revoked         bool
	RevokeReason    string
}

func resolveRelativePath(baseDir, p string) string {
	if p == "" || strings.Contains(p, "://") {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

func resolveParentRecord(baseDir, ref string) (resolvedParent, error) {
	p := resolveRelativePath(baseDir, ref)
	if p == "" {
		return resolvedParent{}, fmt.Errorf("unsupported record_ref %q (local file path required)", ref)
	}
	raw, err := ReadFileConfined(p)
	if err != nil {
		return resolvedParent{}, err
	}

	// Unwrap DSSE envelope if present; otherwise parse directly (e.g. Docket JSON record).
	payloadBytes := raw
	var env crypto.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Payload != "" && len(env.Signatures) > 0 {
		if dec, dErr := env.DecodePayload(); dErr == nil {
			payloadBytes = dec
		}
	}

	// Try PipelineDerivationPayload first
	var pipeP PipelineDerivationPayload
	if err := json.Unmarshal(payloadBytes, &pipeP); err == nil && pipeP.RecordID != "" && len(pipeP.Inputs) > 0 {
		ancIDs := make(map[string]bool)
		ancSHAs := make(map[string]bool)
		ancIDs[pipeP.RecordID] = true
		revoked := len(pipeP.RevokedSources) > 0
		reason := ""
		if revoked {
			reason = strings.Join(pipeP.RevokedSources, "; ")
		}
		for _, inp := range pipeP.Inputs {
			ancSHAs[inp.SHA256] = true
			if inp.Locator != "" {
				ancIDs[inp.Locator] = true
			}
			if inp.ParentRecordID != "" {
				ancIDs[inp.ParentRecordID] = true
			}
			for _, id := range inp.AncestorIDs {
				ancIDs[id] = true
			}
			for _, s := range inp.AncestorSHA256s {
				ancSHAs[s] = true
			}
		}
		return resolvedParent{
			RecordID:        pipeP.RecordID,
			Classification:  pipeP.InheritedClassification,
			Terms:           pipeP.InheritedTerms,
			AncestorIDs:     sortedKeys(ancIDs),
			AncestorSHA256s: sortedKeys(ancSHAs),
			Revoked:         revoked,
			RevokeReason:    reason,
		}, nil
	}

	// Try DocketRecord or generic JSON record (docket_id / record_id, classification, handling_terms / terms, revoked)
	var doc record.DocketRecord
	if err := json.Unmarshal(payloadBytes, &doc); err == nil && doc.DocketID != "" {
		ancIDs := []string{doc.DocketID}
		var ancSHAs []string
		if doc.ContentSHA256 != "" {
			ancSHAs = []string{doc.ContentSHA256}
		}
		return resolvedParent{
			RecordID:        doc.DocketID,
			Classification:  doc.Classification,
			Terms:           doc.HandlingTerms,
			AncestorIDs:     ancIDs,
			AncestorSHA256s: ancSHAs,
			Revoked:         doc.Revoked,
			RevokeReason:    doc.RevokeReason,
		}, nil
	}

	// Fallback: standard DerivationPayload v1
	var deriv record.DerivationPayload
	if err := json.Unmarshal(payloadBytes, &deriv); err == nil && deriv.RecordID != "" {
		ancIDs := map[string]bool{deriv.RecordID: true}
		ancSHAs := map[string]bool{}
		for _, s := range deriv.Sources {
			ancIDs[s.RefID] = true
			if s.ContentSHA256 != "" {
				ancSHAs[s.ContentSHA256] = true
			}
		}
		return resolvedParent{
			RecordID:        deriv.RecordID,
			Classification:  deriv.Classification.Level,
			Terms:           deriv.Classification.HandlingTerms,
			AncestorIDs:     sortedKeys(ancIDs),
			AncestorSHA256s: sortedKeys(ancSHAs),
		}, nil
	}

	return resolvedParent{}, fmt.Errorf("unrecognized parent record format in %s", ref)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
