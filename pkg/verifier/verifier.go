package verifier

import (
	"fmt"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
)

const (
	DefaultMaxChainDepth = 32

	BasisExactVector             = "exact-vector"
	BasisAlternateRepresentation = "alternate-representation"
	BasisChainAnchored           = "chain-anchored"
	ChainAnchoredNotice          = "chain-anchored: attests the record and its lineage, not the returned vector's bytes"
)

// VerifyRequest describes a derivative verification check at admission or point-of-use.
type VerifyRequest struct {
	RecordID           string                   `json:"record_id,omitempty"`
	Locator            *record.Locator          `json:"locator,omitempty"`
	ContentSHA256      string                   `json:"content_sha256,omitempty"`
	MerkleProof        []crypto.MerkleProofStep `json:"merkle_proof,omitempty"`
	AllowChainAnchored bool                     `json:"allow_chain_anchored,omitempty"`
	EnforcementMode    string                   `json:"enforcement_mode,omitempty"` // "enforce" (default) or "audit"
	CallSite           string                   `json:"call_site,omitempty"`        // "admission" or "use"
	RejectExternal     bool                     `json:"reject_external,omitempty"`
	RequireLocator     bool                     `json:"require_locator,omitempty"`
	RequireDual        bool                     `json:"require_dual,omitempty"`
	Now                *time.Time               `json:"-"`
}

// FailedLink names the exact link in the chain that caused verification to fail.
type FailedLink struct {
	RefType string `json:"ref_type"`
	RefID   string `json:"ref_id"`
	Depth   int    `json:"depth"`
	Code    string `json:"code"`
	Detail  string `json:"detail"`
}

// Verdict is the fail-closed verification result.
type Verdict struct {
	Valid                 bool        `json:"valid"`
	Allowed               bool        `json:"allowed"` // equals Valid in enforce mode; true in audit mode (with Valid=false logged)
	EnforcementMode       string      `json:"enforcement_mode"`
	CallSite              string      `json:"call_site"`
	VerificationBasis     string      `json:"verification_basis,omitempty"` // exact-vector, alternate-representation, chain-anchored
	SignatureBasis        string      `json:"signature_basis,omitempty"`    // dual-verified, single-verified, or failure code
	MatchedRepresentation string      `json:"matched_representation,omitempty"`
	BasisNotice           string      `json:"basis_notice,omitempty"`
	RecordID              string      `json:"record_id,omitempty"`
	Classification        string      `json:"classification,omitempty"`
	HandlingTerms         []string    `json:"handling_terms,omitempty"`
	ProvenanceBasis       string      `json:"provenance_basis,omitempty"` // "examined" or "declared"
	HasExternal           bool        `json:"has_external_claim"`
	ExpiresAt             *time.Time  `json:"expires_at,omitempty"`
	ChainDepth            int         `json:"chain_depth"`
	LinksChecked          int         `json:"links_checked"`
	FailedLink            *FailedLink `json:"failed_link,omitempty"`
	CheckedAt             time.Time   `json:"checked_at"`
}

// AncestryNode represents a node in the full ancestry tree for auditors and the Console UI.
type AncestryNode struct {
	RefType        string          `json:"ref_type"`
	RefID          string          `json:"ref_id"`
	ArtifactClass  string          `json:"artifact_class,omitempty"`
	Classification string          `json:"classification,omitempty"`
	HandlingTerms  []string        `json:"handling_terms,omitempty"`
	ProvenanceBasis string         `json:"provenance_basis,omitempty"`
	Transform      *record.Transform `json:"transform,omitempty"`
	Authority      *record.Authority `json:"authority,omitempty"`
	Signer         *record.Signer    `json:"signer,omitempty"`
	ContentSHA256  string          `json:"content_sha256,omitempty"`
	ExpiresAt      *time.Time      `json:"expires_at,omitempty"`
	Revoked        bool            `json:"revoked"`
	RevokeReason   string          `json:"revoke_reason,omitempty"`
	SignatureValid bool            `json:"signature_valid"`
	Status         string          `json:"status"` // valid, revoked, expired, missing, external_claim, invalid_signature
	Children       []*AncestryNode `json:"sources,omitempty"`
}

// Engine executes fail-closed verification and ancestry resolution.
type Engine struct {
	store    store.Store
	kr       *crypto.KeyRing
	maxDepth int
}

// NewEngine creates a new verification engine.
func NewEngine(st store.Store, kr *crypto.KeyRing, maxDepth int) *Engine {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxChainDepth
	}
	return &Engine{
		store:    st,
		kr:       kr,
		maxDepth: maxDepth,
	}
}

// Verify resolves the record, walks the full ancestry chain, and returns a fail-closed verdict.
func (e *Engine) Verify(req VerifyRequest) Verdict {
	now := time.Now().UTC()
	if req.Now != nil {
		now = req.Now.UTC()
	}
	mode := strings.ToLower(req.EnforcementMode)
	if mode != "audit" {
		mode = "enforce"
	}
	callSite := req.CallSite
	if callSite == "" {
		callSite = "use"
	}

	v := Verdict{
		Valid:           false,
		Allowed:         false,
		EnforcementMode: mode,
		CallSite:        callSite,
		CheckedAt:       now,
	}

	fail := func(refType, refID string, depth int, code, detail string) Verdict {
		v.Valid = false
		v.Allowed = (mode == "audit")
		v.FailedLink = &FailedLink{
			RefType: refType,
			RefID:   refID,
			Depth:   depth,
			Code:    code,
			Detail:  detail,
		}
		return v
	}

	var sr *record.StoredRecord
	var err error
	if req.RecordID != "" {
		sr, err = e.store.GetRecord(req.RecordID)
	} else if req.Locator != nil {
		sr, err = e.store.GetByLocator(*req.Locator)
	} else {
		return fail("derivation_record", "", 0, "MISSING_TARGET", "record_id or locator is required")
	}
	if err != nil {
		refID := req.RecordID
		if refID == "" && req.Locator != nil {
			refID = req.Locator.String()
		}
		return fail("derivation_record", refID, 0, "RECORD_NOT_FOUND", "no derivation record found for target")
	}

	v.RecordID = sr.Payload.RecordID
	v.Classification = sr.Payload.Classification.Level
	v.HandlingTerms = sr.Payload.Classification.HandlingTerms
	v.ProvenanceBasis = sr.Payload.Classification.ProvenanceBasis
	exp := sr.Payload.Validity.ExpiresAt
	v.ExpiresAt = &exp

	if req.RequireLocator && sr.Locator == nil {
		return fail("derivation_record", sr.Payload.RecordID, 0, "LOCATOR_REQUIRED", "locator is required before admission verification")
	}

	// Verify content fingerprint using exact matching only (no fuzzy matching, no silent fallback)
	if req.ContentSHA256 != "" {
		if sr.Payload.Derivative.BatchMode == "batch" && len(req.MerkleProof) > 0 {
			if !crypto.VerifyMerkleProof([]byte(req.ContentSHA256), req.MerkleProof, sr.Payload.Derivative.ItemsRoot) {
				return fail("derivation_record", sr.Payload.RecordID, 0, "MERKLE_PROOF_INVALID", "item does not verify against batch items_root")
			}
			v.VerificationBasis = BasisExactVector
		} else if sr.Payload.Derivative.ContentSHA256 == req.ContentSHA256 {
			v.VerificationBasis = BasisExactVector
		} else {
			matchedAlt := false
			for _, alt := range sr.Payload.Derivative.AlternateRepresentations {
				if alt.ContentSHA256 == req.ContentSHA256 {
					v.VerificationBasis = BasisAlternateRepresentation
					v.MatchedRepresentation = alt.Method
					matchedAlt = true
					break
				}
			}
			if !matchedAlt {
				return fail("derivation_record", sr.Payload.RecordID, 0, "CONTENT_HASH_MISMATCH",
					fmt.Sprintf("presented content_sha256 %s matches neither primary %s nor any declared alternate representation",
						req.ContentSHA256, sr.Payload.Derivative.ContentSHA256))
			}
		}
	} else if req.AllowChainAnchored {
		if sr.Payload.Derivative.StoreQuantization == nil {
			return fail("derivation_record", sr.Payload.RecordID, 0, "CHAIN_ANCHOR_NOT_DECLARED",
				"chain-anchored verification requires derivative.store_quantization to be declared on the record")
		}
		if req.Locator == nil || sr.Locator == nil || *req.Locator != *sr.Locator {
			return fail("derivation_record", sr.Payload.RecordID, 0, "LOCATOR_MISMATCH",
				"chain-anchored verification requires a matching store locator")
		}
		v.VerificationBasis = BasisChainAnchored
		v.MatchedRepresentation = sr.Payload.Derivative.StoreQuantization.Method
		v.BasisNotice = ChainAnchoredNotice
	} else if sr.Payload.Derivative.StoreQuantization != nil {
		v.VerificationBasis = BasisChainAnchored
		v.MatchedRepresentation = sr.Payload.Derivative.StoreQuantization.Method
		v.BasisNotice = ChainAnchoredNotice
	} else {
		v.VerificationBasis = BasisChainAnchored
		v.BasisNotice = ChainAnchoredNotice
	}

	visited := make(map[string]bool)
	maxDepthSeen := 0
	linksChecked := 0
	hasExternal := false
	sigBasis := ""

	if fl := e.walkDerivation(sr, 0, now, visited, &maxDepthSeen, &linksChecked, &hasExternal, req.RejectExternal, req.RequireDual, &sigBasis); fl != nil {
		v.ChainDepth = maxDepthSeen
		v.LinksChecked = linksChecked
		v.HasExternal = hasExternal
		v.SignatureBasis = sigBasis
		if hasExternal {
			v.ProvenanceBasis = "declared"
		}
		return fail(fl.RefType, fl.RefID, fl.Depth, fl.Code, fl.Detail)
	}

	v.Valid = true
	v.Allowed = true
	v.ChainDepth = maxDepthSeen
	v.LinksChecked = linksChecked
	v.HasExternal = hasExternal
	v.SignatureBasis = sigBasis
	if hasExternal {
		v.ProvenanceBasis = "declared"
	}
	return v
}

func combineSignatureBasis(current, next string) string {
	if current == "" {
		return next
	}
	if current == crypto.SignatureBasisDualVerified && next == crypto.SignatureBasisDualVerified {
		return crypto.SignatureBasisDualVerified
	}
	if next == crypto.SignatureBasisSingleVerified || current == crypto.SignatureBasisSingleVerified {
		return crypto.SignatureBasisSingleVerified
	}
	return next
}

func (e *Engine) walkDerivation(
	sr *record.StoredRecord,
	depth int,
	now time.Time,
	visited map[string]bool,
	maxDepthSeen *int,
	linksChecked *int,
	hasExternal *bool,
	rejectExternal bool,
	requireDual bool,
	sigBasis *string,
) *FailedLink {
	if depth > e.maxDepth {
		return &FailedLink{
			RefType: "derivation_record",
			RefID:   sr.Payload.RecordID,
			Depth:   depth,
			Code:    "MAX_DEPTH_EXCEEDED",
			Detail:  fmt.Sprintf("chain depth exceeded limit %d", e.maxDepth),
		}
	}
	if depth > *maxDepthSeen {
		*maxDepthSeen = depth
	}
	if visited[sr.Payload.RecordID] {
		return &FailedLink{
			RefType: "derivation_record",
			RefID:   sr.Payload.RecordID,
			Depth:   depth,
			Code:    "CYCLE_DETECTED",
			Detail:  "cycle detected in derivation ancestry",
		}
	}
	visited[sr.Payload.RecordID] = true
	defer delete(visited, sr.Payload.RecordID)
	*linksChecked++

	// 1. Verify DSSE signature(s) according to signing_profile and requireDual policy
	sigRes, err := e.kr.VerifyDSSEWithPolicy(sr.Envelope, requireDual)
	if err != nil {
		*sigBasis = sigRes.SignatureBasis
		return &FailedLink{
			RefType: "derivation_record",
			RefID:   sr.Payload.RecordID,
			Depth:   depth,
			Code:    "INVALID_SIGNATURE",
			Detail:  err.Error(),
		}
	}
	*sigBasis = combineSignatureBasis(*sigBasis, sigRes.SignatureBasis)

	// 2. Check revocation
	if sr.Revoked {
		return &FailedLink{
			RefType: "derivation_record",
			RefID:   sr.Payload.RecordID,
			Depth:   depth,
			Code:    "RECORD_REVOKED",
			Detail:  fmt.Sprintf("revoked (cascade=%s, reason=%s)", sr.CascadeID, sr.RevokeReason),
		}
	}

	// 3. Check expiry
	if !now.Before(sr.Payload.Validity.ExpiresAt) {
		return &FailedLink{
			RefType: "derivation_record",
			RefID:   sr.Payload.RecordID,
			Depth:   depth,
			Code:    "RECORD_EXPIRED",
			Detail:  fmt.Sprintf("expired at %s", sr.Payload.Validity.ExpiresAt.Format(time.RFC3339)),
		}
	}

	// 4. Walk every source
	for _, src := range sr.Payload.Sources {
		switch src.RefType {
		case "derivation_record":
			parent, err := e.store.GetRecord(src.RefID)
			if err != nil {
				return &FailedLink{
					RefType: "derivation_record",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "MISSING_ANCESTOR",
					Detail:  "parent derivation record not found in store",
				}
			}
			// Bind exact bytes read at derivation time
			if parent.Payload.Derivative.ContentSHA256 != src.ContentSHA256 {
				return &FailedLink{
					RefType: "derivation_record",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "SOURCE_FINGERPRINT_MISMATCH",
					Detail:  "source content_sha256 does not match parent derivation record",
				}
			}
			// Verify inheritance invariants
			if err := checkInheritance(sr.Payload, parent.Payload.Classification.Level, parent.Payload.Classification.HandlingTerms, parent.Payload.Validity.ExpiresAt); err != nil {
				return &FailedLink{
					RefType: "derivation_record",
					RefID:   sr.Payload.RecordID,
					Depth:   depth,
					Code:    "INHERITANCE_VIOLATION",
					Detail:  err.Error(),
				}
			}
			if fl := e.walkDerivation(parent, depth+1, now, visited, maxDepthSeen, linksChecked, hasExternal, rejectExternal, requireDual, sigBasis); fl != nil {
				return fl
			}

		case "docket_record":
			*linksChecked++
			if depth+1 > *maxDepthSeen {
				*maxDepthSeen = depth + 1
			}
			doc, env, err := e.store.GetDocketRecord(src.RefID)
			if err != nil {
				return &FailedLink{
					RefType: "docket_record",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "DOCKET_RECORD_MISSING",
					Detail:  "referenced Docket record not found (fail-closed)",
				}
			}
			if env != nil {
				docSigRes, err := e.kr.VerifyDSSEWithPolicy(*env, requireDual)
				if err != nil {
					*sigBasis = docSigRes.SignatureBasis
					return &FailedLink{
						RefType: "docket_record",
						RefID:   src.RefID,
						Depth:   depth + 1,
						Code:    "DOCKET_INVALID_SIGNATURE",
						Detail:  err.Error(),
					}
				}
				*sigBasis = combineSignatureBasis(*sigBasis, docSigRes.SignatureBasis)
			}
			if doc.Revoked {
				return &FailedLink{
					RefType: "docket_record",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "DOCKET_REVOKED",
					Detail:  fmt.Sprintf("source Docket record revoked: %s", doc.RevokeReason),
				}
			}
			if !now.Before(doc.ExpiresAt) {
				return &FailedLink{
					RefType: "docket_record",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "DOCKET_EXPIRED",
					Detail:  fmt.Sprintf("source Docket record expired at %s", doc.ExpiresAt.Format(time.RFC3339)),
				}
			}
			if doc.ContentSHA256 != src.ContentSHA256 {
				return &FailedLink{
					RefType: "docket_record",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "DOCKET_FINGERPRINT_MISMATCH",
					Detail:  "source content_sha256 does not match Docket attestation",
				}
			}
			if err := checkInheritance(sr.Payload, doc.Classification, doc.HandlingTerms, doc.ExpiresAt); err != nil {
				return &FailedLink{
					RefType: "derivation_record",
					RefID:   sr.Payload.RecordID,
					Depth:   depth,
					Code:    "INHERITANCE_VIOLATION",
					Detail:  err.Error(),
				}
			}

		case "external":
			*linksChecked++
			*hasExternal = true
			if depth+1 > *maxDepthSeen {
				*maxDepthSeen = depth + 1
			}
			if rejectExternal {
				return &FailedLink{
					RefType: "external",
					RefID:   src.RefID,
					Depth:   depth + 1,
					Code:    "EXTERNAL_CLAIM_REJECTED",
					Detail:  "policy rejects chains containing unpapered external claims",
				}
			}
			// Even external sources must satisfy classification >= declared_classification
			if src.DeclaredClassification != "" {
				childRank := record.ClassificationRank[strings.ToUpper(sr.Payload.Classification.Level)]
				srcRank := record.ClassificationRank[strings.ToUpper(src.DeclaredClassification)]
				if childRank < srcRank {
					return &FailedLink{
						RefType: "derivation_record",
						RefID:   sr.Payload.RecordID,
						Depth:   depth,
						Code:    "INHERITANCE_VIOLATION",
						Detail:  fmt.Sprintf("child classification %s < external source %s", sr.Payload.Classification.Level, src.DeclaredClassification),
					}
				}
			}
		}
	}
	return nil
}

func checkInheritance(child record.DerivationPayload, parentLevel string, parentHandling []string, parentExpires time.Time) error {
	childRank := record.ClassificationRank[strings.ToUpper(child.Classification.Level)]
	parentRank := record.ClassificationRank[strings.ToUpper(parentLevel)]
	if childRank < parentRank {
		return fmt.Errorf("child classification %s is less restrictive than source %s", child.Classification.Level, parentLevel)
	}
	if !record.IsSupersetHandling(child.Classification.HandlingTerms, parentHandling) {
		return fmt.Errorf("child handling_terms %v missing restrictions from source %v", child.Classification.HandlingTerms, parentHandling)
	}
	if child.Validity.ExpiresAt.After(parentExpires) {
		return fmt.Errorf("child expires_at %s exceeds source expires_at %s", child.Validity.ExpiresAt.Format(time.RFC3339), parentExpires.Format(time.RFC3339))
	}
	return nil
}

// BuildAncestry builds the full recursive ancestry tree for a derivation record (auditor view & Console UI).
func (e *Engine) BuildAncestry(recordID string) (*AncestryNode, error) {
	sr, err := e.store.GetRecord(recordID)
	if err != nil {
		return nil, err
	}
	visited := make(map[string]bool)
	return e.buildNode(sr, 0, time.Now().UTC(), visited), nil
}

func (e *Engine) buildNode(sr *record.StoredRecord, depth int, now time.Time, visited map[string]bool) *AncestryNode {
	_, sigErr := e.kr.VerifyDSSE(sr.Envelope)
	sigValid := (sigErr == nil)
	exp := sr.Payload.Validity.ExpiresAt
	tr := sr.Payload.Transform
	auth := sr.Payload.Authority
	sig := sr.Payload.Signer

	status := "valid"
	if !sigValid {
		status = "invalid_signature"
	} else if sr.Revoked {
		status = "revoked"
	} else if !now.Before(exp) {
		status = "expired"
	}

	node := &AncestryNode{
		RefType:         "derivation_record",
		RefID:           sr.Payload.RecordID,
		ArtifactClass:   sr.Payload.Derivative.ArtifactClass,
		Classification:  sr.Payload.Classification.Level,
		HandlingTerms:   sr.Payload.Classification.HandlingTerms,
		ProvenanceBasis: sr.Payload.Classification.ProvenanceBasis,
		Transform:       &tr,
		Authority:       &auth,
		Signer:          &sig,
		ContentSHA256:   sr.Payload.Derivative.ContentSHA256,
		ExpiresAt:       &exp,
		Revoked:         sr.Revoked,
		RevokeReason:    sr.RevokeReason,
		SignatureValid:  sigValid,
		Status:          status,
	}

	if depth >= e.maxDepth || visited[sr.Payload.RecordID] {
		return node
	}
	visited[sr.Payload.RecordID] = true
	defer delete(visited, sr.Payload.RecordID)

	for _, src := range sr.Payload.Sources {
		switch src.RefType {
		case "derivation_record":
			parent, err := e.store.GetRecord(src.RefID)
			if err != nil {
				node.Children = append(node.Children, &AncestryNode{
					RefType:       "derivation_record",
					RefID:         src.RefID,
					ContentSHA256: src.ContentSHA256,
					Status:        "missing",
				})
				continue
			}
			node.Children = append(node.Children, e.buildNode(parent, depth+1, now, visited))
		case "docket_record":
			doc, env, err := e.store.GetDocketRecord(src.RefID)
			if err != nil {
				node.Children = append(node.Children, &AncestryNode{
					RefType:       "docket_record",
					RefID:         src.RefID,
					ContentSHA256: src.ContentSHA256,
					Status:        "missing",
				})
				continue
			}
			docSigValid := true
			if env != nil {
				_, docErr := e.kr.VerifyDSSE(*env)
				docSigValid = (docErr == nil)
			}
			dExp := doc.ExpiresAt
			dStatus := "valid"
			if !docSigValid {
				dStatus = "invalid_signature"
			} else if doc.Revoked {
				dStatus = "revoked"
			} else if !now.Before(dExp) {
				dStatus = "expired"
			}
			node.Children = append(node.Children, &AncestryNode{
				RefType:         "docket_record",
				RefID:           doc.DocketID,
				Classification:  doc.Classification,
				HandlingTerms:   doc.HandlingTerms,
				ProvenanceBasis: "examined",
				ContentSHA256:   doc.ContentSHA256,
				ExpiresAt:       &dExp,
				Revoked:         doc.Revoked,
				RevokeReason:    doc.RevokeReason,
				SignatureValid:  docSigValid,
				Signer:          &record.Signer{SignerID: doc.SignerID, KeyID: doc.KeyID},
				Status:          dStatus,
			})
		case "external":
			node.Children = append(node.Children, &AncestryNode{
				RefType:         "external",
				RefID:           src.RefID,
				Classification:  src.DeclaredClassification,
				HandlingTerms:   src.DeclaredHandlingTerms,
				ProvenanceBasis: "declared",
				ContentSHA256:   src.ContentSHA256,
				Status:          "external_claim",
			})
		}
	}
	return node
}
