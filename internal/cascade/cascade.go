package cascade

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/internal/worm"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
)

const PayloadTypeDeletionProofV1 = "application/vnd.g1.deletion-proof.v1+json"

// DeletionProof is a signed list of all revoked descendants and their store locators.
type DeletionProof struct {
	CascadeID        string                       `json:"cascade_id"`
	SigningProfile   string                       `json:"signing_profile,omitempty"`
	RootRef          string                       `json:"root_ref"`
	Reason           string                       `json:"reason"`
	AuthorizingHuman string                       `json:"authorizing_human"`
	IssuedAt         time.Time                    `json:"issued_at"`
	DescendantCount  int                          `json:"descendant_count"`
	Descendants      []store.AffectedRecordDetail `json:"descendants"`
	SignerID         string                       `json:"signer_id"`
	KeyID            string                       `json:"key_id"`
}

// CascadeResult is returned by Revoke().
type CascadeResult struct {
	Cascade       store.CascadeCommit `json:"cascade"`
	DeletionProof crypto.DSSEEnvelope `json:"deletion_proof"`
	WORMSeq       uint64              `json:"worm_seq"`
}

// Service executes atomic cascading revocations and produces signed deletion proofs.
type Service struct {
	store store.Store
	worm  *worm.Log
	kr    *crypto.KeyRing
}

func NewService(st store.Store, wl *worm.Log, kr *crypto.KeyRing) *Service {
	return &Service{store: st, worm: wl, kr: kr}
}

// Revoke enumerates every descendant via the reverse index, commits an atomic
// single-frame cascade to the WAL, writes a signed WORM event, and returns a signed DeletionProof.
func (s *Service) Revoke(rootRef, reason, authorizingHuman string) (*CascadeResult, error) {
	rootRef = strings.TrimSpace(rootRef)
	reason = strings.TrimSpace(reason)
	authorizingHuman = strings.TrimSpace(authorizingHuman)
	if rootRef == "" {
		return nil, fmt.Errorf("source_ref is required")
	}
	if reason == "" {
		return nil, fmt.Errorf("reason is required")
	}
	if authorizingHuman == "" {
		return nil, fmt.Errorf("authorizing_human is required")
	}

	now := time.Now().UTC()
	cascadeID := crypto.UUIDv7()
	descendants := s.store.GetDescendants(rootRef)

	commit := store.CascadeCommit{
		CascadeID:        cascadeID,
		RootRef:          rootRef,
		Reason:           reason,
		AuthorizingHuman: authorizingHuman,
		Timestamp:        now,
		AffectedRecords:  descendants,
	}

	// Single-frame atomic WAL commit + fsync
	if err := s.store.ApplyCascade(commit); err != nil {
		return nil, fmt.Errorf("apply atomic cascade: %w", err)
	}

	signerID, keyID, _ := s.kr.ActiveSigningKey()
	proof := DeletionProof{
		CascadeID:        cascadeID,
		SigningProfile:   crypto.SigningProfileDual,
		RootRef:          rootRef,
		Reason:           reason,
		AuthorizingHuman: authorizingHuman,
		IssuedAt:         now,
		DescendantCount:  len(descendants),
		Descendants:      descendants,
		SignerID:         signerID,
		KeyID:            keyID,
	}
	proofBytes, err := json.Marshal(proof)
	if err != nil {
		return nil, err
	}
	proofEnv, err := s.kr.SignDSSEDual(PayloadTypeDeletionProofV1, proofBytes)
	if err != nil {
		return nil, fmt.Errorf("dual-sign deletion proof: %w", err)
	}

	wormEntry, err := s.worm.Append("revocation_cascade", map[string]any{
		"cascade_id":        cascadeID,
		"root_ref":          rootRef,
		"reason":            reason,
		"authorizing_human": authorizingHuman,
		"descendant_count":  len(descendants),
		"affected_records":  descendants,
	})
	if err != nil {
		return nil, fmt.Errorf("append worm cascade event: %w", err)
	}

	return &CascadeResult{
		Cascade:       commit,
		DeletionProof: proofEnv,
		WORMSeq:       wormEntry.Seq,
	}, nil
}

// BuildDeletionProof regenerates a signed DeletionProof for an existing cascade_id.
func (s *Service) BuildDeletionProof(cascadeID string) (*crypto.DSSEEnvelope, error) {
	c, ok := s.store.GetCascade(cascadeID)
	if !ok {
		return nil, store.ErrNotFound
	}
	signerID, keyID, _ := s.kr.ActiveSigningKey()
	proof := DeletionProof{
		CascadeID:        c.CascadeID,
		SigningProfile:   crypto.SigningProfileDual,
		RootRef:          c.RootRef,
		Reason:           c.Reason,
		AuthorizingHuman: c.AuthorizingHuman,
		IssuedAt:         c.Timestamp,
		DescendantCount:  len(c.AffectedRecords),
		Descendants:      c.AffectedRecords,
		SignerID:         signerID,
		KeyID:            keyID,
	}
	proofBytes, err := json.Marshal(proof)
	if err != nil {
		return nil, err
	}
	env, err := s.kr.SignDSSEDual(PayloadTypeDeletionProofV1, proofBytes)
	if err != nil {
		return nil, fmt.Errorf("dual-sign deletion proof: %w", err)
	}
	return &env, nil
}
