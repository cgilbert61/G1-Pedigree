package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/cascade"
	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/internal/ui"
	"github.com/g1163rt/g1-pedigree/internal/worm"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/record"
	"github.com/g1163rt/g1-pedigree/pkg/verifier"
)

// Config holds runtime configuration for the Pedigree HTTP server.
type Config struct {
	DefaultExpiryTTL  time.Duration
	DefaultVerifyMode string // "enforce" or "audit"
	RequireDual       bool   // if true, legacy single-signed artifacts are rejected
	MaxChainDepth     int
	Tokens            map[string]Principal // API key -> Principal
	Profile           string
	DemoBootstrap     bool
}

// Principal represents an authenticated caller.
type Principal struct {
	ID   string
	Role string // admin, operator, auditor, pipeline, verifier
}

// Server wires all Pedigree HTTP endpoints, RBAC, metrics, and embedded Console UI.
type Server struct {
	cfg      Config
	store    store.Store
	worm     *worm.Log
	kr       *crypto.KeyRing
	verifier *verifier.Engine
	cascade  *cascade.Service
	mux      *http.ServeMux

	// Simple atomic Prometheus counters
	mDerivationsIssued    atomic.Uint64
	mDerivationsRegistered atomic.Uint64
	mVerifyAllowed        atomic.Uint64
	mVerifyDenied         atomic.Uint64
	mVerifyAuditFailed    atomic.Uint64
	mRevocations          atomic.Uint64
}

func NewServer(cfg Config, st store.Store, wl *worm.Log, kr *crypto.KeyRing) *Server {
	if cfg.DefaultExpiryTTL <= 0 {
		cfg.DefaultExpiryTTL = 30 * 24 * time.Hour
	}
	if cfg.DefaultVerifyMode == "" {
		cfg.DefaultVerifyMode = "enforce"
	}
	if cfg.MaxChainDepth <= 0 {
		cfg.MaxChainDepth = verifier.DefaultMaxChainDepth
	}
	s := &Server{
		cfg:      cfg,
		store:    st,
		worm:     wl,
		kr:       kr,
		verifier: verifier.NewEngine(st, kr, cfg.MaxChainDepth),
		cascade:  cascade.NewService(st, wl, kr),
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
	if strings.HasPrefix(r.URL.Path, "/v1/") {
		h.Set("Cache-Control", "no-store")
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Public health, metrics, keys, and Console UI
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("GET /v1/public-keys", s.handlePublicKeys)
	s.mux.Handle("GET /{$}", ui.Handler())
	s.mux.Handle("GET /g1_logo.jpg", ui.Handler())
	s.mux.Handle("GET /ui/", http.StripPrefix("/ui/", ui.Handler()))

	// Derivation registration, locator attachment, core-side signing
	s.mux.HandleFunc("POST /v1/derivations", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleRegisterDerivation))
	s.mux.HandleFunc("POST /v1/derivations/{record_id}/locator", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleAttachLocator))
	s.mux.HandleFunc("POST /v1/sign", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleSign))

	// Verification, browsing, ancestry, descendants
	s.mux.HandleFunc("POST /v1/verify", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleVerify))
	s.mux.HandleFunc("GET /v1/records", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleListRecords))
	s.mux.HandleFunc("GET /v1/ancestry/{record_id}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleAncestry))
	s.mux.HandleFunc("GET /v1/papers/{record_id}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleV1PapersView))
	s.mux.HandleFunc("GET /v1/descendants/{source_ref}", s.requireRoles([]string{"admin", "operator", "pipeline", "verifier", "auditor"}, s.handleDescendants))

	// Revocation & cascade
	s.mux.HandleFunc("POST /v1/revoke", s.requireRoles([]string{"admin", "operator"}, s.handleRevoke))
	s.mux.HandleFunc("GET /v1/cascades", s.requireRoles([]string{"admin", "operator", "auditor"}, s.handleListCascades))
	s.mux.HandleFunc("GET /v1/cascades/{cascade_id}/deletion-proof", s.requireRoles([]string{"admin", "operator", "auditor"}, s.handleDeletionProof))

	// Evidence log & SIEM sinks
	s.mux.HandleFunc("GET /v1/evidence", s.requireRoles([]string{"admin", "operator", "auditor"}, s.handleListEvidence))
	s.mux.HandleFunc("GET /v1/evidence/export", s.requireRoles([]string{"admin", "auditor"}, s.handleExportEvidence))
	s.mux.HandleFunc("GET /v1/evidence/verify", s.requireRoles([]string{"admin", "operator", "auditor"}, s.handleVerifyEvidence))
	s.mux.HandleFunc("GET /v1/sinks", s.requireRoles([]string{"admin", "auditor"}, s.handleListSinks))
	s.mux.HandleFunc("POST /v1/sinks", s.requireRoles([]string{"admin"}, s.handlePutSink))

	// Absence reporting
	s.mux.HandleFunc("POST /v1/absence/scan", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleAbsenceScan))
	s.mux.HandleFunc("GET /v1/absence/report", s.requireRoles([]string{"admin", "operator", "auditor"}, s.handleAbsenceReport))

	// Key management (pipeline public key registration & core key rotation)
	s.mux.HandleFunc("POST /v1/public-keys", s.requireRoles([]string{"admin", "operator"}, s.handleRegisterPublicKey))
	s.mux.HandleFunc("POST /v1/keys/rotate", s.requireRoles([]string{"admin"}, s.handleRotateKeys))

	// Local Docket trust-anchor endpoints (for standalone & Docker composition testing)
	s.mux.HandleFunc("POST /v1/trust/docket", s.requireRoles([]string{"admin", "operator", "pipeline"}, s.handleRegisterDocket))
	s.mux.HandleFunc("POST /v1/trust/docket/{docket_id}/revoke", s.requireRoles([]string{"admin", "operator"}, s.handleRevokeDocket))

	// V2 Governed-Work Profile & Rule Registry endpoints (additive, zero v1 impact)
	s.registerWorkRoutes()
}

func (s *Server) authenticate(r *http.Request) (Principal, bool) {
	token := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if token == "" {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if token == "" {
		return Principal{}, false
	}
	p, ok := s.cfg.Tokens[token]
	return p, ok
}

func (s *Server) requireRoles(allowed []string, next func(http.ResponseWriter, *http.Request, Principal)) http.HandlerFunc {
	roleSet := make(map[string]bool, len(allowed))
	for _, r := range allowed {
		roleSet[r] = true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		if !roleSet[p.Role] {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("role %q is not authorized for this endpoint", p.Role),
			})
			return
		}
		next(w, r, p)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	count, err := s.worm.VerifyChain()
	status := "ok"
	if err != nil {
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         status,
		"service":        "g1-pedigree-core",
		"profile":        s.cfg.Profile,
		"verify_mode":    s.cfg.DefaultVerifyMode,
		"records_count":  len(s.store.ListRecords()),
		"worm_entries":   count,
		"worm_verified":  err == nil,
		"timestamp":      time.Now().UTC(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE pedigree_derivations_issued_total counter\npedigree_derivations_issued_total %d\n", s.mDerivationsIssued.Load())
	fmt.Fprintf(w, "# TYPE pedigree_derivations_registered_total counter\npedigree_derivations_registered_total %d\n", s.mDerivationsRegistered.Load())
	fmt.Fprintf(w, "# TYPE pedigree_verify_allowed_total counter\npedigree_verify_allowed_total %d\n", s.mVerifyAllowed.Load())
	fmt.Fprintf(w, "# TYPE pedigree_verify_denied_total counter\npedigree_verify_denied_total %d\n", s.mVerifyDenied.Load())
	fmt.Fprintf(w, "# TYPE pedigree_verify_audit_failed_total counter\npedigree_verify_audit_failed_total %d\n", s.mVerifyAuditFailed.Load())
	fmt.Fprintf(w, "# TYPE pedigree_revocations_total counter\npedigree_revocations_total %d\n", s.mRevocations.Load())
}

func (s *Server) handlePublicKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": s.kr.ListPublicKeys(),
	})
}

func (s *Server) handleRegisterPublicKey(w http.ResponseWriter, r *http.Request, p Principal) {
	var rec crypto.PublicKeyRecord
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.kr.RegisterPublicKey(rec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleRotateKeys(w http.ResponseWriter, r *http.Request, p Principal) {
	rec, err := s.kr.Rotate()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_, _ = s.worm.Append("key_rotated", map[string]any{
		"new_key_id": rec.KeyID,
		"rotated_by": p.ID,
	})
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleRegisterDerivation(w http.ResponseWriter, r *http.Request, p Principal) {
	var env crypto.DSSEEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON envelope: " + err.Error()})
		return
	}
	if _, err := s.kr.VerifyDSSE(env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "signature verification failed: " + err.Error()})
		return
	}
	payload, err := record.ParseDerivationEnvelope(env)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid derivation payload: " + err.Error()})
		return
	}
	sr, err := s.store.PutRecord(env, payload)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrAlreadyExists) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.mDerivationsRegistered.Add(1)
	_, _ = s.worm.Append("derivation_registered", map[string]any{
		"record_id":      payload.RecordID,
		"artifact_class": payload.Derivative.ArtifactClass,
		"classification": payload.Classification.Level,
		"signer_id":      payload.Signer.SignerID,
		"registered_by":  p.ID,
	})
	writeJSON(w, http.StatusCreated, sr)
}

func (s *Server) handleAttachLocator(w http.ResponseWriter, r *http.Request, p Principal) {
	recordID := r.PathValue("record_id")
	var loc record.Locator
	if err := json.NewDecoder(r.Body).Decode(&loc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if loc.System == "" || loc.Store == "" || loc.Key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "system, store, and key are required"})
		return
	}
	sr, err := s.store.AttachLocator(recordID, loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_, _ = s.worm.Append("locator_attached", map[string]any{
		"record_id": recordID,
		"locator":   loc,
		"actor":     p.ID,
	})
	writeJSON(w, http.StatusOK, sr)
}

// SignRequest is accepted by POST /v1/sign. Note that any caller-asserted classification
// or expires_at is intentionally ignored whenever source records exist (Inheritance invariant).
type SignRequest struct {
	Derivative     record.Derivative  `json:"derivative"`
	Sources        []record.SourceRef `json:"sources"`
	Transform      record.Transform   `json:"transform"`
	Authority      record.Authority   `json:"authority"`
	// Deliberately optional/ignored when sources have records:
	AssertedClassification string     `json:"asserted_classification,omitempty"`
	AssertedExpiresAt      *time.Time `json:"asserted_expires_at,omitempty"`
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request, p Principal) {
	var req SignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if len(req.Sources) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "sources must be non-empty"})
		return
	}

	now := time.Now().UTC()
	computedClass := "PUBLIC"
	var handlingSets [][]string
	var earliestExpiry *time.Time
	hasExternal := false
	allVerified := true

	for i, src := range req.Sources {
		switch src.RefType {
		case "derivation_record":
			verdict := s.verifier.Verify(verifier.VerifyRequest{
				RecordID:        src.RefID,
				ContentSHA256:   src.ContentSHA256,
				EnforcementMode: "enforce",
				CallSite:        "issuance",
				Now:             &now,
			})
			if !verdict.Valid {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error":       fmt.Sprintf("source[%d] derivation_record %s failed live verification", i, src.RefID),
					"failed_link": verdict.FailedLink,
				})
				return
			}
			var err error
			computedClass, err = record.MaxClassification(computedClass, verdict.Classification)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			handlingSets = append(handlingSets, verdict.HandlingTerms)
			if verdict.HasExternal || verdict.ProvenanceBasis == "declared" {
				hasExternal = true
			}
			if verdict.ExpiresAt != nil {
				if earliestExpiry == nil || verdict.ExpiresAt.Before(*earliestExpiry) {
					t := *verdict.ExpiresAt
					earliestExpiry = &t
				}
			}
		case "docket_record":
			doc, env, err := s.store.GetDocketRecord(src.RefID)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error": fmt.Sprintf("source[%d] docket_record %s not found (fail-closed)", i, src.RefID),
				})
				return
			}
			if env != nil {
				if _, err := s.kr.VerifyDSSE(*env); err != nil {
					writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
						"error": fmt.Sprintf("source[%d] docket_record %s invalid signature", i, src.RefID),
					})
					return
				}
			}
			if doc.Revoked {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error": fmt.Sprintf("source[%d] docket_record %s is revoked", i, src.RefID),
				})
				return
			}
			if !now.Before(doc.ExpiresAt) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error": fmt.Sprintf("source[%d] docket_record %s is expired", i, src.RefID),
				})
				return
			}
			if doc.ContentSHA256 != src.ContentSHA256 {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error": fmt.Sprintf("source[%d] docket_record %s content_sha256 mismatch", i, src.RefID),
				})
				return
			}
			computedClass, err = record.MaxClassification(computedClass, doc.Classification)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			handlingSets = append(handlingSets, doc.HandlingTerms)
			if earliestExpiry == nil || doc.ExpiresAt.Before(*earliestExpiry) {
				t := doc.ExpiresAt
				earliestExpiry = &t
			}
		case "external":
			hasExternal = true
			allVerified = false
			if src.DeclaredClassification == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error": fmt.Sprintf("source[%d] external requires declared_classification", i),
				})
				return
			}
			var err error
			computedClass, err = record.MaxClassification(computedClass, src.DeclaredClassification)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			handlingSets = append(handlingSets, src.DeclaredHandlingTerms)
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("source[%d] invalid ref_type %q", i, src.RefType),
			})
			return
		}
	}

	expiryBasis := "inherited"
	var expiresAt time.Time
	if earliestExpiry != nil {
		expiresAt = *earliestExpiry
	} else {
		// All sources are external -> estate default ceiling
		expiryBasis = "defaulted"
		expiresAt = now.Add(s.cfg.DefaultExpiryTTL)
	}

	provBasis := "examined"
	if hasExternal {
		provBasis = "declared"
	}

	sourcesRoot, err := record.ComputeSourcesRoot(req.Sources)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	signerID, keyID, _ := s.kr.ActiveSigningKey()
	if req.Derivative.BatchMode == "" {
		req.Derivative.BatchMode = "single"
	}

	payload := record.DerivationPayload{
		RecordID:       crypto.UUIDv7(),
		RecordVersion:  1,
		SigningProfile: crypto.SigningProfileDual,
		Derivative:     req.Derivative,
		Sources:        req.Sources,
		SourcesRoot:    sourcesRoot,
		SourceCount:    len(req.Sources),
		Transform:      req.Transform,
		Authority:      req.Authority,
		Classification: record.Classification{
			Level:           computedClass,
			HandlingTerms:   record.UnionHandlingTerms(handlingSets...),
			ProvenanceBasis: provBasis,
		},
		Validity: record.Validity{
			IssuedAt:                  now,
			ExpiresAt:                 expiresAt,
			ExpiryBasis:               expiryBasis,
			SourcesVerifiedAtIssuance: allVerified,
		},
		Signer: record.Signer{
			SignerID: signerID,
			KeyID:    keyID,
		},
	}

	if err := payload.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "validation failed: " + err.Error()})
		return
	}

	payloadBytes, err := crypto.CanonicalJSON(payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	env, err := s.kr.SignDSSEDual(record.PayloadTypeDerivationV1, payloadBytes)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	sr, err := s.store.PutRecord(env, payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.mDerivationsIssued.Add(1)
	_, _ = s.worm.Append("derivation_issued", map[string]any{
		"record_id":        payload.RecordID,
		"artifact_class":   payload.Derivative.ArtifactClass,
		"classification":   payload.Classification.Level,
		"provenance_basis": payload.Classification.ProvenanceBasis,
		"expires_at":       payload.Validity.ExpiresAt,
		"human_id":         payload.Authority.HumanID,
		"issued_by":        p.ID,
	})
	writeJSON(w, http.StatusCreated, sr)
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request, p Principal) {
	var req verifier.VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.EnforcementMode == "" {
		req.EnforcementMode = s.cfg.DefaultVerifyMode
	}
	if s.cfg.RequireDual {
		req.RequireDual = true
	}
	verdict := s.verifier.Verify(req)
	if verdict.Valid {
		s.mVerifyAllowed.Add(1)
	} else {
		if verdict.EnforcementMode == "audit" {
			s.mVerifyAuditFailed.Add(1)
			_, _ = s.worm.Append("verification_audit_failed", map[string]any{
				"record_id":        verdict.RecordID,
				"enforcement_mode": "audit",
				"allowed":          true,
				"call_site":        verdict.CallSite,
				"failed_link":      verdict.FailedLink,
				"actor":            p.ID,
			})
		} else {
			s.mVerifyDenied.Add(1)
			_, _ = s.worm.Append("verification_failed", map[string]any{
				"record_id":        verdict.RecordID,
				"enforcement_mode": "enforce",
				"allowed":          false,
				"call_site":        verdict.CallSite,
				"failed_link":      verdict.FailedLink,
				"actor":            p.ID,
			})
		}
	}
	writeJSON(w, http.StatusOK, verdict)
}

func (s *Server) handleListRecords(w http.ResponseWriter, r *http.Request, p Principal) {
	records := s.store.ListRecords()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(records),
		"records": records,
	})
}

func (s *Server) handleAncestry(w http.ResponseWriter, r *http.Request, p Principal) {
	recordID := r.PathValue("record_id")
	tree, err := s.verifier.BuildAncestry(recordID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, tree)
}

func (s *Server) handleV1PapersView(w http.ResponseWriter, r *http.Request, p Principal) {
	recordID := r.PathValue("record_id")
	sr, err := s.store.GetRecord(recordID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	contentSHA := r.URL.Query().Get("content_sha256")
	allowChain := strings.EqualFold(r.URL.Query().Get("allow_chain_anchored"), "true") || sr.Payload.Derivative.StoreQuantization != nil
	verdict := s.verifier.Verify(verifier.VerifyRequest{
		RecordID:           recordID,
		Locator:            sr.Locator,
		ContentSHA256:      contentSHA,
		AllowChainAnchored: allowChain && contentSHA == "",
		EnforcementMode:    "enforce",
		CallSite:           "use",
	})
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
			format = "html"
		} else if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
			format = "json"
		} else {
			format = "text"
		}
	}
	switch format {
	case "json":
		writeJSON(w, http.StatusOK, map[string]any{"record": sr, "verdict": verdict})
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		var b strings.Builder
		fmt.Fprintf(&b, `<section class="g1-papers-view" data-basis="%s">`, html.EscapeString(verdict.VerificationBasis))
		fmt.Fprintf(&b, `<h4>G1 Pedigree Derivation Papers — <code>%s</code></h4>`, html.EscapeString(recordID))
		fmt.Fprintf(&b, `<p><strong>Artifact Class:</strong> %s · <strong>Classification:</strong> %s (%s)</p>`,
			html.EscapeString(sr.Payload.Derivative.ArtifactClass),
			html.EscapeString(sr.Payload.Classification.Level),
			html.EscapeString(sr.Payload.Classification.ProvenanceBasis))
		fmt.Fprintf(&b, `<p><strong>Verification Basis:</strong> <code>%s</code></p>`, html.EscapeString(verdict.VerificationBasis))
		if verdict.BasisNotice != "" {
			fmt.Fprintf(&b, `<p class="g1-basis-notice"><em>%s</em></p>`, html.EscapeString(verdict.BasisNotice))
		}
		fmt.Fprintf(&b, `<p><strong>Transform:</strong> %s · <strong>Authority Human:</strong> %s</p></section>`,
			html.EscapeString(sr.Payload.Transform.Class),
			html.EscapeString(sr.Payload.Authority.HumanID))
		_, _ = w.Write([]byte(b.String()))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		var b strings.Builder
		fmt.Fprintf(&b, "G1 PEDIGREE — DERIVATION PAPERS VIEW\n")
		fmt.Fprintf(&b, "Record ID:          %s\n", recordID)
		fmt.Fprintf(&b, "Artifact Class:     %s\n", sr.Payload.Derivative.ArtifactClass)
		fmt.Fprintf(&b, "Classification:     %s (%s)\n", sr.Payload.Classification.Level, sr.Payload.Classification.ProvenanceBasis)
		fmt.Fprintf(&b, "Valid:              %v\n", verdict.Valid)
		fmt.Fprintf(&b, "Verification Basis: %s\n", verdict.VerificationBasis)
		if verdict.MatchedRepresentation != "" {
			fmt.Fprintf(&b, "Representation:     %s\n", verdict.MatchedRepresentation)
		}
		if verdict.BasisNotice != "" {
			fmt.Fprintf(&b, "Basis Notice:       %s\n", verdict.BasisNotice)
		}
		fmt.Fprintf(&b, "Transform:          %s\n", sr.Payload.Transform.Class)
		fmt.Fprintf(&b, "Authority Human:    %s\n", sr.Payload.Authority.HumanID)
		_, _ = w.Write([]byte(b.String()))
	}
}

func (s *Server) handleDescendants(w http.ResponseWriter, r *http.Request, p Principal) {
	sourceRef := r.PathValue("source_ref")
	desc := s.store.GetDescendants(sourceRef)
	type descView struct {
		RecordID      string          `json:"record_id"`
		ArtifactClass string          `json:"artifact_class"`
		Locator       *record.Locator `json:"locator,omitempty"`
		Depth         int             `json:"depth"`
		Revoked       bool            `json:"revoked"`
		Classification string         `json:"classification"`
	}
	out := make([]descView, 0, len(desc))
	for _, d := range desc {
		sr, err := s.store.GetRecord(d.RecordID)
		v := descView{
			RecordID:      d.RecordID,
			ArtifactClass: d.ArtifactClass,
			Locator:       d.Locator,
			Depth:         d.Depth,
		}
		if err == nil && sr != nil {
			v.Revoked = sr.Revoked
			v.Classification = sr.Payload.Classification.Level
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source_ref":  sourceRef,
		"count":       len(out),
		"descendants": out,
	})
}

type RevokeRequest struct {
	SourceRef        string `json:"source_ref"`
	Reason           string `json:"reason"`
	AuthorizingHuman string `json:"authorizing_human"`
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request, p Principal) {
	var req RevokeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.AuthorizingHuman == "" {
		req.AuthorizingHuman = p.ID
	}
	res, err := s.cascade.Revoke(req.SourceRef, req.Reason, req.AuthorizingHuman)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.mRevocations.Add(1)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListCascades(w http.ResponseWriter, r *http.Request, p Principal) {
	cascades := s.store.ListCascades()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":    len(cascades),
		"cascades": cascades,
	})
}

func (s *Server) handleDeletionProof(w http.ResponseWriter, r *http.Request, p Principal) {
	cascadeID := r.PathValue("cascade_id")
	env, err := s.cascade.BuildDeletionProof(cascadeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) handleListEvidence(w http.ResponseWriter, r *http.Request, p Principal) {
	entries := s.worm.Entries()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(entries),
		"entries": entries,
	})
}

func (s *Server) handleExportEvidence(w http.ResponseWriter, r *http.Request, p Principal) {
	raw, err := s.worm.ExportNDJSON()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="pedigree-evidence.ndjson"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleVerifyEvidence(w http.ResponseWriter, r *http.Request, p Principal) {
	count, err := s.worm.VerifyChain()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"verified": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verified": true, "entries_checked": count})
}

func (s *Server) handleListSinks(w http.ResponseWriter, r *http.Request, p Principal) {
	sinks := s.store.ListSIEMSinks()
	pub := make([]store.SIEMSinkPublic, 0, len(sinks))
	for _, sk := range sinks {
		pub = append(pub, sk.PublicView())
	}
	writeJSON(w, http.StatusOK, map[string]any{"sinks": pub})
}

func (s *Server) handlePutSink(w http.ResponseWriter, r *http.Request, p Principal) {
	var cfg store.SIEMSinkConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if cfg.Name == "" || cfg.EndpointURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name and endpoint_url are required"})
		return
	}
	if cfg.SinkID == "" {
		cfg.SinkID = crypto.UUIDv7()
	}
	if cfg.Format == "" {
		cfg.Format = "ndjson"
	}
	cfg.CreatedAt = time.Now().UTC()
	if err := s.store.PutSIEMSink(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	// Strictly write-only secret in response
	writeJSON(w, http.StatusCreated, cfg.PublicView())
}

type AbsenceScanRequest struct {
	StoreType string           `json:"store_type"`
	Locators  []record.Locator `json:"locators"`
}

func (s *Server) handleAbsenceScan(w http.ResponseWriter, r *http.Request, p Principal) {
	var req AbsenceScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	var missing []store.AbsenceEntry
	for _, loc := range req.Locators {
		if _, err := s.store.GetByLocator(loc); err != nil {
			missing = append(missing, store.AbsenceEntry{
				EntryID:    crypto.UUIDv7(),
				Locator:    loc,
				DetectedAt: now,
				StoreType:  req.StoreType,
				Details:    "no derivation record registered for store locator",
			})
		}
	}
	if len(missing) > 0 {
		_ = s.store.RecordAbsences(missing)
		_, _ = s.worm.Append("absence_detected", map[string]any{
			"store_type":    req.StoreType,
			"missing_count": len(missing),
			"scanned_count": len(req.Locators),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scanned": len(req.Locators),
		"missing": len(missing),
		"entries": missing,
	})
}

func (s *Server) handleAbsenceReport(w http.ResponseWriter, r *http.Request, p Principal) {
	entries := s.store.ListAbsences()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(entries),
		"entries": entries,
	})
}

type RegisterDocketRequest struct {
	DocketID       string    `json:"docket_id"`
	ContentSHA256  string    `json:"content_sha256"`
	Classification string    `json:"classification"`
	HandlingTerms  []string  `json:"handling_terms"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (s *Server) handleRegisterDocket(w http.ResponseWriter, r *http.Request, p Principal) {
	var req RegisterDocketRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.DocketID == "" || req.ContentSHA256 == "" || req.Classification == "" || req.ExpiresAt.IsZero() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "docket_id, content_sha256, classification, and expires_at are required"})
		return
	}
	signerID, keyID, _ := s.kr.ActiveSigningKey()
	doc := record.DocketRecord{
		DocketID:       req.DocketID,
		SigningProfile: crypto.SigningProfileDual,
		ContentSHA256:  req.ContentSHA256,
		Classification: strings.ToUpper(req.Classification),
		HandlingTerms:  record.UnionHandlingTerms(req.HandlingTerms),
		IssuedAt:       time.Now().UTC(),
		ExpiresAt:      req.ExpiresAt.UTC(),
		SignerID:       signerID,
		KeyID:          keyID,
	}
	raw, err := crypto.CanonicalJSON(doc)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	env, err := s.kr.SignDSSEDual(record.PayloadTypeDocketV1, raw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if err := s.store.PutDocketRecord(env, doc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"docket_record": doc, "envelope": env})
}

func (s *Server) handleRevokeDocket(w http.ResponseWriter, r *http.Request, p Principal) {
	docketID := r.PathValue("docket_id")
	var body struct {
		Reason           string `json:"reason"`
		AuthorizingHuman string `json:"authorizing_human"`
		Cascade          bool   `json:"cascade"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Reason == "" {
		body.Reason = "docket source revoked"
	}
	if body.AuthorizingHuman == "" {
		body.AuthorizingHuman = p.ID
	}
	if err := s.store.RevokeDocketRecord(docketID, body.Reason); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if body.Cascade {
		res, err := s.cascade.Revoke("docket_record:"+docketID, body.Reason, body.AuthorizingHuman)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"docket_id": docketID, "revoked": true, "reason": body.Reason})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
