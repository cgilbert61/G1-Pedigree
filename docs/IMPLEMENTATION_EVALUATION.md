# G1 Pedigree — Implementation Evaluation

**G1163RT Security Labs · December 6, 2026**  
**Scope:** Empirical evaluation of the shipped G1 Pedigree V1 (Data-Derivation Profile) and V2 Phases 0–2 (Governed-Work Profile) reference build.

---

## 1. Overall Verdict

**Production-grade single-node reference implementation** covering **V1 (Data-Derivation Profile)** and **V2 Phases 0–2 (Governed-Work Profile)** with strict cryptographic enforcement (dual-signed: Ed25519 + ML-DSA-65 FIPS 204), one vetted pure-Go dependency (`github.com/cloudflare/circl`, tracked in the Syft SBOM), clean V1/V2 isolation, and passing CI + Federal DevSecOps gates.

---

## 2. Implemented Subsystems & Empirical Status

| Layer | Implementation | Status |
| :--- | :--- | :--- |
| **Go Core Binary** (`g1-pedigree-core`) | Single static binary (`CGO_ENABLED=0`, one vetted pure-Go dependency `github.com/cloudflare/circl` tracked in the Syft SBOM), embedded Console UI (`//go:embed`), overlapping dual Ed25519 + ML-DSA-65 (FIPS 204) key rotation, RBAC (`401`/`403`), write-only SIEM secrets, Prometheus `/metrics`. | **Complete & Tested** |
| **Storage & Crash Recovery** (`WALStore` + `WORM`) | Signed, SHA-256-checksummed append-only NDJSON WAL + `fsync`, reverse index (`source -> descendants`), single-frame atomic `cascade_commit` (all-or-nothing on `SIGKILL`), and hash-chained Ed25519-signed WORM evidence log. | **Complete & Tested** (live `SIGKILL` verified) |
| **V1 Derivation Profile** (`application/vnd.g1.derivation.v1+json`) | DSSE PAE + Ed25519, UUIDv7, RFC 8785 JCS, RFC 6962 domain-separated Merkle trees (batch default + per-chunk proofs), canonical `float32` vector hashing, computed inheritance lattice, `external` fence, fail-closed recursive verifier (`<=32` depth, `enforce`/`audit`), atomic cascades + signed Deletion Proofs, absence scanning. | **Complete — All 6 Acceptance Tests PASS** |
| **V2 Governed-Work Profile** (`application/vnd.g1.work.v2+json`, Phases 0–2) | Namespaced Rule Registry partition (`issue`, `supersede`, `revoke`, `resolve`, `in_force`, named-human `issued_by`), media-type verifier dispatch, §3.3 fail-closed invariants (`AUTHORITY_POSTDATES_WORK`, `RULE_NOT_IN_FORCE_AT_MINT`), reverse index (`artifacts_by_rule`, `papers_for`), request-time **Papers View** (HTML fragment + plain text), verify-time `STALE` computation (zero mutation, no deletion machinery) + WORM `work_verdict_changed` logging. | **Complete — All 6 V2 Questions (Q1–Q6) PASS** |
| **Python SDK, CLI & Integrations** (`g1-pedigree` / `pedigree`) | Byte-compatible DSSE Ed25519 signer/verifier, `pedigree work sign` / `rule` CLI, LangChain/LlamaIndex batch indexing, Qdrant & pgvector admission/read wrappers, LangGraph/Mem0 memory poisoning gate, dataset & COMBINE-grant output signing. | **Complete — 11 pytest & Draft 2020-12 schema tests PASS** |
| **Console UI** (`internal/ui/index.html`) | Offline-ready Dark/Light UI with G1 logo: 6-stage standalone **Live Demo Workflow** (S3/SharePoint, no external registry required), Record Browser, Ancestry Chain Viewer, Cascade Console, Absence Report, and WORM Evidence Log. | **Complete & Live** |
| **Docker, CI & Security** | Hardened `FROM scratch` (`USER 65532:65532`), multi-profile `docker-compose.yml` (`core`, `stores`, `demo`), K8s manifest + `NetworkPolicy`, Helm chart, AWS KMS/S3 WORM Terraform, GitHub Actions CI (`go-core` + Python 3.10–3.13). | **CI GREEN · 8/8 Federal DevSecOps Gates PASS** (`0` CVEs, `0` secrets, `0` IaC fails) |

---

## 3. Known Gaps & Explicit Scope Boundaries

1. **V2 Console UI Tab:** All V2 endpoints (`/v2/rules`, `/v2/work/*`, `/v2/papers/{fingerprint}`) are operational via API and CLI (`pedigree work ...`), and `/v2/papers/{fp}?format=html` renders an embeddable HTML fragment; the embedded Console UI currently renders V1 tabs only.
2. **pgvector Host Driver:** The `g1-pedigree-pgvector` container runs healthy and `PgVectorPedigreeWrapper` is implemented, while live Docker verification exercised Qdrant end-to-end (host `psycopg[binary]` optional dependency was not installed during host verification).
3. **Upstream Live Composition Adapters:** Docket/COMBINE/Heartbeat composition is verified via the local Ed25519 trust-anchor registry (`/v1/trust/docket`); remote HTTP/JWKS verifier adapters can be plugged in when connecting to live external services.
4. **Single-Node Storage (By Design):** `WALStore` is single-node with deterministic WAL replay behind the `Store` interface; multi-node HA would swap a distributed/PostgreSQL backend behind `Store`.
5. **Phase 3 Rollout:** Live delivery-path wiring into a production estate is held pending owner order.

---

## 4. Related Documentation

- [Implementing G1 Pedigree — Rollout Plan](ROLLOUT_PLAN.md)
- [Operational & Pipeline Workflow Guide](WORKFLOW.md)
- [Empirical Federal DevSecOps Compliance Report](federal_devsecops_compliance_report.md)
- [V1 Derivation Record Specification](../spec/DERIVATION_RECORD_V1.md)
- [V2 Governed-Work Profile Specification](../spec/GOVERNED_WORK_V2.md)
