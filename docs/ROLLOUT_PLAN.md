# Implementing G1 Pedigree — Rollout Plan

**G1163RT Security Labs · December 6, 2026**  
**Scope:** Deploying G1 Pedigree (V1 derivation profile and V2 governed-work profile) in an enterprise estate, from first stand-up to fail-closed enforcement.

Pedigree is a single static Go binary (`g1-pedigree-core`, `FROM scratch` container or standalone) plus a Python SDK/CLI. It requires no vendor cooperation from model providers or vector databases. Two fences govern everything below: records attest origin, process, authority, and recorded governance — never fidelity, quality, or correctness; and coverage is exactly the instrumented pipelines and work sites. Anything uninstrumented is `UNPAPERED`, and the system says so.

---

## 1. Stand up the core and its trust boundaries

- Run the core with persistent storage for the append-only signed WAL and the hash-chained WORM evidence log. Configure the `--healthcheck` endpoint and the write-only SIEM webhook sink before anything is papered.
- **Key custody is a named decision, not a default.** The Ed25519 signing key is the system: whoever holds it can mint truth. Decide where it lives (dedicated host, HSM, or KMS-backed store), name the human who owns that decision, and restrict the key to the core service. Key rotation is overlapping — a new key signs, retired keys keep verifying until their records age out — so rotation never invalidates existing papers.
- **Enforce RBAC from day one:** `admin` (rotation, configuration), `operator` (rule issuance, source revocation), `pipeline` (minting records), `verifier` (gate checks), `auditor` (read-only: WORM log, papers views). No service holds two roles it does not need.

---

## 2. Anchor what already exists — as claims

Existing unpapered stores (object stores, SharePoint, legacy vector indexes) enter as `external` anchors: a SHA-256 fingerprint and a declared classification, recorded once. An anchor is a claim, permanently marked declared-and-never-examined, and every downstream record inherits that marking. Registration confers no verified status on the material itself — it gives derivations an honest root to cite. Never describe anchored material, in any document or console, as examined or verified.

---

## 3. Instrument the pipelines (V1)

Wrap boundary transitions, not internal functions: ingestion, chunking, embedding, summarization, memory writes, dataset assembly.

- Call the batch-minting wrapper at the moment of transformation. The core computes the Merkle roots and the inheritance lattice — strictest classification, union of handling restrictions, earliest expiry — ignoring contrary caller assertions. Attach the returned record ID as metadata alongside the stored artifact.
- Place the admission gate immediately before every vector-store upsert, and the read gate in the retrieval and agent-memory path, before retrieved material enters model context. The gate walks the ancestry chain (depth 32, cycle detection) and checks signature, fingerprints, expiry, and revocation.
- **Decide quantization now, not during audit.** Exact float32 stores need nothing further. If your pipeline quantizes before storing, mint a `quantize` transform record — the quantized bytes are papered as the derivative and verify byte-exact. If the store quantizes deterministically, declare alternate representations at admission (for PQ, the codebook hash rides as a source) and verification names the basis it matched. If the store quantizes internally and opaquely, declare `store_quantization` on the record: read verification then runs chain-anchored, only on the caller's explicit opt-in, and the verdict is labeled as attesting the record and its lineage — not the returned vector's bytes. There is no fuzzy matching anywhere in the system; a hash matches exactly or the verification fails.

---

## 4. Add governed-work signing (V2), where work is governed

Where deliverables are produced under standing instructions — documents, builds, edits, approvals, releases — stand up the rule registry alongside V1, not as an afterthought:

- Named humans issue rules (`issued_by` is always a person) with scope and version; supersession and revocation are signed registry events.
- Workers — human, agent, or pipeline — mint governed-work records at the moment of work via `pedigree work sign`, citing the rules in force and recording a per-rule `effects` entry. There is no retrospective minting mode; unpapered work is reported as unpapered.
- Consumers read the papers view (`GET /v2/papers/{fingerprint}`), which renders standing at request time: a revoked rule marks its artifacts `STALE` without mutating any artifact or record.

---

## 5. Verification topology: publish your freshness bound

Signing and verification run against local snapshots of the store. Revocation therefore propagates within the snapshot freshness interval — choose that interval deliberately, publish it in the deployment's own documentation, and do not claim faster revocation than the interval provides. This bound, not the cryptography, is the honest answer to "how quickly does a revocation take effect here."

---

## 6. Cutover: audit, scan, enforce

- **Audit mode first.** All gates log verdicts and block nothing. Audit ends on an exit criterion, not a calendar: every audit failure explained (uninstrumented step, representation mismatch, expired source), and the Absence Report clean or its contents consciously anchored under §2.
- **Run the absence scan** across integrated stores to enumerate unpapered derivatives written by uninstrumented jobs. Each finding is wrapped, anchored as a claim, or accepted in writing as a known gap — silence is not an option the report permits.
- **Drill before enforcing.** Revoke a test source and confirm the cascade blocks downstream reads and produces a signed deletion proof enumerating every affected locator. If the drill fails, enforcement waits.
- **Switch to enforce.** Gates fail closed. Verdicts, staleness transitions, and revocation events are already flowing to the WORM log and the SIEM sink from §1, so enforcement changes behavior, not visibility.

---

*Standing rules that shaped this document: this plan corrects four flaws identified in an external implementation guide reviewed December 6, 2026 — external anchors framed as verification, an invented fixed audit duration, the missing snapshot-freshness bound, and absent key custody. No vendor prices appear in this document.*
