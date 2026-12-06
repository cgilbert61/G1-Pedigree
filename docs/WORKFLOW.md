# G1 Pedigree — Operational & Pipeline Workflow Guide

> **Provenance, Not Fidelity:** Every workflow below verifies **origin, process, and authority**. A derivation record proves where a derivative came from and whether its chain is still valid — never that a model output is semantically accurate.

---

## 1. End-to-End Derivative Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant Doc as Source Document (Docket)
    participant Pipe as Indexing / Agent Pipeline (Python SDK)
    participant Core as g1-pedigree-core (Go Binary)
    participant Store as Vector Store / Memory (Qdrant, pgvector, LangGraph)
    participant SecOps as SecOps / Auditor (Console UI)

    Note over Doc,Pipe: Stage 1 — Birth (Inline Issuance)
    Pipe->>Core: POST /v1/sign (sources, derivative hash, transform, authority)
    Core->>Core: Verify source signatures/expiry + compute inheritance<br/>(max classification, union restrictions, earliest expiry)
    Core->>Core: Sign DSSE Ed25519 envelope + append WAL + append WORM
    Core-->>Pipe: Signed Derivation Record (UUIDv7)

    Note over Pipe,Store: Stage 2 — Admission Gate (Fail-Closed)
    Pipe->>Store: Upsert embedding / memory entry + record_id
    Store->>Core: POST /v1/verify (call_site="admission", enforce)
    Core-->>Store: Verdict {valid: true, allowed: true}
    Store-->>Pipe: Admitted

    Note over Store,Core: Stage 3 — Point-of-Use Gate (Read-Time)
    Store->>Core: POST /v1/verify (call_site="use", enforce)
    Core-->>Store: Verdict {valid: true, allowed: true}

    Note over SecOps,Store: Stage 4 — Poisoning / Consent Withdrawal (Atomic Cascade)
    SecOps->>Core: POST /v1/revoke (source_ref, reason, authorizing_human)
    Core->>Core: Traverse reverse index -> single-frame atomic WAL commit + fsync<br/>Write WORM event + sign Deletion Proof
    Core-->>SecOps: Cascade ID + Signed Deletion Proof (all store locators)

    Note over Store,Core: Stage 5 — Immediate Downstream Death (No In-Place Edits)
    Store->>Core: POST /v1/verify (next read of unedited embedding or memory)
    Core-->>Store: Verdict {valid: false, allowed: false, failed_link: ...}
```

---

## 2. Pipeline Integration Workflow (Developer Guide)

### Step A — Indexing & Chunking (Batch-Default)
1. Wrap document splitters using `IndexingPipelineSigner.sign_chunk_batch(...)` in [indexing.py](../g1_pedigree/integrations/indexing.py).
2. One derivation record is issued per chunk batch over an RFC 6962 `items_root` Merkle root, keeping record volume bounded while allowing per-chunk inclusion proofs.
3. For mechanical transforms (`chunk`, `dataset_assembly`, `aggregate`), `model_id` MUST remain `null`.

### Step B — Embedding & Vector Store Admission
1. Hash each vector using canonical IEEE 754 float32 serialization (`vector_sha256_hex`) bound to `model_id` and `model_version`.
2. Route writes through `QdrantPedigreeWrapper` or `PgVectorPedigreeWrapper` ([stores.py](../g1_pedigree/integrations/stores.py)).
3. The wrapper calls `POST /v1/verify` (`call_site="admission"`) **before** committing to the vector store. Unpapered or broken-chain writes fail closed.

### Step C — Agent Memory Poisoning Control (Read-Time)
1. Write agent memories through `PedigreeMemoryStore.put_memory(...)` ([memory.py](../g1_pedigree/integrations/memory.py)).
2. Before any memory entry enters an LLM context window, `get_memory_verified(...)` verifies the full recursive ancestry chain.
3. If an upstream source document was revoked, the memory entry fails verification immediately — **even though the memory store bytes were never modified**.

---

## 3. SecOps & Auditor Console Workflows

### 3.1 Record Browser (Dark & Light Mode)
Operators inspect every registered derivation record, its computed classification, provenance basis (`EXAMINED` vs `DECLARED (external)`), bound `human_id`, and live revocation status.

![Record Browser — Dark Mode](assets/console_records_dark.png)

![Record Browser — Light Mode](assets/console_records_light.png)

### 3.2 Auditor's Ancestry Chain Inspection
Clicking **Chain** on any derivative (such as an agent `output` or `summary`) resolves the full recursive ancestry tree down to its originating `docket_record` attestations and `external` claims — verifying Ed25519 signatures at every hop.

![Ancestry Chain Viewer](assets/console_chain_viewer.png)

### 3.3 Cascade Preview, Revocation & Signed Deletion Proof
Before executing a revocation, SecOps enters a source reference (e.g. `docket_record:doc-poisoned-...`) in the **Cascade Console** and clicks **Preview Descendants** to enumerate every impacted chunk, embedding, summary, memory entry, dataset, and output along with their store locators.

![Cascade Console Preview](assets/console_cascade_preview.png)

Executing **Cascade Revoke** atomically commits a single-frame `cascade_commit` to the WAL (`fsync`), writes a signed WORM event, and produces a signed `application/vnd.g1.deletion-proof.v1+json` artifact that store owners and auditors can verify independently.

### 3.4 WORM Evidence Log Verification & SIEM Export
Auditors click **Verify Hash Chain** in the **WORM Evidence & Sinks** tab (or run `g1-pedigree evidence-verify`) to verify every hash link and Ed25519 signature from genesis, or export the full NDJSON log via `GET /v1/evidence/export`.

![WORM Evidence Log Verification](assets/console_worm_evidence.png)

---

## 4. Rollout & Operational Workflows

### Audit-First Rollout
1. Start pipelines and store wrappers with `enforcement_mode="audit"` (or `PEDIGREE_VERIFY_MODE=audit`).
2. Failures are logged distinctly in the WORM log as `verification_audit_failed` (`allowed: true`) without blocking traffic.
3. Run `scan_absences()` across integrated vector stores to surface shadow pipelines in the **Absence Report**.
4. Switch gates to `enforcement_mode="enforce"` (`verification_failed`, `allowed: false`) once shadow pipelines are instrumented.

### Overlapping Key Rotation
1. Call `POST /v1/keys/rotate` with an `admin` token.
2. The new Ed25519 key becomes `active` for all new signatures; the previous key transitions to `retired_verifying` and continues verifying existing records until they expire naturally.

### Crash Recovery Guarantee
- Every store mutation (including multi-descendant revocations) is persisted as a single length/SHA-256-checksummed, Ed25519-signed WAL frame with `fsync`.
- If the `g1-pedigree-core` process is killed (`SIGKILL`) mid-flight, deterministic replay on restart discards any torn trailing frame and guarantees every cascade is either **100% applied** or **100% absent**.

---

## 5. V2 Governed-Work Profile Workflow (`application/vnd.g1.work.v2+json`)

### Fences
- The profile attests the **recorded governance** of an artifact's making. It never attests the quality, correctness, or wisdom of the work.
- Coverage is exactly the instrumented work sites. Uninstrumented work is `UNPAPERED` and verification says so.
- A work record is the signing worker's signed claim about which rules it applied. The system makes a false claim attributable (worker identity is in the record), permanent (signed, logged), and checkable (against the registry's timestamps). It does not make false claims impossible.
- Rules are issued by named humans. The registry records who; it cannot make an organization stand in for a person, and `issued_by` MUST be a person.

### CLI Workflow (`pedigree rule` & `pedigree work`)
1. **Issue a standing rule (named human):**
   `pedigree rule issue R-001 --statement "Vendor prices out of the body; links in the sources." --issuer-id chuck@g1163rt.ai --issuer-name "Chuck Gilbert" --scope article`
2. **Mint-at-work signing (`--scope` freezes `in_force(now, scope)` at mint):**
   `pedigree work sign --artifact-path ./article.md --media-type text/markdown --locator articles/2026-12-06/article.md --op-class edit --summary "Rebuilt article under standing rules" --worker-id agent-writer-1 --worker-kind agent --worker-name "Editorial Worker" --scope article --effect "R-001:removed:Removed vendor pricing table from section 3; moved vendor links to Sources."`
3. **Render request-time Papers View (HTML fragment or plain text):**
   `pedigree work papers <artifact_sha256> --format text`
4. **Enumerate every artifact shaped by a rule across workers:**
   `pedigree work by-rule R-001`
5. **Revoke or supersede a rule (verify-time staleness, zero in-place mutation):**
   `pedigree rule revoke R-001 --version 1 --reason "Policy retired" --issuer-id chuck@g1163rt.ai --issuer-name "Chuck Gilbert"`
   All citing artifacts immediately verify as **`STALE`** naming the revocation record, without modifying any artifact or signed record, and the verdict transition is appended to the WORM evidence log.
