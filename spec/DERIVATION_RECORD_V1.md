# G1 Pedigree — Derivation Record Specification (v1)

> **Status:** Working Draft (`v1.0.0`) · **Working Name:** G1 Pedigree (provisional, pending naming/trademark check)  
> **Organization:** G1163RT Security Labs · `ops@g1163rt.ai`  
> **License:** Apache-2.0

---

## 1. Scope & Non-Claims (Fences)

A **Derivation Record** is a cryptographically signed, expiring attestation issued at the moment data is transformed. It attests **origin, process, and authority** — never semantic equivalence or fidelity. A summary's derivation record proves *where* it came from, *what* transformed it, and *under whose authority*, not that the summary is accurate.

### Normative Invariants
1. **Inheritance:** A derivative's `expires_at` is the earliest `expires_at` among its source records; its `classification` is the highest classification in the estate lattice among its sources; its `handling_terms` is the union of all source restriction terms (equivalent to the intersection of permitted actions). Caller assertions are ignored whenever source records exist.
2. **Fail-Closed Verification:** Verification fails closed on invalid signatures, expired records or ancestors, revoked records or ancestors, cycles, missing chain links, depth overflow (`> 32` default), or unreachable upstream trust verifiers (Docket, COMBINE, Heartbeat).
3. **Immutable Expiry:** Expiry is inherited at birth and never extends automatically. Renewal requires re-derivation or an explicit signed re-issuance event.
4. **Active Revocation:** Revocation is immediate and distinct from expiry in both records and evidence logs. Cascading revocation invalidates all descendants via the reverse index without mutating derivative payloads in place.
5. **The `external` Fence:** Unpapered sources may be anchored via `ref_type: "external"` with a content hash and caller-declared classification. Any record or chain containing an `external` anchor is marked `declared` (never `examined`) in the record, verifier verdict, and UI.

---

## 2. Cryptographic Envelope (DSSE / in-toto Statement)

Every Derivation Record is wrapped in a standard **DSSE (Dead Simple Signing Envelope)** signed with **Ed25519**:

```json
{
  "payloadType": "application/vnd.g1.derivation.v1+json",
  "payload": "<base64-encoded UTF-8 JSON payload>",
  "signatures": [
    {
      "keyid": "<signer key_id>",
      "sig": "<base64-encoded 64-byte Ed25519 signature>"
    }
  ]
}
```

### Pre-Authentication Encoding (PAE)
The bytes signed by Ed25519 are strictly DSSE PAE:

```text
PAE(payloadType, payloadBytes) =
  "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payloadBytes) + " " + payloadBytes
```

where `len(...)` is the ASCII decimal byte length and `payloadBytes` are the raw decoded payload bytes (not base64).

---

## 3. Canonicalization & Hashing

To guarantee byte-identical digests across Go, Python, and third-party implementations:

1. **JSON Canonicalization (`parameters_hash`, source leaf encoding):** RFC 8785 (JSON Canonicalization Scheme — JCS): sorted UTF-8 keys, no insignificant whitespace, standard JSON string escaping, minimal number representation.
2. **Content Digests (`content_sha256`):** Lowercase 64-character hex SHA-256 (`sha256` of raw bytes).
3. **Embedding Vector Serialization:**
   * **Exact float32 vectors:** `uint32_le(dimension) || float32_le(v[0]) || float32_le(v[1]) || ... || float32_le(v[n-1])`.
   * **SQ8 quantized vectors (deterministic):** `uint32_le(dimension) || float32_le(scale) || float32_le(offset) || uint8(q[0]) || ... || uint8(q[n-1])`, where `q[i] = clamp(round((v[i] - offset) / scale), 0, 255)`.
   * **Binary quantized vectors (deterministic):** `uint32_le(dimension) || float32_le(threshold) || packed_bits` (LSB-first per byte, `bit = 1` if `v[i] >= threshold` else `0`).
   * **PQ quantized vectors (fixed codebook):** `uint32_le(subvectors) || codebook_sha256_raw_32_bytes || uint8(code[0]) || ... || uint8(code[m-1])`. The codebook's SHA-256 MUST also be recorded as a source in `sources[]`.
   This guarantees identical SHA-256 fingerprints across Python and Go with zero fuzzy matching.
4. **Domain-Separated Merkle Trees (`sources_root`, `derivative.items_root`):** RFC 6962 style:
   * Empty tree: `SHA256("")`
   * Leaf hash: `SHA256(0x00 || canonical_leaf_bytes)`
   * Internal node: `SHA256(0x01 || left_32_bytes || right_32_bytes)`
   * Odd node at a level is promoted unchanged to the next level (or duplicated only if explicitly not odd — specifically, this spec uses **RFC 6962 split at largest power of 2 < n**, where `MTH(D[0:n]) = SHA256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))` with `k` being the largest power of 2 strictly less than `n`).

---

## 4. Derivation Payload (`application/vnd.g1.derivation.v1+json`)

| Field | Type | Required | Description |
|---|---|---|---|
| `record_id` | string (UUIDv7) | Yes | Time-ordered unique identifier for this derivation record. |
| `record_version` | integer | Yes | Must be `1`. |
| `derivative` | object | Yes | The artifact (or batch of artifacts) being born. |
| `derivative.artifact_class` | enum | Yes | One of `chunk`, `embedding`, `summary`, `extraction`, `memory_entry`, `dataset`, `output`, `index_snapshot`. |
| `derivative.content_sha256` | hex64 | Yes | SHA-256 of the derivative bytes (for `batch_mode: "batch"`, equals `items_root`). |
| `derivative.batch_mode` | enum | No | `"single"` (default) or `"batch"`. |
| `derivative.items_root` | hex64 | Cond. | Required when `batch_mode == "batch"`: RFC 6962 Merkle root over ordered item SHA-256 digests. |
| `derivative.item_count` | integer | Cond. | Required when `batch_mode == "batch"`: number of items in the batch (`>= 1`). |
| `derivative.locator` | object | No* | `{system, store, key}`. Optional at issuance for streaming pipelines; required before admission verification. |
| `derivative.size_bytes` | integer | Yes | Byte size (`>= 0`). |
| `derivative.alternate_representations` | array | No | Optional declared deterministic quantized forms: `[{method, parameters, content_sha256, codebook_sha256?}]`. For `method: "pq"`, `codebook_sha256` is required and MUST appear in `sources[]`. |
| `derivative.store_quantization` | object | No | Optional declared store-internal quantization config: `{store_system, method, parameters}`. Enables explicit `chain-anchored` read verification when the store quantizes internally in a way the wrapper cannot reproduce at admission. |
| `sources` | array | Yes | Ordered non-empty list of source entries (or summary entries when large; full membership provable via `sources_root`). |
| `sources[].ref_type` | enum | Yes | `docket_record`, `derivation_record`, or `external`. |
| `sources[].ref_id` | string | Yes | Docket record ID, parent derivation record ID, or external URI/identifier. |
| `sources[].content_sha256` | hex64 | Yes | Source bytes fingerprint as read by the transformer at derivation time. |
| `sources[].declared_classification` | string | Cond. | Required ONLY when `ref_type == "external"`. |
| `sources[].declared_handling_terms` | string[] | No | Optional restriction terms for `external` sources. |
| `sources_root` | hex64 | Yes | RFC 6962 Merkle root over JCS-encoded ordered `sources` entries. |
| `source_count` | integer | Yes | Total number of sources (`>= 1`). |
| `transform` | object | Yes | Describes the transformation event. |
| `transform.class` | enum | Yes | `chunk`, `embed`, `quantize`, `summarize`, `extract`, `memory_write`, `dataset_assembly`, `generate`, `redact`, `translate`, `aggregate`. |
| `transform.transformer` | object | Yes | `{service_id, service_version, model_id, model_version}`. `model_id`/`model_version` MUST be `null` for mechanical transforms (`chunk`, `quantize`, `dataset_assembly`, `aggregate`) and non-empty for model transforms (`embed`, `summarize`, `extract`, `generate`, `translate`). |
| `transform.pipeline_run_id` | string | Yes | Pipeline execution ID joining the record to pipeline logs. |
| `transform.parameters_hash` | hex64 | Yes | SHA-256 of JCS-encoded transform parameters. |
| `authority` | object | Yes | `{type, ref, human_id}`. `type` in `execution_grant`, `delegation`, `standing_class`, `human`. `human_id` is permanently bound. |
| `classification` | object | Yes | Computed at issuance: `{level, handling_terms, provenance_basis}` where `provenance_basis` is `"examined"` (all sources anchored in verified Docket/derivation chains) or `"declared"` (at least one `external` anchor in chain). |
| `validity` | object | Yes | `{issued_at, expires_at, expiry_basis, sources_verified_at_issuance}`. `expiry_basis` is `"inherited"` or `"defaulted"` (all-external sources). |
| `signer` | object | Yes | `{signer_id, key_id}`. |

---

## 5. Classification Lattice & Handling Algebra

Default estate classification lattice (strictly ordered):
`PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < RESTRICTED (3) < SECRET (4)`

* **Inherited Classification:** `max(level(s) for s in sources)`
* **Inherited Handling Terms:** `union(restrictions(s) for s in sources)` (sorted, deduplicated)
* **Inherited Expiry:** `min(expires_at(s) for s in papered_sources)`; if all sources are `external`, `issued_at + estate_default_ttl` with `expiry_basis: "defaulted"`.
* **Provenance Basis:** `"declared"` if any source is `external` or has `provenance_basis == "declared"`; otherwise `"examined"`.

---

## 6. Verification Algorithm (Fail-Closed)

`verify(target, mode)` performs:
1. Resolve record by `record_id` or `(locator, content_sha256)`. If missing -> FAIL (`RECORD_NOT_FOUND`).
2. Verify DSSE Ed25519 signature against `GET /v1/public-keys` (active + retired-verifying). If invalid -> FAIL (`INVALID_SIGNATURE`).
3. Verify `content_sha256` against the record using **exact hash matching only** (no fuzzy matching, no similarity thresholds, no silent fallback) and report the exact `verification_basis`:
   * **`exact-vector`:** Presented `content_sha256` matches `derivative.content_sha256` byte-exact (or verifies via `merkle_proof` against `derivative.items_root`), covering both raw float32 embeddings and pipeline-quantized (`transform.class: "quantize"`) embeddings.
   * **`alternate-representation`:** Presented `content_sha256` matches a declared entry in `derivative.alternate_representations[]` byte-exact (naming the matched method).
   * **`chain-anchored`:** Permitted ONLY when the record declares `derivative.store_quantization`, the caller explicitly sets `allow_chain_anchored: true` with a matching `locator`, and no mismatched `content_sha256` is supplied. **This basis attests the record and its lineage, not the returned vector's bytes.**
   * If `content_sha256` is supplied and matches neither primary nor any declared alternate -> FAIL (`CONTENT_HASH_MISMATCH`), never falling back to `chain-anchored`.
4. Check revocation state for this `record_id`. If revoked -> FAIL (`RECORD_REVOKED`).
5. Check `now < validity.expires_at`. If expired -> FAIL (`RECORD_EXPIRED`).
6. Walk ancestry recursively with `visited` set and `max_depth` (default `32`):
   * Cycle detected -> FAIL (`CYCLE_DETECTED`).
   * Depth exceeded -> FAIL (`MAX_DEPTH_EXCEEDED`).
   * For each source:
     * `derivation_record`: recursively verify parent, confirm parent's `content_sha256` matches source's `content_sha256`, and verify inheritance invariants (child classification >= parent, child handling superset of parent, child `expires_at` <= parent `expires_at`).
     * `docket_record`: verify against Docket trust verifier (signature valid, unexpired, unrevoked, fingerprint match). Any verifier error fails closed (`DOCKET_VERIFICATION_FAILED`).
     * `external`: mark verdict `has_external_claim = true`, `provenance_basis = "declared"`. If policy forbids external claims at this gate -> FAIL (`EXTERNAL_CLAIM_REJECTED`).
7. Verify `authority` reference (`execution_grant` / `delegation`) against authority verifier if configured; fail closed on invalid/revoked grant.
8. Return signed/structured verdict naming the exact `failed_link` and `failure_code` on any failure. In `audit` mode, log the failure with `enforcement_mode: "audit"` and allow caller to observe without blocking; in `enforce` mode, block (`allowed: false`) and log with `enforcement_mode: "enforce"`.

---

## 7. Atomic Storage WAL & WORM Evidence Log

* **Store WAL:** Append-only NDJSON where each entry is length/checksum framed and Ed25519-signed. Multi-record cascades are written as a **single atomic `cascade_commit` frame** followed by `fsync`, guaranteeing crash recovery leaves a cascade either 100% applied or 100% absent.
* **WORM Evidence Log:** Hash-chained (`prev_hash` -> `entry_hash`), Ed25519-signed append-only NDJSON recording every issuance, verification failure, revocation, cascade, and deletion proof.
