# G1 Pedigree V2 — Governed-Work Profile Specification

> **Status:** Normative (`v2.0.0`) · **Product:** G1 Pedigree — G1163RT Security Labs · `ops@g1163rt.ai`  
> **License:** Apache-2.0

---

## 1. Scope & Fences

The **Governed-Work Profile** extends G1 Pedigree with a second DSSE Ed25519 record profile (`application/vnd.g1.work.v2+json`) so that artifacts produced under standing instructions — documents, builds, edits, approvals, releases — carry a signed, verifiable record of the governance that shaped them.

V1 derivation records (`application/vnd.g1.derivation.v1+json`) continue to verify unchanged under V2 builds. Verifiers dispatch strictly on DSSE `payloadType`.

### Normative Fences
1. **Recorded governance, never quality:** The profile attests the recorded governance of an artifact's making. It never attests the quality, correctness, or wisdom of the work.
2. **Instrumented work sites only:** Coverage is exactly the instrumented work sites. Uninstrumented work is `UNPAPERED` and verification says so.
3. **Attributable worker claim:** A work record is the signing worker's signed claim about which rules it applied. The system makes a false claim attributable (worker identity is in the record), permanent (signed, logged), and checkable (against the registry's timestamps). It does not make false claims impossible.
4. **Named human rule issuers:** Rules are issued by named humans. The registry records who; it cannot make an organization stand in for a person, and `issued_by` MUST be a person.

---

## 2. Media Types & DSSE Envelope

Identical DSSE PAE + Ed25519 + RFC 8785 JCS canonicalization to V1:
- **Governed-work record:** `application/vnd.g1.work.v2+json`
- **Rule record:** `application/vnd.g1.rule.v2+json`
- **Rule status transition:** `application/vnd.g1.rule-status.v2+json`
- **V1 derivation record (unchanged):** `application/vnd.g1.derivation.v1+json`

---

## 3. Governed-Work Payload (`application/vnd.g1.work.v2+json`)

- `record_id`: UUIDv7
- `profile`: Fixed string `"governed-work"`
- `artifact`: `{ fingerprint, media_type, locator }` (`locator` is store-relative, never a public `http://`/`https://` URL)
- `sources`: Array of `{ source_id, source_hash, kind }` (`kind ∈ {artifact, rule, external}`)
- `source_root`: RFC 6962 Merkle root over ordered source hashes
- `operation`: `{ class, summary }` (`class ∈ {generation, edit, redaction, summarization, assembly, approval, release}`)
- `worker`: `{ worker_id, worker_kind, display_name }` (`worker_kind ∈ {human, agent, pipeline}`)
- `authority_refs`: Non-empty array of `{ rule_id, rule_version, rule_hash, instruction_ref }` where `instruction_ref` is `{ issuer_id, issued_at, registry_locator }`
- `effects`: Array of `{ rule_id, effect, detail }` (`effect ∈ {removed, added, altered, constrained, no-effect}`; `detail` is a free-form structural description)
- `issued_at`: Mint timestamp written inside the signed payload at work time
- `expiry`: Inherited earliest expiry among sources (or estate default ceiling)
- `classification`: Computed max classification and most-restrictive handling terms across sources

### Verifier-Enforced Fail-Closed Invariants (§3.3)
1. Every `rule` source resolves to a rule record whose `SHA256(statement) == rule_hash` and `version == rule_version`.
2. Every `rule` in `sources` has **exactly one** `authority_refs` entry and **exactly one** `effects` entry (and vice versa).
3. `instruction_ref` in each authority entry resolves to an issuance record timestamped strictly before `issued_at`; otherwise fail with **`AUTHORITY_POSTDATES_WORK`**.
4. No backdating: if `issued_at` precedes the issuance of any cited rule (or the rule was not active at `issued_at`), fail with **`RULE_NOT_IN_FORCE_AT_MINT`**.
5. V1 depth (max 32) and cycle-detection rules apply unchanged when `kind: "artifact"` cites an earlier record.

---

## 4. Rule Registry & Staleness Semantics (§4, §7, §8)

- **Registry Operations:** `issue` (sign + append), `supersede` (issue `version + 1` naming prior version + append signed `superseded` transition), `revoke` (append signed `revoked` transition), `resolve(rule_id, version)`, `in_force(at_timestamp, scope)`.
- **Staleness (No Deletion Machinery):** On `revoke` or `supersede` of a rule, citing artifacts and signed records are **never mutated**. At verify time and Papers View render time, citing artifacts verify as **`STALE`** naming the exact superseding rule version or revocation record, and verdict transitions are appended to the WORM evidence log.
- **Verdicts:** `VERIFIED`, `STALE` (with cause), `UNPAPERED` (fail-closed at use), `AUTHORITY_POSTDATES_WORK`, `RULE_NOT_IN_FORCE_AT_MINT`, plus V1 failure codes.
- **Papers View (`GET /v2/papers/{fingerprint}`):** Request-time rendering (HTML fragment + plain text) from records, never stored, so staleness is always current.
