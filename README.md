<p align="center"><img src="docs/assets/g1_logo.jpg" alt="G1 Logo" width="110" /></p>

# G1 Pedigree — by G1163RT Security Labs

> **Provenance & Recorded Governance, Never Quality or Fidelity:**
> - **V1 Derivation Profile (`application/vnd.g1.derivation.v1+json`):** Attests **origin, process, and authority** — never semantic equivalence or fidelity. A summary's papers prove where it came from, not that it is accurate.
> - **V2 Governed-Work Profile (`application/vnd.g1.work.v2+json`):** Attests the **recorded governance** of an artifact's making — never the quality, correctness, or wisdom of the work. Coverage is exactly the instrumented work sites (uninstrumented work is `UNPAPERED`, and verification says so). A work record is the signing worker's attributable, permanent, checkable claim about which rules it applied; it does not make false claims impossible. Rules are issued by named humans (`issued_by` MUST be a person, never an organization or agent).

[![CI](https://img.shields.io/badge/CI-Go%20%2B%20Python%20Matrix-brightgreen.svg)](.github/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8.svg)](go.mod)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB.svg)](pyproject.toml)
[![Spec](https://img.shields.io/badge/Spec-DSSE%20Ed25519%20%2B%20ML--DSA--65-green.svg)](docs/dual_signing_contract.md)
[![Storage](https://img.shields.io/badge/WAL-Atomic%20Signed%20NDJSON-orange.svg)](internal/store/store.go)
[![WORM](https://img.shields.io/badge/Evidence-Hash--Chained%20WORM-purple.svg)](internal/worm/worm.go)
[![Security](https://img.shields.io/badge/Security-Fail--Closed%20RBAC-red.svg)](SECURITY.md)
[![Federal DevSecOps](https://img.shields.io/badge/Federal%20DevSecOps-8%2F8%20Gates%20PASS-brightgreen.svg)](docs/federal_devsecops_compliance_report.md)

**Cryptographic derivation-record issuance, fail-closed point-of-use verification, and atomic cascading revocation for AI data pipelines, vector stores, and agent memory.**

G1 Docket papers data at rest (what data is). **G1 Pedigree** papers what data *becomes*: every chunk, embedding, summary, extraction, memory entry, dataset, and agent output carries a signed, expiring DSSE (`application/vnd.g1.derivation.v1+json`, Ed25519) derivation record naming its sources, transform, authority, and inherited expiry.

### Core Subsystems
1. **Go Core (`g1-pedigree-core`)**: Single static binary (`CGO_ENABLED=0`, `FROM scratch`, one vetted pure-Go dependency `github.com/cloudflare/circl` for FIPS 204 ML-DSA-65 tracked in the Syft SBOM) with zero sidecars, overlapping dual Ed25519 + ML-DSA-65 key rotation, signed append-only NDJSON WAL with single-frame atomic cascade commits, reverse index (`source -> descendants`), and Prometheus `/metrics`.
2. **Verifier Engine (`pkg/verifier` & `POST /v1/verify`)**: Fail-closed recursive ancestry walk (max depth 32, cycle detection, signature/expiry/revocation/inheritance checks) at both **admission** and **point-of-use**, with distinct `enforce` and `audit` modes and optional `require_dual` policy. Every verdict independently reports both its **`signature_basis`** (`dual-verified`, `single-verified`, or failure code) and its **`verification_basis`** (`exact-vector`, `alternate-representation`, or `chain-anchored`).
3. **Cascade & Deletion Proof Service (`POST /v1/revoke`)**: Enumerates every descendant from the reverse index, commits an atomic WAL revocation, writes a dual-signed WORM event, and issues a dual-signed `application/vnd.g1.deletion-proof.v1+json` enumerating every store locator.
4. **WORM Evidence Log & Embedded Console UI**: Hash-chained, dual-signed (Ed25519 + ML-DSA-65) append-only evidence log verifying across mixed legacy and dual-signed sequences, with NDJSON export, write-only SIEM webhook sinks, and an embedded Dark/Light web console.
5. **Python Signer/Verifier SDK & CLI (`g1-pedigree`)**: Lightweight pipeline SDK (dual-signed: Ed25519 + ML-DSA-65 FIPS 204 via `dilithium-py`) with batch-default indexing (LangChain/LlamaIndex), admission & read-time wrappers for `pgvector`, `Qdrant`, Weaviate, Milvus, Chroma, Pinecone, and agent memory (LangGraph/Mem0). See [docs/dual_signing_contract.md](docs/dual_signing_contract.md).

---

## Run in GitHub Actions (1-Minute Setup)

Attest AI/data pipelines directly in CI using the official GitHub Action (**[cgilbert61/G1-Pedigree-Action@v1](https://github.com/cgilbert61/G1-Pedigree-Action)**) — works in any repo with zero dependency on G1 Docket or any other G1 tool:

```yaml
- uses: cgilbert61/G1-Pedigree-Action@v1
  with:
    manifest: pedigree-manifest.json
    fail-on: unpapered
```

- Downloads a pinned, SHA-256-verified static `pedigree` binary (`cmd/pedigree`), injects GitHub run context (`repo`, `commit`, `run_id`, `human`), checks fingerprints & transitive revocation chains, and writes a plain-language derivation summary to `$GITHUB_STEP_SUMMARY`.
- Pass an optional `signing-key` secret to emit and upload an **Ed25519 + ML-DSA-65 (FIPS 204)** dual-signed derivation record artifact (without a key, emits an unsigned summary only and states why no signed record was produced).
- Local CLI usage: `pedigree attest --manifest pedigree-manifest.json --key pedigree-keys.json --out record.dsse.json --fail-on unpapered` and `pedigree verify --record record.dsse.json --pub pedigree-pub.json [--revocations revocations.json]`.

---

## Visual Demonstration & Console Walkthrough

See [docs/WORKFLOW.md](docs/WORKFLOW.md) for the complete operational, pipeline, and incident-response workflow guide.

### 0. Interactive 6-Stage Live Demo Workflow (In-Browser & CLI)
> Click **Run Full Demo (Auto)** or step through one stage at a time (**Run Next Stage**) directly in the embedded Console UI at `http://127.0.0.1:8090/`, or run `python -m examples.interactive_demo` (presenter mode) / `python -m examples.interactive_demo --auto` (hands-free) from your terminal. Every stage executes real Ed25519-signed API calls against the live core.

<p align="center"><img src="docs/assets/console_demo_workflow.png" alt="G1 Pedigree Console — Interactive 6-Stage Live Demo Workflow" width="900" /></p>

### 1. Derivation Record Browser
> Real-time view of every signed derivative across the estate, showing computed classification, provenance basis (`EXAMINED` vs `DECLARED`), bound human authority, and live revocation state — with one-click Light/Dark theme switching.

<p align="center"><img src="docs/assets/console_records_light.png" alt="G1 Pedigree Console — Record Browser" width="900" /></p>

### 2. Interactive Ancestry Chain Viewer
> Click **Chain** on any derivative to inspect its full recursive ancestry tree (`memory_entry -> summary -> embedding -> chunk -> S3 / SharePoint source anchors`), with live Ed25519 signature status, model identity, and human authority at every hop.

<p align="center"><img src="docs/assets/console_chain_viewer.png" alt="G1 Pedigree Console — Ancestry Chain Viewer" width="900" /></p>

### 3. Cascade Revocation Console & Deletion Proofs
> Enter any source reference to preview every downstream descendant across integrated stores before executing an atomic cascading revocation and generating a signed Deletion Proof.

<p align="center"><img src="docs/assets/console_cascade_preview.png" alt="G1 Pedigree Console — Cascade Preview" width="900" /></p>

### 4. Hash-Chained WORM Evidence Log
> Every issuance, verification failure (distinguishing `enforce` vs `audit`), revocation cascade, and key rotation is recorded in an Ed25519-signed, hash-chained append-only log verifiable on demand.

<p align="center"><img src="docs/assets/console_worm_evidence.png" alt="G1 Pedigree Console — WORM Evidence Log" width="900" /></p>

---

## Repository Layout

- [spec/DERIVATION_RECORD_V1.md](spec/DERIVATION_RECORD_V1.md) — Normative V1 Derivation Record specification (`application/vnd.g1.derivation.v1+json`).
- [spec/GOVERNED_WORK_V2.md](spec/GOVERNED_WORK_V2.md) — Normative V2 Governed-Work Profile & Rule Registry specification (`application/vnd.g1.work.v2+json`).
- [docs/ROLLOUT_PLAN.md](docs/ROLLOUT_PLAN.md) — Enterprise rollout plan (trust boundaries, external anchoring, V1/V2 instrumentation, quantization, freshness bounds, and audit-to-enforce cutover).
- [docs/IMPLEMENTATION_EVALUATION.md](docs/IMPLEMENTATION_EVALUATION.md) — Empirical implementation evaluation of the V1 + V2 (Phases 0–2) build and known scope boundaries.
- [docs/WORKFLOW.md](docs/WORKFLOW.md) — End-to-end pipeline, SecOps, governed-work, and rollout workflow guide.
- [docs/federal_devsecops_compliance_report.md](docs/federal_devsecops_compliance_report.md) — Empirical Federal DevSecOps compliance report (8/8 gates PASS).
- [schemas/](schemas/) — JSON Schema Draft 2020-12 definitions (`derivation.v1.schema.json`, `work.v2.schema.json`, `rule.v2.schema.json`, `evidence.v1.schema.json`).
- [cmd/g1-pedigree-core/](cmd/g1-pedigree-core/) — Single static Go binary entrypoint.
- [pkg/](pkg/) — Reusable Go libraries (`pkg/crypto`, `pkg/record`, `pkg/verifier`).
- [internal/](internal/) — Core store (`WALStore`), WORM evidence log, cascade service, RBAC HTTP API, and embedded Console UI (`//go:embed`).
- [g1_pedigree/](g1_pedigree/) — Standalone Python SDK, CLI, and pipeline/store/memory/dataset integrations.
- [examples/](examples/) — One-command live demo (`run_demo.py`) and Docker stack verifier (`verify_docker_stack.py`) covering all 6 Acceptance Tests.
- [tests/](tests/) & [conformance/](conformance/) — Go & Python test suites and consumer conformance tests.
- [deploy/helm/g1-pedigree/](deploy/helm/g1-pedigree/), [k8s/](k8s/), [terraform/](terraform/), & [docker-compose.yml](docker-compose.yml) — Helm chart, Kubernetes manifests, AWS KMS/WORM Terraform foundation, and multi-profile Docker Compose stack (`core`, `stores`, `demo`).

---

## Quickstart

> [!IMPORTANT]
> **`g1-pedigree` (Python package) is the SDK & CLI only.** The full server stack (`g1-pedigree-core`, reverse index, WORM log, Console UI) runs from this repository either as a standalone Go binary or via Docker Compose.

### Option A: Standalone (No Docker Required)

```powershell
# 1. Build and start the single static Go binary (demo profile with deterministic dev tokens)
go build -o g1-pedigree-core.exe ./cmd/g1-pedigree-core
$env:PROFILE="demo"; $env:ENABLE_DEMO_BOOTSTRAP="true"
.\g1-pedigree-core.exe --listen :8090 --data-dir .\data

# 2. Open the embedded Console UI
# http://127.0.0.1:8090/

# 3. Run the Python CLI & Demo
pip install -e .
g1-pedigree --check-mode
g1-pedigree status --url http://127.0.0.1:8090
python -m examples.run_demo
```

### Option B: Docker Compose (Core + Live pgvector + Live Qdrant)

```powershell
# Windows one-click installer (or ./install.sh on Linux/macOS)
.\install.bat

# Or manually with profiles:
docker compose --profile demo up -d --build

# Run all 6 Acceptance Tests live against Docker (including live SIGKILL crash recovery!)
python -m examples.verify_docker_stack
```

### Run All Standalone Verification Suites

```powershell
python scripts/run_all_verifications.py
```

---

## API & RBAC Directory

| Endpoint | Roles | Purpose |
|---|---|---|
| `GET /healthz`, `GET /metrics`, `GET /v1/public-keys`, `GET /` | Public | Health, Prometheus metrics, active/retired keys, Console UI |
| `POST /v1/derivations`, `POST /v1/derivations/{id}/locator`, `POST /v1/sign` | `pipeline`, `operator`, `admin` | Register/sign derivation records & attach store locators |
| `POST /v1/verify`, `GET /v1/records`, `GET /v1/ancestry/{id}`, `GET /v1/descendants/{ref}` | `verifier`, `pipeline`, `auditor`, `operator`, `admin` | Fail-closed verification (`enforce`/`audit`), ancestry tree, reverse-index query |
| `POST /v1/revoke`, `GET /v1/cascades`, `GET /v1/cascades/{id}/deletion-proof` | `operator`, `admin` (`auditor` read) | Atomic cascading revocation & signed deletion proofs |
| `POST /v1/absence/scan`, `GET /v1/absence/report` | `operator`, `admin` (`auditor` read) | Shadow-pipeline absence detection across integrated stores |
| `GET /v1/evidence`, `GET /v1/evidence/export`, `GET /v1/evidence/verify` | `auditor`, `admin` | WORM hash-chain inspection & NDJSON export |
| `GET /v1/sinks`, `POST /v1/sinks`, `POST /v1/keys/rotate` | `admin` | SIEM webhook sinks (write-only secrets) & overlapping key rotation |
| `POST /v2/rules`, `POST /v2/rules/{id}/supersede`, `POST /v2/rules/{id}/{ver}/revoke` | `operator`, `admin` | V2 Standing Rule Registry (named human `issued_by`, immutable versions & signed status transitions) |
| `GET /v2/rules/{id}/{ver}`, `GET /v2/rules/in-force` | `verifier`, `pipeline`, `auditor`, `operator`, `admin` | Resolve rule version + current status; query `in_force(at, scope)` |
| `POST /v2/work/sign`, `POST /v2/work`, `POST /v2/work/verify` | `pipeline`/`verifier`+ | V2 mint-at-work signing, registration, and fail-closed verification (`VERIFIED`, `STALE`, `UNPAPERED`, `AUTHORITY_POSTDATES_WORK`, `RULE_NOT_IN_FORCE_AT_MINT`) |
| `GET /v2/index/artifacts-by-rule/{id}`, `GET /v2/index/papers-for/{fp}`, `GET /v2/papers/{fp}` | `verifier`, `pipeline`, `auditor`, `operator`, `admin` | V2 reverse-index queries & request-time Papers View (HTML fragment + plain text) |

---

## License & Security

Published under **Apache-2.0** as-is, without warranty. Vendor and framework names (LangChain, LlamaIndex, LangGraph, Mem0, pgvector, Qdrant, Weaviate, Milvus, Chroma, Pinecone) are used nominatively ("works with"). See [SECURITY.md](SECURITY.md) for vulnerability disclosure (`security@g1163rt.ai`) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
