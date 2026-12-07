# G1 Pedigree — Empirical Federal DevSecOps Compliance Report

**Project**: G1 Pedigree (`v0.1.0`, Apache-2.0, working name) — G1163RT Security Labs  
**Assessment Date**: 2026-12-04  
**Target Artifact**: `g1-pedigree-pedigree-core:latest` (`FROM scratch`, `CGO_ENABLED=0`, `USER 65532:65532`, one vetted pure-Go dependency: `github.com/cloudflare/circl` for FIPS 204 ML-DSA-65, tracked in the Syft SBOM)  
**Reporting Policy**: **Empirical-Only** — every status below reflects a command actually executed against the repository or running container.

---

## 1. Executed Federal DevSecOps Gate Summary

| Gate / Control Family | Tool & Container Image | Scope Scanned | Empirical Result | Findings |
| :--- | :--- | :--- | :--- | :--- |
| **Secrets Detection** | `zricethezav/gitleaks:latest` | Full repository (`1.72 MB`, `--no-git`, `.gitleaks.toml`) | **PASS** (exit `0`) | `0` secrets leaked |
| **SAST (Static Analysis)** | `returntocorp/semgrep:latest` + `go vet ./...` | Go & Python source (`.semgrep.yml`, 22 source targets) | **PASS** (exit `0`) | `0` blocking findings |
| **IaC Security (Dockerfile & K8s)** | `bridgecrew/checkov:latest` | `Dockerfile`, `k8s/deployment.yaml` | **PASS** (exit `0`) | **Dockerfile**: `43 PASS / 0 FAIL` · **Kubernetes**: `90 PASS / 0 FAIL` |
| **IaC Misconfiguration** | `aquasec/trivy:0.69.3` (`trivy config`) | `Dockerfile`, `k8s/deployment.yaml`, `terraform/aws/main.tf` (`HIGH,CRITICAL`) | **PASS** (exit `0`) | `0` misconfigurations |
| **Container & Binary SCA / CVE** | `aquasec/trivy:0.69.3` (`trivy image`) | `g1-pedigree-pedigree-core:latest` (`usr/local/bin/g1-pedigree-core`) | **PASS** (exit `0`) | `0` HIGH/CRITICAL vulnerabilities |
| **SBOM Generation (EO 14028)** | `anchore/syft:latest` | `g1-pedigree-pedigree-core:latest` | **PASS** (exit `0`) | CycloneDX JSON exported to `reports/sbom.cyclonedx.json` |
| **DAST (Dynamic Web & API Scan)** | `zaproxy/zap-stable:latest` (`zap-baseline.py`) | Live Docker container (`http://host.docker.internal:8090`, 4 URLs) | **PASS** (exit `0`) | `65 PASS / 0 FAIL` · `3` low/informational warnings (`[10049]`, `[10055]`, `[10109]`) |
| **Functional, Security & Crash-Recovery Suite** | `go test -v ./...` + `pytest -v tests/ conformance/` + `examples/verify_docker_stack.py` | All 6 Acceptance Tests (Poison Trace, Auditor Summary, Cascade Revocation, Inheritance, Live Docker `SIGKILL` Crash Recovery, Unpapered Refusal), RBAC `401`/`403`, Write-Only SIEM Secrets, Live Qdrant Gate, Overlapping Key Rotation | **PASS** (exit `0`) | All Go, Python, Conformance & Live Docker Acceptance Tests passed |

---

## 2. Remediations Applied & Re-Verified During This Run

1. **Container Scratch & Non-Root Hardening (`Dockerfile`)**:
   - Hardened `Dockerfile` to `FROM scratch` with `CGO_ENABLED=0`, `USER 65532:65532`, owned `/data` directory, CA certificates bundle, and a self-contained `--healthcheck` flag in `cmd/g1-pedigree-core/main.go`.
   - Upgraded builder stage from `golang:1.24-alpine` to `golang:alpine` (latest Go) after Trivy Image flagged Go 1.24 stdlib CVEs (`CVE-2026-56860`, `CVE-2026-56862`, `CVE-2026-78667`, `CVE-2026-78669`, `CVE-2026-97031`).
   - Re-verified: `trivy image` reports **`0` vulnerabilities** on `usr/local/bin/g1-pedigree-core`; Checkov Dockerfile reports **`43 PASS / 0 FAIL`**.

2. **Kubernetes Pod & Network Hardening (`k8s/deployment.yaml`)**:
   - Added `automountServiceAccountToken: false`, `runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: { drop: [ALL] }`, `seccompProfile: RuntimeDefault`, CPU/memory `requests` & `limits`, `imagePullPolicy: Always`, and `NetworkPolicy` (`g1-pedigree-netpol`).
   - Remediated Checkov `CKV_K8S_35` by mounting `g1-pedigree-tokens` as a read-only secret volume at `/etc/pedigree/secrets` instead of exposing token secrets via environment variables.
   - Re-verified: Checkov Kubernetes reports **`90 PASS / 0 FAIL`**; Trivy Config reports **`0` misconfigurations**.

3. **Terraform S3 WORM Archive Hardening (`terraform/aws/main.tf`)**:
   - Remediated all 5 Trivy HIGH findings (`AWS-0086`, `AWS-0087`, `AWS-0091`, `AWS-0093`, `AWS-0132`) by adding `aws_s3_bucket_public_access_block` (all 4 flags enabled), `aws_s3_bucket_versioning`, and `aws_s3_bucket_server_side_encryption_configuration` bound to `aws_kms_key.pedigree_signer`.
   - Re-verified: Trivy Config reports **`0` misconfigurations**.

4. **HTTP Security Headers & SAST Rule Verification (`internal/api/server.go`, `.semgrep.yml`)**:
   - Added `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy`, `Content-Security-Policy`, and `Cache-Control: no-store` on `/v1/*`.
   - Fixed `.semgrep.yml` Go regex rule syntax (`pattern-regex`) and re-verified `0` findings with exit code `0`.
   - Re-verified: OWASP ZAP DAST baseline passed with **`65 PASS / 0 FAIL`** (3 low/informational warnings: `Storable and Cacheable Content [10049]`, `CSP: script-src unsafe-inline [10055]` for embedded Console UI handlers, and `Modern Web Application [10109]`).

---

## 3. Generated Machine-Readable Artifacts

- [`reports/sbom.cyclonedx.json`](../reports/sbom.cyclonedx.json) — CycloneDX Software Bill of Materials (EO 14028)
- [`reports/zap_report.json`](../reports/zap_report.json) & [`reports/zap_report.html`](../reports/zap_report.html) — OWASP ZAP DAST baseline reports
- [`docs/federal_devsecops_compliance_report.md`](federal_devsecops_compliance_report.md) & [`reports/FEDERAL_DEVSECOPS_COMPLIANCE_REPORT.md`](../reports/FEDERAL_DEVSECOPS_COMPLIANCE_REPORT.md) — This empirical report
