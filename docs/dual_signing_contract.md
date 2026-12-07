# G1-Pedigree Post-Quantum Dual-Signing Contract

G1-Pedigree implements **dual-signed: Ed25519 + ML-DSA-65 (FIPS 204)** post-quantum signatures from the first record across all long-lived signed artifacts:
- V1 derivation records (`application/vnd.g1.derivation.v1+json`)
- Docket classification records (`application/vnd.g1.docket.v1+json`)
- V2 standing rule records & transitions (`application/vnd.g1.rule.v2+json`, `application/vnd.g1.rule-status.v2+json`)
- V2 governed-work records (`application/vnd.g1.work.v2+json`)
- Cascading revocation deletion proofs (`application/vnd.g1.deletion-proof.v1+json`)
- Hash-chained WORM evidence log entries (`evidence.worm.ndjson`)

## Wire-Format Profile
- **`signing_profile` inside signed payload:** `"dual:ed25519+ml-dsa-65"`. Absent = legacy single-signed Ed25519 record. Present = verifier requires both Ed25519 and ML-DSA-65 valid; missing or tampered ML-DSA-65 fails closed.
- **DSSE `signatures[].alg`:** `"Ed25519"` (64 B) and `"ML-DSA-65"` (3,309 B, final NIST FIPS 204, `ctx = ""`).
- **`signature_basis` verdict field:** `"dual-verified"`, `"single-verified"`, or machine-readable failure code (`dual-required`, `dual-missing-mldsa`, `dual-missing-ed25519`, `dual-invalid-mldsa`, `dual-invalid-ed25519`, `single-invalid`, `unsupported-signing-profile`). Strictly independent of `verification_basis` (`exact-vector` / `alternate-representation` / `chain-anchored`).
- **Policy:** `require_dual` (request field, `--require-dual`, or `PEDIGREE_REQUIRE_DUAL=true`) rejects legacy single-signed artifacts.
- **Libraries:** Go core uses one vetted pure-Go dependency (`github.com/cloudflare/circl/sign/mldsa/mldsa65`, `CGO_ENABLED=0`, `FROM scratch` preserved, tracked in the Syft SBOM). Python SDK uses pure-Python `dilithium-py` (`ML_DSA_65`, `ctx=b""`).
- **Golden Test Vector (FIPS 204, `ctx=""`):** 32-byte seed `000102...1f` -> `pk_sha256 = d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9`, `det_sig_sha256 = 8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7`.
