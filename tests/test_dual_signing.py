"""Post-quantum dual-signing (Ed25519 + FIPS 204 ML-DSA-65) acceptance tests for g1_pedigree."""

import base64
import hashlib

from dilithium_py.ml_dsa import ML_DSA_65

from g1_pedigree.crypto import (
    ALG_ED25519,
    ALG_ML_DSA_65,
    PAYLOAD_TYPE_DERIVATION_V1,
    SIGNATURE_BASIS_DUAL_INVALID_ED25519,
    SIGNATURE_BASIS_DUAL_INVALID_MLDSA,
    SIGNATURE_BASIS_DUAL_MISSING_MLDSA,
    SIGNATURE_BASIS_DUAL_REQUIRED,
    SIGNATURE_BASIS_DUAL_VERIFIED,
    SIGNATURE_BASIS_SINGLE_VERIFIED,
    SIGNING_PROFILE_DUAL,
    LocalDualSigner,
    LocalEd25519Signer,
    dsse_pae,
    verify_dsse_with_policy,
)


def test_step0_golden_vector_fips204():
    seed = bytes(range(32))
    pk, sk = ML_DSA_65.key_derive(seed)
    assert len(pk) == 1952
    assert len(sk) == 4032
    assert hashlib.sha256(pk).hexdigest() == "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"

    pae = dsse_pae(
        "application/vnd.g1163rt.dual-signing-vector.v1+json",
        b'{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}',
    )
    sig = ML_DSA_65.sign(sk, pae, ctx=b"", deterministic=True)
    assert len(sig) == 3309
    assert hashlib.sha256(sig).hexdigest() == "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
    assert ML_DSA_65.verify(pk, pae, sig, ctx=b"")
    assert not ML_DSA_65.verify(pk, pae, sig, ctx=b"non-empty")


def test_dual_signing_acceptance_python_sdk():
    dual = LocalDualSigner("pipeline-dual")
    legacy = LocalEd25519Signer("pipeline-legacy")

    key_map = {rec["key_id"]: rec for rec in dual.public_key_records()}
    key_map[legacy.key_id] = legacy.public_key_record()

    # 1. Dual-signed artifact verifies at dual-verified
    env_dual = dual.sign_dsse({"record_id": "rec-1"}, PAYLOAD_TYPE_DERIVATION_V1)
    assert len(env_dual["signatures"]) == 2
    assert env_dual["signatures"][0]["alg"] == ALG_ED25519
    assert env_dual["signatures"][1]["alg"] == ALG_ML_DSA_65
    ok, basis = verify_dsse_with_policy(env_dual, key_map, require_dual=True)
    assert ok and basis == SIGNATURE_BASIS_DUAL_VERIFIED

    # 2. Tampering with Ed25519 fails
    t_ed = {**env_dual, "signatures": [dict(s) for s in env_dual["signatures"]]}
    raw_ed = bytearray(base64.b64decode(t_ed["signatures"][0]["sig"]))
    raw_ed[0] ^= 0x01
    t_ed["signatures"][0]["sig"] = base64.b64encode(bytes(raw_ed)).decode("ascii")
    ok, basis = verify_dsse_with_policy(t_ed, key_map, require_dual=False)
    assert not ok and basis == SIGNATURE_BASIS_DUAL_INVALID_ED25519

    # 3. Tampering with ML-DSA-65 fails
    t_pq = {**env_dual, "signatures": [dict(s) for s in env_dual["signatures"]]}
    raw_pq = bytearray(base64.b64decode(t_pq["signatures"][1]["sig"]))
    raw_pq[0] ^= 0x01
    t_pq["signatures"][1]["sig"] = base64.b64encode(bytes(raw_pq)).decode("ascii")
    ok, basis = verify_dsse_with_policy(t_pq, key_map, require_dual=False)
    assert not ok and basis == SIGNATURE_BASIS_DUAL_INVALID_MLDSA

    # 4. Claiming dual without ML-DSA-65 fails closed
    missing_pq = {**env_dual, "signatures": [env_dual["signatures"][0]]}
    ok, basis = verify_dsse_with_policy(missing_pq, key_map, require_dual=False)
    assert not ok and basis == SIGNATURE_BASIS_DUAL_MISSING_MLDSA

    # 5. Legacy single-signed verifies at single-verified
    env_legacy = legacy.sign_dsse({"record_id": "rec-legacy"}, PAYLOAD_TYPE_DERIVATION_V1)
    ok, basis = verify_dsse_with_policy(env_legacy, key_map, require_dual=False)
    assert ok and basis == SIGNATURE_BASIS_SINGLE_VERIFIED

    # 6. With require_dual=True, legacy single-signed is rejected
    ok, basis = verify_dsse_with_policy(env_legacy, key_map, require_dual=True)
    assert not ok and basis == SIGNATURE_BASIS_DUAL_REQUIRED
