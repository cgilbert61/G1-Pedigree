"""Cross-language cryptographic primitives matching Go core (DSSE Ed25519, JCS, RFC 6962 Merkle, UUIDv7)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from dilithium_py.ml_dsa import ML_DSA_65

PAYLOAD_TYPE_DERIVATION_V1 = "application/vnd.g1.derivation.v1+json"
ALG_ED25519 = "Ed25519"
ALG_ML_DSA_65 = "ML-DSA-65"
SIGNING_PROFILE_DUAL = "dual:ed25519+ml-dsa-65"

SIGNATURE_BASIS_DUAL_VERIFIED = "dual-verified"
SIGNATURE_BASIS_SINGLE_VERIFIED = "single-verified"
SIGNATURE_BASIS_DUAL_REQUIRED = "dual-required"
SIGNATURE_BASIS_DUAL_MISSING_MLDSA = "dual-missing-mldsa"
SIGNATURE_BASIS_DUAL_MISSING_ED25519 = "dual-missing-ed25519"
SIGNATURE_BASIS_DUAL_INVALID_MLDSA = "dual-invalid-mldsa"
SIGNATURE_BASIS_DUAL_INVALID_ED25519 = "dual-invalid-ed25519"
SIGNATURE_BASIS_SINGLE_INVALID = "single-invalid"
SIGNATURE_BASIS_UNSUPPORTED_PROFILE = "unsupported-signing-profile"


def uuidv7() -> str:
    """Generate a time-ordered RFC 9562 UUIDv7 string."""
    ms = int(time.time() * 1000)
    rand_bytes = bytearray(os.urandom(10))
    b = bytearray(16)
    b[0:6] = ms.to_bytes(6, "big")
    b[6:16] = rand_bytes
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def vector_sha256_hex(vec: Sequence[float]) -> str:
    """Canonical embedding digest: uint32_le(dim) || float32_le(v[0]) || ..."""
    n = len(vec)
    buf = struct.pack(f"<I{n}f", n, *(float(x) for x in vec))
    return sha256_hex(buf)


def quantize_sq8(vec: Sequence[float], scale: float, offset: float = 0.0) -> bytes:
    """Deterministic SQ8 canonical bytes matching Go core:
    uint32_le(dim) || float32_le(scale) || float32_le(offset) || uint8[dim]
    """
    if scale <= 0:
        raise ValueError("sq8 scale must be > 0")
    n = len(vec)
    # Match Go's float32 subtraction + math.Round (half away from zero)
    f32_scale = struct.unpack("<f", struct.pack("<f", float(scale)))[0]
    f32_offset = struct.unpack("<f", struct.pack("<f", float(offset)))[0]
    header = struct.pack("<Iff", n, f32_scale, f32_offset)
    qbytes = bytearray(n)
    for i, x in enumerate(vec):
        fx = struct.unpack("<f", struct.pack("<f", float(x)))[0]
        val = (fx - f32_offset) / f32_scale
        # Round half away from zero to match Go math.Round
        q = int(val + 0.5) if val >= 0 else int(val - 0.5)
        if q < 0:
            q = 0
        elif q > 255:
            q = 255
        qbytes[i] = q
    return header + bytes(qbytes)


def sq8_vector_sha256_hex(vec: Sequence[float], scale: float, offset: float = 0.0) -> str:
    return sha256_hex(quantize_sq8(vec, scale, offset))


def quantize_binary(vec: Sequence[float], threshold: float = 0.0) -> bytes:
    """Deterministic binary quantized bytes matching Go core:
    uint32_le(dim) || float32_le(threshold) || packed_bits (LSB-first per byte)
    """
    n = len(vec)
    f32_thresh = struct.unpack("<f", struct.pack("<f", float(threshold)))[0]
    num_bytes = (n + 7) // 8
    packed = bytearray(num_bytes)
    for i, x in enumerate(vec):
        fx = struct.unpack("<f", struct.pack("<f", float(x)))[0]
        if fx >= f32_thresh:
            packed[i // 8] |= 1 << (i % 8)
    return struct.pack("<If", n, f32_thresh) + bytes(packed)


def binary_vector_sha256_hex(vec: Sequence[float], threshold: float = 0.0) -> str:
    return sha256_hex(quantize_binary(vec, threshold))


def pq_vector_sha256_hex(codes: Sequence[int], codebook_sha256: str) -> str:
    """Canonical PQ digest matching Go core: uint32_le(subvectors) || codebook_sha256_bytes || uint8[subvectors]."""
    cb_bytes = bytes.fromhex(codebook_sha256)
    if len(cb_bytes) != 32:
        raise ValueError("codebook_sha256 must be 64 hex chars")
    buf = struct.pack("<I", len(codes)) + cb_bytes + bytes(int(c) & 0xFF for c in codes)
    return sha256_hex(buf)


def canonical_json(obj: Any) -> bytes:
    """RFC 8785-style deterministic compact JSON matching Go core."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _merkle_leaf(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def _merkle_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_pow2_lt(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _mth(leaves: Sequence[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return _merkle_leaf(leaves[0])
    k = _largest_pow2_lt(n)
    return _merkle_node(_mth(leaves[:k]), _mth(leaves[k:]))


def merkle_root(leaves: Sequence[bytes]) -> str:
    """RFC 6962 domain-separated SHA-256 Merkle root hex string."""
    return _mth(leaves).hex()


def merkle_inclusion_proof(leaves: Sequence[bytes], index: int) -> list[dict[str, str]]:
    """Build an RFC 6962 Merkle inclusion proof for leaves[index]."""
    n = len(leaves)
    if index < 0 or index >= n:
        raise IndexError(f"merkle index {index} out of range [0, {n})")

    def _build(sub: Sequence[bytes], idx: int) -> list[dict[str, str]]:
        m = len(sub)
        if m <= 1:
            return []
        k = _largest_pow2_lt(m)
        if idx < k:
            steps = _build(sub[:k], idx)
            steps.append({"position": "right", "hash": _mth(sub[k:]).hex()})
            return steps
        steps = _build(sub[k:], idx - k)
        steps.append({"position": "left", "hash": _mth(sub[:k]).hex()})
        return steps

    return _build(leaves, index)


def verify_merkle_proof(leaf: bytes, proof: Sequence[dict[str, str]], expected_root: str) -> bool:
    cur = _merkle_leaf(leaf)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["position"] == "left":
            cur = _merkle_node(sib, cur)
        elif step["position"] == "right":
            cur = _merkle_node(cur, sib)
        else:
            return False
    return cur.hex() == expected_root


def compute_sources_root(sources: Sequence[dict[str, Any]]) -> str:
    leaves = [canonical_json(s) for s in sources]
    return merkle_root(leaves)


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    header = f"DSSEv1 {len(payload_type)} {payload_type} {len(payload_bytes)} ".encode("ascii")
    return header + payload_bytes


class LocalEd25519Signer:
    """Pipeline-local Ed25519 DSSE signer (no core secret sharing required)."""

    def __init__(self, signer_id: str, private_key: Ed25519PrivateKey | None = None):
        self.signer_id = signer_id
        self._priv = private_key or Ed25519PrivateKey.generate()
        self._pub_raw = self._priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = f"ed25519-{sha256_hex(self._pub_raw)[:12]}"

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._pub_raw).decode("ascii")

    def public_key_record(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "signer_id": self.signer_id,
            "algorithm": "Ed25519",
            "public_key": self.public_key_b64,
            "status": "active",
        }

    def sign_dsse(self, payload: dict[str, Any], payload_type: str = PAYLOAD_TYPE_DERIVATION_V1) -> dict[str, Any]:
        payload_bytes = canonical_json(payload)
        pae = dsse_pae(payload_type, payload_bytes)
        sig = self._priv.sign(pae)
        return {
            "payloadType": payload_type,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [
                {
                    "keyid": self.key_id,
                    "sig": base64.b64encode(sig).decode("ascii"),
                }
            ],
        }

    @staticmethod
    def verify_dsse(envelope: dict[str, Any], public_key_b64: str) -> bool:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        payload_bytes = base64.b64decode(envelope["payload"])
        pae = dsse_pae(envelope["payloadType"], payload_bytes)
        for s in envelope.get("signatures", []):
            try:
                pub.verify(base64.b64decode(s["sig"]), pae)
                return True
            except Exception:
                continue
        return False

    def export_private_bytes(self) -> bytes:
        return self._priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


class LocalDualSigner:
    """Pipeline-local dual signer: Ed25519 + final FIPS 204 ML-DSA-65 (ctx = b'')."""

    def __init__(
        self,
        signer_id: str,
        ed25519_private_key: Ed25519PrivateKey | None = None,
        mldsa65_seed: bytes | None = None,
    ):
        self.signer_id = signer_id
        self._ed_priv = ed25519_private_key or Ed25519PrivateKey.generate()
        self._ed_pub_raw = self._ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = f"ed25519-{sha256_hex(self._ed_pub_raw)[:12]}"

        if mldsa65_seed is not None:
            self._pq_pub_raw, self._pq_priv_raw = ML_DSA_65.key_derive(mldsa65_seed)
        else:
            self._pq_pub_raw, self._pq_priv_raw = ML_DSA_65.keygen()
        self.mldsa_key_id = f"mldsa65-{sha256_hex(self._pq_pub_raw)[:12]}"

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._ed_pub_raw).decode("ascii")

    @property
    def mldsa_public_key_b64(self) -> str:
        return base64.b64encode(self._pq_pub_raw).decode("ascii")

    def public_key_records(self) -> list[dict[str, Any]]:
        return [
            {
                "key_id": self.key_id,
                "signer_id": self.signer_id,
                "algorithm": ALG_ED25519,
                "public_key": self.public_key_b64,
                "status": "active",
            },
            {
                "key_id": self.mldsa_key_id,
                "signer_id": self.signer_id,
                "algorithm": ALG_ML_DSA_65,
                "public_key": self.mldsa_public_key_b64,
                "status": "active",
            },
        ]

    def sign_dsse(
        self,
        payload: dict[str, Any],
        payload_type: str = PAYLOAD_TYPE_DERIVATION_V1,
        *,
        deterministic_mldsa: bool = False,
    ) -> dict[str, Any]:
        stamped = dict(payload)
        stamped["signing_profile"] = SIGNING_PROFILE_DUAL
        payload_bytes = canonical_json(stamped)
        pae = dsse_pae(payload_type, payload_bytes)
        ed_sig = self._ed_priv.sign(pae)
        pq_sig = ML_DSA_65.sign(self._pq_priv_raw, pae, ctx=b"", deterministic=deterministic_mldsa)
        return {
            "payloadType": payload_type,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [
                {
                    "keyid": self.key_id,
                    "alg": ALG_ED25519,
                    "sig": base64.b64encode(ed_sig).decode("ascii"),
                },
                {
                    "keyid": self.mldsa_key_id,
                    "alg": ALG_ML_DSA_65,
                    "sig": base64.b64encode(pq_sig).decode("ascii"),
                },
            ],
        }


def verify_dsse_with_policy(
    envelope: dict[str, Any],
    public_keys: dict[str, dict[str, Any]],
    *,
    require_dual: bool = False,
) -> tuple[bool, str]:
    """Verify a DSSE envelope against a key map {key_id: {algorithm, public_key}}.

    Returns (valid, signature_basis).
    """
    sigs = envelope.get("signatures") or []
    if not sigs:
        return False, SIGNATURE_BASIS_SINGLE_INVALID
    try:
        payload_bytes = base64.b64decode(envelope["payload"])
        payload_obj = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, SIGNATURE_BASIS_SINGLE_INVALID

    profile = payload_obj.get("signing_profile", "") if isinstance(payload_obj, dict) else ""
    pae = dsse_pae(envelope["payloadType"], payload_bytes)

    def _alg_of(sig_entry: dict[str, Any]) -> str:
        if sig_entry.get("alg"):
            return str(sig_entry["alg"])
        rec = public_keys.get(sig_entry.get("keyid", ""))
        if rec and rec.get("algorithm"):
            return str(rec["algorithm"])
        return ALG_ED25519

    def _verify_one(sig_entry: dict[str, Any], expected_alg: str) -> bool:
        rec = public_keys.get(sig_entry.get("keyid", ""))
        if not rec:
            return False
        rec_alg = rec.get("algorithm") or ALG_ED25519
        if rec_alg != expected_alg:
            return False
        try:
            pub_raw = base64.b64decode(rec["public_key"])
            sig_raw = base64.b64decode(sig_entry["sig"])
        except Exception:
            return False
        if expected_alg == ALG_ED25519:
            try:
                Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, pae)
                return True
            except Exception:
                return False
        if expected_alg == ALG_ML_DSA_65:
            try:
                return bool(ML_DSA_65.verify(pub_raw, pae, sig_raw, ctx=b""))
            except Exception:
                return False
        return False

    if not profile:
        ed_ok = any(_verify_one(s, ALG_ED25519) for s in sigs if _alg_of(s) == ALG_ED25519)
        if not ed_ok:
            return False, SIGNATURE_BASIS_SINGLE_INVALID
        if require_dual:
            return False, SIGNATURE_BASIS_DUAL_REQUIRED
        return True, SIGNATURE_BASIS_SINGLE_VERIFIED

    if profile == SIGNING_PROFILE_DUAL:
        ed_sigs = [s for s in sigs if _alg_of(s) == ALG_ED25519]
        pq_sigs = [s for s in sigs if _alg_of(s) == ALG_ML_DSA_65]
        if not ed_sigs:
            return False, SIGNATURE_BASIS_DUAL_MISSING_ED25519
        if not pq_sigs:
            return False, SIGNATURE_BASIS_DUAL_MISSING_MLDSA
        if not any(_verify_one(s, ALG_ED25519) for s in ed_sigs):
            return False, SIGNATURE_BASIS_DUAL_INVALID_ED25519
        if not any(_verify_one(s, ALG_ML_DSA_65) for s in pq_sigs):
            return False, SIGNATURE_BASIS_DUAL_INVALID_MLDSA
        return True, SIGNATURE_BASIS_DUAL_VERIFIED

    return False, SIGNATURE_BASIS_UNSUPPORTED_PROFILE
