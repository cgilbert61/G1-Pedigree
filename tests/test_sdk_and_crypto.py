"""Unit tests for G1 Pedigree Python SDK, cryptography, and CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

from g1_pedigree.cli import build_parser, main as cli_main
from g1_pedigree.crypto import (
    LocalEd25519Signer,
    canonical_json,
    compute_sources_root,
    merkle_inclusion_proof,
    merkle_root,
    sha256_hex,
    uuidv7,
    vector_sha256_hex,
    verify_merkle_proof,
)


def test_uuidv7_format() -> None:
    val = uuidv7()
    assert re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", val)


def test_canonical_json_key_ordering() -> None:
    a = canonical_json({"b": 2, "a": 1, "nested": {"z": True, "m": "hi"}})
    b = canonical_json({"nested": {"m": "hi", "z": True}, "a": 1, "b": 2})
    assert a == b
    assert a == b'{"a":1,"b":2,"nested":{"m":"hi","z":true}}'


def test_merkle_tree_and_proofs() -> None:
    leaves = [f"chunk-{i}".encode() for i in range(5)]
    root = merkle_root(leaves)
    for i, leaf in enumerate(leaves):
        proof = merkle_inclusion_proof(leaves, i)
        assert verify_merkle_proof(leaf, proof, root)
        assert not verify_merkle_proof(b"tampered", proof, root)


def test_vector_sha256_determinism() -> None:
    h1 = vector_sha256_hex([0.25, -0.5, 1.0])
    h2 = vector_sha256_hex([0.25, -0.5, 1.0])
    h3 = vector_sha256_hex([0.25, -0.5, 1.0001])
    assert h1 == h2
    assert h1 != h3


def test_local_dsse_sign_and_verify() -> None:
    signer = LocalEd25519Signer("unit-test-pipeline")
    payload = {"record_id": uuidv7(), "record_version": 1}
    env = signer.sign_dsse(payload)
    assert LocalEd25519Signer.verify_dsse(env, signer.public_key_b64)
    # Tamper payload
    env["payload"] = "e30="
    assert not LocalEd25519Signer.verify_dsse(env, signer.public_key_b64)


def test_cli_flag_order_and_check_mode(capsys) -> None:
    parser = build_parser()
    # --url and --api-key before subcommand
    args1 = parser.parse_args(["--url", "http://example:8090", "--api-key", "k1", "status"])
    assert args1.url == "http://example:8090"
    assert args1.api_key == "k1"
    # --url and --api-key after subcommand
    args2 = parser.parse_args(["status", "--url", "http://example:8090", "--api-key", "k2"])
    assert args2.url == "http://example:8090"
    assert args2.api_key == "k2"

    rc = cli_main(["--check-mode"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["check_mode"] is True


def test_derivation_schema_file_valid_json() -> None:
    schema_path = Path("schemas/derivation.v1.schema.json")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    sources = [{"ref_type": "external", "ref_id": "s3://b/k", "content_sha256": sha256_hex(b"hi"), "declared_classification": "INTERNAL"}]
    assert len(compute_sources_root(sources)) == 64
