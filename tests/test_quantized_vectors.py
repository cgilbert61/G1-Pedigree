"""Unit & Schema Conformance tests for G1 Pedigree Quantized-Vector Verification."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import jsonschema

from g1_pedigree.crypto import (
    binary_vector_sha256_hex,
    canonical_json,
    compute_sources_root,
    pq_vector_sha256_hex,
    quantize_sq8,
    sha256_hex,
    sq8_vector_sha256_hex,
    uuidv7,
    vector_sha256_hex,
)


def test_quantized_vector_hashes_are_exact_and_sensitive() -> None:
    v1 = [0.125, -0.5, 0.75, 0.25]
    v2 = [0.925, 0.4, -0.15, -0.85]
    assert sq8_vector_sha256_hex(v1, 0.01, -1.0) == sha256_hex(quantize_sq8(v1, 0.01, -1.0))
    assert sq8_vector_sha256_hex(v1, 0.01, -1.0) != sq8_vector_sha256_hex(v2, 0.01, -1.0)
    assert binary_vector_sha256_hex(v1, 0.0) != binary_vector_sha256_hex(v2, 0.0)
    cb = sha256_hex(b"codebook-v1")
    assert pq_vector_sha256_hex([1, 2, 3, 4], cb) != pq_vector_sha256_hex([1, 2, 3, 5], cb)


def test_quantized_v1_schema_conformance() -> None:
    schema = json.loads(Path("schemas/derivation.v1.schema.json").read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc)
    v1 = [0.125, -0.5, 0.75, 0.25]
    sources = [
        {
            "ref_type": "external",
            "ref_id": "doc:s3:corp:arch",
            "content_sha256": sha256_hex(b"arch"),
            "declared_classification": "INTERNAL",
        }
    ]
    payload = {
        "record_id": uuidv7(),
        "record_version": 1,
        "derivative": {
            "artifact_class": "embedding",
            "content_sha256": vector_sha256_hex(v1),
            "batch_mode": "single",
            "locator": {"system": "qdrant", "store": "vecs", "key": "k1"},
            "size_bytes": 20,
            "alternate_representations": [
                {
                    "method": "sq8",
                    "parameters": {"scale": 0.01, "offset": -1.0},
                    "content_sha256": sq8_vector_sha256_hex(v1, 0.01, -1.0),
                }
            ],
            "store_quantization": {
                "store_system": "qdrant",
                "method": "pq_internal",
                "parameters": {"compression": "x16"},
            },
        },
        "sources": sources,
        "sources_root": compute_sources_root(sources),
        "source_count": 1,
        "transform": {
            "class": "quantize",
            "transformer": {
                "service_id": "quant-svc",
                "service_version": "1.0.0",
                "model_id": None,
                "model_version": None,
            },
            "pipeline_run_id": "run-q-schema",
            "parameters_hash": sha256_hex(canonical_json({"method": "sq8"})),
        },
        "authority": {"type": "human", "ref": "job-1", "human_id": "alice@g1163rt.ai"},
        "classification": {"level": "INTERNAL", "handling_terms": [], "provenance_basis": "declared"},
        "validity": {
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expiry_basis": "defaulted",
            "sources_verified_at_issuance": False,
        },
        "signer": {"signer_id": "g1-pedigree-core", "key_id": "ed25519-test"},
    }
    jsonschema.validate(instance=payload, schema=schema)
