"""Consumer Conformance Test Suite for G1 Pedigree v1 Derivation Records."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import jsonschema

from g1_pedigree.crypto import (
    LocalEd25519Signer,
    canonical_json,
    compute_sources_root,
    sha256_hex,
    uuidv7,
)


def test_derivation_payload_conforms_to_v1_schema() -> None:
    schema = json.loads(Path("schemas/derivation.v1.schema.json").read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc)
    sources = [
        {
            "ref_type": "docket_record",
            "ref_id": "docket-001",
            "content_sha256": sha256_hex(b"source-doc"),
        }
    ]
    signer = LocalEd25519Signer("conformance-pipeline")
    payload = {
        "record_id": uuidv7(),
        "record_version": 1,
        "derivative": {
            "artifact_class": "summary",
            "content_sha256": sha256_hex(b"summary-bytes"),
            "batch_mode": "single",
            "locator": {"system": "pgvector", "store": "summaries", "key": "sum-1"},
            "size_bytes": 13,
        },
        "sources": sources,
        "sources_root": compute_sources_root(sources),
        "source_count": 1,
        "transform": {
            "class": "summarize",
            "transformer": {
                "service_id": "summarizer",
                "service_version": "1.0.0",
                "model_id": "gemini-2.5-pro",
                "model_version": "2026-05",
            },
            "pipeline_run_id": "run-conf-1",
            "parameters_hash": sha256_hex(canonical_json({"temp": 0})),
        },
        "authority": {
            "type": "delegation",
            "ref": "hb-deleg-1",
            "human_id": "auditor@g1163rt.ai",
        },
        "classification": {
            "level": "CONFIDENTIAL",
            "handling_terms": ["NO_TRAINING"],
            "provenance_basis": "examined",
        },
        "validity": {
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expiry_basis": "inherited",
            "sources_verified_at_issuance": True,
        },
        "signer": {
            "signer_id": signer.signer_id,
            "key_id": signer.key_id,
        },
    }
    jsonschema.validate(instance=payload, schema=schema)
    env = signer.sign_dsse(payload)
    assert LocalEd25519Signer.verify_dsse(env, signer.public_key_b64)


def test_v2_rule_and_governed_work_conform_to_schemas() -> None:
    rule_schema = json.loads(Path("schemas/rule.v2.schema.json").read_text(encoding="utf-8"))
    work_schema = json.loads(Path("schemas/work.v2.schema.json").read_text(encoding="utf-8"))

    now = dt.datetime.now(dt.timezone.utc)
    rule_stmt = "Vendor prices out of the body; links in the sources."
    rule_hash = sha256_hex(rule_stmt)
    rule_payload = {
        "rule_id": "R-001",
        "version": 1,
        "statement": rule_stmt,
        "issued_by": {"principal_id": "chuck@g1163rt.ai", "display_name": "Chuck Gilbert"},
        "issued_at": (now - dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": ["article"],
        "status": "active",
        "classification": "INTERNAL",
        "handling_terms": [],
    }
    jsonschema.validate(instance=rule_payload, schema=rule_schema)

    from g1_pedigree.crypto import merkle_root

    work_sources = [{"source_id": "R-001", "source_hash": rule_hash, "kind": "rule"}]
    work_payload = {
        "record_id": uuidv7(),
        "profile": "governed-work",
        "artifact": {
            "fingerprint": sha256_hex(b"rebuilt-article"),
            "media_type": "text/markdown",
            "locator": "articles/2026-12-06/article.md",
        },
        "sources": work_sources,
        "source_root": merkle_root([rule_hash.encode("ascii")]),
        "operation": {"class": "edit", "summary": "Rebuilt article under standing rule R-001"},
        "worker": {"worker_id": "agent-1", "worker_kind": "agent", "display_name": "Editorial Agent"},
        "authority_refs": [
            {
                "rule_id": "R-001",
                "rule_version": 1,
                "rule_hash": rule_hash,
                "instruction_ref": {
                    "issuer_id": "chuck@g1163rt.ai",
                    "issued_at": rule_payload["issued_at"],
                    "registry_locator": "rules/R-001/v1",
                },
            }
        ],
        "effects": [
            {"rule_id": "R-001", "effect": "removed", "detail": "Removed vendor pricing table from section 3"}
        ],
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expiry": (now + dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "classification": {"level": "INTERNAL", "handling_terms": [], "provenance_basis": "examined"},
    }
    jsonschema.validate(instance=work_payload, schema=work_schema)

