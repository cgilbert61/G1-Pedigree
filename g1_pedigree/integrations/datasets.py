"""Phase 3 integrations: Dataset-assembly signing and gateway output signing."""

from __future__ import annotations

from typing import Any, Sequence

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import canonical_json, sha256_hex


def sign_dataset_assembly(
    client: PedigreeClient,
    *,
    dataset_bytes: bytes,
    sources: Sequence[dict[str, Any]],
    authority: dict[str, str],
    service_id: str,
    service_version: str,
    pipeline_run_id: str,
    assembly_params: dict[str, Any],
    locator: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Sign a fine-tune or evaluation dataset over all contributing source records."""
    derivative: dict[str, Any] = {
        "artifact_class": "dataset",
        "content_sha256": sha256_hex(dataset_bytes),
        "batch_mode": "single",
        "size_bytes": len(dataset_bytes),
    }
    if locator:
        derivative["locator"] = locator

    return client.sign(
        derivative=derivative,
        sources=sources,
        transform={
            "class": "dataset_assembly",
            "transformer": {
                "service_id": service_id,
                "service_version": service_version,
                "model_id": None,
                "model_version": None,
            },
            "pipeline_run_id": pipeline_run_id,
            "parameters_hash": sha256_hex(canonical_json(assembly_params)),
        },
        authority=authority,
    )


def sign_gateway_output(
    client: PedigreeClient,
    *,
    output_bytes: bytes,
    sources: Sequence[dict[str, Any]],
    combine_grant_id: str,
    human_id: str,
    model_id: str,
    model_version: str,
    service_id: str = "agent-gateway",
    service_version: str = "1.0.0",
    pipeline_run_id: str = "gw-run",
    locator: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Sign an agent write into a system of record, inheriting the COMBINE execution_grant reference."""
    derivative: dict[str, Any] = {
        "artifact_class": "output",
        "content_sha256": sha256_hex(output_bytes),
        "batch_mode": "single",
        "size_bytes": len(output_bytes),
    }
    if locator:
        derivative["locator"] = locator

    return client.sign(
        derivative=derivative,
        sources=sources,
        transform={
            "class": "generate",
            "transformer": {
                "service_id": service_id,
                "service_version": service_version,
                "model_id": model_id,
                "model_version": model_version,
            },
            "pipeline_run_id": pipeline_run_id,
            "parameters_hash": sha256_hex(canonical_json({"grant": combine_grant_id})),
        },
        authority={
            "type": "execution_grant",
            "ref": combine_grant_id,
            "human_id": human_id,
        },
    )
