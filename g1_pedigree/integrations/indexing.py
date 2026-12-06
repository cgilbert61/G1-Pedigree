"""Indexing pipeline wrappers (LangChain / LlamaIndex compatible) with batch-default Merkle signing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Sequence

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import (
    canonical_json,
    merkle_inclusion_proof,
    merkle_root,
    sha256_hex,
    vector_sha256_hex,
)


@dataclass
class BatchDerivationResult:
    record: dict[str, Any]
    record_id: str
    items_root: str
    item_hashes: list[str]

    def proof_for_index(self, index: int) -> list[dict[str, str]]:
        leaves = [h.encode("ascii") for h in self.item_hashes]
        return merkle_inclusion_proof(leaves, index)


class IndexingPipelineSigner:
    """Wraps document splitting (LangChain/LlamaIndex) and embedding with Pedigree derivation signing."""

    def __init__(
        self,
        client: PedigreeClient,
        *,
        service_id: str = "indexing-pipeline",
        service_version: str = "1.0.0",
        authority: dict[str, str],
        pipeline_run_id: str,
    ):
        self.client = client
        self.service_id = service_id
        self.service_version = service_version
        self.authority = authority
        self.pipeline_run_id = pipeline_run_id

    def sign_chunk_batch(
        self,
        *,
        chunks: Sequence[str],
        sources: Sequence[dict[str, Any]],
        splitter_params: dict[str, Any],
        locator: dict[str, str] | None = None,
    ) -> BatchDerivationResult:
        """Issue one batch derivation record over a chunk batch (batch-default per spec)."""
        item_hashes = [sha256_hex(c) for c in chunks]
        leaves = [h.encode("ascii") for h in item_hashes]
        items_root = merkle_root(leaves)
        size_bytes = sum(len(c.encode("utf-8")) for c in chunks)

        derivative: dict[str, Any] = {
            "artifact_class": "chunk",
            "content_sha256": items_root,
            "batch_mode": "batch",
            "items_root": items_root,
            "item_count": len(chunks),
            "size_bytes": size_bytes,
        }
        if locator:
            derivative["locator"] = locator

        rec = self.client.sign(
            derivative=derivative,
            sources=sources,
            transform={
                "class": "chunk",
                "transformer": {
                    "service_id": self.service_id,
                    "service_version": self.service_version,
                    "model_id": None,
                    "model_version": None,
                },
                "pipeline_run_id": self.pipeline_run_id,
                "parameters_hash": sha256_hex(canonical_json(splitter_params)),
            },
            authority=self.authority,
        )
        return BatchDerivationResult(
            record=rec,
            record_id=rec["payload"]["record_id"],
            items_root=items_root,
            item_hashes=item_hashes,
        )

    def sign_embedding(
        self,
        *,
        vector: Sequence[float],
        source_record_id: str,
        source_content_sha256: str,
        model_id: str,
        model_version: str,
        embed_params: dict[str, Any],
        locator: dict[str, str] | None = None,
        alternate_representations: Sequence[dict[str, Any]] | None = None,
        store_quantization: dict[str, Any] | None = None,
        extra_sources: Sequence[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Issue a signed derivation record for an embedding vector bound to its model identity."""
        vec_hash = vector_sha256_hex(vector)
        derivative: dict[str, Any] = {
            "artifact_class": "embedding",
            "content_sha256": vec_hash,
            "batch_mode": "single",
            "size_bytes": 4 + 4 * len(vector),
        }
        if locator:
            derivative["locator"] = locator
        if alternate_representations:
            derivative["alternate_representations"] = list(alternate_representations)
        if store_quantization:
            derivative["store_quantization"] = dict(store_quantization)

        sources: list[dict[str, Any]] = [
            {
                "ref_type": "derivation_record",
                "ref_id": source_record_id,
                "content_sha256": source_content_sha256,
            }
        ]
        if extra_sources:
            sources.extend(extra_sources)

        return self.client.sign(
            derivative=derivative,
            sources=sources,
            transform={
                "class": "embed",
                "transformer": {
                    "service_id": self.service_id,
                    "service_version": self.service_version,
                    "model_id": model_id,
                    "model_version": model_version,
                },
                "pipeline_run_id": self.pipeline_run_id,
                "parameters_hash": sha256_hex(canonical_json(embed_params)),
            },
            authority=self.authority,
        )

    def sign_quantized_embedding(
        self,
        *,
        quantized_bytes: bytes,
        embedding_record_id: str,
        embedding_content_sha256: str,
        method: str,
        quant_params: dict[str, Any],
        locator: dict[str, str] | None = None,
        extra_sources: Sequence[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Task 1: Mint a mechanical `quantize` derivation record over exact quantized bytes."""
        q_hash = sha256_hex(quantized_bytes)
        derivative: dict[str, Any] = {
            "artifact_class": "embedding",
            "content_sha256": q_hash,
            "batch_mode": "single",
            "size_bytes": len(quantized_bytes),
        }
        if locator:
            derivative["locator"] = locator

        sources: list[dict[str, Any]] = [
            {
                "ref_type": "derivation_record",
                "ref_id": embedding_record_id,
                "content_sha256": embedding_content_sha256,
            }
        ]
        if extra_sources:
            sources.extend(extra_sources)

        params_obj = {"method": method, "parameters": quant_params}
        return self.client.sign(
            derivative=derivative,
            sources=sources,
            transform={
                "class": "quantize",
                "transformer": {
                    "service_id": self.service_id,
                    "service_version": self.service_version,
                    "model_id": None,
                    "model_version": None,
                },
                "pipeline_run_id": self.pipeline_run_id,
                "parameters_hash": sha256_hex(canonical_json(params_obj)),
            },
            authority=self.authority,
        )

    def wrap_langchain_splitter(
        self,
        splitter_fn: Callable[[str], list[str]],
        *,
        text: str,
        sources: Sequence[dict[str, Any]],
        splitter_params: dict[str, Any],
        locator: dict[str, str] | None = None,
    ) -> tuple[list[str], BatchDerivationResult]:
        chunks = splitter_fn(text)
        res = self.sign_chunk_batch(
            chunks=chunks,
            sources=sources,
            splitter_params=splitter_params,
            locator=locator,
        )
        return chunks, res
