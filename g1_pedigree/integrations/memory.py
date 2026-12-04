"""Agent memory write-path signers and read-path verification gates (LangGraph / Mem0 style)."""

from __future__ import annotations

from typing import Any, Sequence

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import canonical_json, sha256_hex
from g1_pedigree.verifier import PedigreeVerifier


class PedigreeMemoryStore:
    """
    Wraps an agent memory backend (LangGraph BaseStore / Mem0-style KV store):
    - On write: issues a signed `memory_entry` derivation record.
    - On read: verifies the entry's full chain fail-closed BEFORE returning it to agent context.
    Note: memory content is NEVER mutated on revocation; verification fails at read time.
    """

    def __init__(
        self,
        *,
        client: PedigreeClient,
        verifier: PedigreeVerifier,
        namespace: str = "agent_memory",
        system: str = "langgraph",
        service_id: str = "agent-memory-svc",
        service_version: str = "1.0.0",
    ):
        self.client = client
        self.verifier = verifier
        self.namespace = namespace
        self.system = system
        self.service_id = service_id
        self.service_version = service_version
        self._backend: dict[str, dict[str, Any]] = {}

    def put_memory(
        self,
        *,
        key: str,
        content: str,
        sources: Sequence[dict[str, Any]],
        authority: dict[str, str],
        model_id: str,
        model_version: str,
        pipeline_run_id: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        content_hash = sha256_hex(content)
        locator = {"system": self.system, "store": self.namespace, "key": key}
        rec = self.client.sign(
            derivative={
                "artifact_class": "memory_entry",
                "content_sha256": content_hash,
                "batch_mode": "single",
                "locator": locator,
                "size_bytes": len(content.encode("utf-8")),
            },
            sources=sources,
            transform={
                "class": "memory_write",
                "transformer": {
                    "service_id": self.service_id,
                    "service_version": self.service_version,
                    "model_id": model_id,
                    "model_version": model_version,
                },
                "pipeline_run_id": pipeline_run_id,
                "parameters_hash": sha256_hex(canonical_json(params or {"namespace": self.namespace})),
            },
            authority=authority,
        )
        record_id = rec["payload"]["record_id"]
        # Verify admission before committing to memory store
        self.verifier.verify_admission(record_id=record_id, locator=locator, content_sha256=content_hash)
        self._backend[key] = {
            "key": key,
            "content": content,
            "content_sha256": content_hash,
            "record_id": record_id,
        }
        return rec

    def get_memory_verified(self, key: str) -> dict[str, Any] | None:
        """Read-path poisoning control: verify derivation chain before memory enters agent context."""
        entry = self._backend.get(key)
        if not entry:
            return None
        verdict = self.verifier.verify_use(
            record_id=entry["record_id"],
            content_sha256=entry["content_sha256"],
        )
        return {"entry": entry, "verdict": verdict}

    def raw_entry(self, key: str) -> dict[str, Any] | None:
        """Return raw stored memory entry (to prove content was never edited after revocation)."""
        return self._backend.get(key)
