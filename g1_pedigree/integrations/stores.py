"""Vector store admission & read-time verification wrappers (pgvector, Qdrant, and managed clients)."""

from __future__ import annotations

from typing import Any, Callable, Sequence

import httpx

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import sq8_vector_sha256_hex, vector_sha256_hex
from g1_pedigree.verifier import PedigreeVerifier


class QdrantPedigreeWrapper:
    """Admission-gated & read-verified Qdrant client wrapper (talks directly to Qdrant REST API)."""

    def __init__(
        self,
        qdrant_url: str,
        collection: str,
        verifier: PedigreeVerifier,
        client: PedigreeClient | None = None,
        quantization_mode: str = "exact",
        sq8_scale: float = 0.01,
        sq8_offset: float = 0.0,
    ):
        self.qdrant_url = qdrant_url.rstrip("/")
        self.collection = collection
        self.verifier = verifier
        self.pedigree_client = client or verifier.client
        self.quantization_mode = quantization_mode  # "exact", "sq8_alternate", or "chain_anchored"
        self.sq8_scale = sq8_scale
        self.sq8_offset = sq8_offset
        self._http = httpx.Client(base_url=self.qdrant_url, timeout=10.0, trust_env=False)

    def close(self) -> None:
        self._http.close()

    def ensure_collection(self, vector_size: int = 4, distance: str = "Euclid") -> None:
        resp = self._http.get(f"/collections/{self.collection}")
        if resp.status_code == 200:
            return
        r = self._http.put(
            f"/collections/{self.collection}",
            json={"vectors": {"size": vector_size, "distance": distance}},
        )
        r.raise_for_status()

    def upsert_point(
        self,
        *,
        point_id: str | int,
        vector: Sequence[float],
        payload: dict[str, Any],
        record_id: str,
    ) -> dict[str, Any]:
        """Gate admission: verify derivation record (fail-closed) BEFORE writing to Qdrant."""
        vec_hash = vector_sha256_hex(vector)
        locator = {"system": "qdrant", "store": self.collection, "key": str(point_id)}
        verdict = self.verifier.verify_admission(
            record_id=record_id,
            locator=locator,
            content_sha256=vec_hash,
            require_locator=True,
        )
        stored_payload = dict(payload)
        stored_payload["pedigree_record_id"] = record_id
        r = self._http.put(
            f"/collections/{self.collection}/points?wait=true",
            json={
                "points": [
                    {
                        "id": point_id,
                        "vector": [float(x) for x in vector],
                        "payload": stored_payload,
                    }
                ]
            },
        )
        r.raise_for_status()
        return {"admitted": True, "point_id": point_id, "verdict": verdict}

    def upsert_unpapered_shadow(self, *, point_id: str | int, vector: Sequence[float], payload: dict[str, Any]) -> None:
        """Simulate a shadow-pipeline write bypassing the admission gate (for Absence Report testing)."""
        r = self._http.put(
            f"/collections/{self.collection}/points?wait=true",
            json={"points": [{"id": point_id, "vector": [float(x) for x in vector], "payload": payload}]},
        )
        r.raise_for_status()

    def search_verified(self, query_vector: Sequence[float], limit: int = 10) -> list[dict[str, Any]]:
        """Read-time gate: verify every retrieved point's chain before it enters context."""
        r = self._http.post(
            f"/collections/{self.collection}/points/search",
            json={"vector": [float(x) for x in query_vector], "limit": limit, "with_payload": True, "with_vector": True},
        )
        r.raise_for_status()
        results = r.json().get("result", [])
        verified_hits: list[dict[str, Any]] = []
        for hit in results:
            payload = hit.get("payload") or {}
            rec_id = payload.get("pedigree_record_id")
            if not rec_id:
                continue
            vec = hit.get("vector")
            locator = {"system": "qdrant", "store": self.collection, "key": str(hit.get("id"))}
            try:
                if self.quantization_mode == "chain_anchored":
                    verdict = self.verifier.verify_use(
                        record_id=rec_id,
                        locator=locator,
                        allow_chain_anchored=True,
                    )
                elif self.quantization_mode == "sq8_alternate" and isinstance(vec, list):
                    vec_hash = sq8_vector_sha256_hex(vec, self.sq8_scale, self.sq8_offset)
                    verdict = self.verifier.verify_use(record_id=rec_id, content_sha256=vec_hash)
                else:
                    vec_hash = vector_sha256_hex(vec) if isinstance(vec, list) else None
                    verdict = self.verifier.verify_use(record_id=rec_id, content_sha256=vec_hash)
                hit["pedigree_verdict"] = verdict
                verified_hits.append(hit)
            except Exception:
                # Fail-closed: revoked/expired/invalid derivative excluded from context
                continue
        return verified_hits

    def scan_absences(self, limit: int = 200) -> dict[str, Any]:
        """Scan Qdrant collection points and report unpapered derivatives to Pedigree core."""
        r = self._http.post(
            f"/collections/{self.collection}/points/scroll",
            json={"limit": limit, "with_payload": True, "with_vector": False},
        )
        r.raise_for_status()
        points = r.json().get("result", {}).get("points", [])
        locators = [
            {"system": "qdrant", "store": self.collection, "key": str(pt["id"])}
            for pt in points
        ]
        return self.pedigree_client.absence_scan("qdrant", locators)


class PgVectorPedigreeWrapper:
    """Admission-gated & read-verified pgvector wrapper (works with psycopg3 connections)."""

    def __init__(self, conn: Any, table: str, verifier: PedigreeVerifier):
        self.conn = conn
        self.table = table
        self.verifier = verifier

    def ensure_table(self, dim: int = 4) -> None:
        with self.conn.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector;")
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self.table} (
                    id TEXT PRIMARY KEY,
                    embedding vector({dim}),
                    content TEXT,
                    pedigree_record_id TEXT
                );
                """
            )
        self.conn.commit()

    def upsert(
        self,
        *,
        row_id: str,
        vector: Sequence[float],
        content: str,
        record_id: str,
    ) -> dict[str, Any]:
        vec_hash = vector_sha256_hex(vector)
        locator = {"system": "pgvector", "store": self.table, "key": row_id}
        verdict = self.verifier.verify_admission(
            record_id=record_id,
            locator=locator,
            content_sha256=vec_hash,
            require_locator=True,
        )
        vec_literal = "[" + ",".join(str(float(x)) for x in vector) + "]"
        with self.conn.cursor() as cur:
            cur.execute(
                f"""
                INSERT INTO {self.table} (id, embedding, content, pedigree_record_id)
                VALUES (%s, %s::vector, %s, %s)
                ON CONFLICT (id) DO UPDATE
                SET embedding = EXCLUDED.embedding,
                    content = EXCLUDED.content,
                    pedigree_record_id = EXCLUDED.pedigree_record_id;
                """,
                (row_id, vec_literal, content, record_id),
            )
        self.conn.commit()
        return {"admitted": True, "row_id": row_id, "verdict": verdict}

    def query_verified(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(f"SELECT id, content, pedigree_record_id FROM {self.table} LIMIT %s;", (limit,))
            rows = cur.fetchall()
        verified: list[dict[str, Any]] = []
        for row_id, content, rec_id in rows:
            if not rec_id:
                continue
            try:
                verdict = self.verifier.verify_use(record_id=rec_id)
                verified.append({"id": row_id, "content": content, "record_id": rec_id, "verdict": verdict})
            except Exception:
                continue
        return verified

    def scan_absences(self) -> dict[str, Any]:
        with self.conn.cursor() as cur:
            cur.execute(f"SELECT id FROM {self.table};")
            ids = [r[0] for r in cur.fetchall()]
        locators = [{"system": "pgvector", "store": self.table, "key": str(i)} for i in ids]
        return self.verifier.client.absence_scan("pgvector", locators)


class ManagedStoreAdmissionGate:
    """Generic admission wrapper for managed vector stores (Weaviate, Milvus, Chroma, Pinecone)."""

    def __init__(self, system: str, store_name: str, verifier: PedigreeVerifier):
        self.system = system
        self.store_name = store_name
        self.verifier = verifier

    def admit(
        self,
        *,
        key: str,
        vector: Sequence[float],
        record_id: str,
        write_fn: Callable[[], Any],
    ) -> Any:
        vec_hash = vector_sha256_hex(vector)
        locator = {"system": self.system, "store": self.store_name, "key": key}
        self.verifier.verify_admission(
            record_id=record_id,
            locator=locator,
            content_sha256=vec_hash,
            require_locator=True,
        )
        return write_fn()
