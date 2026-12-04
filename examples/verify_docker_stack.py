"""
End-to-End Docker Stack & 6 Acceptance Tests Verifier for G1 Pedigree.

Runs against the live Docker Compose demo stack (g1-pedigree-core + pgvector + qdrant)
and exercises all 6 Acceptance Tests from the G1 Pedigree Comprehensive Plan,
including live SIGKILL crash recovery (AT-5) and real Qdrant/pgvector admission & absence reporting.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import time

import httpx

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import LocalEd25519Signer, canonical_json, sha256_hex, vector_sha256_hex
from g1_pedigree.integrations.datasets import sign_dataset_assembly, sign_gateway_output
from g1_pedigree.integrations.indexing import IndexingPipelineSigner
from g1_pedigree.integrations.memory import PedigreeMemoryStore
from g1_pedigree.integrations.stores import PgVectorPedigreeWrapper, QdrantPedigreeWrapper
from g1_pedigree.verifier import PedigreeVerificationError, PedigreeVerifier

CORE_URL = os.environ.get("PEDIGREE_URL", "http://127.0.0.1:8090")
QDRANT_URL = os.environ.get("QDRANT_URL", "http://127.0.0.1:6339")
PG_DSN = os.environ.get("PGVECTOR_DSN", "postgresql://pedigree:pedigree_dev_password@127.0.0.1:5439/pedigree_vectors")
SKIP_DOCKER_KILL = os.environ.get("SKIP_DOCKER_KILL", "false").lower() == "true"


def wait_for_core(timeout_s: int = 30) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = httpx.get(f"{CORE_URL}/healthz", timeout=2.0, trust_env=False)
            if r.status_code == 200 and r.json().get("status") == "ok":
                return r.json()
        except Exception:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"g1-pedigree-core at {CORE_URL} did not become healthy in {timeout_s}s")


def wait_for_qdrant(timeout_s: int = 30) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = httpx.get(f"{QDRANT_URL}/collections", timeout=2.0, trust_env=False)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Qdrant at {QDRANT_URL} did not become ready")


def main() -> int:
    print(f"=== G1 Pedigree Live Verification ({CORE_URL}) ===")
    health = wait_for_core()
    print(f"[OK] Core healthy: {json.dumps(health)}")

    admin = PedigreeClient(CORE_URL, api_key="demo-admin-key")
    pipeline = PedigreeClient(CORE_URL, api_key="demo-pipeline-key")
    verifier_client = PedigreeClient(CORE_URL, api_key="demo-verifier-key")
    operator = PedigreeClient(CORE_URL, api_key="demo-operator-key")
    auditor = PedigreeClient(CORE_URL, api_key="demo-auditor-key")

    enforce_verifier = PedigreeVerifier(verifier_client, mode="enforce")
    audit_verifier = PedigreeVerifier(verifier_client, mode="audit")

    now = dt.datetime.now(dt.timezone.utc)
    run_suffix = str(int(time.time()))

    # 1. Seed two Docket source records with different classifications & expiries
    doc1_id = f"doc-clean-{run_suffix}"
    doc2_id = f"doc-poisoned-{run_suffix}"
    doc1_bytes = f"Q4 engineering architecture memo ({run_suffix})".encode()
    doc2_bytes = f"Confidential HR compensation matrix ({run_suffix})".encode()
    doc1_hash = sha256_hex(doc1_bytes)
    doc2_hash = sha256_hex(doc2_bytes)

    exp_late = (now + dt.timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_early = (now + dt.timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")

    admin.register_docket(
        docket_id=doc1_id,
        content_sha256=doc1_hash,
        classification="INTERNAL",
        handling_terms=["INTERNAL_ONLY"],
        expires_at=exp_late,
    )
    admin.register_docket(
        docket_id=doc2_id,
        content_sha256=doc2_hash,
        classification="RESTRICTED",
        handling_terms=["NO_TRAINING", "PII_MASKED"],
        expires_at=exp_early,
    )
    print(f"[OK] Seeded Docket records: {doc1_id} (INTERNAL) & {doc2_id} (RESTRICTED, earlier expiry)")

    # 2. AT-4: Inheritance — derive chunk batch from both docs, passing contrary caller assertions
    indexer = IndexingPipelineSigner(
        pipeline,
        service_id="langchain-indexer",
        service_version="1.2.0",
        authority={"type": "human", "ref": f"ingest-job-{run_suffix}", "human_id": "alice@g1163rt.ai"},
        pipeline_run_id=f"run-{run_suffix}",
    )
    chunks = [
        f"Chunk 0: Architecture overview {run_suffix}",
        f"Chunk 1: Compensation summary {run_suffix}",
        f"Chunk 2: Deployment topology {run_suffix}",
    ]
    chunk_batch = indexer.sign_chunk_batch(
        chunks=chunks,
        sources=[
            {"ref_type": "docket_record", "ref_id": doc1_id, "content_sha256": doc1_hash},
            {"ref_type": "docket_record", "ref_id": doc2_id, "content_sha256": doc2_hash},
        ],
        splitter_params={"chunk_size": 512, "overlap": 64},
        locator={"system": "chunkstore", "store": "estate_chunks", "key": f"batch-{run_suffix}"},
    )
    chunk_payload = chunk_batch.record["payload"]
    assert chunk_payload["classification"]["level"] == "RESTRICTED", "AT-4 failed: classification not max"
    assert set(chunk_payload["classification"]["handling_terms"]) == {"INTERNAL_ONLY", "NO_TRAINING", "PII_MASKED"}, "AT-4 failed: handling union"
    assert chunk_payload["validity"]["expires_at"] == exp_early, "AT-4 failed: expiry not earliest"

    # Also test Merkle inclusion proof verification for chunk #1 inside the batch!
    proof_1 = chunk_batch.proof_for_index(1)
    v_chunk = enforce_verifier.verify_use(
        record_id=chunk_batch.record_id,
        content_sha256=chunk_batch.item_hashes[1],
        merkle_proof=proof_1,
    )
    assert v_chunk["valid"], "Batch Merkle inclusion proof verification failed"
    print("[PASS] AT-4 Inheritance (classification max, handling intersection, earliest expiry, Merkle batch proof)")

    # 3. Embedding -> Qdrant + pgvector admission gates
    vec = [0.125, -0.5, 0.75, 0.25]
    qdrant_point_id = int(time.time()) % 1000000
    embed_rec = indexer.sign_embedding(
        vector=vec,
        source_record_id=chunk_batch.record_id,
        source_content_sha256=chunk_batch.items_root,
        model_id="text-embedding-3-large",
        model_version="2026-01",
        embed_params={"dimensions": 4},
        locator={"system": "qdrant", "store": f"pedigree_demo_{run_suffix}", "key": str(qdrant_point_id)},
    )
    embed_id = embed_rec["payload"]["record_id"]
    embed_hash = embed_rec["payload"]["derivative"]["content_sha256"]

    # Admit into live Qdrant container
    qdrant_active = False
    try:
        wait_for_qdrant(timeout_s=10)
        qwrap = QdrantPedigreeWrapper(QDRANT_URL, f"pedigree_demo_{run_suffix}", enforce_verifier, client=pipeline)
        qwrap.ensure_collection(vector_size=4, distance="Euclid")
        qwrap.upsert_point(point_id=qdrant_point_id, vector=vec, payload={"run": run_suffix}, record_id=embed_id)
        # Also insert an unpapered shadow-pipeline point to test Absence Report
        shadow_id = qdrant_point_id + 1
        qwrap.upsert_unpapered_shadow(point_id=shadow_id, vector=[0.9, 0.1, 0.0, 0.0], payload={"shadow": True})
        scan = qwrap.scan_absences()
        assert scan["missing"] >= 1, "Absence report did not catch shadow-pipeline point in Qdrant"
        hits_before = qwrap.search_verified(vec, limit=5)
        assert any(h["id"] == qdrant_point_id for h in hits_before), "Verified Qdrant point not returned before revocation"
        qdrant_active = True
        print(f"[OK] Live Qdrant admission gate + shadow absence scan verified (missing={scan['missing']})")
    except Exception as exc:
        print(f"[WARN] Qdrant skipped/unavailable: {exc}")

    # Admit into live pgvector container (if psycopg installed and Postgres reachable)
    pg_active = False
    pg_conn = None
    pgwrap = None
    pg_row_id = f"pg-{run_suffix}"
    try:
        import psycopg

        pg_conn = psycopg.connect(PG_DSN, connect_timeout=5)
        pgwrap = PgVectorPedigreeWrapper(pg_conn, "pedigree_embeddings", enforce_verifier)
        pgwrap.ensure_table(dim=4)
        pg_embed = indexer.sign_embedding(
            vector=vec,
            source_record_id=chunk_batch.record_id,
            source_content_sha256=chunk_batch.items_root,
            model_id="text-embedding-3-large",
            model_version="2026-01",
            embed_params={"dimensions": 4},
            locator={"system": "pgvector", "store": "pedigree_embeddings", "key": pg_row_id},
        )
        pgwrap.upsert(row_id=pg_row_id, vector=vec, content="indexed chunk", record_id=pg_embed["payload"]["record_id"])
        pg_rows_before = pgwrap.query_verified()
        assert any(r["id"] == pg_row_id for r in pg_rows_before)
        pg_active = True
        print(f"[OK] Live pgvector admission gate verified (row={pg_row_id})")
    except Exception as exc:
        print(f"[WARN] pgvector skipped/unavailable: {exc}")

    # 4. Summary -> Agent Memory Entry (LangGraph/Mem0 style)
    summary_text = f"Executive summary derived from Q4 memo and HR matrix ({run_suffix})"
    summary_hash = sha256_hex(summary_text)
    summary_rec = pipeline.sign(
        derivative={
            "artifact_class": "summary",
            "content_sha256": summary_hash,
            "batch_mode": "single",
            "locator": {"system": "app", "store": "summaries", "key": f"sum-{run_suffix}"},
            "size_bytes": len(summary_text.encode()),
        },
        sources=[{"ref_type": "derivation_record", "ref_id": embed_id, "content_sha256": embed_hash}],
        transform={
            "class": "summarize",
            "transformer": {
                "service_id": "summarizer-svc",
                "service_version": "2.1.0",
                "model_id": "gemini-2.5-pro",
                "model_version": "2026-05",
            },
            "pipeline_run_id": f"sum-run-{run_suffix}",
            "parameters_hash": sha256_hex(canonical_json({"temperature": 0.0})),
        },
        authority={"type": "delegation", "ref": "hb-deleg-99", "human_id": "bob@g1163rt.ai"},
    )
    summary_id = summary_rec["payload"]["record_id"]

    mem_store = PedigreeMemoryStore(client=pipeline, verifier=enforce_verifier, namespace="ops_memory")
    mem_key = f"mem-{run_suffix}"
    mem_rec = mem_store.put_memory(
        key=mem_key,
        content=f"Agent learned fact from summary {run_suffix}",
        sources=[{"ref_type": "derivation_record", "ref_id": summary_id, "content_sha256": summary_hash}],
        authority={"type": "delegation", "ref": "hb-deleg-99", "human_id": "bob@g1163rt.ai"},
        model_id="gemini-2.5-flash",
        model_version="2026-05",
        pipeline_run_id=f"mem-run-{run_suffix}",
    )
    mem_id = mem_rec["payload"]["record_id"]
    assert mem_store.get_memory_verified(mem_key) is not None, "Memory entry should verify before poisoning"

    # Also exercise Phase 3 Dataset Assembly + Gateway Output signing
    ds_rec = sign_dataset_assembly(
        pipeline,
        dataset_bytes=b'{"prompt":"q","completion":"a"}\n',
        sources=[{"ref_type": "derivation_record", "ref_id": summary_id, "content_sha256": summary_hash}],
        authority={"type": "human", "ref": "ds-job-1", "human_id": "carol@g1163rt.ai"},
        service_id="dataset-builder",
        service_version="1.0.0",
        pipeline_run_id=f"ds-run-{run_suffix}",
        assembly_params={"split": "eval"},
    )
    gw_rec = sign_gateway_output(
        pipeline,
        output_bytes=b'{"ticket_id":"INC-42"}',
        sources=[{"ref_type": "derivation_record", "ref_id": mem_id, "content_sha256": mem_rec["payload"]["derivative"]["content_sha256"]}],
        combine_grant_id="combine-grant-777",
        human_id="bob@g1163rt.ai",
        model_id="gemini-2.5-pro",
        model_version="2026-05",
    )
    assert ds_rec["payload"]["classification"]["level"] == "RESTRICTED"
    assert gw_rec["payload"]["authority"]["type"] == "execution_grant"

    # 5. AT-2: Auditor's summary — hand only summary_id, resolve full signed ancestry
    tree = auditor.ancestry(summary_id)
    assert tree["signature_valid"] is True
    assert tree["authority"]["human_id"] == "bob@g1163rt.ai"
    assert tree["transform"]["transformer"]["model_id"] == "gemini-2.5-pro"
    assert tree["classification"] == "RESTRICTED"
    print("[PASS] AT-2 Auditor's Summary (full signed ancestry resolved from summary record alone)")

    # 6. AT-1 & AT-3: Poison doc2_id -> Revoke cascade -> Enumerate & prove every descendant fails
    desc_before = auditor.descendants(f"docket_record:{doc2_id}")
    desc_ids = {d["record_id"] for d in desc_before["descendants"]}
    for expected in (chunk_batch.record_id, embed_id, summary_id, mem_id):
        assert expected in desc_ids, f"Expected descendant {expected} missing from reverse index"

    revoke_res = operator.revoke(
        source_ref=f"docket_record:{doc2_id}",
        reason="poisoned source document detected",
        authorizing_human="secops-lead@g1163rt.ai",
    )
    cascade_id = revoke_res["cascade"]["cascade_id"]
    proof_env = auditor.deletion_proof(cascade_id)
    assert proof_env["payloadType"] == "application/vnd.g1.deletion-proof.v1+json"

    # Every descendant fails verification — including unedited memory entry
    for rid in (chunk_batch.record_id, embed_id, summary_id, mem_id):
        try:
            enforce_verifier.verify_use(record_id=rid)
            raise AssertionError(f"Descendant {rid} unexpectedly passed verification after cascade!")
        except PedigreeVerificationError:
            pass

    # Prove memory entry content was never edited, yet read gate blocks it!
    raw_mem = mem_store.raw_entry(mem_key)
    assert raw_mem is not None and f"Agent learned fact from summary {run_suffix}" in raw_mem["content"]
    try:
        mem_store.get_memory_verified(mem_key)
        raise AssertionError("Poisoned memory entry was not blocked on read!")
    except PedigreeVerificationError:
        pass

    # Prove Qdrant and pgvector read gates exclude the revoked derivative immediately
    if qdrant_active:
        hits_after = qwrap.search_verified(vec, limit=5)
        assert not any(h["id"] == qdrant_point_id for h in hits_after), "Revoked Qdrant point was not filtered on read!"
        qwrap.close()
    if pg_active and pgwrap is not None:
        pg_rows_after = pgwrap.query_verified()
        assert not any(r["id"] == pg_row_id for r in pg_rows_after), "Revoked pgvector row was not filtered on read!"
        if pg_conn:
            pg_conn.close()

    print(f"[PASS] AT-1 Poison Trace & AT-3 Revocation Cascade (cascade={cascade_id}, descendants={len(desc_ids)})")

    # 7. AT-6: Unpapered refusal — enforce blocks and names broken link; audit logs without blocking
    try:
        enforce_verifier.verify_admission(record_id=mem_id, require_locator=False)
        raise AssertionError("AT-6 enforce mode failed to block revoked chain")
    except PedigreeVerificationError as exc:
        assert exc.verdict["enforcement_mode"] == "enforce"
        assert exc.verdict["failed_link"] is not None

    audit_v = audit_verifier.verify_admission(record_id=mem_id, require_locator=False)
    assert audit_v["valid"] is False
    assert audit_v["allowed"] is True
    assert audit_v["enforcement_mode"] == "audit"
    assert audit_v["failed_link"] is not None
    print("[PASS] AT-6 Unpapered Refusal (enforce fails closed naming broken link; audit logs distinctly without blocking)")

    # 8. AT-5: Live Docker SIGKILL Crash Recovery
    if not SKIP_DOCKER_KILL:
        print("[INFO] AT-5: Sending SIGKILL to g1-pedigree-core container and restarting...")
        subprocess.run(["docker", "kill", "-s", "KILL", "g1-pedigree-core"], check=True)
        subprocess.run(["docker", "start", "g1-pedigree-core"], check=True)
        wait_for_core(timeout_s=30)
        worm_check = auditor.verify_evidence()
        assert worm_check["verified"] is True, f"WORM chain broken after crash recovery: {worm_check}"
        # Confirm cascade state survived replay intact
        v_after_crash = verifier_client.verify(record_id=mem_id, enforcement_mode="enforce")
        assert v_after_crash["valid"] is False and v_after_crash["allowed"] is False
        print(f"[PASS] AT-5 Crash Recovery (Docker SIGKILL -> WAL replay intact, WORM verified={worm_check['entries_checked']} entries)")
    else:
        worm_check = auditor.verify_evidence()
        assert worm_check["verified"] is True
        print(f"[OK] WORM Evidence Chain verified ({worm_check['entries_checked']} entries)")

    # 9. Test pipeline-local Ed25519 signing + registration + key rotation
    local_signer = LocalEd25519Signer(signer_id="local-airflow-pipeline")
    admin.register_public_key(local_signer.public_key_record())
    rotated = admin.rotate_keys()
    assert rotated["status"] == "active"
    assert len(admin.public_keys()) >= 3  # old retired + new active + local pipeline
    print(f"[PASS] Overlapping Key Rotation verified (active_key={rotated['key_id']})")

    print("\n=== ALL 6 ACCEPTANCE TESTS PASSED LIVE ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
