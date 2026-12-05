"""
G1 Pedigree — Narrated Interactive Demo Workflow (Standalone — No External Registry Required).

Demonstrates the complete lifecycle of a derivative using standard S3 & SharePoint document anchors:
Birth -> Computed Inheritance -> Point-of-Use & Auditor Summary -> Shadow Absence Scan -> Atomic Cascade -> Downstream Death.

Usage:
    python -m examples.interactive_demo          # Presenter mode (press Enter between stages)
    python -m examples.interactive_demo --auto   # Hands-free automated walkthrough
"""

from __future__ import annotations

import argparse
import os
import time

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import canonical_json, sha256_hex
from g1_pedigree.integrations.indexing import IndexingPipelineSigner
from g1_pedigree.integrations.memory import PedigreeMemoryStore
from g1_pedigree.verifier import PedigreeVerificationError, PedigreeVerifier

CORE_URL = os.environ.get("PEDIGREE_URL", "http://127.0.0.1:8090")


def banner(stage: int, title: str, narrative: str) -> None:
    print("\n" + "=" * 78)
    print(f"  STAGE {stage}: {title}")
    print("=" * 78)
    print(f"  {narrative}\n")


def pause(auto: bool) -> None:
    if not auto:
        input("  [Press Enter to continue to the next stage...] ")
    else:
        time.sleep(0.3)


def main() -> int:
    parser = argparse.ArgumentParser(description="G1 Pedigree Narrated 6-Stage Demo Workflow")
    parser.add_argument("--url", default=CORE_URL, help="G1 Pedigree Core base URL")
    parser.add_argument("--auto", action="store_true", help="Run all 6 stages without pausing for Enter")
    args = parser.parse_args()

    admin = PedigreeClient(args.url, api_key="demo-admin-key")
    pipeline = PedigreeClient(args.url, api_key="demo-pipeline-key")
    verifier_client = PedigreeClient(args.url, api_key="demo-verifier-key")
    operator = PedigreeClient(args.url, api_key="demo-operator-key")
    auditor = PedigreeClient(args.url, api_key="demo-auditor-key")

    enforce_v = PedigreeVerifier(verifier_client, mode="enforce")
    audit_v = PedigreeVerifier(verifier_client, mode="audit")

    health = admin.healthz()
    print("\n" + "#" * 78)
    print("  G1 PEDIGREE — STANDALONE PROVENANCE & CASCADE DEMO WORKFLOW")
    print(f"  Core: {args.url}  |  Status: {health['status'].upper()}  |  Console UI: {args.url}/")
    print("#" * 78)

    tag = str(int(time.time()))

    # STAGE 1
    banner(
        1,
        "Anchor Enterprise Sources (S3 & SharePoint)",
        "Two standalone enterprise documents enter the pipeline with SHA-256 content fingerprints.\n"
        "  Pedigree works completely standalone — no external classification engine required.",
    )
    doc1_id = f"doc:s3:corp-docs:q4-arch-memo-{tag}"
    doc2_id = f"doc:sharepoint:hr-vault:comp-matrix-{tag}"
    doc1_hash = sha256_hex(f"Q4 Engineering Architecture Memo {tag}")
    doc2_hash = sha256_hex(f"Confidential HR Compensation Matrix {tag}")

    print(f"  + S3 Source        : {doc1_id}")
    print(f"    Classification   : INTERNAL  |  terms=[INTERNAL_ONLY]  |  sha256={doc1_hash[:16]}...")
    print(f"  + SharePoint Source: {doc2_id}")
    print(f"    Classification   : RESTRICTED  |  terms=[NO_TRAINING, PII_MASKED]  |  sha256={doc2_hash[:16]}...")
    pause(args.auto)

    # STAGE 2
    banner(
        2,
        "Birth & Computed Inheritance (Chunk -> Embedding -> Summary -> Agent Memory)",
        "A pipeline chunks both documents, embeds them, generates a summary, and writes an agent memory.\n"
        "  Pedigree automatically computes the strictest classification, handling union, and estate TTL.",
    )
    indexer = IndexingPipelineSigner(
        pipeline,
        service_id="langchain-indexer",
        service_version="1.2.0",
        authority={"type": "human", "ref": f"ingest-job-{tag}", "human_id": "alice@g1163rt.ai"},
        pipeline_run_id=f"demo-run-{tag}",
    )
    chunk_batch = indexer.sign_chunk_batch(
        chunks=[f"Architecture overview {tag}", f"Compensation band summary {tag}"],
        sources=[
            {
                "ref_type": "external",
                "ref_id": doc1_id,
                "content_sha256": doc1_hash,
                "declared_classification": "INTERNAL",
                "declared_handling_terms": ["INTERNAL_ONLY"],
            },
            {
                "ref_type": "external",
                "ref_id": doc2_id,
                "content_sha256": doc2_hash,
                "declared_classification": "RESTRICTED",
                "declared_handling_terms": ["NO_TRAINING", "PII_MASKED"],
            },
        ],
        splitter_params={"chunk_size": 512, "overlap": 64},
        locator={"system": "chunkstore", "store": "demo_chunks", "key": f"batch-{tag}"},
    )
    cp = chunk_batch.record["payload"]
    print(f"  1) Chunk Batch  : {chunk_batch.record_id}")
    print(f"     Computed     : level={cp['classification']['level']}, basis={cp['classification']['provenance_basis']}, terms={cp['classification']['handling_terms']}")
    print(f"     Expiry       : {cp['validity']['expires_at']} ({cp['validity']['expiry_basis']})")

    embed_rec = indexer.sign_embedding(
        vector=[0.125, -0.5, 0.75, 0.25],
        source_record_id=chunk_batch.record_id,
        source_content_sha256=chunk_batch.items_root,
        model_id="text-embedding-3-large",
        model_version="2026-01",
        embed_params={"dimensions": 4},
        locator={"system": "qdrant", "store": "demo_vectors", "key": f"vec-{tag}"},
    )
    embed_id = embed_rec["payload"]["record_id"]
    print(f"  2) Embedding    : {embed_id}  (model=text-embedding-3-large)")

    sum_text = f"Executive summary combining Q4 architecture and HR matrix ({tag})"
    sum_hash = sha256_hex(sum_text)
    sum_rec = pipeline.sign(
        derivative={
            "artifact_class": "summary", "content_sha256": sum_hash, "batch_mode": "single",
            "locator": {"system": "app", "store": "summaries", "key": f"sum-{tag}"},
            "size_bytes": len(sum_text.encode()),
        },
        sources=[{"ref_type": "derivation_record", "ref_id": embed_id, "content_sha256": embed_rec["payload"]["derivative"]["content_sha256"]}],
        transform={
            "class": "summarize",
            "transformer": {"service_id": "summarizer-svc", "service_version": "2.1.0", "model_id": "gemini-2.5-pro", "model_version": "2026-05"},
            "pipeline_run_id": f"demo-run-{tag}",
            "parameters_hash": sha256_hex(canonical_json({"temperature": 0.0})),
        },
        authority={"type": "delegation", "ref": "hb-deleg-99", "human_id": "bob@g1163rt.ai"},
    )
    sum_id = sum_rec["payload"]["record_id"]
    print(f"  3) Summary      : {sum_id}  (model=gemini-2.5-pro, human=bob@g1163rt.ai)")

    mem_store = PedigreeMemoryStore(client=pipeline, verifier=enforce_v, namespace="ops_memory")
    mem_key = f"mem-{tag}"
    mem_rec = mem_store.put_memory(
        key=mem_key,
        content=f"Agent operational fact distilled from summary {tag}",
        sources=[{"ref_type": "derivation_record", "ref_id": sum_id, "content_sha256": sum_hash}],
        authority={"type": "delegation", "ref": "hb-deleg-99", "human_id": "bob@g1163rt.ai"},
        model_id="gemini-2.5-flash",
        model_version="2026-05",
        pipeline_run_id=f"demo-run-{tag}",
    )
    mem_id = mem_rec["payload"]["record_id"]
    print(f"  4) Agent Memory : {mem_id}  (key={mem_key})")
    pause(args.auto)

    # STAGE 3
    banner(
        3,
        "Point-of-Use Verification & Auditor's Summary",
        "The agent reads its memory entry (verified fail-closed at read-time).\n"
        "  An auditor given ONLY the summary ID resolves its full signed ancestry tree back to S3 & SharePoint.",
    )
    read_res = mem_store.get_memory_verified(mem_key)
    print(f"  [READ GATE]  Agent Memory '{mem_key}' -> ALLOWED (links_checked={read_res['verdict']['links_checked']}, level={read_res['verdict']['classification']})")
    tree = auditor.ancestry(sum_id)
    print(f"  [AUDITOR]    Summary {sum_id}")
    print(f"               Signature Valid : {tree['signature_valid']}")
    print(f"               Model           : {tree['transform']['transformer']['model_id']}")
    print(f"               Human Authority : {tree['authority']['human_id']} ({tree['authority']['type']}:{tree['authority']['ref']})")
    print(f"               Classification  : {tree['classification']} ({tree['provenance_basis']})")
    pause(args.auto)

    # STAGE 4
    banner(
        4,
        "Shadow Pipeline Detection (Absence Report)",
        "An uninstrumented shadow pipeline wrote a vector directly into Qdrant without a derivation record.\n"
        "  Pedigree's Absence Scan surfaces it immediately for SecOps.",
    )
    scan = admin.absence_scan(
        "qdrant",
        [
            {"system": "qdrant", "store": "demo_vectors", "key": f"vec-{tag}"},
            {"system": "qdrant", "store": "demo_vectors", "key": f"shadow-unpapered-{tag}"},
        ],
    )
    print(f"  [ABSENCE]    Scanned {scan['scanned']} vectors -> Caught {scan['missing']} unpapered shadow derivative(s):")
    for entry in scan.get("entries", []):
        loc = entry["locator"]
        print(f"               - {loc['system']}:{loc['store']}:{loc['key']}  ({entry['details']})")
    pause(args.auto)

    # STAGE 5
    banner(
        5,
        "Poisoning Incident & Atomic Cascade Revocation",
        f"SecOps discovers {doc2_id} in SharePoint was poisoned and revokes it.\n"
        "  Core walks the reverse index, commits a single-frame atomic WAL cascade, and signs a Deletion Proof.",
    )
    rev = operator.revoke(
        source_ref=f"external:{doc2_id}",
        reason="Demo incident: poisoned SharePoint HR compensation document discovered",
        authorizing_human="secops-lead@g1163rt.ai",
    )
    cascade = rev["cascade"]
    print(f"  [CASCADE]    Cascade ID  : {cascade['cascade_id']}")
    print(f"               WORM Seq    : #{rev['worm_seq']}")
    print(f"               Affected    : {len(cascade['affected_records'])} descendant(s) revoked atomically:")
    for aff in cascade["affected_records"]:
        loc = aff.get("locator") or {}
        loc_str = f"{loc.get('system')}:{loc.get('store')}:{loc.get('key')}" if loc else "none"
        print(f"                 depth={aff['depth']}  [{aff['artifact_class']:<12}]  {aff['record_id']}  locator={loc_str}")
    pause(args.auto)

    # STAGE 6
    banner(
        6,
        "Immediate Downstream Death & WORM Audit Verification",
        "The agent's memory store was NEVER edited in place.\n"
        "  On the very next read, enforce mode blocks it naming the broken link; audit mode logs distinctly.",
    )
    try:
        mem_store.get_memory_verified(mem_key)
        raise AssertionError("Expected revoked memory entry to fail!")
    except PedigreeVerificationError as exc:
        fl = exc.verdict["failed_link"]
        print(f"  [ENFORCE]    BLOCKED -> code={fl['code']} at {fl['ref_type']}:{fl['ref_id']}")

    aud_v = audit_v.verify_admission(record_id=mem_id, require_locator=False)
    print(f"  [AUDIT]      OBSERVED -> valid={aud_v['valid']}, allowed={aud_v['allowed']}, mode={aud_v['enforcement_mode']}")

    worm = auditor.verify_evidence()
    print(f"  [WORM LOG]   Hash-chain & Ed25519 signatures verified: {worm['verified']} ({worm['entries_checked']} entries)")
    print(f"\n  Inspect the live chain & WORM log now in your browser: {args.url}/\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
