"""
Live Docker End-to-End Verification for G1 Pedigree V2: Governed-Work Profile (Questions Q1–Q5).
Run alongside `python -m examples.verify_docker_stack` (Q6 — full V1 regression).
"""

from __future__ import annotations

import datetime as dt
import os
import time

from g1_pedigree.client import PedigreeClient, PedigreeError
from g1_pedigree.crypto import sha256_hex
from g1_pedigree.work import WorkClient

CORE_URL = os.environ.get("PEDIGREE_URL", "http://127.0.0.1:8090")


def main() -> int:
    print(f"=== G1 Pedigree V2 Governed-Work Live Verification ({CORE_URL}) ===")
    op = WorkClient(PedigreeClient(CORE_URL, api_key="demo-operator-key"))
    pipe = WorkClient(PedigreeClient(CORE_URL, api_key="demo-pipeline-key"))
    ver = WorkClient(PedigreeClient(CORE_URL, api_key="demo-verifier-key"))
    aud = WorkClient(PedigreeClient(CORE_URL, api_key="demo-auditor-key"))

    tag = str(int(time.time()))
    rule1 = f"R-PRICE-{tag}"
    rule2 = f"R-FOOTER-{tag}"
    scope = f"article-{tag}"
    issued_at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Issue two standing rules by a named human
    op.issue_rule(
        rule_id=rule1,
        statement="Vendor prices out of the body; links in the sources.",
        issuer_id="chuck@g1163rt.ai",
        issuer_name="Chuck Gilbert",
        scope=[scope],
        issued_at=issued_at,
    )
    op.issue_rule(
        rule_id=rule2,
        statement="No patent footer on Pedigree documents.",
        issuer_id="chuck@g1163rt.ai",
        issuer_name="Chuck Gilbert",
        scope=[scope],
        issued_at=issued_at,
    )

    # Q5: No backdating
    backdated = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    q5_status = ""
    try:
        pipe.sign_work(
            artifact_hash=sha256_hex(f"backdated-{tag}"),
            media_type="text/markdown",
            locator=f"articles/{tag}/backdated.md",
            operation_class="edit",
            operation_summary="Backdated attempt",
            worker_id="agent-1",
            worker_kind="agent",
            worker_name="Editorial Agent",
            rules=[{"rule_id": rule1, "version": 1}],
            effects=[{"rule_id": rule1, "effect": "removed", "detail": "Removed prices"}],
            issued_at=backdated,
        )
        raise AssertionError("Q5 failed: backdated record was accepted!")
    except PedigreeError as exc:
        assert exc.status_code == 422
        q5_status = exc.body.get("status", "")
        assert q5_status in ("AUTHORITY_POSTDATES_WORK", "RULE_NOT_IN_FORCE_AT_MINT")
    print(f"[PASS] Q5 No Backdating ({q5_status})")

    # Mint 2 governed-work artifacts across 2 different workers
    fp1 = sha256_hex(f"article-1-{tag}")
    fp2 = sha256_hex(f"article-2-{tag}")
    pipe.sign_work(
        artifact_hash=fp1,
        media_type="text/markdown",
        locator=f"articles/{tag}/article-1.md",
        operation_class="edit",
        operation_summary="Rebuilt article under standing editorial rules",
        worker_id="agent-editorial-1",
        worker_kind="agent",
        worker_name="Editorial Agent",
        scope=scope,
        effects=[
            {"rule_id": rule1, "effect": "removed", "detail": "Removed vendor pricing table from section 3"},
            {"rule_id": rule2, "effect": "no-effect", "detail": "No patent footer present"},
        ],
    )
    pipe.sign_work(
        artifact_hash=fp2,
        media_type="text/markdown",
        locator=f"articles/{tag}/article-2.md",
        operation_class="generation",
        operation_summary="Generated companion brief",
        worker_id="alice@g1163rt.ai",
        worker_kind="human",
        worker_name="Alice Analyst",
        rules=[{"rule_id": rule1, "version": 1}],
        effects=[{"rule_id": rule1, "effect": "constrained", "detail": "Omitted vendor prices"}],
    )

    # Q1: Provenance via Papers View (text + HTML fragment)
    pv_text = aud.papers_view(fp1, fmt="text")
    pv_html = aud.papers_view(fp1, fmt="html")
    assert rule1 in pv_text and "Chuck Gilbert" in pv_text and "Removed vendor pricing table" in pv_text and "VERIFIED" in pv_text
    assert "g1-papers-view" in pv_html and "Chuck Gilbert" in pv_html
    print("[PASS] Q1 Provenance (Papers View renders rules, human issuer, and effects in text & HTML)")

    # Q2: Enumeration across workers
    by_rule = aud.artifacts_by_rule(rule1)
    assert by_rule["count"] == 2
    workers = {a["worker"]["worker_kind"] for a in by_rule["artifacts"]}
    assert workers == {"agent", "human"}
    print("[PASS] Q2 Enumeration (artifacts_by_rule returned both agent and human artifacts)")

    # Q4: Fail-closed UNPAPERED
    unp = ver.verify_work(artifact_fingerprint=sha256_hex(f"unpapered-{tag}"))
    assert unp["status"] == "UNPAPERED" and unp["allowed"] is False
    print("[PASS] Q4 Fail-Closed (unpapered artifact returned UNPAPERED, allowed=False)")

    # Q3: Cascade / Staleness on revoke (no deletion machinery, zero mutation)
    op.revoke_rule(
        rule_id=rule1,
        version=1,
        reason="Standing pricing rule retired",
        issuer_id="chuck@g1163rt.ai",
        issuer_name="Chuck Gilbert",
    )
    for fp in (fp1, fp2):
        st = ver.verify_work(artifact_fingerprint=fp)
        assert st["status"] == "STALE" and st["allowed"] is False
        assert st["stale_causes"][0]["type"] == "rule_revoked"
        assert st["stale_causes"][0]["rule_id"] == rule1
    pv_after = aud.papers_view(fp1, fmt="text")
    assert "STALE" in pv_after and "rule_revoked" in pv_after
    print("[PASS] Q3 Staleness Cascade (all citing artifacts verify STALE naming revocation; Papers View updated dynamically)")

    print("\n=== ALL V2 GOVERNED-WORK ACCEPTANCE QUESTIONS (Q1–Q5) PASSED LIVE ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
