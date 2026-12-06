"""G1 Pedigree Operator, Pipeline & Governed-Work CLI (V1 + V2)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Sequence

from g1_pedigree.client import PedigreeClient, PedigreeError
from g1_pedigree.work import WorkClient


def _add_common_flags(p: argparse.ArgumentParser, suppress_default: bool = False) -> None:
    default_url = argparse.SUPPRESS if suppress_default else os.environ.get("PEDIGREE_URL", "http://127.0.0.1:8090")
    default_key = argparse.SUPPRESS if suppress_default else os.environ.get("PEDIGREE_API_KEY", "")
    p.add_argument("--url", default=default_url, help="G1 Pedigree core base URL")
    p.add_argument("--api-key", default=default_key, help="API key for authenticated routes")


def _parse_rule_refs(raw_rules: Sequence[str]) -> list[dict[str, Any]]:
    out = []
    for item in raw_rules:
        if "@" not in item:
            raise ValueError(f"rule must be formatted as <rule_id>@<version>, got {item!r}")
        rid, ver = item.rsplit("@", 1)
        out.append({"rule_id": rid, "version": int(ver.lstrip("v"))})
    return out


def _parse_effects(raw_effects: Sequence[str]) -> list[dict[str, str]]:
    out = []
    for item in raw_effects:
        item = item.strip()
        if item.startswith("[") or item.startswith("{"):
            parsed = json.loads(item)
            if isinstance(parsed, list):
                out.extend(parsed)
            else:
                out.append(parsed)
        else:
            parts = item.split(":", 2)
            if len(parts) != 3:
                raise ValueError(f"effect must be '<rule_id>:<effect>:<detail>' or JSON, got {item!r}")
            out.append({"rule_id": parts[0], "effect": parts[1], "detail": parts[2]})
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="g1-pedigree",
        description="G1 Pedigree — Cryptographic derivation & governed-work CLI (G1163RT Security Labs)",
    )
    _add_common_flags(parser, suppress_default=False)
    parser.add_argument("--check-mode", action="store_true", help="Verify CLI and SDK installation without network calls")

    sub = parser.add_subparsers(dest="command")

    # --- V1 subcommands (unchanged) ---
    for name, help_text in [
        ("status", "Check g1-pedigree-core health and WORM log status"),
        ("public-keys", "List active and retired-verifying public keys"),
        ("evidence-verify", "Verify WORM evidence log hash chain and signatures"),
        ("absence-report", "Display shadow-pipeline absence report"),
    ]:
        sp = sub.add_parser(name, help=help_text)
        _add_common_flags(sp, suppress_default=True)

    sp_ver = sub.add_parser("verify", help="Verify a V1 derivation record or store locator")
    _add_common_flags(sp_ver, suppress_default=True)
    sp_ver.add_argument("--record-id", help="Derivation record UUIDv7")
    sp_ver.add_argument("--content-sha256", help="Optional derivative SHA-256 fingerprint")
    sp_ver.add_argument("--mode", choices=["enforce", "audit"], default="enforce")
    sp_ver.add_argument("--call-site", choices=["admission", "use"], default="use")

    sp_anc = sub.add_parser("ancestry", help="Inspect full V1 ancestry tree for a derivation record")
    _add_common_flags(sp_anc, suppress_default=True)
    sp_anc.add_argument("record_id", help="Derivation record UUIDv7")

    sp_desc = sub.add_parser("descendants", help="List every V1 descendant of a source reference")
    _add_common_flags(sp_desc, suppress_default=True)
    sp_desc.add_argument("source_ref", help="Source ref (e.g. external:doc:... or record_id)")

    sp_rev = sub.add_parser("revoke", help="Revoke a V1 source or derivative and trigger cascade")
    _add_common_flags(sp_rev, suppress_default=True)
    sp_rev.add_argument("source_ref", help="Source ref to revoke")
    sp_rev.add_argument("--reason", required=True, help="Revocation reason")
    sp_rev.add_argument("--human", required=True, help="Authorizing human identifier")

    # --- V2 Governed-Work Profile subcommands (`pedigree work ...` & `pedigree rule ...`) ---
    sp_work = sub.add_parser("work", help="V2 Governed-Work Profile commands (sign, verify, papers, by-rule)")
    _add_common_flags(sp_work, suppress_default=True)
    work_sub = sp_work.add_subparsers(dest="work_command")

    sp_ws = work_sub.add_parser("sign", help="Mint-at-work governed-work record (no retrospective batch mode)")
    _add_common_flags(sp_ws, suppress_default=True)
    sp_ws.add_argument("--artifact-path", help="Local path to delivered artifact (hashed via SHA-256)")
    sp_ws.add_argument("--artifact-hash", help="Hex SHA-256 fingerprint of delivered artifact")
    sp_ws.add_argument("--media-type", required=True, help="Artifact media type (e.g. text/markdown)")
    sp_ws.add_argument("--locator", required=True, help="Store-relative locator (never a public URL)")
    sp_ws.add_argument("--op-class", required=True, choices=["generation", "edit", "redaction", "summarization", "assembly", "approval", "release"])
    sp_ws.add_argument("--summary", required=True, help="Short human-readable statement of work performed")
    sp_ws.add_argument("--worker-id", required=True, help="Signing worker identity")
    sp_ws.add_argument("--worker-kind", required=True, choices=["human", "agent", "pipeline"])
    sp_ws.add_argument("--worker-name", required=True, help="Worker display name")
    sp_ws.add_argument("--scope", help="Resolve in_force(now, scope) from registry")
    sp_ws.add_argument("--rule", action="append", default=[], help="Explicit rule version (<rule_id>@<version>), repeatable")
    sp_ws.add_argument("--effect", action="append", required=True, help="Rule effect (<rule_id>:<effect>:<detail> or JSON), repeatable")

    sp_wv = work_sub.add_parser("verify", help="Verify a governed-work record or artifact fingerprint")
    _add_common_flags(sp_wv, suppress_default=True)
    sp_wv.add_argument("--record-id", help="Governed-work record UUIDv7")
    sp_wv.add_argument("--artifact-hash", help="Artifact SHA-256 fingerprint")
    sp_wv.add_argument("--mode", choices=["enforce", "audit"], default="enforce")

    sp_wp = work_sub.add_parser("papers", help="Render request-time Papers View for an artifact fingerprint")
    _add_common_flags(sp_wp, suppress_default=True)
    sp_wp.add_argument("fingerprint", help="Artifact SHA-256 fingerprint")
    sp_wp.add_argument("--format", choices=["text", "html", "json"], default="text")

    sp_wbr = work_sub.add_parser("by-rule", help="List every governed artifact citing a rule (artifacts_by_rule)")
    _add_common_flags(sp_wbr, suppress_default=True)
    sp_wbr.add_argument("rule_id", help="Standing rule ID")
    sp_wbr.add_argument("--version", type=int, help="Optional specific rule version")

    sp_rule = sub.add_parser("rule", help="V2 Standing Rule Registry commands (issue, supersede, revoke, resolve, in-force)")
    _add_common_flags(sp_rule, suppress_default=True)
    rule_sub = sp_rule.add_subparsers(dest="rule_command")

    sp_ri = rule_sub.add_parser("issue", help="Issue a new standing rule (named human issuer required)")
    _add_common_flags(sp_ri, suppress_default=True)
    sp_ri.add_argument("rule_id")
    sp_ri.add_argument("--statement", required=True)
    sp_ri.add_argument("--issuer-id", required=True)
    sp_ri.add_argument("--issuer-name", required=True)
    sp_ri.add_argument("--scope", action="append", required=True)
    sp_ri.add_argument("--classification", default="INTERNAL")

    sp_rs = rule_sub.add_parser("supersede", help="Supersede an existing rule with version + 1")
    _add_common_flags(sp_rs, suppress_default=True)
    sp_rs.add_argument("rule_id")
    sp_rs.add_argument("--statement", required=True)
    sp_rs.add_argument("--issuer-id", required=True)
    sp_rs.add_argument("--issuer-name", required=True)
    sp_rs.add_argument("--reason", default="")

    sp_rr = rule_sub.add_parser("revoke", help="Revoke a rule version (marks citing artifacts STALE at verify time)")
    _add_common_flags(sp_rr, suppress_default=True)
    sp_rr.add_argument("rule_id")
    sp_rr.add_argument("--version", type=int, required=True)
    sp_rr.add_argument("--reason", required=True)
    sp_rr.add_argument("--issuer-id", required=True)
    sp_rr.add_argument("--issuer-name", required=True)

    sp_rif = rule_sub.add_parser("in-force", help="List rule versions currently in force for a scope")
    _add_common_flags(sp_rif, suppress_default=True)
    sp_rif.add_argument("--scope", default="")
    sp_rif.add_argument("--at", default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check_mode:
        print(json.dumps({"ok": True, "package": "g1-pedigree", "check_mode": True}))
        return 0

    if not args.command:
        parser.print_help()
        return 0

    try:
        with PedigreeClient(args.url, api_key=args.api_key or None) as client:
            if args.command == "status":
                out: Any = client.healthz()
            elif args.command == "public-keys":
                out = {"keys": client.public_keys()}
            elif args.command == "evidence-verify":
                out = client.verify_evidence()
            elif args.command == "absence-report":
                out = client.absence_report()
            elif args.command == "verify":
                out = client.verify(
                    record_id=args.record_id,
                    content_sha256=args.content_sha256,
                    enforcement_mode=args.mode,
                    call_site=args.call_site,
                )
            elif args.command == "ancestry":
                out = client.ancestry(args.record_id)
            elif args.command == "descendants":
                out = client.descendants(args.source_ref)
            elif args.command == "revoke":
                out = client.revoke(args.source_ref, args.reason, args.human)
            elif args.command == "work":
                wc = WorkClient(client)
                if args.work_command == "sign":
                    out = wc.sign_work(
                        artifact_path=args.artifact_path,
                        artifact_hash=args.artifact_hash,
                        media_type=args.media_type,
                        locator=args.locator,
                        operation_class=args.op_class,
                        operation_summary=args.summary,
                        worker_id=args.worker_id,
                        worker_kind=args.worker_kind,
                        worker_name=args.worker_name,
                        scope=args.scope,
                        rules=_parse_rule_refs(args.rule) if args.rule else None,
                        effects=_parse_effects(args.effect),
                    )
                elif args.work_command == "verify":
                    out = wc.verify_work(
                        record_id=args.record_id,
                        artifact_fingerprint=args.artifact_hash,
                        enforcement_mode=args.mode,
                    )
                elif args.work_command == "papers":
                    out = wc.papers_view(args.fingerprint, fmt=args.format)
                    if isinstance(out, str):
                        print(out)
                        return 0
                elif args.work_command == "by-rule":
                    out = wc.artifacts_by_rule(args.rule_id, version=args.version)
                else:
                    parser.print_help()
                    return 1
            elif args.command == "rule":
                wc = WorkClient(client)
                if args.rule_command == "issue":
                    out = wc.issue_rule(
                        rule_id=args.rule_id,
                        statement=args.statement,
                        issuer_id=args.issuer_id,
                        issuer_name=args.issuer_name,
                        scope=args.scope,
                        classification=args.classification,
                    )
                elif args.rule_command == "supersede":
                    out = wc.supersede_rule(
                        rule_id=args.rule_id,
                        statement=args.statement,
                        issuer_id=args.issuer_id,
                        issuer_name=args.issuer_name,
                        reason=args.reason,
                    )
                elif args.rule_command == "revoke":
                    out = wc.revoke_rule(
                        rule_id=args.rule_id,
                        version=args.version,
                        reason=args.reason,
                        issuer_id=args.issuer_id,
                        issuer_name=args.issuer_name,
                    )
                elif args.rule_command == "in-force":
                    out = wc.in_force(scope=args.scope, at=args.at)
                else:
                    parser.print_help()
                    return 1
            else:
                parser.print_help()
                return 1

        print(json.dumps(out, indent=2))
        if args.command == "verify" and not out.get("allowed", False):
            return 2
        if args.command == "work" and args.work_command == "verify" and not out.get("allowed", False):
            return 2
        return 0
    except PedigreeError as exc:
        print(json.dumps({"error": str(exc), "status_code": exc.status_code}), file=sys.stderr)
        return 1
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
