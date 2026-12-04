"""G1 Pedigree Operator & Pipeline CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from g1_pedigree.client import PedigreeClient, PedigreeError


def _add_common_flags(p: argparse.ArgumentParser, suppress_default: bool = False) -> None:
    default_url = argparse.SUPPRESS if suppress_default else os.environ.get("PEDIGREE_URL", "http://localhost:8090")
    default_key = argparse.SUPPRESS if suppress_default else os.environ.get("PEDIGREE_API_KEY", "")
    p.add_argument("--url", default=default_url, help="G1 Pedigree core base URL")
    p.add_argument("--api-key", default=default_key, help="API key for authenticated routes")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="g1-pedigree",
        description="G1 Pedigree — Cryptographic derivation-record CLI (G1163RT Security Labs)",
    )
    _add_common_flags(parser, suppress_default=False)
    parser.add_argument("--check-mode", action="store_true", help="Verify CLI and SDK installation without network calls")

    sub = parser.add_subparsers(dest="command")

    for name, help_text in [
        ("status", "Check g1-pedigree-core health and WORM log status"),
        ("public-keys", "List active and retired-verifying public keys"),
        ("evidence-verify", "Verify WORM evidence log hash chain and signatures"),
        ("absence-report", "Display shadow-pipeline absence report"),
    ]:
        sp = sub.add_parser(name, help=help_text)
        _add_common_flags(sp, suppress_default=True)

    sp_ver = sub.add_parser("verify", help="Verify a derivation record or store locator")
    _add_common_flags(sp_ver, suppress_default=True)
    sp_ver.add_argument("--record-id", help="Derivation record UUIDv7")
    sp_ver.add_argument("--content-sha256", help="Optional derivative SHA-256 fingerprint")
    sp_ver.add_argument("--mode", choices=["enforce", "audit"], default="enforce")
    sp_ver.add_argument("--call-site", choices=["admission", "use"], default="use")

    sp_anc = sub.add_parser("ancestry", help="Inspect full ancestry tree for a derivation record")
    _add_common_flags(sp_anc, suppress_default=True)
    sp_anc.add_argument("record_id", help="Derivation record UUIDv7")

    sp_desc = sub.add_parser("descendants", help="List every descendant of a source reference")
    _add_common_flags(sp_desc, suppress_default=True)
    sp_desc.add_argument("source_ref", help="Source ref (e.g. docket_record:doc-1 or record_id)")

    sp_rev = sub.add_parser("revoke", help="Revoke a source or derivative and trigger cascade")
    _add_common_flags(sp_rev, suppress_default=True)
    sp_rev.add_argument("source_ref", help="Source ref to revoke")
    sp_rev.add_argument("--reason", required=True, help="Revocation reason")
    sp_rev.add_argument("--human", required=True, help="Authorizing human identifier")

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
                out = client.healthz()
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
            else:
                parser.print_help()
                return 1
        print(json.dumps(out, indent=2))
        if args.command == "verify" and not out.get("allowed", False):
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
