"""Unit tests for G1 Pedigree V2 Governed-Work CLI and SDK."""

from __future__ import annotations

from g1_pedigree.cli import _parse_effects, _parse_rule_refs, build_parser


def test_parse_rule_refs_and_effects() -> None:
    refs = _parse_rule_refs(["R-001@1", "R-002@v2"])
    assert refs == [
        {"rule_id": "R-001", "version": 1},
        {"rule_id": "R-002", "version": 2},
    ]
    effs = _parse_effects([
        "R-001:removed:Removed vendor prices from section 3",
        '{"rule_id":"R-002","effect":"no-effect","detail":"No footer present"}',
    ])
    assert effs[0]["effect"] == "removed"
    assert effs[1]["rule_id"] == "R-002"


def test_pedigree_work_sign_cli_parsing() -> None:
    parser = build_parser()
    args = parser.parse_args([
        "work", "sign",
        "--artifact-hash", "a" * 64,
        "--media-type", "text/markdown",
        "--locator", "articles/2026-12-06/demo.md",
        "--op-class", "edit",
        "--summary", "Rebuilt article under standing rules",
        "--worker-id", "agent-1",
        "--worker-kind", "agent",
        "--worker-name", "Editorial Agent",
        "--scope", "article",
        "--effect", "R-001:removed:Removed vendor pricing",
    ])
    assert args.command == "work"
    assert args.work_command == "sign"
    assert args.scope == "article"
    assert args.op_class == "edit"
