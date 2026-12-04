"""Run all G1 Pedigree verification suites (Go tests, Python pytest/conformance, CLI check-mode)."""

from __future__ import annotations

import subprocess
import sys


def run_step(name: str, cmd: list[str]) -> None:
    print(f"\n=== [{name}] {' '.join(cmd)} ===")
    subprocess.run(cmd, check=True)


def main() -> int:
    run_step("Go Core Tests", ["go", "test", "-v", "./..."])
    run_step("Python SDK & Conformance", [sys.executable, "-m", "pytest", "-v", "tests/", "conformance/"])
    run_step("CLI Check Mode", [sys.executable, "-m", "g1_pedigree.cli", "--check-mode"])
    print("\n=== ALL STANDALONE VERIFICATIONS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
