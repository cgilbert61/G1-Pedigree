"""One-command reproducible demo for G1 Pedigree (runs the 6 Acceptance Tests live)."""

from __future__ import annotations

import os
import sys

from examples.verify_docker_stack import main as verify_main


def main() -> int:
    os.environ.setdefault("SKIP_DOCKER_KILL", "true")
    return verify_main()


if __name__ == "__main__":
    raise SystemExit(main())
