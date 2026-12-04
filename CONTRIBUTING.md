# Contributing to G1 Pedigree

1. Run Go tests with the race detector: `go test -v -race ./...`
2. Run Python unit and conformance tests: `pytest -v tests/ conformance/`
3. Verify the Docker stack end-to-end: `docker compose --profile demo up -d --build && python examples/verify_docker_stack.py`
4. Preserve all normative fences in [spec/DERIVATION_RECORD_V1.md](spec/DERIVATION_RECORD_V1.md) — never introduce semantic equivalence/fidelity claims in docs or code.
