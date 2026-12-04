## Summary
Brief summary of the changes in this PR.

## Checklist
- [ ] `go test -v -race ./...` passes
- [ ] `pytest -v tests/ conformance/` passes
- [ ] `python -m examples.verify_docker_stack` passes against Docker Compose demo stack
- [ ] No equivalence/fidelity claims introduced in docs or code (provenance, process, and authority only)
- [ ] Canonical environment variable names match across Go code, Docker Compose, Helm, and K8s manifests
