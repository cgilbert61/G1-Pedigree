#!/usr/bin/env bash
set -euo pipefail
echo "[G1 Pedigree] Building and starting Docker demo stack (core + pgvector + qdrant)..."
docker compose --profile demo up -d --build
echo "[G1 Pedigree] Waiting for http://localhost:8090/healthz ..."
for i in $(seq 1 30); do
  if curl -sf http://localhost:8090/healthz >/dev/null 2>&1; then
    echo "[OK] G1 Pedigree Core is healthy!"
    curl -s http://localhost:8090/healthz
    echo ""
    echo "[G1 Pedigree] Console UI: http://localhost:8090/"
    exit 0
  fi
  sleep 2
done
echo "[ERROR] Timed out waiting for G1 Pedigree Core" >&2
exit 1
