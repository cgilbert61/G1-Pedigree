@echo off
setlocal
echo [G1 Pedigree] Building and starting Docker demo stack (core + pgvector + qdrant)...
docker compose --profile demo up -d --build
if errorlevel 1 (
    echo [ERROR] Docker Compose failed.
    exit /b 1
)
echo [G1 Pedigree] Waiting for http://localhost:8090/healthz ...
powershell -NoProfile -Command "for ($i=0; $i -lt 30; $i++) { try { $r = Invoke-RestMethod http://localhost:8090/healthz; if ($r.status -eq 'ok') { Write-Host '[OK] G1 Pedigree Core is healthy:' ($r | ConvertTo-Json -Compress); exit 0 } } catch {}; Start-Sleep -Seconds 2 }; Write-Error 'Timed out waiting for G1 Pedigree Core'; exit 1"
echo [G1 Pedigree] Console UI: http://localhost:8090/
endlocal
