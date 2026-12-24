$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path .env)) { throw "Copy .env.example to .env and set the administrator password before starting." }

function Test-Listen([int]$Port) {
    return [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
}

function Wait-Until([scriptblock]$Probe, [int]$Seconds, [string]$Failure) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        if (& $Probe) { return }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    throw $Failure
}

docker compose up -d postgres
Wait-Until { docker compose exec -T postgres pg_isready -U sentinel | Out-Null; $LASTEXITCODE -eq 0 } 60 "PostgreSQL did not become ready on 127.0.0.1:5432."

if (-not (Test-Listen 8000)) {
    Set-Location backend
    Start-Process -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "-m","uvicorn","app.main:app","--host","127.0.0.1","--port","8000" -WorkingDirectory (Get-Location)
    Set-Location ..
}

Wait-Until {
    try {
        $script:health = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 3
        return $true
    } catch {
        return $false
    }
} 90 "The API did not answer /api/health on 127.0.0.1:8000."

if (-not $health) { throw "The API health check returned no document." }
Write-Output ("API health status={0} database={1} synthetic_only={2} recovery_blocked={3} ready_for_analysis={4}" -f $health.status, $health.database, $health.synthetic_only, $health.recovery_blocked, $health.ready_for_analysis)
if ($health.recovery_blocked) {
    Write-Output "New sandbox investigations stay blocked until crash recovery verifies cleanup and isolation."
}
if ($health.status -eq "error") {
    throw "API health reported an error. Aegis Security did not start as ready."
}

if (-not (Test-Listen 5173)) {
    Set-Location frontend
    Start-Process -FilePath "npm" -ArgumentList "run","dev" -WorkingDirectory (Get-Location)
    Set-Location ..
}

Write-Output "API http://127.0.0.1:8000  UI http://127.0.0.1:5173"
Write-Output "Health reports operator status. A reachable API is not the same as verified scanners or complete coverage."
