$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path .env)) { throw "Copy .env.example to .env and set SENTINEL_ADMIN_PASSWORD before starting." }
docker compose up -d postgres
Set-Location backend
Start-Process -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "-m","uvicorn","app.main:app","--host","127.0.0.1","--port","8000" -WorkingDirectory (Get-Location)
Set-Location ..\frontend
Start-Process -FilePath "npm" -ArgumentList "run","dev" -WorkingDirectory (Get-Location)
Write-Output "API http://127.0.0.1:8000  UI http://127.0.0.1:5173"
