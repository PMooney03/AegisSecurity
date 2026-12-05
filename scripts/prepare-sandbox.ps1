$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$sandboxDir = Join-Path $root "sandbox"
$dest = Join-Path $root "data\sandbox"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$passFile = Join-Path $dest "guest.pass"
if (-not (Get-Command vagrant -ErrorAction SilentlyContinue)) { throw "Vagrant is not on PATH." }
if (-not (Get-Command VBoxManage -ErrorAction SilentlyContinue)) { throw "VBoxManage is not on PATH." }

function Write-GuestPassword([string]$Value) {
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($passFile, $Value, $utf8)
}

function Get-GuestPassword {
    if (Test-Path $passFile) {
        $password = (Get-Content -Raw $passFile).Trim()
    } else {
        $chars = [char[]]((48..57) + (65..90) + (97..122))
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $bytes = New-Object byte[] 24
        $rng.GetBytes($bytes)
        $password = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    }
    Write-GuestPassword $password
    return $password
}

Set-Location $sandboxDir
$status = & vagrant status --machine-readable
if ($LASTEXITCODE -ne 0) { throw "vagrant status failed" }
$created = $status -match ",state,not_created"
$running = $status -match ",state,running"
if (-not $running) {
    $info = ""
    if (-not $created) {
        $ErrorActionPreference = "Continue"
        $info = (& VBoxManage showvminfo sentinel-analysis --machinereadable 2>&1 | Out-String)
        $ErrorActionPreference = "Stop"
    }
    $alreadyIsolated = ($info -match 'nic1="none"') -and (Test-Path (Join-Path $dest "clean-snapshot.json"))
    if ($alreadyIsolated) {
        Write-Output "Sandbox is already isolated. guest.pass is in data\sandbox."
        exit 0
    }
    & vagrant up
    if ($LASTEXITCODE -ne 0) { throw "vagrant up failed" }
}

& vagrant provision
if ($LASTEXITCODE -ne 0) { throw "vagrant provision failed" }
$password = Get-GuestPassword
& vagrant ssh -c "echo sentinel:$password | sudo chpasswd; sudo usermod -U sentinel; sudo usermod -s /bin/bash sentinel"
if ($LASTEXITCODE -ne 0) { throw "Could not set the sentinel password" }
& (Join-Path $PSScriptRoot "isolate-sandbox.ps1")
