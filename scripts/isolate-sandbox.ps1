$ErrorActionPreference = "Stop"
$vm = "sentinel-analysis"
if (-not (Get-Command VBoxManage -ErrorAction SilentlyContinue)) { throw "VBoxManage is not on PATH." }

function Invoke-VBox {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$VBoxArgs)
    $ErrorActionPreference = "Continue"
    $lines = @(& VBoxManage @VBoxArgs 2>&1 | ForEach-Object { "$_" })
    [pscustomobject]@{
        Code = $LASTEXITCODE
        Text = ($lines -join "`n")
    }
}

$powered = Invoke-VBox controlvm $vm poweroff
if ($powered.Code -ne 0 -and $powered.Text -notmatch "not currently running|invalid machine state|powered off") {
    Write-Output $powered.Text
}
Start-Sleep -Seconds 4

foreach ($command in @(
    @("modifyvm", $vm, "--nic1", "none", "--nic2", "none", "--nic3", "none", "--nic4", "none"),
    @("modifyvm", $vm, "--clipboard-mode", "disabled", "--draganddrop", "disabled", "--usb", "off")
)) {
    $result = Invoke-VBox @command
    if ($result.Code -ne 0) { throw $result.Text }
}

Invoke-VBox snapshot $vm delete clean | Out-Null
$snapshot = Invoke-VBox snapshot $vm take clean --description "Isolated clean analysis snapshot"
if ($snapshot.Code -ne 0) { throw $snapshot.Text }

$raw = Invoke-VBox snapshot $vm list --machinereadable
if ($raw.Code -ne 0) { throw $raw.Text }
$root = Split-Path $PSScriptRoot -Parent
$dest = Join-Path $root "data\sandbox"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$record = @{
    vm = $vm
    recorded = (Get-Date).ToUniversalTime().ToString("o")
    listing = $raw.Text
} | ConvertTo-Json
$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText((Join-Path $dest "clean-snapshot.json"), $record, $utf8)
Write-Output "Snapshot clean recorded. Do not run vagrant up again unless you intend to rebuild and re-isolate the VM."
