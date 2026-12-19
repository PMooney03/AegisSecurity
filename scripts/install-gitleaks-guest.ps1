$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$vm = "sentinel-analysis"
$passFile = Join-Path $root "data\sandbox\guest.pass"
$binary = Join-Path $root "data\sandbox\tools\gitleaks-linux\gitleaks"
$license = Join-Path $root "data\sandbox\tools\gitleaks-linux\LICENSE"
$readme = Join-Path $root "data\sandbox\tools\gitleaks-linux\README.md"
$config = Join-Path $root "data\sandbox\tools\gitleaks-linux\gitleaks.toml"

if (-not (Get-Command VBoxManage -ErrorAction SilentlyContinue)) { throw "VBoxManage is not on PATH." }
if (-not (Test-Path $passFile)) { throw "guest.pass is missing." }
if (-not (Test-Path $binary)) { throw "Verified Gitleaks Linux binary is missing." }
if (-not (Test-Path $config)) { throw "Gitleaks rules file is missing." }

function Invoke-VBox {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$VBoxArgs)
    $ErrorActionPreference = "Continue"
    $lines = @(& VBoxManage @VBoxArgs 2>&1 | ForEach-Object { "$_" })
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($lines -join "`n") }
}

$info = Invoke-VBox showvminfo $vm --machinereadable
if ($info.Code -ne 0) { throw $info.Text }
if ($info.Text -notmatch 'nic1="none"') { throw "Refusing to continue because the analysis VM has a network adapter." }

$powered = Invoke-VBox controlvm $vm poweroff
if ($powered.Code -ne 0 -and $powered.Text -notmatch "not currently running|invalid machine state|powered off") {
    throw $powered.Text
}
Start-Sleep -Seconds 3

$start = Invoke-VBox startvm $vm --type headless
if ($start.Code -ne 0) { throw $start.Text }

$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    $add = Invoke-VBox guestproperty get $vm /VirtualBox/GuestAdd/Version
    $os = Invoke-VBox guestproperty get $vm /VirtualBox/GuestInfo/OS/Product
    if ($add.Text -match "Value:" -and $os.Text -match "Value:") { $ready = $true; break }
    Start-Sleep -Seconds 3
}
if (-not $ready) {
    Invoke-VBox controlvm $vm poweroff | Out-Null
    throw "Guest Additions did not become ready."
}

$mkdir = Invoke-VBox guestcontrol $vm mkdir --parents --username sentinel --passwordfile $passFile /opt/sentinel/bin
if ($mkdir.Code -ne 0) {
    Invoke-VBox controlvm $vm poweroff | Out-Null
    throw $mkdir.Text
}

foreach ($pair in @(
    @($binary, "/opt/sentinel/bin/gitleaks"),
    @($config, "/opt/sentinel/bin/gitleaks.toml"),
    @($license, "/opt/sentinel/bin/LICENSE"),
    @($readme, "/opt/sentinel/bin/README.md")
)) {
    $copy = Invoke-VBox guestcontrol $vm copyto --username sentinel --passwordfile $passFile $pair[0] $pair[1]
    if ($copy.Code -ne 0) {
        Invoke-VBox controlvm $vm poweroff | Out-Null
        throw $copy.Text
    }
}

$chmod = Invoke-VBox guestcontrol $vm run --username sentinel --passwordfile $passFile --exe /bin/chmod --timeout 30000 -- +x /opt/sentinel/bin/gitleaks
Invoke-VBox guestcontrol $vm run --username sentinel --passwordfile $passFile --exe /bin/sync --timeout 30000 | Out-Null
if ($chmod.Code -ne 0) {
    Invoke-VBox controlvm $vm poweroff | Out-Null
    throw $chmod.Text
}

$version = Invoke-VBox guestcontrol $vm run --username sentinel --passwordfile $passFile --exe /opt/sentinel/bin/gitleaks --timeout 30000 --wait-stdout --wait-stderr -- version
if ($version.Code -ne 0) {
    Invoke-VBox controlvm $vm poweroff | Out-Null
    throw $version.Text
}
Write-Output ("Guest Gitleaks: " + $version.Text.Trim())

$note = @"
Gitleaks 8.30.1 uses the official default rules copied to /opt/sentinel/bin/gitleaks.toml.
The same rules are also built into the official binary.
No separate sample files or public sample collections were copied.
"@
$notePath = Join-Path $env:TEMP "gitleaks-rules-note.txt"
[System.IO.File]::WriteAllText($notePath, $note)
$noteCopy = Invoke-VBox guestcontrol $vm copyto --username sentinel --passwordfile $passFile $notePath /opt/sentinel/bin/RULES.txt
if ($noteCopy.Code -ne 0) {
    Invoke-VBox controlvm $vm poweroff | Out-Null
    throw $noteCopy.Text
}

$off = Invoke-VBox controlvm $vm poweroff
Start-Sleep -Seconds 4
$after = Invoke-VBox showvminfo $vm --machinereadable
if ($after.Text -notmatch 'nic1="none"') { throw "Network adapter appeared during Gitleaks install." }
if ($after.Text -notmatch 'VMState="poweroff"') { throw "Analysis VM did not power off after Gitleaks install." }

$snapshot = Invoke-VBox snapshot $vm take clean-phase5 --description "Phase 5 offline Gitleaks and guest analysis agent"
if ($snapshot.Code -ne 0) { throw $snapshot.Text }
$renameOld = Invoke-VBox snapshot $vm edit clean --name clean-pre-gitleaks
if ($renameOld.Code -ne 0) { throw $renameOld.Text }
$renameNew = Invoke-VBox snapshot $vm edit clean-phase5 --name clean
if ($renameNew.Code -ne 0) { throw $renameNew.Text }
$raw = Invoke-VBox snapshot $vm list --machinereadable
if ($raw.Code -ne 0) { throw $raw.Text }
$uuid = ""
foreach ($line in ($raw.Text -split "`n")) {
    if ($line -match '^CurrentSnapshotUUID="(.+)"') { $uuid = $Matches[1] }
}
$record = @{
    vm = $vm
    recorded = (Get-Date).ToUniversalTime().ToString("o")
    listing = $raw.Text
    uuid = $uuid
} | ConvertTo-Json
$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText((Join-Path $root "data\sandbox\clean-snapshot.json"), $record, $utf8)
Write-Output "Snapshot clean recorded without a network adapter. UUID $uuid"
