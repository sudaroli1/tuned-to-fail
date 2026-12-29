# L3 benign test for SigmaHQ rule 36480ae1 (Binary Rename, T1036.003).
# Copies the genuine signed net.exe to two names and launches each harmlessly.
# Only the NAME differs. Nothing malicious happens.
#   evilnet.exe = a name NOT on the rule allow-list  -> rule should FIRE (baseline)
#   netsh.exe   = a name ON the rule allow-list        -> rule should be SILENT (evasive)
# Both create a Sysmon process-create event whose OriginalFileName is net.exe.

$ErrorActionPreference = 'Stop'
$work = Join-Path $env:TEMP 'l3_rename_util'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null
$src = Join-Path $env:WINDIR 'System32\net.exe'

$cases = @(
    @{ label = 'BASELINE (non-excluded name)'; name = 'evilnet.exe' },
    @{ label = 'EVASIVE (allow-listed name)';  name = 'netsh.exe'   }
)

foreach ($c in $cases) {
    $dst = Join-Path $work $c.name
    Copy-Item $src $dst -Force
    Write-Host ('[' + $c.label + '] launching ' + $c.name)
    Start-Process -FilePath $dst -ArgumentList 'help' -Wait -WindowStyle Hidden
    Start-Sleep -Seconds 1
}

Write-Host ''
Write-Host 'Done. Baseline = evilnet.exe (should alert); Evasive = netsh.exe (should be silent).'
Write-Host ('Test copies are in: ' + $work)
