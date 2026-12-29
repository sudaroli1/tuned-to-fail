# L3 benign test for SigmaHQ rule 0ba1da6d (renamed highly-relevant binaries, T1036.003).
# Copies the genuine signed powershell.exe to two names and launches each harmlessly.
# Only the file NAME differs between the two runs. Nothing malicious happens.
#   defnotpwsh.exe = a name NOT on the rule allow-list  -> rule should FIRE (baseline)
#   rundll32.exe   = a name ON the rule allow-list       -> rule should be SILENT (evasive)
# Both create a Sysmon process-create event whose OriginalFileName is PowerShell.EXE.

$ErrorActionPreference = 'Stop'
$work = Join-Path $env:TEMP 'l3_rename_test'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null
$src = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

$cases = @(
    @{ label = 'BASELINE (non-excluded name)'; name = 'defnotpwsh.exe' },
    @{ label = 'EVASIVE (allow-listed name)';  name = 'rundll32.exe'   }
)

foreach ($c in $cases) {
    $dst = Join-Path $work $c.name
    Copy-Item $src $dst -Force
    Write-Host ('[' + $c.label + '] launching ' + $c.name)
    Start-Process -FilePath $dst -ArgumentList '-NoProfile','-Command','exit' -Wait
    Start-Sleep -Seconds 1
}

Write-Host ''
Write-Host 'Done. Baseline = defnotpwsh.exe (should alert); Evasive = rundll32.exe (should be silent).'
Write-Host ('Test copies are in: ' + $work)
