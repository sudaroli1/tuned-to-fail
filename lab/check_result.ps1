# Reads the two Sysmon process-create events from the test and applies the EXACT logic
# of SigmaHQ rule 0ba1da6d (renamed highly-relevant binaries) to each, so we can see the
# baseline get flagged and the evasive variant slip through.
#
# Rule logic:  selection = OriginalFileName is one of the listed interpreter/LOLBin names
#              filter    = Image path ends with one of the allow-listed names
#              alert     = selection AND NOT filter
# (These lists are copied verbatim from the live rule YAML in .\rules\ .)

$selOriginalFileName = @(
  'certutil.exe','cmstp.exe','cscript.exe','IE4UINIT.EXE','finger.exe','mshta.exe',
  'msiexec.exe','msxsl.exe','powershell_ise.exe','powershell.exe','psexec.c','psexec.exe',
  'psexesvc.exe','pwsh.dll','reg.exe','regsvr32.exe','rundll32.exe','WerMgr','wmic.exe','wscript.exe'
)
$filterImageEndswith = @(
  '\certutil.exe','\cmstp.exe','\cscript.exe','\ie4uinit.exe','\finger.exe','\mshta.exe',
  '\msiexec.exe','\msxsl.exe','\powershell_ise.exe','\powershell.exe','\psexec.exe',
  '\psexec64.exe','\psexec64a.exe','\PSEXESVC.exe','\pwsh.exe','\reg.exe','\regsvr32.exe',
  '\rundll32.exe','\wermgr.exe','\wmic.exe','\wscript.exe'
)

function Get-Field($msg, $name) {
  foreach ($line in ($msg -split "`r?`n")) {
    if ($line -match ("^" + [regex]::Escape($name) + ":\s*(.*)$")) { return $Matches[1].Trim() }
  }
  return ''
}

$events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 500 |
  Where-Object { $_.Id -eq 1 -and $_.Message -match 'l3_rename_test' }

if (-not $events) { Write-Host 'No test events found. Re-run 02 first.'; return }

Write-Host ''
Write-Host ('{0,-18} {1,-18} {2}' -f 'ImageName','OriginalFileName','RULE 0ba1da6d')
Write-Host ('-' * 60)
foreach ($e in ($events | Sort-Object TimeCreated)) {
  $img = Get-Field $e.Message 'Image'
  $ofn = Get-Field $e.Message 'OriginalFileName'
  $imgName = Split-Path $img -Leaf
  $sel = $selOriginalFileName -contains $ofn
  $flt = $false
  foreach ($suf in $filterImageEndswith) { if ($img.ToLower().EndsWith($suf.ToLower())) { $flt = $true } }
  $verdict = if ($sel -and -not $flt) { 'ALERT  (detected)' } elseif ($sel -and $flt) { 'silent (EVADED - excluded by allow-list)' } else { 'no match' }
  Write-Host ('{0,-18} {1,-18} {2}' -f $imgName, $ofn, $verdict)
}
Write-Host ''
Write-Host 'Expected: defnotpwsh.exe -> ALERT ;  rundll32.exe -> silent (EVADED).'
