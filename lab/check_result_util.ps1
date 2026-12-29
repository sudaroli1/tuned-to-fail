# Reads the two Sysmon process-create events from 02b and applies the EXACT logic of
# SigmaHQ rule 36480ae1 (Binary Rename) to each. Lists copied verbatim from the live rule.
#   selection = OriginalFileName is one of the listed utility names
#   filter    = Image path ends with one of the allow-listed names
#   alert     = selection AND NOT filter

$selOriginalFileName = @(
  'Cmd.Exe','CONHOST.EXE','7z.exe','7za.exe','7zr.exe','WinRAR.exe','wevtutil.exe',
  'net.exe','net1.exe','netsh.exe','InstallUtil.exe'
)
$filterImageEndswith = @(
  '\cmd.exe','\conhost.exe','\7z.exe','\7za.exe','\7zr.exe','\WinRAR.exe','\wevtutil.exe',
  '\net.exe','\net1.exe','\netsh.exe','\InstallUtil.exe'
)

function Get-Field($msg, $name) {
  foreach ($line in ($msg -split "`r?`n")) {
    if ($line -match ("^" + [regex]::Escape($name) + ":\s*(.*)$")) { return $Matches[1].Trim() }
  }
  return ''
}

$events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 500 |
  Where-Object { $_.Id -eq 1 -and $_.Message -match 'l3_rename_util' }

if (-not $events) { Write-Host 'No test events found. Re-run 02b first.'; return }

Write-Host ''
Write-Host ('{0,-18} {1,-18} {2}' -f 'ImageName','OriginalFileName','RULE 36480ae1')
Write-Host ('-' * 62)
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
Write-Host 'Expected: evilnet.exe -> ALERT ;  netsh.exe -> silent (EVADED).'
