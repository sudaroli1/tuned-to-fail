# L3 lab — step 1: install Sysmon in the VM (run as Administrator, once).
# Defender-side instrumentation. Benign: Sysmon is a Microsoft Sysinternals tool.
# If the VM is network-isolated, download Sysmon + the config on the host first and
# copy them into this folder, then this script will use the local copies.

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$sysmon = Join-Path $here 'Sysmon64.exe'
$cfg    = Join-Path $here 'sysmonconfig.xml'

if (-not (Test-Path $sysmon)) {
    Write-Host "Downloading Sysmon..."
    Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile "$here\Sysmon.zip"
    Expand-Archive "$here\Sysmon.zip" -DestinationPath $here -Force
}
if (-not (Test-Path $cfg)) {
    Write-Host "Downloading a detection-oriented Sysmon config (SwiftOnSecurity)..."
    Invoke-WebRequest 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' -OutFile $cfg
}

Write-Host "Installing Sysmon with config..."
& $sysmon -accepteula -i $cfg
Write-Host "`nSysmon installed. Process-creation events (EID 1, incl. OriginalFileName)"
Write-Host "now log to:  Applications and Services Logs -> Microsoft-Windows-Sysmon/Operational"
Write-Host "Take a VirtualBox snapshot now: 'instrumented, clean'."
