#Requires -Version 5.1
<#
.SYNOPSIS
    Removes legacy netr28ux 5.01.18/5.01.10 driver packages (Xiaomi MI WLAN Adapter) from the Windows driver store.

.DESCRIPTION
    The 2014 Xiaomi/MediaTek netr28ux driver (5.01.18.0000) for USB\VID_2717&PID_4106 is blocked from loading on
    Windows 11 (revoked signing certificate). If it is still staged in the driver store as oemXX.inf, Windows may
    re-bind it to the adapter later and break Wi-Fi again. This script deletes those legacy packages.

    The inbox Microsoft-signed netr28ux 5.01.22.0 package is NOT touched.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\Remove-LegacyDriver.ps1
#>
[CmdletBinding()]
param(
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$logPath = Join-Path $env:TEMP 'xiaomi-mt7601u-legacy-cleanup.log'
function Write-Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line
    Add-Content -Path $logPath -Value $line -Encoding UTF8
}

if (-not $DryRun -and -not (Test-Administrator)) {
    $fwd = @()
    if ($DryRun) { $fwd += '-DryRun' }
    $code = Start-ElevatedScript -ScriptPath $PSCommandPath -Arguments $fwd
    if (Test-Path $logPath) { Get-Content $logPath | Select-Object -Last 60 }
    exit $code
}

Remove-Item $logPath -ErrorAction SilentlyContinue

# Parse pnputil /enum-drivers output into blocks and find legacy netr28ux packages.
$output = & pnputil.exe /enum-drivers 2>&1
$blocks = @()
$current = @{}
foreach ($line in $output) {
    if ($line -match '^\s*Published Name:\s*(.+?)\s*$') {
        if ($current.Count -gt 0) { $blocks += , $current }
        $current = @{ Published = $Matches[1] }
    } elseif ($current.Count -gt 0 -and $line -match '^\s*Original Name:\s*(.+?)\s*$') {
        $current.Original = $Matches[1]
    } elseif ($current.Count -gt 0 -and $line -match '^\s*Driver Version:\s*(.+?)\s*$') {
        $current.Version = $Matches[1]
    } elseif ($current.Count -gt 0 -and $line -match '^\s*Provider Name:\s*(.+?)\s*$') {
        $current.Provider = $Matches[1]
    }
}
if ($current.Count -gt 0) { $blocks += , $current }

$legacy = $blocks | Where-Object {
    $_.Original -ieq 'netr28ux.inf' -and $_.Version -match '5\.1\.(18|10)\.' -and $_.Provider -match 'MediaTek'
}

if (-not $legacy) {
    Write-Log 'No legacy netr28ux 5.1.18/5.1.10 package found in the driver store.'
    exit 0
}

$exitCode = 0
foreach ($pkg in $legacy) {
    Write-Log ("Legacy package: {0} (Original={1}, Version={2}, Provider={3})" -f $pkg.Published, $pkg.Original, $pkg.Version, $pkg.Provider)
    if ($DryRun) { continue }
    $del = & pnputil.exe /delete-driver $pkg.Published 2>&1
    $del | ForEach-Object { Write-Log ("pnputil: {0}" -f $_) }
    if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
}
if ($DryRun) { Write-Log 'DryRun: nothing was deleted.' }
exit $exitCode
