#Requires -Version 5.1
<#
.SYNOPSIS
    Force-binds the Microsoft-signed inbox MT7601U driver (netr28ux 5.01.22.0) to a Xiaomi Mi WiFi USB adapter
    (USB\VID_2717&PID_4106) on Windows 11, fixing Code 28 / Code 39 caused by the revoked 2014 driver.

.DESCRIPTION
    The only vendor driver for USB\VID_2717&PID_4106 (MediaTek/Ralink netr28ux 5.01.18.0, 2014) is blocked from
    loading on current Windows 11 by Code Integrity ("driver has been revoked by Microsoft").

    Windows already contains a Microsoft-signed MT7601 driver: C:\Windows\INF\netr28ux.inf (5.01.22.0000, provider
    Microsoft). Its INF has a generic MT7601 model (section OS61_RTWLANR_7601.ndi) but no entry for the Xiaomi
    hardware ID. This script replicates Device Manager's "Have Disk / Show compatible hardware unchecked" flow via
    SetupAPI (DI_ENUMSINGLEINF + SetupDiBuildDriverInfoList + DiInstallDevice), installs that inbox model, applies
    the vendor RF registry values (CalibrationOption=00000111, FixAPBW20=1) and removes the legacy blocked package.

    No security settings are changed: Secure Boot, VBS, Code Integrity and test signing stay untouched.

.PARAMETER InstanceId
    Device instance ID. Default: USB\VID_2717&PID_4106\1.0

.PARAMETER InfPath
    Path to the inbox INF. Default: C:\Windows\INF\netr28ux.inf

.PARAMETER ModelSection
    INF model section to select. Default: OS61_RTWLANR_7601.ndi (generic MT7601 model in the inbox INF).

.PARAMETER ModelDescription
    Model description shown in the driver list (used only as a sanity check). Default: 802.11n USB Wireless LAN Card

.PARAMETER DryRun
    Only enumerate the INF models and show which one would be selected. Makes no changes; no admin needed.

.PARAMETER SkipRegTweaks
    Do not write CalibrationOption/FixAPBW20 to the adapter's driver registry key.

.PARAMETER SkipLegacyCleanup
    Do not delete legacy netr28ux 5.1.18/5.1.10 packages from the driver store.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\Install-InboxNetr28ux.ps1
#>
[CmdletBinding()]
param(
    [string]$InstanceId = 'USB\VID_2717&PID_4106\1.0',
    [string]$InfPath = 'C:\Windows\INF\netr28ux.inf',
    [string]$ModelSection = 'OS61_RTWLANR_7601.ndi',
    [string]$ModelDescription = '802.11n USB Wireless LAN Card',
    [switch]$DryRun,
    [switch]$SkipRegTweaks,
    [switch]$SkipLegacyCleanup
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$logPath = Join-Path $env:TEMP 'xiaomi-mt7601u-install.log'
function Write-Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line
    Add-Content -Path $logPath -Value $line -Encoding UTF8
}

function Quote-Arg {
    param([string]$Value)
    if ($Value -match '\s') { return '"' + $Value + '"' }
    return $Value
}

if (-not $DryRun -and -not (Test-Administrator)) {
    $fwd = @('-InstanceId', (Quote-Arg $InstanceId), '-InfPath', (Quote-Arg $InfPath), '-ModelSection', (Quote-Arg $ModelSection), '-ModelDescription', (Quote-Arg $ModelDescription))
    if ($SkipRegTweaks) { $fwd += '-SkipRegTweaks' }
    if ($SkipLegacyCleanup) { $fwd += '-SkipLegacyCleanup' }
    $code = Start-ElevatedScript -ScriptPath $PSCommandPath -Arguments $fwd
    if (Test-Path $logPath) { Get-Content $logPath | Select-Object -Last 100 }
    exit $code
}

Remove-Item $logPath -ErrorAction SilentlyContinue
Write-Log "=== Xiaomi MT7601U inbox-driver fix (DryRun=$DryRun) ==="

if ([IntPtr]::Size -ne 8) {
    Write-Log 'ERROR: run in 64-bit PowerShell (DiInstallDevice cannot run under WOW64).'
    exit 1
}
if (-not (Test-Path -LiteralPath $InfPath)) {
    Write-Log "ERROR: INF not found: $InfPath"
    exit 1
}
$device = Get-PnpDevice -InstanceId $InstanceId -ErrorAction SilentlyContinue
if (-not $device) {
    Write-Log "ERROR: device not found: $InstanceId"
    exit 1
}
Write-Log ("Device: {0} | Status={1} | Problem={2}" -f $device.FriendlyName, $device.Status, $device.Problem)

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class XiaomiMt7601SetupApi {
    [StructLayout(LayoutKind.Sequential)]
    public struct SP_DEVINFO_DATA {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SP_DEVINSTALL_PARAMS_W {
        public uint cbSize;
        public uint Flags;
        public uint FlagsEx;
        public IntPtr hwndParent;
        public IntPtr InstallMsgHandler;
        public IntPtr InstallMsgHandlerContext;
        public IntPtr FileQueue;
        public IntPtr ClassInstallReserved;
        public uint Reserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string DriverPath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SP_DRVINFO_DATA_V2_W {
        public uint cbSize;
        public uint DriverType;
        public IntPtr Reserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string MfgName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string ProviderName;
        public ulong DriverDate;
        public ulong DriverVersion;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr SetupDiGetClassDevsW(IntPtr ClassGuid, string Enumerator, IntPtr hwndParent, uint Flags);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiOpenDeviceInfoW(IntPtr DeviceInfoSet, string DeviceInstanceId, IntPtr hwndParent, uint OpenFlags, ref SP_DEVINFO_DATA DeviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiGetDeviceInstallParamsW(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, ref SP_DEVINSTALL_PARAMS_W DeviceInstallParams);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiSetDeviceInstallParamsW(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, ref SP_DEVINSTALL_PARAMS_W DeviceInstallParams);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiBuildDriverInfoList(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, uint DriverType);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiEnumDriverInfoW(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, uint DriverType, uint MemberIndex, ref SP_DRVINFO_DATA_V2_W DriverInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiGetDriverInfoDetailW(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, ref SP_DRVINFO_DATA_V2_W DriverInfoData, IntPtr DriverInfoDetailData, uint DriverInfoDetailDataSize, out uint RequiredSize);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiSetSelectedDriverW(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, ref SP_DRVINFO_DATA_V2_W DriverInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    public static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool DiInstallDevice(IntPtr hwndParent, IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, ref SP_DRVINFO_DATA_V2_W DriverInfoData, uint Flags, out bool NeedReboot);
}
"@

$DI_ENUMSINGLEINF = 0x00010000
$DI_FLAGSEX_ALLOWEXCLUDEDDRVS = 0x00000800
$SPDIT_CLASSDRIVER = 1
$DIGCF_ALLCLASSES = 0x00000004

$hdev = [XiaomiMt7601SetupApi]::SetupDiGetClassDevsW([IntPtr]::Zero, [NullString]::Value, [IntPtr]::Zero, $DIGCF_ALLCLASSES)
if ($hdev -eq [IntPtr](-1)) {
    Write-Log ("ERROR: SetupDiGetClassDevs failed, Win32 error {0}" -f [Runtime.InteropServices.Marshal]::GetLastWin32Error())
    exit 1
}

try {
    $did = New-Object XiaomiMt7601SetupApi+SP_DEVINFO_DATA
    $did.cbSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf([type][XiaomiMt7601SetupApi+SP_DEVINFO_DATA])
    if (-not [XiaomiMt7601SetupApi]::SetupDiOpenDeviceInfoW($hdev, $InstanceId, [IntPtr]::Zero, 0, [ref]$did)) {
        Write-Log ("ERROR: SetupDiOpenDeviceInfo failed, Win32 error {0}" -f [Runtime.InteropServices.Marshal]::GetLastWin32Error())
        exit 1
    }

    $params = New-Object XiaomiMt7601SetupApi+SP_DEVINSTALL_PARAMS_W
    $params.cbSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf([type][XiaomiMt7601SetupApi+SP_DEVINSTALL_PARAMS_W])
    if (-not [XiaomiMt7601SetupApi]::SetupDiGetDeviceInstallParamsW($hdev, [ref]$did, [ref]$params)) {
        Write-Log ("ERROR: SetupDiGetDeviceInstallParams failed, Win32 error {0}" -f [Runtime.InteropServices.Marshal]::GetLastWin32Error())
        exit 1
    }
    $params.Flags = $params.Flags -bor $DI_ENUMSINGLEINF
    $params.FlagsEx = $params.FlagsEx -bor $DI_FLAGSEX_ALLOWEXCLUDEDDRVS
    $params.DriverPath = $InfPath
    if (-not [XiaomiMt7601SetupApi]::SetupDiSetDeviceInstallParamsW($hdev, [ref]$did, [ref]$params)) {
        Write-Log ("ERROR: SetupDiSetDeviceInstallParams failed, Win32 error {0}" -f [Runtime.InteropServices.Marshal]::GetLastWin32Error())
        exit 1
    }

    if (-not [XiaomiMt7601SetupApi]::SetupDiBuildDriverInfoList($hdev, [ref]$did, [uint32]$SPDIT_CLASSDRIVER)) {
        Write-Log ("ERROR: SetupDiBuildDriverInfoList failed, Win32 error {0}" -f [Runtime.InteropServices.Marshal]::GetLastWin32Error())
        exit 1
    }

    $target = $null
    $found7601 = New-Object System.Collections.Generic.List[string]
    $idx = 0
    while ($true) {
        $drd = New-Object XiaomiMt7601SetupApi+SP_DRVINFO_DATA_V2_W
        $drd.cbSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf([type][XiaomiMt7601SetupApi+SP_DRVINFO_DATA_V2_W])
        if (-not [XiaomiMt7601SetupApi]::SetupDiEnumDriverInfoW($hdev, [ref]$did, [uint32]$SPDIT_CLASSDRIVER, [uint32]$idx, [ref]$drd)) { break }

        $buf = [Runtime.InteropServices.Marshal]::AllocHGlobal(8192)
        try {
            # x64 layout of SP_DRVINFO_DETAIL_DATA_W: cbSize=4+4, InfDate=8, CompatIDsOffset=4, CompatIDsLength=4,
            # pad=4, Reserved=8, SectionName[256] at 32, InfFileName[260] at 544, DrvDescription[256] at 1064,
            # HardwareID at 1576, sizeof = 1584.
            [Runtime.InteropServices.Marshal]::WriteInt32($buf, 1584)
            $req = [uint32]0
            $okDetail = [XiaomiMt7601SetupApi]::SetupDiGetDriverInfoDetailW($hdev, [ref]$did, [ref]$drd, $buf, 8192, [ref]$req)
            if ($okDetail) {
                $sec = [Runtime.InteropServices.Marshal]::PtrToStringUni([IntPtr]::Add($buf, 32))
                if ($sec -match '7601') { $found7601.Add($sec) }
                if (($null -eq $target) -and ($sec -ieq $ModelSection) -and ($drd.Description -eq $ModelDescription)) {
                    $target = $drd
                    $targetIndex = $idx
                }
            }
        } finally {
            [Runtime.InteropServices.Marshal]::FreeHGlobal($buf)
        }
        $idx++
    }
    Write-Log ("Enumerated {0} models from {1}" -f $idx, $InfPath)
    if ($null -eq $target) {
        $sections = ($found7601 | Select-Object -Unique) -join ', '
        Write-Log ("ERROR: model section '{0}' with description '{1}' was not found. MT7601 sections present: {2}" -f $ModelSection, $ModelDescription, $sections)
        exit 1
    }
    Write-Log ("Selected model: index={0} desc='{1}' mfg='{2}' provider='{3}' section='{4}'" -f $targetIndex, $target.Description, $target.MfgName, $target.ProviderName, $ModelSection)

    if ($DryRun) {
        Write-Log 'DryRun: no changes were made.'
        exit 0
    }

    $infProp = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue
    $verProp = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue
    $already = ($infProp.Data -ieq 'netr28ux.inf') -and ($verProp.Data -like '5.1.22*')
    if ($already -and $device.Status -eq 'OK' -and $device.Problem -eq 'CM_PROB_NONE') {
        Write-Log "Inbox netr28ux 5.1.22 driver is already bound and the device is OK; skipping driver install."
    } else {
        if (-not $already) {
            if (-not [XiaomiMt7601SetupApi]::SetupDiSetSelectedDriverW($hdev, [ref]$did, [ref]$target)) {
                Write-Log ("WARNING: SetupDiSetSelectedDriver returned false, Win32 error {0} (continuing with DiInstallDevice)" -f [Runtime.InteropServices.Marshal]::GetLastWin32Error())
            }
            $needReboot = $false
            $ok = [XiaomiMt7601SetupApi]::DiInstallDevice([IntPtr]::Zero, $hdev, [ref]$did, [ref]$target, 0, [ref]$needReboot)
            $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            Write-Log ("DiInstallDevice: result={0} err={1} needReboot={2}" -f $ok, $err, $needReboot)
            if (-not $ok) {
                Write-Log 'ERROR: DiInstallDevice failed.'
                exit 1
            }
        } else {
            Write-Log 'Inbox netr28ux is bound but device is not OK; trying DiInstallDevice again.'
            $needReboot = $false
            $ok = [XiaomiMt7601SetupApi]::DiInstallDevice([IntPtr]::Zero, $hdev, [ref]$did, [ref]$target, 0, [ref]$needReboot)
            $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            Write-Log ("DiInstallDevice: result={0} err={1} needReboot={2}" -f $ok, $err, $needReboot)
            if (-not $ok) { exit 1 }
        }
    }
} finally {
    [void][XiaomiMt7601SetupApi]::SetupDiDestroyDeviceInfoList($hdev)
}

if (-not $SkipRegTweaks) {
    $adapter = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.PnPDeviceID -ieq $InstanceId } | Select-Object -First 1
    if ($adapter -and $adapter.InterfaceGuid) {
        $wantGuid = $adapter.InterfaceGuid.ToUpperInvariant()
        $classRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
        $targetKey = $null
        Get-ChildItem $classRoot -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($p.NetCfgInstanceId -and ($p.NetCfgInstanceId.ToUpperInvariant() -eq $wantGuid)) { $targetKey = $_.PSPath }
        }
        if ($targetKey) {
            Set-ItemProperty -Path $targetKey -Name 'CalibrationOption' -Value '00000111' -Type String -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $targetKey -Name 'FixAPBW20' -Value '1' -Type String -ErrorAction SilentlyContinue
            $p = Get-ItemProperty $targetKey -ErrorAction SilentlyContinue
            Write-Log ("Registry tweaks on {0}: CalibrationOption={1} FixAPBW20={2}" -f $targetKey, $p.CalibrationOption, $p.FixAPBW20)
        } else {
            Write-Log "WARNING: class registry key for adapter GUID $wantGuid not found; skipped RF registry tweaks."
        }
    } else {
        Write-Log 'WARNING: network adapter instance not found; skipped RF registry tweaks.'
    }
}

$restart = & pnputil.exe /restart-device $InstanceId 2>&1
$restart | ForEach-Object { Write-Log ("pnputil: {0}" -f $_) }
Start-Sleep -Seconds 2

if (-not $SkipLegacyCleanup) {
    $enumOut = & pnputil.exe /enum-drivers 2>&1
    $cur = @{}
    $blocks = @()
    foreach ($line in $enumOut) {
        if ($line -match '^\s*Published Name:\s*(.+?)\s*$') {
            if ($cur.Count -gt 0) { $blocks += , $cur }
            $cur = @{ Published = $Matches[1] }
        } elseif ($cur.Count -gt 0 -and $line -match '^\s*Original Name:\s*(.+?)\s*$') { $cur.Original = $Matches[1] }
        elseif ($cur.Count -gt 0 -and $line -match '^\s*Driver Version:\s*(.+?)\s*$') { $cur.Version = $Matches[1] }
        elseif ($cur.Count -gt 0 -and $line -match '^\s*Provider Name:\s*(.+?)\s*$') { $cur.Provider = $Matches[1] }
    }
    if ($cur.Count -gt 0) { $blocks += , $cur }
    $legacy = $blocks | Where-Object { $_.Original -ieq 'netr28ux.inf' -and $_.Version -match '5\.1\.(18|10)\.' -and $_.Provider -match 'MediaTek' }
    foreach ($pkg in $legacy) {
        Write-Log ("Removing legacy package {0} ({1} {2})" -f $pkg.Published, $pkg.Original, $pkg.Version)
        & pnputil.exe /delete-driver $pkg.Published 2>&1 | ForEach-Object { Write-Log ("pnputil: {0}" -f $_) }
    }
}

Write-Log '--- verification ---'
$d = Get-PnpDevice -InstanceId $InstanceId -ErrorAction SilentlyContinue
Write-Log ("Device: {0} | Status={1} | Problem={2}" -f $d.FriendlyName, $d.Status, $d.Problem)
Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath', 'DEVPKEY_Device_DriverVersion', 'DEVPKEY_Device_DriverProvider' -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Log ("{0} = {1}" -f $_.KeyName, $_.Data) }
$svc = Get-Service netr28ux -ErrorAction SilentlyContinue
Write-Log ("Service netr28ux: {0}" -f $svc.Status)
$nics = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.PnPDeviceID -ieq $InstanceId }
foreach ($n in $nics) { Write-Log ("Adapter: {0} | {1} | {2}" -f $n.Name, $n.InterfaceDescription, $n.Status) }
$ci = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = (Get-Date).AddMinutes(-3) } -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in 3023, 3033 }
Write-Log ("Code Integrity driver blocks in last 3 min: {0}" -f @($ci).Count)

if ($d.Status -eq 'OK' -and $d.Problem -eq 'CM_PROB_NONE') {
    Write-Log 'SUCCESS: adapter is working. Connect via the normal Windows Wi-Fi UI.'
    exit 0
}
Write-Log 'FAILED: device is not OK after installation. See log above.'
exit 1
