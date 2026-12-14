# Technical notes and evidence

Device: `USB\VID_2717&PID_4106\1.0` — **"MI WLAN Adapter"** (also listed as "Xiaomi 802.11n USB Wireless Adapter"), Xiaomi Mi WiFi USB adapter, MediaTek MT7601U (802.11n).
Test machine: Windows 11 Pro 10.0.26300 x64, VBS on, Code Integrity policy enforced, Secure Boot on, vulnerable-driver blocklist enabled.

## Why the vendor driver fails

The only driver published for `USB\VID_2717&PID_4106` is the MediaTek/Ralink `netr28ux.inf` package, version `5.01.18.0000` (2014-08-06; an older `5.01.10.0000` also exists). The Xiaomi official installer (`miwifi_setup_2.4.839.exe`) contains this package and binds correctly, but the kernel driver is rejected on load:

- `System` log, `Kernel-PnP` event 219: `The driver \Driver\netr28ux failed to load. Device: USB\VID_2717&PID_4106\1.0 Status: 0xC000026C.`
- `Microsoft-Windows-CodeIntegrity/Operational` event 3023: `The driver \Device\HarddiskVolume3\Windows\System32\drivers\netr28ux.sys is blocked from loading as the driver has been revoked by Microsoft.`
- Event 3089: PublisherName `MEDIATEK INC.`, Issuer `VeriSign Class 3 Code Signing 2010 CA`, NotValidBefore 2014-05-26, NotValidAfter 2017-06-24.
- Result in Device Manager: **Code 39** (`CM_PROB_DRIVER_FAILED_LOAD`); service `netr28ux` stopped; adapter "Not Present".

The binary is not on Microsoft's vulnerable-driver blocklist hash list; it is blocked because its legacy signing certificate chain is revoked/expired and Code Integrity enforces that under VBS + Secure Boot.

## Why the inbox driver works

`C:\Windows\INF\netr28ux.inf` is part of Windows:

- `Provider = %MSFT%`, `DriverVer = 08/14/2007, 5.01.22.0000`
- `netr28ux.sys` (2,224,128 bytes, FileVersion 5.01.22.0000) is signed by `CN=Microsoft Windows, O=Microsoft Corporation` and verifies as Valid; it loads without any Code Integrity event.
- The INF contains MT7601 sections (`OS61_RTWLANR_7601.ndi`, `..._C1/_C2/_C3/_C4...`), including the exact C3 section (`CalibrationOption_07.reg` + `FixAPBW20.reg`), but its models list only has other vendors' hardware IDs — not `USB\VID_2717&PID_4106`.

### Why simple approaches don't bind it

- `pnputil /add-driver <inbox inf> /install` — INF has no matching hardware ID.
- `UpdateDriverForPlugAndPlayDevicesW(..., INSTALLFLAG_FORCE)` — still requires a matching model; logs `No matching drivers found in single INF`, error `0xe0000228` ("There are no compatible drivers for this device").
- `pnputil /add-driver` on this Windows build has no `/force`; `devcon.exe` is not present.
- Editing the INF or its 2021 Microsoft Update Catalog cousin (`5.1.38.0`, which doesn't list the Xiaomi ID anyway) breaks the catalog signature and is rejected.

### What the script does instead

It performs the programmatic equivalent of Device Manager's **Update driver → Browse → Let me pick → (Show compatible hardware unchecked) → Have Disk** flow:

1. `SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES)` + `SetupDiOpenDeviceInfoW` for the device instance.
2. `SetupDiGetDeviceInstallParamsW` → set `Flags |= DI_ENUMSINGLEINF`, `FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS`, `DriverPath = C:\Windows\INF\netr28ux.inf` → `SetupDiSetDeviceInstallParamsW`.
3. `SetupDiBuildDriverInfoList(..., SPDIT_CLASSDRIVER)` enumerates all 237 models in the inbox INF. `SetupDiGetDriverInfoDetailW` gives each model's INF section; the script selects `OS61_RTWLANR_7601.ndi` with description `802.11n USB Wireless LAN Card`.
4. `SetupDiSetSelectedDriverW` + `DiInstallDevice` (from `newdev.dll`) installs the pre-staged inbox driver package on the device.
5. After install, the adapter's Net class registry key (`HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\<NNNN>`) gets the vendor RF settings from Xiaomi's original C3 section: `CalibrationOption = "00000111"` (REG_SZ), `FixAPBW20 = "1"` (REG_SZ); then `pnputil /restart-device`.
6. Legacy `netr28ux.inf` 5.1.18 package (`oemXX.inf` in the driver store) is deleted so PnP can't re-bind the revoked driver later.

Notes on the implementation details:

- `SP_DRVINFO_DETAIL_DATA_W` field offsets used on x64: `SectionName` at 32, `InfFileName` at 544, `cbSize = 1584`.
- `SetupDiGetClassDevsW` with the Net class GUID returned `ERROR_INVALID_DATA` (13) in testing; using `NULL` class + `DIGCF_ALLCLASSES` works.
- `DI_FLAGSEX_FILTERSIMILARDRIVERS` collapses models with identical description/manufacturer and hides the desired rows; the script does not set it.
- `DiInstallDevice` needs an elevated 64-bit process; the scripts enforce 64-bit and self-elevate (UAC).
- The script is idempotent: if the inbox 5.1.22 binding is already present and the device is OK, it skips the reinstall and only refreshes settings/verification.

## Result on the test machine

- Device: `802.11n USB Wireless LAN Card`, Status **OK**, `CM_PROB_NONE`.
- Driver: `netr28ux.inf`, `5.1.22.0`, provider `Microsoft`; loaded binary `C:\Windows\System32\drivers\netr28ux.sys` 5.01.22.0000, Valid signature (`CN=Microsoft Windows`).
- Service `netr28ux`: Running.
- Adapter interface "Wi-Fi 5" present; `netsh wlan show networks` listed 7 visible SSIDs; radio status Hardware On / Software On.
- No Code Integrity driver-block events after install.
- Legacy package `oem74.inf` (5.1.18.0) removed from the driver store.

## Other findings

- A DriverPack repack of the 2014 driver (`MediaTek-FORCED-8x64-2870_5.01.18-drp.zip`) has a typo in its INF on the Xiaomi line (`OS61_ RTWLANR_7601_C3.ndi` with a stray space), so it fails with "function driver was not specified", and its `netr28ux.sys` is the same revoked 2014 binary.
- Microsoft Update Catalog MediaTek 5.1.38.0 (2021-07-20) catalog INF only targets `VID_148F&7601/760A/760B`, `VID_0E8D&760A/760B`.
- MediaTek's `IS_Setup_ICS_011916_1.5.39.173.zip` download links (MediaTek CDN / mirrors) were dead or returned HTML error pages.
- Windows 11 has no inbox `mt7601usys.inf`; the inbox package is `netr28ux.inf` only.
