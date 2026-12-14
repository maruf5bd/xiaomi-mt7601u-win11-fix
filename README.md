# Xiaomi Mi WiFi USB Adapter — "MI WLAN Adapter" (MT7601U) — Windows 11 fix

Fix for the **Xiaomi Mi WiFi USB adapter** — shown in Windows as **"MI WLAN Adapter"** (after driver install: **"Xiaomi 802.11n USB Wireless Adapter"**) — `USB\VID_2717&PID_4106`, MediaTek MT7601U, 802.11n, showing **Code 28 / Code 39** on Windows 11, where the official Xiaomi 2014 driver cannot load because its signature was revoked by Microsoft.

The fix binds the **Microsoft-signed inbox MT7601 driver** (`netr28ux.inf`, 5.01.22.0) that is already present in the Windows driver store — no security weakening, no test signing, no Secure Boot changes, no third-party downloads.

## The problem

| | |
|---|---|
| Device name (no driver / Xiaomi driver) | **MI WLAN Adapter** / **Xiaomi 802.11n USB Wireless Adapter** |
| Hardware ID | `USB\VID_2717&PID_4106` (rev `0000`) |
| Chipset | MediaTek MT7601U (802.11n) |
| Fresh install | Code 28 — "The drivers for this device are not installed" |
| After installing Xiaomi's own driver `5.01.18.0` (2014) | Bound, but **Code 39** — "Windows cannot load the device driver for this hardware" |
| Windows event log | `Kernel-PnP` 219: `\Driver\netr28ux failed to load ... Status: 0xC000026C` |
| CodeIntegrity log | Event 3023: `...\System32\drivers\netr28ux.sys is blocked from loading as the driver has been revoked by Microsoft` |

The only driver ever published for `VID_2717&PID_4106` is the 2014 MediaTek/Ralink `netr28ux` 5.01.18.0 (or 5.01.10.0). Its kernel binary is signed with a legacy certificate (VeriSign Class 3 Code Signing 2010 CA, expired 2017) that Windows Code Integrity now blocks on this machine (VBS + Code Integrity policy active, Secure Boot on).

Other dead ends (tested):

- **DriverPack / third-party repacks** — same 2014 binary; one repack's INF even has a typo (`OS61_ RTWLANR_7601_C3.ndi` with a space) and fails to bind.
- **Microsoft Update Catalog 5.1.38.0** (2021-07-20, MediaTek WHQL) — its INF only lists `148F:7601/760A/760B`, `0E8D:760A/760B`, **not** the Xiaomi `2717:4106` ID; editing the INF breaks its catalog signature.
- **MediaTek 1.5.39.173 installer** — no working download mirror; and it is the same `netr28ux` family whose signing tree is older.
- **Windows Update** — offers no driver for this hardware ID.
- **Xiaomi's Win7 x64 driver variant** — same revoked signing chain.
- **Scripted `UpdateDriverForPlugAndPlayDevices` with `INSTALLFLAG_FORCE`** — fails with `0xE0000228: no compatible drivers`, because FORCE does not bypass hardware-ID mismatch.

## The fix — how it works

Windows ships its own signed MT7601 driver in `C:\Windows\INF\netr28ux.inf` (`DriverVer 08/14/2007, 5.01.22.0000`, provider Microsoft; binary signed by *Microsoft Windows*). That INF contains the `OS61_RTWLANR_7601.ndi` model section for other vendors' MT7601U dongles and its `netr28ux.sys` (5.01.22.0) is **not revoked** — it loads with no Code Integrity events.

Device Manager's *Update driver → Let me pick from a list → uncheck "Show compatible hardware" → Have Disk* can force this generic model onto the Xiaomi device; the update wizard's scripted counterpart (`UpdateDriverForPlugAndPlayDevices`) cannot. This repo's script uses the same SetupAPI sequence the GUI uses:

1. Open the device in a device information set.
2. Point the device's install parameters at the single inbox INF (`DI_ENUMSINGLEINF` + `DriverPath = C:\Windows\INF\netr28ux.inf`, `DI_FLAGSEX_ALLOWEXCLUDEDDRVS`).
3. `SetupDiBuildDriverInfoList(SPDIT_CLASSDRIVER)` → enumerate all 237 models in that INF.
4. Pick the generic MT7601 model: section `OS61_RTWLANR_7601.ndi` (description `802.11n USB Wireless LAN Card`).
5. `SetupDiSetSelectedDriver` + `DiInstallDevice` — installs the pre-staged Microsoft-signed driver package on the device.
6. Apply the vendor RF settings from Xiaomi's original INF to the adapter's driver registry key (`CalibrationOption = 00000111`, `FixAPBW20 = 1`), then restart the device.
7. Delete the legacy blocked 5.01.18 package (`oemXX.inf`) from the driver store so Windows can't re-bind it later.

## Verified result

| Check | Result |
|---|---|
| Device | `802.11n USB Wireless LAN Card` — Status **OK**, Problem **0** |
| Driver | `netr28ux.inf`, **5.1.22.0**, provider Microsoft |
| Loaded binary | `C:\Windows\System32\drivers\netr28ux.sys` 5.01.22.0000 — signature **Valid**, signer *CN=Microsoft Windows* |
| Service | `netr28ux` **Running** |
| Adapter | "Wi-Fi 5" present, radio on; `netsh wlan show networks` lists available networks |
| Code Integrity blocks | none after install |

Tested on Windows 11 Pro 10.0.26300 x64 (VBS on, Secure Boot on, vulnerable-driver blocklist on).

## Usage

Requires **Windows 11 x64** with the inbox `C:\Windows\INF\netr28ux.inf` (5.01.22.0000) present. Run from a normal PowerShell window; the script self-elevates (approve the UAC prompt):

```powershell
git clone https://github.com/maruf5bd/xiaomi-mt7601u-win11-fix.git
cd xiaomi-mt7601u-win11-fix
powershell -ExecutionPolicy Bypass -File .\scripts\Install-InboxNetr28ux.ps1
```

Options:

```powershell
# Preview which model would be selected, no changes (no admin needed)
.\scripts\Install-InboxNetr28ux.ps1 -DryRun

# Custom hardware instance ID (default USB\VID_2717&PID_4106\1.0)
.\scripts\Install-InboxNetr28ux.ps1 -InstanceId 'USB\VID_2717&PID_4106\1.0'

# Skip the RF registry tweaks / legacy package cleanup
.\scripts\Install-InboxNetr28ux.ps1 -SkipRegTweaks -SkipLegacyCleanup
```

After it finishes, connect through the normal Windows Wi‑Fi UI (the adapter appears as **Wi‑Fi 5** / *802.11n USB Wireless LAN Card*).

### Clean up / revert

- Delete any leftover legacy 2014 package from the driver store:

  ```powershell
  .\scripts\Remove-LegacyDriver.ps1
  ```

- To fully remove the fix, use **Device Manager → right-click the adapter → Uninstall device** (or `pnputil /remove-device "USB\VID_2717&PID_4106\1.0"` and rescan). The device returns to the unbound "MI WLAN Adapter" state.

## Repository layout

```
README.md
scripts/
  Install-InboxNetr28ux.ps1   # force-bind the inbox Microsoft-signed MT7601 driver
  Remove-LegacyDriver.ps1     # delete legacy netr28ux 5.1.18 packages from the driver store
  common.ps1                  # shared elevated-run + logging helpers
docs/
  notes.md                    # detailed evidence, attempts and event-log excerpts
```

## Disclaimer

This is an unofficial community fix. It binds a generic Microsoft-supplied driver model to hardware whose vendor INF is missing/revoked. It works on the configuration documented above, but there is no vendor support, throughput/range is whatever the generic MT7601 driver provides, and future Windows updates could change the driver store contents. Use at your own risk. No warranty.
