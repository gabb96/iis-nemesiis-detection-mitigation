# NemesIIS and IIS2Bleed response scripts

PowerShell scripts for checking, detecting, and remediating the December 2026 IIS vulnerabilities on Windows Server:

- **CVE-2026-142748** (NemesIIS): ASP.NET on .NET Framework, reachable through IIS, CVSS 9.8.
- **CVE-2026-145705** (iis2bleed): out-of-bounds read in HTTP.sys, CVSS 7.5.
- **CVE-2026-105519**: IIS path-equivalence flaw, CVSS 8.1, exploited in the wild.

## Scripts

| Script | Purpose | Changes the host? |
| --- | --- | --- |
| `Check-CVE-2026-IIS.ps1` | Reports whether each CVE is patched, based on the Windows build, installed KBs, and the `System.Web.dll` version. | No |
| `Detect-NemesIIS-Persistence.ps1` | Looks for persistence and artifacts described in the Unit 42 write-up on NemesIIS: preStartInitList.web entries, a renamed XMRig miner, the `nmsadm` account, the `DeviceHealth` scheduled task, dropped loader files, the `defauIt.aspx` rename, `w3wp.exe` child processes, IOC connections, and IIS log patterns. | No |
| `Rotate-IISMachineKeys.ps1` | Generates a new ASP.NET `machineKey` and writes it into IIS `web.config` files. Dry run by default. | Only with `-Apply` |

## Requirements

- Windows Server with IIS installed.
- PowerShell run as Administrator.
- The `WebAdministration` module, if available, is used to find site paths. The scripts fall back to `C:\inetpub`.

## Usage

Run the check first, then the detection script:

```powershell
.\Check-CVE-2026-IIS.ps1
.\Detect-NemesIIS-Persistence.ps1
```

Preview a machineKey rotation, then apply it:

```powershell
.\Rotate-IISMachineKeys.ps1                 # dry run
.\Rotate-IISMachineKeys.ps1 -Apply          # writes the new keys
iisreset /restart
```

For a web farm, generate the keys once, copy the key file to every server, and run the rotation with `-KeyFile` on each one so all servers share the same keys.

## Interpreting results

**Check-CVE-2026-IIS.ps1** reports one of these statuses per CVE:

- `PATCHED`: the fixed KB or DLL version is present.
- `PENDING REBOOT`: the fix is installed, but the server hasn't restarted.
- `VULNERABLE`: the fix is missing.
- `NOT APPLICABLE`: IIS or .NET 4.x isn't present.
- `UNKNOWN`: the build isn't in the script's tables. Check the MSRC entry for that CVE.

**Detect-NemesIIS-Persistence.ps1** reports findings as:

- `HIGH`: a specific indicator from the write-up was found. Treat the server as possibly compromised and escalate.
- `REVIEW`: unusual, but may be legitimate. Investigate.
- `INFO`: context only.

A clean run does not prove the server is clean.

## Safety notes

- `Rotate-IISMachineKeys.ps1` backs up each `web.config` as `<file>.bak-<timestamp>` before changing it.
- Rotating `machineKey` ends existing sessions and invalidates ViewState, so users must sign in again.
- The key file the rotation script writes contains secrets. Store it securely and delete it after every server is updated.
- Test all scripts on a non-production server before running them in production.

## Limitations

- KB numbers in `Check-CVE-2026-IIS.ps1` come from Microsoft's support pages and third-party write-ups. Confirm each KB for your build in the [MSRC Security Update Guide](https://msrc.microsoft.com/update-guide) before acting on a result.
- The detection script does not check the cached Base64 loader described in the write-up, or WinSxS ownership changes. Check those manually.
- Patching does not remove attacker persistence. Run the detection script after patching, and rotate machine keys if the server was exposed.

## References

- Microsoft Security Update Guide: CVE-2026-142748, CVE-2026-145705, CVE-2026-105519.
- Palo Alto Unit 42: NemesIIS (CVE-2026-142748) analysis, https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/

## Disclaimer

These scripts are provided as-is, without warranty. They are not a substitute for vendor guidance or a formal incident response process.
