# 2026-12-18: Menksoft Is.dll Sideloading Loader Encapsulated in VHD File to Evade Detection

## ANALYSTS

- Shyam Sundar KR


## KEY FINDINGS

- Arctic Wolf Labs observed a multi-stage campaign distributing lures via WhatsApp and purchase order invoice-themed emails that prompt targets to open files exclusively on a desktop. Mirroring SilverFox-style social engineering, this mobile-to-PC pivot enables threat actors to hijack active WhatsApp Web sessions following execution.

- The lure and surrounding context suggest potential targeting of India-facing users or organizations.

- The attack abuses a legitimate, signed Menksoft executable contained within a VHD to DLL side-load a virtualized loader, leveraging UAC bypasses and Bring-Your-Own-Vulnerable-Driver (BYOVD) techniques to terminate more than 200 AV/EDR processes and stage encrypted payloads.

- Once elevated, the loader can impair endpoint defenses through vulnerable kernel drivers, stage payloads under `C:\Users\Public\Libraries\`, and retrieve follow-on malware that may behave as a stealer or RAT.


## ATTACK FLOW

Arctic Wolf observed a malicious `Is.dll` loader delivered alongside a legitimate, signed Menksoft Mongolian IME settings executable (`SETTINGM.exe`) under the lure filename `G17421030102026.exe`. The executable is abused as a trusted host for DLL sideloading, while the DLL contains virtualized loader logic that enables defense evasion and follow-on payloads.

Arctic Wolf investigated the activity through static analysis of the VHD-delivered executable and DLL pair; the sample was not executed during analysis.

Arctic Wolf observed lures distributed through WhatsApp and invoice-themed phishing emails during the first week of the campaign, featuring PDF-style documents containing instructions that prompted recipients to open the accompanying files on a desktop computer rather than a mobile device.

By the second week, the campaign had rapidly evolved to leverage Virtual Hard Disk (VHD) files as the malware delivery mechanism, demonstrating a shift in the threat actor's delivery tactics. This mirrors the SilverFox-style type of social engineering commonly observed in tax fraud campaigns, where end users are directed from mobile messaging to a desktop so threat actors can gain control of active WhatsApp Web sessions once the file is executed.

A notable element of the campaign is its combination of a validly signed regional-language utility, DLL sideloading, VMProtect-style virtualization, encrypted resource payloads masquerading as benign database files, and broad AV/EDR process-killing logic through vulnerable drivers.


## TECHNICAL DETAILS

The executable `G17421030102026.exe` is a legitimate, digitally signed Menksoft Mongolian IME settings utility (`SETTINGM.exe`) that threat actors leveraged for DLL sideloading. Analysis of the VHD revealed the legitimate executable alongside a malicious DLL (`Is.dll`). Because `SETTINGM.exe` imports `Is.dll` by name, executing the utility causes Windows to load the malicious DLL.

The loader uses two UAC bypass routines, enables privileges including `SeDebug`, `SeLoadDriver`, `SeTakeOwnership`, `SeIncreaseBasePriority`, and `SeTcb`, then relaunches through `rundll32.exe` with the export `vcruntime140_1_app`. It decrypts `SETTINGSDATABASE`, `SYNCENGINEDATABASE`, and `UXDATABASE` resources and stages RC4-protected payloads under `C:\Users\Public\Libraries\<random>\` using OneDrive-style filenames such as `SyncEngineDatabase.db` and `microsoftNucleusTelemetryCache.otc-wal`.

For defense evasion, the malware uses BYOVD behavior, installs vulnerable drivers as kernel services, opens devices such as `\\.\Alinubx`, `\\.\ardrv`, and `\\.\HWAudioX64`, and targets more than 200 AV and EDR processes. The loader specifically accounts for Microsoft Defender, CrowdStrike, SentinelOne, Sophos, Kaspersky, ESET, Avast/AVG, McAfee, Trend Micro, Bitdefender, FortiClient, Cortex XDR, Carbon Black, HitmanPro, AhnLab, ALYac, Naver, K7, and Quick Heal.

It can also retrieve follow-on payloads through `curl`, `bitsadmin`, `certutil`, `URLDownloadToFileW`, or `WinINet`, then execute MSI, EXE, or BAT payloads.


## DEFENSIVE CONSIDERATIONS

Defenders should prioritize host-based detections, including unusual Menksoft execution paths, `Is.dll` image loads from user-writable locations, UAC-bypass activity, driver service creation, and suspicious payload staging.


## INDICATORS OF COMPROMISE

The indicators below represent a subset of the IOCs associated with this activity and should not be considered exhaustive.

```
# SHA256
25dcbfe83c7127b629906cc01d7ad4f0ce5133c7833699bd7e193e2b17c3cf1d # Is.dll loader
019d3ee00b5bdd92618659e6ee0ab8388930be361a5ba30fcb150b1b4f8b0351 # SETTINGM.exe host; legitimate, hunt outside a Menksoft install, do not block globally
b3bea231c8c434712b811c002e605d33f631c126fe5ac7266bc60109e995006f # Encrypted resource SETTINGSDATABASE
95232bc9c29a94b6f26c9fc21337603e91c78dbb6ebe6704fe7dd67daf817b04 # Encrypted resource SYNCENGINEDATABASE
0e3b57ad32e1a4b2c75260e754e14106b74aa7013c00bc1fa8f79b022fbf1332 # Encrypted resource UXDATABASE

# FILENAMES
G17421030102026.exe # Lure and sideload pair
Is.dll # Lure and sideload pair
copilot_overlay_X64_153.0._154.0..exe # Downloaded second stage

# EXPORTS (Malicious exports used with rundll32)
vcruntime140_1_app
vcruntime140_app

# COMMAND LINES (Self-relaunch)
rundll32.exe "*",vcruntime140_1_app *

# PATHS (Payload staging)
C:\Users\Public\Libraries*\

# DEVICES
\\.\Alinubx # CcProtect-derived AV-killer driver
\\.\HWAudioX64 # Huawei audio driver abused by HwAudKiller
\\.\ardrv # Unidentified vulnerable driver

# REGISTRY KEYS (UAC bypass via ComputerDefaults.exe)
HKCU\Software\Classes\ms-settings\Shell\Open\command

# COM (CMSTPLUA elevation moniker)
{3E5FC7F9-9A51-4367-9063-A12027}

# CRYPTO KEYS (RC4 string key (ASCII))
3DC0C2FE338F567442B73E4B644B4F1A

# CERTIFICATE SERIAL NUMBERS (Menksoft signer on the abused host EXE)
111:71:e4:98:79:5d:a4:6c:80:2d:7d:3a:9c:56:a3:b0:26
```

Note: No threat actor-controlled C2 addresses or IPs were recovered in cleartext. The C2 is likely stored inside the encrypted `UXDATABASE` payload or would require network capture after execution.


## MITRE ATT&CK® MAPPING

| Tactic | Technique | Evidence |
| --- | --- | --- |
| Execution | T1204.002 User Execution: Malicious File | Document-style EXE name |
| Execution | T1059.003 Windows Command Shell | `cmd.exe /c start`, temporary `.bat` |
| Persistence / Privilege Escalation | T1543.003 Windows Service | `CreateServiceW` for kernel drivers |
| Privilege Escalation | T1548.002 Bypass UAC | CMSTPLUA moniker; `ms-settings` + `ComputerDefaults.exe` |
| Privilege Escalation | T1134 Access Token Manipulation | `AdjustTokenPrivileges` for `SeDebug`, `SeLoadDriver`, and `SeTcb` |
| Privilege Escalation | T1068 Exploitation for Privilege Escalation | Vulnerable drivers (BYOVD) |
| Defense Evasion | T1574.002 DLL Side-Loading | Signed `SETTINGM.exe` loads `Is.dll` |
| Defense Evasion | T1562.001 Impair Defenses: Disable or Modify Tools | Kernel-mode kill of 200+ AV/EDR processes |
| Defense Evasion | T1218.011 Rundll32 | `rundll32 <dll>,vcruntime140_1_app` |
| Defense Evasion | T1218.007 Msiexec | `msiexec /i ... /qn` |
| Defense Evasion | T1197 BITS Jobs | `bitsadmin /transfer myJob_%u` |
| Defense Evasion | T1027.002 Software Packing / T1140 Deobfuscate | Virtualized section, RC4 strings, encrypted resources |
| Defense Evasion | T1036.005 Masquerading | `MSEdgeWebView.dll`, OneDrive DB filenames, Copilot payload name |
| Defense Evasion | T1112 Modify Registry | `ms-settings` handler |
| Discovery | T1057 Process Discovery | `CreateToolhelp32Snapshot` / `Process32*W` against kill lists |
| Command and Control | T1105 Ingress Tool Transfer | `curl`, `certutil`, `bitsadmin`, `URLDownloadToFileW`, `WinINet` |
