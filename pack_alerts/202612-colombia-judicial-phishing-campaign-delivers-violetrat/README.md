# 2026-12-18: Colombia-Targeted Judicial Phishing Campaign Delivers VioletRAT Alongside Vulnerable Drivers to Disable Defenses

## ANALYSTS

- Adversary Research, Arctic Wolf Labs


## KEY FINDINGS
- Arctic Wolf has identified a phishing campaign targeting Colombian organizations, fabricating a legal situation as the lure to deliver VioletRAT and two vulnerable drivers.

- **Embedded binaries:** The DLL file decrypts five resources using a variation of Chacha20 with the same key but a different nonce, loads the resources in memory, and injects the RAT into the legitimate process `RegAsm.exe`.

- **BYOVD capability:** The main EXE is a .NET binary, while the two other binaries are kernel drivers. Analysis identified them as vulnerable and enable a plausible path to impair endpoint defenses.

- **XWorm lineage:** The payload identified itself in the beacon as Violet v6.5, a .NET obfuscated binary that follows similar communication protocol to [XWorm](https://github.com/rtkwlf/wolf-tools/tree/main/pack_alerts/202610-colombia-judicial-phishing-delivers-xworm-reused-net-loader).


## TECHNICAL DETAILS
- **Email delivery and lure.** A phishing email is sent with a legal situation as the lure. The email includes a RAR password protected attachment and two files; a malicious DLL with the filename `secur32.dll` and one legitimate file that side-loads the malicious DLL. From our observations, the email header information DMARC and DKIM are marked as pass, indicating the email is coming from a legitimate, yet likely compromised account.

- **Embedded resources protection in the malicious DLL.** There are five suspicious resources in the PE file, each of which begins with a four-byte `GEK1` marker and a 12-byte nonce. The decoder combines three 16-byte tables from the DLL with an index-dependent XOR mask to derive a 16-byte key. Next, a modified ChaCha routine expands that key and generates a keystream in 64-byte blocks.

- **The main payload** is a .NET PE file, one DLL, one list of names and two drivers. Network traffic patterns detect the .NET payload as XWorm, but the code is obfuscated and uses `Violet v6.5` as the identifier and `<Violet>` as the separator on the binary communications protocol. It is similar in functionality to XWorm.

- **The .NET payload strings are encoded.** The strings used in the binary are encrypted with AES-256-CBC PKCS#7; some of them decrypt in base64-encoded strings.

- **Wasys driver.** VirusTotal triage reported the `WasysControl` device interface and process termination through Job Objects. These characteristics match published analysis of OPSWAT’s `libwasys.sys`. This analysis documents a process-termination path in two known versions.

- **AMD driver.** Our analysis identified the other driver as `PdFwKrnl.sys` and reported a device interface that exposes physical memory mapping and port I/O. AMD identifies `pdfwkrnl.sys` in its advisory for CVE-2023-20598. Public reporting documents abuse of this driver family via EDR-killer activity.

- **The embedded list.** This file contains a list of 562 security-related process names, consistent with target selection for defense impairment.

- **Watchdog.** This file works as a watchdog to keep the monitored process active or relaunch it.

- **Legitimate `secur32.dll` file.** This is another embedded file, but it’s not encrypted.


## HUNTING GUIDANCE
- Look for password protected attachments from unexpected or unknown senders. Be aware that if the attachment is password-protected, automatic defense mechanisms can’t review it.

- Search for driver load telemetry. Search Sysmon Event ID 6 or equivalent EDR driver-load telemetry for the vulnerable driver hashes.

- Hunt for queries to `pastebin[.]com/raw`. This threat recovers the C2 information from the site in the form of IP:port.

- In process memory or decrypted C2 traffic: look for an INFO beacon that uses `<Violet>` as a field separator and includes the version string `Violet v6.5`.


## ADDITIONAL RESOURCES
- [AMD Product Security – AMD-SB-6009 and CVE-2023-20598](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6009.html)

- [LOLDrivers – libwasys.sys](https://www.loldrivers.io/drivers/0f50f568-bd09-4d8a-a73d-d37bdd0a1cb6/)

- [LOLDrivers – PDFWKRNL.sys](https://www.loldrivers.io/drivers/ed27c0b8-6177-4132-a7af-5c15bcb386f3/)

- [Violet v6.5 Analysis by SonicWall](https://www.sonicwall.com/blog/violetrat-v6-5-from-net-loader-to-in-memory-rat-a-deep-dive-into-the-infection-chain)


## INDICATORS OF COMPROMISE
The indicators below represent a subset of the IOCs associated with this activity and should not be considered exhaustive.

```
# SHA256
34bfdd81f5f89dbb78e31d3836c7762bf06ec7fca39c21a6b45c12e6c500b4d5 # Attachment Acusacion_057137175647995809189533030051075158418064.rar
6be5fd4c8bca9840178f0f8ff2f419a41bc147ea3ac931b538b482d24c00df8d # Attachment Conciliacion557101317720305165519576133793371088734313.rar
92328d4bfe36f664c8797812b676f00c2322616be7712f133d71326992fb21b0 # Attachment Conciliacion822581958929225690296988365757858072731358.rar
4fc509e392d0093d4ab7450d5ea0d6f883e0beafce4c9f95f33f1979d36524c0 # Legit software Acusacion_057137175647995809189533030051075158418064.exe
18fcd5a0b6e510f979b496638943bf461fda462ce361faf91a960d24f22faddd # Malicious DLL that get sideloaded secur32.dll
b01f60fd685bbeb1e83c4403b68b6a5ea49c471136ffea502208d3a5f2f4f34d # Malicious DLL that get sideloaded secur32.dll
1cafa15cba7a29317359c6851292470e01b36ff92d9df2e2c9474c3b02036305 # Embedded legit secur32.dll
aaed05892b25fe9432b1989fe7aa4447f63249b37f1d01d1c3617674cc3f8179 # Embedded payload decrypted - .NET pe for VioletRAT
24a4dd32b633781c8c1193c9b445388ca7277799941a36ba9977b84382125e5c # Embedded vulnerable driver libwasys.sys
6945077a6846af3e4e2f6a2f533702f57e993c5b156b6965a552d6a5d63b7402 # Embedded vulnerable driver PDFWKRNL.sys
1afa3cff5ee24e66ee112cafa7e26eab7f0e25c49f6bb91eeb50383dded5698a # Embedded watch dog
9cf1104644b6fcc217b237150c800ae2275d264a712d570ebc93657f283434ca # Embedded file with the list of 562 security-related process names.

# C2 DOMAINS, IP ADDRESSES, AND PORTS
https[:]//pastebin[.]com/raw/wBYAAJTP # URI to retrieve C2 configuration
202.170.75[.]133:7000 # C2 address and port

# MUTEXES
Global\Wso1AyE9hRiuO8Q

# EMAIL SUBJECTS
Acción_de_Demanda_No_2026-914603200894
Acción_de_Demanda_No_2026-878948874208
Acción_de_Demanda_No_2026-926890482659
Información_sobre_obligación_pendiente_–_[REDACTED]
```
