# 🎯 Cyber Threat Intelligence & Threat Hunting Report: Lumma Stealer

**Lead CTI / Threat Hunter:** Rawan Semrin  
**Organization:** Bazaarjo E-Commerce Platform  
**Program:** NCSC — Masar Cybersecurity Training (Threat Intelligence & Proactive Hunting)  
**Frameworks Applied:** `MITRE ATT&CK` | `KQL (Microsoft Sentinel / Defender)` | `Structured Threat Hunting`  
**Classification:** `TLP:WHITE` — Educational & Threat Intelligence Portfolio  

---

## 1. Multi-Source IOC Analysis & Prioritization

Following the **Bazaarjo** breach, raw intelligence artifacts provided by the National Cyber Security Center (**NCSC**) across six telemetry sources (malware sandbox analysis, network PCAPs, email gateway logs, Windows endpoint events, GitLab audit logs, and ATT&CK telemetry) were analyzed to extract **20 actionable Indicators of Compromise (IOCs)**.

### 1.1 Prioritized IOC Table (20 Indicators)

| # | Indicator Value | Type | Confidence | Operational Priority | Context / Role in Intrusion |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **1** | `8f3c4d5e6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d` | `SHA256` | **High** | **Critical** | Primary `HR_Portal_Setup.exe` dropper binary hash |
| **2** | `9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b` | `SHA256` | **High** | **Critical** | Secondary `svchost32.exe` Lumma Stealer payload hash |
| **3** | `185.220.101.45` | `IPv4` | **High** | **Critical** | Primary C2 server IP receiving exfiltrated archives |
| **4** | `194.31.98.152` | `IPv4` | **High** | **High** | Secondary C2 failover & payload staging infrastructure |
| **5** | `91.215.85.23` | `IPv4` | **Medium** | **High** | Source IP used for unauthorized GitLab repository access |
| **6** | `cloud-telemetry-svc[.]online` | `Domain` | **High** | **Critical** | Active Lumma Stealer C2 callback domain |
| **7** | `secure-analytics-api[.]live` | `Domain` | **High** | **High** | Secondary C2 resolution endpoint |
| **8** | `system-check-cdn[.]xyz` | `Domain` | **Medium** | **Medium** | Auxiliary staging & configuration retrieval domain |
| **9** | `hr-update-portal[.]com` | `Domain` | **High** | **Critical** | Lookalike spear-phishing & malware hosting domain |
| **10** | `hxxp://hr-update-portal[.]com/download/setup.exe` | `URL` | **High** | **Critical** | Direct malware delivery URL embedded in phishing email |
| **11** | `C:\Users\Public\AppData\Local\Temp\svchost32.exe` | `File Path` | **High** | **Critical** | Masqueraded payload staging location on compromised host |
| **12** | `HKCU\...\Run\WindowsSecurityUpdate` | `Registry Key` | **High** | **High** | Registry Run key persistence mechanism |
| **13** | `Global\LummaC2_Mutex_2024` | `Mutex` | **High** | **Medium** | Host infection marker preventing duplicate execution |
| **14** | `noreply@hr-update-portal[.]com` | `Email` | **High** | **High** | Spoofed HR sender address used in initial spear-phishing |
| **15** | `system_info.txt` | `Filename` | **Medium** | **Medium** | Host reconnaissance & fingerprint staging file |
| **16** | `data_xk92h.zip` | `Filename` | **High** | **High** | Compressed credential & session-cookie exfiltration archive |
| **17** | `CN=update-service` | `Cert Subject` | **Medium** | **Medium** | Self-signed TLS certificate subject observed on C2 traffic |
| **18** | `POST /gate.php` | `URI Pattern` | **High** | **Critical** | C2 exfiltration & check-in HTTP POST endpoint |
| **19** | `Lumma/1.2` | `User-Agent` | **High** | **High** | Hardcoded HTTP User-Agent string identifying Lumma C2 |
| **20** | `300 seconds` (`5 min`) | `Beacon Interval` | **Medium** | **Medium** | Periodic C2 heartbeat cadence observed in egress logs |

### 1.2 Multi-Source IOC Correlation Matrix

| IOC Category | Malware Analysis | Network Traffic | Email Logs | Host Events | GitLab Logs |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **File Hashes (`SHA256`)** | ✅ | — | ✅ | ✅ | — |
| **C2 IPs & Domains** | ✅ | ✅ | — | ✅ | — |
| **Attacker Source IP (`91.215.85.23`)** | — | — | ✅ | — | ✅ |
| **Registry Keys & File Paths** | ✅ | — | — | ✅ | — |
---

## 2. MITRE ATT&CK Framework Mapping (10 Techniques)

| Tactic | Technique ID | Technique Name | Observed Forensic & Intelligence Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1566.001` | Phishing: Spearphishing Link | Spoofed email from `noreply@hr-update-portal[.]com` delivering malicious setup link. |
| **Execution** | `T1204.002` | User Execution: Malicious File | Victim (`Omar`) manually downloaded and executed `HR_Portal_Setup.exe`. |
| **Execution** | `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | Dropper spawned `cmd.exe` to execute registry modification commands. |
| **Persistence** | `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys | Created `WindowsSecurityUpdate` under `HKCU\...\CurrentVersion\Run`. |
| **Defense Evasion** | `T1027` | Obfuscated Files or Information | High binary entropy (`7.82`) confirming packed/encrypted Lumma Stealer stub. |
| **Defense Evasion** | `T1055` | Process Injection | Dropper spawned and injected payload into masqueraded `svchost32.exe`. |
| **Credential Access** | `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | Harvested saved passwords and session cookies from Chrome, Edge, and Firefox. |
| **Command & Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Periodic (`300s`) HTTPS/HTTP `POST /gate.php` traffic using `Lumma/1.2` User-Agent. |
| **Exfiltration** | `T1041` | Exfiltration Over C2 Channel | Transferred `4.8 MB` (`data_xk92h.zip`) directly to C2 server `185.220.101.45`. |
| **Lateral / Cloud Access** | `T1078` | Valid Accounts | Stolen credentials replayed from external IP (`91.215.85.23`) to access GitLab. |

---

## 3. Proactive Threat Hunting (`Hunt #1: Initial Compromise Detection`)

### 3.1 Hypothesis Statement
> **If** an employee downloads and executes an `.exe` file via a web browser, **then** that browser process will spawn a child executable inside a user-writable `Public` or `AppData\Local\Temp` directory and modify Windows `Run` registry keys for persistence, **because** Lumma Stealer droppers rely on browser-initiated downloads staged in temporary directories to survive workstation reboots.

### 3.2 Bazaarjo Telemetry Data Sources
* **Windows Security Event Logs:** `Event ID 4688` (Process Creation with Command-Line Auditing enabled) and `Event ID 4657` (Registry Value Modified).
* **Endpoint Detection Telemetry (`Microsoft Defender / Sentinel`):** `DeviceProcessEvents` and `DeviceRegistryEvents`.

### 3.3 Threat Hunting Query (`KQL — Microsoft Sentinel / Defender`)
```kql
DeviceProcessEvents
| where ParentProcessName has_any ("chrome.exe", "msedge.exe", "firefox.exe")
| where FolderPath has_any ("C:\\Users\\Public", "\\AppData\\Local\\Temp")
| where FileName endswith ".exe"
| project TimeGenerated, DeviceName, AccountName, ParentProcessName, FileName, FolderPath, ProcessCommandLine
| sort by TimeGenerated desc
```

### 3.4 False Positive Handling & Tuning
* **Baseline Exclusions:** Filter out signed, known-good enterprise auto-updaters and web-meeting installers (e.g., `Teams.exe`, `Webex.exe`, `ZoomInstaller.exe`) validated by trusted publisher digital signatures.
* **Behavioral Enrichment:** Correlate `Event ID 4688` hits within a `5-minute` window against `Event ID 4657` (`HKCU\...\CurrentVersion\Run`) and outbound connections to newly registered domains (`NRDs`) to eliminate benign software updates.

### 3.5 Incident Response Investigation Playbook (Upon True Positive)
1. **Immediate Host Quarantine:** Isolate the flagged workstation via EDR network containment to sever active C2 callbacks (`185.220.101.45` / `cloud-telemetry-svc[.]online`).
2. **Credential & Session Revocation:** Force an immediate Active Directory/Entra ID password reset, revoke all active OAuth/browser session cookies, and rotate developer GitLab/SSH tokens for the affected employee.
3. **Forensic Triage & IOC Sweep:** Acquire volatile memory (`RAM`) and `%Temp%` artifacts (`data_xk92h.zip`, `svchost32.exe`), then sweep the enterprise fleet for `Global\LummaC2_Mutex_2024` and the `WindowsSecurityUpdate` registry key.
