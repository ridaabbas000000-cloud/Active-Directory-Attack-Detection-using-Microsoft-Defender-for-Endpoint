# Active-Directory-Attack-Detection-using-Microsoft-Defender-for-Endpoint
![SOC](https://img.shields.io/badge/SOC-Triage-blue)
![Defender](https://img.shields.io/badge/Microsoft-Defender%20for%20Endpoint-0078D4)
![KQL](https://img.shields.io/badge/Query%20Language-KQL-purple)
![AD](https://img.shields.io/badge/Target-Active%20Directory-critical)
![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)
![Status](https://img.shields.io/badge/Verdict-True%20Positive-brightgreen)
## Overview
This project simulates common Active Directory (AD) credential and post-exploitation attacks in an isolated AWS lab and detects them using **Microsoft Defender for Endpoint (MDE)** and **Advanced Hunting (KQL)**. Custom detection rules were authored for each attack technique, alerts were triaged end-to-end, and investigation findings with containment recommendations were documented following standard Tier 1 / Tier 2 SOC analyst workflow.

**SOC Workflow:**
`Attack Simulation` ➔ `Custom KQL Detection Rule` ➔ `Alert Triggered` ➔ `Alert Triage` ➔ ` Investigation` ➔ `Findings & Remediation`

---


 ## Lab Architecture
* **Cloud Environment:** Isolated AWS VPC Lab (`CORP.LOCAL` domain)
* **Endpoints / Attack Host:** `172.31.3.183`
* **Domain Accounts:** `jsmith`, `bwilliams`, `ajohnson`
* **Telemetry & Detection:** Microsoft Defender for Endpoint (MDE), Windows Security Event Logs, and KQL-based Advanced Hunting & detection rules


---

## Attacks Simulated & Detected

| Attack Technique | MITRE ATT&CK | Detection Method | Alert Status |
| :--- | :--- | :--- | :--- |
| **Password Spraying** | `T1110.003` (Brute Force: Password Spraying) | Custom KQL rule (`DeviceLogonEvents` / failed logons across multiple accounts) | ✅ Fired |
| **Brute Force** | `T1110` (Brute Force) | Custom KQL rule (High-volume authentication failures against `jsmith` followed by success) | ✅ Fired |
| **Kerberoasting** | `T1558.003` (Steal or Forge Kerberos Tickets: Kerberoasting) | Network signature + Event ID `4769` (`RC4` encryption request for `mysql_svc` SPN) | ✅ Confirmed |

---
## Alert Triggered
<img width="1747" height="545" alt="alert" src="https://github.com/user-attachments/assets/884646e3-e7ba-465b-9a2f-941af6211b4f" />

## Detection Rules

<table>
  <tr>
    <td align="center"><b>A. Password Spraying</b></td>
    <td align="center"><b>B. Brute Force</b></td>
  </tr>
  <tr>
    <td><img width="420" alt="Password Spraying Rule Query" src="https://github.com/user-attachments/assets/200988bb-1b38-48b9-a6af-034e5c654e82" /></td>
    <td><img width="420" alt="Brute Force Rule Query" src="https://github.com/user-attachments/assets/f476fb1e-a96d-4d05-b77e-51d28c309510" /></td>
  </tr>
</table>

<br>

**C. Kerberoasting** *(Detection rule configured after Kerberoasting to catch future activity and help prevent attacks.)*

<img width="420" alt="Kerberoasting Rule Query" src="https://github.com/user-attachments/assets/126603c6-3f36-44dd-9877-7021d2d3270b" />

## Alert Triage & Investigation Summary

* **Understand the Alert:** Identified alerts for **Brute Force** and **Password Spraying** activity.
* **Legitimate vs. Malicious Validation:** Investigated the activity and confirmed it was **malicious** (not legitimate).
* **Investigation Findings:** Found that the **`jsmith`** account was compromised following brute force and password spraying. Also observed **Kerberoasting** (using the pre-built Kerberoasting rule/detection after adding the rule) and **PowerShell** execution.
* **Verdict:** **True Positive**
* **Severity:** **Critical**
* **Disposition (Close vs. Escalate):** **Escalated to Incident Response** (not closed).
  
### Investigation Findings
1. **Initial Access via Credential Attacks (`172.31.3.183`):**
   * Host `172.31.3.183` initiated a **Password Spraying** (`T1110.003`) campaign across domain users before focusing a **Brute Force** (`T1110`) attack against the `jsmith` account, eventually resulting in a valid logon at `04:42`.
2. *After password spraying from the same source IP, a **Kerberos service ticket request** was detected via a **network signature**. Inspecting the contents identified the **SQL Server service (`MSSQLSvc`)** associated with the requested service at `5:03`.
   * Because the same IP that carried out password spraying also made the service ticket request for the SQL service account—even for a single service account—this indicates **Kerberoasting** (`T1558.003`) activity following password spraying.
3. **Suspicious PowerShell Execution :**
   * Post-compromise **PowerShell** activity was observed originating from a secondary source IP at `5:02`

### Indicators of Compromise (IOCs)
* **Source Attacker IP:** `172.31.3.183`
* **Compromised User Account:** `jsmith`
* **Targeted Service Account (SPN):** `MSSQLSvc`
* **Secondary Suspicious IP:** `192.168.18.241`
---

## Remediation & SOC Recommendations

* **Credential Reset & MFA Enforcement:** Immediately reset the password for **`jsmith`** (and rotate the password for **`MSSQLSv
* c`** and enforce **Multi-Factor Authentication (MFA)** on `jsmith`.and isolate jsmith s device
* **Network Containment:** Block the confirmed attacker IP **`172.31.3.183`** 
* **Further Investigation (PowerShell Source IP):** Investigate the secondary IP associated with **PowerShell** execution to identify lateral movement, payload downloads, or command-and-control (C2) communication.
* **Privileged Group Monitoring:** Audit and continuously monitor **local and domain privileged group changes** to verify whether **`jsmith`** achieved privilege escalation.
* **Enforce Strong Kerberos Encryption:** Disable weak **RC4 (`0x17`)** encryption for Kerberos service tickets and enforce **AES-128 / AES-256** encryption across the domain to mitigate Kerberoasting attacks.
---

## Repository Structure

* [IncidentReport.pdf](IncidentReport.pdf) — Triage findings, verdict, IOCs, and remediation notes
* [KQL Queries.pdf](KQL%20Queries.pdf) — Custom KQL hunting queries, objectives, and investigation findings
* [README.md](README.md) — Project overview, workflow, detection rules, and summary

## 👤 Author

**Rida Abbas**
* **GitHub:** (https://github.com/ridaabbas000000-cloud)
