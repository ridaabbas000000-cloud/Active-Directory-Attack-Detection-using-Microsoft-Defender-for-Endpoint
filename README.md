# 🔐 Active Directory Attack Detection using Microsoft Defender for Endpoint

## 📌 Overview

This project demonstrates the simulation, detection and investigation of Active Directory credential attacks in an isolated AWS lab environment.

Microsoft Defender for Endpoint (MDE) and Advanced Hunting were used to investigate Password Spraying, Brute Force and Kerberoasting activity.

Custom KQL detection rules were written and executed to identify suspicious authentication patterns and investigate related endpoint activity.

The investigation identified suspicious activity involving the `jsmith` domain account, Kerberos service ticket requests associated with an MSSQL service, and suspicious PowerShell execution.

The findings were classified as a True Positive, assigned Critical severity and escalated to the Incident Response team.

**SOC Workflow:**

`Attack Simulation → KQL Detection → Alert Triggered → Alert Triage → Investigation → Findings & Escalation`

---

## 🎯 Project Objectives

- Simulate common Active Directory credential attacks.
- Detect Password Spraying and Brute Force activity.
- Investigate suspicious authentication patterns.
- Investigate Kerberos service ticket requests.
- Identify suspicious PowerShell execution.
- Write and execute custom KQL detection queries.
- Investigate endpoint activity using Microsoft Defender Advanced Hunting.
- Correlate suspicious activity and identify affected accounts.
- Map observed techniques to MITRE ATT&CK.
- Document findings and escalation recommendations.

---

## 🏗️ Lab Environment

| Component | Details |
|---|---|
| Cloud Environment | AWS |
| Network | Isolated AWS VPC |
| Active Directory Domain | `CORP.LOCAL` |
| Endpoint / Source IP Observed | `172.31.3.183` |
| Domain Accounts | `jsmith`, `bwilliams`, `ajohnson` |
| EDR Platform | Microsoft Defender for Endpoint |
| Investigation Platform | Microsoft Defender Advanced Hunting |
| Query Language | KQL |

---

## 🛠️ Tools & Technologies

| Category | Tool / Technology | Purpose |
|---|---|---|
| EDR | Microsoft Defender for Endpoint | Endpoint monitoring and threat investigation |
| Advanced Hunting | Microsoft Defender Advanced Hunting | Investigating suspicious endpoint and authentication activity |
| Query Language | KQL | Writing and executing detection queries |
| Identity Environment | Active Directory | Domain account and authentication attack investigation |
| Cloud Infrastructure | AWS | Hosting the isolated lab environment |
| Attack Framework | MITRE ATT&CK | Mapping investigated attack techniques |

---

## 🚨 Attacks Simulated & Detected

| Attack Technique | MITRE ATT&CK ID | Detection / Investigation Method | Result |
|---|---|---|---|
| Password Spraying | T1110.003 | Custom KQL rule using `DeviceLogonEvents` to identify failed logons across multiple accounts | Detection rule fired |
| Brute Force | T1110 | Custom KQL rule identifying repeated authentication failures against `jsmith` followed by successful authentication | Detection rule fired |
| Kerberoasting | T1558.003 | Kerberos service ticket investigation, including network signature evidence and Event ID `4769` | Activity identified; detection rule configured afterwards for future detection |

---

## 🔍 Detection & Investigation

### 1. Password Spraying

**MITRE ATT&CK:** T1110.003 – Password Spraying

Investigated authentication failures involving multiple domain accounts.

**Key investigation points:**

- Multiple failed authentication attempts.
- Attempts involving different domain accounts.
- Source IP correlation.
- Suspicious authentication patterns.

A custom KQL detection rule using `DeviceLogonEvents` was written and executed to identify failed logons across multiple accounts.

**Detection Rule Screenshot:**

![Password Spraying Detection Rule](passwordspraying.jpeg)

**Detection Logic:**

- Monitors failed logon events within the last 10 minutes.
- Counts distinct targeted accounts.
- Groups activity by device name and remote IP.
- Identifies at least 3 targeted accounts and 9 or more failed login attempts.

**Result:** Password Spraying activity was detected.

---

### 2. Brute Force

**MITRE ATT&CK:** T1110 – Brute Force

Investigated repeated authentication failures targeting the `jsmith` domain account.

**Key findings:**

- Repeated authentication failures against `jsmith`.
- Successful authentication following the failed attempts.
- A valid logon was identified at approximately `04:42`.

A custom KQL detection rule was written to identify repeated authentication failures followed by successful authentication.

**Detection Rule Screenshot:**

![Brute Force Detection Rule](bruteforce.jpeg)

**Detection Logic:**

- Monitors failed logon events within the last 10 minutes.
- Groups attempts by device name, remote IP and account name.
- Identifies 10 or more failed login attempts.

**Result:** Brute Force activity was detected, and the `jsmith` account was identified as compromised in the simulated investigation.

---

### 3. Kerberoasting

**MITRE ATT&CK:** T1558.003 – Kerberoasting

Further investigation identified a suspicious Kerberos service ticket request associated with an MSSQL service.

**Key findings:**

- A Kerberos service ticket request was identified through network signature evidence.
- The requested service was associated with the `MSSQLSvc` Service Principal Name (SPN).
- Event ID `4769` was examined as supporting investigation evidence.
- RC4 encryption type (`0x17`) was identified.
- The service ticket activity was observed at approximately `05:03`.
- The request originated from the same source IP associated with the earlier Password Spraying activity.

The Kerberoasting detection rule was configured after the observed activity to help detect similar activity in future investigations.

**Detection Rule Screenshot:**

![Kerberoasting Detection Rule](kerberoasting.jpeg)

**Result:** Kerberoasting activity was identified during investigation.

---

### 4. Suspicious PowerShell Execution

Further investigation identified suspicious PowerShell execution associated with a secondary source IP.

**Key findings:**

- Suspicious PowerShell activity was observed at approximately `05:02`.
- Secondary suspicious IP: `192.168.18.241`.
- The activity was investigated as possible post-compromise behaviour.

Further investigation was recommended to determine whether the activity involved lateral movement, payload downloads or command-and-control communication.

---

## 📊 Investigation Timeline

| Approximate Time | Observed Activity |
|---|---|
| Before 04:42 | Password Spraying and Brute Force activity |
| 04:42 | Successful authentication involving `jsmith` |
| 05:02 | Suspicious PowerShell execution associated with a secondary source IP |
| 05:03 | Kerberos service ticket request associated with `MSSQLSvc` |

*Times are reproduced from the lab investigation notes.*

---

## 🔎 Indicators of Compromise (IOCs)

| Indicator | Value |
|---|---|
| Source IP observed | `172.31.3.183` |
| Compromised Account | `jsmith` |
| Targeted Service SPN | `MSSQLSvc` |
| Secondary Suspicious IP | `192.168.18.241` |
| Kerberos Event ID Investigated | `4769` |
| Encryption Type | RC4 (`0x17`) |

**Note:** Both IP addresses are private network addresses observed in the lab environment. They are not external public attacker IPs.

---

## 🗺️ MITRE ATT&CK Mapping

| Tactic | Technique | ID | Investigation Context |
|---|---|---|---|
| Credential Access | Password Spraying | T1110.003 | Authentication attempts across multiple domain accounts |
| Credential Access | Brute Force | T1110 | Repeated authentication failures targeting `jsmith` |
| Credential Access | Kerberoasting | T1558.003 | Suspicious Kerberos service ticket request involving `MSSQLSvc` |
| Execution | PowerShell | T1059.001 | Suspicious PowerShell execution investigated during the attack investigation |

---

## 🚨 Alert Triage & Incident Classification

The investigation followed a structured SOC alert triage workflow.

### Alert Validation

- Reviewed the generated Defender alerts.
- Examined suspicious authentication activity.
- Validated the activity using Advanced Hunting.
- Correlated relevant events during the investigation.

### Investigation

- Identified Password Spraying and Brute Force activity.
- Investigated the `jsmith` domain account.
- Examined suspicious Kerberos service ticket requests.
- Investigated suspicious PowerShell execution.
- Documented relevant findings and indicators.

### Final Verdict

| Field | Result |
|---|---|
| Classification | True Positive |
| Severity | Critical |
| Account Investigated | `jsmith` |
| Incident Type | Active Directory Credential Attacks |
| Disposition | Escalated to Incident Response |

The investigation findings were documented and escalated to the Incident Response team for further investigation and remediation.

---

## 🛡️ Remediation Recommendations

The following actions were recommended for the Incident Response team.

### Account Security

- Reset the password of the affected `jsmith` account.
- Review and rotate the MSSQL service account password.
- Enforce MFA where supported.
- Review account privileges and authentication activity.

### Network Investigation

- Investigate the source IP associated with the credential attacks.
- Investigate the secondary IP associated with PowerShell execution.
- Review possible lateral movement and suspicious network activity.

### Kerberos Security

- Review service accounts and their associated SPNs.
- Avoid weak RC4 Kerberos encryption where possible.
- Prefer AES-128 or AES-256 encryption.
- Monitor suspicious Kerberos service ticket requests.

### Monitoring

- Monitor repeated domain authentication failures.
- Review privileged group membership changes.
- Monitor suspicious PowerShell execution.
- Continue hunting for related attack activity.

**Note:** These are recommendations documented for the Incident Response team. This project demonstrates detection, investigation, classification and escalation. Production containment and remediation actions were not performed as part of this project.

---

## 📄 Project Documentation

The repository includes the following supporting documents:

| Document | Description |
|---|---|
| `IncidentReport.pdf` | Incident investigation findings, alert classification, IOCs and remediation recommendations |
| `KQL Queries.pdf` | Custom KQL detection and investigation queries |

### Supporting Documents

- [Incident Report](IncidentReport.pdf)
- [KQL Queries](KQL%20Queries.pdf)

---

## 📚 Key Learnings

- Active Directory attack investigation.
- Password Spraying detection.
- Brute Force detection.
- Kerberoasting investigation.
- Kerberos service ticket analysis.
- Event ID 4769 investigation.
- RC4 encryption analysis.
- Service Principal Name (SPN) investigation.
- Microsoft Defender Advanced Hunting.
- KQL detection query development.
- Endpoint security monitoring.
- MITRE ATT&CK mapping.
- SOC alert triage and incident classification.
- Incident documentation and escalation.

---

## ⚠️ Disclaimer

This is an educational cybersecurity lab project.

Attack simulations and investigations were conducted in an isolated AWS lab environment. Domain accounts, endpoints, authentication activity and attack scenarios belong to the simulated environment.

The project demonstrates security detection, investigation, alert classification and escalation using Microsoft Defender for Endpoint and KQL.

Remediation actions are documented as recommendations and were not performed in a production environment.

---

## 👩‍💻 Author

**Rida Abbas**

Aspiring SOC Analyst | Cybersecurity

[GitHub Profile](https://github.com/ridaabbas000000-cloud)
