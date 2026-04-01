# 24 Splunk Use Cases for SOC 2 Compliance

Below is the cleaned and structured data for the 24 Splunk use cases mapped to SOC 2 controls. Each use case includes the purpose, implementation steps, compliance alignment, and a breakdown of the Splunk search query.

---

## Summary Table

| # | Use Case | Primary SOC 2 Control | Key Event/Log Source |
| :--- | :--- | :--- | :--- |
| 1 | Unauthorized Access Attempts | CC6.1 | Windows Security (4625) |
| 2 | Privilege Escalation | CC6.1 | Windows Security (4672) |
| 3 | Monitoring File Integrity | CC6.7 | Linux Secure/Audit |
| 4 | Excessive Failed Logins | CC6.1 | Windows Security (4625) |
| 5 | Firewall Policy Changes | CC6.7 | Firewall Config Logs |
| 6 | Data Exfiltration Detection | CC6.7 | Network/Firewall Logs |
| 7 | Monitoring Admin Account Usage | CC6.1 | Windows Security (4624) |
| 8 | Malware Detection | CC6.8 | Endpoint Protection Logs |
| 9 | Unauthorized Software Installation | CC6.7 | Windows Process Creation (4688) |
| 10 | VPN Access Monitoring | CC6.1 | VPN Logs |
| 11 | Privileged User Account Activity | CC6.1 | Windows Security (4728/4732) |
| 12 | Monitoring User Logon Activity | CC6.1 | Windows Security (4624/4634) |
| 13 | Suspicious DNS Requests | CC6.8 | DNS Logs |
| 14 | Failed Access to Critical Systems | CC6.1 | Linux Secure Logs |
| 15 | USB Device Detection | CC6.1 | Windows Object Access (4663) |
| 16 | Suspicious Processes | CC6.7 | Linux Audit Logs |
| 17 | Changes in User Roles | CC6.1 | Windows Security (4728/4732) |
| 18 | Inactive User Accounts | CC6.1 | Windows Security (4624) |
| 19 | Security Policy Modifications | CC6.7 | Windows Security (4907) |
| 20 | Tracking Service Account Usage | CC6.1 | Windows Security (4624) |
| 21 | Software Vulnerability Scanning | CC6.6 | Vulnerability Scanner Logs |
| 22 | Monitoring Account Lockouts | CC6.1 | Windows Security (4740) |
| 23 | Security Patch Installation | CC6.7 | Windows Update Logs |
| 24 | Web Server Log Monitoring | CC6.7 | Web Access Logs |

---

## 1. Unauthorized Access Attempts
**Purpose**  
Identifies failed login attempts to accounts from various IP addresses. Helps detect potential brute‑force attempts and prevent unauthorized access.

**How to Use in Splunk**  
1. Ensure Windows Security logs are forwarded to Splunk (EventCode 4625).  
2. Use the query to list failed attempts.  
3. Create an alert when a single account sees multiple failures from different IPs (e.g., `stats count by Account_Name, Source_Network_Address` and threshold).  
4. Add a lookup to exclude known internal IPs.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires logical access controls to prevent unauthorized access. Monitoring failed logins provides evidence that access attempts are being tracked and investigated, helping detect brute‑force or credential‑guessing attacks.

**Query Explanation**  
```spl
index=windows EventCode=4625 
| stats count by Account_Name, Source_Network_Address
```
- `index=windows`: Searches the Windows logs index.  
- `EventCode=4625`: Windows failed logon event.  
- `stats count by ...`: Groups and counts failures per account and source IP.

---

## 2. Privilege Escalation
**Purpose**  
Provides visibility into accounts assigned special privileges. Allows rapid detection of privilege escalation attempts.

**How to Use in Splunk**  
1. Collect Windows Security events (EventCode 4672 – special privileges assigned to a new logon).  
2. Run the query to see which accounts received special privileges.  
3. Alert on any such event, especially if the account is non‑administrator or from an unexpected host.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires restricting logical access. Privilege escalation events indicate that an account gained elevated rights; monitoring these helps ensure that only authorized users have administrative privileges.

**Query Explanation**  
```spl
index=windows EventCode=4672 
| stats count by Account_Name
```
- `EventCode=4672`: Indicates a logon with special privileges (e.g., admin rights).  
- `stats count by Account_Name`: Summarizes which accounts received such privileges.

---

## 3. Monitoring File Integrity
**Purpose**  
Monitors for any modifications to critical files or directories. Detects unauthorized or suspicious file permission changes.

**How to Use in Splunk**  
1. Ingest Linux secure logs (`/var/log/secure`) or audit logs.  
2. Search for `chmod` or `chown` commands.  
3. Create an alert for changes to specific critical files (e.g., `/etc/passwd`, `/etc/shadow`).  
4. Use a lookup to exclude known admin activity.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires system operations to be monitored and controlled. File integrity monitoring helps detect unauthorized changes that could compromise system security.

**Query Explanation**  
```spl
index=linux sourcetype=linux_secure 
| search "chmod" OR "chown"
```
- `index=linux`: Searches Linux logs.  
- `sourcetype=linux_secure`: Filters secure log events.  
- `search "chmod" OR "chown"`: Looks for permission‑changing commands.

---

## 4. Excessive Failed Logins
**Purpose**  
Identifies accounts with repeated failed login attempts that could lead to lockout. Helps detect potential password‑guessing or brute‑force attacks.

**How to Use in Splunk**  
1. Collect Windows Security EventCode 4625.  
2. Use the query to count failures per account.  
3. Set a threshold (e.g., `> 5` failures) and alert.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires detection of unauthorized access attempts. Excessive failures indicate possible brute‑force attacks, and prompt investigation can prevent account compromise.

**Query Explanation**  
```spl
index=windows EventCode=4625 
| stats count by Account_Name 
| where count > 5
```
- `stats count by Account_Name`: Counts failures per account.  
- `where count > 5`: Filters accounts with more than 5 failures.

---

## 5. Firewall Policy Changes
**Purpose**  
Provides a list of users making firewall policy changes. Detects unauthorized or unexpected modifications to firewall configurations.

**How to Use in Splunk**  
1. Ingest Palo Alto (or other firewall) configuration logs.  
2. Use the query to see which users made changes.  
3. Alert on changes outside of maintenance windows or from unexpected accounts.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires changes to system operations to be authorized and monitored. Tracking firewall policy changes ensures that network security rules are not tampered with.

**Query Explanation**  
```spl
index=paloalto sourcetype=pan_config 
| stats count by user
```
- `index=paloalto`: Searches Palo Alto logs.  
- `sourcetype=pan_config`: Configuration change events.  
- `stats count by user`: Shows how many changes each user made.

---

## 6. Data Exfiltration Detection
**Purpose**  
Identifies external IPs receiving unusually large amounts of data. Helps detect potential data exfiltration activities.

**How to Use in Splunk**  
1. Ingest network traffic logs (e.g., Palo Alto, firewall, proxy).  
2. Calculate total bytes per destination IP.  
3. Set a threshold (e.g., >10MB) and alert.  
4. Exclude known cloud services or trusted external IPs.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires controls over data transfers. Detecting large outbound transfers helps identify possible data leakage or exfiltration attempts.

**Query Explanation**  
```spl
index=network sourcetype=paloalto 
| stats sum(bytes) as total_bytes by dest_ip 
| where total_bytes > 10000000
```
- `stats sum(bytes) as total_bytes`: Aggregates total bytes per destination.  
- `where total_bytes > 10000000`: Flags transfers over 10 MB (adjust as needed).

---

## 7. Monitoring Admin Account Usage
**Purpose**  
Tracks usage of administrator accounts, monitoring login types. Detects unauthorized or inappropriate use of privileged accounts.

**How to Use in Splunk**  
1. Collect Windows EventCode 4624 (successful logons).  
2. Filter for `Account_Name="Administrator"` (or other admin accounts).  
3. Summarize by logon type to see if interactive (type 10) vs. service (type 5).  
4. Alert on interactive logons from unusual sources.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires limiting the use of privileged accounts. Monitoring admin usage ensures they are only used when necessary.

**Query Explanation**  
```spl
index=windows EventCode=4624 Account_Name="Administrator" 
| stats count by Account_Name, Logon_Type
```
- `EventCode=4624`: Successful logon.  
- `Account_Name="Administrator"`: Restricts to administrator account.  
- `stats count by ...`: Shows how often admin was used with each logon type.

---

## 8. Malware Detection
**Purpose**  
Detects instances of malware across systems with relevant details. Enables quick identification of infected endpoints for remediation.

**How to Use in Splunk**  
1. Ingest Windows Defender logs or endpoint protection logs (EventCode 1116 for Defender).  
2. Run the query to see which malware and which computers.  
3. Create an alert with high severity.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.8** requires risk mitigation including malware protection. Detecting malware promptly allows containment and remediation.

**Query Explanation**  
```spl
index=windows EventCode=1116 
| stats count by VirusName, ComputerName
```
- `EventCode=1116`: Windows Defender malware detection event.  
- `stats count by ...`: Groups detections by malware and host.

---

## 9. Unauthorized Software Installation
**Purpose**  
Identifies unauthorized software installation commands on systems. Helps prevent installation of unapproved or malicious software.

**How to Use in Splunk**  
1. Monitor Windows process creation events (EventCode 4688).  
2. Search for command lines containing `*install*` (e.g., `setup.exe`, `msiexec.exe`).  
3. Alert on installations from non‑administrator accounts or outside approved channels.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires control over system operations. Unauthorized software can introduce vulnerabilities or bypass security controls.

**Query Explanation**  
```spl
index=windows EventCode=4688 
| search CommandLine="*install*"
```
- `EventCode=4688`: Process creation.  
- `CommandLine="*install*"`: Looks for processes with "install" in the command line.

---

## 10. VPN Access Monitoring
**Purpose**  
Provides visibility into VPN connections by user. Detects unauthorized or unusual VPN logins to the network.

**How to Use in Splunk**  
1. Ingest VPN logs (e.g., Palo Alto VPN events).  
2. Use the query to see counts per user.  
3. Alert on logins from unusual geographic locations or during off‑hours.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires controlling logical access. VPN monitoring helps ensure that only authorized users are connecting remotely.

**Query Explanation**  
```spl
index=paloalto sourcetype=pan_vpn 
| stats count by user
```
- `sourcetype=pan_vpn`: VPN‑related events.  
- `stats count by user`: Counts VPN connections per user.

---

## 11. Privileged User Account Activity
**Purpose**  
Tracks changes in user group membership by privileged accounts. Helps detect misuse or escalation of privileges.

**How to Use in Splunk**  
1. Collect Windows Security events for group membership changes (EventCode 4728 – member added to global group, 4732 – added to local group).  
2. Summarize by the account making the change.  
3. Alert on changes made by non‑administrative accounts or unusual patterns.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires controlling changes to access rights. Monitoring group modifications helps detect privilege escalation or insider misuse.

**Query Explanation**  
```spl
index=windows (EventCode=4728 OR EventCode=4732) 
| stats count by Account_Name
```
- `EventCode=4728 / 4732`: Group membership additions.  
- `stats count by Account_Name`: Which accounts performed the changes.

---

## 12. Monitoring User Logon Activity
**Purpose**  
Provides insight into user login and logout patterns. Helps detect unauthorized or suspicious login behavior.

**How to Use in Splunk**  
1. Collect Windows EventCodes 4624 (logon) and 4634 (logoff).  
2. Summarize counts per user and logon type.  
3. Alert on logins from new IPs, after hours, or with unusual logon types.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires logging and monitoring access. User logon data provides a baseline for detecting anomalies.

**Query Explanation**  
```spl
index=windows (EventCode=4624 OR EventCode=4634) 
| stats count by Account_Name, Logon_Type
```
- `EventCode=4624 / 4634`: Logon and logoff events.  
- `stats count by ...`: Groups by user and logon type (e.g., interactive, network).

---

## 13. Suspicious DNS Requests
**Purpose**  
Detects requests to known malicious domains. Helps block further access to risky websites and mitigate threats.

**How to Use in Splunk**  
1. Ingest DNS logs.  
2. Maintain a lookup list of known malicious domains (or use threat intelligence).  
3. Compare `domain_name` against that list and alert on matches.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.8** requires risk mitigation. DNS requests to malicious domains can indicate malware or C2 communication.

**Query Explanation**  
```spl
index=dns sourcetype=dns_request 
| lookup malicious_domains.csv domain_name OUTPUT is_malicious 
| where is_malicious=1
```
- `lookup ...`: Compares queries against a predefined list of suspicious domains.  
- `where is_malicious=1`: Filters for matches.

---

## 14. Failed Access to Critical Systems
**Purpose**  
Tracks failed login attempts on critical Linux servers. Enables quick response to potential unauthorized access attempts.

**How to Use in Splunk**  
1. Ingest Linux secure logs (`/var/log/secure`).  
2. Search for "authentication failure".  
3. Count per user and alert on excessive failures or from unexpected sources.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires access controls for critical systems. Monitoring failed logins provides early warning of brute‑force attempts.

**Query Explanation**  
```spl
index=linux sourcetype=linux_secure "authentication failure" 
| stats count by user
```
- `"authentication failure"`: Searches for failed login lines.  
- `stats count by user`: Counts failures per user.

---

## 15. USB Device Detection
**Purpose**  
Detects and tracks the use of USB storage devices on systems. Helps identify potential data leakage through external devices.

**How to Use in Splunk**  
1. Enable USB device auditing on Windows (EventCode 4663 for access events).  
2. Filter events containing "USB".  
3. Alert on insertion of new USB devices, especially by sensitive users.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires logical access controls; USB usage is a potential data exfiltration vector. Monitoring helps ensure compliance with data protection policies.

**Query Explanation**  
```spl
index=windows EventCode=4663 
| search "USB" 
| stats count by Device_Name, Account_Name
```
- `EventCode=4663`: Object access (file/device).  
- `search "USB"`: Filters for USB‑related events.  
- `stats count by ...`: Counts accesses per device and user.

---

## 16. Suspicious Processes
**Purpose**  
Monitors for unusual or unauthorized process startups on Linux systems. Enables detection of potential malware or rogue processes.

**How to Use in Splunk**  
1. Collect Linux audit logs that record process creation.  
2. Search for "process started" (or use syslog).  
3. Use a watchlist of known good processes and alert on new/unknown ones.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires monitoring system operations. Suspicious processes can indicate malware or unauthorized activity.

**Query Explanation**  
```spl
index=linux sourcetype=linux_secure 
| search "process started"
```
- `sourcetype=linux_secure`: Linux secure logs.  
- `search "process started"`: Looks for lines indicating new processes.

---

## 17. Changes in User Roles
**Purpose**  
Tracks changes in user groups and roles across Windows environments. Helps identify unauthorized privilege changes or misuse.

**How to Use in Splunk**  
1. Collect Windows Security events for group membership changes (4728, 4732).  
2. Summarize by group name and account that made the change.  
3. Alert on changes to high‑privilege groups (e.g., Domain Admins).

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires proper management of user roles. Detecting changes helps ensure that only authorized modifications occur.

**Query Explanation**  
```spl
index=windows (EventCode=4728 OR EventCode=4732) 
| stats count by Group_Name, Account_Name
```
- `EventCode=4728 / 4732`: Group membership additions.  
- `stats count by ...`: Shows who added whom to which group.

---

## 18. Inactive User Accounts
**Purpose**  
Identifies inactive accounts that haven't been used for a specific time period. Helps reduce attack surface by deactivating dormant accounts.

**How to Use in Splunk**  
1. Gather all successful logon events (4624).  
2. For a given time period (e.g., 90 days), find accounts with zero logons.  
3. Create a report to review and disable those accounts.  
*(Note: Requires a baseline lookup of all existing accounts)*

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires logical access controls; inactive accounts are a security risk. Regular review helps comply with access management.

**Query Explanation**  
```spl
| inputlookup all_users.csv 
| search [search index=windows EventCode=4624 earliest=-90d | stats count by Account_Name | fields Account_Name] 
| where isnull(count)
```
- `inputlookup`: Loads the master list of users.  
- `search [...]`: Subsearch finds active users in the last 90 days.  
- `where isnull(count)`: Returns users not found in the active list.

---

## 19. Security Policy Modifications
**Purpose**  
Detects changes to security policies across systems. Ensures that any unauthorized changes are quickly identified and investigated.

**How to Use in Splunk**  
1. Collect Windows events for security policy modifications (e.g., EventCode 4907 for audit policy changes).  
2. Summarize by the group or user making the change.  
3. Alert on changes to critical policies (e.g., password policy, audit policy).

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires that system operations be monitored. Security policy changes could weaken controls; detecting them ensures accountability.

**Query Explanation**  
```spl
index=windows EventCode=4907 
| stats count by Group_Name
```
- `EventCode=4907`: Audit policy changed.  
- `stats count by Group_Name`: Groups changes by the group (or user) that made them.

---

## 20. Tracking Service Account Usage
**Purpose**  
Tracks logins of service accounts across Windows environments. Helps prevent misuse of these critical accounts.

**How to Use in Splunk**  
1. Collect Windows successful logon events (4624).  
2. Filter for `Logon_Type=5` (service logon).  
3. Summarize by account name and look for unusual patterns (e.g., logon from non‑service hosts).

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires controls over logical access, including service accounts. Monitoring service account usage helps detect misuse or compromise.

**Query Explanation**  
```spl
index=windows EventCode=4624 Logon_Type=5 
| stats count by Account_Name
```
- `Logon_Type=5`: Service logon.  
- `stats count by Account_Name`: Counts logons per service account.

---

## 21. Software Vulnerability Scanning
**Purpose**  
Provides a list of detected vulnerabilities from regular scans. Helps ensure timely patching of identified security risks.

**How to Use in Splunk**  
1. Import vulnerability scan results (e.g., from Nessus, Qualys) into Splunk.  
2. Use the query to list all vulnerabilities.  
3. Create dashboards and alerts for high‑severity findings.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.6** requires change management, including vulnerability management. Regular scanning and tracking ensure that patches are applied.

**Query Explanation**  
```spl
index=security sourcetype=vulnerability_scan 
| stats count by vulnerability_id, severity
```
- `sourcetype=vulnerability_scan`: Assumes a sourcetype for vulnerability data.  
- `stats count by ...`: Aggregates findings by ID and severity.

---

## 22. Monitoring Account Lockouts
**Purpose**  
Identifies accounts that are being locked out due to excessive failed logins. Helps investigate potential brute‑force attacks or misconfigured systems.

**How to Use in Splunk**  
1. Collect Windows EventCode 4740 (account lockout).  
2. Summarize by locked account and, if available, caller computer.  
3. Alert on multiple lockouts within a short period.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.1** requires detection of unauthorized access attempts. Account lockouts are a strong indicator of brute‑force activity.

**Query Explanation**  
```spl
index=windows EventCode=4740 
| stats count by Account_Name, Caller_Computer_Name
```
- `EventCode=4740`: Account lockout event.  
- `stats count by ...`: Groups lockouts by account and source.

---

## 23. Security Patch Installation
**Purpose**  
Tracks systems where security patches have been installed. Ensures that all systems are up to date with the latest security patches.

**How to Use in Splunk**  
1. Ingest Windows Update events (EventCode 19 for successful installation).  
2. Summarize by computer name.  
3. Create a dashboard showing patch compliance and alert on systems missing recent patches.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires that system operations are monitored; patch management is a key operational control. Tracking installations demonstrates compliance.

**Query Explanation**  
```spl
index=windows EventCode=19 
| stats count by ComputerName
```
- `EventCode=19`: Windows Update – installation successful.  
- `stats count by ComputerName`: Counts patches installed per system.

---

## 24. Web Server Log Monitoring
**Purpose**  
Monitors HTTP status codes to detect anomalies such as 404 or 500 errors. Helps identify potential web server misconfigurations or attacks.

**How to Use in Splunk**  
1. Ingest web server access logs (e.g., Apache, Nginx).  
2. Use the query to count occurrences per status code.  
3. Alert on spikes in 4xx or 5xx errors, which may indicate scanning or application failures.

**Why It Matters (SOC2 Alignment)**  
**SOC2 CC6.7** requires monitoring of system operations; web logs can reveal attacks (e.g., directory traversal, brute‑force) and operational issues.

**Query Explanation**  
```spl
index=web sourcetype=access_combined 
| stats count by status
```
- `sourcetype=access_combined`: Standard Apache/Nginx access log format.  
- `stats count by status`: Counts how many requests returned each HTTP status code.

---

## Conclusion

These 24 Splunk use cases directly map to SOC 2 trust services criteria, particularly:
- **CC6.1 (Logical Access)**: Monitoring logins, privilege changes, account usage.  
- **CC6.7 (System Operations)**: File integrity, firewall changes, process monitoring.  
- **CC6.8 (Risk Mitigation)**: Malware detection, DNS monitoring, vulnerability scanning.  

By implementing these searches as scheduled alerts, reports, and dashboards, you can demonstrate to auditors that your security monitoring covers the required controls.
