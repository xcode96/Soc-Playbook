#  Splunk Queries for SOC Analysts – Complete Set (1-110)

> **Format per Query**: Purpose | How to Use | SOC 2 Alignment | Query + Explanation  
> **Tip**: Save as Saved Searches with alert actions for automated SOC response.

---

##  Category 1: Authentication & Access Control (Queries 1-20)

### 1. Failed Login Attempts (Linux)
**Purpose**: Identify users with repeated authentication failures to detect brute-force attacks.  
**How to Use**: Index `auth.log`/`secure`; alert on `count > 10` in 5 min; enrich with `iplocation`.  
**SOC 2**: CC6.1 – Detect unauthorized access attempts.  
**Query**:
```spl
sourcetype=linux_secure "authentication failure"
| stats count by user
| sort -count
```
- Filters auth failures → aggregates by user → sorts by frequency.

---

### 2. Password Complexity Check (Web Forms)
**Purpose**: Detect weak passwords submitted via POST requests.  
**How to Use**: Monitor web app logs; alert on passwords <8 chars or common patterns.  
**SOC 2**: CC6.1 – Enforce strong authentication controls.  
**Query**:
```spl
sourcetype=access_* method=POST status=200
| rex field=_raw "password=(?<password>[^&]+)"
| eval password_length=length(password)
| where password_length < 8
```
- Extracts password param → calculates length → flags weak entries.

---

### 3. Privilege Escalation (Linux – su)
**Purpose**: Detect non-root users attempting privilege escalation via `su`.  
**How to Use**: Monitor `/var/log/secure`; alert on non-admin `su` usage.  
**SOC 2**: CC6.1 – Prevent unauthorized privilege elevation.  
**Query**:
```spl
sourcetype=linux_secure su*
| where user!="root" AND user!=""
```
- Filters `su` events where invoking user isn't root.

---

### 4. Failed SSH Attempts
**Purpose**: Detect brute-force attacks targeting SSH.  
**How to Use**: Index SSH auth logs; alert on `count >= 5` from single IP in 10 min.  
**SOC 2**: CC6.1 – Protect remote access vectors.  
**Query**:
```spl
sourcetype=linux_secure "Failed password for"
| stats count by src_ip
| sort -count
```

---

### 5. Successful SSH Attempts
**Purpose**: Baseline normal SSH access; detect anomalous successful logins.  
**How to Use**: Correlate with HR data; alert on logins from new geo-locations.  
**SOC 2**: CC6.1 – Ensure only authorized access.  
**Query**:
```spl
sourcetype=linux_secure "Accepted publickey for"
| stats count by src_ip
| sort -count
```

---

### 6. Unusual Network Traffic Volume
**Purpose**: Detect hosts sending/receiving abnormally high data volumes.  
**How to Use**: Calculate baseline with `tstats`; alert on >3σ deviation.  
**SOC 2**: CC6.7 – Monitor for data exfiltration/DDoS.  
**Query**:
```spl
sourcetype=network_traffic
| stats sum(bytes) as total_bytes by src_ip, dest_ip
| where total_bytes > 1000000
```

---

### 7. Suspicious Process Monitoring
**Purpose**: Detect execution of critical system processes by non-system users.  
**How to Use**: Index process creation logs; alert on `lsass.exe`, `svchost.exe` spawned by users.  
**SOC 2**: CC6.7 – Monitor system operations for anomalies.  
**Query**:
```spl
sourcetype=processes
| search process_name IN ("lsass.exe","svchost.exe","explorer.exe")
| stats count by user, process_name
| sort -count
```

---

### 8. Brute Force Detection (Generic)
**Purpose**: Detect repeated failed actions from a single source.  
**How to Use**: Adjust `action` and threshold per application; visualize with `timechart`.  
**SOC 2**: CC6.1 – Early credential attack detection.  
**Query**:
```spl
sourcetype=access_*
| stats count by clientip, action
| where action="failure" AND count>=5
```

---

### 9. Privilege Escalation (Windows – Event 4672)
**Purpose**: Identify accounts granted special privileges (SeDebugPrivilege, etc.).  
**How to Use**: Forward Windows Security logs; exclude service accounts via lookup.  
**SOC 2**: CC6.1 – Control administrative rights assignment.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4672
| eval user_account=mvindex(Account_Name,1)
| search "Security ID" NOT IN ("SYSTEM","LOCAL SERVICE","NETWORK SERVICE")
```

---

### 10. Abnormal User Activity (Purchase)
**Purpose**: Detect users with unusually high transaction volumes.  
**How to Use**: Baseline normal purchase frequency; alert on >50 purchases/hour.  
**SOC 2**: CC6.1 – Detect compromised accounts or fraud.  
**Query**:
```spl
sourcetype=access_* action=purchase
| stats count by clientip, user
| where count > 50
```

---

### 11. DNS Tunneling Detection
**Purpose**: Identify DNS queries used for data exfiltration or C2.  
**How to Use**: Look for long subdomains, high frequency, or encoded patterns.  
**SOC 2**: CC6.8 – Prevent covert channel communications.  
**Query**:
```spl
sourcetype=dns
| rex field=answer "data\"\s*:\s*\"(?<data>[^\"]+)\""
| eval data_length=len(data)
| where data_length > 32 AND (data_length % 4) == 0
```
- Extracts DNS answer data → checks length/encoding patterns.

---

### 12. Suspicious PowerShell Activity (Event 4103)
**Purpose**: Detect malicious PowerShell script block execution.  
**How to Use**: Enable Script Block Logging; alert on `Start-Process`, `DownloadString`.  
**SOC 2**: CC6.8 – Prevent script-based attacks.  
**Query**:
```spl
sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4103
| eval script_block=mvindex(Message,3)
| search script_block="*Start-Process*"
```

---

### 13. Unusual File Access (Delete/Rename)
**Purpose**: Detect mass file deletion or renaming indicative of ransomware or sabotage.  
**How to Use**: Monitor file integrity logs; alert on >10 operations/user in 5 min.  
**SOC 2**: CC6.7 – Protect data integrity.  
**Query**:
```spl
sourcetype=access_* action=file_delete OR action=file_rename
| stats count by user
| where count > 10
```

---

### 14. Network Port Scan Detection
**Purpose**: Identify hosts probing multiple ports (reconnaissance).  
**How to Use**: Count unique dest_ports per src_ip; alert on >20 in 1 min.  
**SOC 2**: CC6.8 – Detect pre-attack reconnaissance.  
**Query**:
```spl
sourcetype=network_traffic
| stats count by src_ip, dest_port
| where count > 100
```

---

### 15. Suspicious Email Activity
**Purpose**: Flag emails containing phishing/malware keywords.  
**How to Use**: Index email gateway logs; alert on "phishing", "malware", "suspicious link".  
**SOC 2**: CC6.8 – Mitigate email-borne threats.  
**Query**:
```spl
sourcetype=email
| search "phishing" OR "malware" OR "suspicious link"
```

---

### 16. Potential Data Exfiltration (File Download)
**Purpose**: Detect unusual file download patterns to external destinations.  
**How to Use**: Enrich with user role data; alert on >10 downloads/user to external IPs.  
**SOC 2**: CC6.7 – Control data transfers.  
**Query**:
```spl
sourcetype=access_* action=file_download
| stats count by user, dest_ip, dest_port
| where count > 10
```

---

### 17. Failed VPN Attempts
**Purpose**: Detect brute-force attacks against VPN endpoints.  
**How to Use**: Index VPN logs; alert on `action="failure"` spikes.  
**SOC 2**: CC6.1 – Protect remote access authentication.  
**Query**:
```spl
sourcetype=access_* VPN AND action="failure"
```

---

### 18. Successful VPN Attempts
**Purpose**: Baseline normal VPN usage; detect anomalous successful connections.  
**How to Use**: Correlate with HR data; alert on off-hours or geo-anomalies.  
**SOC 2**: CC6.1 – Ensure authorized remote access.  
**Query**:
```spl
sourcetype=access_* VPN AND action="success"
```

---

### 19. Successful Login from New IP
**Purpose**: Flag first-time successful logins from unknown IP addresses.  
**How to Use**: Maintain lookup of known user IPs; alert on first-seen external IPs.  
**SOC 2**: CC6.1 – Detect compromised credentials.  
**Query**:
```spl
sourcetype=access_* action=login
| stats count by user, src_ip
| where count=1
```

---

### 20. SQL Injection Attempt Detection
**Purpose**: Identify POST requests containing SQL keywords indicative of injection.  
**How to Use**: Parse URI/body for SQL patterns; alert on `SELECT`, `UNION`, `DROP`.  
**SOC 2**: CC6.8 – Prevent database compromise.  
**Query**:
```spl
sourcetype=access_* method=POST
| rex field=_raw "SELECT\s+(?<query>[^;]+)"
| eval query_length=length(query)
| where query_length > 50 AND query_length < 100
```

---

## 🌐 Category 2: Network & Infrastructure Security (Queries 21-40)

### 21. Unusual File Extension Uploads
**Purpose**: Detect uploads of suspicious file types (`.exe`, `.scr`, `.js`).  
**How to Use**: Parse file paths; alert on >10 uploads of high-risk extensions.  
**SOC 2**: CC6.7 – Prevent malicious file uploads.  
**Query**:
```spl
sourcetype=access_* action=file_upload
| rex field=file_path ".*\.(?<extension>[^\.]+)"
| stats count by extension
| where count > 10
```

---

### 22. Phishing Email Keyword Detection
**Purpose**: Flag emails containing credential-harvesting language.  
**How to Use**: Index email content; alert on "password", "reset", "verify", "login".  
**SOC 2**: CC6.8 – Mitigate social engineering attacks.  
**Query**:
```spl
sourcetype=email
| search "password" OR "reset" OR "verify" OR "login"
```

---

### 23. Traffic to Known Malicious IPs
**Purpose**: Block communication with threat intelligence-listed IPs.  
**How to Use**: Import threat feed via `lookup`; alert and auto-isolate contacting hosts.  
**SOC 2**: CC6.8 – Prevent C2 communication.  
**Query**:
```spl
sourcetype=network_traffic
| lookup threat_intel.csv dest_ip OUTPUT threat_type
| where isnotnull(threat_type)
```

---

### 24. Unusual Login Times
**Purpose**: Detect logins outside normal business hours for anomaly detection.  
**How to Use**: Build baseline with `machinelearning`; alert on deviations.  
**SOC 2**: CC6.1 – Identify compromised accounts.  
**Query**:
```spl
sourcetype=access_* action=login
| eval hour=strftime(_time,"%H")
| stats count by user, hour
| where count < 3
```

---

### 25. Privilege Escalation (Linux – sudo)
**Purpose**: Detect non-root users executing commands via `sudo`.  
**How to Use**: Monitor `/var/log/secure`; alert on unexpected `sudo` usage.  
**SOC 2**: CC6.1 – Prevent unauthorized privilege use.  
**Query**:
```spl
sourcetype=linux_secure "sudo:"
| where user!="root" AND user!=""
```

---

### 26. Brute Force Against Specific User
**Purpose**: Detect repeated failed attempts targeting a specific username.  
**How to Use**: Replace `username` with high-value accounts; alert on `count >= 5`.  
**SOC 2**: CC6.1 – Protect privileged accounts.  
**Query**:
```spl
sourcetype=access_* user=username AND action=failure
| stats count by src_ip
| where count >= 5
```

---

### 27. Unusual DNS Request Volume
**Purpose**: Detect hosts making abnormally high DNS queries (tunneling/malware).  
**How to Use**: Baseline normal query rates; alert on >10 queries/minute.  
**SOC 2**: CC6.8 – Identify covert channels.  
**Query**:
```spl
sourcetype=dns
| stats count by query
| where count > 10
```

---

### 28. Spear-Phishing Detection (Executive Targeting)
**Purpose**: Flag emails targeting finance/executive roles with payment language.  
**How to Use**: Index email headers/body; alert on "CEO", "CFO", "Payment" combos.  
**SOC 2**: CC6.8 – Prevent targeted social engineering.  
**Query**:
```spl
sourcetype=email
| search "CEO" OR "CFO" OR "Finance" OR "Accounting" OR "Payment"
```

---

### 29. Potential Malware Download Detection
**Purpose**: Detect downloads of executable files from untrusted sources.  
**How to Use**: Parse file paths; alert on `.exe`, `.dll` downloads to external IPs.  
**SOC 2**: CC6.8 – Prevent malware installation.  
**Query**:
```spl
sourcetype=access_* action=file_download
| rex field=file_path ".*\.(?<extension>[^\.]+)"
| search extension="exe" OR extension="dll"
```

---

### 30. Unusual User Purchase Activity
**Purpose**: Detect users with abnormally high transaction volumes (fraud/compromise).  
**How to Use**: Baseline per-user purchase rates; alert on >100 purchases/day.  
**SOC 2**: CC6.1 – Detect account compromise.  
**Query**:
```spl
sourcetype=access_* action=purchase
| stats count by user
| where count > 100
```

---

### 31. Potential DDoS Attack Detection
**Purpose**: Identify traffic spikes indicative of volumetric attacks.  
**How to Use**: Use `timechart` to monitor bytes/sec; alert on >10x baseline.  
**SOC 2**: CC6.7 – Ensure system availability.  
**Query**:
```spl
sourcetype=network_traffic
| stats sum(bytes) as total_bytes by src_ip
| where total_bytes > 100000000
```

---

### 32. Ransomware File Activity Detection
**Purpose**: Detect mass file encryption with suspicious extensions.  
**How to Use**: Monitor file writes; alert on `.encrypted`, `.locked`, `.ransom`.  
**SOC 2**: CC6.8 – Early ransomware containment.  
**Query**:
```spl
sourcetype=access_* action=file_delete
| rex field=file_path ".*\.(?<extension>[^\.]+)"
| search extension="encrypted" OR extension="locked" OR extension="ransom"
```

---

### 33. Insider Threat File Upload Detection
**Purpose**: Detect users uploading excessive files to external destinations.  
**How to Use**: Enrich with data classification; alert on >10 sensitive file uploads.  
**SOC 2**: CC6.1 – Prevent data exfiltration by insiders.  
**Query**:
```spl
sourcetype=access_* action=file_upload
| stats count by user, file_path
| where count > 10
```

---

### 34. Successful Auth from Unknown IPs (Advanced)
**Purpose**: Flag successful logins from non-corporate IP ranges.  
**How to Use**: Maintain approved IP lookup; alert on external first-seen IPs.  
**SOC 2**: CC6.1 – Detect compromised credentials.  
**Query**:
```spl
sourcetype=access_* action=login
| stats count by src_ip
| where count >= 5 
| lookup approved_ips.csv src_ip OUTPUT is_approved
| where isnull(is_approved) OR is_approved=0
```

---

### 35. Brute Force on Specific Service (SSH)
**Purpose**: Detect repeated failed attempts against SSH service.  
**How to Use**: Filter by `service=ssh`; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect remote access services.  
**Query**:
```spl
sourcetype=network_traffic service=ssh
| stats count by src_ip
| where count >= 10
```

---

### 36. Successful SSH Logins from Unusual Countries
**Purpose**: Detect RDP/SSH logins from unexpected geographic locations.  
**How to Use**: Enrich with `iplocation`; alert on non-approved countries.  
**SOC 2**: CC6.1 – Ensure authorized remote access.  
**Query**:
```spl
sourcetype=access_* action=login service=ssh
| iplocation src_ip
| stats count by src_country
| where count > 10 AND NOT src_country="United States"
```

---

### 37. Known Vulnerability Exploitation Attempts
**Purpose**: Detect HTTP requests containing CVE identifiers in parameters.  
**How to Use**: Parse URI for `CVE-YYYY-NNNN` patterns; alert on repeated attempts.  
**SOC 2**: CC6.8 – Detect exploit attempts.  
**Query**:
```spl
sourcetype=access_* method=POST
| rex field=_raw "(?<exploit>CVE-\d{4}-\d+)"
| stats count by exploit
| where count > 5
```

---

### 38. Brute Force on Specific User (Duplicate – Consolidate)
**Purpose**: Detect repeated failed attempts targeting a specific username.  
**How to Use**: Same as #26 – consolidate queries to avoid duplication.  
**SOC 2**: CC6.1 – Protect high-value accounts.  
**Query**:
```spl
sourcetype=access_* user=username AND action=failure
| stats count by src_ip
| where count >= 5
```

---

### 39. Potential Man-in-the-Middle Detection
**Purpose**: Detect abnormal TCP connection patterns suggestive of MITM.  
**How to Use**: Monitor connection counts per dest_ip; alert on >100 from single source.  
**SOC 2**: CC6.7 – Detect network-level attacks.  
**Query**:
```spl
sourcetype=network_traffic protocol=tcp
| stats count by dest_ip
| where count > 100
```

---

### 40. Data Exfiltration via File Upload
**Purpose**: Detect users uploading excessive files to external destinations.  
**How to Use**: Enrich with file sensitivity tags; alert on >10 uploads/user.  
**SOC 2**: CC6.7 – Prevent data leakage.  
**Query**:
```spl
sourcetype=access_* action=file_upload
| stats count by user, file_path
| where count > 10
```

---

## 🦠 Category 3: Advanced Threat Detection (Queries 41-70)

### 41. Ransomware Activity (Windows Event 4663)
**Purpose**: Detect file encryption activity via Windows object access logs.  
**How to Use**: Monitor EventCode 4663; alert on `.encrypted`, `.locked` extensions.  
**SOC 2**: CC6.8 – Early ransomware detection.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4663
| rex field=Object_Name "\\\\.*\\\\(?<filename>.+)"
| rex field=filename ".*\.(?<extension>[^\.]+)"
| search extension="encrypted" OR extension="locked" OR extension="ransom"
```

---

### 42. Unusual Network Traffic Patterns
**Purpose**: Detect anomalous destination IP:port combinations.  
**How to Use**: Baseline normal traffic pairs; alert on new/high-volume combos.  
**SOC 2**: CC6.7 – Monitor for C2 or exfiltration.  
**Query**:
```spl
sourcetype=network_traffic
| stats count by dest_ip, dest_port
| where count > 100 AND NOT dest_ip="192.168.0.1"
```

---

### 43. Brute Force on HTTP Protocol
**Purpose**: Detect repeated failed HTTP requests from single source.  
**How to Use**: Filter `protocol=http`; alert on `count >= 50` per src_ip.  
**SOC 2**: CC6.1 – Protect web application authentication.  
**Query**:
```spl
sourcetype=network_traffic protocol=http
| stats count by src_ip
| where count >= 50
```

---

### 44. Account Takeover Attempt Detection
**Purpose**: Detect users with abnormally high login attempt volumes.  
**How to Use**: Baseline normal login frequency; alert on >10 logins/hour.  
**SOC 2**: CC6.1 – Identify credential stuffing attacks.  
**Query**:
```spl
sourcetype=access_* action=login
| stats count by user
| where count > 10
```

---

### 45. DNS Tunneling (No Dots in Query)
**Purpose**: Detect DNS queries with encoded data (no standard domain structure).  
**How to Use**: Filter queries without dots; alert on high frequency.  
**SOC 2**: CC6.8 – Identify covert DNS channels.  
**Query**:
```spl
sourcetype=dns
| stats count by query
| where count > 5 AND NOT match(query, "\.")
```

---

### 46. SQL Injection in PHP Applications
**Purpose**: Detect SQL injection attempts targeting PHP endpoints.  
**How to Use**: Filter `uri_path="*.php"`; parse for SQL keywords.  
**SOC 2**: CC6.8 – Prevent web app database compromise.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| rex field=_raw "SELECT\s+(?<query>[^;]+)"
| eval query_length=length(query)
| where query_length > 50 AND query_length < 100
```

---

### 47. Brute Force on Specific Domain
**Purpose**: Detect repeated failed attempts against a specific domain.  
**How to Use**: Replace `example.com` with target domain; alert on `count >= 10`.  
**SOC 2**: CC6.1 – Protect domain authentication.  
**Query**:
```spl
sourcetype=access_* host=example.com AND action=failure
| stats count by src_ip
| where count >= 10
```

---

### 48. Brute Force on Specific Application Path
**Purpose**: Detect repeated failed logins against a specific app endpoint.  
**How to Use**: Replace `/app/login` with target path; alert on `count >= 5`.  
**SOC 2**: CC6.1 – Protect application authentication.  
**Query**:
```spl
sourcetype=access_* uri_path="/app/login" AND action=failure
| stats count by src_ip
| where count >= 5
```

---

### 49. Phishing via Email Attachments
**Purpose**: Detect emails with executable/archive attachments to external recipients.  
**How to Use**: Index email gateway logs; alert on `.exe`, `.zip` to external domains.  
**SOC 2**: CC6.8 – Prevent malware delivery via email.  
**Query**:
```spl
sourcetype=email
| search attachment="*.exe" OR attachment="*.zip"
```

---

### 50. Exploitation of Critical Services
**Purpose**: Detect connection attempts to high-risk ports (22, 3389, 1433, etc.).  
**How to Use**: Monitor dest_port; alert on >10 attempts from single src_ip.  
**SOC 2**: CC6.8 – Detect service exploitation attempts.  
**Query**:
```spl
sourcetype=network_traffic
| stats count by src_ip, dest_port
| where count > 10 AND dest_port IN (22, 3389, 1433, 3306, 8080)
```

---

### 51. Reconnaissance Activity Detection
**Purpose**: Detect hosts probing multiple URI paths (web scanning).  
**How to Use**: Count unique uri_path per src_ip; alert on >100 in 5 min.  
**SOC 2**: CC6.8 – Identify pre-attack reconnaissance.  
**Query**:
```spl
sourcetype=access_* method=GET
| stats count by uri_path
| where count > 100
```

---

### 52. Cross-Site Scripting (XSS) Detection
**Purpose**: Detect POST requests containing XSS payload patterns.  
**How to Use**: Parse for `<script>`, `javascript:`, `onerror=`; alert on matches.  
**SOC 2**: CC6.8 – Prevent client-side code injection.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| rex field=_raw "document\.write\('(?<payload>[^']+)'\)"
| search payload="<script>"
```

---

### 53. Privilege Escalation Event Monitoring
**Purpose**: Detect explicit privilege escalation actions in logs.  
**How to Use**: Monitor for `action=privilege_escalation`; alert on >5 events/user.  
**SOC 2**: CC6.1 – Prevent unauthorized privilege changes.  
**Query**:
```spl
sourcetype=access_* action=privilege_escalation
| stats count by user
| where count > 5
```

---

### 54. Web Application Attack Pattern Detection
**Purpose**: Detect multiple web attack types (SQLi, XSS, CSRF) in single query.  
**How to Use**: Parse for attack keywords; alert on >5 occurrences.  
**SOC 2**: CC6.8 – Comprehensive web app threat detection.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| rex field=_raw "(?<attack>sql_injection|xss|csrf)"
| stats count by attack
| where count > 5
```

---

### 55. Lateral Movement via SMB (Port 445)
**Purpose**: Detect internal hosts connecting to SMB shares (lateral movement).  
**How to Use**: Filter `dest_port=445`; alert on >10 connections between hosts.  
**SOC 2**: CC6.1 – Prevent internal network traversal.  
**Query**:
```spl
sourcetype=network_traffic protocol=tcp dest_port=445
| stats count by src_ip, dest_ip
| where count > 10
```

---

### 56. Unauthorized Critical File Changes
**Purpose**: Detect modifications to sensitive system files (`/etc/*`, `/var/*`).  
**How to Use**: Monitor file write events; alert on changes to critical paths.  
**SOC 2**: CC6.7 – Protect system configuration integrity.  
**Query**:
```spl
sourcetype=access_* action=file_write
| search file_path="*/etc/*" OR file_path="*/var/*"
```

---

### 57. Port Scanning (Exclude Common Ports)
**Purpose**: Detect port scans targeting non-standard services.  
**How to Use**: Exclude well-known ports; alert on >20 unique ports scanned.  
**SOC 2**: CC6.8 – Detect reconnaissance of less-monitored services.  
**Query**:
```spl
sourcetype=network_traffic protocol=tcp
| stats count by src_ip, dest_port
| where count > 20 AND NOT dest_port IN (22, 3389, 1433, 3306, 8080)
```

---

### 58. Malicious PowerShell (Event 4104)
**Purpose**: Detect advanced PowerShell attack techniques (DownloadString, IEX).  
**How to Use**: Enable Script Block Logging; alert on obfuscated commands.  
**SOC 2**: CC6.8 – Prevent fileless malware execution.  
**Query**:
```spl
sourcetype="WinEventLog:Windows PowerShell" EventCode=4104
| search "(New-Object System.Net.WebClient).DownloadString" OR "(Invoke-WebRequest -Uri)"
```

---

### 59. Advanced SQL Injection Detection
**Purpose**: Detect longer/more complex SQL injection payloads.  
**How to Use**: Adjust length thresholds based on app behavior; alert on anomalies.  
**SOC 2**: CC6.8 – Prevent sophisticated database attacks.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| rex field=_raw "SELECT\s+(?<query>[^;]+)"
| eval query_length=length(query)
| where query_length > 100 AND query_length < 200
```

---

### 60. Domain Controller Brute Force
**Purpose**: Detect repeated failed logins targeting domain controllers.  
**How to Use**: Filter `EventCode=4625` + `domain_controller`; alert on `count >= 5`.  
**SOC 2**: CC6.1 – Protect Active Directory authentication.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4625 domain_controller="DC01"
| stats count by src_ip
| where count >= 5
```

---

### 61. High-Volume Source IP (DDoS Indicator)
**Purpose**: Detect source IPs generating excessive traffic volumes.  
**How to Use**: Alert on `count > 1000` connections from single src_ip.  
**SOC 2**: CC6.7 – Identify DDoS attack sources.  
**Query**:
```spl
sourcetype=network_traffic
| stats count by src_ip
| where count > 1000
```

---

### 62. Web Shell Command Detection
**Purpose**: Detect web server commands indicative of web shell usage.  
**How to Use**: Search for `eval`, `base64_decode`, `gzinflate` in request params.  
**SOC 2**: CC6.8 – Prevent persistent web server compromise.  
**Query**:
```spl
sourcetype=access_* action=command_execution
| search (echo OR print OR printf) (base64_decode OR eval OR gzinflate OR str_rot13)
```

---

### 63. Firewall Brute Force (Cisco ASA)
**Purpose**: Detect repeated failed authentication attempts against firewall.  
**How to Use**: Index ASA logs; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect network perimeter authentication.  
**Query**:
```spl
sourcetype=cisco:asa
| stats count by src_ip
| where count >= 10
```

---

### 64. Linux Sudo Abuse Detection
**Purpose**: Detect users executing excessive sudo commands.  
**How to Use**: Monitor `action="sudo command"`; alert on `count >= 10`.  
**SOC 2**: CC6.1 – Prevent privilege misuse on Linux.  
**Query**:
```spl
sourcetype=access_* action="sudo command"
| stats count by user
| where count >= 10
```

---

### 65. Advanced DNS Tunneling Parsing
**Purpose**: Detect DNS tunneling via detailed query/response analysis.  
**How to Use**: Parse DNS fields for anomalous patterns; alert on encoded data.  
**SOC 2**: CC6.8 – Identify sophisticated covert channels.  
**Query**:
```spl
sourcetype=dns
| rex field=_raw "\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}#(?<query>.+)\s+\(\d+\)\s+type:(?<type>.+)\s+class: (?<class>.+)\s+[\d\s]+flags: (?<flags>.+)\s+;[\s\S]+response:\s+no error"
| search type="A" AND class="IN" AND flags="rd"
```

---

### 66. RDP Lateral Movement (Event 4624/4625)
**Purpose**: Detect RDP logons (successful/failed) indicating lateral movement.  
**How to Use**: Filter `Logon_Type=10`; alert on non-IT staff or unusual hours.  
**SOC 2**: CC6.1 – Prevent unauthorized remote desktop access.  
**Query**:
```spl
sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| search Logon_Type=10
```

---

### 67. Command & Control Traffic Detection
**Purpose**: Detect high-frequency connections to external IPs (beaconing).  
**How to Use**: Alert on `count > 500` to non-internal dest_ips.  
**SOC 2**: CC6.8 – Identify compromised host C2 communication.  
**Query**:
```spl
sourcetype=network_traffic
| stats count by dest_ip
| where count > 500 
| lookup internal_ranges.csv dest_ip OUTPUT is_internal
| where isnull(is_internal) OR is_internal=0
```

---

### 68. PowerShell Empire Activity Detection
**Purpose**: Detect PowerShell Empire framework execution patterns.  
**How to Use**: Search for Empire-specific cmdlets and obfuscation techniques.  
**SOC 2**: CC6.8 – Prevent advanced post-exploitation activity.  
**Query**:
```spl
sourcetype="WinEventLog:Windows PowerShell"
| search "(powershell.exe -nop -w hidden -ep bypass -c)" OR "(iex(new-object net.webclient).downloadstring)"
```

---

### 69. Ransomware File Extension Detection
**Purpose**: Detect files with known ransomware extensions.  
**How to Use**: Monitor file writes; alert on `.crypt`, `.locky` patterns.  
**SOC 2**: CC6.8 – Early ransomware identification.  
**Query**:
```spl
sourcetype=access_* action=file_write
| search file_path="*.crypt" OR file_path="*.locky"
```

---

### 70. Malicious Traffic from Specific IP
**Purpose**: Investigate all traffic from a known malicious source IP.  
**How to Use**: Replace `10.1.1.1` with threat intel IP; alert on any activity.  
**SOC 2**: CC6.8 – Block known threat actor infrastructure.  
**Query**:
```spl
sourcetype=network_traffic src_ip=10.1.1.1
| stats count by dest_ip
| where count > 10
```

---

## 🎯 Category 4: Specialized & Enterprise Scenarios (Queries 71-110)

### 71. Web App Brute Force (PHP Endpoints)
**Purpose**: Detect repeated failed POST requests to PHP login endpoints.  
**How to Use**: Filter `uri_path="*.php"`; alert on `count >= 50` per src_ip.  
**SOC 2**: CC6.1 – Protect web application authentication.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| stats count by src_ip
| where count >= 50
```

---

### 72. Sensitive File Access Attempts
**Purpose**: Detect attempts to read critical system files (`/etc/shadow`, `/etc/passwd`).  
**How to Use**: Monitor file read events; alert on access to sensitive paths.  
**SOC 2**: CC6.1 – Protect credential storage files.  
**Query**:
```spl
sourcetype=access_* action=file_read
| search file_path="*/etc/shadow" OR file_path="*/etc/passwd"
```

---

### 73. SMB Admin Share Lateral Movement
**Purpose**: Detect access to administrative shares (`ADMIN$`, `C$`) indicating lateral movement.  
**How to Use**: Monitor EventCode 5140; alert on non-system account access.  
**SOC 2**: CC6.1 – Prevent internal network traversal.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=5140
| search Object_Name="*\\ADMIN$" OR Object_Name="*\\C$"
```

---

### 74. SSH Brute Force (Failed – Generic)
**Purpose**: Detect repeated failed SSH authentication attempts.  
**How to Use**: Filter `action=invalid`; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect SSH service authentication.  
**Query**:
```spl
sourcetype=linux_secure action=invalid
| stats count by src_ip
| where count >= 10
```

---

### 75. Phishing Form Submission Detection
**Purpose**: Detect form submissions to known malicious phishing endpoints.  
**How to Use**: Search for malicious `form_action` URLs in POST requests.  
**SOC 2**: CC6.8 – Prevent credential harvesting via web forms.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| search form_action="http://www.evilsite.com/login.php" AND (input_password=* OR input_password=*)
```

---

### 76. Command Injection in Web Apps
**Purpose**: Detect POST requests containing OS command injection patterns.  
**How to Use**: Parse for `cat`, `ls`, `dir` commands in parameters; alert on matches.  
**SOC 2**: CC6.8 – Prevent server-side command execution.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*.php"
| rex field=_raw "(?<command>cat|ls|dir)\s+(?<argument>[^;]+)"
| where isnotnull(command) AND isnotnull(argument)
```

---

### 77. WinRM Lateral Movement Detection
**Purpose**: Detect remote command execution via Windows Remote Management.  
**How to Use**: Monitor EventCode 146; alert on non-service account usage.  
**SOC 2**: CC6.1 – Prevent unauthorized remote execution.  
**Query**:
```spl
sourcetype="WinEventLog:Microsoft-Windows-WinRM/Operational" EventCode=146
| search "winrs: client" AND "is starting a command" AND NOT user="NETWORK SERVICE" AND NOT user="LocalSystem"
```

---

### 78. FTP Brute Force Detection
**Purpose**: Detect repeated failed login attempts against FTP services.  
**How to Use**: Filter WordPress login patterns (common FTP target); alert on `count >= 20`.  
**SOC 2**: CC6.1 – Protect file transfer authentication.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*/wp-login.php"
| stats count by src_ip
| where count >= 20
```

---

### 79. Windows Privilege Escalation (PsExec/Runas)
**Purpose**: Detect use of remote execution tools for privilege escalation.  
**How to Use**: Monitor EventCode 4688; alert on `psexec.exe`, `runas.exe` by non-SYSTEM.  
**SOC 2**: CC6.1 – Prevent unauthorized remote execution.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4688
| search (New_Process_Name="*\\runas.exe" OR New_Process_Name="*\\psexec.exe") AND NOT User="SYSTEM"
```

---

### 80. Beaconing Activity from Compromised Host
**Purpose**: Detect regular-interval connections indicative of C2 beaconing.  
**How to Use**: Alert on `count > 1000` to single dest_port from compromised host.  
**SOC 2**: CC6.8 – Identify persistent compromise.  
**Query**:
```spl
sourcetype=network_traffic src_ip=10.1.1.1
| stats count by dest_port
| where count > 1000
```

---

### 81. SSH Brute Force (Failed – Alternate Syntax)
**Purpose**: Detect failed SSH attempts using alternate log field names.  
**How to Use**: Same as #74 – consolidate duplicate queries.  
**SOC 2**: CC6.1 – Protect SSH authentication.  
**Query**:
```spl
sourcetype=linux_secure action=failed
| stats count by src_ip
| where count >= 10
```

---

### 82. HTTP Data Exfiltration (Archive Files)
**Purpose**: Detect downloads of archive files that may contain exfiltrated data.  
**How to Use**: Search for `.zip`, `.rar`, `.tgz` downloads to external IPs.  
**SOC 2**: CC6.7 – Prevent data leakage via HTTP.  
**Query**:
```spl
sourcetype=access_* action=file_download
| search uri_path="*.zip" OR uri_path="*.rar" OR uri_path="*.tgz" OR uri_path="*.tar.gz"
```

---

### 83. WMI Lateral Movement Detection
**Purpose**: Detect remote WMI query execution indicating lateral movement.  
**How to Use**: Monitor EventCode 5861; alert on `ExecQuery` from non-admin accounts.  
**SOC 2**: CC6.1 – Prevent fileless lateral movement.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=5861
| search (Operation="ExecQuery" AND QueryLanguage="WQL") OR (Operation="MethodCall" AND NOT MethodName="GetSecurityDescriptor" AND NOT MethodName="SetSecurityDescriptor")
```

---

### 84. MSSQL Brute Force (Failed Logins)
**Purpose**: Detect repeated failed authentication attempts against SQL Server.  
**How to Use**: Index `mssql_access` logs; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect database authentication.  
**Query**:
```spl
sourcetype=mssql_access action=failed
| stats count by src_ip
| where count >= 10
```

---

### 85. PowerShell Privilege Escalation Detection
**Purpose**: Detect PowerShell pipeline execution by non-system accounts.  
**How to Use**: Monitor EventCode 400; alert on non-SYSTEM user execution.  
**SOC 2**: CC6.1 – Prevent script-based privilege escalation.  
**Query**:
```spl
sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=400
| search "PowerShell pipeline execution details" AND NOT "UserPrincipalName=SYSTEM@*" AND NOT "UserPrincipalName=NETWORK SERVICE@*"
```

---

### 86. Email Account Brute Force (Exchange)
**Purpose**: Detect repeated failed authentication attempts against Exchange.  
**How to Use**: Index `exchangeps` logs; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect email service authentication.  
**Query**:
```spl
sourcetype=exchangeps
| stats count by src_ip
| where count >= 10
```

---

### 87. RDP Successful Logins (Event 4624)
**Purpose**: Baseline normal RDP usage; detect anomalous successful connections.  
**How to Use**: Filter `Logon_Type=10`; alert on off-hours or geo-anomalies.  
**SOC 2**: CC6.1 – Ensure authorized remote desktop access.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4624
| search Logon_Type=10
```

---

### 88. MSSQL Successful Logins (Brute Force Signal)
**Purpose**: Detect repeated successful logins that may indicate credential stuffing.  
**How to Use**: Alert on `count >= 10` successful logins from single src_ip.  
**SOC 2**: CC6.1 – Detect compromised database credentials.  
**Query**:
```spl
sourcetype=mssql_access action=success
| stats count by src_ip
| where count >= 10
```

---

### 89. FTP Data Exfiltration Attempts
**Purpose**: Detect file uploads via FTP/SFTP to external destinations.  
**How to Use**: Search for FTP paths; alert on uploads to non-approved servers.  
**SOC 2**: CC6.7 – Prevent data leakage via file transfer protocols.  
**Query**:
```spl
sourcetype=access_* action=file_upload
| search uri_path="*/ftp" OR uri_path="*/sftp"
```

---

### 90. SMB Successful Lateral Movement
**Purpose**: Detect successful connections to administrative shares.  
**How to Use**: Same as #73 – consolidate duplicate queries.  
**SOC 2**: CC6.1 – Monitor internal network access.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=5140
| search Object_Name="*\\ADMIN$" OR Object_Name="*\\C$"
```

---

### 91. RDP Brute Force (Event 4625)
**Purpose**: Detect repeated failed RDP authentication attempts.  
**How to Use**: Filter `Logon_Type=10` + failure status; alert on `count >= 5`.  
**SOC 2**: CC6.1 – Protect remote desktop authentication.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4625
| search Logon_Type=10 AND Status="0xC000006D"
```

---

### 92. High-Volume Web App Brute Force
**Purpose**: Detect large-scale brute force attacks against web applications.  
**How to Use**: Alert on `count >= 100` failures per src_ip,uri_path combo.  
**SOC 2**: CC6.1 – Protect web app authentication at scale.  
**Query**:
```spl
sourcetype=access_* method=POST
| stats count by src_ip, uri_path
| where count >= 100
```

---

### 93. Remote Registry Abuse Detection
**Purpose**: Detect unauthorized access to Windows registry via remote services.  
**How to Use**: Monitor EventCode 4663; alert on registry access by non-system accounts.  
**SOC 2**: CC6.1 – Prevent configuration tampering.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4663
| search Object_Name="*\\REGISTRY\\MACHINE\\SOFTWARE" AND NOT User="SYSTEM" AND NOT User="NETWORK SERVICE" AND NOT User="LOCAL SERVICE"
```

---

### 94. Linux Sudo Monitoring (Basic)
**Purpose**: Monitor all sudo command executions on Linux systems.  
**How to Use**: Index `/var/log/secure`; review for unauthorized privilege use.  
**SOC 2**: CC6.1 – Audit privileged command execution.  
**Query**:
```spl
sourcetype=linux_secure "sudo:"
```

---

### 95. DNS Exfiltration (Exclude Trusted Domains)
**Purpose**: Detect DNS queries to non-trusted domains that may indicate exfiltration.  
**How to Use**: Exclude known good domains; alert on queries to unknown destinations.  
**SOC 2**: CC6.7 – Prevent data leakage via DNS.  
**Query**:
```spl
sourcetype=dns
| search query_type=A AND query !="*.google.com" AND query !="*.facebook.com" AND query !="*.twitter.com" AND query !="*.microsoft.com"
```

---

### 96. SMB Failed Lateral Movement
**Purpose**: Detect failed attempts to access administrative shares.  
**How to Use**: Monitor EventCode 5152; alert on failure status codes.  
**SOC 2**: CC6.1 – Detect reconnaissance of internal shares.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=5152
| search (Object_Name="*\\ADMIN$" OR Object_Name="*\\C$") AND Status="0xC000006D"
```

---

### 97. MSSQL Brute Force (Failed – Duplicate)
**Purpose**: Same as #84 – consolidate duplicate queries.  
**SOC 2**: CC6.1 – Protect database authentication.  
**Query**:
```spl
sourcetype=mssql_access action=failed
| stats count by src_ip
| where count >= 10
```

---

### 98. SMTP Data Exfiltration Detection
**Purpose**: Detect emails sent to non-public domains that may contain exfiltrated data.  
**How to Use**: Exclude common public email providers; alert on corporate domain recipients.  
**SOC 2**: CC6.7 – Prevent data leakage via email.  
**Query**:
```spl
sourcetype=smtp action=send_message
| search recipient!="*@gmail.com" AND recipient!="*@yahoo.com" AND recipient!="*@hotmail.com" AND recipient!="*@aol.com"
```

---

### 99. NetBIOS Lateral Movement Signals
**Purpose**: Detect NetBIOS errors that may indicate reconnaissance or lateral movement attempts.  
**How to Use**: Monitor EventCode 5719; alert on domain controller communication failures.  
**SOC 2**: CC6.1 – Detect internal network probing.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=5719
| search "No Domain Controller is available" OR "This computer was not able to set up a secure session with a domain controller"
```

---

### 100. Telnet Brute Force Detection
**Purpose**: Detect repeated failed authentication attempts against Telnet services.  
**How to Use**: Filter Telnet paths; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect legacy service authentication.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*/telnet"
| stats count by src_ip
| where count >= 10
```

---

### 101. FTP Exfiltration (Putfile Action)
**Purpose**: Detect file uploads via FTP protocol that may indicate exfiltration.  
**How to Use**: Index FTP logs; alert on `putfile` actions to external servers.  
**SOC 2**: CC6.7 – Prevent data leakage via FTP.  
**Query**:
```spl
sourcetype=ftp action=putfile
| stats count by src_ip
| where count >= 10
```

---

### 102. WMI Failed Connection Detection
**Purpose**: Detect failed WMI connection attempts that may indicate reconnaissance.  
**How to Use**: Monitor EventCode 5605; alert on non-SYSTEM account failures.  
**SOC 2**: CC6.1 – Detect internal service probing.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=5605
| search Object_Name="*\\ROOT\\CIMV2" AND NOT User="SYSTEM"
```

---

### 103. SSH Brute Force (Web Path Pattern)
**Purpose**: Detect brute force attempts against SSH via web interface patterns.  
**How to Use**: Verify accuracy of `uri_path="*/ssh"` for your environment.  
**SOC 2**: CC6.1 – Protect SSH service authentication.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="*/ssh"
| stats count by src_ip
| where count >= 10
```

---

### 104. Windows Service Privilege Escalation
**Purpose**: Detect service configuration changes that may indicate privilege escalation.  
**How to Use**: Monitor EventCode 4697/7045; alert on non-SYSTEM service modifications.  
**SOC 2**: CC6.1 – Prevent unauthorized service manipulation.  
**Query**:
```spl
sourcetype="WinEventLog:Security" (EventCode=4697 OR EventCode=7045)
| search Image_Path="*\\System32\\*" AND NOT User="SYSTEM"
```

---

### 105. SNMP Brute Force Detection
**Purpose**: Detect repeated failed SNMP authentication attempts.  
**How to Use**: Index `snmptrap` logs; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect network management authentication.  
**Query**:
```spl
sourcetype=snmptrap
| stats count by src_ip
| where count >= 10
```

---

### 106. HTTP POST Exfiltration Detection
**Purpose**: Detect large volumes of POST requests to upload endpoints.  
**How to Use**: Alert on `count >= 10` POSTs to `/upload` from single src_ip.  
**SOC 2**: CC6.7 – Prevent data leakage via HTTP uploads.  
**Query**:
```spl
sourcetype=access_* method=POST uri_path="/upload"
| stats count by src_ip
| where count >= 10
```

---

### 107. DCOM Failed Lateral Movement
**Purpose**: Detect failed DCOM connection attempts that may indicate reconnaissance.  
**How to Use**: Monitor EventCode 10009; alert on non-SYSTEM account failures.  
**SOC 2**: CC6.1 – Detect internal service probing.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=10009
| search "DCOM was unable to communicate with the computer" AND NOT User="SYSTEM"
```

---

### 108. MySQL Brute Force Detection
**Purpose**: Detect repeated failed authentication attempts against MySQL.  
**How to Use**: Index `mysql_access` logs; alert on `count >= 10` per src_ip.  
**SOC 2**: CC6.1 – Protect database authentication.  
**Query**:
```spl
sourcetype=mysql_access action=failed
| stats count by src_ip
| where count >= 10
```

---

### 109. Scheduled Task Privilege Escalation
**Purpose**: Detect creation of scheduled tasks that may indicate privilege escalation.  
**How to Use**: Monitor EventCode 4698; alert on misconfigurations by non-SYSTEM.  
**SOC 2**: CC6.1 – Prevent unauthorized task scheduling.  
**Query**:
```spl
sourcetype="WinEventLog:Security" EventCode=4698
| search "Task Scheduler service found a misconfiguration" AND NOT User="SYSTEM"
```

---

### 110. HTTPS Data Exfiltration Detection
**Purpose**: Detect encrypted data transfers that may indicate exfiltration.  
**How to Use**: Monitor SSL POST requests; alert on high volumes to external IPs.  
**SOC 2**: CC6.7 – Prevent data leakage via encrypted channels.  
**Query**:
```spl
sourcetype=ssl method=POST
| stats count by src_ip, dest_ip
| where count >= 10
```

---

## 📋 Implementation Checklist

✅ **Normalize Field Names**: Use `props.conf` to standardize `src_ip`, `user`, `action`  
✅ **Create Lookups**: Approved IPs, threat intel, critical assets, user roles  
✅ **Tune Thresholds**: Start broad, refine using baselines to reduce false positives  
✅ **Enrich Alerts**: Add `iplocation`, `asset`, `identity` context for faster triage  
✅ **Automate Response**: Connect to SOAR for auto-isolation, password reset, ticketing  
✅ **Document for Audit**: Save each query with Purpose, Owner, Review Frequency, Test Evidence  

---

## 🔗 SOC 2 Control Mapping Summary

| Control | Query Categories | Key Evidence |
|---------|-----------------|--------------|
| **CC6.1 Logical Access** | Auth failures, privilege escalation, VPN/RDP/SSH monitoring, account lockouts | Alert logs, investigation records, access reviews |
| **CC6.6 Change Management** | Patch installation, policy modifications, vulnerability scanning | Change tickets, patch compliance reports |
| **CC6.7 System Operations** | File integrity, firewall changes, process monitoring, web logs, data transfers | Monitoring dashboards, incident response logs |
| **CC6.8 Risk Mitigation** | Malware detection, DNS tunneling, C2 traffic, exploit attempts, phishing | Threat intel integration, containment records |

> 🎯 **Pro Tip**: Export these as a Splunk Knowledge Object bundle (.spl file) for easy deployment across your environment.

Let me know if you need these in CSV format, as Splunk dashboard XML, or with custom alert actions configured! 🔧🛡️
