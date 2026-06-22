# Chapter 20: Threat Intelligence — Knowing Your Enemy Before They Strike

> "If you know the enemy and know yourself, you need not fear the result of a hundred battles." — Sun Tzu

---

## Table of Contents
1. Threat Intelligence Fundamentals
2. MITRE ATT&CK Framework — Deep Dive
3. Indicators of Compromise (IOCs)
4. Threat Intelligence Platforms & Feeds
5. Threat Actor Profiling & Attribution
6. Threat Hunting
7. Adversary Simulation & Purple Teaming
8. Expert Discussion: Alex & Jordan
9. Top 10 Interview Questions

---

## 1. Threat Intelligence Fundamentals

### What Is Threat Intelligence? (More Than Just a List of Bad IPs)

Most people think threat intelligence means "a list of bad IP addresses." That is like saying medicine means "a list of pills." The list is the least interesting part. What matters is the context, the analysis, and the actionability.

Threat intelligence (TI) is processed, analyzed information about current and potential cyberattacks that helps organizations make better security decisions. The key word is "actionable" — raw data becomes intelligence only after it has been processed, analyzed, and contextualized to be useful to a specific decision-maker.

Let me illustrate with an example:

**Raw data:** IP address 185.220.101.45 sent traffic to port 443 of your server.

**Processed information:** 185.220.101.45 is a known Tor exit node that has appeared in 23 attack campaigns against financial sector organizations over the past 90 days.

**Intelligence:** An adversary known for targeting financial services organizations is likely using Tor infrastructure to probe your external attack surface. Based on their historical TTPs, the next step is likely credential stuffing against your login portal. Recommended action: implement rate limiting on login endpoints and alert on sustained connection attempts from Tor exit nodes.

See the difference? The raw IP address tells you something happened. The intelligence tells you what it means, who's doing it, what they'll likely do next, and what you should do about it.

**Three requirements for true threat intelligence:**

1. **Relevant:** Specific to your industry, geography, technology stack, or threat profile
2. **Timely:** Current enough to act on (a list of attack IPs from 2019 is historical record, not intelligence)
3. **Actionable:** Something you can actually do with it — block an IP, hunt for an artifact, patch a system, update a detection rule

### The Intelligence Cycle

The intelligence cycle is a six-phase model originally developed by military intelligence agencies and adapted for cybersecurity. It describes how raw data becomes actionable intelligence.

```
+================================================================+
|                    THE INTELLIGENCE CYCLE                       |
|                                                                  |
|         +------------------+                                     |
|    +--->|   1. DIRECTION   |<---+                               |
|    |    | (What do we need |    |                               |
|    |    |  to know?)       |    |                               |
|    |    +--------+---------+    |                               |
|    |             |              |                               |
|    |             v              |                               |
|    |    +------------------+   |                               |
|    |    |  2. COLLECTION   |   |                               |
|    |    | (Gather raw data |   | 6. FEEDBACK                  |
|    |    |  from sources)   |   | (Did it help?               |
|    |    +--------+---------+   |  Improve process)           |
|    |             |              |                               |
|    |             v              |                               |
|    |    +------------------+   |                               |
|    |    |  3. PROCESSING   |   |                               |
|    |    | (Clean, normalize|   |                               |
|    |    |  data)           |   |                               |
|    |    +--------+---------+   |                               |
|    |             |              |                               |
|    |             v              |                               |
|    |    +------------------+   |                               |
|    |    |  4. ANALYSIS     |   |                               |
|    |    | (Find patterns,  |   |                               |
|    |    |  draw conclusions|   |                               |
|    |    +--------+---------+   |                               |
|    |             |              |                               |
|    |             v              |                               |
|    |    +------------------+   |                               |
|    +--- |5. DISSEMINATION  |---+                               |
|         | (Deliver to right|                                    |
|         |  person, right   |                                    |
|         |  format, right   |                                    |
|         |  time)           |                                    |
|         +------------------+                                    |
+================================================================+
```

**Phase 1 — Direction (Requirements Setting):**
What questions does the intelligence need to answer? This is often called "Priority Intelligence Requirements" (PIRs). Examples:
- "Which threat actors are currently targeting the financial services sector?"
- "What attack techniques are being used against our technology stack (Windows Active Directory, Salesforce, AWS)?"
- "Are any of our executives or employees being targeted in spear-phishing campaigns?"

Without clear direction, you collect everything and analyze nothing useful.

**Phase 2 — Collection:**
Gathering raw data from all relevant sources. Sources include:
- Open source intelligence (OSINT): blogs, threat reports, government advisories
- Technical feeds: IP/domain/hash blocklists, vulnerability databases
- Human intelligence (HUMINT): industry information sharing groups (ISACs)
- Dark web monitoring: underground forums, ransomware leak sites
- Internal telemetry: your own logs, SIEM data, EDR alerts

**Phase 3 — Processing:**
Raw data is rarely useful directly. Processing involves:
- Parsing: extracting structured data from unstructured text
- Normalization: converting all data to a common format (STIX 2.1)
- Deduplication: removing duplicate indicators
- Enrichment: adding context (geolocation, WHOIS, VirusTotal score)
- Validation: checking that indicators are accurate and current

**Phase 4 — Analysis:**
The human brain (or increasingly, ML/AI) finds patterns, connections, and meaning:
- What techniques does this threat actor use?
- How does this malware family propagate?
- What is the likely target of this new campaign?
- Which of our assets match the victim profile of this threat group?

This is where data becomes intelligence.

**Phase 5 — Dissemination:**
Getting the right intelligence to the right person at the right time in the right format:
- CISO gets a strategic briefing on emerging threats
- SOC analysts get new detection rules and IOCs
- Firewall team gets updated blocklists
- Patch management team gets critical vulnerability list

**Phase 6 — Feedback:**
Consumers of intelligence report back: Was it accurate? Was it useful? Did the blocklist cause false positives? This feedback improves the entire cycle.

### Intelligence Types: The Four Levels

**Strategic Intelligence — For C-Suite and Board**

Strategic intelligence answers the "so what?" question for business leaders. It covers:
- Geopolitical threats: Nation-state actors targeting your industry
- Business risk: What cyber threats could disrupt your operations, supply chain, or reputation?
- Threat landscape trends: Is ransomware declining? Are software supply chain attacks increasing?
- Long-term capability building: Where should we invest in security over the next 3 years?

Format: Executive reports, quarterly briefings, threat landscape summaries
Audience: CISO, CIO, CEO, Board of Directors
Example: "Russian threat groups have increased targeting of energy sector organizations in response to sanctions. As a power grid operator, the risk of destructive attacks is elevated. We recommend..."

Characteristics: Long shelf life (weeks/months), business language, no technical jargon, actionable at the organizational/investment level.

**Operational Intelligence — For Security Managers and Incident Responders**

Operational intelligence answers "what is happening now?" It covers specific ongoing campaigns, adversary behavior during active incidents, and attack campaigns targeting your sector.

Format: Campaign analysis reports, adversary profiles, incident briefings
Audience: Security managers, threat hunters, incident responders
Example: "The ALPHV/BlackCat ransomware group is currently running a campaign against healthcare organizations in the US and UK. Initial access is via phishing emails impersonating insurance companies. The email contains a macro-enabled Word document. After initial access, they establish persistence via a scheduled task and move laterally using legitimate RDP."

Characteristics: Medium shelf life (days/weeks), tactical but readable, links TTPs to specific defenses.

**Tactical Intelligence — For SOC Analysts**

Tactical intelligence is the "how" — specific adversary Tactics, Techniques, and Procedures (TTPs). It tells analysts what to look for.

Format: MITRE ATT&CK mappings, technique explanations, detection guidance
Audience: SOC analysts, detection engineers, threat hunters
Example: "This campaign uses T1566.001 (Spear Phishing with Attachment) for initial access, followed by T1059.001 (PowerShell) for execution, T1053.005 (Scheduled Task) for persistence, T1021.001 (RDP) for lateral movement."

Characteristics: Medium shelf life (weeks), technical but actionable, maps to specific detection rules.

**Technical Intelligence — For Security Engineers and Analysts**

Technical intelligence is the most granular level — specific, machine-readable indicators:
- IP addresses of C2 servers
- File hashes (MD5, SHA1, SHA256) of malware samples
- Domain names used in phishing campaigns
- URL patterns for malicious downloads
- YARA rules for malware detection
- Snort/Suricata rules for network detection

Characteristics: Very short shelf life (hours/days), immediately actionable, can be automated, degrades quickly as attackers rotate infrastructure.

```
+----------------------------------------------------------+
|              INTELLIGENCE TYPE COMPARISON                  |
+----------------------------------------------------------+
| Type        | Audience    | Shelf Life  | Format         |
|-------------|-------------|-------------|----------------|
| Strategic   | C-Suite     | Months      | Executive brief|
| Operational | Sec Mgr/IR  | Weeks       | Campaign report|
| Tactical    | SOC Analyst | Days-Weeks  | ATT&CK mappings|
| Technical   | Engineers   | Hours-Days  | IOC lists/rules|
+----------------------------------------------------------+
```

### Threat Actors — Who Are the Bad Guys?

**Nation-State APT Groups:**
Advanced Persistent Threats backed by governments. Characteristics: well-funded, patient (months or years of access), sophisticated tools, specific strategic objectives (espionage, sabotage, intellectual property theft).

**Cybercriminals:**
Financially motivated. Characteristics: ransomware, bank fraud, BEC (Business Email Compromise), crypto theft. Organized like businesses — Ransomware-as-a-Service (RaaS) models, affiliate programs, HR departments, customer service for ransom payments.

**Hacktivists:**
Ideologically motivated. Attack targets based on political or social beliefs. Examples: Anonymous (various campaigns), KillNet (pro-Russia DDoS attacks), Belarusian Cyber Partisans (anti-Lukashenko government). Usually less sophisticated but can cause significant disruption through DDoS and defacement.

**Insider Threats:**
Current or former employees, contractors, or business partners with legitimate access who misuse it. Can be malicious (theft, sabotage), negligent (accidental data exposure), or compromised (account hijacked by external attacker).

**Script Kiddies:**
Low-skill attackers using pre-built tools and exploits without deep understanding. Often opportunistic — they attack whatever they can access rather than specific targets. While individually not highly sophisticated, the volume of script kiddie attacks is enormous and they successfully compromise many poorly-secured systems.

---

## 2. MITRE ATT&CK Framework — Deep Dive

### What Is ATT&CK? A Real-World Adversary Behavior Knowledge Base

MITRE ATT&CK (Adversary Tactics, Techniques, and Common Knowledge) is a globally-accessible knowledge base of adversary tactics and techniques based on real-world observations. It was created by MITRE Corporation, a US non-profit research organization, in 2013, starting from internal research and expanding based on contributions from the security community worldwide.

The key phrase: "based on real-world observations." ATT&CK does not describe theoretical attacks. Every technique in ATT&CK has been documented as actually used by real threat actors in real incidents. There are references to APT reports, incident analyses, and malware analyses for every entry.

Think of ATT&CK as a universal threat language — a shared vocabulary for describing how cyberattacks happen. Before ATT&CK, every organization and security vendor described attacks in different terms. After ATT&CK, the entire industry can communicate precisely: "The attacker used T1059.001 (PowerShell) and T1055.012 (Process Hollowing)."

### The Structure: Tactics — Techniques — Sub-techniques

**Tactics** represent the adversary's goal — the "why" of an attack step. ATT&CK for Enterprise has 14 tactics:

1. **Reconnaissance (TA0043):** Gathering information before attacking
2. **Resource Development (TA0042):** Building attack infrastructure (buying domains, setting up servers)
3. **Initial Access (TA0001):** Getting the first foothold into the victim
4. **Execution (TA0002):** Running malicious code
5. **Persistence (TA0003):** Maintaining access across reboots/disruptions
6. **Privilege Escalation (TA0004):** Getting higher-level permissions
7. **Defense Evasion (TA0005):** Avoiding detection
8. **Credential Access (TA0006):** Stealing credentials
9. **Discovery (TA0007):** Exploring the compromised environment
10. **Lateral Movement (TA0008):** Moving from system to system
11. **Collection (TA0009):** Gathering data for exfiltration
12. **Command and Control (TA0011):** Communicating with compromised systems
13. **Exfiltration (TA0010):** Stealing data out of the environment
14. **Impact (TA0040):** Destructive actions (ransomware, data deletion)

**Techniques** describe the "how" — the specific method used to accomplish a tactic. Each technique has:
- A unique ID (T1566, T1078, T1059, etc.)
- A name
- A description of how attackers use it
- Detection recommendations
- Mitigation recommendations
- Procedure examples: specific malware families or threat groups documented using this technique
- References to source reports

**Sub-techniques** provide more granular specificity. Example:
- T1059: Command and Scripting Interpreter (tactic: Execution)
  - T1059.001: PowerShell
  - T1059.002: AppleScript
  - T1059.003: Windows Command Shell
  - T1059.004: Unix Shell
  - T1059.005: Visual Basic
  - T1059.006: Python
  - T1059.007: JavaScript

```
+================================================================+
|              ATT&CK MATRIX OVERVIEW (Simplified)               |
+================================================================+
|                                                                  |
| RECON  | RESOURCE | INITIAL  | EXEC   | PERSIST| PRIV   |      |
|        | DEV      | ACCESS   |        |        | ESC    |      |
|--------|----------|----------|--------|--------|--------|------|
|Active  |Acquire   |Phishing  |Command |Boot/   |Abuse   |      |
|Scanning|Infra     |T1566     |Script  |Logon   |Elev    |      |
|        |          |          |Interp  |Autorun |Control |      |
|        |          |Valid     |T1059   |T1037   |        |      |
|Gather  |Obtain    |Accounts  |        |        |Access  |      |
|Victim  |Capab-    |T1078     |Exploit |Create  |Token   |      |
|Info    |ilities   |          |Client  |Account |Manip   |      |
|        |          |External  |T1203   |T1136   |T1134   |      |
|        |          |Remote    |        |        |        |      |
|        |          |Services  |Schedul |Event   |Create/ |      |
|        |          |T1133     |Task    |Trigger  |Modify  |      |
|        |          |          |T1053   |Exec    |Process |      |
|--------|----------|----------|--------|--------|--------|------|
|                                                                  |
| DEF    | CRED     | DISCOV   | LAT    | COLLEC | C2     | EXFIL|
| EVASION| ACCESS   | ERY      | MOVE   | TION   |        |      |
|--------|----------|----------|--------|--------|--------|------|
|Deob-   |Brute     |Account   |Exploit |Archive |App     |Auto  |
|fuscate |Force     |Discovery |Remote  |Collect |Layer   |Exfil |
|T1140   |T1110     |T1087     |Service |Data    |Proto   |T1020 |
|        |          |          |T1210   |T1560   |T1071   |      |
|Signed  |Credential|File &    |        |        |        |Exfil |
|Binary  |Dumping   |Dir Disc  |Lateral |Browser |Encrypt |to C2 |
|Proxy   |T1003     |T1083     |Tool    |Session |Channel |T1041 |
|Exec    |          |          |Transfer|Hijack  |T1573   |      |
|T1218   |          |          |T1570   |T1185   |        |      |
|        |Steal Web |Network   |        |        |Web     |Sched |
|Masquer-|Session   |Service   |Remote  |Data    |Service |Trans |
|ading   |Cookie    |Discovery |Service |from    |T1102   |T1029 |
|T1036   |T1539     |T1046     |T1021   |Local   |        |      |
|--------|----------|----------|--------|--------|--------|------|
|                                                                  |
|  IMPACT: Ransomware T1486 | Data Destruction T1485 |          |
|          Defacement T1491 | Resource Hijack T1496  |          |
+================================================================+
```

### Key Techniques to Know in Depth

**T1566 — Phishing (Initial Access)**

The most common initial access technique across all threat actor categories. Sub-techniques:
- T1566.001: Spear Phishing Attachment — malicious document, macro, or executable
- T1566.002: Spear Phishing Link — URL to credential harvester or malware download
- T1566.003: Spear Phishing via Service — using LinkedIn messages, Teams, Slack

Why it's so successful: humans are the weakest link. A phishing email exploits trust, urgency, and authority — three psychological triggers that bypass rational evaluation.

Detection: Email gateway filtering, sandboxing attachments, user-reported phishing, anomalous email metadata analysis.

**T1078 — Valid Accounts (Initial Access, Persistence, Privilege Escalation, Defense Evasion)**

This technique appears under FOUR tactics because using legitimate credentials is so versatile. Attackers use valid accounts to:
- Gain initial access (stolen credentials from breaches or phishing)
- Maintain persistence (create backdoor accounts)
- Escalate privileges (admin account credentials)
- Evade defense (looks like legitimate user activity)

Sub-techniques:
- T1078.001: Default Accounts — factory-default credentials (admin/admin)
- T1078.002: Domain Accounts — Active Directory domain credentials
- T1078.003: Local Accounts — local machine credentials
- T1078.004: Cloud Accounts — AWS IAM, Azure AD credentials

**T1003 — OS Credential Dumping (Credential Access)**

How attackers steal credentials from the operating system:
- T1003.001: LSASS Memory — Mimikatz targeting lsass.exe
- T1003.002: Security Account Manager (SAM) — Windows local account database
- T1003.003: NTDS — Active Directory database (domain-wide credentials)
- T1003.004: LSA Secrets — service account credentials
- T1003.007: Proc Filesystem — /proc/[pid]/mem on Linux
- T1003.008: /etc/passwd and /etc/shadow — Linux credential files

**T1486 — Data Encrypted for Impact (Impact)**

Ransomware's defining technique. Attackers encrypt victim files to deny access and demand ransom for decryption keys.

Detection: Monitoring for mass file modifications (thousands of files changing extension in minutes), VSS (Volume Shadow Copy) deletion (attackers delete backups to prevent recovery), encryption activity from unusual processes.

**T1055 — Process Injection (Defense Evasion, Privilege Escalation)**

Injecting malicious code into a legitimate running process. The malicious code runs inside explorer.exe or svchost.exe — trusted processes that are whitelisted in most security tools.

Sub-techniques:
- T1055.001: Dynamic-link Library Injection (DLL injection)
- T1055.002: Portable Executable Injection
- T1055.003: Thread Execution Hijacking
- T1055.012: Process Hollowing — create suspended process, replace code, resume
- T1055.013: Process Doppelganging — exploits Windows NTFS transactions

### ATT&CK Navigator — Visualizing Coverage

ATT&CK Navigator (https://mitre-attack.github.io/attack-navigator/) is a web-based tool for creating and visualizing ATT&CK matrices. You can:

- Color techniques by detection coverage (red = no detection, green = strong detection)
- Layer multiple groups to compare threat actors
- Export your coverage map to share with management
- Import threat actor profiles to see their specific techniques

**Use cases:**
1. **Coverage gap analysis:** Color all techniques where you have SIEM detections. Red areas = coverage gaps = detection engineering priorities.
2. **Threat actor comparison:** Load APT29 + APT28 profiles. Overlap = highest-priority coverage.
3. **Red team planning:** Build an attack plan using real threat actor techniques.
4. **Purple team tracking:** Document which techniques were tested and detected.

### Using ATT&CK for Threat Hunting

ATT&CK provides a hunting hypothesis generator. For each technique:
1. Look up the technique (e.g., T1003.001 — LSASS Memory Dumping)
2. Read the "Detection" section: "Monitor for processes accessing LSASS, especially lsass.exe memory"
3. Convert to a hunt query:

```
Sysmon Event ID 10 (ProcessAccess):
- TargetImage: lsass.exe
- CallTrace contains: UNKNOWN or suspicious modules

Splunk query:
index=sysmon EventID=10 TargetImage="*lsass.exe"
| stats count by SourceImage, GrantedAccess
| where count > 3
```

### Using ATT&CK for Detection Engineering

ATT&CK helps prioritize which detections to build. Not all 500+ techniques are equally relevant to your organization. Prioritization approach:
1. Identify which threat actors target your industry (use ATT&CK Groups)
2. Download their technique lists
3. Map against your current detection coverage
4. Build detections for the highest-priority gaps

---

## 3. Indicators of Compromise (IOCs)

### What Are IOCs and Why Do They Matter?

An Indicator of Compromise is a piece of forensic evidence that suggests a system has been compromised or targeted by an attack. Think of IOCs like fingerprints left at a crime scene. They help investigators confirm a breach occurred, identify what malware was used, and find other victims.

**IOC Types:**

**Atomic indicators** — cannot be broken down further:
- IP addresses: 185.220.101.45 (known C2 server)
- Domain names: malicious-cdn.com (phishing/C2 domain)
- Email addresses: phishing@fake-bank.com
- File hashes (MD5/SHA1/SHA256): unique fingerprint of a malware binary
- URLs: https://malicious-cdn.com/payload.exe

**Computed indicators** — derived from analysis:
- Registry keys: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\malware
- Mutex names: Global\{1234ABCD} (malware creates unique mutex to prevent double-execution)
- File paths: C:\ProgramData\WindowsUpdate\svchost.exe (malware masquerading)
- Network patterns: specific HTTP User-Agent strings used by malware

**Behavioral indicators** — patterns of behavior:
- LSASS being accessed by unusual processes
- PowerShell downloading and executing code from memory
- Unusual scheduled task creation followed by network connection

### IOC Sharing Formats

For threat intelligence to be useful across organizations, IOCs need to be in standardized, machine-readable formats.

**STIX 2.1 (Structured Threat Information Expression):**

STIX is the language for describing cyber threat information in a structured way. It's like JSON but with a schema specifically designed for cybersecurity.

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
  "created": "2024-01-15T09:00:00Z",
  "modified": "2024-01-15T09:00:00Z",
  "name": "Malicious IP - APT29 C2",
  "pattern": "[ipv4-addr:value = '185.220.101.45']",
  "pattern_type": "stix",
  "valid_from": "2024-01-15T09:00:00Z",
  "labels": ["malicious-activity"],
  "confidence": 90,
  "description": "IP address used as C2 server by APT29 in phishing campaign targeting government contractors",
  "kill_chain_phases": [
    {
      "kill_chain_name": "mitre-attack",
      "phase_name": "command-and-control"
    }
  ]
}
```

STIX 2.1 can represent not just IOCs but complex relationships:
- Threat actor uses malware
- Malware communicates with IP address
- Campaign attributed to threat actor
- Vulnerability exploited by attack pattern

**TAXII (Trusted Automated Exchange of Intelligence Information):**

TAXII is the transport mechanism for STIX data. Think of STIX as the language and TAXII as the postal service. TAXII defines:
- Collections: groups of STIX objects (like a feed)
- API endpoints: how to subscribe, push, and pull intelligence
- Authentication: how sharing partners authenticate

```
TAXII Server (Threat Intel Provider)
        |
        | HTTPS (TAXII protocol)
        |
TAXII Client (Your SIEM/TIP)
        |
        | Parse STIX objects
        |
Detection Rules, Blocklists, IOC Database
```

**MISP (Malware Information Sharing Platform):**

MISP is an open-source threat intelligence platform that facilitates sharing of IOCs between organizations. Think of MISP as the GitHub of threat intelligence — a collaborative repository where organizations share what they know about threats.

```
MISP Features:
- Event management: each attack campaign is an "event" with associated IOCs
- Correlations: automatically finds connections between events
- Taxonomies: standardized classification of events (sector, threat level)
- Export: STIX, OpenIOC, CSV, Snort rules, YARA rules
- Synchronization: MISP instances can sync with each other (federation)
- Access controls: sharing groups (share with everyone, or just your ISAC)

MISP Feeds available publicly:
- CIRCL MISP feeds: https://www.misp-project.org/feeds/
- Abuse.ch ThreatFox
- AlienVault OTX
- US-CERT indicators
- Over 50 curated public feeds
```

### IOC Quality vs. Quantity

Here is one of the most important — and frequently misunderstood — concepts in threat intelligence: more IOCs does not mean better intelligence.

**The IOC quality problem:**

Imagine you receive a feed of 100,000 IP addresses labeled "malicious." You block all of them in your firewall. What happens?

1. Some blocks are correct — real malicious IPs
2. Many blocks are stale — the attacker moved on, these IPs are now clean
3. Some blocks break legitimate services — IP re-assignment means a CDN IP that was malicious is now hosting legitimate traffic
4. False positive alerts — your SIEM fires thousands of alerts on these IPs, overwhelming your analysts

**IOC age and degradation:**

```
IOC Type          Average Useful Lifetime
IP Addresses:     Hours to days (attackers rotate infrastructure rapidly)
Domain Names:     Days to weeks (cheaper to replace but takes time)
URLs:             Hours to days (campaigns are often short-lived)
File Hashes:      Weeks to months (recompiling changes hash, but TTPs persist)
YARA Rules:       Months (catch malware families, not individual samples)
TTP-based rules:  Years (behaviors change much more slowly than IOCs)
```

**The pyramid of pain** (David Bianco's model):

```
+====================+
| ATT&CK TTPs        | <-- Hardest for attackers to change
| (Behaviors)        |     (changing technique requires different skills)
+====================+
| Tools              |
| (Malware families) |
+====================+
| Network/Host       |
| Artifacts          |
+====================+
| Domain Names       |
+====================+
| IP Addresses       |
+====================+
| File Hashes        | <-- Easiest for attackers to change
| (MD5/SHA)          |     (recompile binary = new hash)
+====================+
```

Key insight: blocking at the bottom of the pyramid is easy for you and easy for attackers to bypass. Detecting at the top of the pyramid (TTPs/behaviors) is harder to build but much harder for attackers to evade.

### IOC Pivot Analysis

When you find one IOC, it should lead you to others through pivot analysis. This is how threat analysts "unwrap" attack infrastructure:

```
Start: Malicious domain c2.evil-campaign.com

Pivot 1: WHOIS/Registration
-> Registered with: Registrar X, Email: attacker@protonmail.com

Pivot 2: DNS history (passive DNS)
-> c2.evil-campaign.com resolved to 185.220.101.45

Pivot 3: IP 185.220.101.45 - what else resolved to this IP?
-> Passive DNS shows: malware-download.com also resolved here

Pivot 4: TLS certificate for malware-download.com
-> Cert SHA256: abc123
-> Same cert used by: backdoor-c2.net

Pivot 5: Shodan lookup of 185.220.101.45
-> Port 8443 open, Cobalt Strike default SSL cert
-> Other IPs with same cert: 185.220.101.46, 185.220.101.47

Result: From one IOC, identified an entire C2 infrastructure cluster
Tools: VirusTotal, Shodan, WHOIS history, PassiveDNS (SecurityTrails, DNSDB)
```

---

## 4. Threat Intelligence Platforms & Feeds

### Open Source Threat Intelligence Feeds

Free threat intelligence feeds are essential for organizations without budget for commercial TI. Quality varies enormously, but the best free sources are excellent.

**AlienVault OTX (Open Threat Exchange):**

OTX, now owned by AT&T Cybersecurity, is the world's largest open threat exchange. Anyone can contribute and consume threat intelligence. It's a community platform where security researchers, vendors, and organizations share "pulses" (threat packages containing IOCs and context).

```
OTX Key Features:
- 100,000+ active contributors worldwide
- Millions of IOCs updated daily
- Industry-specific threat feeds
- Direct SIEM integration (Splunk, QRadar, etc.)
- API for automated consumption
- Free for all users

Quality consideration:
- Community-sourced = variable quality
- Best practice: filter by reputation of contributor
- Use API with confidence scoring to filter high-quality IOCs
```

**Abuse.ch — Focused, High-Quality Threat Data:**

Abuse.ch is a research project providing some of the most operationally valuable free threat intelligence:

- **MalwareBazaar:** Database of malware samples with file hashes, YARA rules, download capability for sandboxing
- **URLhaus:** Database of URLs distributing malware in real-time
- **ThreatFox:** IOC database with expiration dates (when IOCs are no longer valid)
- **Feodo Tracker:** Banking malware botnet C&C server tracking
- **SSL Blacklist:** Malicious SSL certificates used by malware

```bash
# Consuming Abuse.ch feeds:
# URLhaus CSV:
curl https://urlhaus.abuse.ch/downloads/csv/

# ThreatFox daily export:
curl https://threatfox.abuse.ch/export/json/recent/

# MalwareBazaar search by hash:
curl -d query=get_info -d hash=YOUR_HASH_HERE https://mb-api.abuse.ch/api/v1/
```

**Emerging Threats (Proofpoint ET) — Network Detection Rules:**

Emerging Threats provides Snort and Suricata rules updated daily based on current threat intelligence. These rules detect network traffic patterns associated with malware, C2, and attack tools.

```
Free ruleset (ET Open): available free, slightly delayed
Pro ruleset (ET Pro): commercial, real-time, more rules

Categories of ET rules:
- emerging-malware.rules: Malware traffic signatures
- emerging-exploit.rules: Exploit kit traffic
- emerging-trojan.rules: Trojan C2 communication
- emerging-phishing.rules: Phishing infrastructure
- emerging-scan.rules: Scanning/reconnaissance activity
```

**CISA (Cybersecurity and Infrastructure Security Agency) — Government-Grade Feeds:**

CISA provides free, authoritative threat intelligence primarily for critical infrastructure operators:

- **Known Exploited Vulnerabilities (KEV) catalog:** Actively exploited vulnerabilities requiring mandatory patching for federal agencies. Also the highest-priority patching list for all organizations.
- **AIS (Automated Indicator Sharing):** Machine-to-machine IOC sharing via STIX/TAXII. Free for US-based organizations.
- **Advisories:** Detailed technical reports on specific threat actors and campaigns. Frequently joint advisories with FBI, NSA, and Five Eyes partners.
- **#StopRansomware advisories:** Campaign-specific advisories when major ransomware groups are actively attacking.

**Pros and cons of free feeds:**

```
+------------------------------------------+
| FREE FEEDS PROS AND CONS                  |
+------------------------------------------+
| PROS:                                     |
| - No cost                                 |
| - Large community coverage               |
| - Good for commodity threats             |
| - Some (Abuse.ch, CISA) are excellent   |
|                                          |
| CONS:                                    |
| - Variable quality                       |
| - Limited context/analysis              |
| - No SLA or support                     |
| - May lag commercial for cutting-edge   |
| - Requires analyst time to evaluate     |
+------------------------------------------+
```

### Commercial Threat Intelligence Platforms

For organizations that can invest, commercial TI platforms provide significant advantages in quality, context, and integration.

**Recorded Future:**

Recorded Future is the largest commercial threat intelligence provider. They use AI/ML to aggregate and analyze data from:
- Open web, deep web, dark web
- Technical indicators
- Geopolitical sources
- Paste sites, code repositories, hacker forums

Key differentiators:
- Real-time alerting on new threat actor activity targeting your sector
- Risk scores for IP addresses, domains, hashes (automated triage)
- Brand monitoring: alerts when your company name appears in dark web discussions
- Threat actor profiles with current activity and technique changes

**Mandiant Advantage (now Google):**

Mandiant brings unparalleled incident response intelligence — their threat intelligence is derived from direct involvement in thousands of breach investigations. Key advantages:
- First-hand knowledge of APT group behavior from direct IR engagement
- Detailed technical analysis of novel malware and techniques
- Attribution based on classified and unclassified intelligence

**CrowdStrike Falcon Intelligence:**

CrowdStrike's threat intelligence is unique because it comes from their EDR telemetry — data from millions of endpoints worldwide.
- Real-time adversary tracking: "We're seeing APT28 tooling right now on our sensor grid"
- Attribution intelligence fed directly into EDR detections
- Adversary eCrime intelligence (financially motivated actors)

**Pros and cons of commercial feeds:**

```
+------------------------------------------+
| COMMERCIAL FEEDS PROS AND CONS            |
+------------------------------------------+
| PROS:                                     |
| - High quality, validated indicators     |
| - Rich context and analysis             |
| - Integration with major SIEM/SOAR      |
| - Support and SLAs                      |
| - Cutting-edge APT intelligence         |
|                                          |
| CONS:                                    |
| - Expensive ($50K-$500K+ annually)      |
| - Requires skilled analysts to use well |
| - Intelligence still needs tailoring    |
| - Some overlap with free sources        |
+------------------------------------------+
```

### MISP — The Open Source Threat Intelligence Platform

MISP deserves a deep dive because it's the standard for organizations that want to build their own threat intelligence capability.

**Architecture:**

```
+================================================================+
|                    MISP ARCHITECTURE                            |
+================================================================+
|                                                                  |
|  External Feeds          Internal Team           Partner MISPs  |
|  (Abuse.ch, OTX, etc.)  (Analysts submit        (ISACs, CERTs) |
|         |                events/IOCs)                  |        |
|         |                      |                       |        |
|         v                      v                       v        |
|  +------------------------------------------------------+       |
|  |                    MISP Platform                     |       |
|  |  +--------------------------------------------------+|       |
|  |  | Event Management (IOCs, context, relationships)  ||       |
|  |  +--------------------------------------------------+|       |
|  |  | Correlation Engine (auto-link related events)    ||       |
|  |  +--------------------------------------------------+|       |
|  |  | Taxonomies (NIST, PAP, TLP classification)       ||       |
|  |  +--------------------------------------------------+|       |
|  |  | Galaxy/Clusters (ATT&CK mapping, threat actors)  ||       |
|  |  +--------------------------------------------------+|       |
|  +------------------------------------------------------+       |
|         |                      |                       |        |
|         v                      v                       v        |
|    SIEM (Splunk         Firewall (block        EDR (IOC        |
|    /Elastic)            IOCs automatically)    matching)       |
+================================================================+
```

**MISP Data Model — Events and Attributes:**

In MISP, every threat is captured as an "Event" (a container) with "Attributes" (the IOCs and metadata):

```
Event: "LockBit 3.0 Campaign - Healthcare Sector - January 2024"
  |
  +-- Attribute: type=ip-dst, value=185.220.101.45, category=Network activity
  +-- Attribute: type=domain, value=lockbit-payment.onion, category=Network activity
  +-- Attribute: type=md5, value=abc123..., category=Payload delivery
  +-- Attribute: type=filename, value=setup.exe, category=Payload delivery
  +-- Attribute: type=yara, value=[YARA rule], category=Payload delivery
  +-- Tag: tlp:amber (share only with trusted partners)
  +-- Tag: misp-galaxy:ransomware="LockBit 3"
  +-- Tag: misp-galaxy:threat-actor="ALPHV"
  +-- Galaxy: ATT&CK technique mappings
```

**TLP (Traffic Light Protocol) — Information Sharing Framework:**

TLP defines how widely intelligence can be shared:
- **TLP:RED** — For named recipients only; cannot be shared further
- **TLP:AMBER** — Limited sharing within organization and trusted partners
- **TLP:AMBER+STRICT** — Only within your organization
- **TLP:GREEN** — Can be shared with peers in your sector/community
- **TLP:CLEAR** — No restrictions; public information

### ISACs — Industry Information Sharing Groups

Information Sharing and Analysis Centers (ISACs) are non-profit organizations that facilitate threat intelligence sharing within specific industry sectors. They operate on the principle that sharing threat information makes everyone in the sector more secure.

Major ISACs:
- **FS-ISAC (Financial Services):** Over 7,000 member institutions globally
- **H-ISAC (Health):** Healthcare sector threat sharing
- **E-ISAC (Electricity):** Power grid threat intelligence
- **Aviation ISAC:** Commercial aviation threats
- **MS-ISAC (Multi-State):** State and local government entities (free membership)
- **Auto-ISAC:** Automotive sector including connected vehicle threats

What ISACs provide:
- Member-to-member threat intelligence sharing (often higher quality than vendor feeds because it comes from actual breaches)
- Vetted member communities (you know who you're sharing with)
- Legal safe harbors for sharing breach information
- Sector-specific working groups and exercises

---

## 5. Threat Actor Profiling & Attribution

### Why Attribution Matters (and Why It's Hard)

Attribution — determining who carried out a cyberattack — is one of the most contested topics in cybersecurity. Is it valuable? Absolutely. Is it easy? Absolutely not.

**Why attribution matters:**
1. **Different actors, different defenses:** APT29 (Russia/SVR) uses completely different techniques from Lazarus Group (North Korea). Knowing who's targeting you dictates your defensive priorities.
2. **Legal and geopolitical response:** Governments need attribution to make policy decisions, sanction nations, indict individuals, or respond diplomatically.
3. **Intelligence-led defense:** If you know APT41 is targeting your industry, you can proactively hunt for their specific TTPs before they strike.
4. **Threat modeling:** "Are we at risk from a particular threat actor?" requires knowing who that actor is and who they target.

**Why attribution is hard:**
1. **False flags:** Nation-state actors deliberately leave artifacts suggesting another country. In 2018, the Lazarus Group operation was initially mis-attributed because operators used Russian-language strings — believed to be a deliberate false flag.
2. **Infrastructure reuse:** Threat actors share tools, infrastructure, and techniques. Multiple groups use the same C2 frameworks.
3. **Third-party tools:** Attackers use legitimate tools (PsExec, Cobalt Strike, Metasploit) that offer no attribution signal.
4. **Operational security:** Sophisticated actors use VPNs, Tor, bulletproof hosting, and compromised intermediary systems to mask their true origin.

**Attribution confidence levels:**
- High confidence: Classified government intelligence + technical evidence + historical pattern
- Medium confidence: Technical evidence consistent with known actor + behavioral patterns
- Low confidence: Limited technical evidence, tentative assessment
- Suspected: Circumstantial evidence only

### Nation-State APT Groups

**APT29 — Cozy Bear (Russia / SVR)**

APT29 is assessed with high confidence to be operated by Russia's Foreign Intelligence Service (SVR). They are one of the most sophisticated threat actors in the world, characterized by patience, stealth, and exceptional operational security.

Notable operations:
- SolarWinds supply chain attack (2020): Compromised the software build process of SolarWinds Orion. Malicious update distributed to 18,000 customers including US government agencies (Treasury, Commerce, Homeland Security). The backdoor (SUNBURST) was active for months before discovery.
- Democratic National Committee breach (2016)
- COVID-19 vaccine research theft (2020): targeted UK, US, Canadian vaccine research institutions

Hallmark techniques:
- Supply chain compromise (T1195): compromising software before distribution
- Spear phishing with novel attachment techniques
- Custom malware: SUNBURST, WellMess, MiniDuke
- Living-off-the-land: using legitimate Windows tools to avoid detection
- Extremely long dwell times (months to years before detection)
- Cloud service abuse for C2 (OneDrive, Dropbox)

**APT28 — Fancy Bear (Russia / GRU Unit 26165)**

APT28 is attributed to Russian military intelligence (GRU), specifically their cyber espionage unit. Unlike APT29 which focuses on stealth, APT28 is more aggressive and sometimes deliberately noisy.

Notable operations:
- Bundestag hack (2015): German parliament, 16 gigabytes of data stolen
- French TV5 Monde attack (2015): Broadcast disruption and ISIS false flag
- World Anti-Doping Agency (WADA) hack (2016): Leaked medical records of Olympic athletes
- Democratic National Committee (2016): Concurrent with APT29 but different tools/access

CVEs frequently exploited:
- CVE-2017-0199 (Microsoft Office OLE)
- CVE-2015-1641 (Microsoft Office memory corruption)
- Multiple zero-days in commonly used software

**APT41 (Double Dragon, China / MSS)**

APT41 is unique among APT groups in operating both state-sponsored espionage AND financially motivated cybercrime. The group is attributed to China's Ministry of State Security.

Notable operations:
- Healthcare espionage: stealing COVID-19 research
- Video game company intellectual property theft
- Financial fraud through manipulation of in-game currency
- Supply chain attacks (CCleaner, ASUS Live Update)

CVEs frequently exploited by APT41:
- CVE-2019-19781 (Citrix ADC)
- CVE-2020-10189 (Zoho ManageEngine)
- CVE-2021-44228 (Log4Shell)

Hallmark techniques:
- Exploiting internet-facing applications (often same day as public CVE disclosure)
- Rootkit deployment for persistent access
- Supply chain attacks against software companies

**Lazarus Group (North Korea / RGB)**

Lazarus Group is North Korea's primary cyber threat group, operated by the Reconnaissance General Bureau. They are uniquely positioned as a nation-state actor that conducts financially motivated attacks — because North Korea needs foreign currency to fund its weapons programs.

Notable operations:
- Bangladesh Bank heist (2016): Attempted to steal $1 billion via SWIFT, successfully stole $81 million. The largest cyber bank heist in history.
- WannaCry ransomware (2017): Global ransomware attack affecting 300,000 systems in 150 countries. US, UK, and others formally attributed to North Korea.
- Cryptocurrency exchange attacks: Lazarus has stolen over $2 billion in cryptocurrency
- AppleJeus: trojanized cryptocurrency trading applications

**Sandworm (Russia / GRU Unit 74455)**

Sandworm is Russia's GRU military intelligence cyber operations team. Unlike SVR (intelligence collection), GRU cyber operations are designed for disruption and destruction.

Notable operations:
- Ukraine power grid attacks (2015, 2016): First confirmed cyberattacks to cause power outages for civilian populations
- NotPetya (2017): Ransomware disguised as destructive malware, used SolarWinds/MeDoc tax software supply chain. Caused $10 billion in damages worldwide — most destructive cyberattack in history. Affected Maersk (shipping), Merck (pharmaceuticals), FedEx, and countless others.
- Olympic Destroyer (2018): Attacked the Pyeongchang Winter Olympics IT infrastructure on opening day
- France elections interference (2017)

**CL0P (Financially Motivated)**

CL0P is a Russian-speaking ransomware/extortion group known for exploiting zero-day vulnerabilities in managed file transfer software to conduct mass exploitation campaigns.

MOVEit Campaign (2023): Exploited CVE-2023-34362, a SQL injection zero-day in Progress Software's MOVEit Transfer. Within days of disclosure, hundreds of organizations were compromised including:
- US Department of Energy
- Shell
- British Airways
- BBC
- University of California Los Angeles (UCLA)
- Numerous US government contractors

The attack demonstrated "zero-day mass exploitation" — rather than targeting specific organizations, CL0P exploited everyone running the vulnerable software.

Prior campaigns:
- GoAnywhere MFT exploitation (CVE-2023-0669)
- Accellion FTA exploitation (CVE-2021-27101)

Pattern: CL0P hunts for zero-days in enterprise file transfer products, exploits them massively within days of availability, exfiltrates data, then threatens to publish on their leak site if ransom is not paid.

### Diamond Model of Intrusion Analysis

The Diamond Model, developed by Sergio Caltagirone, Andrew Pendergast, and Christopher Betz in 2013, provides a formal framework for analyzing cyberattacks.

```
+================================================================+
|                    THE DIAMOND MODEL                            |
+================================================================+
|                                                                  |
|                      ADVERSARY                                  |
|                    /           \                                |
|                   /             \                               |
|                  /               \                              |
|         INFRASTRUCTURE -------- CAPABILITY                     |
|                  \               /                              |
|                   \             /                               |
|                    \           /                                |
|                       VICTIM                                    |
|                                                                  |
| ADVERSARY:     Who is behind the attack?                        |
|                (APT29, LockBit, unknown insider)                |
|                                                                  |
| CAPABILITY:    What tools/techniques did they use?              |
|                (SUNBURST malware, Cobalt Strike, phishing)      |
|                                                                  |
| INFRASTRUCTURE:What infrastructure did they use?               |
|                (C2 servers, phishing domains, VPNs)             |
|                                                                  |
| VICTIM:        Who was targeted?                                 |
|                (organization, specific systems, individuals)     |
|                                                                  |
| Meta-features (outside the diamond):                            |
| - Timestamp: when did this happen?                              |
| - Phase: which kill chain phase?                                |
| - Result: success/failure/unknown?                              |
| - Direction: attacker->victim or victim->attacker?              |
+================================================================+
```

**Linking events across campaigns:**

The power of the Diamond Model is connecting multiple incidents:
- Same adversary, different victims: same threat actor, multiple campaigns
- Same capability, different adversaries: shared tooling (RaaS model)
- Same infrastructure, different campaigns: track actor pivoting
- Same victim, different adversaries: understanding who's interested in your organization

### Cyber Kill Chain — Lockheed Martin's Framework

The Cyber Kill Chain (Lockheed Martin, 2011) is an older but still-referenced model that describes the sequential stages of a targeted attack.

```
+================================================================+
|               CYBER KILL CHAIN                                  |
+================================================================+
|                                                                  |
| Stage 1: RECONNAISSANCE                                         |
| Attacker researches target: LinkedIn, job postings, Shodan      |
| Identifies employees, technologies, vulnerabilities             |
|          |                                                       |
|          v                                                       |
| Stage 2: WEAPONIZATION                                          |
| Attacker creates malicious payload: exploit + backdoor          |
| Crafts phishing email, creates watering hole page               |
|          |                                                       |
|          v                                                       |
| Stage 3: DELIVERY                                               |
| Delivers weapon to target: phishing email, USB, watering hole  |
|          |                                                       |
|          v                                                       |
| Stage 4: EXPLOITATION                                           |
| Payload executes on victim system                               |
| CVE exploited, user opens document, script runs                 |
|          |                                                       |
|          v                                                       |
| Stage 5: INSTALLATION                                           |
| Malware installs: backdoor, RAT, dropper establishes presence  |
|          |                                                       |
|          v                                                       |
| Stage 6: COMMAND & CONTROL (C2)                                 |
| Malware phones home, attacker gains interactive access          |
|          |                                                       |
|          v                                                       |
| Stage 7: ACTIONS ON OBJECTIVES                                  |
| Attacker achieves goals: data theft, ransomware, destruction   |
|                                                                  |
| Disrupting ANY stage stops the attack at that stage            |
+================================================================+
```

**Kill Chain vs. ATT&CK:**

The Kill Chain is simpler and linear — good for executive communication and strategic thinking. ATT&CK is more granular and non-linear — attackers don't always follow a strict sequence. Modern attacks often loop back, use multiple simultaneous techniques, and don't follow the Kill Chain order. Use the Kill Chain for strategic framing, ATT&CK for operational detection and hunting.

---

## 6. Threat Hunting

### What Is Threat Hunting? Proactive vs. Reactive

Traditional security operations are largely reactive: an alert fires, analysts investigate, incident response begins. This is "detect and respond."

Threat hunting flips this model. Instead of waiting for alerts, threat hunters proactively search for evidence of attacker activity that existing detection tools haven't identified.

The underlying assumption — critical to understand — is **"assume breach."** Threat hunters operate from the assumption that sophisticated attackers may already be in your environment, silently operating below the threshold of your existing detections. The hunt is about finding them before they cause damage.

Think of it like the difference between waiting for a patient to show up in the emergency room (reactive medicine) versus doing proactive health screenings to find diseases before symptoms appear (preventive medicine).

**When threat hunting finds things (and it does), the common discovery is:**
- Attackers present in the environment for weeks or months undetected
- Persistence mechanisms that survived multiple security tool deployments
- Compromised service accounts being used for lateral movement
- Data staging for exfiltration not yet completed

**Average attacker dwell time before detection:**
- 2022 M-Trends Report: Global median dwell time = 16 days
- Non-ransomware intrusions: 26 days median
- This means attackers spend weeks in most environments before detection

### Hypothesis-Driven Hunting

Threat hunting is not random. Professional hunters start with hypotheses — educated guesses about what attacker activity might look like in specific environments.

**Three types of hunt hypotheses:**

**1. Intelligence-Led Hunting:**
Start with external threat intelligence and hunt for evidence of that specific threat in your environment.

Example process:
- CTI report: "LockBit affiliates are using Cobalt Strike for lateral movement, dropping beacons in C:\ProgramData\Microsoft\Windows with random 4-character .exe names"
- Hunt hypothesis: "Is there unusual executable activity in C:\ProgramData\Microsoft\Windows?"
- Hunt query (Windows Event Log 4688 or Sysmon Event 1):

```
index=sysmon EventCode=1
| where Image LIKE "C:\\ProgramData\\Microsoft\\Windows\\%.exe"
| regex Image="\\\\[a-z0-9]{4}\.exe$"
| stats count by Image, ParentImage, User
```

**2. TTP-Based Hunting:**
Use ATT&CK techniques as hunt starting points without specific threat actor in mind.

Example: Hunt for T1053.005 (Scheduled Task/Job: Scheduled Task)
- Hypothesis: "Are there scheduled tasks created via command line that look unusual?"
- Data source: Windows Event 4698 (scheduled task created) + Sysmon Event 1 (process creation)
- Hunt: Find scheduled tasks where the command line includes encoded PowerShell, downloads from internet, or unusual binary paths

**3. Anomaly-Based Hunting:**
Baseline normal behavior and hunt for deviations.

Example: "DNS query anomaly hunt"
- Baseline: Normal workstations query fewer than 500 unique domains per day
- Hunt: Find workstations querying 5000+ unique domains per day (possible DGA malware)
- Or: Find DNS queries with suspiciously high entropy (Base64-encoded data in subdomain = DNS tunneling)

### Data Sources for Hunting

**Windows Event Logs — The Primary Source:**

```
Security Event Log (Microsoft-Windows-Security-Auditing):
4624 - Successful logon
4625 - Failed logon
4627 - Group membership information
4648 - Logon using explicit credentials (often precedes lateral movement)
4663 - Object accessed
4672 - Special privileges assigned to new logon (admin logon)
4688 - Process creation (critical for process genealogy)
4698 - Scheduled task created
4700 - Scheduled task enabled
4702 - Scheduled task updated
4720 - User account created
4732 - Member added to security-enabled local group
4768 - Kerberos TGT request
4769 - Kerberos service ticket request (Kerberoasting monitoring)
4771 - Kerberos pre-authentication failed
7045 - Service installed in the system (malware persistence)
```

**Sysmon (System Monitor) — Enhanced Windows Telemetry:**

Sysmon is a free Microsoft Sysinternals tool that provides dramatically enhanced Windows event logging. It should be deployed on all Windows endpoints for security visibility.

```
Sysmon Events critical for hunting:
Event ID 1:  Process Create - full command line, hash, parent process
Event ID 2:  File creation time changed (timestomping detection)
Event ID 3:  Network connection - which process, to where
Event ID 6:  Driver loaded - unsigned driver = red flag
Event ID 7:  Image loaded - DLLs loaded into processes
Event ID 8:  CreateRemoteThread - classic process injection indicator
Event ID 10: ProcessAccess - one process accessing another's memory
             (LSASS access = credential dumping attempt)
Event ID 11: FileCreate - file created
Event ID 12: Registry key/value created or deleted
Event ID 13: Registry value set
Event ID 15: FileCreateStreamHash - ADS (Alternate Data Stream) creation
Event ID 17: PipeEvent created (common in lateral movement tools)
Event ID 22: DNS query - what domains are processes querying?
Event ID 23: FileDelete - file deletion events
Event ID 25: ProcessTampering - process hollowing/doppelganging detection
```

**Zeek/Network Logs:**

Network logs capture what endpoint telemetry misses — traffic between systems.

```
Zeek log files (conn.log, dns.log, http.log, ssl.log, files.log):
conn.log:  All network connections with bytes transferred, duration
dns.log:   Every DNS query/response (hunting: beaconing, DGA, DNS tunneling)
http.log:  HTTP requests/responses (hunting: C2 over HTTP, data exfiltration)
ssl.log:   SSL/TLS connection details (JA3 fingerprinting for C2 detection)
files.log: Files transferred over network (hunting: malware downloads)

Hunt: Beaconing detection in conn.log
- Find connections to external IPs at regular intervals
- Normal beacon: every 60 seconds to same external IP
- Hunt: connections with very consistent time deltas to rare external hosts
```

### Practical Hunt: Detecting Kerberoasting

Kerberoasting is an attack against Active Directory where an attacker requests Kerberos service tickets for service accounts, then cracks them offline to obtain plaintext passwords.

```
Attack sequence:
1. Attacker enumerates service accounts with SPNs (Service Principal Names)
2. Requests Kerberos TGS ticket for those accounts (legitimate AD operation!)
3. TGS ticket encrypted with service account's NTLM hash -> exported
4. Offline brute-force to crack the hash -> plaintext service account password
5. Service accounts often have high privileges and weak passwords

Hunt hypothesis: "Is there unusual service ticket request activity?"

Data source: Windows Security Event 4769 (Kerberos Service Ticket request)

Detection logic:
- Event 4769 with TicketEncryptionType = 0x17 (RC4 - older, crackable)
  (Modern Kerberos uses AES; RC4 requests suggest offline cracking attempt)
- Multiple 4769 events from same source in short time
- Requests for service accounts by users who don't normally access those services

Splunk hunt query:
index=wineventlog EventCode=4769 TicketEncryptionType=0x17
| stats count by Account_Name, Client_Address, Service_Name, _time span=1h
| where count > 5
| sort -count
```

### Practical Hunt: Detecting Living-off-the-Land (LOLBins)

Living-off-the-land (LOLBin/LOLBas) techniques use legitimate Windows binaries to perform malicious actions. Because these are signed Microsoft binaries, they evade many security tools.

Common LOLBins abused by attackers:

```
certutil.exe   - Download files from internet, base64 encode/decode
mshta.exe      - Execute VBScript/JScript (used by many APTs)
regsvr32.exe   - Execute DLLs and COM scriptlets from internet
wmic.exe       - Execute commands, lateral movement
bitsadmin.exe  - Download files in background
powershell.exe - Everything; most abused LOLBin
msiexec.exe    - Install MSI packages from URL
rundll32.exe   - Execute DLL functions
cscript.exe    - Execute VBScript
wscript.exe    - Execute VBScript/JScript
cmd.exe        - Command interpreter
schtasks.exe   - Create scheduled tasks
net.exe        - AD reconnaissance, user management
nltest.exe     - Domain trust enumeration
```

Hunt for suspicious certutil usage:

```
Splunk query (Sysmon Event 1):
index=sysmon EventCode=1 Image="*\\certutil.exe"
| eval cmd=lower(CommandLine)
| where like(cmd, "%-urlcache%") OR like(cmd, "%-decode%") OR like(cmd, "%-encode%")
| table _time, Computer, User, CommandLine, ParentImage
```

### The Hunting Maturity Model

Not all organizations can immediately do sophisticated hunting. The Hunting Maturity Model (HMM) defines five levels:

```
HMM Level 0: Initial (No hunting)
- Relies entirely on automated alerts
- No structured investigation beyond alert triage

HMM Level 1: Minimal
- Hunting based on IOCs from threat intel feeds
- "Search for known-bad IPs/hashes in our logs"

HMM Level 2: Procedural
- Structured hunting using documented procedures
- "Follow this runbook to hunt for lateral movement"
- Regular but infrequent hunts

HMM Level 3: Innovative
- Novel hypothesis creation
- Analytics-driven hunting (ML, statistics)
- Regular hunting cadence

HMM Level 4: Leading
- Automated hunting at scale
- Continuous hunt program with metrics
- Hunt findings drive detection engineering
- Contributing techniques to community (blog posts, SIGMA rules)
```

---

## 7. Adversary Simulation & Purple Teaming

### Red Team vs. Purple Team — Adversarial vs. Collaborative

**Red Team (Adversarial):**
The red team operates independently, simulating a real attacker. Blue team (defenders) don't know what the red team is doing. The goal is to find out if the blue team CAN detect and respond to attacks. This mirrors reality.

Limitations: If the blue team misses an attack, you don't know if it's because:
- The blue team lacks the detection capability
- The blue team has the capability but it wasn't configured properly
- The alert fired but nobody noticed (alert fatigue)
- The alert led to incorrect triage

**Purple Team (Collaborative):**
Red and blue work together. Red team executes specific techniques, blue team watches for detection, they review together. This is more about improving detection coverage than testing whether the team catches attacks.

Purple team process:
1. Red team announces: "I'm about to execute T1003.001 (LSASS dumping) on this test system"
2. Red team executes: runs Mimikatz on test system
3. Blue team checks: did any alerts fire? Did any detections trigger?
4. If yes: great, detection works. Review the alert quality.
5. If no: build/tune the detection rule together.
6. Document: ATT&CK Navigator heatmap updated

### Atomic Red Team — Individual Technique Tests

Atomic Red Team (by Red Canary) is a library of small, focused tests for individual ATT&CK techniques. Each "atomic test" is a standalone test that executes one specific technique.

```bash
# Install Atomic Red Team (PowerShell):
Install-Module -Name invoke-atomicredteam

# Import:
Import-Module invoke-atomicredteam
$PathToAtomicsFolder = "C:\AtomicRedTeam\atomics"

# List tests for a technique:
Invoke-AtomicTest T1003.001 -ShowDetails

# Execute test:
Invoke-AtomicTest T1003.001  # LSASS Memory Dump

# Check prerequisites:
Invoke-AtomicTest T1003.001 -GetPrereqs

# Cleanup after test:
Invoke-AtomicTest T1003.001 -Cleanup
```

**Value of Atomic Red Team:**
- Fast validation: did a specific detection rule work?
- Consistent: same test every time (reproducible)
- ATT&CK mapped: directly tied to specific techniques
- Community maintained: hundreds of contributors

### Caldera — Automated Adversary Emulation

MITRE Caldera is an automated adversary emulation platform. It can autonomously run attack chains using ATT&CK techniques.

```
Caldera Architecture:
- Server: command center
- Agents: deployed on test systems (Sandcat, Manx, Ragdoll)
- Abilities: individual ATT&CK technique implementations
- Adversaries: collections of abilities representing threat actors

Example: Run "APT29 emulation" profile
Caldera automatically:
1. Discovers systems in target network
2. Establishes persistence via scheduled task
3. Dumps credentials
4. Moves laterally to other discovered systems
5. Stages data for exfiltration
All while logging every action to ATT&CK Navigator
```

### SIGMA Rules — Vendor-Agnostic Detection

SIGMA is a generic signature format for SIEM systems — the same concept as Snort rules for IDS or YARA rules for file scanning, but for log-based detections.

A SIGMA rule describes a detection pattern in YAML and can be converted to Splunk SPL, Elastic Query DSL, Microsoft KQL, or any other SIEM query language.

```yaml
title: LSASS Memory Access by Uncommon Process
id: 5ef9853e-4d0e-4a70-846f-a9ca37d876da
status: experimental
description: Detects processes accessing LSASS memory, possible credential dumping
references:
    - https://attack.mitre.org/techniques/T1003/001/
tags:
    - attack.credential_access
    - attack.t1003.001
logsource:
    category: process_access
    product: windows
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess|contains:
            - '0x1010'
            - '0x1410'
            - '0x147a'
    filter:
        SourceImage|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
            - 'C:\Program Files\'
    condition: selection and not filter
falsepositives:
    - Some legitimate security tools access LSASS
level: high
```

**Convert to Splunk:**
```
sigmac -t splunk sigma_rules/lsass_access.yml
```

**SIGMA rule repositories:**
- SigmaHQ: https://github.com/SigmaHQ/sigma — thousands of community-maintained rules
- Detection.fyi: searchable database of SIGMA rules
- Florian Roth's rules: high-quality, well-maintained

### Measuring Detection Coverage

Before purple teaming, create a baseline ATT&CK Navigator heatmap showing which techniques you have detections for. After purple team exercises, update the heatmap to show confirmed detections. The difference is your improvement and remaining gaps.

```
Before Purple Team:
[Red = no detection] [Yellow = partial] [Green = good detection]
Most of the matrix is red

After Purple Team (after 6 months of systematic testing and tuning):
High-priority techniques for your industry: mostly green
Lower-priority gaps: remain red (accepted risk or future work)
```

**Metrics for a detection engineering program:**
- MTTD (Mean Time to Detect): How long after an attack technique executes does an alert fire?
- Alert fidelity: What percentage of alerts are true positives?
- ATT&CK coverage score: Percentage of prioritized techniques with confirmed detection
- Hunt findings rate: How often does a hunt find something new?

### Full-Scope Red Team Engagement

A comprehensive red team engagement simulates a real, targeted attack against an organization. It differs from penetration testing (which focuses on finding vulnerabilities) by testing the full kill chain including detection and response.

**Scope and rules of engagement:**
- Target environment: Production, staging, or dedicated test environment
- Time box: typically 4-12 weeks
- Allowed techniques: agreed in advance (may exclude social engineering, physical access, etc.)
- Out-of-scope: specific critical systems, production databases, etc.

**Red team phases:**

```
Phase 1: External Reconnaissance (1-2 weeks)
- OSINT: LinkedIn, job postings, breach data, GitHub
- External attack surface enumeration: domains, IPs, exposed services
- Phishing infrastructure setup

Phase 2: Initial Access (1-2 weeks)
- Phishing campaigns against employees
- Exploitation of external vulnerabilities
- Physical access if in scope

Phase 3: Post-Exploitation (2-4 weeks)
- Persistence establishment
- Internal reconnaissance
- Credential theft
- Lateral movement
- Data access and exfiltration simulation

Phase 4: Reporting
- Detailed attack narrative
- Evidence of each step (screenshots, logs)
- ATT&CK technique mapping
- Detection gaps: which actions fired alerts vs. went undetected
- Recommendations: tactical (specific fixes) and strategic (program improvements)
```

---

## 8. Expert Discussion: Alex & Jordan

*Alex is an experienced red teamer and threat intelligence analyst. Jordan is a threat intelligence team lead who has built TI programs at multiple organizations.*

---

**Alex:** Jordan, I want to start with something that bothers me. Most organizations treat threat intelligence as IOCs. They subscribe to a feed, dump 100,000 IP addresses into their firewall, and call it "threat intel." Are they getting value?

**Jordan:** Some value, but not the value they think they're getting. The IP blocklist gives them a false sense of security more than actual protection. Sophisticated attackers rotate infrastructure constantly. By the time an IP makes it into a commercial feed, the attacker has moved on.

**Alex:** Exactly. I run red team ops and I rotate C2 infrastructure every 24-48 hours. The blocklist is always behind.

**Jordan:** But here's the thing — most attacks are NOT sophisticated. Commodity malware, script kiddies, ransomware affiliates using shared infrastructure — they DO reuse IPs and domains. Blocklists catch that. It's the APT groups where blocklists fail.

**Alex:** So IOC-based defense works against the bottom 80%, fails against the top 20%?

**Jordan:** Something like that. And for most organizations, the bottom 80% is their entire threat landscape. If you're a mid-size manufacturing company, you're not being targeted by APT29. You're being targeted by financially motivated ransomware groups using commodity tools.

**Alex:** That changes the intelligence strategy. A hospital doesn't need the same TI program as a defense contractor.

**Jordan:** Completely. Threat intelligence needs to be relevant to YOUR threat profile. The first thing I do when building a TI program is threat actor profiling: who are the actors that target our sector, our geography, our technology? Then I tailor everything to those actors.

**Alex:** Let's talk attribution. I see security reports all the time that say "with high confidence, we attribute this to APT29." How confident should we really be in these attributions?

**Jordan:** It depends on who's doing the attributing and what evidence they have. Commercial vendors sometimes play a bit loose with attribution for marketing reasons. "We found APT29!" gets more headlines than "we found unknown threat actor."

**Alex:** And nation-state actors deliberately muddy attribution. The use of tools written in different languages, planting artifacts from other groups...

**Jordan:** The SolarWinds attribution was interesting. The consensus was APT29, but it took months of analysis by multiple intelligence agencies and private firms. Even then, some researchers had doubts. For most organizations, the specific attribution matters less than the technique profile.

**Alex:** What do you mean?

**Jordan:** If I know an actor targeting my sector uses specific persistence techniques, credential dumping via a particular method, and exfiltrates data via DNS — I can build detections for those techniques regardless of whether the actor is Russian SVR or some other group. The defense is the technique-level, not the actor-level.

**Alex:** ATT&CK-based defense.

**Jordan:** Exactly. ATT&CK gives us a technique-centric model. The threat actor is context; the technique is the target for detection.

**Alex:** Let me challenge you on information sharing. ISACs exist to share threat intelligence across industries, but I've seen companies be very reluctant to share. Competitive concerns, legal concerns, reputational concerns.

**Jordan:** It's the free rider problem. Everyone wants to receive intelligence but nobody wants to contribute because sharing breach information is embarrassing and potentially legally risky.

**Alex:** Legally risky how?

**Jordan:** If you share that you were breached by a specific threat actor targeting a supply chain, and one of your ISAC partners is also a competitor, you've disclosed a security weakness. They might use that commercially or worse, it might surface in litigation if a customer sues you later for the breach.

**Alex:** So how do you fix that?

**Jordan:** Anonymization helps — sharing "an organization in the financial sector experienced..." without naming yourself. The US government's AIS (Automated Indicator Sharing) program is supposed to help by being an anonymous clearinghouse. In practice, the best sharing happens in small, high-trust communities where everyone knows each other.

**Alex:** Does threat intelligence actually make organizations more secure, or is it security theater for the SOC team to feel busy?

**Jordan:** That's harsh, but fair question. The answer is: it depends entirely on what you do with it. If threat intel feeds into actual decisions — patch prioritization, detection rules, hunting hypotheses, architecture changes — it's valuable. If it feeds into a dashboard that nobody acts on, it's theater.

**Alex:** I've seen TI programs that produce beautiful reports that the CISO presents to the board but nothing changes operationally.

**Jordan:** That's a failure of operationalization. The intelligence cycle's last step is feedback, and the purpose is to drive action. If the intel isn't driving action, the cycle is broken.

**Alex:** What about threat hunting for SMEs (small/medium enterprises)? It requires specialized skills, significant time investment, and the ROI is uncertain. Is it realistic?

**Jordan:** For a 50-person company with no security team, no — formal threat hunting isn't realistic. They should focus on basics: MFA, patching, EDR, backups. But for any company with a security team of 5+, some form of structured investigation beyond alerts is possible and valuable.

**Alex:** What would a minimal viable threat hunting program look like for a small security team?

**Jordan:** Focus on the highest-value hunts with the most evidence. Three hunts I'd do every month: credential dumping activity (LSASS access), persistence mechanisms (scheduled task and registry run key changes), and lateral movement (unusual authentication patterns, PsExec usage). These three catch a huge percentage of intrusion campaigns.

**Alex:** Let me ask about the future. LLMs are now generating threat intelligence reports, correlating IOCs, writing detection rules. Is the threat intelligence analyst's job at risk?

**Jordan:** The commodity parts of TI — IOC processing, report summarization, basic correlation — absolutely. Those are automatable and LLMs are already doing them reasonably well. But the analytical judgment — deciding what matters, understanding adversary intent, building relationships with sources, evaluating intelligence reliability — that's still human.

**Alex:** And the quality bar for intelligence consumers is rising. Executives want insights, not bullet points with IP addresses.

**Jordan:** Exactly. The analyst who can translate technical intelligence into business risk language, who can present to a board and explain why a nation-state campaign in the news doesn't actually affect us (or does) — that skill is irreplaceable.

**Alex:** Final question: if you could give one piece of advice to a new threat intelligence analyst, what would it be?

**Jordan:** Read adversary reports obsessively. Not the executive summaries — the actual technical reports. Mandiant APT reports, CISA advisories, Unit 42 research, Secureworks CTU reports. Build mental models of how different actors operate. That intuition — recognizing a behavioral pattern as "this looks like APT41's technique" — that's what separates great analysts from people who just process feeds.

**Alex:** For me it's: master ATT&CK. Not just knowing what's in it, but being able to think in ATT&CK. When you see a log entry, instantly knowing which technique it represents and what the likely next technique in the chain is — that's the skill.

**Jordan:** I'd add one more thing — understand the business. The best threat intelligence analysts I've worked with understood what their organization's crown jewels were, what the business model depended on, who the customers and partners were. That business context is what turns generic threat intelligence into specific, relevant, actionable intelligence for their organization.

**Alex:** Right, because "ransomware is targeting healthcare" means something completely different to a hospital that relies on electronic health records for patient care than to a pharmaceutical company where downtime is an inconvenience, not a patient safety emergency.

**Jordan:** Exactly. The threat level, the required response, the business impact — all different. Intelligence without business context is just noise.

**Alex:** One more scenario I want to run by you: a new analyst joins a SOC and asks where to start. The environment has Splunk, a basic threat feed, and Sysmon deployed on endpoints. What's the first hunt they should run?

**Jordan:** Honestly? A DNS hunt for beaconing. Get the DNS logs, calculate the time intervals between connections to external hosts, and look for hosts that are calling out at highly regular intervals — like every 60 seconds, on the dot. That's almost certainly malware beaconing to a C2 server. It's simple to query, generates compelling results, and teaches the analyst how attackers blend into normal traffic.

**Alex:** I'd suggest a parent-child process relationship hunt. Look for Office applications spawning PowerShell or cmd.exe. Word.exe launching PowerShell is one of the most reliable indicators of a malicious macro executing. Simple query, low false positive rate, high-value finding.

**Jordan:** Both good starting points. The key is: start with a hypothesis, execute a query, learn from what you find, build a detection rule, move to the next hypothesis. Rinse and repeat. After a year of that, you'll have dramatically better coverage than you started with and much more intuition for what normal looks like in your environment.

**Alex:** That's the real skill — knowing your environment. An analyst who knows what normal LOOKS like in their specific organization is worth ten analysts who just know what malware looks like in general.

**Jordan:** Baseline the environment. Document what's normal. Then deviations become obvious.

---

## 9. Top 10 Threat Intelligence Interview Questions

**Q1: What is the difference between strategic, operational, tactical, and technical threat intelligence?**

These four types differ in audience, format, shelf life, and level of detail:

**Strategic intelligence** is for senior leadership (CISO, executives, board). It addresses the big picture: what threat actors are targeting our industry, what geopolitical developments affect our risk, what long-term investments should we make? Strategic intel has a long shelf life (weeks to months) and is expressed in business language with no technical jargon.

**Operational intelligence** is for security managers and incident responders. It covers specific ongoing campaigns: who is being attacked, what tools are being used, what is the attack sequence? It helps teams prepare for and respond to specific threats. Shelf life: days to weeks.

**Tactical intelligence** is for SOC analysts and detection engineers. It describes adversary TTPs (Tactics, Techniques, and Procedures) in enough detail to create detection rules and hunting hypotheses. Mapped to frameworks like MITRE ATT&CK. Shelf life: weeks.

**Technical intelligence** is for security engineers and automated systems. It consists of specific, machine-readable indicators: IP addresses, file hashes, domains, YARA rules, Snort rules. It can be automatically ingested into security tools for blocking and detection. Shortest shelf life (hours to days) because attackers rotate infrastructure rapidly.

The key insight is that intelligence needs to be tailored to its audience. A 50-page technical malware analysis is useless to a board member; a one-page executive summary is useless to a detection engineer who needs to write Splunk queries. The intelligence cycle must produce outputs for all four levels from the same underlying data.

---

**Q2: Explain the MITRE ATT&CK framework and how you would use it in a SOC.**

MITRE ATT&CK (Adversary Tactics, Techniques, and Common Knowledge) is a knowledge base of adversary behaviors based on real-world attack observations. It's organized as a matrix with:
- **Tactics (columns):** The goals an adversary is trying to achieve (14 for Enterprise: Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact)
- **Techniques (rows):** How they achieve each goal (600+ techniques and sub-techniques)
- **Procedure examples:** Which specific threat actors use each technique, with references

**In a SOC, I use ATT&CK for:**

1. **Detection gap analysis:** Use ATT&CK Navigator to create a heatmap of which techniques have detection coverage. Red = no detection. This shows where to focus detection engineering.

2. **Detection engineering:** Each ATT&CK technique page has a "Detection" section explaining what to look for in logs. This directly translates to SIEM queries.

3. **Threat hunting:** Use ATT&CK techniques as hunting hypotheses. "We don't have a detection for T1055 (Process Injection) — let's hunt for unusual CreateRemoteThread events."

4. **Incident response:** When investigating an incident, map each attacker action to ATT&CK. This reveals the full kill chain, suggests what other techniques might have been used, and helps predict what comes next.

5. **Threat actor profiling:** ATT&CK includes threat group profiles with their specific technique sets. If you know APT28 is targeting your sector, load their profile and focus defenses on their techniques.

6. **Communication:** ATT&CK provides a shared vocabulary. "They used T1059.001" means the same thing to everyone.

**Example practical workflow:** Pull the technique list for threat groups active in your sector from ATT&CK Groups page. Import into ATT&CK Navigator. Overlay your current SIEM detection coverage. The red cells are your detection engineering backlog, prioritized by technique frequency across the relevant threat groups.

---

**Q3: What is an IOC, and what are the limitations of IOC-based defense?**

An Indicator of Compromise (IOC) is a piece of forensic evidence suggesting a system has been compromised or targeted. IOCs include IP addresses, domain names, file hashes, URL patterns, email addresses, registry keys, and mutex names associated with malicious activity.

**Limitations of IOC-based defense:**

1. **Short shelf life:** IP addresses and domains used by attackers rotate within hours or days. A blocklist that was accurate yesterday may be generating false positives today (same IP now hosting legitimate traffic) and missing today's attack (attacker moved to new infrastructure).

2. **High-volume, low-precision:** Some feeds provide hundreds of thousands of IOCs, most of which are stale, irrelevant to your organization, or generate false positives.

3. **Reactive by nature:** IOCs describe past attacks. They don't help with genuinely novel techniques or zero-day exploits.

4. **Easy to bypass:** Changing a file's content changes its hash. Registering a new domain costs $10. Spinning up a new server takes minutes. Skilled attackers trivially bypass hash/IP/domain blocking.

5. **No behavioral insight:** IOCs tell you "this IP address is bad" but not why, what technique the attacker used, or what they'll do next. They offer no insight into adversary behavior.

**Better approach:** Supplement IOC-based defense with behavioral/TTP-based detections using ATT&CK. These target what attackers DO rather than what infrastructure they use, and are much harder to evade. David Bianco's Pyramid of Pain model illustrates this well — blocking at higher levels of the pyramid (TTPs) causes much more pain for attackers than blocking at lower levels (IP addresses, file hashes).

---

**Q4: Describe the Diamond Model of Intrusion Analysis.**

The Diamond Model (developed by Caltagirone, Pendergast, and Betz) is a framework for analyzing adversary intrusions. It defines four core features that describe every adversary action:

1. **Adversary:** The threat actor behind the attack. May be identified (APT29), partially identified (nation-state actor, likely Russia), or unknown.

2. **Capability:** The tools, techniques, and malware used. Examples: Cobalt Strike beacon, custom malware, phishing attachment, specific exploit.

3. **Infrastructure:** The technical resources used — C2 servers, phishing domains, compromised systems used as relays, bulletproof hosting.

4. **Victim:** The targeted organization, system, person, or data.

These four features form the corners of a diamond, with relationships drawn between them:
- Adversary USES Capability
- Adversary CONTROLS Infrastructure
- Infrastructure DELIVERS Capability
- Capability TARGETS Victim
- Infrastructure CONNECTS to Victim

**Meta-features** add additional context: timestamp, attack phase, result (success/fail), direction.

**How it's used in practice:**
- **Event analysis:** Each adversary action is modeled as one diamond event
- **Campaign linking:** Multiple events sharing features indicate the same campaign
- **Pivoting:** Same infrastructure across events = same adversary; same capability used against different victims = track the tool, not just the target
- **Intelligence generation:** Understanding which features cluster together helps predict future activity

**Real-world example:** You investigate a phishing campaign. Diamond event: Adversary (unknown) used Capability (Emotet dropper) via Infrastructure (phishing domain spoofing your brand) against Victim (your HR department). Searching threat intel for other organizations attacked with the same Emotet variant (same Capability) reveals the adversary's other targets and helps attribute the campaign to a known group.

---

**Q5: What is threat hunting and how does it differ from regular SOC monitoring?**

**SOC monitoring** is alert-driven and reactive. The SIEM fires an alert based on a pre-written rule. An analyst investigates. If no alert fires, no investigation happens. Monitoring assumes your detection rules catch all relevant threats.

**Threat hunting** is hypothesis-driven and proactive. Hunters assume that sophisticated attackers may already be in the environment, operating below the alert threshold. They actively search for evidence of attacker activity using historical data, analytics, and domain expertise — without waiting for an alert.

Key differences:
- Monitoring: Alert fires, analyst investigates, close ticket
- Hunting: Analyst creates hypothesis, searches logs, either finds something or proves hypothesis false
- Monitoring: Bounded by existing detection rules
- Hunting: Bounded only by available data and analyst skill
- Monitoring: Reactive (responds to known-bad indicators)
- Hunting: Proactive (searches for unknown-bad behaviors)

**Hunting methodology:**
1. Formulate hypothesis (intelligence-led, TTP-based, or anomaly-based)
2. Collect relevant data (endpoint logs, network logs, identity logs)
3. Analyze data (statistical analysis, behavioral analysis, timeline analysis)
4. Investigate anomalies
5. Document findings
6. If hunt confirms malicious activity: hand to incident response
7. If hunt is negative: document and create automated detection rule so next time it fires as an alert

**Hunt to detection virtuous cycle:** A successful hunt that finds malicious activity should result in a detection rule. Over time, hunts should push the coverage frontier into novel territory rather than re-hunting known techniques. The goal is to continuously raise your detection floor until attackers cannot operate below your alert threshold.

---

**Q6: How does a ransomware group like LockBit operate, and how does the RaaS model work?**

Modern ransomware operates as a Ransomware-as-a-Service (RaaS) business model — strikingly similar to legitimate SaaS companies.

**The RaaS structure:**
- **Core group (developers):** Create and maintain the ransomware code, the payment portal, the decryption infrastructure, and the negotiation team. They receive 20-30% of ransom payments.
- **Affiliates:** Criminals who "license" the ransomware and conduct the actual attacks. They get 70-80% of ransoms. They handle initial access, lateral movement, deployment.

**LockBit's operational model:**

1. **Initial access:** Affiliates use various methods — phishing, exploiting public-facing vulnerabilities (VPNs, firewalls, Exchange servers), purchasing access from initial access brokers (criminals who specialize in breaking in and selling access)

2. **Reconnaissance:** Identify domain controllers, backup systems, critical data stores

3. **Lateral movement and privilege escalation:** Spread through network, gain domain admin

4. **Defense disruption:** Disable AV/EDR, delete backups, disable Windows Defender

5. **Data exfiltration (double extortion):** Before encrypting, steal sensitive data. This enables a second threat: "pay or we publish your data"

6. **Encryption:** Deploy ransomware across all reachable systems simultaneously

7. **Ransom demand:** Victim receives instructions for paying. LockBit maintained a professional portal with chat support, negotiation timelines, and proof-of-decryption demonstrations.

**LockBit's scale:** At peak activity in 2023, LockBit was the most prolific ransomware group in the world, responsible for 25%+ of all known ransomware attacks. Their affiliate program had hundreds of members. Law enforcement operation (Operation Cronos, February 2024) disrupted but didn't entirely dismantle the operation.

**Defenses against ransomware kill chain:**
- Initial access: MFA everywhere, patch management, phishing training
- Lateral movement: network segmentation, least privilege, EDR with behavioral detection
- Defense disruption: tamper-protected EDR, immutable backups
- Encryption: file integrity monitoring, behavioral detection of mass file modifications
- Recovery: offline/immutable backups, tested incident response plan

---

**Q7: What is the intelligence cycle, and why is the "direction" phase critical?**

The intelligence cycle is a six-phase process for converting raw data into actionable intelligence: Direction, Collection, Processing, Analysis, Dissemination, Feedback.

The Direction phase — setting intelligence requirements — is critical because it determines everything that follows. Without clear direction, teams collect everything and analyze nothing useful.

**Priority Intelligence Requirements (PIRs)** are the questions the intelligence program must answer. Examples:
- "What threat actors are currently targeting our industry sector?"
- "Are any of our third-party vendors under attack that could affect us via supply chain?"
- "What exploitation attempts are targeting our technology stack?"
- "Are our executives being targeted in spear-phishing campaigns?"

**Why Direction matters:**
- **Resource allocation:** Threat intelligence is expensive (staff time, subscriptions, tool licenses). Without clear requirements, you waste resources on irrelevant data.
- **Collection targeting:** Different questions require different sources. Tracking APT groups requires different sources than monitoring ransomware affiliate forums.
- **Relevance filtering:** With clear PIRs, analysts can quickly determine if new intelligence is relevant. Without PIRs, everything might be relevant — or nothing.
- **Stakeholder satisfaction:** Intelligence consumers (CISO, SOC, executives) need specific questions answered. Delivering irrelevant reports, no matter how professionally written, wastes everyone's time.

**Failure modes without good Direction:**
- Collecting every threat feed leads to analysis paralysis from information overload
- Writing reports nobody acts on means intelligence doesn't change behavior
- Measuring volume (IOCs consumed) instead of impact (decisions improved)

**How to set good PIRs:** Interview your stakeholders. Ask the CISO: "What keeps you up at night?" Ask the SOC manager: "What threats are you most concerned about detecting?" Ask the CIO: "What systems can we absolutely not afford to have disrupted?" The answers become your PIRs.

---

**Q8: What is STIX/TAXII and why are they important for threat intelligence sharing?**

**STIX (Structured Threat Information eXpression)** is a standardized language for representing cyber threat intelligence in a machine-readable format. It uses JSON and a defined schema to express:
- Indicators (IOCs)
- Malware characteristics
- Threat actor profiles
- Attack patterns (ATT&CK technique mappings)
- Campaigns
- Relationships between all of the above

Before STIX, every organization and vendor represented threat intelligence in proprietary formats. Sharing was manual — PDF reports and spreadsheets. Consuming intelligence from multiple sources required custom parsers for each source.

STIX 2.1 provides a common language that enables automated sharing and consumption. One threat intelligence platform can automatically consume intelligence from dozens of sources without custom integration code.

**TAXII (Trusted Automated Exchange of Intelligence Information)** is the transport protocol for sharing STIX data. If STIX is the language, TAXII is the postal service. TAXII defines:
- Collections: named groups of STIX objects (like threat intel feeds)
- Channels: push (provider pushes updates) or pull (consumer requests updates)
- API: RESTful API for discovering, fetching, and publishing STIX objects
- Authentication: API keys, OAuth

**STIX/TAXII in practice:**

```
ISAC/Government TAXII server
         |
    TAXII client in your TIP (e.g., MISP)
         |
    STIX objects parsed
         |
    IOCs -> SIEM blocklist
    ATT&CK mappings -> detection engineering backlog
    Campaign info -> analyst briefings
```

**Why this matters:** Without standards, threat intelligence sharing cannot scale. With STIX/TAXII, a government agency can publish an advisory about a new threat actor and within minutes, every organization subscribed to their TAXII feed can have the IOCs in their SIEM and the TTPs in their detection engineering backlog. That speed and scale is impossible with manual, proprietary formats.

---

**Q9: How do you evaluate the quality of threat intelligence?**

Intelligence quality should be evaluated on multiple dimensions:

**Timeliness:** Is this intelligence current? An IP address from 6 months ago has likely been reassigned. A TTP analysis from last year is more durable than an IOC list from last week.

**Accuracy/Fidelity:** Is this intelligence correct? Has it been validated? False positives (legitimate IPs or files flagged as malicious) waste analyst time and can cause business disruption if blocked.

**Relevance:** Is this intelligence applicable to your environment? Healthcare sector threat intel is irrelevant to a manufacturing company. Intelligence about Linux server vulnerabilities is irrelevant if you run all Windows.

**Completeness:** Does the intelligence tell the full story? An IOC without context ("this IP is bad") is much less valuable than a report explaining the campaign, the targeted sector, the technique used, and the recommended response.

**Confidence:** How confident is the source in this intelligence? Is it based on confirmed incident analysis, or is it inferred? Look for explicit confidence levels.

**Actionability:** Can you DO something with this intelligence? The best intelligence specifies a concrete action: "Block these IPs," "Add this YARA rule," "Hunt for this scheduled task name," "Patch this CVE within 7 days."

**Source reputation:** Is the source reliable? What is their track record? Commercial vendors with named researchers who publish detailed technical reports are generally more reliable than anonymous community feeds.

**Practical evaluation process:**
1. Check the creation/modification date
2. Look for explicit confidence ratings
3. Verify IOCs against VirusTotal, Shodan, PassiveDNS
4. Check if the intelligence matches known threat actor profiles
5. Test in your environment before trusting (can cause false positives)
6. Track false positive rates per feed over time and weight feeds accordingly

**Scoring frameworks:** Some organizations use a formal scoring rubric. Rate each piece of intelligence 1-5 on Timeliness, Accuracy, Relevance, Actionability, and Confidence, then compute a weighted score to decide how to prioritize consumption.

---

**Q10: Describe a threat hunting scenario from hypothesis to finding.**

**Scenario: Hunting for Kerberoasting in a Windows Active Directory environment**

**Hypothesis:** "An attacker with domain user credentials may be attempting Kerberoasting to obtain service account credentials for offline cracking."

**Background:** Kerberoasting (T1558.003) requests Kerberos service tickets for accounts with Service Principal Names (SPNs). These tickets are encrypted with the service account's NTLM hash and can be cracked offline. Service accounts often have high privileges and weak passwords.

**Data source:** Windows Security Event Log, specifically Event ID 4769 (Kerberos Service Ticket Operation)

**Normal baseline:** Service ticket requests (4769) are routine in an AD environment. Engineers request tickets for SQL Server, SharePoint, etc. as part of legitimate operations.

**Anomalous indicators to hunt for:**
- Multiple 4769 events from a single source in a short time window (requesting many SPN tickets at once = enumeration)
- Ticket Encryption Type = 0x17 (RC4-HMAC): modern systems use AES (0x12/0x11); RC4 tickets are requested by attackers because they're faster to crack offline
- Service Name is unusual or belongs to high-privilege accounts
- Requesting user does not normally interact with those services

**Hunt query (Splunk SPL):**
```
index=wineventlog EventCode=4769
TicketEncryptionType=0x17
NOT ServiceName IN ("krbtgt", "*$")
| eval hour=strftime(_time, "%Y-%m-%d %H")
| stats count by Account_Name, Client_Address, hour
| where count > 5
| sort -count
| table Account_Name, Client_Address, hour, count
```

**Analysis:** Review results. Five or more RC4 ticket requests in one hour from a single user account is anomalous. Normal users don't request service tickets in bulk. This pattern strongly suggests automated Kerberoasting tooling (Rubeus, Impacket GetUserSPNs).

**Follow-up investigation if finding:**
- Which service accounts were requested? Are they high-privilege?
- What is the Client_Address machine? Was it recently compromised?
- Is the Account_Name a legitimate employee account or a service account?
- Check the same machine for lateral movement signs (4648 events, WMI activity)
- Check if those service account passwords were recently changed (possible successful crack)

**Outcome — confirmed attack:**
- Escalate to incident response
- Service account passwords need immediate rotation
- Evaluate whether attacker successfully cracked any passwords and investigate those accounts for lateral movement

**Outcome — false positive:**
- Document the legitimate reason (security scanner? scheduled task?)
- Refine the query to exclude that source
- Create an exception and note it for future hunts

**Either way — create an automated detection:**
- Turn the hunt query into a saved search / correlation rule
- Alert when the condition is met in the future
- Set a threshold that balances sensitivity vs. false positive rate
- Document the detection in your coverage matrix mapped to T1558.003

This is the hunt-to-detection virtuous cycle in action. The one-time hunt becomes permanent coverage.

---

*End of Chapter 20 — Threat Intelligence*

**Chapter Summary:**
- Threat intelligence is processed, contextualized, actionable information about attacks — not just a list of bad IPs
- The intelligence cycle has six phases: Direction, Collection, Processing, Analysis, Dissemination, Feedback — Direction is the most critical
- MITRE ATT&CK provides a universal framework for describing adversary behavior at the technique level — master it
- IOCs have short shelf lives; TTP-based detection is more durable and harder for attackers to evade
- Threat actor groups have distinct profiles, targets, and techniques — know your adversary
- Threat hunting is proactive, hypothesis-driven investigation that finds attackers who evade automated detection
- Purple teaming and adversary simulation systematically improve detection coverage
- Build intelligence programs proportional to your threat profile — not every organization needs APT-level intelligence
