# 🔐 Cybersecurity Masterclass — Complete Knowledge Base

**From Zero to Security Researcher**  
*Written by a Senior Cybersecurity Expert with 20+ Years of Experience*

---

## How to Use This Masterclass

This masterclass is designed to take you from **absolute beginner** to **principal security researcher level**. Every topic is explained in plain English first — no jargon until you understand the concept. Each chapter includes:

- **Deep-dive explanations** (100+ lines per subtopic)
- **Real-world examples and diagrams**
- **A two-expert Q&A discussion** after each topic going deep into edge cases
- **Top 10 interview questions** with full answers at the end of each chapter
- **Pros, cons, limitations, and open problems** for every concept

**Tools covered are cross-platform** — available in both Kali Linux and BlackArch (and often on Windows/macOS too). The focus is on **logic and concepts**, not OS-specific workflows.

---

## 📚 Complete Chapter Index

### PART 1 — Foundations (Beginner)
| File | Chapter | Topics |
|------|---------|--------|
| [01-how-computers-work-security.md](part1-foundations/01-how-computers-work-security.md) | Ch 1: How Computers Work | Binary/hex/number systems, CPU architecture (x86-64, ARM, RISC-V), registers, memory organization (stack, heap, BSS), calling conventions, compiled vs interpreted languages |
| [02-os-fundamentals-security.md](part1-foundations/02-os-fundamentals-security.md) | Ch 2: OS Fundamentals & Security | Kernel architecture, syscalls, processes/threads, IPC, Linux file permissions (SUID/SGID/sticky), Linux security (SELinux/AppArmor/capabilities/seccomp/namespaces/cgroups), Windows security (SRM/LSA/SAM/NTLM/Kerberos/token-based access/DPAPI/registry), credential storage |
| [03-networking-fundamentals.md](part1-foundations/03-networking-fundamentals.md) | Ch 3: Networking Fundamentals | OSI model (security at every layer), TCP/IP deep dive, DNS security (cache poisoning/DNSSEC/DoH), HTTP/HTTPS, TLS handshake, wireless security (WEP/WPA/WPA2/WPA3), Bluetooth attacks |

### PART 2 — Cryptography (Beginner → Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [04-cryptography-complete.md](part2-cryptography/04-cryptography-complete.md) | Ch 4: Complete Cryptography | Symmetric (RC4/ChaCha20/AES modes), Asymmetric (RSA/DH/ECC/ECDH), Hash functions (MD5/SHA-1 broken, SHA-2/SHA-3/BLAKE2), HMAC/MAC, Digital signatures (ECDSA/EdDSA), KDFs (bcrypt/scrypt/Argon2), TLS 1.2/1.3, PKI/Certificate Transparency, Post-Quantum Cryptography (ML-KEM/ML-DSA/SLH-DSA), ZKP, Homomorphic Encryption |

### PART 3 — Web Application Security (Intermediate)
| File | Chapter | Topics |
|------|---------|--------|
| [05-web-security-fundamentals.md](part3-web-security/05-web-security-fundamentals.md) | Ch 5: Web Security Fundamentals | Same-Origin Policy, CORS, CSP, HTTP security headers, SQL injection (all types), XSS (reflected/stored/DOM-based), Command injection, LDAP injection, XXE, SSTI, Header injection, Authentication weaknesses, JWT vulnerabilities, OAuth 2.0/SAML attacks, Session management, CSRF, Broken access control, IDOR/BOLA, Path traversal, LFI→RCE, Business logic, File upload attacks, SSRF, Deserialization, Web cache poisoning |
| [06-advanced-web-exploitation.md](part3-web-security/06-advanced-web-exploitation.md) | Ch 6: Advanced Web Exploitation | HTTP Request Smuggling (CL.TE/TE.CL), OAuth advanced attacks, WAF bypass techniques, GraphQL security, REST API security, WebSocket hijacking, Prototype pollution (server-side RCE), Web cryptography attacks (padding oracle/hash length extension/ECB block swapping/CBC bit flipping) |

### PART 4 — Network Security (Intermediate)
| File | Chapter | Topics |
|------|---------|--------|
| [07-network-attacks-defense.md](part4-network-security/07-network-attacks-defense.md) | Ch 7: Network Attacks & Defense | Network reconnaissance (passive OSINT/active scanning), Traffic analysis, DoS/DDoS (volumetric/protocol/application/amplification), MitM attacks (ARP poisoning/BGP hijacking/SSL stripping), Firewalls (stateless/stateful/NGFW), IDS/IPS evasion, VPN protocols and vulnerabilities, DHCP spoofing, SNMP vulnerabilities, BGP hijacking, SMB (EternalBlue/NTLM relay), NFS exploitation |

### PART 5 — OS Exploitation (Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [08-linux-privilege-escalation.md](part5-os-exploitation/08-linux-privilege-escalation.md) | Ch 8: Linux Privilege Escalation | sudo/GTFOBins, SUID binaries, cron exploitation, weak file permissions, kernel exploits (DirtyCow/DirtyPipe/eBPF), capabilities abuse, Linux persistence techniques |
| [09-windows-privilege-escalation.md](part5-os-exploitation/09-windows-privilege-escalation.md) | Ch 9: Windows Privilege Escalation | Token impersonation, Potato exploits (Hot/Rogue/Sweet/PrintSpoofer), service exploitation, DLL hijacking, UAC bypass, Windows kernel exploitation, Windows persistence |
| [10-exploit-development.md](part5-os-exploitation/10-exploit-development.md) | Ch 10: Exploit Development | Stack buffer overflow, heap overflow, format string, use-after-free, type confusion, integer overflows, race conditions; Mitigations: stack canaries/NX/DEP/ASLR/PIE/RELRO/CFI/Intel CET; ROP chains, heap exploitation (ptmalloc/tcache poisoning/House of techniques/FSOP), browser exploitation, shellcode development |

### PART 6 — Malware Analysis & Reverse Engineering (Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [11-malware-analysis-reversing.md](part6-malware-reversing/11-malware-analysis-reversing.md) | Ch 11: Malware Analysis & RE | Malware types (virus/worm/trojan/ransomware/rootkit/RAT/fileless), Static analysis (PE/ELF/Mach-O format/YARA/entropy), Dynamic analysis (behavioral/API monitoring/sandbox), Anti-analysis (VM/debugger/anti-disassembly), Obfuscation & packing, Process injection techniques, AMSI/ETW bypass, Assembly review, Disassemblers (IDA/Ghidra/r2), Decompilers, Debuggers, Dynamic binary instrumentation (Frida) |

### PART 7 — Cloud Security (Intermediate → Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [12-cloud-security.md](part7-cloud-security/12-cloud-security.md) | Ch 12: Cloud Security | Shared responsibility model, AWS security (IAM/credential types/priv esc paths/S3/EC2/RDS/Lambda/CloudTrail/GuardDuty/KMS/attack scenarios), GCP security, Azure security, Multi-cloud CSPM, Docker security (container escape), Kubernetes security (RBAC escalation/node escape/etcd attacks/hardening) |

### PART 8 — Active Directory (Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [13-active-directory-security.md](part8-active-directory/13-active-directory-security.md) | Ch 13: Active Directory Security | AD fundamentals, Kerberoasting, AS-REP Roasting, password spraying, Pass-the-Hash/Ticket/Key, lateral movement (PSExec/WMI/WinRM/DCOM), DCSync, Golden/Silver/Diamond tickets, Skeleton Key, AdminSDHolder, LAPS bypass, GPO abuse, DCShadow, ADCS attacks (ESC1-10), BloodHound attack path analysis |

### PART 9 — Mobile Security (Intermediate → Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [14-android-security.md](part9-mobile-security/14-android-security.md) | Ch 14: Android Security | Android architecture, sandbox/permission model, app components (Activities/Services/Receivers/Providers/Intents), app vulnerabilities (insecure storage/IPC/WebView), reverse engineering (APK/smali/jadx), dynamic analysis (Frida/Objection/SSL pinning bypass), Android kernel/TrustZone |
| [15-ios-security.md](part9-mobile-security/15-ios-security.md) | Ch 15: iOS Security | Secure Enclave, Secure Boot, code signing, Data Protection classes, app sandbox, iOS app vulnerabilities, IPA decryption, Frida/Objection on iOS, iOS exploitation (Pegasus/Checkm8/FORCEDENTRY), zero-click attack surface |

### PART 10 — IAM, AppSec Engineering & DevSecOps (Senior Level)
| File | Chapter | Topics |
|------|---------|--------|
| [16-iam-security.md](part10-iam-appsec/16-iam-security.md) | Ch 16: IAM Security Deep Dive | SAML 2.0, OIDC, SCIM, MFA security (TOTP/FIDO2/WebAuthn/passkeys/hardware keys), MFA fatigue attacks, PAM (CyberArk), Zero Trust Architecture (BeyondCorp/NIST SP 800-207) |
| [17-ssdlc-threat-modeling.md](part10-iam-appsec/17-ssdlc-threat-modeling.md) | Ch 17: Secure SDLC & AppSec | Security in SDLC phases, STRIDE/PASTA/DREAD threat modeling, attack trees, MITRE ATT&CK/D3FEND, SAST (Semgrep/CodeQL/Bandit/SonarQube), DAST (ZAP/Burp/Nuclei), SCA (Snyk/Trivy/SBOM), IAST, RASP |
| [18-devsecops.md](part10-iam-appsec/18-devsecops.md) | Ch 18: DevSecOps | Shifting left, secrets detection (TruffleHog/Gitleaks/git-secrets), HashiCorp Vault, CI/CD pipeline security, supply chain attacks, GitHub Actions security, IaC security (tfsec/Checkov/Terrascan), container image signing (Cosign/Sigstore/SLSA) |

### PART 11 — Penetration Testing (Advanced)
| File | Chapter | Topics |
|------|---------|--------|
| [19-penetration-testing.md](part11-pentesting/19-penetration-testing.md) | Ch 19: Penetration Testing | Pentest types (black/white/grey box), methodology (RoE/phases), phishing and social engineering (spear phishing/AiTM/Evilginx/BEC), post-exploitation (LSASS dumping/DPAPI/pivoting/tunneling), C2 infrastructure (Cobalt Strike/Sliver/Havoc/Metasploit), reporting and CVSS |

### PART 12 — Threat Intelligence & Security Operations (Senior Level)
| File | Chapter | Topics |
|------|---------|--------|
| [20-threat-intelligence.md](part12-threat-intel-soc/20-threat-intelligence.md) | Ch 20: Threat Intelligence | Strategic/operational/tactical/technical intel, intel lifecycle, IOC types, Pyramid of Pain, attribution, MISP/OpenCTI/TheHive, STIX/TAXII, OSINT for threat intel |
| [21-security-operations-detection.md](part12-threat-intel-soc/21-security-operations-detection.md) | Ch 21: Security Operations & Detection | SOC tiers, SIEM (Splunk/Elastic/Sentinel), log sources, detection engineering (Sigma/SPL/KQL), MITRE ATT&CK aligned detections, alert tuning, UEBA, EDR (CrowdStrike/SentinelOne), EDR evasion, NDR (Zeek/JA3), threat hunting |

### PART 13 — Incident Response & Forensics (Senior Level)
| File | Chapter | Topics |
|------|---------|--------|
| [22-incident-response-forensics.md](part13-ir-forensics/22-incident-response-forensics.md) | Ch 22: IR & Forensics | NIST SP 800-61/SANS PICERL, Windows forensics (Event IDs/NTFS/Registry artifacts/Prefetch/ShimCache), Linux forensics (/var/log/proc), memory forensics (Volatility 3), disk forensics (Sleuth Kit/Autopsy/timeline), malware triage in IR, cloud IR (CloudTrail/EC2/K8s) |

### PART 14 — AI/ML Security (Advanced → Expert)
| File | Chapter | Topics |
|------|---------|--------|
| [23-adversarial-ml.md](part14-ai-ml-security/23-adversarial-ml.md) | Ch 23: Attacking AI/ML Systems | Adversarial examples (FGSM/PGD/C&W/physical attacks), adversarial robustness (adversarial training/certified defenses), data poisoning, backdoor attacks (BadNets/neural trojans), supply chain attacks on ML, model extraction (stealing), model inversion, gradient inversion, membership inference attacks, differential privacy |
| [24-llm-security.md](part14-ai-ml-security/24-llm-security.md) | Ch 24: LLM Security | LLM threat model, direct/indirect prompt injection, jailbreaking in depth (GCG/PAIR/TAP/AutoDAN), RAG system security, LLM agent security, training data poisoning, output security, AI-powered offensive tools, red-teaming LLMs, OWASP LLM Top 10 |

### PART 15 — Vulnerability Research (Expert Level)
| File | Chapter | Topics |
|------|---------|--------|
| [25-vulnerability-research.md](part15-vuln-research/25-vulnerability-research.md) | Ch 25: Vulnerability Research | Fuzzing (AFL++/libFuzzer/OSS-Fuzz/syzkaller), sanitizers (ASan/MSan/UBSan), symbolic execution (angr/KLEE/Manticore), bug classes (memory safety/logic/crypto implementation), exploit primitives (info leaks/control flow hijacking), side-channel attacks (Spectre/Meltdown/Rowhammer/cache timing/power analysis), microarchitectural attacks (MDS/SGX) |

### PART 16 — Governance, Risk & Compliance (All Levels)
| File | Chapter | Topics |
|------|---------|--------|
| [26-frameworks-compliance.md](part16-governance/26-frameworks-compliance.md) | Ch 26: Security Frameworks & Compliance | NIST CSF 2.0, ISO 27001/27002, CIS Controls v8, SOC 2, PCI DSS, HIPAA, GDPR, FedRAMP, FISMA, NERC CIP, CVE/CVSS/CWE/NVD, vulnerability management (Nessus/Qualys/OpenVAS), EPSS/KEV, bug bounty programs (HackerOne/Bugcrowd), responsible disclosure |

### PART 17 — Hardware, Physical & Emerging Topics (Expert Level)
| File | Chapter | Topics |
|------|---------|--------|
| [27-hardware-security.md](part17-hardware-physical/27-hardware-security.md) | Ch 27: Hardware Security | UEFI/firmware (Secure Boot bypass/bootkits), TPM (PCRs/attestation/SPI sniffing), hardware implants (BMC/USB attacks/BadUSB), side-channel hardware attacks |
| [28-physical-security.md](part17-hardware-physical/28-physical-security.md) | Ch 28: Physical Security | Physical pentesting, tailgating, lock picking (pin tumbler/SPP/raking/bump keys), RFID/NFC attacks (HID cloning/Wiegand protocol), access control bypass, dumpster diving |
| [29-emerging-topics.md](part17-hardware-physical/29-emerging-topics.md) | Ch 29: Emerging Topics | Post-quantum migration challenges, AI-driven automated exploitation, quantum threats beyond cryptography, 5G security (O-RAN/GTP/SS7), IoT/embedded security (firmware extraction/binwalk/JTAG/UART), OWASP IoT Top 10, blockchain smart contract security |

---

## ADDENDUM — Specialist Topics

| File | Chapter | Topics |
|------|---------|--------|
| [A1-osint-anonymity-tracing.md](addendum/A1-osint-anonymity-tracing.md) | A1: OSINT, Anonymity & Forensic Tracing | Digital footprinting, WHOIS/DNS enumeration, subdomain discovery, ASN enumeration, Google dorking, Shodan/Censys/FOFA, social media OSINT, dark web OSINT, Wayback Machine; VPN limitations (DNS/IPv6/WebRTC leaks), proxy types, Tor architecture (guard/middle/exit nodes/onion services), Tor de-anonymization risks, I2P garlic routing, IP bouncing; IP logs → ISP subpoena, OPSEC failures (Silk Road/AlphaBay/LulzSec), anti-forensics |
| [A2-llm-prompt-security.md](addendum/A2-llm-prompt-security.md) | A2: LLM/Prompt Security Deep Dive | Prompt firewalls (pre/post/inline), input filtering (rule-based vs ML classifier/LlamaGuard/perplexity detection), system prompt extraction attacks and defenses, output filtering (PII detection/Presidio/toxicity/hallucination), NeMo Guardrails, Guardrails AI, multi-layer LLM defense, agentic security controls |
| [A3-web3-blockchain-security.md](addendum/A3-web3-blockchain-security.md) | A3: Web3 & Blockchain Security | Blockchain fundamentals (Merkle trees/PoW/PoS/51% attack), Ethereum EVM, smart contract vulnerabilities (reentrancy/The DAO hack/access control/flash loan/oracle manipulation/MEV/delegatecall/Parity hack), DeFi security (AMM/lending protocols/cross-chain bridge hacks: Ronin $625M/Wormhole $320M/Nomad $190M/Poly Network $611M), NFT security, wallet security, smart contract auditing (Slither/Mythril/Echidna/Foundry/Certora) |
| [A4-edge-computing-security.md](addendum/A4-edge-computing-security.md) | A4: Edge Computing Security | Edge hierarchy (device/near/far edge), CDN edge (Cloudflare Workers V8 isolates), IoT/IIoT/OT security (SCADA/Purdue Model/data diodes), Secure edge architecture (TPM/ARM TrustZone/dm-verity/remote attestation/OTA update security) |
| [A5-quantum-security.md](addendum/A5-quantum-security.md) | A5: Quantum Computing & Security | Qubits/superposition/entanglement, Shor's algorithm (breaks RSA/ECDH/ECDSA), Grover's algorithm (halves symmetric key strength), NIST PQC Standards (ML-KEM FIPS 203/ML-DSA FIPS 204/SLH-DSA FIPS 205/FALCON), lattice-based cryptography (LWE/Ring-LWE), code-based cryptography (McEliece), hash-based signatures (XMSS/LMS/SPHINCS+), PQC migration strategy, QKD (BB84), Harvest Now Decrypt Later (HNDL) threat |
| [A6-steganography-covert-channels.md](addendum/A6-steganography-covert-channels.md) | A6: Steganography & Covert Channels | LSB steganography, DCT/JPEG steganography, audio steganography, network covert channels (DNS/ICMP/HTTP tunneling), steganalysis techniques |
| [A7-apt-nation-state.md](addendum/A7-apt-nation-state.md) | A7: APT TTPs & Nation-State Malware | APT lifecycle, supply chain compromise (SolarWinds/3CX/XZ Utils), UEFI implants, living off the land, modular malware architecture, RaaS (Ransomware-as-a-Service) |
| [A8-soar.md](addendum/A8-soar.md) | A8: SOAR | SOAR playbooks, automated phishing triage, IOC enrichment, integration with SIEM/MISP/ticketing |

---

## Learning Paths by Level

### 🟢 Complete Beginner (0 experience)
Chapters 1 → 2 → 3 → 4 (sections 1-5)

### 🔵 Beginner Security (0-1 year)
Chapters 4 (complete) → 5 → 7 (basics) → 26

### 🟡 Junior Security Engineer (1-3 years)
Chapters 5 → 6 → 7 → 8 → 9 → 19 → 14 → 15 → 12 (basics) → 26

### 🟠 Mid-Level Engineer (3-5 years)
Chapters 10 → 11 → 12 (complete) → 13 → 16 → 17 → 18 → 20 → 21 → 22

### 🔴 Senior Engineer / Pentester (5-8 years)
Chapters 10 (complete) → 11 → 13 (all techniques) → 23 → 24 → 25 (basics) → 27 → A1 → A3

### ⭐ Principal / Security Researcher (8+ years)
Chapters 25 (complete) → 27 → 28 → 29 → A5 → A7 + Academic papers + CVE research

---

## Certifications Roadmap

| Level | Certifications |
|-------|---------------|
| Entry (0-2 yrs) | CompTIA Security+, Network+, eJPT, Google Cybersecurity |
| Intermediate (2-4 yrs) | CEH, CompTIA CySA+, PenTest+, PJPT |
| Advanced Pentesting (4-6 yrs) | **OSCP** (most respected), CRTO, CRTE, PNPT |
| Advanced Specialized (5-8 yrs) | OSED (exploit dev), OSWE (web), OSEP (evasion), GREM (malware RE), GCFE/GCFA (forensics), GCIH (IR) |
| Senior / Architect (8+ yrs) | CISSP, CISM, SABSA, AWS/Azure/GCP Security Specialty |

---

## Key Resources

| Resource | URL | Use For |
|----------|-----|---------|
| PortSwigger Web Security Academy | portswigger.net/web-security | Free web security labs |
| HackTheBox | hackthebox.com | CTF and pentesting practice |
| TryHackMe | tryhackme.com | Beginner-friendly labs |
| MITRE ATT&CK | attack.mitre.org | TTP framework |
| GTFOBins | gtfobins.github.io | Linux priv esc |
| LOLBAS | lolbas-project.github.io | Windows living-off-the-land |
| HackTricks | book.hacktricks.xyz | Comprehensive techniques |
| Exploit-DB | exploit-db.com | Public exploits |
| NVD | nvd.nist.gov | CVE database |
| VirusTotal | virustotal.com | Malware analysis |
| MalwareBazaar | bazaar.abuse.ch | Malware samples |
| Shodan | shodan.io | Internet device search |

---

*Total: 29 Core Chapters + 8 Addendum Chapters = 37 Files*  
*Coverage: Absolute Beginner → Junior → Mid → Senior → Principal → Security Researcher*  
*Domains: Web, Network, OS (Linux+Windows), Kernel, Cloud (AWS/GCP/Azure), Mobile (Android+iOS), AppSec Engineering, DevSecOps, Active Directory, Malware, Reverse Engineering, Exploit Development, AI/ML Security, LLM Security, Cryptography, Forensics, Incident Response, Threat Intelligence, Hardware, IoT, Physical Security, OSINT, Web3, Quantum*
