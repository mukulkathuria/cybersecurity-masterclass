# Chapter 16: Identity & Access Management (IAM) Security — The Complete Guide

Identity and Access Management is the front door to every system in existence. Before a user can read an email, query a database, deploy to production, or view a dashboard, they must first answer three fundamental questions: Who are you? What are you allowed to do? And what did you do? The vast majority of high-profile breaches in the last decade — SolarWinds, Uber, Okta, LastPass, Snowflake — did not start with exotic zero-day exploits. They started with compromised credentials, stolen tokens, misconfigured permissions, or abused trust relationships. IAM security is not a checkbox; it is the foundational discipline that determines whether every other security control you have built actually holds. Get IAM wrong, and your firewalls, WAFs, and intrusion detection systems become irrelevant. Get it right, and you dramatically reduce your attack surface before attackers even reach your application logic.

---

## 1. IAM Fundamentals

### Authentication vs Authorization vs Accountability

These three words are often used interchangeably by developers and engineers who should know better. Conflating them is not just a semantic mistake — it is a root cause of real security vulnerabilities that end up in CVE databases and breach reports.

**Authentication (AuthN)** is the process of proving who you are. Think of it as a passport check at the border. The border agent does not decide where you can go or what you can do — they only verify that you are the person whose name is on the passport. Authentication answers the question: "Are you who you claim to be?" It involves presenting credentials — something you know (password), something you have (hardware token), something you are (fingerprint) — and having those credentials verified against a trusted record. When you enter your username and password into Gmail, that is authentication. When you scan your fingerprint to unlock your phone, that is authentication. The output of authentication is a verified identity — the system now believes you are Alice, or User ID 12345, or the service account "deploy-bot."

**Authorization (AuthZ)** comes after authentication and answers a completely different question: "What are you allowed to do?" The passport check is done — now the question is whether you have a VIP badge, whether your ticket is for economy or business class, whether you are allowed in the staff room. Authorization governs access to specific resources, actions, and data. Being authenticated as Alice does not automatically mean Alice can read Bob's emails, delete database records, or access the admin panel. Authorization systems — ACLs, RBAC, ABAC, policies — define and enforce these boundaries. The critical insight is that authentication and authorization are separate layers, and each must be enforced independently.

**Accountability** is the audit trail — the CCTV footage that records what authenticated, authorized users actually did. It answers: "What did you do, when, and from where?" Accounting (the third A in the AAA framework) encompasses logs, audit trails, session recordings, and anomaly detection. Even if Alice was properly authenticated and properly authorized, accountability ensures there is a record if she downloaded 50,000 customer records at 2am on a Sunday. Accountability enables forensics after an incident, compliance reporting for regulators, and detection of insider threats.

The **AAA Framework** — Authentication, Authorization, Accounting — is the backbone of enterprise access control. RADIUS and TACACS+ are classic AAA protocols used for network device access. Modern systems implement AAA through identity providers (authentication), policy engines (authorization), and SIEM systems (accounting).

**Why conflating AuthN and AuthZ leads to bugs:**

This is not theoretical — it happens constantly in real codebases. A developer builds an authentication endpoint that returns a JWT. They then assume that if the JWT is valid, the user can access anything. There is no authz check. The code looks like:

```python
# VULNERABLE: authentication check with no authorization
@app.route('/api/admin/users')
def get_all_users():
    token = request.headers.get('Authorization')
    if verify_jwt(token):  # only checks: are you logged in?
        return db.query("SELECT * FROM users")  # no role check!
    return 401
```

Any authenticated user — including regular customers — can hit `/api/admin/users` and retrieve the entire user database. The JWT says "this is Alice" but the code never asks "is Alice allowed to list all users?" This pattern is OWASP API Security Top 10 number one: Broken Object Level Authorization (BOLA), and it is the most common API vulnerability found in bug bounty programs.

Another common conflation error: checking authentication but forgetting to check authorization on state-changing operations. A user is authenticated and can view their own order. But the order ID is sequential (`/api/orders/1234`). Without an authz check confirming that order 1234 belongs to the currently authenticated user, any authenticated user can access any order by incrementing the ID. This is Insecure Direct Object Reference (IDOR) — and it has appeared in Uber, Venmo, and hundreds of other platforms' bug bounty disclosures.

The lesson: always ask two separate questions in sequence. First: "Is this request from a valid, authenticated identity?" Second: "Is this identity permitted to perform this specific action on this specific resource?" These must be independent code paths, not combined assumptions. The identity layer proves who you are; the policy layer decides what you can do. Never merge these two concerns into a single check.

A real-world example from the bug bounty world: in 2021, a researcher found that a major fintech platform authenticated API calls using JWTs but never checked whether the `account_id` in the request path matched the `sub` claim in the JWT. Any user with a valid JWT could transfer money out of any other user's account by simply changing the account ID in the URL. Authentication was working perfectly — authorization was entirely absent.

---

### Identity Lifecycle

An identity does not exist in a vacuum. It is born when an employee joins, evolves as their role changes, and should die when they leave. The failure to manage this lifecycle is one of the most underrated security risks in enterprise environments — and one of the most exploited.

**Provisioning — Joiners:**

When a new employee joins an organization, they need accounts created across potentially dozens of systems: Active Directory, email, Slack, GitHub, AWS, Jira, Salesforce, HR systems, VPN, and more. Manual provisioning is slow and error-prone. The security risk here is under-provisioning (user cannot do their job) but also over-provisioning (user gets access to systems they do not need "just in case" or because it was easier to copy an existing user's permissions).

Identity Governance and Administration (IGA) tools — SailPoint, Saviynt, Microsoft Identity Manager — automate provisioning via role-based access models. When "Software Engineer L3" joins, they get a defined package of access. This is role-based provisioning, and it reduces the blast radius of misconfiguration.

The joiner process should also include approval workflows. Access to sensitive systems like production databases, financial data, or customer PII should require manager approval, not be automatic. This creates a documented trail of who approved what and when. Systems like ServiceNow, Jira Service Management, or dedicated IGA platforms handle these workflows.

Provisioning should also be tied to onboarding timelines. Access should not be granted days before a start date — it should be provisioned on the first day, ideally as part of a structured onboarding process where the employee confirms receipt and understands the acceptable use policies they are now subject to.

**Managing Access — Movers:**

This is the most neglected phase. When Alice is promoted from Software Engineer to Engineering Manager, she should gain access to HR systems and budget tools — but she should also lose access to direct production SSH access that engineers have but managers do not need. When Bob transfers from the Finance team to Marketing, his finance system access should be revoked and marketing system access granted.

In practice, almost nobody does this well. The operational overhead of tracking every role change and updating permissions accordingly is enormous without automation. The result is privilege creep — the gradual accumulation of permissions that are never revoked. An employee who has been at a company for five years may have permissions from six different role changes, each layer never cleaned up. They can now access systems they have not touched in three years. If their account is compromised, the attacker inherits all of that accumulated privilege.

Access reviews — also called access certifications — are the primary control here. Periodically (quarterly or annually), system owners review the list of who has access to their systems and confirm or revoke it. This is a compliance requirement under SOX, HIPAA, and PCI-DSS. The problem is that access reviews are often a rubber-stamp exercise where managers approve everything to avoid conflict — they do not actually look at whether the access is still needed.

Better access review design: show reviewers not just who has access, but when they last used it. An employee with admin access to a system who has not logged in for 180 days almost certainly does not need that access. Usage signals transform rubber-stamp reviews into meaningful risk reduction.

**Deprovisioning — Leavers:**

When an employee leaves — whether voluntarily or terminated — their access must be revoked promptly. This is both a security and a compliance requirement. The risk from delayed deprovisioning is severe: a terminated employee with lingering access is a classic insider threat scenario.

The Gold Standard: access should be revoked on the same day as departure, ideally before the employee's last conversation with their manager. For involuntary terminations, access should be revoked before or simultaneously with the notification to the employee. Waiting until the end of the business day, or until IT gets the ticket, is unacceptable for sensitive systems.

**Orphaned accounts** are accounts that belong to people who have left the organization but were never disabled. They persist because HR did not notify IT in time, because the offboarding process broke down, or because the account exists in a system that was not included in the offboarding checklist. Orphaned accounts are a significant attack vector because they are often forgotten, not monitored, and may have elevated permissions from a role the person held before leaving.

Real case: the 2020 Shopify insider threat case involved two employees who used their existing access to steal customer data from approximately 200 merchants. In the 2022 Twilio breach, attackers used social engineering to compromise employee credentials — and the blast radius was amplified because some access was overly broad. The 2022 Uber breach began with a contractor's credentials that had accumulated privileges beyond what a contractor should have. These are not edge cases — they are the norm.

**JML Process in Practice:**

A mature JML (Joiners, Movers, Leavers) process requires:
1. Integration between HR systems (Workday, BambooHR) and the identity provider (Active Directory, Okta) via SCIM (System for Cross-domain Identity Management)
2. Automated triggers: hire date triggers provisioning, termination date triggers deprovisioning
3. Role definitions that map job titles to access packages
4. Approval workflows for exceptions
5. Access reviews on a defined schedule with usage data to inform decisions
6. Audit logs of all provisioning and deprovisioning events
7. Orphaned account detection: automated discovery of accounts not associated with active HR records

SCIM is the protocol standard (RFC 7642, 7643, 7644) that defines a REST API for user and group management. When your HR system marks an employee as terminated, SCIM propagates that change to every connected system — Active Directory, GitHub, Slack, Salesforce — automatically and within minutes. This is the technical foundation for eliminating deprovisioning failures.

---

### Principle of Least Privilege (PoLP)

The Principle of Least Privilege states that any user, process, or system should have access to only the minimum resources and permissions required to perform their legitimate function — nothing more. It sounds obvious. Almost no organization actually implements it consistently.

**Why PoLP matters:**

The blast radius of a compromised account is directly proportional to its privileges. If an attacker compromises the account of an intern with read-only access to a staging environment, the damage is contained. If the attacker compromises a developer who was given admin access "temporarily" during an incident six months ago and never had it removed, the attacker now owns your production environment.

PoLP reduces the blast radius of every compromise. It limits lateral movement — an attacker who owns a low-privilege account cannot immediately pivot to high-value systems. It limits the damage of accidental actions — a developer with read-only production access cannot accidentally drop a table. It reduces the effectiveness of insider threats — a malicious employee can only damage what they have access to.

**PoLP in AWS IAM:**

AWS IAM is one of the most powerful and nuanced authorization systems in existence. An IAM policy can specify:
- Actions: which API calls are permitted (e.g., `s3:GetObject` but not `s3:DeleteObject`)
- Resources: which specific resources the action applies to (e.g., a specific S3 bucket ARN, not `*`)
- Conditions: contextual constraints (e.g., only from specific IP ranges, only with MFA, only during business hours)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Resource": "arn:aws:s3:::my-app-bucket/uploads/*",
      "Condition": {
        "Bool": {
          "aws:MultiFactorAuthPresent": "true"
        },
        "IpAddress": {
          "aws:SourceIp": "203.0.113.0/24"
        }
      }
    }
  ]
}
```

This policy grants only read and write on a specific prefix in a specific bucket, only when MFA is present, only from a specific IP range. Compare this to the common "just give them S3FullAccess" approach, which grants all S3 actions on all buckets. The blast radius difference between these two policies is enormous. AWS provides IAM Access Analyzer to identify overly permissive configurations and can generate least-privilege policies by analyzing CloudTrail logs — seeing what an identity actually called over the past 90 days and generating a policy that grants only those specific actions.

**PoLP in Linux:**

In Linux, PoLP manifests through file permissions (owner/group/other with read/write/execute bits), the sudo mechanism, and Linux capabilities. The root account has unlimited power. PoLP says: never run services as root. Use a dedicated service account with only the permissions needed. Use `sudo` to allow specific commands for specific users, not blanket root access.

The `/etc/sudoers` file should be specific:

```bash
# BAD: grants full root via sudo
alice ALL=(ALL) ALL

# BETTER: only allows specific commands needed for the role
alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/tail -f /var/log/nginx/error.log

# Check sudo config without running it:
visudo -c
```

Linux capabilities (e.g., `CAP_NET_BIND_SERVICE` to bind to ports below 1024 without root, `CAP_NET_RAW` for raw socket access) allow fine-grained privilege assignment without full root access. A web server needs `CAP_NET_BIND_SERVICE` to bind to port 80 — it does not need root. Set capabilities on the binary: `setcap cap_net_bind_service=+ep /usr/bin/nginx`.

**Privilege Creep:**

Privilege creep happens when permissions accumulate over time and are never cleaned up. A developer needs access to a production database to debug an incident. They are given access. The incident is resolved but the access remains. Three months later, they need access to another system for another incident. And so on. Two years later, they have accumulated access to ten systems they no longer need for their day-to-day work.

Privilege creep is insidious because it happens through legitimate, well-intentioned actions. The fix is access reviews, time-limited access grants (access that automatically expires after 24 hours or 7 days), and Just-in-Time (JIT) access systems. Any access grant that is not time-limited should be the exception, not the rule.

**Role Explosion:**

The opposite failure mode from privilege creep is role explosion. If you try to implement PoLP through fine-grained RBAC, you can end up with hundreds or thousands of roles, each slightly different from the others. A system with 200 roles that are all slightly different from each other is unmaintainable. The solution is attribute-based access control (ABAC) for dynamic policy decisions and policy-as-code to manage roles in version-controlled configuration. ABAC evaluates access decisions based on attributes of the user, resource, action, and environment context — making it far more expressive and scalable than static role enumeration.

---

### Zero Trust Architecture

The traditional enterprise security model was built on a perimeter metaphor: build a high wall (firewall) around your network, and trust everything inside. This is the castle-and-moat model. It worked when employees worked in the office, applications ran in data centers, and the network perimeter was well-defined. It does not work today.

```
TRADITIONAL PERIMETER SECURITY:
================================
Internet ----[Firewall]---- Internal Network
                              |
                         Everything TRUSTED
                         (attacker inside = game over)

ZERO TRUST ARCHITECTURE:
=========================
                    [Policy Engine]
                    [Trust Broker  ]
                          |
Internet ----[Identity]---+---[Device Health]
             Verify       |   Verify
                     [App Access]
                     Verify Again
                          |
                    [Data Access]
                    Verify Again
                    
Every request verified regardless of source location.
Lateral movement contained via microsegmentation.
```

**Why the perimeter model failed:**

The perimeter model assumes that threats come from outside. But the 2013 Target breach started when attackers compromised an HVAC vendor that had network access to Target's internal systems. The 2020 SolarWinds attack placed backdoors in software that was then trusted inside thousands of organizations' networks. Once attackers are inside the perimeter, the castle and moat offers no additional resistance. Attackers can move laterally from system to system, escalating privileges as they go, because everything inside the network is trusted.

COVID-19 accelerated the problem. Suddenly, all employees were working from home. VPN infrastructure was overwhelmed. BYOD devices on home networks were connecting to corporate resources. The concept of "inside the network" became meaningless overnight. A home router shared with family members is not a corporate trust boundary.

**Zero Trust principles (NIST SP 800-207):**

1. **Verify explicitly**: Every access request must be authenticated and authorized, regardless of where it comes from. There is no trusted network — even internal traffic between services must be verified.

2. **Use least privilege access**: Limit access to only what is needed for each specific task. Time-limited access, JIT privilege escalation.

3. **Assume breach**: Design as if attackers are already inside. Minimize blast radius. Encrypt data in transit even on internal networks. Monitor for lateral movement. Segment so that a breach in one zone cannot spread to others.

**Zero Trust pillars:**
- Identity: Strong authentication for every user and service. MFA everywhere. Continuous identity verification.
- Devices: Device health verification — is the device patched, is it managed, does it have EDR installed?
- Networks: Microsegmentation — divide the network into small zones so a breach in one zone cannot easily spread to others.
- Applications: Application-level access control, not just network-level. Every application enforces its own authorization.
- Data: Data classification and DLP — sensitive data should be accessible only to identities with a verified need.

**Microsegmentation** is one of the most impactful Zero Trust controls. In a flat network, a single compromised endpoint can reach every other system. Microsegmentation divides the network into small zones with explicit allow-list firewall rules between them. A compromised marketing workstation cannot reach the database server. This contains lateral movement — the primary technique attackers use to escalate from initial access to high-value targets.

**BeyondCorp — Google's Zero Trust implementation:**

After the 2010 Operation Aurora attack — where attackers breached Google's network via a targeted phishing attack and moved laterally to access source code and other assets — Google spent several years rebuilding their security architecture. The result was BeyondCorp, published in a series of research papers starting in 2014.

BeyondCorp's key insight: network location should not grant trust. An employee connecting from the office should not automatically be trusted more than an employee connecting from home. Instead, trust is computed from a combination of: identity (who are you, with strong MFA), device health (is this a managed device, is it patched, does it pass endpoint checks), and context (time of day, location, behavior patterns). Access to resources is mediated by an Access Proxy that evaluates all of these signals before forwarding the request.

BeyondCorp eliminated VPN entirely for most Google employees. This architecture is the inspiration for modern Zero Trust products: Cloudflare Access, Zscaler ZPA, Google Cloud BeyondCorp Enterprise, Okta FastPath.

**Zero Trust does NOT mean no trust.** This is a common misconception. Zero Trust means contextual, continuously verified trust. Trust must be earned through verified identity, healthy device, and appropriate context — and must be continuously re-evaluated even after a session is established.

---

### Identity Providers (IdP)

An Identity Provider is the system that holds the authoritative source of identity for an organization. When you want to verify that Alice is who she claims to be, you ask the IdP.

**Active Directory (AD):**

Microsoft Active Directory is the dominant on-premises identity solution for Windows environments. Released in 1999, it is built on LDAP (Lightweight Directory Access Protocol) and Kerberos. AD stores user accounts, computer accounts, groups, group policies, and organizational units (OUs). When you log into a Windows domain computer, Active Directory authenticates you via Kerberos tickets.

LDAP queries let applications search the directory: who is in the "Engineering" group? What is Alice's email address? AD also enforces Group Policy Objects (GPOs) — configuration policies that apply to users and computers in specific OUs. Active Directory is also the primary attack target in Windows environments. Kerberoasting, Pass-the-Hash, DCSync, Golden Ticket attacks — these all target Active Directory specifically. If an attacker owns AD, they own the entire Windows environment.

**Azure AD / Entra ID:**

Microsoft Azure Active Directory (rebranded as Microsoft Entra ID in 2023) is Microsoft's cloud-based identity provider. It extends on-premises AD to the cloud and serves as the identity backbone for Microsoft 365, Azure, and thousands of third-party SaaS applications. Azure AD Connect synchronizes on-premises AD with Azure AD, allowing a hybrid identity model.

Azure AD supports SAML, OAuth 2.0, and OIDC for federation with third-party applications. Azure AD Premium adds Conditional Access (context-aware access policies), Privileged Identity Management (JIT privilege elevation), and Identity Protection (risk-based authentication using signals from billions of sign-ins to detect anomalies).

**Okta:**

Okta is the leading cloud-native identity provider for enterprises. It positions itself as a neutral identity layer that integrates with essentially everything: on-premises AD, cloud apps, custom applications, APIs. Okta's core value proposition is a single place to manage access to all of your organization's applications. The Okta Integration Network has pre-built connectors for thousands of applications.

The Okta 2022 breach is instructive. Attackers compromised a support agent's computer that had access to Okta's support tool, giving them the ability to view customer Okta tenants. Because Okta is the identity provider for thousands of companies, a breach of Okta itself has massive second-order effects. Third-party risk and supply chain attacks on IdPs are a critical concern — your security is only as good as the security of your IdP vendor.

**Single Sign-On (SSO) and Federation:**

SSO allows a user to authenticate once with the IdP and then access multiple applications without re-authenticating. SSO is both a security benefit (users can have one strong password plus MFA instead of weak passwords in each individual app) and a risk concentration (a compromised SSO session or misconfigured SSO may grant access to all connected applications simultaneously). Federation extends trust across organizational boundaries — SAML and OIDC are the standard federation protocols enabling B2B identity scenarios.

---

## 2. Authentication Deep Dive

### Passwords and Why They Fail

Passwords are a fundamentally broken authentication factor that the industry has been trying to move away from for decades, with limited success. Understanding why passwords fail is essential to understanding why every alternative exists.

**Human psychology and passwords:**

Humans are terrible at generating and remembering random strings. Left to their own devices, users choose passwords based on things that are meaningful to them: names of children, pets, significant dates, favorite sports teams, and simple keyboard patterns. Studies of breached password databases consistently show the same top passwords: `123456`, `password`, `qwerty`, `abc123`, `iloveyou`.

When forced to choose complex passwords (capital letter, number, special character), users predictably transform their simple passwords in predictable ways: `password` becomes `Password1!`. Forced regular password changes result in `Password1`, `Password2`, `Password3` — sequential patterns that offer no real security increase. NIST SP 800-63B (2017 revision) recommended removing mandatory periodic password changes because they demonstrably reduce security by encouraging predictable patterns.

Password reuse is perhaps the most consequential problem. A Google survey in 2019 found that 52% of users reuse the same password across multiple accounts. This means that a breach of any one site exposes credentials that work on potentially dozens of other sites.

**The RockYou breach and the credential landscape:**

In 2009, the social application RockYou was breached, exposing 32 million plaintext passwords. This database became the foundation of password cracking — `rockyou.txt` is the most widely used wordlist in security testing to this day. Today, the Compilation of Many Breaches (COMB) released in 2021 contained 3.2 billion email/password combinations. HaveIBeenPwned had indexed over 14 billion accounts as of 2024. If you use a password that appeared in any major breach, it is on attacker wordlists.

**Credential stuffing:**

Credential stuffing is the automated use of breached username/password combinations to attempt login on other services. It is not brute force — the attacker is using known valid credentials from one breach and trying them on a different service, exploiting password reuse.

The attack is highly automated. Tools like OpenBullet allow attackers to configure a target site and run through millions of credential pairs distributed across proxy networks to evade IP-based rate limiting.

Defense requires multiple layers:
- Breached password detection: Check submitted passwords against the HaveIBeenPwned API's Pwned Passwords endpoint using k-anonymity (send first 5 chars of SHA1 hash, receive all matches — the actual password is never transmitted)
- Rate limiting: Limit login attempts per IP, per account, and globally
- CAPTCHA: Introduce friction after failed attempts to break automation
- Device fingerprinting: Flag logins from devices not previously seen for an account
- MFA: The single most effective defense — stolen credentials alone are not sufficient

**Password spraying:**

Password spraying tries one or a few common passwords against many accounts, avoiding per-account lockouts. Common sprayed passwords include seasonal patterns (`Winter2023!`, `Spring2024!`), company-specific patterns (`CompanyName1!`), and universally common choices (`Welcome1`, `Password1`). Attackers pay attention to what month it is — in September, `September2024!` is worth trying against a large account list.

Defense: MFA eliminates the effectiveness of password spraying. Smart lockout systems that detect distributed spraying — same password tried against many accounts from many IPs in a short window — are more effective than per-account lockouts.

**Online vs offline brute force:**

Online brute force attacks the authentication endpoint directly. This is slow and easily detected. Offline brute force happens when an attacker has obtained the password hash from a database breach and cracks it locally. A single NVIDIA RTX 4090 can attempt over 300 billion MD5 hashes per second. This makes offline attacks on poorly hashed passwords catastrophically fast.

**Rainbow tables and salting:**

Rainbow tables are precomputed lookup tables of hash-to-password mappings. The defense is salting: before hashing, append a unique random value (the salt) to each password. `Hash("password" + "randomsalt123")` produces a completely different output for each user, making rainbow tables useless. The salt is stored alongside the hash in the database — it does not need to be secret.

**Password hashing algorithms:**

```
Algorithm Comparison for Password Hashing:
============================================

Algorithm   | GPU Speed       | Memory-Hard | Recommended | Notes
------------|-----------------|-------------|-------------|---------------------------
MD5         | 300B+ hashes/s  | No          | NEVER       | Cryptographically broken
SHA-1       | 100B+ hashes/s  | No          | NEVER       | Cryptographically broken
SHA-256     | 10B+ hashes/s   | No          | NEVER       | Too fast for passwords
bcrypt      | ~100K hashes/s  | Partial     | Acceptable  | Work factor tunable
scrypt      | ~10K hashes/s   | Yes         | Good        | Memory-hard, resists ASICs
Argon2id    | ~5K hashes/s    | Yes         | RECOMMENDED | PHC winner 2015
PBKDF2      | Varies          | No          | Acceptable  | NIST approved, FIPS compliant
```

```python
# Password hashing - correct implementations
import bcrypt
from argon2 import PasswordHasher

# bcrypt (good)
password = b"user_password_here"
salt = bcrypt.gensalt(rounds=12)  # work factor 12 = ~300ms on modern hardware
hashed = bcrypt.hashpw(password, salt)
bcrypt.checkpw(password, hashed)  # verify

# Argon2id (recommended for new systems)
ph = PasswordHasher(
    time_cost=3,       # iterations
    memory_cost=65536, # 64 MB of RAM required per hash
    parallelism=4,     # threads
    hash_len=32,
    salt_len=16
)
hash_value = ph.hash("user_password_here")
ph.verify(hash_value, "user_password_here")  # verify
```

---

### Multi-Factor Authentication (MFA)

Multi-factor authentication requires presenting evidence from two or more independent categories: something you know (password, PIN), something you have (hardware token, phone), something you are (biometric). MFA is the single most impactful security control for account security. Microsoft's own telemetry shows MFA blocks over 99.9% of automated account takeover attacks.

#### TOTP (Time-Based One-Time Password)

TOTP is the algorithm behind Google Authenticator, Authy, and Microsoft Authenticator. It generates a 6-digit code valid for 30 seconds, derived from a shared secret and the current time.

**How TOTP works technically:**

At setup, the server generates a random secret (typically 160 bits). This secret is shared with the authenticator app, usually via a QR code encoding a URI like: `otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example`

To generate a code:
1. Take the current Unix timestamp, divide by 30 (time step), truncate to get a counter value T
2. Compute HMAC-SHA1(secret, T) where T is encoded as a big-endian 8-byte integer
3. Apply dynamic truncation to extract a 4-byte value from the HMAC output
4. Compute the 6-digit code as (extracted_value mod 1,000,000)

Both client and server compute the same value using the same secret and the same current time. The server accepts codes from a small time window (typically plus or minus one step = up to 90 seconds) to account for clock drift. This is RFC 6238 (TOTP) built on RFC 4226 (HOTP).

**TOTP vulnerability — Real-Time Phishing:**

TOTP has a fundamental weakness: the code works on any device that has the shared secret, and an attacker can relay it within the 30-second window. Evilginx2 and EvilProxy implement this as adversary-in-the-middle (AiTM) phishing:

```
TOTP Real-Time Phishing Attack:
=================================

VICTIM         EVILGINX PROXY          REAL SITE
   |           (evil-login.com)      (example.com)
   |                  |                    |
   |--[Visit phishing page]               |
   |--[Enter username/password]---------->|--[Relay credentials]-->|
   |                  |                   |<--[MFA challenge]------|
   |<--[Show MFA prompt]                  |                        |
   |--[Enter TOTP code]------------------>|--[Relay TOTP code]--->|
   |                  |                   |<--[Session cookie]----|
   |                  |            [STEAL SESSION COOKIE]         |
   |                  |                   |                        |
   |<--[Show error or redirect]           |                        |
   |                  |                   |                        |
   ATTACKER REPLAYS SESSION COOKIE -> Full account access
   MFA was bypassed because codes are not bound to the phishing origin
```

This attack pattern was used in the Microsoft 2022 Lapsus$ attacks and countless phishing campaigns targeting enterprises.

#### FIDO2 / WebAuthn — The Phishing-Resistant MFA

FIDO2 is the authentication standard that is genuinely phishing-resistant at a cryptographic level. The credential is mathematically bound to the origin (the domain name). If authentication is requested from a different domain than where the credential was registered, the browser refuses to use the credential — period.

```
FIDO2/WebAuthn Authentication Flow:
=====================================

USER                    BROWSER              SERVER (example.com)
 |                         |                        |
 |---[Touch fingerprint]-->|                        |
 |                         |--[Auth Request]------->|
 |                         |<--[Challenge + Origin]-|
 |                         |                        |
 |                   [Verify Origin = example.com]  |
 |                   [Sign Challenge with           |
 |                    Private Key in TPM/SE]        |
 |                         |                        |
 |                         |--[Signed Response]---->|
 |                         |                        |
 |                         |   [Verify with         |
 |                         |    Stored Public Key]  |
 |                         |<--[Access Granted]-----|
 |<--[Logged in]-----------|                        |

PHISHING ATTEMPT WITH FIDO2:
==============================
USER                EVIL SITE (evil.com)        example.com
 |                        |                          |
 |--[Visit phishing page] |                          |
 |                  [Relay to example.com]---------->|
 |                        |<--[Challenge: RP ID=example.com]------|
 |                        |                          |
 |           BROWSER CHECKS: Is current page origin  |
 |           (evil.com) valid for RP ID (example.com)?
 |           NO MATCH -> Credential REFUSED          |
 |<--[Authentication FAILS - no credential for evil.com]
 
FIDO2 defeats phishing because credentials are cryptographically domain-bound.
No relay attack is possible — the wrong origin means no credential is used.
```

**FIDO2 registration flow:**

1. User navigates to security settings and chooses to add a security key or passkey
2. Server sends a challenge and the relying party ID (the domain, e.g., `example.com`)
3. Authenticator (hardware key or platform TPM/Secure Enclave) generates a new public/private keypair specifically for this origin
4. Private key is stored in secure hardware — it never leaves the device
5. Authenticator returns the public key and an attestation signed by the hardware root of trust
6. Server stores the public key associated with the user account

**Hardware security keys:** YubiKey (Yubico), Google Titan Key, Feitian keys. Physical USB/NFC/Bluetooth devices storing FIDO2 credentials in tamper-resistant hardware — private keys cannot be extracted even with physical access to the device.

**Platform authenticators:** Windows Hello (TPM chip), Apple Touch ID and Face ID (Secure Enclave), Android fingerprint with StrongBox. These use dedicated cryptographic hardware built into modern devices.

**Passkeys:** FIDO2 credentials synced across devices via iCloud Keychain (Apple) or Google Password Manager. Solves the "lost device" recovery problem while maintaining phishing resistance — the origin binding mechanism is enforced regardless of where the credential is stored.

#### SMS OTP — The Weakest MFA

**SIM Swapping:**

An attacker calls the victim's mobile carrier, social engineers the transfer of the phone number to a new SIM card the attacker controls. All SMS messages — including OTP codes — now go to the attacker's phone. High-profile victims include Jack Dorsey (Twitter CEO, 2019 — taken over via SIM swap enabling SMS-based account access), and countless cryptocurrency holders who lost funds to SIM-swap-enabled wallet drains.

**SS7 Attacks:**

Signaling System 7 (SS7) is the telecom backbone protocol from 1975, designed for trusted carrier networks with no authentication. Nation-states and criminal groups with SS7 access can intercept SMS messages sent to any phone number globally without physical access to the phone or the carrier. Tobias Engel demonstrated SS7 interception at CCC 2014. NIST SP 800-63B restricted SMS OTP as an authentication factor citing these vulnerabilities — it is listed as a "restricted authenticator" requiring additional risk management when used.

**When SMS is the only option:** Notify users of login attempts via SMS but do not use SMS as the sole MFA. Treat SMS OTP as significantly weaker than app-based TOTP or FIDO2. For high-value accounts (executives, administrators, finance personnel), prohibit SMS-only MFA.

#### MFA Fatigue / Push Bombing

Modern MFA push notifications introduced a new attack class. The attacker already has valid credentials and repeatedly triggers MFA push notifications until the victim approves one.

**The Uber 2022 breach:** Attackers obtained a contractor's credentials, then sent approximately 50 MFA push notifications. The victim ignored them. The attacker then messaged the victim on WhatsApp, claiming to be Uber IT security and saying "I see you're having trouble with MFA — can you approve the next one?" The victim approved. The attacker then moved laterally through internal Uber systems, eventually accessing the HackerOne bug bounty platform and viewing sensitive vulnerability reports. The entire breach started with one approved MFA push.

**Defense:**
- Number matching: Push shows a number (e.g., "68"), login screen shows the same number. User must confirm match before approving — defeats blind push bombing
- Additional context: Show IP address, geographic location, and device type in the push notification
- Limit push attempts: After 3 unanswered pushes, require alternative MFA or administrator intervention
- FIDO2 for high-risk accounts: Eliminates push bombing entirely since there is no push

---

### Biometrics

**False Accept Rate (FAR) and False Reject Rate (FRR):**

Biometric systems compare captured samples against stored templates and apply a threshold. FAR is the percentage of imposters incorrectly accepted. FRR is the percentage of legitimate users incorrectly rejected. These metrics have an inherent tradeoff — adjusting the threshold changes both rates in opposite directions. The Equal Error Rate (EER) — the point where FAR equals FRR — is used to compare systems.

**The irreversibility problem:** If your password is compromised, you change it. If your fingerprint template is compromised, you cannot change your fingerprints. The 2015 OPM breach compromised fingerprint records of 5.6 million federal employees — those employees' biometrics are permanently compromised. For this reason, biometrics are best used as a convenience factor to unlock a device containing a real authenticator (like a FIDO2 private key), not as a standalone authentication factor.

**Deepfake threats:** AI-generated faces and voices are an emerging threat to biometric liveness detection. Researchers have demonstrated successful attacks against commercial facial recognition using deepfake videos. Liveness detection must continuously evolve against improving generative AI capabilities.

---

### Certificate-Based Authentication (mTLS)

Mutual TLS (mTLS) requires both the server and client to present certificates, enabling bidirectional authentication. In a normal TLS connection, only the server presents a certificate. In mTLS, the client also presents a certificate signed by a trusted Certificate Authority, and the server verifies it before completing the TLS handshake.

mTLS is used in microservices architectures (Istio and Linkerd implement mTLS between services automatically via sidecar proxies), in Zero Trust deployments (client devices must present a certificate proving they are managed endpoints), and in API authentication where client applications need machine identity.

SSH key-based authentication operates on a similar principle: the server holds public keys in `authorized_keys`, and the client proves possession of the corresponding private key during the handshake without transmitting the private key. SSH certificates (via `ssh-keygen -s`) extend this to include expiry, principals, and CA signing — enabling enterprise-scale SSH access management with automatic key rotation.

---

## 3. OAuth 2.0 & OpenID Connect — Complete Security Analysis

Imagine you have a valet parking service. You give the valet a special valet key that only opens the car door and starts the engine — it does not open the trunk or the glove compartment. You do not give the valet your main key. OAuth 2.0 is the valet key protocol for the web: it allows a third-party application to access specific resources on your behalf, without ever seeing your password for the resource provider.

Before OAuth, third-party apps that needed to access your Gmail would ask for your Gmail username and password and store them — an approach that was both a security disaster and an operational nightmare. OAuth 2.0 solved this by introducing delegated access via tokens.

### OAuth 2.0 Roles

- **Resource Owner**: The user who owns the data (you)
- **Client**: The third-party application requesting access (a calendar app wanting to read your Gmail)
- **Authorization Server**: The server that authenticates the user and issues tokens (Google's auth server)
- **Resource Server**: The API that holds the protected resources (Gmail API)

### Grant Types

```
OAuth 2.0 Authorization Code Flow with PKCE:
=============================================

CLIENT APP                 AUTH SERVER              RESOURCE SERVER
    |                           |                          |
    |--[1. Generate]            |                          |
    |   code_verifier (random)  |                          |
    |   code_challenge=         |                          |
    |   BASE64URL(SHA256(cv))   |                          |
    |                           |                          |
    |--[2. Auth Request]------->|                          |
    |   response_type=code      |                          |
    |   client_id               |                          |
    |   redirect_uri            |                          |
    |   code_challenge          |                          |
    |   state=<random csrf>     |                          |
    |                           |                          |
    |         [User logs in, sees scope screen, approves]  |
    |                           |                          |
    |<--[3. Auth Code]----------|                          |
    |   code=ABC123             |                          |
    |   state=<same random>     |                          |
    |                           |                          |
    | [Verify state matches     |                          |
    |  what was sent in step 2] |                          |
    |                           |                          |
    |--[4. Token Request]------>|                          |
    |   grant_type=auth_code    |                          |
    |   code=ABC123             |                          |
    |   code_verifier (plain)   |                          |
    |   client_secret           |                          |
    |                           |                          |
    |   [Server verifies:       |                          |
    |    SHA256(verifier) ==    |                          |
    |    code_challenge stored] |                          |
    |                           |                          |
    |<--[5. Token Response]-----|                          |
    |   access_token (short)    |                          |
    |   refresh_token (long)    |                          |
    |   expires_in=900          |                          |
    |                           |                          |
    |--[6. API Request]-------->|------------------------->|
    |   Authorization: Bearer <access_token>               |
    |<----------------------------------------------------|
    |   Protected Resource                                 |
```

**Authorization Code + PKCE (recommended for all clients):**

The Authorization Code flow sends the user to the authorization server, which returns a short-lived authorization code. The client exchanges this code server-side for tokens. PKCE adds a cryptographic proof: the client generates a `code_verifier` (random 43-128 char string), computes `code_challenge = BASE64URL(SHA256(code_verifier))`, and includes the challenge in the auth request. When exchanging the code for tokens, the client presents the original `code_verifier`. Without this verifier, a stolen authorization code cannot be exchanged for tokens. PKCE is required by OAuth 2.1 for all flows.

**Client Credentials:** Server-to-server. Client presents `client_id` + `client_secret` directly to the token endpoint. Never use in browser JavaScript or mobile apps — the secret would be exposed.

**Resource Owner Password Credentials:** DEPRECATED and removed from OAuth 2.1. The client collects the user's password directly — this defeats the purpose of OAuth.

**Device Authorization Grant:** For limited-input devices (smart TVs, CLI tools). Device displays a code and URL. User visits the URL on their phone, enters the code, authorizes. Device polls for the token.

### OAuth Security Vulnerabilities

**1. Authorization Code Interception (no PKCE):**

Without PKCE, the authorization code in the redirect URL can be stolen via Referer headers (the redirect URL appears in Referer when the destination page loads external resources), browser history, open redirect vulnerabilities, or malicious apps registered for the same custom URL scheme on mobile. The stolen code can be immediately exchanged for tokens. PKCE eliminates this because the exchange requires the `code_verifier` that never left the legitimate client.

**2. state Parameter CSRF Bypass:**

The `state` parameter must be a cryptographically random value included in the auth request and validated on return. Without state validation, an attacker can: craft an auth URL, trick a victim into visiting it, and when the victim completes the OAuth flow, link the resulting authorization to a session the attacker controls (connecting the victim's account to the attacker's session). This is OAuth CSRF.

**3. Redirect URI Validation Bypass:**

The authorization server must exactly match the `redirect_uri` against pre-registered values. Weak validation:
- Prefix matching: `https://app.com/callback` registered, attacker uses `https://app.com/callback/../evil`
- Substring matching: `https://evil.com?x=https://app.com` bypasses substring checks
- Open redirect at the redirect URI: token forwarded to attacker via the app's own open redirect

**4. Token Leakage via Referer Headers:**

The original Implicit flow returned the access token in the URL fragment (`#access_token=...`). URL fragments appear in browser history and can be read by JavaScript, exposing tokens to XSS. The Authorization Code flow keeps tokens out of URLs entirely.

**5. Mix-Up Attacks:**

When a client interacts with multiple authorization servers, an attacker can trick the client into sending Server-A's authorization code to Server-B or to the attacker. RFC 9207 (Authorization Server Issuer Identification) mitigates this by including an `iss` parameter in the authorization response.

**The Facebook OAuth 2018 breach (50 million accounts):**

A bug in Facebook's "View As" feature (which lets users see their profile as another person would see it) caused the video uploader component to generate access tokens using the wrong permissions — scoped as broadly as the Facebook mobile app. Attackers chained this with the View As feature to harvest 50 million access tokens, each providing full account access through the Graph API. The root cause: access tokens generated with incorrect scope, and no detection of anomalous token generation patterns.

---

### OpenID Connect (OIDC)

OpenID Connect is an identity layer on top of OAuth 2.0. OAuth 2.0 answers "can this app access this resource?" but does not answer "who is this user?" OIDC adds the ID Token: a JWT containing claims about the authenticated user.

Key OIDC tokens:
- **ID Token**: JWT with user identity claims (`sub`, `iss`, `aud`, `exp`, `email`, `name`). Proves who the user is.
- **Access Token**: Used to call the resource server API. May be opaque or a JWT. Proves what the client is authorized to do.
- **Refresh Token**: Long-lived token to obtain new access tokens without re-authentication.

OIDC is the protocol behind "Sign in with Google," "Sign in with Apple," "Sign in with Microsoft." The `sub` claim is the stable identifier — do not use `email` as a user identifier because emails can be transferred between accounts.

Key OIDC security concerns: validate `nonce` to prevent replay attacks (nonce is a random value included in the auth request and embedded in the ID Token — verify they match), validate `iss` and `aud`, and use the ID Token only for authentication (do not use it to authorize API access — that is the access token's job).

---

## 4. JWT Security Deep Dive

A JSON Web Token (JWT, pronounced "jot") is a tamper-evident signed container. Three base64url-encoded JSON objects separated by dots: `Header.Payload.Signature`. Anyone can read the header and payload (they are not encrypted, just encoded). Only the issuer can produce a valid signature, and any tampering with the content invalidates the signature.

### JWT Structure

```
JWT Structure:
==============

eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9
        ↑ Header (base64url)
        {"alg": "RS256", "typ": "JWT"}

.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIiwicm9sZSI6InVzZXIiLCJleHAiOjE3MTYyMzkwMjIsImlzcyI6Imh0dHBzOi8vYXV0aC5leGFtcGxlLmNvbSIsImF1ZCI6Imh0dHBzOi8vYXBpLmV4YW1wbGUuY29tIn0
        ↑ Payload (base64url)
        {
          "sub": "1234567890",
          "name": "Alice",
          "role": "user",
          "exp": 1716239022,
          "iss": "https://auth.example.com",
          "aud": "https://api.example.com"
        }

.SIGNATURE
        ↑ RSASSA-PKCS1-v1_5(SHA256, private_key,
          base64url(header) + "." + base64url(payload))

JWT is NOT encrypted by default — it is only signed.
Anyone can decode and read the payload.
Use JWE (JSON Web Encryption) if payload must be confidential.
```

### JWT Attacks with CVEs

**1. Algorithm None Attack (CVE-2015-9235):**

The `alg: "none"` attack exploits libraries that trust the algorithm declared in the JWT header. The attacker modifies the header to set `"alg": "none"`, removes the signature, and the vulnerable library skips signature verification (there is nothing to verify for algorithm "none").

This vulnerability affected auth0/node-jsonwebtoken before 4.2.2, python-jose, pyjwt, and numerous other libraries. It allowed complete authentication bypass — any attacker could forge a JWT as any user.

```
Algorithm None Attack:
======================

ORIGINAL JWT:
Header: {"alg": "RS256", "typ": "JWT"}
Payload: {"sub": "user123", "role": "user"}
Signature: [valid RSA signature]

ATTACKED JWT:
Header: {"alg": "none", "typ": "JWT"}  ← Changed!
Payload: {"sub": "admin", "role": "admin"}  ← Forged!
Signature: [empty or removed]

Vulnerable library: sees alg=none, skips verification, accepts!
```

Fix: never accept `alg` from the token header. Enforce the expected algorithm server-side via a whitelist.

**2. RS256 to HS256 Algorithm Confusion Attack:**

This attack exploits the difference between asymmetric RS256 (sign with private key, verify with public key) and symmetric HS256 (sign and verify with the same shared secret).

Attack steps:
1. Attacker knows the server uses RS256 and obtains the server's public key (from JWKS endpoint or SSL certificate)
2. Attacker takes a valid JWT, changes header `alg` to `"HS256"`, forges payload (e.g., elevates role to admin)
3. Attacker signs the modified JWT using HMAC-SHA256 with the server's **public key** as the HMAC secret
4. Server receives JWT, reads `alg: HS256` from header (if library trusts header alg), calls `verify(token, key)` where `key` is its stored public key
5. HMAC verification passes — because the attacker used that same public key as the signing secret

The public key is... public. Any attacker can use it. Fix: enforce the expected algorithm server-side, never use the `alg` value from the header.

**3. Weak HMAC Secrets:**

HS256 with a weak secret is offline-crackable using the JWT signature:

```bash
# Extract JWT from application traffic or storage
# Crack with hashcat - mode 16500 is JWT
hashcat -a 0 -m 16500 target.jwt /usr/share/wordlists/rockyou.txt

# Also try company name, domain name, "secret", "password"
echo -n "secret" | hashcat -a 3 -m 16500 target.jwt

# Common weak secrets found in production:
# "secret", "password", "jwt_secret", "mysecret",
# application name, domain name, default framework values
```

For HS256, the secret must be at least 256 bits (32 bytes) of cryptographically random data. Better: use RS256 or ES256 (asymmetric), where there is no shared secret to crack.

**4. JWT Claims Validation Failures:**

A validly-signed JWT can still be misused if claims are not validated:

```
Claims Validation Requirements:
================================

Claim  | What to check               | Attack if skipped
-------|-----------------------------|-----------------------------------------
exp    | Must be in the future       | Expired tokens work forever
nbf    | Must be in the past         | Future-dated tokens accepted now
iss    | Must match expected issuer  | Tokens from other services accepted
aud    | Must match this service's   | Tokens meant for Service A used on B
       | identifier                  |
sub    | Must map to active account  | Tokens for deleted accounts still work
jti    | Track to prevent replay     | Same token used multiple times
```

**5. Kid Header Injection:**

The `kid` (Key ID) header tells the server which key to use for verification. If the server uses `kid` in a database query or file path without sanitization:

```
SQL Injection via kid:
=======================

Normal kid:     {"alg": "HS256", "kid": "key-2024-01"}
SQL query:      SELECT key FROM signing_keys WHERE id = 'key-2024-01'

Injected kid:   {"alg": "HS256", "kid": "x' UNION SELECT 'attacker-secret'--"}
SQL query:      SELECT key FROM signing_keys WHERE id = 'x' UNION SELECT 'attacker-secret'--'
Result:         Returns 'attacker-secret' as the signing key

Attacker signs JWT with 'attacker-secret' as HMAC key -> verification passes!

Path Traversal via kid:
========================

Injected kid:   {"alg": "HS256", "kid": "../../dev/null"}
File read:      read_key("../../dev/null") -> empty file
HMAC secret:    empty string ""
Attacker signs with empty string -> verification passes!
```

Fix: validate `kid` against a strict allowlist of known key IDs, use UUIDs as key IDs (not user-controlled), never use `kid` in SQL queries or file system operations without parameterization.

```python
import jwt
from jwt.exceptions import InvalidTokenError

def verify_jwt(token: str, public_key) -> dict:
    """Secure JWT verification with all recommended checks."""
    try:
        # CRITICAL: specify algorithms explicitly - NEVER let header decide
        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],          # whitelist only - never accept "none" or "HS256" here
            options={
                "verify_exp": True,        # enforce expiry
                "verify_iss": True,        # enforce issuer
                "verify_aud": True,        # enforce audience
                "verify_nbf": True,        # enforce not-before
                "require": ["exp", "iss", "aud", "sub"],  # require these claims
            },
            issuer="https://auth.myapp.com",
            audience="https://api.myapp.com"
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise AuthenticationError("Token has expired")
    except jwt.InvalidIssuerError:
        raise AuthenticationError("Token from unknown issuer")
    except jwt.InvalidAudienceError:
        raise AuthenticationError("Token not intended for this service")
    except InvalidTokenError as e:
        raise AuthenticationError(f"Invalid token: {e}")
```

### JWT Best Practices

- Use RS256 or ES256 (ECDSA with P-256) for distributed systems — the signing key never needs to be shared with services that only verify
- Short expiry: 15-minute access tokens with longer-lived refresh tokens
- Refresh token rotation: each use of a refresh token issues a new one and invalidates the old — detection of stolen refresh tokens
- Storage: httpOnly, Secure, SameSite=Strict cookies — never localStorage (XSS can steal it)
- Validate all claims: `exp`, `iss`, `aud`, `nbf`, `sub`
- Include `jti` (JWT ID) for critical token types to enable token revocation blocklists
- For sensitive operations (password change, payment), require fresh authentication even with valid token

---

## 5. SAML Security

Security Assertion Markup Language (SAML) is the enterprise SSO protocol built on XML, predating OAuth/OIDC. A SAML assertion is a signed XML document from the Identity Provider saying: "I have authenticated this user. Here are their attributes. Trust this." The Service Provider trusts this because it is signed with the IdP's private key, and the SP has the corresponding public key pre-registered to verify signatures.

### SAML Concepts

- **Identity Provider (IdP)**: Authenticates users and issues SAML Assertions (AD FS, Okta, Azure AD, PingFederate)
- **Service Provider (SP)**: Trusts assertions and grants access (Salesforce, AWS Console, Jira)
- **SAML Assertion**: XML document with authentication, attribute, and authorization statements, signed by IdP

```
SP-Initiated SAML SSO Flow:
============================

USER          SERVICE PROVIDER (SP)        IDENTITY PROVIDER (IdP)
 |                   |                              |
 |--[1. Access]----->|                              |
 |   /app/dashboard  |                              |
 |                   |                              |
 |  [SP generates AuthnRequest, redirects to IdP]   |
 |<--[2. HTTP 302 Redirect to IdP]---|              |
 |                   |               |              |
 |--[3. GET IdP with AuthnRequest]-->|              |
 |                                   |              |
 |     [IdP shows login page, user authenticates]   |
 |<--[4. Login form]-----------------|              |
 |--[5. POST credentials]----------->|              |
 |                                   |              |
 |  [IdP validates, issues signed SAML Assertion]   |
 |<--[6. HTML form with Assertion]----|             |
 |   (auto-POST via JavaScript)       |             |
 |                   |               |              |
 |--[7. POST Assertion]->|           |              |
 |                   |               |              |
 |     [SP validates IdP signature, extracts attrs] |
 |<--[8. Access Granted, session created]--|        |
```

### SAML Vulnerabilities

**1. XML Signature Wrapping (XSW) Attacks:**

XML digital signatures sign a specific element identified by its ID attribute — they do not protect the structure of the surrounding document. An attacker wraps a malicious assertion around the legitimate signed one. Signature verification succeeds (the signed element is still present and valid), but the SAML parser reads the assertion from a different position in the XML tree — the attacker's malicious one.

CVE-2017-11427 (OneLogin SAML library), CVE-2017-11428 (OmniAuth-SAML), CVE-2017-11430 (Clever), CVE-2018-0489 (Shibboleth) — all exploitable XSW vulnerabilities in widely-used SAML libraries. These vulnerabilities allowed complete authentication bypass, enabling any user to authenticate as any other user including administrators.

```xml
<!-- XSW Attack Structure (simplified) -->
<samlp:Response>
  <!-- Evil assertion - read by vulnerable parser -->
  <Assertion ID="evil">
    <Subject>
      <NameID>admin@target.com</NameID>  <!-- Admin we want to impersonate -->
    </Subject>
    <!-- No signature needed here - parser reads this one -->
  </Assertion>

  <!-- Legitimate signed assertion - passes signature check -->
  <Assertion ID="legit">
    <Subject>
      <NameID>alice@target.com</NameID>  <!-- Our real identity -->
    </Subject>
    <Signature>
      <!-- Signs the "legit" element - still valid! -->
    </Signature>
  </Assertion>
</samlp:Response>
```

Defense: Use SAML libraries that validate the signature covers the assertion actually being processed (not just some assertion in the document). Validate that the element being read is the same element that was signed. Libraries like python3-saml and ruby-saml have been patched; always keep SAML libraries updated.

**2. Comment Injection:**

XML comments (`<!-- -->`) are stripped by XML parsers but may survive through string processing layers in some implementations:

```xml
<!-- Comment injection in NameID -->
<NameID>alice<!---->.admin@target.com</NameID>
<!-- XML parser strips comment: "alice.admin@target.com" -->
<!-- But some tokenizers might interpret differently -->

<!-- Or targeting normalization differences: -->
<NameID>alice@target.com<!----></NameID>
<!-- In some vulnerable parsers: "alice@target.com" vs "alice@target.com " -->
```

CVE-2019-3935 (Crestron), CVE-2021-41770 (ForgeRock AM). The attack exploits differences between how the security validation layer and the application layer parse the same XML, creating username confusion vulnerabilities.

**3. Golden SAML Attack:**

If an attacker compromises the IdP's private signing key (e.g., by compromising an AD FS server and extracting the token signing certificate), they can forge SAML assertions for any user without going through the normal authentication process — bypassing passwords, MFA, and all access controls.

**SolarWinds attackers (2020) used Golden SAML extensively:**

After using the Solorigate backdoor (installed via compromised SolarWinds Orion update) to establish persistence on victim networks, attackers escalated to AD FS servers. They extracted AD FS token signing certificates using DCSYNC-like techniques against the AD FS configuration database or using the ADFS service account's permissions. With the signing certificate's private key, they forged SAML assertions claiming Global Administrator roles in the victims' Microsoft 365 tenants — completely bypassing MFA, Conditional Access, and any other cloud-layer control, because Microsoft 365 unconditionally trusted assertions from the on-premises AD FS server.

Detection: Monitor for assertions signed outside business hours, assertions for users with no corresponding on-premises authentication event, anomalous sign-ins to Microsoft 365 from IP addresses outside normal ranges even when the assertion appears valid.

Prevention:
- Protect AD FS signing keys in Hardware Security Modules (HSMs) — keys generated and stored in HSM cannot be exported
- Rotate signing certificates regularly (annually minimum)
- Treat AD FS servers as Tier 0 (same as Domain Controllers) — maximum hardening, EDR, privileged access only
- Consider eliminating on-premises federation entirely (move to Azure AD direct authentication) to remove the AD FS attack surface
- Deploy Microsoft Sentinel with AD FS analytics rules for anomalous assertion detection

---

## 6. Privileged Access Management (PAM)

Privileged accounts are the crown jewels of any environment. A domain administrator in Active Directory controls the entire Windows environment. A root account on Linux has unlimited power. A cloud administrator can delete every resource and exfiltrate all data. These accounts are the endgame objective of most intrusions.

### Why Privileged Accounts Are the Biggest Risk

The 2024 Snowflake breach is the defining incident. Attackers used credentials harvested by InfoStealer malware (which captures browser-saved passwords and session cookies from compromised endpoints) to access Snowflake accounts belonging to 165 companies: Ticketmaster (560 million records), Advance Auto Parts (79 million records), Santander Bank, and others. Root cause: service accounts and user accounts with access to sensitive Snowflake environments had no MFA enabled. Credentials alone were sufficient.

In the 2021 Colonial Pipeline ransomware attack, attackers used a compromised VPN password for an account that was no longer in active use but never deprovisioned. That single credential led to the shutdown of a major U.S. fuel pipeline for days, fuel shortages across the East Coast, and a $4.4 million ransom payment.

```
Privileged Account Attack Progression (Typical APT):
=====================================================

[Initial Access]          [Privilege Escalation]     [Objective]
     |                            |                        |
 Phishing email              Local admin               Domain Admin
 Credential stuffing    -->  (Mimikatz, CVE) -->      (DCSync, PtH)  --> Data exfil
 VPN credentials             Service accounts          Cloud admin        Ransomware
 Supply chain                Kerberoasting             Database admin     Destruction
```

### PAM Solutions

**CyberArk:** Enterprise PAM leader. Digital Vault stores privileged credentials in a hardened appliance with strict access controls. Privileged Session Manager records and proxies all privileged sessions. Central Policy Manager enforces password policies and rotation. CyberArk Endpoint Privilege Manager extends PoLP to workstations.

**HashiCorp Vault:** Open-source secrets management. Static secrets, dynamic secrets (auto-generated and auto-expiring), PKI as a service, encryption as a service. The dynamic secrets capability is transformative — instead of a permanent database password, services receive a unique credential that expires in an hour and is never used again.

**BeyondTrust:** PAM plus privileged remote access — a secure vendor access solution that tunnels through the PAM system, recording all activity and enforcing access controls even for third-party vendors.

**Delinea (formerly Thycotic/CyberArk competitor):** Mid-market PAM with Secret Server (credential vaulting) and Privilege Manager (endpoint privilege management).

### Just-in-Time (JIT) Access

```
JIT Privileged Access Flow:
============================

ENGINEER                 JIT SYSTEM              APPROVER / POLICY
    |                         |                          |
    |--[Request access]------>|                          |
    |   Resource: prod-db     |                          |
    |   Permission: read      |                          |
    |   Duration: 2 hours     |                          |
    |   Reason: JIRA-4521     |                          |
    |                         |                          |
    |                    [Low risk: auto-approve]        |
    |           OR       [High risk: notify approver]--->|
    |                         |                    [Approve/Deny]
    |                         |                          |
    |                    [Grant access in IAM]           |
    |<--[Access granted]------|                          |
    |   Credential/Role valid for 2h                     |
    |                         |                          |
    |   [Work session - all queries logged]              |
    |                         |                          |
    |                    [2 hours elapsed]               |
    |                    [Auto-revoke IAM binding]       |
    |<--[Access expired]------|                          |
    |                         |                          |
    |                    [Audit log: who, what,          |
    |                     when, why, all actions]        |
```

**Azure Privileged Identity Management (PIM):** JIT for Azure roles. Users are "eligible" for roles but not permanently assigned. Activation requires MFA and justification, lasts up to a configured maximum time, and generates full audit logs. Azure PIM also supports access reviews where users must periodically re-justify their role eligibility.

**AWS IAM:** Role assumption with session duration limits. Engineers assume a high-privilege role via `sts:AssumeRole`, session tokens expire in 1-12 hours, and the assumption can be conditioned on MFA. Combined with AWS IAM Identity Center (formerly SSO), this provides a complete JIT access workflow for AWS.

### Secrets Management

```bash
# BAD: hardcoded in code (committed to git, appears in logs)
DB_PASSWORD = "SuperSecret123!"
API_KEY = "sk-prod-abcd1234efgh5678"

# BAD: environment variable in plaintext config file
export DB_PASSWORD="SuperSecret123!"

# GOOD: fetch from Vault at runtime
DB_PASSWORD=$(vault kv get -field=password secret/database/prod)

# BETTER: dynamic secrets that auto-expire after use
# Vault generates unique credentials per service instance:
vault read database/creds/my-role
# username: v-token-my-role-xyz123-1234567890
# password: A1b2C3d4E5f6G7h8
# lease_duration: 1h
# (expires and is revoked automatically)

# BEST for cloud: use cloud IAM roles - no credentials at all
# AWS Lambda with execution role -> access S3 via role, no key needed
# GCP Cloud Run with service account -> access BigQuery via identity, no key needed
# Azure App Service with managed identity -> access Key Vault via identity
```

**Secret scanning tools:** Trufflehog (detects secrets in git history, files, S3 buckets), Gitleaks (pre-commit hook and CI/CD integration), GitHub Advanced Security secret scanning (built into GitHub, finds 200+ secret types), Detect-secrets (Yelp, line-by-line scanning). Configure as git pre-commit hooks AND in CI/CD pipelines — both layers are needed because developers bypass pre-commit hooks.

---

## 7. IAM Attacks & Defense

### Kerberoasting

Kerberos is Active Directory's authentication protocol. Service Principal Names (SPNs) identify services in AD (e.g., `MSSQLSvc/dbserver.domain.com:1433`). Any domain-authenticated user can request a Kerberos Service Ticket (TGS) for any SPN. The ticket is encrypted with the service account's NTLM password hash. An attacker extracts the ticket and cracks it offline.

```
Kerberoasting Attack Flow:
===========================

ATTACKER (domain user)     DC (KDC)           Service Account
        |                     |                      |
        |--[1. AS-REQ]------->|                      |
        |<--[TGT, enc w/      |                      |
        |   user hash]--------|                      |
        |                     |                      |
        |--[2. TGS-REQ]------>|                      |
        |   SPN: MSSQLSvc/... |                      |
        |   (any SPN works)   |                      |
        |                     |                      |
        |<--[Service Ticket]--|                      |
        |   encrypted with    |                      |
        |   service account   |                      |
        |   NTLM hash!        |                      |
        |                     |                      |
        | [3. Extract and crack offline - no network traffic]
        |   hashcat -m 13100 ticket.hash rockyou.txt |
        |   RTX 4090: ~800K hashes/sec for RC4 TGS   |
        |                     |                      |
        | [4. Weak password recovered in minutes/hours]
        |                     |                      |
        |--[5. Authenticate as service account]----->|
        |   PTH, network access, lateral movement    |
```

```bash
# Discovery and extraction using Impacket (cross-platform Python):
python3 GetUserSPNs.py -dc-ip 192.168.1.100 DOMAIN/lowprivuser:password \
    -request -outputfile kerberoast_hashes.txt

# Offline cracking:
hashcat -m 13100 kerberoast_hashes.txt /usr/share/wordlists/rockyou.txt \
    --rules-file /usr/share/hashcat/rules/best64.rule

# Detection: look for Event ID 4769 with etype 0x17 (RC4) - AES requests are normal
# Multiple 4769 events from one account in short window = Kerberoasting signature

# Defense - create gMSA (Group Managed Service Account):
# New-ADServiceAccount -Name "svc-sqlprod" -DNSHostName "sqlprod.domain.com"
# AD manages password automatically: 240-bit random, rotated every 30 days
# Password is never known to humans -> cannot be Kerberoasted
```

**Kerberoasting detection via SIEM:**

```
Sigma Rule (conceptual) for Kerberoasting Detection:
======================================================

title: Kerberoasting Activity
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'  # RC4-HMAC (suspicious in modern AD)
    timeframe: 5m
    condition: selection | count(ServiceName) by SubjectUserName > 5
    
# Alert: single user requesting RC4 tickets for 5+ services in 5 minutes
# False positive rate: very low - legitimate apps request AES, not RC4
# Tune threshold based on environment baseline
```

### Credential Stuffing Defense Architecture

```
Layered Credential Stuffing Defense:
=====================================

[Incoming Login Request]
          |
          v
[Layer 1: WAF / CDN]
  - IP reputation (Tor exit nodes, known bad ASNs)
  - Rate limiting per IP: 10 attempts/minute
  - Geographic anomaly flagging
  - Bot signature detection (HTTP headers, TLS fingerprint)
          |
          v
[Layer 2: Application Logic]
  - Account-level rate limiting: 5 attempts/account/hour
  - Progressive CAPTCHA: show after 2 failures, harder after 5
  - Device fingerprinting: canvas, WebGL, fonts fingerprint
  - New device flag: trigger step-up auth
          |
          v
[Layer 3: Authentication Logic]
  - Breached password check: HaveIBeenPwned API (k-anonymity)
  - Risk scoring: new IP + new device + high velocity = HIGH RISK
  - MFA step-up for high-risk logins
  - Impossible travel detection: same account, SF and Tokyo in 2h
          |
          v
[Layer 4: Monitoring & Response]
  - Alert: global login failure rate spike (stuffing campaign starting)
  - Alert: single account >N failures (targeted attack)
  - Alert: same password tried across N accounts (spraying)
  - Automated response: temporary rate limit, account lock, notify user
```

---

## Expert Discussion: Alex & Jordan

**Alex:** Jordan, I've been researching passkeys and FIDO2 for a few weeks and I'm genuinely convinced this is the future. But our product manager keeps saying our users will never adopt it. Are they wrong?

**Jordan:** The PM is raising a legitimate concern but framing it incorrectly. Passkeys are not something users adopt — they are something users experience. When a user registers for an app with passkey support, they tap their fingerprint once during registration and that is it. Every subsequent login is a fingerprint or face scan. That experience is faster and simpler than typing a password, and it eliminates the "forgot my password" flow entirely. The adoption question is really a question of whether you make passkeys the default path or bury them in settings. Make it the default, and adoption follows the path of least resistance.

**Alex:** That's an interesting reframe. But what about account recovery when someone loses their device? That seems like the genuine hard problem.

**Jordan:** Absolutely — recovery is where most passkey implementations get into trouble, and it is a solvable problem but requires deliberate design. The Apple and Google approach is to sync passkeys through iCloud Keychain or Google Password Manager — if you lose your iPhone, your passkeys restore on your new iPhone when you restore from iCloud. For the "I switched from iPhone to Android" scenario, you need a recovery code or an email-based recovery path. The security tradeoff is that recovery paths are by nature weakened versions of the primary authentication — the trick is designing recovery so it requires factors that an attacker is unlikely to have simultaneously. Enrolling a second passkey on a second trusted device during initial setup is the best practice many organizations overlook.

**Alex:** Let's talk about something more immediate — we enabled Duo push notifications company-wide last year, and then I read about the Uber breach and started worrying we built false confidence. How real is the MFA fatigue problem?

**Jordan:** It is extremely real, and the Uber breach is important precisely because the attacker used no special technical capability — they just had valid credentials and a phone. The push bombing model has a fundamental vulnerability: the user experience of a push notification is "approve or deny," and users learn to treat this as a binary interruption to make go away. At 2am with 47 pushes arriving, the cognitive load of "why am I getting these" is overwhelmed by "how do I make this stop." The Uber case added the social engineering layer where the attacker messaged the victim claiming to be IT — but even without that, push bombing alone has a meaningful success rate.

**Alex:** So what do we do about it right now? We're running an older Duo configuration.

**Jordan:** Three actions in order of urgency and effort. First, in your Duo admin console, enable the "Fraud report" option so users can report suspicious pushes — this creates an audit trail and alerts your security team. Second, if your Duo version supports it, enable "Risk-Based Authentication" which can automatically require a more secure factor when it detects unusual patterns like high velocity of push requests. Third, the real fix is enabling number matching — where the push displays a number that must match the number shown on the login screen. That change alone defeats push bombing because the attacker does not know which number to tell the victim to confirm. If your Duo version does not support number matching, that is a compelling business case for upgrading.

**Alex:** Let me ask about Zero Trust, because I genuinely cannot tell if it is a real thing or a marketing term that vendors slapped on existing products. What does real Zero Trust implementation look like for a 200-person company?

**Jordan:** Both things are true simultaneously — it is a real architecture principle AND vendors absolutely use it as a marketing term on products that do not actually implement it. Real Zero Trust for 200 people is not about buying a specific product. It is about a set of properties: does every access request require authenticated identity regardless of network location? Is device health verified before granting access? Is access scoped to what is needed rather than what is available? For a 200-person company, the practical implementation starts with enforcing MFA on every application through your IdP, deploying an identity-aware access proxy (Cloudflare Access is affordable and excellent for this scale), and requiring device compliance checks before access is granted. That is genuine Zero Trust behavior for maybe $15 per user per month.

**Alex:** Our developers have direct production database access via VPN and they push back hard every time I raise tightening this up. How do you make the case for changing it?

**Jordan:** The frame that works is not "I am restricting your access" — it is "I am giving you better access with an audit trail that protects you personally." When an incident happens and investigators are asking who queried the database at 3am, the developer with unlogged direct VPN access is in a worse position than the developer whose access was mediated through a query proxy with full logs. The audit trail protects the innocent as much as it catches the guilty. The practical change is replacing the VPN database connection with a bastion query tool (DBeaver or TablePlus connecting through an authenticated tunnel, all queries logged) — the workflow is nearly identical but every query is now attributed and auditable. Frame it as "you get accountability that protects you in investigations."

**Alex:** Good framing. I want to dig into JWT specifically because we have a recurring debate: should we use JWT or opaque tokens for our API? Half the team says JWT, half says opaque. What breaks the tie?

**Jordan:** The tie-breaker is your operational requirement for revocation and your system topology. JWT is self-contained — the API validates the token without calling back to the auth server, which is a real performance and availability benefit in distributed systems with many services all verifying tokens. The cost is that JWTs cannot be revoked before expiry without a blocklist, which partially defeats the purpose. Opaque tokens require the API to introspect them (call the auth server) on each request, adding latency but enabling instant revocation. My recommendation: short-lived JWTs (15 minutes) with refresh token rotation for the typical case. The 15-minute window limits the damage from a stolen access token. For high-security operations — admin actions, financial transactions — require fresh authentication regardless of token age.

**Alex:** People keep telling me 15 minutes means users get logged out constantly. How do I correct that misconception?

**Jordan:** By explaining the architecture — the access token and the session are different things. A 15-minute access token means the client library silently refreshes every 15 minutes using the refresh token. The user never sees this — no re-authentication, no login prompt. The user only gets "logged out" when the refresh token expires (typically 7-30 days depending on your policy) or is explicitly revoked (logout, security event). When an access token is stolen — from a log file, a bug report, a debug output — it is only usable for up to 15 minutes. That is a massive reduction in the window of usefulness for an attacker compared to a 24-hour or 30-day access token that some teams default to.

**Alex:** Let me push on something uncomfortable. I hear "least privilege" constantly but in practice every time I push to reduce someone's permissions they say they need it. And I usually back down because I cannot prove they do not need it. How do you actually win this fight?

**Jordan:** You win it by changing what you are asking for. Instead of saying "I want to remove your access to X," say "I want to move your access to X from permanent to on-demand." JIT access with a Slack bot or portal that approves requests in under five minutes is not materially different from standing access for someone who only uses that access a few times per month. The friction argument collapses when the approval takes less time than finding the right person to call in an emergency. The secondary win is that every JIT access event is logged with a business reason — when the regulator asks "who had access to production data and why," you have a complete, defensible answer. Standing privilege gives you no answer.

**Alex:** What about the argument that we need experienced engineers to have immediate production access during incidents?

**Jordan:** Define "immediate." In a real incident, the five minutes to activate JIT access is not your bottleneck — figuring out what is wrong, gathering data, and coordinating the response takes longer than that. What you actually need is a well-defined incident response process where the right people have pre-approved access to activate quickly. Azure PIM and AWS IAM Identity Center both support this — you can be configured as "eligible" for a high-privilege role and activate it in under two minutes with a single click. That is not materially slower than standing access, and it means that outside of incidents, those elevated privileges simply do not exist as an attack target. The security properties are dramatically better.

**Alex:** I learned about Kerberoasting recently and checked — we have service accounts with passwords set in 2017. On a scale of one to ten, how worried should I be?

**Jordan:** Nine. A service account with an SPN and a password from 2017 means any domain user can request a Kerberos ticket for that service account, take it home, and run hashcat against it offline. If the password is dictionary-based or follows a pattern common in 2017 (like `ServiceName2017!`), it is likely crackable in under an hour on a single gaming GPU. The attack generates minimal logs — just a few Kerberos service ticket requests that blend in with normal traffic. You would likely not know you had been Kerberoasted until the attacker used the credentials to do something. The immediate action is to audit your SPNs — run GetUserSPNs.py against your own domain right now, as a read-only operation — and then rotate every service account password to a long random string or migrate to Group Managed Service Accounts.

**Alex:** And gMSA — is that actually usable in practice or is it a pain to configure?

**Jordan:** It is much more usable than its reputation suggests. For Windows services that run on domain-joined servers, migrating to gMSA is straightforward — you create the account in AD, grant the target servers permission to retrieve the password, configure the service to run as the gMSA, and you are done. The gMSA password is automatically managed by AD: 240-bit random, rotated every 30 days, and the password is never known to any human or stored in any config file. The service retrieves it from AD when it starts. The limitation is that not every application supports gMSA — some legacy apps insist on a static password credential. For those, use a random 50-character password stored in your PAM vault with automated rotation. The combination covers the vast majority of service account scenarios.

**Alex:** Last question: what is your honest take on the tension between security and developer experience? I feel like security teams are often at war with engineering teams.

**Jordan:** The war is real but it is not inevitable — it is a symptom of security teams designing controls without involving the people who will live with them. Security controls designed in isolation tend to be either ineffective (because engineers route around them) or overly restrictive (because engineers have to fight through them to do their jobs). The teams that get this right treat developer experience as a first-class requirement for every security control. "Is the secure path also the easy path?" is the right test. FIDO2/passkeys are more convenient than passwords — that is a win for both sides. A Slack-based JIT access bot that takes 30 seconds to use is not a meaningful burden. A SAST tool integrated into the IDE that shows issues as you type is less friction than discovering them in a code review gate. The security-versus-dev-experience tension mostly exists because security teams design for security in isolation. Design for both simultaneously and you eliminate most of the conflict.

---

## Top 10 IAM Security Interview Questions

### Question 1: Explain how a JWT algorithm confusion attack works and how to prevent it.

A JWT algorithm confusion attack exploits the fact that the algorithm used to verify a JWT is declared in the token's own header, rather than being enforced by the consuming application. This creates a fundamental trust problem: the entity whose claims we are trying to verify is also telling us how to verify those claims.

The most dangerous variant targets the distinction between RS256 (RSA with SHA-256, asymmetric) and HS256 (HMAC with SHA-256, symmetric). In RS256, the server signs with a private key and verifies with the corresponding public key. The public key is typically published at a JWKS endpoint. An attacker exploits this by: obtaining a valid JWT, downloading the server's public key (it is public by definition), modifying the JWT header to change `"alg": "RS256"` to `"alg": "HS256"`, forging the payload to escalate privileges (e.g., changing role from "user" to "admin"), then signing the modified JWT using HMAC-SHA256 with the server's public key as the HMAC secret. A vulnerable server receives the token, reads `alg: HS256` from the header, calls its HMAC verification function using its key variable — which happens to be the public key — and the check passes because the attacker used that exact same key.

The secondary variant is the Algorithm None attack (CVE-2015-9235 affecting node-jsonwebtoken before 4.2.2, python-jose, and others). The attacker sets `"alg": "none"` in the header and removes the signature entirely. Vulnerable libraries skip verification for the "none" algorithm and accept the unsigned, forged token as valid. This was discovered in 2015 and enabled complete authentication bypass in multiple major JWT libraries.

Prevention requires three controls applied together: enforce the expected algorithm on the server side — the allowed algorithm is server-side configuration, never a client-provided value; ensure key material for asymmetric and symmetric operations is strictly separated so the same key is never used in both contexts; use a well-maintained JWT library called with explicit algorithm specification. In PyJWT: `jwt.decode(token, key, algorithms=["RS256"])` — the algorithm is specified by the server, not read from the token. In practice, always whitelist a single algorithm appropriate for your use case, never accept "any" or dynamically determine from the token header. For distributed systems, use RS256 or ES256 because the signing key does not need to be shared with services that only verify tokens.

---

### Question 2: A user's account was taken over despite having MFA enabled. What attack vectors would you investigate?

MFA bypass is a category of attacks, not a single technique. Investigating an account takeover despite active MFA requires methodically ruling out each vector.

The first and most common modern attack is adversary-in-the-middle (AiTM) real-time phishing via tools like Evilginx2 or EvilProxy. These deploy a reverse proxy between the victim and the legitimate site. The victim enters credentials and TOTP code into the fake site; the proxy relays them to the real site within the 30-second TOTP window and captures the authenticated session cookie. The attacker replays the session cookie, bypassing the need for credentials or MFA entirely. Indicators: the authentication logs will show successful login from an unfamiliar IP, likely followed immediately by session activity from a different IP (the attacker's actual location) — this two-IP pattern is characteristic of AiTM. The user may also report visiting a slightly different URL than expected.

The second vector is MFA fatigue or push bombing: the attacker has valid credentials and floods the user with push approval requests until one is accepted, sometimes combined with social engineering (calling the victim claiming to be IT support). Look for a spike in MFA push requests in the logs immediately before the successful authentication.

Third: SIM swapping or SS7 interception against SMS-based OTP. Check carrier records for recent SIM changes or port-out activity. If SS7 is suspected (nation-state or sophisticated criminal actor), this is a carrier-level investigation.

Fourth: TOTP seed compromise. If the attacker obtained the shared secret — via malware, breach of the enrollment QR code storage, or shoulder surfing during setup — they generate valid codes independently. Evidence would be valid TOTP codes presented from an IP/device with no prior association.

Fifth: account recovery exploitation. MFA can often be reset via email or security questions. If the victim's email account was already compromised, the MFA reset becomes trivial.

Sixth: session fixation or cookie theft. If a long-lived session cookie was stolen via XSS, malware (InfoStealer), or network interception, the attacker replays it without re-authenticating. Look for the session being used from multiple geographic locations simultaneously.

In practice: start with the authentication logs, identify the originating IP of the successful authentication, compare it to the user's historical login patterns, and look for the two-IP AiTM pattern. This narrows the investigation to the specific vector within minutes and determines whether you are dealing with a sophisticated AiTM attack (requiring phishing-resistant MFA) or a simpler credential theft with push bombing (requiring number matching and MFA policy changes).

---

### Question 3: How would you implement Zero Trust for a company migrating from VPN-based remote access?

Zero Trust migration from VPN is a multi-phase program. The goal is to achieve better security outcomes than VPN while improving user experience and reducing attack surface.

Phase 1 — Identity Foundation (Months 1-3): Before touching the network, strengthen the identity layer. Enforce MFA on every application without exception — this is the single highest-impact change. Consolidate identity to a single IdP (Okta, Azure AD, Google Workspace) and enable SSO for all internal applications. Deploy an Endpoint Detection and Response (EDR) solution and establish device health signals — patch level, EDR status, disk encryption status — that can be queried by your access policies. This phase does not touch network architecture, but it establishes the identity and device signals that Zero Trust decisions will be based on.

Phase 2 — Application Access Layer (Months 3-6): Deploy an identity-aware access proxy in front of internal applications. Options at different price points include Cloudflare Access (affordable, excellent for small-medium organizations), Zscaler Private Access, Google BeyondCorp Enterprise, or open-source Pomerium. The proxy enforces: authenticated identity with valid MFA, compliant device, appropriate application authorization. Applications accessed through the proxy no longer need to be reachable on VPN. The proxy abstracts whether the application is on-premises or in the cloud. This phase migrates most employee application access off VPN.

Phase 3 — Network Segmentation (Months 6-12): Audit remaining VPN use cases. Categorize applications: those that can be fronted by the access proxy versus those requiring true network-level access (legacy apps without web frontends, SQL clients connecting directly to databases). For the latter, implement network microsegmentation — VPN users land in isolated network zones with only the specific network access their role requires, not a flat trusted internal network. This contains lateral movement if VPN credentials are compromised.

Phase 4 — Eliminate Standing VPN (Months 12+): Once all applications are accessible via the identity-aware proxy or properly segmented network zones, decommission broad VPN access. Retain a very restricted VPN segment for specific legacy use cases with enhanced monitoring.

Throughout: measure and communicate the user experience improvement. Zero Trust done right means employees never think about VPN — they just open a browser, authenticate once via SSO, and access all their tools.

---

### Question 4: Explain PKCE and why it is required for mobile OAuth clients.

PKCE — Proof Key for Code Exchange — is an extension to the OAuth 2.0 Authorization Code flow that prevents authorization code interception attacks. It was originally designed for mobile applications but is now required for all public clients and recommended for all flows in OAuth 2.1.

The core problem: mobile apps cannot securely store a client secret. Client secrets embedded in mobile app binaries can be extracted by decompiling the app — tools like jadx for Android APKs, class-dump for iOS, and Hopper Disassembler trivially reveal hardcoded credentials in mobile apps. This makes mobile clients "public clients" — they can only identify themselves with a `client_id`, which is public by definition.

Without PKCE and without a client secret, the Authorization Code flow has a critical vulnerability: if an attacker intercepts the authorization code before the legitimate app can exchange it for tokens, the attacker can exchange it themselves. On Android and iOS, multiple apps can register to handle the same custom URL scheme (e.g., `myapp://callback`). A malicious app on the same device could register for `myapp://callback` and receive the authorization code redirect instead of the legitimate app.

PKCE closes this by introducing a cryptographic proof: before initiating authorization, the client generates a high-entropy random string called the `code_verifier` (43-128 characters from a safe alphabet). It computes `code_challenge = BASE64URL(SHA256(code_verifier))` and includes the `code_challenge` in the authorization request. The authorization server stores this challenge associated with the issued authorization code.

When the client exchanges the code for tokens, it presents the original `code_verifier`. The authorization server recomputes `SHA256(code_verifier)` and compares it to the stored `code_challenge`. If they match, the exchange proceeds. If an attacker intercepted the authorization code, they cannot exchange it without the `code_verifier` — a value that was only ever in the legitimate app's memory, never transmitted over the network. Even if the attacker knows the `code_challenge` (it is in the authorization request), they cannot reverse SHA256 to recover the `code_verifier`. The intercepted code is cryptographically useless.

PKCE is required by OAuth 2.1 for all clients — including confidential server-side clients — because it provides defense in depth against code interception regardless of whether a client secret is also present. Implementation adds approximately 10 lines of code and is supported by all major OAuth libraries.

---

### Question 5: What is Kerberoasting and how would you detect it in your environment?

Kerberoasting is an Active Directory credential theft technique that exploits the Kerberos authentication protocol's design to extract and crack service account password hashes offline, requiring only regular domain user privileges to execute.

The technique exploits a Kerberos design property: any domain-authenticated user can request a Kerberos Service Ticket (TGS) for any Service Principal Name (SPN) registered in Active Directory. SPNs identify services — SQL Server instances, web services, file servers. When a service ticket is issued, it is encrypted using the RC4-HMAC or AES encryption of the service account's password hash. The requesting user (the attacker) receives this encrypted ticket and can take it offline to crack — attempting to find the password that produces the matching hash, using tools like Hashcat with mode 13100.

The attack is particularly powerful because: it requires no special privileges (any domain user can run it), it generates minimal distinguishable network traffic (just a few Kerberos TGS requests), it is performed entirely offline once tickets are captured (no further interaction with the target environment required), and service accounts frequently have long-unchanged passwords because password rotation can break applications and is operationally complex.

Detection centers on Windows Security Event ID 4769 (A Kerberos service ticket was requested). Normal behavior: services request tickets for the specific services they need to connect to. Kerberoasting behavior: a single user account requests service tickets for an unusually large number of different SPNs in a short time window. A Sigma rule alerts when a single user requests RC4-encrypted (etype 0x17) tickets for more than five different services within a five-minute window. This is a high-fidelity detection with very low false positive rates in modern environments that have migrated to AES Kerberos.

Additional signal: Kerberoasting tools often specifically request RC4-HMAC tickets (etype 23 / 0x17) because RC4 hashes crack significantly faster than AES-256 hashes. An anomaly alert on RC4 ticket requests in an environment that has moved to AES will catch Kerberoasting attempts specifically targeting RC4 compatibility.

Proactive mitigation: migrate service accounts to Group Managed Service Accounts (gMSA), where Active Directory automatically manages a 240-bit random password rotated every 30 days, the password is never known to any human, and the accounts cannot be Kerberoasted because the password complexity renders offline cracking infeasible even with GPU clusters. For accounts that cannot use gMSA, reset passwords to randomly generated 50+ character strings and store them in a PAM vault.

---

### Question 6: Design a secrets management strategy for a microservices architecture.

Secrets management in microservices must solve several problems simultaneously: secrets must be accessible to authorized services, inaccessible to unauthorized ones, rotatable without application downtime, invisible in logs and version control, and the secrets management plane itself must be highly secure.

The foundational principle is dynamic secrets over static secrets wherever possible. Instead of giving a microservice a static database password, use HashiCorp Vault's database secrets engine. When a service starts, it authenticates to Vault and receives a unique database username and password generated specifically for that service instance, with a TTL of hours. When the TTL expires, the credential is automatically revoked. If the credential is stolen, the damage window is bounded by the TTL. No rotation process is needed because the credential is never reused.

The authentication of services to Vault solves the "secret zero" problem — how does a service prove its identity to obtain secrets without having a pre-shared secret? The answer is platform identity. In Kubernetes, every pod has a service account JWT token mounted at a known path. Vault's Kubernetes auth method accepts this token, verifies it with the Kubernetes API, and issues a Vault token with policies appropriate for that service account. In AWS, Vault's IAM auth method lets EC2 instances, ECS tasks, and Lambda functions authenticate using signed AWS API calls — their identity is proven by the cloud platform itself, requiring no pre-shared credentials.

For secret delivery, use two patterns: Vault Agent as a sidecar (a container in the same pod that authenticates to Vault, retrieves secrets, renders them as files in a shared volume, and renews leases automatically) for secrets that applications need as files or environment variables; and the External Secrets Operator for Kubernetes environments that prefer native Kubernetes Secrets but want them populated from Vault, AWS Secrets Manager, or GCP Secret Manager.

Access control: each microservice gets its own AppRole or Kubernetes service account with a Vault policy granting access only to the specific secret paths it needs. A billing service cannot read authentication service secrets, even in the same cluster. All Vault access is audited, so anomalous access patterns — the billing service reading auth service secrets — generate audit log entries that can trigger alerts.

Rotation: define a rotation schedule for each secret type. TLS certificates: 90 days maximum, automated via cert-manager. Database credentials: per-instance dynamic secrets that auto-expire. API keys for external services: quarterly rotation with graceful deprecation periods. The rotation process must be fully automated — manual rotation is unreliable and creates emergency situations when secrets expire unexpectedly.

---

### Question 7: How does FIDO2/WebAuthn prevent phishing? Explain the technical mechanism.

FIDO2/WebAuthn's phishing resistance is a cryptographic property enforced at the protocol level, not a UX property. This makes it fundamentally different from all other MFA methods that can be defeated by real-time phishing proxies.

The mechanism is origin binding. When a FIDO2 credential is registered, the credential is mathematically tied to the Relying Party ID (RP ID) — which corresponds to the domain of the web application. For `example.com`, the RP ID is `example.com`. During registration, the authenticator generates a new asymmetric key pair and stores the RP ID alongside the private key. The private key can only be used to sign authentication assertions for that specific RP ID.

The registration ceremony: the server sends a registration challenge and the RP ID. The browser verifies that the RP ID is a suffix of the current page's effective domain (e.g., `example.com` is valid for pages on `example.com` or `sub.example.com`). The authenticator (TPM, Secure Enclave, hardware key) generates a key pair, stores the private key in secure hardware bound to the RP ID, and returns the public key plus an attestation. The server stores the public key associated with the user account.

The authentication ceremony: the server sends an authentication challenge and the RP ID. The browser finds a registered credential for the current page's origin and RP ID combination. The browser builds a "client data" structure containing the challenge and the current page's origin. The authenticator signs both the challenge and the client data hash using the private key. The server verifies the signature with the stored public key, and also verifies that the RP ID in the authenticator data matches the expected RP ID, and that the origin in client data matches the expected origin.

The phishing defeat: a phishing proxy at `evil-example.com` receives authentication requests from the real `example.com` and relays them to the victim's browser. The relay includes a WebAuthn challenge with RP ID = `example.com`. The browser checks: is the current page's origin (`evil-example.com`) a valid match for the RP ID (`example.com`)? The answer is no — the RP ID must match the current page's registrable domain. The browser has no credential registered for `evil-example.com` and refuses to authenticate. The attacker cannot create a credential for `evil-example.com` that works on `example.com` — the credentials are cryptographically separate per origin.

The private key never leaves the authenticator hardware. There is no shared secret to steal, no code to intercept, no credential to relay to a different site. The only way to defeat FIDO2 is to compromise the authenticator hardware itself or to compromise the legitimate website and register an attacker's credential against the victim's account.

---

### Question 8: What is the difference between authentication and authorization, and describe a real vulnerability that exploits their conflation?

Authentication is the process of verifying identity: the system confirms that the requesting party is who they claim to be by verifying presented credentials against a trusted record. The output is a verified identity — "this is Alice, user ID 12345." Authorization is the process of access control: given a verified identity, the system determines what that identity is permitted to do, to which resources, and under what conditions. The output is a permit or deny decision for a specific action on a specific resource.

These are sequential, independent checks. Authentication must succeed before authorization is evaluated, but successful authentication never implies permission — it only establishes identity. The critical distinction: authorization decisions are always relative to a specific resource and action, while authentication is a binary state (authenticated or not).

The conflation occurs when a developer correctly implements authentication (verifying session validity) but skips authorization (checking whether this specific user can perform this specific action on this specific resource). The result is typically an Insecure Direct Object Reference (IDOR) or Broken Object Level Authorization (BOLA) vulnerability.

A concrete real-world example: the 2019 T-Mobile API vulnerability reported by security researcher Ryan Stevenson. T-Mobile's internal API endpoint for accessing customer account data required only a valid T-Mobile auth token — any active T-Mobile customer's token would work. The authentication check passed correctly: "is this a valid T-Mobile auth token?" Yes. But the authorization check — "does the owner of this token have permission to access *this specific customer's* account data?" — was entirely absent. Any authenticated T-Mobile customer could substitute any phone number into the endpoint URL and retrieve that customer's complete account information including name, billing address, account PIN, and email address. Stevenson estimated hundreds of millions of customer records were exposed this way.

This is BOLA (Broken Object Level Authorization) — OWASP API Security Top 10 number one for multiple years. Prevention requires explicit authorization checks on every resource access: after verifying the session token (authentication), retrieve the resource, then verify that the authenticated identity owns or has been explicitly granted access to that specific resource. The check `if order.user_id != current_user.id: return 403` must exist in the code, every time, for every resource type. Centralized authorization libraries or frameworks (like Oso, Casbin, or OPA) enforce this consistently rather than relying on developers to remember it in every endpoint.

---

### Question 9: How would you implement Just-in-Time privileged access?

Just-in-Time (JIT) privileged access eliminates standing privilege — no user permanently holds elevated permissions. Privileged access is granted dynamically when needed, for a bounded time, with a defined justification, and automatically expires.

The implementation has four components: request interface, approval workflow, provisioning engine, and audit and revocation system.

The request interface must be low-friction to prevent circumvention. A Slack bot, web portal, or CLI tool where the engineer specifies what access they need, why they need it (referencing a ticket number is best practice), and for how long. Low-friction requests encourage use of the approved system rather than seeking shortcuts. The form should have sensible defaults and pre-populated options for common access patterns.

The approval workflow is risk-tiered: low-risk access (read-only staging environment) is auto-approved with logging; medium-risk access (production read for a specific service) requires manager approval via a single-click Slack message; high-risk access (production write, database admin) requires two approvers and a mandatory justification reviewed by the security team. Approvals outside business hours trigger escalation to an on-call security contact. The system tracks approval latency — if approvals consistently take too long, the policy is creating circumvention pressure and needs adjustment.

The provisioning engine executes access grants at the infrastructure level with built-in expiry. For AWS: `sts:AssumeRole` with session duration limits (1-12 hours), or IAM Identity Center permission set activation. For Azure: Azure PIM role activation via API. For on-premises AD: temporary group membership using a scheduled task or IGA platform that removes the membership at the specified time. Critical requirement: expiry must be enforced at the infrastructure level, not just tracked in the JIT system database — if the JIT database is unavailable, access still expires.

The audit system logs every access grant with full context: who requested, what access was granted, what approval was given by whom, when it was granted, when it expires, and ideally what actions were performed during the session. If session recording is available (for PAM tools like CyberArk), attach session recordings to the audit record. The audit trail must be immutable — stored in a system that even privileged users cannot modify (WORM storage, separate audit service).

For emergencies where the approval workflow cannot be followed (active incident, approver unavailable): define an emergency access ("break glass") procedure. A small number of people are authorized to self-approve emergency access, which generates an immediate alert to the security team, requires a post-hoc justification within 24 hours, and is specifically monitored for abuse.

---

### Question 10: Explain the Golden SAML attack and how SolarWinds attackers used it.

Golden SAML is an attack technique where an adversary who has obtained an Identity Provider's private signing key can forge SAML authentication assertions for any user — including administrators — without going through any normal authentication process, bypassing passwords, MFA, Conditional Access policies, and every other authentication control. The name deliberately parallels the Kerberos Golden Ticket attack: both involve forging authentication artifacts using stolen key material to impersonate any identity indefinitely.

The technical mechanism: SAML assertions are XML documents signed by the IdP's private key. When a user authenticates through SAML SSO (Active Directory Federation Services, for example), the IdP issues a signed assertion stating the user's identity and attributes. The Service Provider verifies this signature using the IdP's public key (pre-registered by the SP). If the signature is valid, access is granted — no further authentication checks are performed.

In Golden SAML, the adversary extracts the IdP's private signing certificate and key from the AD FS server (from the Windows certificate store, the AD FS configuration database, or a poorly protected HSM). With this key, the adversary generates syntactically correct, validly-signed SAML assertions for any user, any role, any attribute combination, at any time, without touching the AD FS server, without authentication logs being generated at the IdP, and without any authentication mechanism being able to stop them.

The SolarWinds breach (December 2020, attributed to SVR, Russia's Foreign Intelligence Service): The attack used a compromised SolarWinds Orion software update (version 2019.4 through 2020.2.1) to install the SUNBURST backdoor across approximately 18,000 organizations. In a subset of high-value targets — U.S. Treasury, Commerce Department, CISA, Microsoft, CrowdStrike, FireEye — the attackers escalated from initial Orion server access to AD FS server compromise. Using the ADFS service account's Windows permissions, they extracted the AD FS token signing certificate from the AD FS configuration database (stored in SQL Server or Windows Internal Database).

With the signing certificate private key, the attackers forged SAML assertions claiming Global Administrator role membership in victims' Microsoft 365 (Azure AD) tenants. These forged assertions were presented to Microsoft 365, which verified the signature against the registered public key and granted full administrative access. All Azure AD MFA requirements, Conditional Access policies, location restrictions, and sign-in risk policies were bypassed — because the cloud assumed the on-premises AD FS had already performed all of those checks. The trust relationship between on-premises AD FS and Azure AD was unconditional.

Detection is challenging because forged assertions are cryptographically identical to legitimate ones. Detection indicators include: SAML assertions signed at times when the AD FS service would not normally be active, assertions for users with no corresponding on-premises authentication event in Windows Security logs, sign-in to Microsoft 365 from IP addresses outside corporate or VPN ranges despite a valid SAML assertion (impossible without the federation key), and user agents in Microsoft 365 logs that do not match the user's known device types.

Prevention: protect AD FS signing keys in Hardware Security Modules (HSMs) with non-exportable key policy — the key is generated inside the HSM and cannot be extracted even with SYSTEM-level access to the AD FS server; rotate signing certificates regularly (minimum annually, ideally quarterly for high-value targets); treat AD FS servers as Tier 0 assets equivalent to Domain Controllers with the same physical security, access controls, and monitoring; implement Microsoft Sentinel with the AD FS connector and enable the Golden SAML hunting rules; and where possible, migrate from on-premises AD FS federation to Azure AD native authentication with passwordless or FIDO2 to eliminate the AD FS attack surface entirely. The organizations that had already migrated to Azure AD direct authentication were not affected by the Golden SAML component of the SolarWinds attack.
