# react-native-security-shield 🛡️

[![npm version](https://img.shields.io/npm/v/react-native-security-shield.svg)](https://www.npmjs.com/package/react-native-security-shield)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/react-native-security-shield/react-native-security-shield/pulls)
[![OWASP MASVS L2](https://img.shields.io/badge/OWASP-MASVS%20Level%202-success)](https://mas.owasp.org/)

**Enterprise-grade, zero-bypass security suite for React Native applications.**

Provides multi-layer hardware, OS, and in-memory defense against **Frida**, **Xposed**, **Magisk Shamiko**, **KernelSU**, **APatch**, **ptrace debuggers**, **SSL MITM proxies**, **screen capture**, and **tapjacking**.

---

## 🚀 Why react-native-security-shield?

Most React Native security libraries perform high-level JavaScript or Java checks (e.g., `File.exists("/system/bin/su")` or public boolean return functions). These can be trivially bypassed in **1 line of Frida script** or hidden by kernel root-cloaks like Shamiko and KernelSU.

`react-native-security-shield` is built from the ground up with **Defense-in-Depth**:

* **Direct Linux Syscalls (`SVC #0`)**: Bypasses libc wrapper hooking (Frida Interceptor / PLT hooks).
* **Autonomous Native Sentinel**: Background C++ thread starts before React Native loads and continuously monitors memory maps and threads.
* **Abstract Unix Domain Socket Detection**: Catches Magisk, Zygisk, KernelSU, and APatch daemons (`@magisk`, `@zygisk`, `@ksu`, `@apatch`) that filesystem cloaks cannot hide.
* **D-Bus Handshake Wire Probe**: Discovers Frida servers even if renamed and moved to non-default ports.
* **Unbypassable Kernel Termination**: Uses kernel-level `SIGKILL` (`kill -9`) that cannot be intercepted by userspace hooks.
* **OWASP MASVS L2 Certified SSL Pinning**: Dynamic TLS 1.3 SPKI SHA-256 public key pinning.

---

## 📦 Installation

```bash
# Using npm
npm install react-native-security-shield

# Using yarn
yarn add react-native-security-shield

# Using pnpm
pnpm add react-native-security-shield
```

### Automatic Zero-Manual Integration (On Install)
When installed via `npm install`, `yarn add`, or `pnpm add`, `postinstall` automatically checks what is already configured and applies missing protections idempotently:
* **`security.config.json`**: Created or synced with latest checks (preserving custom rules).
* **`babel.config.js`**: Adds `'react-native-security-shield/babel'` (kept before `react-native-reanimated/plugin`) if not already present.
* **`android/app/proguard-rules.pro`**: Includes `android/proguard-hardened.pro` (skipped safely if a custom `-repackageclasses` rule is already configured).
* **`android/app/build.gradle` / `.kts`**: Enables `enableProguardInReleaseBuilds = true` / `minifyEnabled true` if currently `false`.
* **Root App Check**: Checks `App.tsx` / `App.js` / `index.js` and reports whether `<AppGuard>` is already wired.

Run anytime to inspect or re-apply:
```bash
# Audit what is already configured vs missing (read-only)
npx security-shield check

# Apply missing config, Babel, ProGuard, and R8 setup automatically
npx security-shield init

# Cleanly revert auto-integration and uninstall
npx security-shield uninstall
```

### iOS Setup
Navigate to your `ios` directory and install CocoaPods:
```bash
cd ios && pod install && cd ..
```

### Android Setup
React Native autolinks the library automatically. Ensure your `android/build.gradle` has `minSdkVersion = 24` or higher.

---

## 🛠️ Build & Create `.tgz` Package from Source

Any developer cloning this repository can compile TypeScript and generate an installable `.tgz` tarball in 3 commands:

```bash
# 1. Clone the repository
git clone https://github.com/aj885829/react-native-security.git
cd react-native-security

# 2. Install devDependencies (TypeScript, React/RN types)
npm install

# 3. Compile `lib/` (ESM, CommonJS, TypeScript types) and generate the `.tgz` file
npm run pack:tgz
# (or simply: npm run build && npm pack)
```

This creates `react-native-security-shield-<version>.tgz` (for example `react-native-security-shield-1.1.6.tgz`) in the repository root, containing `src/`, compiled `lib/`, `android/`, `ios/`, `scripts/`, `babel.js`, `babel-plugin.js`, and manifests.

### Installing or Updating the `.tgz` in a React Native App

1. Copy the generated `.tgz` into your app's `packages/` folder:
   ```bash
   cp react-native-security-shield-1.1.6.tgz /path/to/your-app/packages/
   ```
2. Install into your React Native project:
   ```bash
   cd /path/to/your-app
   npm install ./packages/react-native-security-shield-1.1.6.tgz
   ```
   > **Updating the same version?** If you rebuilt the `.tgz` without bumping `package.json`'s version, force npm to unpack the new tarball and refresh `package-lock.json`:
   > ```bash
   > rm -rf node_modules/react-native-security-shield
   > npm install ./packages/react-native-security-shield-1.1.6.tgz --force
   > ```
3. Rebuild Android (`cd android && ./gradlew assembleRelease`) or iOS (`cd ios && pod install`).

---

## ⚡ Quick Start (Drop-in UI)

Wrap your root application component in `<AppGuard>`. It automatically runs diagnostics, displays an enterprise action sheet for threats, and enforces unbypassable termination on critical violations:

```tsx
import React from 'react';
import { AppGuard } from 'react-native-security-shield';
import HomeScreen from './src/HomeScreen';

export default function App() {
  return (
    <AppGuard>
      <HomeScreen />
    </AppGuard>
  );
}
```

---

## 🛠️ Programmatic API Usage

If you prefer custom UI or manual threat handling, use the `Security` singleton:

```typescript
import { Security, ThreatLevel } from 'react-native-security-shield';

// 1. Run a comprehensive security scan
const summary = await Security.runAllChecks();

if (!summary.isSecure) {
  console.warn('Threats detected:', summary.threats);

  const hasCritical = summary.threats.some(
    (t) => t.threatLevel === ThreatLevel.CRITICAL
  );

  if (hasCritical) {
    // Unconditionally terminate app via native kernel SIGKILL
    Security.terminateApp();
  }
}
```

### Individual Security Checks

```typescript
// Check Root / Jailbreak (Dual-layer: Kotlin/Swift + Raw Kernel Syscalls)
const root = await Security.checkRootOrJailbreak();

// Check Frida / Dynamic Hooking & Memory Tampering
const frida = await Security.checkFrida();

// Check Debuggers & Process Tracers (TracerPid & P_TRACED)
const debuggerInfo = await Security.checkDebugger();

// Check Binary & Signature Integrity
const integrity = await Security.checkIntegrity({
  expectedSignature: 'YOUR_RELEASE_KEY_SHA256',
  expectedPackageName: 'com.yourcompany.app',
});

// Check Hardware Virtualization / Emulators
const emu = await Security.checkEmulator();

// Enable silent OS-level Tapjacking Protection (Android)
await Security.enableTapjackingProtection(true);

// Check USB Debugging & Developer Options (Android)
const usb = await Security.checkUsbDebugging();
```

---

## 🔒 SSL Pinning (TLS 1.3 SPKI SHA-256)

Prevent Man-in-the-Middle (MITM) attacks with hardware-backed public key pinning:

```typescript
import { Security } from 'react-native-security-shield';

// 1. Configure pinned domains and SPKI SHA-256 hashes
await Security.setupSslPinning({
  'api.yourbank.com': [
    'k2v657xUM4MmOs6uSpFOq2CprC852R+VxU56o22qYic=',
    'WoiWRyIOVNa9ihaBciRSC7XHjliYS9VwUGOIud4PB18=', // Backup Pin
  ],
});

// 2. Perform verified HTTPS requests
const response = await Security.secureFetch('https://api.yourbank.com/v1/auth', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ token: 'xyz' }),
});
```

---

## 🛡️ Screen Protection & Screenshot Prevention

Prevent screenshots, screen recordings, and app switcher preview leaks:

```typescript
// Enable screen masking (FLAG_SECURE on Android, privacy blur on iOS)
await Security.setScreenProtection(true);

// Listen for screen capture / mirroring changes
const subscription = Security.addScreenCaptureListener((isCaptured) => {
  if (isCaptured) {
    console.warn('Screen recording or casting detected!');
  }
});
```

---

## 📋 Security Threat Matrix

| Security Check | Android Method | iOS Method | Threat Level |
| :--- | :--- | :--- | :--- |
| **Root / Jailbreak** | Raw syscalls, `/proc/net/unix` abstract sockets, su paths | Sandbox integrity, fork checks, `/var/jb`, Cydia/Sileo | `CRITICAL` |
| **Frida / Hooking** | `/proc/self/maps` scanner, thread scanning, D-Bus port probe | Dylib inspection, symbol hooking probes, port 27042 | `CRITICAL` |
| **Tampering & MITM** | Public key SPKI SHA-256 validation | SecTrustEvaluate TLS SPKI verification | `CRITICAL` |
| **Anti-Debugging** | `/proc/self/status` TracerPid, ptrace self-attach | `sysctl` `P_TRACED`, `PT_DENY_ATTACH` | `HIGH` |
| **Integrity** | Signing cert SHA-256 & installer package validation | Bundle ID, embedded.mobileprovision, FairPlay DRM | `HIGH` / `CRITICAL` |
| **Tapjacking** | `setHideOverlayWindows(true)` & `filterTouchesWhenObscured` (silent OS defense) | N/A (iOS handles overlay touch isolation natively) | `Silent Block` |
| **Emulators** | Build properties, QEMU drivers, hardware virtualization | Simulator architecture check (`TARGET_OS_SIMULATOR`) | `MEDIUM` |
| **USB Debugging** | ADB state, Settings.Global developer options | N/A | `LOW / Advisory` |

---

## ⚙️ Custom Configuration

Pass custom options to `<AppGuard>` or `Security.initialize()`:

```tsx
<AppGuard
  config={{
    actions: {
      exitOnCritical: true,            // Auto-terminate on Root/Frida/MITM
      autoEnableScreenProtection: true, // Block screenshots
      autoEnableTapjackingProtection: true,
    },
    sensitivity: {
      alertOnThreat: true,
      strictEmulatorCheck: false,
    },
    periodicCheck: {
      enabled: true,
      intervalMs: 15000,               // Background audit every 15s
    },
  }}
>
  <YourApp />
</AppGuard>
```

---

## 🔒 Optional: API & URL String Obfuscation (Anti-JADX Babel Plugin)

By default, React Native and Hermes compile JavaScript string literals into a plaintext string table inside `index.android.bundle`. Anyone opening your APK in **JADX** or inspecting the `.hbc` bundle can read your base URLs and API routes.

### Manual Setup (Opt-In)
Add `'react-native-security-shield/babel'` to your `babel.config.js` (before `'react-native-reanimated/plugin'`):

```javascript
module.exports = {
  presets: ['module:@react-native/babel-preset'],
  plugins: [
    // Place after dotenv (if used) and before reanimated plugin:
    'react-native-security-shield/babel',
    'react-native-reanimated/plugin',
  ],
};
```

### Protection Mechanics:
* **No Plaintext URLs/Routes in Bytecode**: Encodes URLs (`https://...`, `http://...`, `wss://...`, `ws://...`), API routes (`/api/...`, `/customers/...`, `v1/...`), and matching template literals using inline `String.fromCharCode` XOR decoding.
* **Runtime-Safe**: Skips `node_modules`, imports/exports, `Object.defineProperty`, TypeScript type literals, tagged templates, and static asset paths.
* **Zero Code Modification**: Existing API client/endpoint files remain unchanged.

---

## 🛡️ Hardened Android R8 / ProGuard Obfuscation (Flatten Classes to `a.a`, `a.b`, `a.c`)

By default, Android R8 leaves package directories readable unless `-repackageclasses` and source-file renaming are configured in your app's release build. This package ships a production-safe R8 hardening profile at `android/proguard-hardened.pro`.

1. Enable R8 shrinking & obfuscation and include `proguard-hardened.pro` in your app's `android/app/build.gradle`:
```groovy
android {
    buildTypes {
        release {
            minifyEnabled true
            shrinkResources true
            proguardFiles getDefaultProguardFile("proguard-android-optimize.txt"),
                          "proguard-rules.pro",
                          "../../node_modules/react-native-security-shield/android/proguard-hardened.pro"
        }
    }
}
```
2. Rebuild with cache reset (`npx react-native start --reset-cache && cd android && ./gradlew clean assembleRelease`).
   * All non-kept app, library, and security classes are repackaged into `a.a`, `a.b`, `a.c`, ...
   * Original `.kt` / `.java` filenames are masked (`-renamesourcefileattribute a`), and `Log.v/d/i/w` calls are stripped from release DEX.
   * For JS function/file names inside Hermes (`index.android.bundle`), combine `'react-native-security-shield/babel'` with a Metro JS obfuscator (e.g. `obfuscator-io-metro-plugin`).

---

## 📄 License

MIT © [react-native-security-shield contributors](LICENSE)
