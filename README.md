<p align="center">
  <a href="https://legitauth.site">
    <img src="https://legitauth.site/banner.png" alt="LegitAuth Banner" width="850">
  </a>
</p>

<h1 align="center">🛡️ LegitAuth — Next-Gen Ed25519 Software Licensing & HWID Auth (v3.0 PRO)</h1>

<p align="center">
  <b>The modern, ultra-fast, premium, affordable &amp; safe Ed25519 cloud authentication platform built by Bittu Kumar (India) for developers worldwide.</b>
</p>

<p align="center">
  <a href="https://legitauth.site"><img src="https://img.shields.io/badge/LegitAuth-v3.0_PRO_(Ed25519)-0284c7?style=for-the-badge&logo=shield" alt="Version"></a>
  <a href="https://legitauth.site/about"><img src="https://img.shields.io/badge/Founded-2025_%E2%80%A2_Bittu_Kumar-6366f1?style=for-the-badge" alt="Founder"></a>
  <a href="https://legitauth.site/docs"><img src="https://img.shields.io/badge/Documentation-Live_Docs-10b981?style=for-the-badge&logo=gitbook" alt="Docs"></a>
  <a href="https://legitauth.site/SDK-documentation"><img src="https://img.shields.io/badge/SDKs-15_Languages_%2B_REST-8b5cf6?style=for-the-badge&logo=codeforces" alt="Languages"></a>
  <a href="https://legitauth.site"><img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-f59e0b?style=for-the-badge" alt="Platform"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License"></a>
</p>

---

## 📌 Table of Contents

- [About LegitAuth](#-about-legitauth)
- [What's New in v3.0 PRO (Ed25519 Core)](#-whats-new-in-v30-pro-ed25519-core)
- [Plans & Pricing](#-plans--pricing)
- [Supported Languages & SDKs](#-supported-languages--sdks)
- [Quick Start Integration](#-quick-start-integration)
  - [C# (.NET)](#1-c-net-example)
  - [C++](#2-c-example)
  - [Python](#3-python-example)
  - [Node.js / JavaScript](#4-nodejs--javascript-example)
- [Dashboard Credentials Setup](#-dashboard-credentials-setup)
- [Repository Structure](#-repository-structure)
- [Official Documentation & Community](#-official-documentation--community)
- [License](#-license)

---

## 🚀 About LegitAuth

**[LegitAuth](https://legitauth.site)** is a **Premium, Affordable & Safe** cloud authentication and software licensing platform built to safeguard desktop apps, games, and SaaS tools from cracking, tampering, debuggers, and key sharing. With **RFC 8032 Ed25519 cryptographic signing**, **Strong HWID locking**, **AES-256 Cloud EXE/DLL Protector & GUI/CMD Loaders**, and **zero-dependency v3 SDKs**, LegitAuth works out of the box without any complex setup.

- **Founded:** 2025
- **Founder, Owner & Lead Developer:** **Bittu Kumar** (India 🇮🇳)
- **Mission:** Deliver enterprise-grade software protection at honest, community-friendly pricing.

### 🌐 Useful Links
- **Official Website:** [https://legitauth.site](https://legitauth.site)
- **About LegitAuth:** [https://legitauth.site/about](https://legitauth.site/about)
- **Developer Documentation:** [https://legitauth.site/docs](https://legitauth.site/docs)
- **SDK Reference Portal:** [https://legitauth.site/SDK-documentation](https://legitauth.site/SDK-documentation)
- **AI Docs (`llms.txt`):** [https://legitauth.site/llms.txt](https://legitauth.site/llms.txt) (also mirrored at [`llms.txt`](llms.txt))
- **Reseller & Creator Portal:** [https://legitauth.site/login](https://legitauth.site/login)
- **Discord Community:** [https://discord.gg/Q32Fg9XFpd](https://discord.gg/Q32Fg9XFpd)

---

## ✨ What's New in v3.0 PRO (Ed25519 Core)

- 🔐 **RFC 8032 Ed25519 Cryptography (`/api/client/v3/*`)** — Every request challenge & server response uses Ed25519 signatures with replay-safe single-use nonces and server public-key pinning (zero external crypto dependencies required!).
- 🔒 **Strong Hardware ID (HWID) Fingerprinting** — Combines Windows SID + SMBIOS Firmware Table + MachineGuid normalized via SHA-256 across all 15 SDKs.
- 💓 **Auto Heartbeat + Jitter & Clock-Tamper Defense** — Rolling background session verification anchored to server timestamps.
- 🗝️ **DPAPI / Encrypted Credentials & Signed Offline Permits** — Secure local credential caching (Windows DPAPI + PBKDF2 120k rounds) and Ed25519-signed offline licenses (`legitauth.offline.v1`).
- 🎛️ **Enterprise Runtime Helpers** — Built-in Remote Variables (`get_var`), Metadata (`get_metadata`), Feature Flags (`get_flag`), Ed25519-Signed Remote Scripts (`get_script`), Device Login (`device_start` / `device_poll`), Change Password, and Online Auto-Updater (`check_update`).
- 🛡️ **Anti-Tamper Watchdog & Cloud Binary Vault** — Active debugger/cracker detection + auto-HWID ban, AES-256-CBC Cloud EXE/DLL Protector, and standalone GUI/CMD `.exe` loader builder.
- 👥 **Resellers, Managers & Discord Bot** — Reseller portal with credit balances, Workspace Managers, and 28-permission scoped Discord Bot automation.

---

## 💎 Plans & Pricing

| Plan | Price | Max Apps | App Users / App | License Keys / App | Included Highlights |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tester Plan** | **₹0 / Free Forever** | `2` | `10` | `10` | All 15 Ed25519 SDKs + REST API, HWID Lock, Logs, Analytics, Auto-Updates |
| **Epic Plan** | **₹99 / Month** | `10` | **Unlimited** | **Unlimited** | **1 Reseller Account (Portal Only)**, Anti-Tamper Engine, Custom Messages, Custom Key Mask, Custom DP *(No Managers, No Discord Bot / Reseller Bot)* |
| **Enterprise Plan** | **₹169 / Month** *(₹70 Epic upgrade)* or **₹599 Lifetime** | **Unlimited** | **Unlimited** | **Unlimited** | **Workspace Managers**, **Cloud Binary Protector & Loader Builder (1 GB Vault)**, **Unlimited Resellers**, **Full Discord Bot & Scoped Reseller Bot Keys** |

---

## 📦 Supported Languages & SDKs

All 15 official **v3.0 Ed25519 SDKs** live in [`sdk/`](sdk/) *(plus Custom REST API `/api/client` & `/api/client/v3` as the 16th option)*:

> 💡 **GitHub vs Website Download:** SDKs downloaded from [`https://legitauth.site/download/<lang>`](https://legitauth.site/SDK-documentation) come pre-pinned with the live server Ed25519 key. SDKs in this GitHub [`sdk/`](sdk/) folder automatically fetch & pin the live public key from `/api/client/v3/public-key` on `init()` so they work immediately out of the box!

| Language | SDK File | Direct Site Download | Example Folder | Status |
| :--- | :--- | :--- | :--- | :--- |
| **C# (.NET 4.5+ / .NET 6–9 / AOT)** | [`LegitAuth.cs`](sdk/LegitAuth.cs) | `/download/auth` | [`legitauth-examples/csharp/`](legitauth-examples/csharp/) | 🟢 v3.0 Ed25519 |
| **C++ (VS / MinGW / WinINet)** | [`LegitAuth.hpp`](sdk/LegitAuth.hpp) | `/download/cpp` | [`legitauth-examples/cpp/`](legitauth-examples/cpp/) | 🟢 v3.0 Ed25519 |
| **Python (3.7 – 3.14+)** | [`legitauth.py`](sdk/legitauth.py) | `/download/python` | [`legitauth-examples/python/`](legitauth-examples/python/) | 🟢 v3.0 Ed25519 |
| **Node.js / JavaScript / TS** | [`legitauth.js`](sdk/legitauth.js) | `/download/js` | [`legitauth-examples/nodejs/`](legitauth-examples/nodejs/) | 🟢 v3.0 Ed25519 |
| **Java (8 – 23+)** | [`LegitAuth.java`](sdk/LegitAuth.java) | `/download/java` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Kotlin (JVM / Android)** | [`LegitAuth.kt`](sdk/LegitAuth.kt) | `/download/kotlin` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Rust (1.70+)** | [`legitauth.rs`](sdk/legitauth.rs) | `/download/rust` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Go (Golang 1.18+)** | [`legitauth.go`](sdk/legitauth.go) | `/download/go` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **PHP (7.4 – 8.3+)** | [`legitauth.php`](sdk/legitauth.php) | `/download/php` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Ruby (2.7+)** | [`legitauth.rb`](sdk/legitauth.rb) | `/download/ruby` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Dart (3.0+) / Flutter** | [`legitauth.dart`](sdk/legitauth.dart) | `/download/dart` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Swift (5.7+ macOS / iOS)** | [`LegitAuth.swift`](sdk/LegitAuth.swift) | `/download/swift` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **PowerShell (5.1 / 7+)** | [`LegitAuth.ps1`](sdk/LegitAuth.ps1) | `/download/powershell` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **AutoHotkey (v1.1+ / v2.0+)** | [`LegitAuth.ahk`](sdk/LegitAuth.ahk) | `/download/ahk` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |
| **Windows Batch (.bat / .cmd)** | [`legitauth.bat`](sdk/legitauth.bat) | `/download/batch` | [`sdk/`](sdk/) | 🟢 v3.0 Ed25519 |

---

## ⚡ Quick Start Integration

### 1. C# (.NET) Example
Add [`LegitAuth.cs`](sdk/LegitAuth.cs) into your C# project (zero NuGet packages needed):

```csharp
using System;
using LegitAuth;

class Program
{
    static void Main()
    {
        // 1. Initialize application
        LegitAuthApp.init(
            _name: "YOUR_APP_NAME",
            _ownerid: "YOUR_OWNER_ID",
            _secret: "YOUR_APP_SECRET",
            _version: "1.0"
        );

        // 2. Validate license key with Ed25519 + Strong HWID lock
        Console.Write("Enter License Key: ");
        string key = Console.ReadLine();

        if (LegitAuthApp.license_sync(key))
        {
            Console.WriteLine($"[+] Access Granted! Welcome, {LegitAuthApp.user_data.username}");
            Console.WriteLine($"[+] Subscription Expires: {LegitAuthApp.user_data.expires_at}");
        }
        else
        {
            Console.WriteLine($"[-] Verification Failed: {LegitAuthApp.response.message}");
        }
    }
}
```

---

### 2. C++ Example
Include header-only [`LegitAuth.hpp`](sdk/LegitAuth.hpp) in your C++ project *(MSVC links automatically; MinGW pass `-lwininet -ladvapi32 -lcrypt32`)*:

```cpp
#include <iostream>
#include "LegitAuth.hpp"

int main()
{
    // 1. Initialize LegitAuth v3
    LegitAuth::LegitAuthApp app("YOUR_APP_NAME", "YOUR_OWNER_ID", "YOUR_APP_SECRET", "1.0");

    // 2. Verify License
    std::string licenseKey;
    std::cout << "Enter License Key: ";
    std::cin >> licenseKey;

    if (app.license(licenseKey)) {
        std::cout << "[+] Welcome " << app.user_data.username << "! HWID Verified." << std::endl;
    } else {
        std::cout << "[-] Failed: " << app.response.message << std::endl;
    }

    return 0;
}
```

---

### 3. Python Example
Copy [`legitauth.py`](sdk/legitauth.py) into your project (zero mandatory pip dependencies — pure-Python Ed25519 included):

```python
from legitauth import LegitAuthApp

# 1. Initialize LegitAuth v3
app = LegitAuthApp(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    secret="YOUR_APP_SECRET",
    version="1.0"
)
app.init()

# 2. Check License
license_key = input("Enter License Key: ").strip()
if app.license(license_key):
    print(f"[+] Welcome, {app.user_data.username}!")
    print(f"[+] Expires at: {app.user_data.expires_at}")
else:
    print(f"[-] Access Denied: {app.response.message}")
```

---

### 4. Node.js / JavaScript Example
Import [`legitauth.js`](sdk/legitauth.js) (zero npm dependencies required on Node.js):

```javascript
const { LegitAuthApp } = require('./legitauth');

const app = new LegitAuthApp(
    'YOUR_APP_NAME',
    'YOUR_OWNER_ID',
    'YOUR_APP_SECRET',
    '1.0'
);

async function main() {
    await app.init();

    const success = await app.license('LEGIT-XXXX-XXXX-XXXX');
    if (success) {
        console.log(`[+] Logged in as: ${app.user_data.username}`);
        console.log(`[+] Expires at: ${app.user_data.expires_at}`);
    } else {
        console.log(`[-] Error: ${app.response.message}`);
    }
}

main();
```

---

## ⚙️ Dashboard Credentials Setup

1. Create an account or log in at **[https://legitauth.site/login](https://legitauth.site/login)**.
2. Open **Applications** (`/apps`) in the sidebar and click **Initialize App**.
3. Copy your credentials:
   - **App Name**
   - **Owner ID**
   - **App Secret** *(Keep private!)*
   - **Version** *(e.g. `1.0`)*
4. Paste them into your SDK initialization call.

---

## 📂 Repository Structure

```text
LegitAuth/
├── .github/
│   └── ISSUE_TEMPLATE/
│       ├── bug_report.md
│       └── feature_request.md
├── legitauth-examples/
│   ├── csharp/              # Standalone C# .NET console app example
│   │   ├── LegitAuthExample.csproj
│   │   ├── Program.cs
│   │   └── README.md
│   ├── cpp/                 # C++ Visual Studio / CMake / MinGW sample
│   │   ├── CMakeLists.txt
│   │   ├── main.cpp
│   │   └── README.md
│   ├── python/              # Python 3 demo
│   │   ├── example.py
│   │   ├── requirements.txt
│   │   └── README.md
│   └── nodejs/              # Zero-dependency Node.js example
│       ├── index.js
│       ├── package.json
│       └── README.md
├── sdk/                     # Official ready-to-use v3.0 Ed25519 SDKs (15 languages)
│   ├── LegitAuth.cs
│   ├── LegitAuth.hpp
│   ├── legitauth.py
│   ├── legitauth.js
│   ├── LegitAuth.java
│   ├── LegitAuth.kt
│   ├── legitauth.rs
│   ├── legitauth.go
│   ├── legitauth.php
│   ├── legitauth.rb
│   ├── legitauth.dart
│   ├── LegitAuth.swift
│   ├── LegitAuth.ps1
│   ├── LegitAuth.ahk
│   ├── legitauth.bat
│   └── VS_Example.cs
├── llms.txt                 # Full AI & Developer reference (mirrors https://legitauth.site/llms.txt)
├── .gitignore
├── LICENSE
└── README.md
```

---

## 📚 Official Documentation & Community

- 🛡️ **About LegitAuth:** [https://legitauth.site/about](https://legitauth.site/about)
- 📖 **Full Platform Documentation:** [https://legitauth.site/docs](https://legitauth.site/docs)
- 💻 **SDK Language Hub:** [https://legitauth.site/SDK-documentation](https://legitauth.site/SDK-documentation)
- 🤖 **AI Reference (`llms.txt`):** [https://legitauth.site/llms.txt](https://legitauth.site/llms.txt)
- 💬 **Live Help & Discord Support:** [https://discord.gg/Q32Fg9XFpd](https://discord.gg/Q32Fg9XFpd)

---

## 📄 License

This repository is licensed under the [MIT License](LICENSE).
You are free to integrate these client SDKs into personal and commercial software.

**Built & Maintained by Bittu Kumar (India) — LegitAuth (Founded 2025)**
