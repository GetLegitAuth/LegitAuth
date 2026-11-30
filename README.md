<p align="center">
  <a href="https://legitauth.site">
    <img src="https://legitauth.site/banner.png" alt="LegitAuth Banner" width="850">
  </a>
</p>

<h1 align="center">🛡️ LegitAuth — Next-Gen Software Licensing & HWID Auth</h1>

<p align="center">
  <b>The modern, ultra-fast, premium, affordable & safe cloud authentication platform built by Bittu Kumar (India) for developers worldwide.</b>
</p>

<p align="center">
  <a href="https://legitauth.site"><img src="https://img.shields.io/badge/LegitAuth-v3.0_PRO-0284c7?style=for-the-badge&logo=shield" alt="Version"></a>
  <a href="https://legitauth.site/about"><img src="https://img.shields.io/badge/Founded-2025_%E2%80%A2_Bittu_Kumar-6366f1?style=for-the-badge" alt="Founder"></a>
  <a href="https://legitauth.site/docs"><img src="https://img.shields.io/badge/Documentation-Live_Docs-10b981?style=for-the-badge&logo=gitbook" alt="Docs"></a>
  <a href="https://legitauth.site"><img src="https://img.shields.io/badge/Supported_Languages-16_Languages-8b5cf6?style=for-the-badge&logo=codeforces" alt="Languages"></a>
  <a href="https://legitauth.site"><img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-f59e0b?style=for-the-badge" alt="Platform"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License"></a>
</p>

---

## 📌 Table of Contents

- [About LegitAuth](#-about-legitauth)
- [Key Features](#-key-features)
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

**[LegitAuth](https://legitauth.site)** is a **Premium, Affordable & Safe** cloud authentication and software licensing platform designed to replace outdated or insecure auth solutions. With built-in zero-trust Hardware ID (HWID) locking, anti-tamper protection, real-time license management, encrypted API communication, and automated loader stubs, LegitAuth helps developers monetize and safeguard their applications worldwide without running complex backend infrastructure.

- **Founded:** 2025
- **Founder, Owner & Developer:** **Bittu Kumar** (India 🇮🇳)
- **Mission:** Helping developers secure and protect their software with enterprise-grade protection at honest, community-friendly pricing.

### 🌐 Useful Links
- **Official Website:** [https://legitauth.site](https://legitauth.site)
- **About LegitAuth:** [https://legitauth.site/about](https://legitauth.site/about)
- **Developer Documentation:** [https://legitauth.site/docs](https://legitauth.site/docs)
- **SDK Reference Portal:** [https://legitauth.site/SDK-documentation](https://legitauth.site/SDK-documentation)
- **AI Docs (`llms.txt`):** [https://legitauth.site/llms.txt](https://legitauth.site/llms.txt)
- **Reseller & Creator Portal:** [https://legitauth.site/login](https://legitauth.site/login)
- **Discord Community:** [https://discord.gg/Q32Fg9XFpd](https://discord.gg/Q32Fg9XFpd)

---

## ✨ Key Features

- 🔒 **Universal HWID Locking** — Prevents key sharing by locking each license to the user's hardware signature (Motherboard, CPU, BIOS UUID, and MAC address).
- ⚡ **Sub-50ms API Response Time** — High-velocity global edge network ensures instant user authentication without app lag.
- 🛡️ **Anti-Tamper & Memory Vault** — Cloud payload delivery allows running your sensitive EXEs and DLLs directly from secure memory without touching disk.
- 👥 **Role-Based Management** — Multi-tier manager and reseller system with custom credit balances and permission toggles.
- 🤖 **Discord Bot Integration** — Redeem keys, check user subscription status, and grant Discord server roles automatically.
- 📦 **16 Official Language SDKs** — Plug-and-play wrappers with identical easy-to-use APIs across all major languages.

---

## 📦 Supported Languages & SDKs

All official SDK files are located in the [`sdk/`](sdk/) directory:

| Language | SDK File | Example Folder | Status |
| :--- | :--- | :--- | :--- |
| **C# (.NET Framework / .NET 6+)** | [`LegitAuth.cs`](sdk/LegitAuth.cs) | [`legitauth-examples/csharp/`](legitauth-examples/csharp/) | 🟢 Stable |
| **C++ (VS / MinGW / Clang)** | [`LegitAuth.hpp`](sdk/LegitAuth.hpp) | [`legitauth-examples/cpp/`](legitauth-examples/cpp/) | 🟢 Stable |
| **Python (3.8+)** | [`legitauth.py`](sdk/legitauth.py) | [`legitauth-examples/python/`](legitauth-examples/python/) | 🟢 Stable |
| **Node.js / JavaScript** | [`legitauth.js`](sdk/legitauth.js) | [`legitauth-examples/nodejs/`](legitauth-examples/nodejs/) | 🟢 Stable |
| **Java** | [`LegitAuth.java`](sdk/LegitAuth.java) | [`sdk/`](sdk/) | 🟢 Stable |
| **Kotlin** | [`LegitAuth.kt`](sdk/LegitAuth.kt) | [`sdk/`](sdk/) | 🟢 Stable |
| **Rust** | [`legitauth.rs`](sdk/legitauth.rs) | [`sdk/`](sdk/) | 🟢 Stable |
| **Go (Golang)** | [`legitauth.go`](sdk/legitauth.go) | [`sdk/`](sdk/) | 🟢 Stable |
| **PHP** | [`LegitAuth.php`](sdk/LegitAuth.php) | [`sdk/`](sdk/) | 🟢 Stable |
| **Ruby** | [`legitauth.rb`](sdk/legitauth.rb) | [`sdk/`](sdk/) | 🟢 Stable |
| **Dart / Flutter** | [`legitauth.dart`](sdk/legitauth.dart) | [`sdk/`](sdk/) | 🟢 Stable |
| **Swift** | [`LegitAuth.swift`](sdk/LegitAuth.swift) | [`sdk/`](sdk/) | 🟢 Stable |
| **PowerShell** | [`LegitAuth.ps1`](sdk/LegitAuth.ps1) | [`sdk/`](sdk/) | 🟢 Stable |
| **AutoHotkey (AHK)** | [`LegitAuth.ahk`](sdk/LegitAuth.ahk) | [`sdk/`](sdk/) | 🟢 Stable |
| **Windows Batch** | [`legitauth.bat`](sdk/legitauth.bat) | [`sdk/`](sdk/) | 🟢 Stable |

---

## ⚡ Quick Start Integration

### 1. C# (.NET) Example
Add [`LegitAuth.cs`](sdk/LegitAuth.cs) into your C# project:

```csharp
using System;
using LegitAuth;

class Program
{
    static void Main()
    {
        // 1. Initialize application
        LegitAuthApp.init(
            name: "YOUR_APP_NAME",
            ownerid: "YOUR_OWNER_ID",
            secret: "YOUR_APP_SECRET",
            version: "1.0"
        );

        // 2. Validate license key with HWID lock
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
Include [`LegitAuth.hpp`](sdk/LegitAuth.hpp) in your C++ executable:

```cpp
#include <iostream>
#include "LegitAuth.hpp"

int main()
{
    // 1. Initialize LegitAuth
    LegitAuth::LegitAuthApp app("YOUR_APP_NAME", "YOUR_OWNER_ID", "YOUR_APP_SECRET", "1.0");
    app.init();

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
Import [`legitauth.py`](sdk/legitauth.py) into your script:

```python
from legitauth import LegitAuth

# 1. Initialize LegitAuth
app = LegitAuth(
    name="YOUR_APP_NAME",
    owner_id="YOUR_OWNER_ID",
    secret="YOUR_APP_SECRET",
    version="1.0"
)

# 2. Check License
license_key = input("Enter License Key: ").strip()
if app.license(license_key):
    print(f"[+] Welcome, {app.user_data.get('username')}!")
    print(f"[+] Expires at: {app.user_data.get('expires_at')}")
else:
    print(f"[-] Access Denied: {app.response.get('message')}")
```

---

### 4. Node.js / JavaScript Example
Import [`legitauth.js`](sdk/legitauth.js):

```javascript
const { LegitAuth } = require('./legitauth');

const app = new LegitAuth({
    name: 'YOUR_APP_NAME',
    ownerId: 'YOUR_OWNER_ID',
    secret: 'YOUR_APP_SECRET',
    version: '1.0'
});

async function main() {
    const success = await app.license('LEGIT-XXXX-XXXX-XXXX');
    if (success) {
        console.log(`[+] Logged in as: ${app.userData.username}`);
    } else {
        console.log(`[-] Error: ${app.response.message}`);
    }
}

main();
```

---

## ⚙️ Dashboard Credentials Setup

To connect your software with LegitAuth:

1. Create an account or log in at **[https://legitauth.site/login](https://legitauth.site/login)**.
2. Go to the **Applications** tab in your dashboard.
3. Click **Create Application** and copy your credentials:
   - **App Name** (e.g., `MyProgram`)
   - **Owner ID** (Your unique creator ID)
   - **App Secret** (Keep this secure!)
   - **Version** (e.g., `1.0`)
4. Paste these values into your SDK initialization code.

---

## 📂 Repository Structure

```text
LegitAuth-SDK-Repo/
├── .github/
│   └── ISSUE_TEMPLATE/
│       ├── bug_report.md
│       └── feature_request.md
├── legitauth-examples/
│   ├── csharp/              # Standalone C# .NET console app example
│   │   ├── LegitAuthExample.csproj
│   │   ├── Program.cs
│   │   └── README.md
│   ├── cpp/                 # C++ Visual Studio / CMake sample
│   │   ├── CMakeLists.txt
│   │   ├── main.cpp
│   │   └── README.md
│   ├── python/              # Python 3 demo with requirements.txt
│   │   ├── example.py
│   │   ├── requirements.txt
│   │   └── README.md
│   └── nodejs/              # Node.js example with package.json
│       ├── index.js
│       ├── package.json
│       └── README.md
├── sdk/                     # Official ready-to-use SDKs (16 languages)
│   ├── LegitAuth.cs
│   ├── LegitAuth.hpp
│   ├── legitauth.py
│   ├── legitauth.js
│   ├── LegitAuth.java
│   └── ... (all languages)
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
- 💬 **Live Help & System Status:** [https://legitauth.site](https://legitauth.site) | [Discord Support](https://discord.gg/Q32Fg9XFpd)

---

## 📄 License

This repository is licensed under the [MIT License](LICENSE).
You are free to integrate these client SDKs into personal and commercial software.

**Built & Maintained by Bittu Kumar (India) — LegitAuth (Founded 2025)**
