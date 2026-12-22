# 🎯 CMSHunter — Advanced CMS Detection Framework

<div align="center">

![Version](https://img.shields.io/badge/version-2.0.0-blue.svg?style=for-the-badge)
![Go](https://img.shields.io/badge/go-1.22+-00ADD8.svg?style=for-the-badge&logo=go)
![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows-lightgrey.svg?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-green.svg?style=for-the-badge)

**Next-generation CMS fingerprinting and asset inventory engine.**

[Features](#-features) • [Installation](#-installation) • [Usage](#-usage) • [Output](#-output) • [Security](#-security)

---

```ascii
  ██████╗███╗   ███╗███████╗██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
 ██╔════╝████╗ ████║██╔════╝██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
 ██║     ██╔████╔██║███████╗███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
 ██║     ██║╚██╔╝██║╚════██║██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
 ╚██████╗██║ ╚═╝ ██║███████║██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
  ╚═════╝╚═╝     ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
```
**Developed by [BlackRootSec](https://github.com/BlackRootSec)**

</div>

## 🚀 Overview

**CMSHunter** is a high-performance, concurrent CMS detection framework built in Go. It is designed for security researchers and system administrators to perform rapid, safe, and accurate identification of web technologies across massive target lists.

### 💎 Key Features

- **⚡ Blazing Fast Concurrency**: Optimized worker-pool architecture capable of handling 1000+ threads with zero lag.
- **🔍 Deep Fingerprinting**: Weighted confidence scoring (0-100) across 40+ major CMS types.
- **🛡️ Security-First Design**: Built-in DNS validation, private IP blocking, and TLS verification.
- **📊 Real-time Analytics**: Live terminal progress reporting and instant result persistence.
- **📁 Multi-Format Output**: Structured JSONL, categorized TXT files, and a comprehensive summary report.
- **🔌 Advanced HTTP Tuning**: Intelligent connection pooling and per-host rate limiting.

---

## 🛠️ Installation

### 📥 Download Binaries
Grab the latest releases from the [dist/](dist/) folder:
- **Linux**: `dist/cmshunter`
- **Windows**: `dist/cmshunter.exe`

### 🏗️ Build from Source
```bash
# Clone the repository
git clone https://github.com/BlackRootSec/cmshunter.git
cd cmshunter

# Run the build script
bash scripts/build.sh
```

---

## 📖 Usage

### 🎮 Interactive Mode (Recommended)
Simply run the binary without flags for a guided setup:
```bash
./dist/cmshunter
```

### ⌨️ Command Line Mode
```bash
./cmshunter -file targets.txt -threads 100 -output ./results -strict
```

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-file` | Input text file (one target per line) | (None) |
| `-threads` | Number of concurrent workers | `10` |
| `-output` | Directory for scan results | `./output` |
| `-strict` | Enable high-precision detection mode | `false` |

---

## 📁 Output Structure

Results are automatically organized into a timestamped directory:

```text
results/20261221_120000/
├── wordpress.txt        # Verified WordPress targets
├── joomla.txt           # Verified Joomla targets
├── ips.txt              # Unified list of resolved IPs
├── unknown_targets.txt  # No CMS detected
├── results.jsonl        # Structured data for automation
├── scan.log             # Detailed operation logs
└── summary.txt          # 12-field performance statistics
```

---

## 🔒 Security Constraints

CMSHunter is built for **Authorized Asset Inventory** only.
- 🚫 **No Exploits**: Safe GET/HEAD probing only.
- 🚫 **No Brute Force**: Respects targets and prevents rate-limit triggers.
- 🚫 **Network Isolated**: Blocks loopback, link-local, and cloud metadata IPs.

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

**Developed with ❤️ by BlackRootSec**

---
<div align="center">
  <sub>© 2026 BlackRootSec. Released under the MIT License.</sub>
</div>
