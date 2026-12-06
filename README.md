<div align="center">

<img src="src/resources/9ns-mark.svg" alt="9NS Logo" width="128" height="128">

# 9NS

**Advanced System DNS Client for Windows**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20(x64)-blue.svg)](#requirements)
[![C++](https://img.shields.io/badge/C%2B%2B-17-00599C.svg?logo=c%2B%2B)](#build)
[![Qt](https://img.shields.io/badge/Qt-6.5%2B-41CD52.svg?logo=qt)](#build)
[![Protocols](https://img.shields.io/badge/Protocols-DoH%20%7C%20DoT%20%7C%20DoQ%20%7C%20ODoH%20%7C%20DNSCrypt-purple.svg)](#features)
[![License](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)

</div>

## Overview

**9NS** is a DNS client, proxy, and routing engine for Windows 10 and 11 (x64). It handles system DNS requests on local port 53 and routes them through configurable upstreams, encrypted transports, server pools, and filtering rules.

For installation, upgrades, unattended setup, repair, and removal, see the **[Installation and Uninstallation Guide](install.md)**.

## Features

- **Encrypted DNS:** DNS over HTTPS (DoH), DNS over TLS (DoT), DNS over QUIC (DoQ), DNSCrypt, and Oblivious DoH (ODoH); plain DNS is also available.
- **Resolver selection:** Configure upstream servers and pools using failover, fastest-server, round-robin, or random selection.
- **Rules and filtering:** Route or block domains by pattern, query type, and network interface; import hosts-formatted files and blocklists.
- **DNSSEC:** Validate secure upstream responses and report secure, insecure, bogus, or indeterminate results.
- **Privacy controls:** Dual-stack loopback, multi-homed leak mitigation, and a watchdog that can restore adapter DNS after an unexpected shutdown.
- **Query tools:** Browse live query history, inspect decoded and raw packet details, search and filter results, and review latency.
- **Resolver browser:** Search public resolvers and relays, benchmark latency, sort and filter entries, and import Markdown, CSV, or TXT lists. Imported lists replace the displayed catalog until refreshed from the web.
- **Optional integrations:** Run a Windows background service, enable the kernel DNS guard driver, or provide a loopback-only SOCKS/HTTP CONNECT forwarding proxy.

See [features.md](features.md) for the full feature reference, including protocol details, interface tools, resolver imports, and proxy limitations.

## Requirements

- Windows 10 or 11, 64-bit x64.
- Administrator rights to run the application because it manages local DNS and adapter settings.
- The optional kernel driver requires the Windows Driver Kit and a trusted signing certificate or test-signing configuration.

## Build

Build from an MSYS2 UCRT64 shell with CMake, Ninja, Qt 6.5+, OpenSSL, libsodium, and nlohmann-json:

```bash
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=<msys64>/ucrt64
cmake --build build-win
```

On Linux, [`scripts/setup-mxe-cross.sh`](scripts/setup-mxe-cross.sh) builds the MXE Qt dependencies, cross-compiles the application and tests, and runs CTest under Wine. See [CONTRIBUTING.md](CONTRIBUTING.md) for build, test, and packaging details.

## Configuration

The application configuration is stored at `%ProgramData%\9NS\config.json`. Optional proxy settings and a complete example are documented in [`src/config/config.example.json`](src/config/config.example.json).

The resolver browser synchronizes with the official [DNSCrypt public resolvers and relays repository](https://github.com/DNSCrypt/dnscrypt-resolvers). User imports accept Markdown (`.md`/`.markdown`), CSV, and TXT files, up to 8 MiB; each record must include a valid `sdns://` stamp.

## Installation and removal

The native setup wizard and command-line installer support installation, upgrades, repair, and uninstall. For prerequisites, command-line options, data-retention behavior, and recovery notes, consult [install.md](install.md).
## Donate

9NS is free, open-source software. If it has earned a place on your machine, a Bitcoin
donation keeps it maintained.

**BTC (Native SegWit / bech32):**

```
bc1qe0fg8qsc6n7ffke22qz38727e0nxnersq0en2u
```

The same address is reachable in the app under **About 9NS** and from the **Donate**
button in the Public Resolvers browser.

---
## License

9NS is licensed under the GNU Affero General Public License v3.0. See [LICENSE](LICENSE) for details.
