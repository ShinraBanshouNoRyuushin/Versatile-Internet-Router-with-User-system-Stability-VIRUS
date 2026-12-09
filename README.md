<div align="center">

<img src="docs/assets/hero-banner.svg" alt="VIRUS Traffic Router Banner" width="100%"/>

<br/>

[![Latest Release](https://img.shields.io/github/v/release/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS?style=for-the-badge&color=10b981&label=Release)](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/latest)
[![Windows CI + LBBDSA](https://img.shields.io/github/actions/workflow/status/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/ci_build_and_lbbdsa.yml?branch=Master&style=for-the-badge&logo=githubactions&logoColor=white&label=Windows%20CI%20%2B%20LBBDSA)](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/actions/workflows/ci_build_and_lbbdsa.yml)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20Native-0078D6?style=for-the-badge&logo=windows11&logoColor=white)](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/latest)
[![Kernel Drivers](https://img.shields.io/badge/WFP%20Kernel%20Drivers-0%20(100%25%20User--Space)-06b6d4?style=for-the-badge)](#-why-virus-exists)
[![License](https://img.shields.io/github/license/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS?style=for-the-badge&color=10b981)](LICENSE)

<p align="center">
  <strong>Versatile Internet Router with User-system Stability (VIRUS)</strong><br/>
  Leak-free native <strong>C++23</strong> Windows traffic router delivering <strong>Proxifier v4 GUI &amp; <code>.ppx</code> XML parity</strong>, powered behind the scenes by <strong>Sing-box <code>v1.14.8</code> (<code>gVisor</code> L3 TUN + signed <code>wintun.dll</code>)</strong> — with <strong>ZERO custom WFP kernel drivers</strong>.
</p>

[One-Liner Install](#-one-liner-windows-installation) •
[GUI Showcase](#-live-gui-showcase-windows-vm-verified) •
[Key Features](#-key-features) •
[Architecture](#-architecture) •
[Adapter Binding &amp; Kill Switch](#-adapter-binding--automatic-kill-switch) •
[Windows VM LBBDSA](#-live-windows-vm-lbbdsa-verification) •
[Version History](#-version-history--live-interactive-diffs) •
[Build From Source](#-build-from-source)

</div>

---

## 🎯 Why VIRUS Exists

Legacy Windows Filtering Platform (WFP) proxy redirectors (such as `ProxifierDrv.sys` using `ALE_CONNECT_REDIRECT`) can leak millions of non-paged `Fecf` contexts inside Windows `netio.sys` (`~93 MB/day` of non-paged kernel pool, un-reclaimable without a full reboot).

**VIRUS (`VIRUS.exe`)** eliminates Ring-0 WFP redirection completely while preserving the exact **Proxifier v4** workflow and `.ppx` profile ecosystem:

- **0 Custom WFP Kernel Drivers (`0` `Fecf` Kernel Pool Risk):** 100% user-space packet capture via **Sing-box `v1.14.8`** (`gVisor` L3 TUN over signed `wintun.dll 0.14.1`) paired with bounded in-memory ring buffers (`2,000` closed connections, `5,000` log entries).
- **Zero-Restart Hot-Switching (`< 1 ms`):** Add, edit, reorder, or disable rules, toggle `Mode: ACTIVE` ↔ `Mode: DIRECT BYPASS`, or load `.ppx` profiles live without restarting VIRUS, Sing-box, or routed applications.
- **Native `.ppx` → Sing-box Compiler + Clash API Telemetry:** Compiles Proxifier `.ppx` rules, proxy servers, proxy chains, and adapter bindings directly into Sing-box routing rules and polls the local Clash API (`/connections`) to populate live Connections, Traffic Graph, Statistics, and Endpoint Logs system-wide.
- **Network Adapter Binding &amp; Automatic `[Kill Switch]`:** Bind any rule directly to a specific physical or virtual adapter (`Direct via Adapter: <name>`, e.g., `DPI Circumvention` or `Wi-Fi Adapter`). If that adapter goes down, VIRUS automatically falls through to `Block` (`[Kill Switch]`) so traffic never leaks onto an unintended uplink.
- **Always Up &amp; Persistent:** Embedded Windows UAC `requireAdministrator` manifest, Windows JobObject-guarded Sing-box watchdog, automatic physical uplink failover (`IP_UNICAST_IF` pinning, APIPA `169.254.x.x` filtering), persistent `virus_settings.ini`, non-destructive read-only `Load .ppx`, and default-on `virus_live.log`.

---

## ⚡ One-Liner Windows Installation

Run this single command in **Windows PowerShell** to automatically fetch and extract the latest permanent Win64 release (`VIRUS.exe`, `sing-box.exe`, and `wintun.dll` included):

```powershell
$r = Invoke-RestMethod "https://api.github.com/repos/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/latest"; $a = $r.assets | Where-Object { $_.name -like "VIRUS_*_Win64.zip" } | Select-Object -First 1; $z = Join-Path $env:TEMP $a.name; Invoke-WebRequest -Uri $a.browser_download_url -OutFile $z; Expand-Archive -Path $z -DestinationPath "$PWD\VIRUS_Latest" -Force; Remove-Item $z -Force; Write-Host "Ready ($($r.tag_name)): $PWD\VIRUS_Latest\VIRUS.exe" -ForegroundColor Green
```

> **First Launch:** Double-click `VIRUS.exe` — its embedded UAC manifest prompts cleanly for Administrator privileges so the user-space `VIRUS-TUN` (`wintun.dll` + `sing-box`) interface activates immediately.

---

## 🖥️ Live GUI Showcase (Windows VM Verified)

Every screenshot below was captured live on a clean-room **GitHub Actions `windows-latest` VM** during LBBDSA verification of `v1.3.0`:

<p align="center"><img src="docs/assets/demo.gif" alt="VIRUS Live Windows VM Walkthrough" width="88%"/></p>

| Active Proxifier Routing &amp; Live Traffic Graph | Live Adapters &amp; Uplink Monitor (`VIRUS-TUN` + Virtual Adapters) |
| :---: | :---: |
| ![Active Routing](docs/assets/screenshots/01_main_active_routing.png) | ![Adapters &amp; Uplink](docs/assets/screenshots/03_main_adapters_tab.png) |
| **Proxy Servers &amp; Chains (+ Live Proxy Checker)** | **Adapter & GreenDPI Settings (Live Zero-Restart + Adapter Binding)** |
| ![Proxy Servers](docs/assets/screenshots/04_dlg_proxy_servers.png) | ![Adapter & GreenDPI Settings](docs/assets/screenshots/05_dlg_adapter_dpi_settings.png) |

---

## ✨ Key Features

| Subsystem | Implementation |
| :--- | :--- |
| **Proxifier `.ppx` XML Engine** | Full bidirectional `.ppx` v101/v102 parser &amp; writer (`ProxyList`, `ChainList`, `RuleList`, `Options`, `AdapterBinding`) with strictly read-only `Load .ppx` (`src/ppx_config.hpp`) |
| **Lock-Free Zero-Restart Rule Engine** | Generation-stamped atomic rule snapshots with wildcard app/host/port matching, CIDR support, and `< 1 ms` hot-switching (`src/rule_engine.hpp`) |
| **Sing-box `v1.14.8` + Wintun Bridge** | Compiles `.ppx` rules/proxies/chains/adapter-bindings natively into `sing-box` `gVisor` L3 TUN, streams live stdout/stderr, and polls Clash API `/connections` (`src/singbox_bridge.hpp`) |
| **Local Mixed Proxy &amp; Router** | Native Win64 SOCKS4/4a/5 &amp; HTTP `CONNECT` engine on `127.0.0.1:10808` with `IP_UNICAST_IF` physical uplink pinning (`src/router_engine.hpp`, `src/proxy_client.hpp`) |
| **Adapter &amp; Uplink Monitor** | Live NIC telemetry (`GetAdaptersAddresses`), APIPA `169.254.x.x` rejection, `UINT64_MAX` link-speed sanitization, and `Virtual Up` detection for TUN/TAP interfaces (`src/adapter_monitor.hpp`) |
| **User-System Stability Monitor** | Real-time Win32 Private Bytes, Working Set, Handle Count, GDI/USER object tracking, bounded ring buffers, and JobObject-guarded teardown (`src/stability_guard.hpp`) |
| **Proxifier v4 Native Win32/GDI+ GUI** | Connections ListView, Blue/Green/White Traffic Graph, Statistics &amp; Adapters tabs, color-coded Output log, Proxy/Rule/Name Resolution dialogs, UAC + Common Controls v6 manifest, and System Tray icon (`src/gui_main.hpp`, `src/gui_dialogs.hpp`, `src/main.cpp`, `src/virus.rc`, `src/virus.manifest`) |
| **Persistent State &amp; Live Logging** | Auto-persists `virus_settings.ini`, reloads last active `.ppx` profile on startup, and writes default-on `virus_live.log` with full buffer backfill (`src/app_settings.hpp`) |

---

## 🏗 Architecture

```text
  Windows Applications (Browsers, Games, Terminals, System Tools)
         │                                            │
         ▼ (Global User-Space L3 Capture)             ▼ (Optional Direct Local Proxy)
  VIRUS-TUN (Sing-box v1.14.8 gVisor + signed wintun.dll — 0 WFP Drivers)
         │                                            │
         ├── Native Compiled .ppx Rules & Chains      └── 127.0.0.1:10808 Mixed Proxy
         ├── Clash API /connections Telemetry ──────────► VIRUS.exe Win32/GDI+ GUI
         │                                                (Connections, Graph, Output Log)
         ▼
  Egress Decision (Zero-Restart Hot-Swappable):
   ├── Direct (IP_UNICAST_IF ──► Active Physical Uplink NIC)
   ├── Direct via Adapter: <name> (bind_interface ──► Specific NIC, or [Kill Switch] Block if Down)
   ├── Proxy / Chain (SOCKS4 / SOCKS5 / HTTP / HTTPS)
   └── Block (Immediate Clean Reject)
```

---

## 🔒 Adapter Binding &amp; Automatic `[Kill Switch]`

VIRUS extends standard Proxifier rules with native **Network Adapter Binding**:

1. Open **Rules** → **Add / Edit** and choose **Action: `Direct via Adapter: <Adapter Name>`** (for example, `DPI Circumvention`, `Wi-Fi Adapter`, or a VPN/Wintun interface).
2. VIRUS compiles the rule directly into Sing-box with `bind_interface` targeting that exact adapter.
3. **Automatic `[Kill Switch]` Fail-Safe:** If the bound adapter disconnects or goes Down, VIRUS automatically switches that rule's egress to **`Block`** (`[Kill Switch]`) and logs the transition live in `Output` — preventing accidental IP/traffic leaks onto your default physical uplink until the bound adapter returns.

---

## 🧪 Live Windows VM LBBDSA Verification

Every commit and release is compiled and audited end-to-end on **GitHub Actions `windows-latest` (Administrator)** via [`tests/lbbdsa_windows_harness.py`](tests/lbbdsa_windows_harness.py) with **0 CI warning/error annotations**:

| LBBDSA Gate (`v1.3.0` — [Run 48246412054](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/actions/runs/48246412054)) | Verified Result |
| :--- | :--- |
| **Native Win64 C++23 Build (`-Wall -Wextra`)** | `0` errors, `0` warnings, `0` CI annotations |
| **Native Unit Test Suite (`test_virus_core.exe`)** | `100% PASS` (`.ppx` XML, rule engine, adapter binding, settings, kill switch) |
| **Live `VIRUS-TUN` Virtual Adapter (`wintun.dll` + `sing-box v1.14.8`)** | **PASS** — `VIRUS-TUN` (`100 Gbps`, `Status: Up`) active, `0` custom WFP kernel drivers |
| **Zero-Restart Hot-Shift (`Direct -> SOCKS5 -> Bypass -> Active -> Block`)** | **PASS** — `44` SOCKS5 hits, `VIRUS.exe` PID &amp; `sing-box.exe` PID unchanged |
| **40-Connection Burst &amp; Resource Leak Audit** | **PASS** — Private `3.81 → 4.11 MB`, Handles `278 → 279`, GDI `47 → 47`, USER `46 → 46` |
| **Persistence &amp; Logging (`virus_settings.ini` + `virus_live.log`)** | **PASS** — Settings persisted &amp; live log verified |
| **Video-First Visual Audit (`virus_lbbdsa_walkthrough.mp4` + 8 PNGs)** | **PASS** — `0` visual defects (bundled in `LBBDSA_Evidence_v1_3_0.zip`) |
| **Zero-Orphan Process-Tree Teardown** | **PASS** — `0` lingering processes |

---

## 🕰️ Version History &amp; Live Interactive Diffs

`Master` projects strictly the latest production release (`v1.3.0`). Complete source-only snapshots of prior versions and 1-click native GitHub side-by-side diffs are maintained under the Control Division Hybrid Version-Timeline Standard:

- **Archived Version Index:** [`old-versions` branch](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/tree/old-versions)
- **Live Side-by-Side Diff (`v1.0.0` → Latest `v1.3.0`):** [`compare/history/v1.0.0..history/latest`](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/compare/history/v1.0.0..history/latest)
- **Full Changelog:** [`CHANGELOG.md`](CHANGELOG.md)

---

## 🔧 Build From Source

Requires **MSYS2 / MinGW-w64 GCC (C++23)** on Windows x64:

```bash
# Build VIRUS.exe (with embedded UAC + Common Controls v6 manifest & icon) and unit tests
make all

# Run the native C++23 unit test suite
./test_virus_core.exe
```

---

## 🛡️ Security, Contributing &amp; License

- **Deep Guides:** See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md), and [`SUPPORT.md`](SUPPORT.md).
- **Code of Conduct:** See [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- **Security Policy:** See [`SECURITY.md`](SECURITY.md) for responsible disclosure and zero-kernel-driver guarantees.
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) and our [Issue](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/issues) / Pull Request templates.
- **License:** Released under the [MIT License](LICENSE).

| [`v1.4.0`](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/tag/v1.4.0) | 2026-12-09 | [`history/v1.4.0`](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/tree/history/v1.4.0) | [`v1.3.0...v1.4.0`](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/compare/v1.3.0...v1.4.0) | Native sing-box DNS engine + `hijack-dns` (#22), loopback bind + `find_process` (#23), all 107 sing-box config params + `?` help (#24, #25), 107-param Windows VM matrix (#26) |
| `v1.5.0` | 2026-12-09 | `0a4874b` | TUN `172.16/12` self-exclusion fix & DNS direct detour (#27), VOID `Admin/SYSTEM/TI` Tri-Slider (#28), positive `log.enabled` + live `sing-box.log` (#29), graceful `CTRL_BREAK` Wintun teardown (#30), `14/14` Windows VM LBBDSA (#31) | [v1.5.0](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/tag/v1.5.0) |
