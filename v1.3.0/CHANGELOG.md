# Changelog

## [1.3.0] - 2026-12-09
### Fixed
- **Zero-Manual-Proxy Transparent TUN -> GreenDPI Routing (#17, #19):** Replaced `route.default_interface` with `route.auto_detect_interface: true` (while keeping explicit `bind_interface` on `direct` and physical `adapter-N` outbounds) so `sing-box` dials `virus-dpi` (`127.0.0.1:10808`) natively over Windows Loopback instead of failing on the physical NIC. Apps routed to `VIRUS-TUN` now receive automatic DPI circumvention with **zero** manual proxy IP:Port configuration.
- **Case-Insensitive Windows Process Matching (#18):** Replaced case-sensitive `process_name` with case-insensitive `process_path_regex` (`(?i)(^|[\\/])taiga\.exe$`) across loop-guard and all `.ppx` process rules (supporting `Taiga.exe` vs `taiga.exe` and wildcards).
- **Embedded Multi-Resolution `VIRUS.exe` File, Taskbar & Tray Icon (#20):** Added custom multi-resolution (`16–256 px`) `src/virus.ico` embedded as resource `1` in `src/virus.rc` and wired via `LoadImageW` into `hIcon`, `hIconSm`, and System Tray `nid_.hIcon`.
- **Wintun Teardown Reliability (#19):** Increased `terminate_child()` Wintun release pause to `500 ms` and clarified the optional RFC 8446 TLS Record-Layer Split toggle in Adapter & DPI Settings.

## [1.2.0] - 2026-12-09
### Added
- **Merged GreenDPI-Circumvention (`src/dpi_engine.hpp`, `src/dns_resolver.hpp`, #13):** Integrated surgical 2–3 segment TLS ClientHello SNI-midpoint fragmentation (safe for 2.2 KB Post-Quantum ML-KEM key shares), optional RFC 8446 TLS record-layer split, HTTP `Host` header split, and RFC 8484 WinHTTP Encrypted DNS-over-HTTPS (`1.1.1.1` / `8.8.8.8`) enabled **by default** directly inside VIRUS — eliminating dual-Wintun collisions.
- **Adapter & GreenDPI Settings Dialog (`Profile -> Adapter & DPI Settings...` + Toolbar Button, #14):** Full live configuration of virtual adapter enable/disable, custom adapter name, IPv4/IPv6 CIDR, MTU (`1280–9000`), TUN stack (`mixed` / `system` / `gvisor`), Auto Route, Strict Route, Protocol Sniffing, Exclude CIDRs, DPI fragmentation controls, and Primary/Fallback DoH servers, all persisted atomically in `virus_settings.ini`.

### Fixed
- **VIRUS Virtual Adapter Visible in Proxification Rules (#15):** Removed the `is_virus_tun` filter in `show_rule_edit_dialog()` and pinned VIRUS's own adapter (`VIRUS-TUN [VIRUS DPI TUN]`) at the top of the Rule Action dropdown so applications can explicitly route through VIRUS's DPI TUN.
- **Resilient Mixed TUN Stack, Physical Uplink Pinning & Clean Logs (#12):** Eliminated dual-TUN `endpoint not connected` / `connection timed out` routing failures by defaulting to `mixed` stack, pinning the active physical uplink via `default_interface`/`bind_interface`, routing Direct + VIRUS-adapter + legacy `"DPI Circumvention"` rules through the local `virus-dpi` outbound, adding a 250 ms Wintun handle release pause on reload, and stripping raw ANSI color escape codes from `sing-box` logs (`disable_color: true` + `strip_ansi()`).

## [1.1.0] - 2026-12-09
### Fixed & Added
- **UAC Elevation Manifest (`src/virus.manifest`, #9):** Embedded `requireAdministrator` + Common Controls v6 + Per-Monitor DPI manifest into `VIRUS.exe` so `VIRUS-TUN` (`wintun.dll` + `sing-box v1.14.8`) launches active immediately on Windows 10/11 without falling back to `TUN Standby (Needs Admin)`. Added `File -> Restart as Administrator`.
- **Native Sing-box `.ppx` Rule Compiler & Clash API Live Telemetry (#9):** Compiled `.ppx` rules (per-app `process_name`, domains, wildcards like `10.77.0.* -> 10.77.0.0/24`, port ranges, `Block -> reject`, `Proxy`, `Chain`, and `bind_interface`) directly into `sing-box v1.14.8` with `action: "sniff"`, captured `sing-box` stdout/stderr into Output log, and polled Clash API `/connections` so real system-wide TCP/UDP traffic populates Connections, Traffic Graph, Statistics, and Output Log.
- **Persistent Settings & Non-Destructive `.ppx` Loading (`src/app_settings.hpp`, #8):** Added atomic `virus_settings.ini` persistence (auto-reloads last active `.ppx` profile, log level, log-to-file state, Direct Bypass state, Always on Top, active tab, and window geometry). Fixed `Load .ppx` so it NEVER overwrites the user's original `.ppx` file; added `File -> Save Profile`; enabled `virus_live.log` by default with automatic in-memory log backfill.
- **Network Adapter Binding & Automatic Kill Switch Fallthrough (#10):** Added `Direct via Adapter: <name>` (`<Action type="Direct" interface="..."/>`) in Rule Editor, Rule Engine, and Sing-box compiler. When a bound adapter goes Down, its rule is automatically skipped so `[Kill Switch]` `Block` rules engage immediately.
- **Adapter Speed, Virtual Role & Repaint Polish (#11):** Fixed disconnected NIC `UINT64_MAX` (`184467440...`) speed display (`-`), detected `IF_TYPE_PROP_VIRTUAL` / `tunnel` adapters (`DPI Circumvention` -> `Virtual Up`), and added `WS_CLIPSIBLINGS` + clean resize invalidation to eliminate the `Output` header black-bar repaint artifact.

## [1.0.0] - 2026-12-08
### Added
- Native C++23 Proxifier `.ppx` XML profile parser & serializer (`src/ppx_config.hpp`) (#1)
- Lock-free/shared-mutex zero-restart Proxification Rule Engine with wildcards, CIDR, IPv4 ranges, port ranges, `%ComputerName%`, and Connection Loop Detection (`src/rule_engine.hpp`) (#1)
- User-space Sing-box `v1.14.8` (`gVisor` L3 TUN over signed `wintun.dll`) bridge with JobObject zero-orphan guard and auto-restart watchdog (`src/singbox_bridge.hpp`) (#2)
- Adaptive Windows Network Adapter & Physical Uplink Failover Monitor (`src/adapter_monitor.hpp`) and User-System Stability Self-Check (`src/stability_guard.hpp`) (#2)
- Proxifier v4-faithful Win32/GDI+ GUI with Connections table, live Blue/Green/White Traffic Graph, Statistics + Adapters/Uplink tabs, color-coded Output Log, Status Bar, System Tray Icon, and modal Proxy Servers / Chains / Rules / Name Resolution dialogs (`src/gui_main.hpp`, `src/gui_dialogs.hpp`) (#3)
- Node-24 Windows VM CI/CD pipeline & Video-First LBBDSA verification harness (`.github/workflows/ci_build_and_lbbdsa.yml`, `tests/lbbdsa_windows_harness.py`) (#4)
