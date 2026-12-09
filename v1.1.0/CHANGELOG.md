# Changelog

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
