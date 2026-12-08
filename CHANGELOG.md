# Changelog

## [1.0.0] - 2026-12-08
### Added
- Native C++23 Proxifier `.ppx` XML profile parser & serializer (`src/ppx_config.hpp`) (#1)
- Lock-free/shared-mutex zero-restart Proxification Rule Engine with wildcards, CIDR, IPv4 ranges, port ranges, `%ComputerName%`, and Connection Loop Detection (`src/rule_engine.hpp`) (#1)
- User-space Sing-box `v1.14.8` (`gVisor` L3 TUN over signed `wintun.dll`) bridge with JobObject zero-orphan guard and auto-restart watchdog (`src/singbox_bridge.hpp`) (#2)
- Adaptive Windows Network Adapter & Physical Uplink Failover Monitor (`src/adapter_monitor.hpp`) and User-System Stability Self-Check (`src/stability_guard.hpp`) (#2)
- Proxifier v4-faithful Win32/GDI+ GUI with Connections table, live Blue/Green/White Traffic Graph, Statistics + Adapters/Uplink tabs, color-coded Output Log, Status Bar, System Tray Icon, and modal Proxy Servers / Chains / Rules / Name Resolution dialogs (`src/gui_main.hpp`, `src/gui_dialogs.hpp`) (#3)
- Node-24 Windows VM CI/CD pipeline & Video-First LBBDSA verification harness (`.github/workflows/ci_build_and_lbbdsa.yml`, `tests/lbbdsa_windows_harness.py`) (#4)
