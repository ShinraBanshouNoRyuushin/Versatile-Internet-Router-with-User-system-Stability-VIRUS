# VIRUS Architecture Deep-Dive

## 1. Zero-Kernel-Driver User-Space Packet Pipeline
VIRUS replaces legacy Windows Filtering Platform (WFP) Ring-0 redirectors with a 100% user-space L3 routing plane:
- **Packet Capture (`VIRUS-TUN`):** Managed by `sing-box` (`gVisor` L3 TUN stack over signed `wintun.dll 0.14.1`), eliminating `ProxifierDrv.sys` / `Fecf` non-paged kernel pool exhaustion.
- **Native `.ppx` Compiler (`src/ppx_config.hpp`, `src/singbox_bridge.hpp`):** Translates Proxifier v101/v102 XML profiles (`ProxyList`, `ChainList`, `RuleList`, `AdapterBinding`) into live Sing-box routing rules with `action: "sniff"` and Clash API telemetry (`/connections`).
- **Lock-Free Zero-Restart Rule Engine (`src/rule_engine.hpp`):** Atomic generation-stamped snapshots allow `< 1 ms` live rule mutations and `ACTIVE <-> DIRECT BYPASS` switching without dropping connections or restarting processes.
- **Adapter Binding & Automatic `[Kill Switch]` (`src/adapter_monitor.hpp`):** Monitors physical and virtual NICs via `GetAdaptersAddresses`, filters APIPA (`169.254.x.x`) and `UINT64_MAX` link-speed artifacts, pins physical uplinks via `IP_UNICAST_IF`, and automatically falls through to `Block` (`[Kill Switch]`) when a bound adapter goes Down.
- **User-System Stability Guard (`src/stability_guard.hpp`):** Tracks Private Bytes, Working Set, Handle Count, GDI, and USER objects live with bounded ring buffers and JobObject-guarded zero-orphan child teardown.
