# Versatile Internet Router with User-system Stability (VIRUS)

**VIRUS** is a leak-free, native **C++23** Windows traffic router built with **Proxifier v4 GUI & `.ppx` XML configuration parity**, powered behind the scenes by **Sing-box (`gVisor` user-space L3 TUN over signed `wintun.dll`)** and a **zero-restart C++23 rule & proxy engine** — with **ZERO custom WFP kernel drivers**.

## Why VIRUS Exists
Legacy WFP proxy redirectors (`ProxifierDrv.sys` via `ALE_CONNECT_REDIRECT`) can leak millions of non-paged `Fecf` contexts inside Windows `netio.sys` (`~93 MB/day`, un-reclaimable without a full reboot). **VIRUS** eliminates Ring-0 WFP redirection completely:
- **0 custom WFP kernel drivers** — 100% user-space connection state with bounded ring buffers (`2,000` closed connections, `5,000` log entries).
- **Zero-Restart Hot-Switching** — add/edit/reorder rules, toggle Direct Bypass, or load `.ppx` profiles in `< 1 ms` without restarting VIRUS, Sing-box, or routed applications.
- **Always Up & Active** — Windows JobObject-guarded Sing-box watchdog + automatic physical uplink failover (`IP_UNICAST_IF` pinning, APIPA `169.254.x.x` filtering).
- **Proxifier v4 Interface & `.ppx` Compatibility** — live Connections table, real-time Blue/Green/White Traffic Graph, Statistics & Live Adapters/Uplink tabs, color-coded Output log, Proxy Servers & Chains (+ live Proxy Checker), Proxification Rules, Name Resolution, and System Tray icon.

## Building from Source (Windows MinGW-w64 C++23)
```bash
make all
./test_virus_core.exe
```

## Architecture
```
[Windows Apps] ──▶ [VIRUS-TUN (Sing-box gVisor, 100% User-Space)] ──▶ [VIRUS C++23 Zero-Restart Rule Engine (127.0.0.1:10808)]
                                                                               │
                 ┌─────────────────────────────────────────────────────────────┴──────────────────────────────┐
                 ▼                                                                                            ▼
       Direct (IP_UNICAST_IF -> Physical Uplink NIC)                                  Proxy / Chain (SOCKS4/5, HTTP/S, Sing-box)
```

## License
MIT License — see [LICENSE](LICENSE).
