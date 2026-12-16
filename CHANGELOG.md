# Changelog

## [1.6.1] — 2026-12-16
### Fixed
- **Post-Sleep Windows Resume Recovery (#44):** Added `WM_POWERBROADCAST` (`PBT_APMSUSPEND`, `PBT_APMRESUMEAUTOMATIC`, `PBT_APMRESUMESUSPEND`) handling in `src/gui_main.hpp` + debounced `RouterEngine::on_system_suspend()` / `on_system_resume()`, wake-settle uplink polling (up to 6s for Wi-Fi/DHCP), forced `SingBoxBridge::reload(..., force_restart=true)` so Wintun routes, gVisor netstack sockets, and Go's HTTP/2 DoH pool are cleanly recycled even when the same NIC wakes with identical IP/name, plus `POST /api/power/resume` control endpoint.
- **Post-Quantum Multi-Segment TLS ClientHello Reassembly (#45):** Added bounded 16 KiB TLS ClientHello reassembly (`DpiEngine::expected_tls_client_hello_size()`) in `RouterEngine::handle_client()` prior to `DpiEngine::send_payload_with_dpi()`, fixing SNI-midpoint DPI circumvention for modern Chrome/Edge/Firefox `X25519MLKEM768` (~1.8–2.0 KB) ClientHellos split across `VIRUS-TUN`'s 1,380-byte MSS on `release-assets.githubusercontent.com` and strict CDNs.
- **Full TCP Half-Close (`FIN`) Relay Support (#46):** Replaced abrupt bidirectional teardown on single-sided `recv() == 0` with a proper `client_eof`/`remote_eof` directional `shutdown(..., SD_SEND)` relay state machine, `SO_KEEPALIVE`, and 64 KiB relay buffer to eliminate `endpoint not connected` aborts on CDN downloads and HTTP redirects.
- **Multi-IP DoH Failover & IPv6 Unicast Interface Pinning (#47):** Upgraded `EncryptedDnsResolver` with `extract_all_ipv4_from_dns_response()` and `resolve_ipv4_all()` for multi-edge CDN failover (e.g., Fastly's 4 IPs for `release-assets.githubusercontent.com`), added `IPV6_UNICAST_IF` pinning for `AF_INET6` sockets in `src/proxy_client.hpp`, and added immediate `AdapterMonitor::refresh_now()` when `bind_if == 0`.
- **Windows VM LBBDSA & Regression Coverage (#48):** Added C++23 unit tests and live Windows VM tests covering PQ multi-segment ClientHello reassembly, TCP half-close relay, live HTTPS to `release-assets.githubusercontent.com`, and live `/api/power/resume` wake recovery.

## [1.6.0] - 2026-12-09
### Added
- **Per-Process Application Icons in Connections ListView (#35):** Attached a cached 16×16 `HIMAGELIST` (`LVSIL_SMALL`) to `lv_conns_` extracting live executable icons via `SHGetFileInfoW` from sing-box `processPath` / local PID / `SearchPathW`, with a clean Windows `.exe` fallback icon.
- **100% GreenTunnel / GreenDPI-Circumvention Options (#37):** Incorporated every option exposed by `GreenDPI-Circumvention` into `AppSettings` (`virus_settings.ini`), the upgraded `Adapter & GreenDPI Settings — VIRUS` dialog, `EncryptedDnsResolver`, `RouterEngine`, and `SingBoxBridge`: Bind Host/Port, HTTPS-Only (`--https-only`), Allow LAN (`0.0.0.0`), Windows System Proxy, Auto Firewall, Outbound IP, Silent Mode (`--silent`), DNS Mode (`doh` / `dot` / `plain` / `system`), DoT Host & Port, Plain UDP DNS Server, IP Family (`ipv4` / `ipv6` / `dual`), Strict Encrypted DNS, and DNS Cache Size.
- **Persistent `Close to System Tray` & `Minimize to System Tray` (#40):** Added checkable options in `View` and the System Tray menu backed by `close_to_tray` and `minimize_to_tray` in `virus_settings.ini`, intercepting `WM_CLOSE` (except `File -> Exit`) and `WM_SYSCOMMAND(SC_MINIMIZE)` while preserving maximized state on restore.
- **Interactive Hover & Pressed Toolbar Buttons (#41):** Upgraded the GDI+ toolbar and `Admin | SYSTEM | TI` tri-slider with `TrackMouseEvent` (`TME_LEAVE`), `WM_MOUSEMOVE`/`WM_MOUSELEAVE`/`WM_LBUTTONDOWN` capture, elevated hover/pressed gradients, and `IDC_HAND` cursor feedback.

### Fixed
- **Clean Rule, Adapter & Process Names (#36):** Implemented RFC 8259 `\uXXXX` JSON unescaping (eliminating `=u003e` mangling) and mapped internal sing-box rules/tags (`direct`, `virus-dpi`, `adapter-N`, `proxy-N`) to clean Proxifier-style rule names and friendly adapter/proxy names.
- **`View -> Show Statistics Tab` Window Restore Bug (#38):** Decoupled tray `"Show VIRUS"` (`IDM_TRAY_SHOW`) from `View -> Show Statistics Tab` (`IDM_VIEW_STATS`) so switching to Statistics never un-maximizes a maximized window.

### Removed
- **Redundant `File -> Restart as Administrator` Menu Entry (#39):** Removed now that the persistent `Admin | SYSTEM | TI` Tri-Slider handles privilege elevation directly.

### Verified (Windows VM LBBDSA #42)
- Verified end-to-end on `windows-latest` GitHub Actions VM: 963 C++23 core unit tests, 107/107 sing-box parameter matrix, live per-process icon `HIMAGELIST`, zero `u003e` mangling, all GreenTunnel options persisted & rendered, maximized-state preservation on `Show Statistics Tab`, `Close/Minimize to Tray`, and interactive toolbar hover PNG + MP4 evidence.

## [1.5.1] - 2026-12-09
### Fixed
- **Live Connections GUI Blank (`#32`):** Fixed `SingBoxBridge::poll_clash_connections()` hardcoding `{"id":"` when `sing-box v1.14.8` Clash API `/connections` serializes objects starting with `{"chains":[` (alphabetical Go JSON order). Extracted `parse_clash_connections_json()` to iterate any `{...}` object inside `"connections":[...]`, switched Clash polling to `HTTP/1.0` (avoiding chunked framing), and raised the response buffer limit to `4 MiB`.
- **Windows 11 TCP SYN Drops at `pre-match[0] => sniff` (`#33`):** Switched default `adapter_stack` / `tun.stack` from `mixed` (Windows `system` TCP NAT-back stack) to `gvisor` (full user-space TCP+UDP stack), added `settings_schema_version=2` auto-migration from `v1.5.0` `mixed` INIs, and added automatic Windows Defender Firewall inbound allow rule registration for `sing-box.exe`.
- **LBBDSA Verification (`#34`):** Added unit test against exact `sing-box v1.14.8` `/connections` JSON and live Windows VM assertion verifying `total_connections >= 1` during transparent TUN -> GreenDPI routing.

## [1.5.0] - 2026-12-09
### Fixed
- **TUN Subnet Self-Exclusion & DNS Routing Loop (#27):** Removed `172.16.0.0/12` from default `route_exclude_address` (which overlapped `VIRUS-TUN` `172.19.0.1/30` and its DNS peer `172.19.0.2:53`), added an automatic IPv4 CIDR overlap sanitizer + legacy `virus_settings.ini` auto-migration, and added `"detour": "direct"` to `dns-primary` and `dns-fallback`.
- **Restart as Administrator & Single-Instance Handover (#28):** Fixed `Restart as Administrator` failing due to single-instance mutex race by cleanly stopping `RouterEngine`/`SingBoxBridge` on relaunch and waiting up to 5 seconds for mutex release when `--relaunch` is passed.
- **0-Byte `sing-box.log` & Inverted `log.disabled` Checkbox (#29):** Replaced the confusing inverted `log.disabled` checkbox with positive `log.enabled` (`Enable Logging`, default `true`), auto-migrated legacy `sb_log.disabled` INI keys, fixed negative-boolean checkbox captions (`Yes (...)`), and added a live file-tailer thread so `sing-box.log` writes non-empty data on disk AND streams into VIRUS's Output pane.
- **Intermittent TUN Adapter Creation Failures & 15s Stalls (#30):** Spawned `sing-box.exe` with `CREATE_NEW_PROCESS_GROUP`, replaced immediate `TerminateProcess` with graceful `CTRL_BREAK_EVENT` teardown (2.5s `WintunCloseAdapter` release wait), and added pre-spawn cleanup of orphaned `sing-box.exe` processes.

### Added
- **VOID Privilege Engine & Persistent `Admin / SYSTEM / TI` Tri-Slider (#28):** Ported `src/virus_privilege.hpp` from VOID (`NT AUTHORITY\SYSTEM` via `winlogon.exe`/`lsass.exe` token duplication, `NT SERVICE\TrustedInstaller` via service start + token duplication), added an interactive GDI+ `Admin | SYSTEM | TI` Tri-Slider to the main toolbar, persisted `privilege_level` across restarts in `virus_settings.ini`, and exposed `/api/privilege/<admin|system|ti>` for live telemetry & LBBDSA verification.
- **Windows VM LBBDSA `v1.5.0` (#31):** Added live verification of non-overlapping TUN exclusion CIDRs, non-empty `sing-box.log`, live `Admin -> SYSTEM -> Admin` privilege switch & INI persistence, and `107/107` sing-box parameter matrix (`0` FAIL).

## [1.4.0] - 2026-12-09
### Fixed
- **Windows 11 Internet Drop / DNS Blackhole on `VIRUS-TUN` Activation (#22):** Added a complete native `sing-box v1.14` `"dns"` engine (`dns-primary` DoH `1.1.1.1:443/dns-query`, `dns-fallback` UDP `8.8.8.8:53`, optional FakeIP, cache, strategy, and client subnet), set `route.default_domain_resolver: "dns-primary"`, and placed `{ "protocol": "dns", "action": "hijack-dns" }` immediately after `sniff` (BEFORE `ip_is_private: true`). Windows DNS queries targeting `VIRUS-TUN` (`172.19.0.2:53`) are now hijacked and resolved over encrypted DoH instead of blackholing on the physical Wi-Fi NIC.
- **Physical Wi-Fi Loopback Drop & Process Resolution (#23):** Pinned `virus-dpi` (`127.0.0.1:10808`) and any loopback upstream proxy with `"inet4_bind_address": "127.0.0.1"` so `route.auto_detect_interface: true` never binds loopback dials to physical Wi-Fi interfaces, and explicitly enabled `"find_process": true` in `route` for deterministic Windows application matching.

### Added
- **All 37 `sing-box` TUN Virtual Adapter Parameters in GUI (#24):** Exposed every TUN virtual adapter setting (`interface_name`, `address`, `mtu`, `auto_route`, `strict_route`, `stack`, `gso`, `udp_timeout`, `iproute2_table_index`, `iproute2_rule_index`, `auto_redirect*`, `route_address`, `route_exclude_address`, `include/exclude_interface`, `include/exclude_uid`, `include/exclude_package`, `endpoint_independent_nat`, `platform.http_proxy.*`, etc.) with bidirectional sync to `Adapter & DPI Settings` and atomic `[Singbox]` persistence in `virus_settings.ini`.
- **Dedicated 7-Tab `Sing-box Full Configuration` Section with Per-Parameter `?` Help (#25):** Added `Profile -> Sing-box Full Configuration (All Options)...` and a dedicated indigo `Sing-box Config` toolbar button exposing **all 107 `sing-box` configuration parameters** across `Log (4)`, `TUN Adapter (All 37)`, `DNS Engine (21)`, `Route & Dial (17)`, `NTP & Certs (8)`, `Experimental (20)`, and `Live JSON & Check` — using appropriate textboxes, numeric fields, dropdowns, and checkboxes, with a **`?` button beside every single parameter** detailing Function, What It Can Do, Use Case, Example, and Platform Notes, plus live `Validate (sing-box check)` verification.
- **Exhaustive 107-Parameter Windows VM Verification Matrix (#26):** Added `tests/test_singbox_params_matrix.cpp` to validate every single parameter against real `sing-box.exe check -c` on `windows-latest` and emit `singbox_param_test_report.json` + `.md`, and upgraded `lbbdsa_windows_harness.py` Check `1e` to test real-domain DNS (`cloudflare.com`) + Transparent TUN -> GreenDPI HTTPS with zero manual proxy IP:Port.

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
