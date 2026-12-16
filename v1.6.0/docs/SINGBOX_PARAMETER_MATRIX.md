# VIRUS v1.5.0 — Exhaustive Sing-box Parameter Verification Matrix (Windows VM)

| # | Tab | Parameter Key | JSON Path | Test Value | `sing-box check` | Notes |
|---:|---|---|---|---|---|---|
| 1 | Log | `log.enabled` | `log.disabled (inverted)` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 2 | Log | `log.level` | `log.level` | `info` | **PASS** | sing-box check PASSED (0 errors). |
| 3 | Log | `log.output` | `log.output` | `singbox_test_out.log` | **PASS** | sing-box check PASSED (0 errors). |
| 4 | Log | `log.timestamp` | `log.timestamp` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 5 | TUN Adapter (All) | `tun.interface_name` | `inbounds[tun].interface_name` | `VIRUS-TEST-TUN` | **PASS** | sing-box check PASSED (0 errors). |
| 6 | TUN Adapter (All) | `tun.address_ipv4` | `inbounds[tun].address[0]` | `172.20.0.1/30` | **PASS** | sing-box check PASSED (0 errors). |
| 7 | TUN Adapter (All) | `tun.address_ipv6` | `inbounds[tun].address[1]` | `fdfe:dcba:9876::1/126` | **PASS** | sing-box check PASSED (0 errors). |
| 8 | TUN Adapter (All) | `tun.mtu` | `inbounds[tun].mtu` | `1500` | **PASS** | sing-box check PASSED (0 errors). |
| 9 | TUN Adapter (All) | `tun.stack` | `inbounds[tun].stack` | `system` | **PASS** | sing-box check PASSED (0 errors). |
| 10 | TUN Adapter (All) | `tun.auto_route` | `inbounds[tun].auto_route` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 11 | TUN Adapter (All) | `tun.strict_route` | `inbounds[tun].strict_route` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 12 | TUN Adapter (All) | `tun.route_address` | `inbounds[tun].route_address` | `0.0.0.0/1, 128.0.0.0/1` | **PASS** | sing-box check PASSED (0 errors). |
| 13 | TUN Adapter (All) | `tun.route_exclude_address` | `inbounds[tun].route_exclude_address` | `127.0.0.0/8, 192.168.0.0/16` | **PASS** | sing-box check PASSED (0 errors). |
| 14 | TUN Adapter (All) | `tun.route_address_set` | `inbounds[tun].route_address_set` | `(default)` | **PASS** | sing-box check PASSED (0 errors). |
| 15 | TUN Adapter (All) | `tun.route_exclude_address_set` | `inbounds[tun].route_exclude_address_set` | `(default)` | **PASS** | sing-box check PASSED (0 errors). |
| 16 | TUN Adapter (All) | `tun.endpoint_independent_nat` | `inbounds[tun].endpoint_independent_nat` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 17 | TUN Adapter (All) | `tun.udp_timeout` | `inbounds[tun].udp_timeout` | `3m` | **PASS** | sing-box check PASSED (0 errors). |
| 18 | TUN Adapter (All) | `tun.gso` | `inbounds[tun].gso` | `true` | **NON_WIN_SCHEMA** | FATAL[0000] initialize inbound[0]: GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0  |
| 19 | TUN Adapter (All) | `tun.multi_queue` | `inbounds[tun].multi_queue` | `true` | **NON_WIN_SCHEMA** | FATAL[0000] decode config at .\singbox_check_tmp.json: inbounds[0].multi_queue: json: unknown field "multi_queue"  |
| 20 | TUN Adapter (All) | `tun.loopback_address` | `inbounds[tun].loopback_address` | `10.7.0.1` | **PASS** | sing-box check PASSED (0 errors). |
| 21 | TUN Adapter (All) | `tun.include_interface` | `inbounds[tun].include_interface` | `eth0` | **PASS** | sing-box check PASSED (0 errors). |
| 22 | TUN Adapter (All) | `tun.exclude_interface` | `inbounds[tun].exclude_interface` | `eth1` | **PASS** | sing-box check PASSED (0 errors). |
| 23 | TUN Adapter (All) | `tun.include_uid` | `inbounds[tun].include_uid` | `1000` | **PASS** | sing-box check PASSED (0 errors). |
| 24 | TUN Adapter (All) | `tun.include_uid_range` | `inbounds[tun].include_uid_range` | `1000:2000` | **PASS** | sing-box check PASSED (0 errors). |
| 25 | TUN Adapter (All) | `tun.exclude_uid` | `inbounds[tun].exclude_uid` | `1001` | **PASS** | sing-box check PASSED (0 errors). |
| 26 | TUN Adapter (All) | `tun.exclude_uid_range` | `inbounds[tun].exclude_uid_range` | `2001:3000` | **PASS** | sing-box check PASSED (0 errors). |
| 27 | TUN Adapter (All) | `tun.include_android_user` | `inbounds[tun].include_android_user` | `0` | **PASS** | sing-box check PASSED (0 errors). |
| 28 | TUN Adapter (All) | `tun.include_package` | `inbounds[tun].include_package` | `com.android.chrome` | **PASS** | sing-box check PASSED (0 errors). |
| 29 | TUN Adapter (All) | `tun.exclude_package` | `inbounds[tun].exclude_package` | `com.android.vending` | **PASS** | sing-box check PASSED (0 errors). |
| 30 | TUN Adapter (All) | `tun.auto_redirect` | `inbounds[tun].auto_redirect` | `true` | **NON_WIN_SCHEMA** | FATAL[0000] initialize inbound[0]: `auto_redirect` is only supported on Linux  |
| 31 | TUN Adapter (All) | `tun.iproute2_table_index` | `inbounds[tun].iproute2_table_index` | `2023` | **PASS** | sing-box check PASSED (0 errors). |
| 32 | TUN Adapter (All) | `tun.iproute2_rule_index` | `inbounds[tun].iproute2_rule_index` | `9001` | **PASS** | sing-box check PASSED (0 errors). |
| 33 | TUN Adapter (All) | `tun.exclude_mptcp` | `inbounds[tun].exclude_mptcp` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 34 | TUN Adapter (All) | `tun.http_proxy_enabled` | `inbounds[tun].platform.http_proxy.enabled` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 35 | TUN Adapter (All) | `tun.http_proxy_server` | `inbounds[tun].platform.http_proxy.server` | `127.0.0.1` | **PASS** | sing-box check PASSED (0 errors). |
| 36 | TUN Adapter (All) | `tun.http_proxy_port` | `inbounds[tun].platform.http_proxy.server_port` | `10809` | **PASS** | sing-box check PASSED (0 errors). |
| 37 | TUN Adapter (All) | `tun.http_proxy_bypass_domain` | `inbounds[tun].platform.http_proxy.bypass_domain` | `localhost, example.local` | **PASS** | sing-box check PASSED (0 errors). |
| 38 | TUN Adapter (All) | `tun.http_proxy_match_domain` | `inbounds[tun].platform.http_proxy.match_domain` | `example.com` | **PASS** | sing-box check PASSED (0 errors). |
| 39 | TUN Adapter (All) | `tun.sniff` | `route.rules[0].action=sniff` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 40 | TUN Adapter (All) | `tun.sniff_protocols` | `route.rules[0].sniffer` | `http, tls, quic, dns` | **PASS** | sing-box check PASSED (0 errors). |
| 41 | TUN Adapter (All) | `tun.sniff_timeout` | `route.rules[0].timeout` | `500ms` | **PASS** | sing-box check PASSED (0 errors). |
| 42 | DNS Engine | `dns.enabled` | `dns` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 43 | DNS Engine | `dns.hijack_dns` | `route.rules[dns].action=hijack-dns` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 44 | DNS Engine | `dns.primary_type` | `dns.servers[0].type` | `tls` | **PASS** | sing-box check PASSED (0 errors). |
| 45 | DNS Engine | `dns.primary_server` | `dns.servers[0].server` | `8.8.8.8` | **PASS** | sing-box check PASSED (0 errors). |
| 46 | DNS Engine | `dns.primary_port` | `dns.servers[0].server_port` | `853` | **PASS** | sing-box check PASSED (0 errors). |
| 47 | DNS Engine | `dns.primary_path` | `dns.servers[0].path` | `/dns-query` | **PASS** | sing-box check PASSED (0 errors). |
| 48 | DNS Engine | `dns.fallback_type` | `dns.servers[1].type` | `tcp` | **PASS** | sing-box check PASSED (0 errors). |
| 49 | DNS Engine | `dns.fallback_server` | `dns.servers[1].server` | `9.9.9.9` | **PASS** | sing-box check PASSED (0 errors). |
| 50 | DNS Engine | `dns.fallback_port` | `dns.servers[1].server_port` | `53` | **PASS** | sing-box check PASSED (0 errors). |
| 51 | DNS Engine | `dns.strategy` | `dns.strategy` | `ipv4_only` | **PASS** | sing-box check PASSED (0 errors). |
| 52 | DNS Engine | `dns.disable_cache` | `dns.disable_cache` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 53 | DNS Engine | `dns.disable_expire` | `dns.disable_expire` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 54 | DNS Engine | `dns.cache_capacity` | `dns.cache_capacity` | `2048` | **PASS** | sing-box check PASSED (0 errors). |
| 55 | DNS Engine | `dns.optimistic` | `dns.optimistic` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 56 | DNS Engine | `dns.optimistic_timeout` | `dns.optimistic.timeout` | `24h` | **PASS** | sing-box check PASSED (0 errors). |
| 57 | DNS Engine | `dns.timeout` | `dns.timeout` | `5s` | **PASS** | sing-box check PASSED (0 errors). |
| 58 | DNS Engine | `dns.reverse_mapping` | `dns.reverse_mapping` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 59 | DNS Engine | `dns.client_subnet` | `dns.client_subnet` | `1.2.3.0/24` | **PASS** | sing-box check PASSED (0 errors). |
| 60 | DNS Engine | `dns.fakeip_enabled` | `dns.servers[fakeip]` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 61 | DNS Engine | `dns.fakeip_inet4_range` | `dns.servers[fakeip].inet4_range` | `198.18.0.0/15` | **PASS** | sing-box check PASSED (0 errors). |
| 62 | DNS Engine | `dns.fakeip_inet6_range` | `dns.servers[fakeip].inet6_range` | `fc00::/18` | **PASS** | sing-box check PASSED (0 errors). |
| 63 | Route & Dial | `route.auto_detect_interface` | `route.auto_detect_interface` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 64 | Route & Dial | `route.default_interface` | `route.default_interface` | `Ethernet` | **PASS** | sing-box check PASSED (0 errors). |
| 65 | Route & Dial | `route.find_process` | `route.find_process` | `false` | **PASS** | sing-box check PASSED (0 errors). |
| 66 | Route & Dial | `route.find_neighbor` | `route.find_neighbor` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 67 | Route & Dial | `route.default_mark` | `route.default_mark` | `255` | **NON_WIN_SCHEMA** | FATAL[0000] initialize network manager: `default_mark` is only supported on linux  |
| 68 | Route & Dial | `route.override_android_vpn` | `route.override_android_vpn` | `true` | **NON_WIN_SCHEMA** | FATAL[0000] initialize network manager: `override_android_vpn` is only supported on Android  |
| 69 | Route & Dial | `route.default_domain_resolver` | `route.default_domain_resolver` | `dns-fallback` | **PASS** | sing-box check PASSED (0 errors). |
| 70 | Route & Dial | `route.final_override` | `route.final` | `direct` | **PASS** | sing-box check PASSED (0 errors). |
| 71 | Route & Dial | `dial.connect_timeout` | `outbounds[].connect_timeout` | `5s` | **PASS** | sing-box check PASSED (0 errors). |
| 72 | Route & Dial | `dial.tcp_fast_open` | `outbounds[].tcp_fast_open` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 73 | Route & Dial | `dial.tcp_multi_path` | `outbounds[].tcp_multi_path` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 74 | Route & Dial | `dial.disable_tcp_keep_alive` | `outbounds[].disable_tcp_keep_alive` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 75 | Route & Dial | `dial.tcp_keep_alive` | `outbounds[].tcp_keep_alive` | `3m` | **PASS** | sing-box check PASSED (0 errors). |
| 76 | Route & Dial | `dial.tcp_keep_alive_interval` | `outbounds[].tcp_keep_alive_interval` | `30s` | **PASS** | sing-box check PASSED (0 errors). |
| 77 | Route & Dial | `dial.udp_fragment` | `outbounds[].udp_fragment` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 78 | Route & Dial | `dial.reuse_addr` | `outbounds[].reuse_addr` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 79 | Route & Dial | `dial.routing_mark` | `outbounds[].routing_mark` | `123` | **NON_WIN_SCHEMA** | FATAL[0000] initialize outbound[0]: `routing_mark` is only supported on Linux  |
| 80 | NTP & Certs | `ntp.enabled` | `ntp.enabled` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 81 | NTP & Certs | `ntp.server` | `ntp.server` | `time.google.com` | **PASS** | sing-box check PASSED (0 errors). |
| 82 | NTP & Certs | `ntp.server_port` | `ntp.server_port` | `123` | **PASS** | sing-box check PASSED (0 errors). |
| 83 | NTP & Certs | `ntp.interval` | `ntp.interval` | `1h` | **PASS** | sing-box check PASSED (0 errors). |
| 84 | NTP & Certs | `ntp.write_to_system` | `ntp.write_to_system` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 85 | NTP & Certs | `cert.store` | `certificate.store` | `mozilla` | **PASS** | sing-box check PASSED (0 errors). |
| 86 | NTP & Certs | `cert.certificate_path` | `certificate.certificate_path` | `(default)` | **PASS** | sing-box check PASSED (0 errors). |
| 87 | NTP & Certs | `cert.certificate_directory_path` | `certificate.certificate_directory_path` | `(default)` | **PASS** | sing-box check PASSED (0 errors). |
| 88 | Experimental | `cache.enabled` | `experimental.cache_file.enabled` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 89 | Experimental | `cache.path` | `experimental.cache_file.path` | `test_cache.db` | **PASS** | sing-box check PASSED (0 errors). |
| 90 | Experimental | `cache.cache_id` | `experimental.cache_file.cache_id` | `virus-test` | **PASS** | sing-box check PASSED (0 errors). |
| 91 | Experimental | `cache.store_fakeip` | `experimental.cache_file.store_fakeip` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 92 | Experimental | `cache.store_rdrc` | `experimental.cache_file.store_rdrc` | `true` | **PASS** | WARN[0000] `store_rdrc` cache file option is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, checkout documentation fo |
| 93 | Experimental | `cache.rdrc_timeout` | `experimental.cache_file.rdrc_timeout` | `24h` | **PASS** | WARN[0000] `store_rdrc` cache file option is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, checkout documentation fo |
| 94 | Experimental | `clash.external_controller` | `experimental.clash_api.external_controller` | `127.0.0.1:19091` | **PASS** | sing-box check PASSED (0 errors). |
| 95 | Experimental | `clash.external_ui` | `experimental.clash_api.external_ui` | `ui` | **PASS** | sing-box check PASSED (0 errors). |
| 96 | Experimental | `clash.external_ui_download_url` | `experimental.clash_api.external_ui_download_url` | `https://example.com/ui.zip` | **PASS** | sing-box check PASSED (0 errors). |
| 97 | Experimental | `clash.secret` | `experimental.clash_api.secret` | `test-secret` | **PASS** | sing-box check PASSED (0 errors). |
| 98 | Experimental | `clash.default_mode` | `experimental.clash_api.default_mode` | `global` | **PASS** | sing-box check PASSED (0 errors). |
| 99 | Experimental | `clash.allow_origin` | `experimental.clash_api.access_control_allow_origin` | `*` | **PASS** | sing-box check PASSED (0 errors). |
| 100 | Experimental | `clash.allow_private_network` | `experimental.clash_api.access_control_allow_private_network` | `true` | **PASS** | sing-box check PASSED (0 errors). |
| 101 | Experimental | `v2ray.listen` | `experimental.v2ray_api.listen` | `127.0.0.1:10085` | **NON_WIN_SCHEMA** | FATAL[0000] create v2ray-server: v2ray api is not included in this build, rebuild with -tags with_v2ray_api  |
| 102 | Experimental | `v2ray.stats_enabled` | `experimental.v2ray_api.stats.enabled` | `true` | **NON_WIN_SCHEMA** | FATAL[0000] create v2ray-server: v2ray api is not included in this build, rebuild with -tags with_v2ray_api  |
| 103 | Experimental | `debug.listen` | `experimental.debug.listen` | `127.0.0.1:6060` | **PASS** | sing-box check PASSED (0 errors). |
| 104 | Experimental | `debug.gc_percent` | `experimental.debug.gc_percent` | `50` | **PASS** | sing-box check PASSED (0 errors). |
| 105 | Experimental | `debug.max_stack` | `experimental.debug.max_stack` | `1048576` | **PASS** | sing-box check PASSED (0 errors). |
| 106 | Experimental | `debug.max_threads` | `experimental.debug.max_threads` | `2000` | **PASS** | sing-box check PASSED (0 errors). |
| 107 | Experimental | `debug.panic_on_fault` | `experimental.debug.panic_on_fault` | `true` | **PASS** | sing-box check PASSED (0 errors). |
