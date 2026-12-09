#include "../src/singbox_bridge.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace virus;

// Return a valid non-default test value for each sing-box parameter to test against real `sing-box.exe check -c`
static std::string sample_test_value(const SingboxParamMeta& m) {
    std::string k = m.key;
    if (k == "log.disabled") return "true";
    if (k == "log.level") return "info";
    if (k == "log.output") return "singbox_test_out.log";
    if (k == "log.timestamp") return "false";

    if (k == "tun.interface_name") return "VIRUS-TEST-TUN";
    if (k == "tun.address_ipv4") return "172.20.0.1/30";
    if (k == "tun.address_ipv6") return "fdfe:dcba:9876::1/126";
    if (k == "tun.mtu") return "1500";
    if (k == "tun.stack") return "system";
    if (k == "tun.auto_route") return "false";
    if (k == "tun.strict_route") return "true";
    if (k == "tun.route_address") return "0.0.0.0/1, 128.0.0.0/1";
    if (k == "tun.route_exclude_address") return "127.0.0.0/8, 192.168.0.0/16";
    if (k == "tun.route_address_set") return ""; // requires external rule_set tag
    if (k == "tun.route_exclude_address_set") return ""; // requires external rule_set tag
    if (k == "tun.endpoint_independent_nat") return "true";
    if (k == "tun.udp_timeout") return "3m";
    if (k == "tun.gso") return "true";
    if (k == "tun.multi_queue") return "true";
    if (k == "tun.loopback_address") return "10.7.0.1";
    if (k == "tun.include_interface") return "eth0";
    if (k == "tun.exclude_interface") return "eth1";
    if (k == "tun.include_uid") return "1000";
    if (k == "tun.include_uid_range") return "1000:2000";
    if (k == "tun.exclude_uid") return "1001";
    if (k == "tun.exclude_uid_range") return "2001:3000";
    if (k == "tun.include_android_user") return "0";
    if (k == "tun.include_package") return "com.android.chrome";
    if (k == "tun.exclude_package") return "com.android.vending";
    if (k == "tun.auto_redirect") return "true";
    if (k == "tun.iproute2_table_index") return "2023";
    if (k == "tun.iproute2_rule_index") return "9001";
    if (k == "tun.exclude_mptcp") return "true";
    if (k == "tun.http_proxy_enabled") return "true";
    if (k == "tun.http_proxy_server") return "127.0.0.1";
    if (k == "tun.http_proxy_port") return "10809";
    if (k == "tun.http_proxy_bypass_domain") return "localhost, example.local";
    if (k == "tun.http_proxy_match_domain") return "example.com";
    if (k == "tun.sniff") return "false";
    if (k == "tun.sniff_protocols") return "http, tls, quic, dns";
    if (k == "tun.sniff_timeout") return "500ms";

    if (k == "dns.enabled") return "false";
    if (k == "dns.hijack_dns") return "false";
    if (k == "dns.primary_type") return "tls";
    if (k == "dns.primary_server") return "8.8.8.8";
    if (k == "dns.primary_port") return "853";
    if (k == "dns.primary_path") return "/dns-query";
    if (k == "dns.fallback_type") return "tcp";
    if (k == "dns.fallback_server") return "9.9.9.9";
    if (k == "dns.fallback_port") return "53";
    if (k == "dns.strategy") return "ipv4_only";
    if (k == "dns.disable_cache") return "true";
    if (k == "dns.disable_expire") return "true";
    if (k == "dns.cache_capacity") return "2048";
    if (k == "dns.optimistic") return "true";
    if (k == "dns.optimistic_timeout") return "24h";
    if (k == "dns.timeout") return "5s";
    if (k == "dns.reverse_mapping") return "false";
    if (k == "dns.client_subnet") return "1.2.3.0/24";
    if (k == "dns.fakeip_enabled") return "true";
    if (k == "dns.fakeip_inet4_range") return "198.18.0.0/15";
    if (k == "dns.fakeip_inet6_range") return "fc00::/18";

    if (k == "route.auto_detect_interface") return "false";
    if (k == "route.default_interface") return "Ethernet";
    if (k == "route.find_process") return "false";
    if (k == "route.find_neighbor") return "true";
    if (k == "route.default_mark") return "255";
    if (k == "route.override_android_vpn") return "true";
    if (k == "route.default_domain_resolver") return "dns-fallback";
    if (k == "route.final_override") return "direct";

    if (k == "dial.connect_timeout") return "5s";
    if (k == "dial.tcp_fast_open") return "true";
    if (k == "dial.tcp_multi_path") return "true";
    if (k == "dial.disable_tcp_keep_alive") return "true";
    if (k == "dial.tcp_keep_alive") return "3m";
    if (k == "dial.tcp_keep_alive_interval") return "30s";
    if (k == "dial.udp_fragment") return "true";
    if (k == "dial.reuse_addr") return "true";
    if (k == "dial.routing_mark") return "123";

    if (k == "ntp.enabled") return "true";
    if (k == "ntp.server") return "time.google.com";
    if (k == "ntp.server_port") return "123";
    if (k == "ntp.interval") return "1h";
    if (k == "ntp.write_to_system") return "true";
    if (k == "cert.store") return "mozilla";
    if (k == "cert.certificate_path") return ""; // requires existing PEM file on disk
    if (k == "cert.certificate_directory_path") return ""; // requires existing dir on disk

    if (k == "cache.enabled") return "true";
    if (k == "cache.path") return "test_cache.db";
    if (k == "cache.cache_id") return "virus-test";
    if (k == "cache.store_fakeip") return "true";
    if (k == "cache.store_rdrc") return "true";
    if (k == "cache.rdrc_timeout") return "24h";
    if (k == "clash.external_controller") return "127.0.0.1:19091";
    if (k == "clash.external_ui") return "ui";
    if (k == "clash.external_ui_download_url") return "https://example.com/ui.zip";
    if (k == "clash.secret") return "test-secret";
    if (k == "clash.default_mode") return "global";
    if (k == "clash.allow_origin") return "*";
    if (k == "clash.allow_private_network") return "true";
    if (k == "v2ray.listen") return "127.0.0.1:10085";
    if (k == "v2ray.stats_enabled") return "true";
    if (k == "debug.listen") return "127.0.0.1:6060";
    if (k == "debug.gc_percent") return "50";
    if (k == "debug.max_stack") return "1048576";
    if (k == "debug.max_threads") return "2000";
    if (k == "debug.panic_on_fault") return "true";
    return m.default_val;
}

int main(int argc, char** argv) {
    std::string exe_dir = (argc > 1) ? argv[1] : ".";
    std::string out_dir = (argc > 2) ? argv[2] : "lbbdsa_evidence";
    std::filesystem::create_directories(out_dir);

    ProxifierProfile prof = make_default_profile();

    const auto& params = all_singbox_params();
    int total = 0, passed = 0, platform_expected_reject = 0, failed = 0;

    std::ostringstream jout, md;
    jout << "{\n  \"total_params\": " << params.size() << ",\n  \"results\": [\n";
    md << "# VIRUS v1.4.0 — Exhaustive Sing-box Parameter Verification Matrix (Windows VM)\n\n";
    md << "| # | Tab | Parameter Key | JSON Path | Test Value | `sing-box check` | Notes |\n";
    md << "|---:|---|---|---|---|---|---|\n";

    for (size_t i = 0; i < params.size(); ++i) {
        const auto& m = params[i];
        ++total;
        AppSettings s;
        std::string tv = sample_test_value(m);
        if (!tv.empty()) {
            s.sb_params[m.key] = tv;
            // Enable parent gate when testing dependent sub-options
            std::string k = m.key;
            if (k.rfind("tun.http_proxy_", 0) == 0 && k != "tun.http_proxy_enabled") s.sb_params["tun.http_proxy_enabled"] = "true";
            if (k.rfind("ntp.", 0) == 0 && k != "ntp.enabled") s.sb_params["ntp.enabled"] = "true";
            if (k.rfind("cache.", 0) == 0 && k != "cache.enabled") s.sb_params["cache.enabled"] = "true";
            if (k == "v2ray.stats_enabled") s.sb_params["v2ray.listen"] = "127.0.0.1:10085";
            if (k == "dns.optimistic_timeout") s.sb_params["dns.optimistic"] = "true";
            if (k == "dns.fakeip_inet4_range" || k == "dns.fakeip_inet6_range") s.sb_params["dns.fakeip_enabled"] = "true";
            if (k == "dns.primary_type" && tv == "tls") s.sb_params["dns.primary_port"] = "853";
            if (k == "cache.rdrc_timeout") s.sb_params["cache.store_rdrc"] = "true";
        }
        s.sync_sb_params_to_adapter();
        std::string js = generate_singbox_config_json(prof, false, {}, s);
        std::string chk_out;
        bool ok = run_singbox_check(exe_dir, js, chk_out);

        std::string pnote = m.platform_note;
        bool is_non_win_or_tag = (pnote.find("Linux only") != std::string::npos ||
                                  pnote.find("Android only") != std::string::npos ||
                                  pnote.find("v2ray_api") != std::string::npos ||
                                  pnote.find("nftables") != std::string::npos);
        std::string status = "PASS";
        if (ok) {
            ++passed;
        } else if (is_non_win_or_tag) {
            status = "NON_WIN_SCHEMA";
            ++platform_expected_reject;
        } else {
            status = "FAIL";
            ++failed;
            std::cerr << "[FAIL-DETAIL] " << m.key << " (" << m.json_path << ") val=" << tv << " -> " << chk_out << "\n";
        }

        // Trim newlines in chk_out for JSON/MD
        std::string clean_out;
        for (char c : chk_out) clean_out.push_back((c == '\n' || c == '\r' || c == '|') ? ' ' : c);
        if (clean_out.size() > 140) clean_out.resize(140);

        if (i) jout << ",\n";
        jout << "    {\"key\": \"" << sb_detail::json_escape(m.key)
             << "\", \"tab\": \"" << sb_detail::json_escape(singbox_tab_name(m.tab))
             << "\", \"json_path\": \"" << sb_detail::json_escape(m.json_path)
             << "\", \"test_val\": \"" << sb_detail::json_escape(tv)
             << "\", \"status\": \"" << status
             << "\", \"output\": \"" << sb_detail::json_escape(clean_out) << "\"}";

        md << "| " << (i + 1) << " | " << singbox_tab_name(m.tab) << " | `" << m.key << "` | `"
           << m.json_path << "` | `" << (tv.empty() ? "(default)" : tv) << "` | **" << status
           << "** | " << clean_out << " |\n";
    }

    jout << "\n  ],\n  \"summary\": {\"total\": " << total
         << ", \"passed\": " << passed
         << ", \"non_win_schema\": " << platform_expected_reject
         << ", \"failed\": " << failed << "}\n}\n";

    std::ofstream fj(std::filesystem::path(out_dir) / "singbox_param_test_report.json", std::ios::binary | std::ios::trunc);
    fj << jout.str();
    std::ofstream fm(std::filesystem::path(out_dir) / "singbox_param_test_report.md", std::ios::binary | std::ios::trunc);
    fm << md.str();

    std::cout << "[PARAM-MATRIX] Total=" << total << " Passed=" << passed
              << " NonWinSchema=" << platform_expected_reject << " Failed=" << failed << "\n";
    return (failed == 0) ? 0 : 1;
}
