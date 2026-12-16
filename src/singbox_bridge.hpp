#pragma once
#include "adapter_monitor.hpp"
#include "app_settings.hpp"
#include "ppx_config.hpp"
#include "rule_engine.hpp"
#include "version.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace virus {

namespace sb_detail {

inline std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

inline std::string strip_ansi(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (static_cast<unsigned char>(in[i]) == 0x1B && i + 1 < in.size() && in[i + 1] == '[') {
            i += 2;
            while (i < in.size() && !((in[i] >= 'A' && in[i] <= 'Z') || (in[i] >= 'a' && in[i] <= 'z'))) {
                ++i;
            }
            continue;
        }
        out.push_back(in[i]);
    }
    return out;
}

inline std::string json_str_array(const std::vector<std::string>& items) {
    std::ostringstream os;
    os << "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) os << ", ";
        os << "\"" << json_escape(items[i]) << "\"";
    }
    os << "]";
    return os.str();
}

inline std::string json_int_array(const std::vector<int>& items) {
    std::ostringstream os;
    os << "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) os << ", ";
        os << items[i];
    }
    os << "]";
    return os.str();
}

inline std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        std::string t = settings_detail::trim(tok);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

inline bool is_virus_dpi_adapter_ref(const std::string& query, const AppSettings& settings) {
    if (query.empty()) return false;
    std::string ql = AdapterMonitor::to_lower_copy(query);
    if (ql == AdapterMonitor::to_lower_copy(settings.effective_adapter_name())) return true;
    if (ql == AdapterMonitor::to_lower_copy(VIRUS_TUN_NAME)) return true;
    // Seamless compatibility with legacy GreenDPI / Eternal Dragon.ppx "DPI Circumvention" rules:
    // route through VIRUS's merged GreenDPI engine instead of creating a double-TUN collision!
    if (ql == "dpi circumvention") return true;
    return false;
}

inline bool resolve_adapter_up(const std::string& query, const std::vector<AdapterInfo>& adapters, std::string& exact_name) {
    if (adapters.empty()) {
        exact_name = query;
        return true;
    }
    std::string ql = AdapterMonitor::to_lower_copy(query);
    for (const auto& a : adapters) {
        if (a.is_up && !a.is_virus_tun && AdapterMonitor::to_lower_copy(a.friendly_name) == ql) {
            exact_name = a.friendly_name;
            return true;
        }
    }
    for (const auto& a : adapters) {
        if (a.is_up && !a.is_virus_tun && AdapterMonitor::to_lower_copy(a.friendly_name).find(ql) != std::string::npos) {
            exact_name = a.friendly_name;
            return true;
        }
    }
    return false;
}

inline std::string find_active_physical_uplink(const std::vector<AdapterInfo>& adapters) {
    for (const auto& a : adapters) {
        if (a.is_active_uplink && a.is_up && !a.is_virus_tun && !a.friendly_name.empty()) {
            return a.friendly_name;
        }
    }
    return {};
}

// Convert wildcard IPv4 patterns like 10.77.0.* to CIDR 10.77.0.0/24
inline bool wildcard_ip_to_cidr(const std::string& tok, std::string& cidr_out) {
    size_t star = tok.find('*');
    if (star == std::string::npos) return false;
    std::vector<std::string> parts;
    std::stringstream ss(tok);
    std::string p;
    while (std::getline(ss, p, '.')) parts.push_back(p);
    if (parts.size() != 4) return false;
    int fixed = 0;
    std::string oct[4] = {"0", "0", "0", "0"};
    for (int i = 0; i < 4; ++i) {
        if (parts[i] == "*") break;
        try {
            int v = std::stoi(parts[i]);
            if (v < 0 || v > 255) return false;
            oct[i] = std::to_string(v);
            ++fixed;
        } catch (...) { return false; }
    }
    if (fixed == 0) return false;
    cidr_out = oct[0] + "." + oct[1] + "." + oct[2] + "." + oct[3] + "/" + std::to_string(fixed * 8);
    return true;
}

inline std::string proc_to_path_regex(const std::string& pattern) {
    // Convert a Windows executable name or wildcard (e.g. "taiga.exe", "msedge*") into a
    // Go RE2 case-insensitive process_path_regex matching the basename at end of full path.
    std::string re = "(?i)(^|[\\\\/])";
    for (char c : pattern) {
        if (c == '*') {
            re += "[^\\\\/]*";
        } else if (c == '?') {
            re += "[^\\\\/]";
        } else if (c == '.' || c == '+' || c == '(' || c == ')' || c == '[' || c == ']' ||
                   c == '{' || c == '}' || c == '^' || c == '$' || c == '|' || c == '\\') {
            re.push_back('\\');
            re.push_back(c);
        } else {
            re.push_back(c);
        }
    }
    re.push_back('$');
    return re;
}

inline std::filesystem::path utf8_fs_path(const std::string& s) {
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

inline bool parse_ipv4_cidr(const std::string& cidr, uint32_t& net_out, int& prefix_out) {
    size_t sl = cidr.find('/');
    std::string ip_s = (sl == std::string::npos) ? cidr : cidr.substr(0, sl);
    int pfx = 32;
    if (sl != std::string::npos) {
        try { pfx = std::stoi(cidr.substr(sl + 1)); } catch (...) { return false; }
        if (pfx < 0 || pfx > 32) return false;
    }
    unsigned int o[4] = {};
    char extra = 0;
    if (std::sscanf(ip_s.c_str(), "%u.%u.%u.%u%c", &o[0], &o[1], &o[2], &o[3], &extra) != 4) return false;
    if (o[0] > 255 || o[1] > 255 || o[2] > 255 || o[3] > 255) return false;
    uint32_t ip = (static_cast<uint32_t>(o[0]) << 24) |
                  (static_cast<uint32_t>(o[1]) << 16) |
                  (static_cast<uint32_t>(o[2]) << 8)  |
                  static_cast<uint32_t>(o[3]);
    uint32_t mask = (pfx == 0) ? 0u : (~0u << (32 - pfx));
    net_out = ip & mask;
    prefix_out = pfx;
    return true;
}

inline bool ipv4_cidrs_overlap(const std::string& a, const std::string& b) {
    uint32_t na = 0, nb = 0;
    int pa = 0, pb = 0;
    if (!parse_ipv4_cidr(a, na, pa) || !parse_ipv4_cidr(b, nb, pb)) return false;
    int min_p = std::min(pa, pb);
    uint32_t mask = (min_p == 0) ? 0u : (~0u << (32 - min_p));
    return (na & mask) == (nb & mask);
}

} // namespace sb_detail

// Helper to emit shared sing-box dial fields on an outbound object (assumes prior fields were written)
namespace sb_detail {

inline std::vector<int> split_int_csv(const std::string& s) {
    std::vector<int> out;
    for (const auto& tok : split_csv(s)) {
        try { out.push_back(std::stoi(tok)); } catch (...) {}
    }
    return out;
}

inline void emit_dial_fields(std::ostringstream& os, const AppSettings& settings) {
    std::string ct = settings.get_sb("dial.connect_timeout");
    if (!ct.empty() && ct != "10s") os << ",\n      \"connect_timeout\": \"" << json_escape(ct) << "\"";
    else if (ct == "10s") os << ",\n      \"connect_timeout\": \"10s\"";
    if (settings.get_sb_bool("dial.tcp_fast_open")) os << ",\n      \"tcp_fast_open\": true";
    if (settings.get_sb_bool("dial.tcp_multi_path")) os << ",\n      \"tcp_multi_path\": true";
    if (settings.get_sb_bool("dial.disable_tcp_keep_alive")) {
        os << ",\n      \"disable_tcp_keep_alive\": true";
    } else {
        std::string tka = settings.get_sb("dial.tcp_keep_alive");
        if (!tka.empty() && tka != "5m") os << ",\n      \"tcp_keep_alive\": \"" << json_escape(tka) << "\"";
        std::string tkai = settings.get_sb("dial.tcp_keep_alive_interval");
        if (!tkai.empty() && tkai != "75s") os << ",\n      \"tcp_keep_alive_interval\": \"" << json_escape(tkai) << "\"";
    }
    if (settings.get_sb_bool("dial.udp_fragment")) os << ",\n      \"udp_fragment\": true";
    if (settings.get_sb_bool("dial.reuse_addr")) os << ",\n      \"reuse_addr\": true";
    int rmark = settings.get_sb_int("dial.routing_mark", 0);
    if (rmark > 0) os << ",\n      \"routing_mark\": " << rmark;
}

inline void emit_dns_server(std::ostringstream& os, const std::string& tag, const std::string& type,
                            const std::string& server, int port, const std::string& path) {
    os << "      {\n"
       << "        \"type\": \"" << json_escape(type.empty() ? "https" : type) << "\",\n"
       << "        \"tag\": \"" << json_escape(tag) << "\"";
    if (type != "local") {
        if (!server.empty()) os << ",\n        \"server\": \"" << json_escape(server) << "\"";
        if (port > 0) os << ",\n        \"server_port\": " << port;
        if (type == "https" && !path.empty()) os << ",\n        \"path\": \"" << json_escape(path) << "\"";
        os << ",\n        \"detour\": \"direct\"";
    }
    os << "\n      }";
}

} // namespace sb_detail

// Compiles a ProxifierProfile (.ppx) + AppSettings (Adapter, DPI & Full Sing-box Config) directly into
// a sing-box v1.14.8 native JSON config:
// - Native sing-box DNS engine + hijack-dns rule BEFORE ip_is_private so Windows TUN DNS (172.19.0.2:53) never blackholes
// - Loopback-pinned virus-dpi outbound (inet4_bind_address: 127.0.0.1) so auto_detect_interface never drops 127.0.0.1:10808 on Wi-Fi NICs
// - Full find_process: true + case-insensitive process_path_regex for Proxifier-parity app routing
// - Exhaustive exposure of ALL sing-box Log, TUN Adapter, DNS, Route/Dial, NTP, Certificate, and Experimental parameters
inline std::string generate_singbox_config_json(const ProxifierProfile& prof,
                                                bool direct_bypass = false,
                                                const std::vector<AdapterInfo>& adapters = {},
                                                const AppSettings& settings = AppSettings{}) {
    // 1. Resolve TUN fields (preferring sb_params when set, falling back to legacy Adapter fields)
    std::string tun_name = settings.effective_adapter_name();
    std::string ipv4 = settings.get_sb("tun.address_ipv4");
    if (ipv4.empty()) ipv4 = settings.adapter_ipv4.empty() ? "172.19.0.1/30" : settings.adapter_ipv4;
    if (ipv4.find('/') == std::string::npos) ipv4 += "/30";
    std::string ipv6 = settings.get_sb("tun.address_ipv6");
    if (ipv6.empty()) ipv6 = settings.adapter_ipv6;
    std::vector<std::string> addrs = {ipv4};
    if (!ipv6.empty()) addrs.push_back(ipv6);

    int mtu = std::clamp(settings.get_sb_int("tun.mtu", settings.adapter_mtu), 1280, 9000);
    std::string stack = settings_detail::sanitize_stack(settings.get_sb("tun.stack"));
    bool auto_route = settings.sb_params.count("tun.auto_route") ? settings.get_sb_bool("tun.auto_route") : settings.adapter_auto_route;
    bool strict_route = settings.sb_params.count("tun.strict_route") ? settings.get_sb_bool("tun.strict_route") : settings.adapter_strict_route;
    bool sniff_on = settings.sb_params.count("tun.sniff") ? settings.get_sb_bool("tun.sniff") : settings.adapter_sniff;

    std::string excl_str = settings.sb_params.count("tun.route_exclude_address")
                               ? settings.get_sb("tun.route_exclude_address")
                               : settings.adapter_exclude_cidrs;
    auto raw_excludes = sb_detail::split_csv(excl_str);
    if (raw_excludes.empty()) {
        raw_excludes = {"127.0.0.0/8", "192.168.0.0/16", "169.254.0.0/16"};
    }
    // Never allow route_exclude_address to overlap VIRUS-TUN's own IPv4 subnet / DNS peer (#27)
    std::vector<std::string> excludes;
    excludes.reserve(raw_excludes.size());
    for (const auto& ex : raw_excludes) {
        if (!sb_detail::ipv4_cidrs_overlap(ex, ipv4)) {
            excludes.push_back(ex);
        }
    }
    if (excludes.empty()) {
        excludes = {"127.0.0.0/8", "169.254.0.0/16"};
    }
    std::string phys_uplink = sb_detail::find_active_physical_uplink(adapters);

    std::ostringstream os;
    os << "{\n";

    // ==================== LOG ====================
    bool log_enabled = settings.get_sb_bool("log.enabled");
    os << "  \"log\": {\n"
       << "    \"disabled\": " << (log_enabled ? "false" : "true") << ",\n";
    std::string log_lvl = settings.get_sb("log.level");
    if (log_lvl.empty()) log_lvl = "warn";
    os << "    \"level\": \"" << sb_detail::json_escape(log_lvl) << "\",\n";
    std::string log_out = settings.get_sb("log.output");
    if (!log_out.empty()) {
        os << "    \"output\": \"" << sb_detail::json_escape(log_out) << "\",\n";
    }
    os << "    \"timestamp\": " << (settings.get_sb_bool("log.timestamp") ? "true" : "false") << "\n"
       << "  },\n";

    // ==================== DNS ====================
    bool dns_enabled = settings.get_sb_bool("dns.enabled");
    if (dns_enabled) {
        std::string p_type = settings.get_sb("dns.primary_type");
        std::string p_srv  = settings.get_sb("dns.primary_server");
        int p_port         = settings.get_sb_int("dns.primary_port", 443);
        std::string p_path = settings.get_sb("dns.primary_path");
        std::string f_type = settings.get_sb("dns.fallback_type");
        std::string f_srv  = settings.get_sb("dns.fallback_server");
        int f_port         = settings.get_sb_int("dns.fallback_port", 53);

        os << "  \"dns\": {\n"
           << "    \"servers\": [\n";
        sb_detail::emit_dns_server(os, "dns-primary", p_type, p_srv, p_port, p_path);
        os << ",\n";
        sb_detail::emit_dns_server(os, "dns-fallback", f_type, f_srv, f_port, "/dns-query");
        if (settings.get_sb_bool("dns.fakeip_enabled")) {
            std::string f4 = settings.get_sb("dns.fakeip_inet4_range");
            std::string f6 = settings.get_sb("dns.fakeip_inet6_range");
            os << ",\n      {\n"
               << "        \"type\": \"fakeip\",\n"
               << "        \"tag\": \"dns-fakeip\"";
            if (!f4.empty()) os << ",\n        \"inet4_range\": \"" << sb_detail::json_escape(f4) << "\"";
            if (!f6.empty()) os << ",\n        \"inet6_range\": \"" << sb_detail::json_escape(f6) << "\"";
            os << "\n      }";
        }
        os << "\n    ],\n"
           << "    \"final\": \"dns-primary\"";
        std::string d_strat = settings.get_sb("dns.strategy");
        if (!d_strat.empty()) os << ",\n    \"strategy\": \"" << sb_detail::json_escape(d_strat) << "\"";
        bool d_nocache = settings.get_sb_bool("dns.disable_cache");
        bool d_noexp   = settings.get_sb_bool("dns.disable_expire");
        if (d_nocache) os << ",\n    \"disable_cache\": true";
        if (d_noexp)   os << ",\n    \"disable_expire\": true";
        int d_cap = settings.get_sb_int("dns.cache_capacity", 0);
        if (d_cap >= 1024) os << ",\n    \"cache_capacity\": " << d_cap;
        if (settings.get_sb_bool("dns.optimistic") && !d_nocache && !d_noexp) {
            std::string opt_to = settings.get_sb("dns.optimistic_timeout");
            if (opt_to.empty()) opt_to = "3d";
            os << ",\n    \"optimistic\": { \"enabled\": true, \"timeout\": \"" << sb_detail::json_escape(opt_to) << "\" }";
        }
        std::string d_to = settings.get_sb("dns.timeout");
        if (!d_to.empty() && d_to != "10s") os << ",\n    \"timeout\": \"" << sb_detail::json_escape(d_to) << "\"";
        if (settings.get_sb_bool("dns.reverse_mapping")) os << ",\n    \"reverse_mapping\": true";
        std::string d_ecs = settings.get_sb("dns.client_subnet");
        if (!d_ecs.empty()) os << ",\n    \"client_subnet\": \"" << sb_detail::json_escape(d_ecs) << "\"";
        os << "\n  },\n";
    }

    // ==================== NTP ====================
    if (settings.get_sb_bool("ntp.enabled")) {
        os << "  \"ntp\": {\n"
           << "    \"enabled\": true,\n"
           << "    \"server\": \"" << sb_detail::json_escape(settings.get_sb("ntp.server")) << "\",\n"
           << "    \"server_port\": " << settings.get_sb_int("ntp.server_port", 123) << ",\n"
           << "    \"interval\": \"" << sb_detail::json_escape(settings.get_sb("ntp.interval")) << "\"";
        if (settings.get_sb_bool("ntp.write_to_system")) os << ",\n    \"write_to_system\": true";
        os << "\n  },\n";
    }

    // ==================== CERTIFICATE ====================
    {
        std::string c_store = settings.get_sb("cert.store");
        auto c_paths = sb_detail::split_csv(settings.get_sb("cert.certificate_path"));
        auto c_dirs  = sb_detail::split_csv(settings.get_sb("cert.certificate_directory_path"));
        if ((!c_store.empty() && c_store != "system") || !c_paths.empty() || !c_dirs.empty()) {
            os << "  \"certificate\": {\n"
               << "    \"store\": \"" << sb_detail::json_escape(c_store.empty() ? "system" : c_store) << "\"";
            if (!c_paths.empty()) os << ",\n    \"certificate_path\": " << sb_detail::json_str_array(c_paths);
            if (!c_dirs.empty())  os << ",\n    \"certificate_directory_path\": " << sb_detail::json_str_array(c_dirs);
            os << "\n  },\n";
        }
    }

    // ==================== INBOUNDS (TUN ADAPTER — ALL PARAMETERS) ====================
    os << "  \"inbounds\": [\n"
       << "    {\n"
       << "      \"type\": \"tun\",\n"
       << "      \"tag\": \"virus-tun\",\n"
       << "      \"interface_name\": \"" << sb_detail::json_escape(tun_name) << "\",\n"
       << "      \"address\": " << sb_detail::json_str_array(addrs) << ",\n"
       << "      \"mtu\": " << mtu << ",\n"
       << "      \"auto_route\": " << (auto_route ? "true" : "false") << ",\n"
       << "      \"strict_route\": " << (strict_route ? "true" : "false") << ",\n"
       << "      \"stack\": \"" << sb_detail::json_escape(stack) << "\",\n"
       << "      \"route_exclude_address\": " << sb_detail::json_str_array(excludes);

    auto r_addrs = sb_detail::split_csv(settings.get_sb("tun.route_address"));
    if (!r_addrs.empty()) os << ",\n      \"route_address\": " << sb_detail::json_str_array(r_addrs);
    auto r_aset = sb_detail::split_csv(settings.get_sb("tun.route_address_set"));
    if (!r_aset.empty()) os << ",\n      \"route_address_set\": " << sb_detail::json_str_array(r_aset);
    auto r_eset = sb_detail::split_csv(settings.get_sb("tun.route_exclude_address_set"));
    if (!r_eset.empty()) os << ",\n      \"route_exclude_address_set\": " << sb_detail::json_str_array(r_eset);

    if (settings.get_sb_bool("tun.endpoint_independent_nat")) os << ",\n      \"endpoint_independent_nat\": true";
    std::string udp_to = settings.get_sb("tun.udp_timeout");
    if (!udp_to.empty() && udp_to != "5m") os << ",\n      \"udp_timeout\": \"" << sb_detail::json_escape(udp_to) << "\"";
    if (settings.get_sb_bool("tun.gso")) os << ",\n      \"gso\": true";
    if (settings.get_sb_bool("tun.multi_queue")) os << ",\n      \"multi_queue\": true";
    auto lb_addrs = sb_detail::split_csv(settings.get_sb("tun.loopback_address"));
    if (!lb_addrs.empty()) os << ",\n      \"loopback_address\": " << sb_detail::json_str_array(lb_addrs);

    auto inc_if = sb_detail::split_csv(settings.get_sb("tun.include_interface"));
    if (!inc_if.empty()) os << ",\n      \"include_interface\": " << sb_detail::json_str_array(inc_if);
    auto exc_if = sb_detail::split_csv(settings.get_sb("tun.exclude_interface"));
    if (!exc_if.empty()) os << ",\n      \"exclude_interface\": " << sb_detail::json_str_array(exc_if);

    auto inc_uid = sb_detail::split_int_csv(settings.get_sb("tun.include_uid"));
    if (!inc_uid.empty()) os << ",\n      \"include_uid\": " << sb_detail::json_int_array(inc_uid);
    auto inc_uidr = sb_detail::split_csv(settings.get_sb("tun.include_uid_range"));
    if (!inc_uidr.empty()) os << ",\n      \"include_uid_range\": " << sb_detail::json_str_array(inc_uidr);
    auto exc_uid = sb_detail::split_int_csv(settings.get_sb("tun.exclude_uid"));
    if (!exc_uid.empty()) os << ",\n      \"exclude_uid\": " << sb_detail::json_int_array(exc_uid);
    auto exc_uidr = sb_detail::split_csv(settings.get_sb("tun.exclude_uid_range"));
    if (!exc_uidr.empty()) os << ",\n      \"exclude_uid_range\": " << sb_detail::json_str_array(exc_uidr);

    auto inc_au = sb_detail::split_int_csv(settings.get_sb("tun.include_android_user"));
    if (!inc_au.empty()) os << ",\n      \"include_android_user\": " << sb_detail::json_int_array(inc_au);
    auto inc_pkg = sb_detail::split_csv(settings.get_sb("tun.include_package"));
    if (!inc_pkg.empty()) os << ",\n      \"include_package\": " << sb_detail::json_str_array(inc_pkg);
    auto exc_pkg = sb_detail::split_csv(settings.get_sb("tun.exclude_package"));
    if (!exc_pkg.empty()) os << ",\n      \"exclude_package\": " << sb_detail::json_str_array(exc_pkg);

    if (settings.get_sb_bool("tun.auto_redirect")) os << ",\n      \"auto_redirect\": true";
    int ipr_tbl = settings.get_sb_int("tun.iproute2_table_index", 2022);
    if (ipr_tbl > 0 && ipr_tbl != 2022) os << ",\n      \"iproute2_table_index\": " << ipr_tbl;
    int ipr_rul = settings.get_sb_int("tun.iproute2_rule_index", 9000);
    if (ipr_rul > 0 && ipr_rul != 9000) os << ",\n      \"iproute2_rule_index\": " << ipr_rul;
    if (settings.get_sb_bool("tun.exclude_mptcp")) os << ",\n      \"exclude_mptcp\": true";

    if (settings.get_sb_bool("tun.http_proxy_enabled")) {
        std::string hp_srv = settings.get_sb("tun.http_proxy_server");
        if (hp_srv.empty()) hp_srv = "127.0.0.1";
        int hp_port = settings.get_sb_int("tun.http_proxy_port", prof.options.local_proxy_port);
        auto hp_byp = sb_detail::split_csv(settings.get_sb("tun.http_proxy_bypass_domain"));
        auto hp_mat = sb_detail::split_csv(settings.get_sb("tun.http_proxy_match_domain"));
        os << ",\n      \"platform\": {\n"
           << "        \"http_proxy\": {\n"
           << "          \"enabled\": true,\n"
           << "          \"server\": \"" << sb_detail::json_escape(hp_srv) << "\",\n"
           << "          \"server_port\": " << hp_port;
        if (!hp_byp.empty()) os << ",\n          \"bypass_domain\": " << sb_detail::json_str_array(hp_byp);
        if (!hp_mat.empty()) os << ",\n          \"match_domain\": " << sb_detail::json_str_array(hp_mat);
        os << "\n        }\n"
           << "      }";
    }

    os << "\n    }\n"
       << "  ],\n";

    // ==================== OUTBOUNDS ====================
    os << "  \"outbounds\": [\n"
       << "    {\n"
       << "      \"type\": \"direct\",\n"
       << "      \"tag\": \"direct\"";
    if (!phys_uplink.empty()) {
        os << ",\n      \"bind_interface\": \"" << sb_detail::json_escape(phys_uplink) << "\"";
    }
    sb_detail::emit_dial_fields(os, settings);
    os << "\n    },\n"
       << "    {\n"
       << "      \"type\": \"socks\",\n"
       << "      \"tag\": \"virus-dpi\",\n"
       << "      \"server\": \"127.0.0.1\",\n"
       << "      \"server_port\": " << prof.options.local_proxy_port << ",\n"
       << "      \"version\": \"5\",\n"
       << "      \"inet4_bind_address\": \"127.0.0.1\"";
    sb_detail::emit_dial_fields(os, settings);
    os << "\n    }";

    // Emit native Proxy Server outbounds
    for (const auto& px : prof.proxies) {
        std::string tag = "proxy-" + std::to_string(px.id);
        if (px.type == ProxyType::SOCKS5 || px.type == ProxyType::SOCKS4) {
            os << ",\n    {\n"
               << "      \"type\": \"socks\",\n"
               << "      \"tag\": \"" << tag << "\",\n"
               << "      \"server\": \"" << sb_detail::json_escape(px.address) << "\",\n"
               << "      \"server_port\": " << px.port << ",\n"
               << "      \"version\": \"" << (px.type == ProxyType::SOCKS4 ? "4a" : "5") << "\"";
            if (px.address == "127.0.0.1") {
                os << ",\n      \"inet4_bind_address\": \"127.0.0.1\"";
            }
            if (px.auth_enabled && !px.username.empty()) {
                os << ",\n      \"username\": \"" << sb_detail::json_escape(px.username) << "\""
                   << ",\n      \"password\": \"" << sb_detail::json_escape(px.password) << "\"";
            }
            sb_detail::emit_dial_fields(os, settings);
            os << "\n    }";
        } else if (px.type == ProxyType::HTTP || px.type == ProxyType::HTTPS) {
            os << ",\n    {\n"
               << "      \"type\": \"http\",\n"
               << "      \"tag\": \"" << tag << "\",\n"
               << "      \"server\": \"" << sb_detail::json_escape(px.address) << "\",\n"
               << "      \"server_port\": " << px.port;
            if (px.address == "127.0.0.1") {
                os << ",\n      \"inet4_bind_address\": \"127.0.0.1\"";
            }
            if (px.auth_enabled && !px.username.empty()) {
                os << ",\n      \"username\": \"" << sb_detail::json_escape(px.username) << "\""
                   << ",\n      \"password\": \"" << sb_detail::json_escape(px.password) << "\"";
            }
            if (px.type == ProxyType::HTTPS) {
                os << ",\n      \"tls\": { \"enabled\": true }";
            }
            sb_detail::emit_dial_fields(os, settings);
            os << "\n    }";
        }
    }

    // Emit native Adapter-bound Direct outbounds for physical/external UP adapters referenced in rules
    std::map<std::string, std::string> if_tag_map; // lower_name -> tag
    int if_seq = 0;
    for (const auto& r : prof.rules) {
        if (!r.enabled || r.action_type != ActionType::DIRECT || r.bind_interface.empty()) continue;
        if (sb_detail::is_virus_dpi_adapter_ref(r.bind_interface, settings)) continue; // Uses built-in virus-dpi outbound
        std::string exact_if;
        if (sb_detail::resolve_adapter_up(r.bind_interface, adapters, exact_if)) {
            std::string key = AdapterMonitor::to_lower_copy(exact_if);
            if (if_tag_map.find(key) == if_tag_map.end()) {
                std::string tag = "adapter-" + std::to_string(++if_seq);
                if_tag_map[key] = tag;
                os << ",\n    {\n"
                   << "      \"type\": \"direct\",\n"
                   << "      \"tag\": \"" << tag << "\",\n"
                   << "      \"bind_interface\": \"" << sb_detail::json_escape(exact_if) << "\"";
                sb_detail::emit_dial_fields(os, settings);
                os << "\n    }";
            }
        }
    }

    os << "\n  ],\n";

    // ==================== ROUTE ====================
    bool use_dpi_default = settings.dpi_enabled && !direct_bypass;
    std::string default_direct_out = use_dpi_default ? "virus-dpi" : "direct";
    std::string final_outbound = default_direct_out;

    std::string r_def_if = settings.get_sb("route.default_interface");
    bool r_auto_if = settings.get_sb_bool("route.auto_detect_interface");

    os << "  \"route\": {\n";
    if (!r_def_if.empty()) {
        os << "    \"default_interface\": \"" << sb_detail::json_escape(r_def_if) << "\",\n";
    } else if (r_auto_if) {
        os << "    \"auto_detect_interface\": true,\n";
    }
    if (settings.get_sb_bool("route.find_process")) {
        os << "    \"find_process\": true,\n";
    }
    if (settings.get_sb_bool("route.find_neighbor")) {
        os << "    \"find_neighbor\": true,\n";
    }
    int r_dmark = settings.get_sb_int("route.default_mark", 0);
    if (r_dmark > 0) {
        os << "    \"default_mark\": " << r_dmark << ",\n";
    }
    if (settings.get_sb_bool("route.override_android_vpn")) {
        os << "    \"override_android_vpn\": true,\n";
    }
    if (dns_enabled) {
        std::string ddr = settings.get_sb("route.default_domain_resolver");
        if (ddr.empty()) ddr = "dns-primary";
        os << "    \"default_domain_resolver\": \"" << sb_detail::json_escape(ddr) << "\",\n";
    }

    os << "    \"rules\": [\n";
    bool first_rule = true;
    auto sep = [&]() {
        if (!first_rule) os << ",\n";
        first_rule = false;
    };

    if (sniff_on) {
        sep();
        os << "      { \"action\": \"sniff\"";
        auto sniffers = sb_detail::split_csv(settings.get_sb("tun.sniff_protocols"));
        if (!sniffers.empty()) {
            os << ", \"sniffer\": " << sb_detail::json_str_array(sniffers);
        }
        std::string sto = settings.get_sb("tun.sniff_timeout");
        if (!sto.empty() && sto != "300ms") {
            os << ", \"timeout\": \"" << sb_detail::json_escape(sto) << "\"";
        }
        os << " }";
    }

    // CRITICAL FIX #22: Hijack DNS traffic (172.19.0.2:53 and port 53) BEFORE ip_is_private & udp rules!
    if (dns_enabled && settings.get_sb_bool("dns.hijack_dns")) {
        sep();
        os << "      { \"protocol\": \"dns\", \"action\": \"hijack-dns\" }";
    }

    // Critical loop-guard (case-insensitive): VIRUS.exe, sing-box.exe, and private/UDP always bypass DPI proxy loop
    std::vector<std::string> guard_re = {
        sb_detail::proc_to_path_regex("VIRUS.exe"),
        sb_detail::proc_to_path_regex("sing-box.exe"),
        sb_detail::proc_to_path_regex("SingGreenRouter.exe"),
        sb_detail::proc_to_path_regex("GreenTunnel.exe"),
    };
    sep();
    os << "      {\n"
       << "        \"process_path_regex\": " << sb_detail::json_str_array(guard_re) << ",\n"
       << "        \"outbound\": \"direct\"\n"
       << "      }";
    sep();
    os << "      {\n"
       << "        \"ip_is_private\": true,\n"
       << "        \"outbound\": \"direct\"\n"
       << "      }";
    sep();
    os << "      {\n"
       << "        \"network\": \"udp\",\n"
       << "        \"outbound\": \"direct\"\n"
       << "      }";

    if (!direct_bypass) {
        for (const auto& r : prof.rules) {
            if (!r.enabled) continue;

            // Resolve target outbound or reject action
            bool is_reject = (r.action_type == ActionType::BLOCK);
            std::string out_tag = default_direct_out;
            if (r.action_type == ActionType::PROXY) {
                if (prof.find_proxy(r.action_id)) out_tag = "proxy-" + std::to_string(r.action_id);
                else out_tag = default_direct_out;
            } else if (r.action_type == ActionType::CHAIN) {
                if (const auto* ch = prof.find_chain(r.action_id); ch && !ch->proxy_ids.empty() && prof.find_proxy(ch->proxy_ids.front())) {
                    out_tag = "proxy-" + std::to_string(ch->proxy_ids.front());
                }
            } else if (r.action_type == ActionType::DIRECT) {
                if (!r.bind_interface.empty()) {
                    if (sb_detail::is_virus_dpi_adapter_ref(r.bind_interface, settings)) {
                        out_tag = settings.dpi_enabled ? "virus-dpi" : "direct";
                    } else {
                        std::string exact_if;
                        if (!sb_detail::resolve_adapter_up(r.bind_interface, adapters, exact_if)) {
                            continue;
                        }
                        auto it = if_tag_map.find(AdapterMonitor::to_lower_copy(exact_if));
                        out_tag = (it != if_tag_map.end()) ? it->second : "direct";
                    }
                } else {
                    std::string nl = AdapterMonitor::to_lower_copy(r.name);
                    if (nl.find("direct only") != std::string::npos || nl.find("localhost") != std::string::npos) {
                        out_tag = "direct";
                    } else {
                        out_tag = default_direct_out;
                    }
                }
            }

            // Collect rule matchers
            std::vector<std::string> procs, domains, domain_suffixes, ip_cidrs, port_ranges;
            std::vector<int> ports;

            for (const auto& app : match::split_semicolon(r.applications)) {
                if (app == "*" || app.empty()) continue;
                std::string base = app;
                size_t sl = base.find_last_of("\\/");
                if (sl != std::string::npos) base = base.substr(sl + 1);
                if (!base.empty()) {
                    procs.push_back(sb_detail::proc_to_path_regex(base));
                }
            }

            for (const auto& tgt : match::split_semicolon(r.targets)) {
                if (tgt == "*" || tgt.empty()) continue;
                std::string tl = match::to_lower_copy(tgt);
                if (tl == "localhost" || tl == "%computername%" || tl == "::1" || tl == "127.0.0.1" ||
                    tl == "wsl.localhost" || tl == "*.localhost") {
                    continue;
                }
                uint32_t ip_val = 0;
                std::string wc_cidr;
                if (tgt.find('/') != std::string::npos) {
                    ip_cidrs.push_back(tgt);
                } else if (match::parse_ipv4(tgt, ip_val)) {
                    ip_cidrs.push_back(tgt + "/32");
                } else if (sb_detail::wildcard_ip_to_cidr(tgt, wc_cidr)) {
                    ip_cidrs.push_back(wc_cidr);
                } else if (tgt.rfind("*.", 0) == 0 && tgt.size() > 2) {
                    domain_suffixes.push_back(tgt.substr(2));
                } else if (tgt.find('*') == std::string::npos && tgt.find('?') == std::string::npos) {
                    domains.push_back(tgt);
                }
            }

            for (const auto& pt : match::split_semicolon(r.ports)) {
                if (pt == "*" || pt.empty()) continue;
                size_t dash = pt.find('-');
                if (dash != std::string::npos) {
                    try {
                        int lo = std::stoi(detail::trim_copy(pt.substr(0, dash)));
                        int hi = std::stoi(detail::trim_copy(pt.substr(dash + 1)));
                        if (lo > 0 && hi > 0 && lo <= hi) {
                            port_ranges.push_back(std::to_string(lo) + ":" + std::to_string(hi));
                        }
                    } catch (...) {}
                } else {
                    try {
                        int pv = std::stoi(pt);
                        if (pv > 0 && pv <= 65535) ports.push_back(pv);
                    } catch (...) {}
                }
            }

            bool has_cond = !procs.empty() || !domains.empty() || !domain_suffixes.empty() ||
                            !ip_cidrs.empty() || !ports.empty() || !port_ranges.empty();

            if (!has_cond) {
                bool had_any_filter = !detail::trim_copy(r.applications).empty() ||
                                      !detail::trim_copy(r.targets).empty() ||
                                      !detail::trim_copy(r.ports).empty();
                if (!had_any_filter) {
                    if (is_reject) {
                        sep();
                        os << "      { \"network\": [\"tcp\", \"udp\"], \"action\": \"reject\" }";
                    } else {
                        final_outbound = out_tag;
                    }
                    break;
                }
                continue;
            }

            sep();
            os << "      {\n";
            if (!procs.empty())           os << "        \"process_path_regex\": " << sb_detail::json_str_array(procs) << ",\n";
            if (!domains.empty())         os << "        \"domain\": " << sb_detail::json_str_array(domains) << ",\n";
            if (!domain_suffixes.empty()) os << "        \"domain_suffix\": " << sb_detail::json_str_array(domain_suffixes) << ",\n";
            if (!ip_cidrs.empty())        os << "        \"ip_cidr\": " << sb_detail::json_str_array(ip_cidrs) << ",\n";
            if (!ports.empty())           os << "        \"port\": " << sb_detail::json_int_array(ports) << ",\n";
            if (!port_ranges.empty())     os << "        \"port_range\": " << sb_detail::json_str_array(port_ranges) << ",\n";
            if (is_reject) {
                os << "        \"action\": \"reject\"\n";
            } else {
                os << "        \"outbound\": \"" << sb_detail::json_escape(out_tag) << "\"\n";
            }
            os << "      }";
        }
    }

    std::string final_ovr = settings.get_sb("route.final_override");
    if (!final_ovr.empty()) final_outbound = final_ovr;

    os << "\n    ],\n"
       << "    \"final\": \"" << sb_detail::json_escape(final_outbound) << "\"\n"
       << "  },\n";

    // ==================== EXPERIMENTAL ====================
    os << "  \"experimental\": {\n";
    bool first_exp = true;
    auto exp_sep = [&]() {
        if (!first_exp) os << ",\n";
        first_exp = false;
    };

    if (settings.get_sb_bool("cache.enabled")) {
        exp_sep();
        os << "    \"cache_file\": {\n"
           << "      \"enabled\": true,\n"
           << "      \"path\": \"" << sb_detail::json_escape(settings.get_sb("cache.path")) << "\"";
        std::string cid = settings.get_sb("cache.cache_id");
        if (!cid.empty()) os << ",\n      \"cache_id\": \"" << sb_detail::json_escape(cid) << "\"";
        if (settings.get_sb_bool("cache.store_fakeip")) os << ",\n      \"store_fakeip\": true";
        if (settings.get_sb_bool("cache.store_rdrc")) {
            os << ",\n      \"store_rdrc\": true";
            std::string rto = settings.get_sb("cache.rdrc_timeout");
            if (!rto.empty() && rto != "7d") os << ",\n      \"rdrc_timeout\": \"" << sb_detail::json_escape(rto) << "\"";
        }
        os << "\n    }";
    }

    {
        exp_sep();
        std::string ctrl = settings.get_sb("clash.external_controller");
        if (ctrl.empty()) ctrl = "127.0.0.1:" + std::to_string(prof.options.singbox_clash_port);
        os << "    \"clash_api\": {\n"
           << "      \"external_controller\": \"" << sb_detail::json_escape(ctrl) << "\"";
        std::string ui = settings.get_sb("clash.external_ui");
        if (!ui.empty()) os << ",\n      \"external_ui\": \"" << sb_detail::json_escape(ui) << "\"";
        std::string ui_url = settings.get_sb("clash.external_ui_download_url");
        if (!ui_url.empty()) os << ",\n      \"external_ui_download_url\": \"" << sb_detail::json_escape(ui_url) << "\"";
        std::string sec = settings.get_sb("clash.secret");
        if (!sec.empty()) os << ",\n      \"secret\": \"" << sb_detail::json_escape(sec) << "\"";
        std::string dmode = settings.get_sb("clash.default_mode");
        if (!dmode.empty() && dmode != "rule") os << ",\n      \"default_mode\": \"" << sb_detail::json_escape(dmode) << "\"";
        auto origins = sb_detail::split_csv(settings.get_sb("clash.allow_origin"));
        if (!origins.empty()) os << ",\n      \"access_control_allow_origin\": " << sb_detail::json_str_array(origins);
        if (settings.get_sb_bool("clash.allow_private_network")) os << ",\n      \"access_control_allow_private_network\": true";
        os << "\n    }";
    }

    std::string v2l = settings.get_sb("v2ray.listen");
    if (!v2l.empty()) {
        exp_sep();
        os << "    \"v2ray_api\": {\n"
           << "      \"listen\": \"" << sb_detail::json_escape(v2l) << "\"";
        if (settings.get_sb_bool("v2ray.stats_enabled")) {
            os << ",\n      \"stats\": { \"enabled\": true }";
        }
        os << "\n    }";
    }

    {
        std::string dl = settings.get_sb("debug.listen");
        int gcp = settings.get_sb_int("debug.gc_percent", 0);
        int mst = settings.get_sb_int("debug.max_stack", 0);
        int mth = settings.get_sb_int("debug.max_threads", 0);
        bool pof = settings.get_sb_bool("debug.panic_on_fault");
        if (!dl.empty() || gcp > 0 || mst > 0 || mth > 0 || pof) {
            exp_sep();
            os << "    \"debug\": {";
            bool df = true;
            auto dsep = [&]() { os << (df ? "\n" : ",\n"); df = false; };
            if (!dl.empty()) { dsep(); os << "      \"listen\": \"" << sb_detail::json_escape(dl) << "\""; }
            if (gcp > 0)     { dsep(); os << "      \"gc_percent\": " << gcp; }
            if (mst > 0)     { dsep(); os << "      \"max_stack\": " << mst; }
            if (mth > 0)     { dsep(); os << "      \"max_threads\": " << mth; }
            if (pof)         { dsep(); os << "      \"panic_on_fault\": true"; }
            os << "\n    }";
        }
    }

    os << "\n  }\n"
       << "}\n";
    return os.str();
}

// Run bundled `sing-box check -c <temp.json>` synchronously to validate a generated config live
inline bool run_singbox_check(const std::string& exe_dir, const std::string& json_content, std::string& output_out) {
#ifdef _WIN32
    std::string sb_exe = (std::filesystem::path(exe_dir) / "sing-box.exe").string();
    if (!std::filesystem::exists(sb_detail::utf8_fs_path(sb_exe))) {
        output_out = "sing-box.exe not found in " + exe_dir;
        return false;
    }
    std::string tmp_cfg = (std::filesystem::path(exe_dir) / "singbox_check_tmp.json").string();
    {
        std::ofstream f(sb_detail::utf8_fs_path(tmp_cfg), std::ios::binary | std::ios::trunc);
        if (!f) { output_out = "Failed to write temporary config file."; return false; }
        f.write(json_content.data(), static_cast<std::streamsize>(json_content.size()));
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hRead = nullptr, hWrite = nullptr;
    CreatePipe(&hRead, &hWrite, &sa, 0);
    if (hRead) SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    std::string cmd_utf8 = "\"" + sb_exe + "\" check -c \"" + tmp_cfg + "\"";
    int wlen = MultiByteToWideChar(CP_UTF8, 0, cmd_utf8.c_str(), -1, nullptr, 0);
    std::wstring cmd_w(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, cmd_utf8.c_str(), -1, cmd_w.data(), wlen);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | (hWrite ? STARTF_USESTDHANDLES : 0);
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    PROCESS_INFORMATION pi{};

    BOOL ok = CreateProcessW(nullptr, cmd_w.data(), nullptr, nullptr, hWrite ? TRUE : FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (hWrite) CloseHandle(hWrite);
    std::string cap;
    DWORD exit_code = 1;
    if (ok) {
        if (hRead) {
            char buf[512];
            DWORD got = 0;
            while (ReadFile(hRead, buf, sizeof(buf) - 1, &got, nullptr) && got > 0) {
                cap.append(buf, got);
            }
            CloseHandle(hRead);
        }
        WaitForSingleObject(pi.hProcess, 8000);
        GetExitCodeProcess(pi.hProcess, &exit_code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
        if (hRead) CloseHandle(hRead);
        cap = "CreateProcessW failed (err=" + std::to_string(GetLastError()) + ")";
    }
    std::error_code ec;
    std::filesystem::remove(sb_detail::utf8_fs_path(tmp_cfg), ec);
    output_out = sb_detail::strip_ansi(cap);
    if (exit_code == 0 && output_out.empty()) output_out = "sing-box check PASSED (0 errors).";
    return (ok && exit_code == 0);
#else
    (void)exe_dir; (void)json_content;
    output_out = "Live sing-box check is available on Windows.";
    return true;
#endif
}

struct ClashConnSnapshot {
    std::string id;
    std::string app_name;
    std::string process_path;
    std::string target_host;
    uint16_t target_port = 0;
    std::string network = "TCP";
    std::string rule_name;
    std::string outbound;
    uint64_t upload = 0;
    uint64_t download = 0;
};

// Decode RFC 8259 JSON string escapes including \uXXXX (fixes \u003e -> '>' mangling, #36)
inline std::string json_unescape_string(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            char next = raw[++i];
            switch (next) {
                case '\\': out.push_back('\\'); break;
                case '"':  out.push_back('"'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (i + 4 < raw.size()) {
                        int h0 = hex_val(raw[i + 1]);
                        int h1 = hex_val(raw[i + 2]);
                        int h2 = hex_val(raw[i + 3]);
                        int h3 = hex_val(raw[i + 4]);
                        if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                            uint32_t cp = static_cast<uint32_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                            i += 4;
                            if (cp < 0x80) {
                                out.push_back(static_cast<char>(cp));
                            } else if (cp < 0x800) {
                                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            } else {
                                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            }
                            break;
                        }
                    }
                    out.push_back('u');
                    break;
                }
                default: out.push_back(next); break;
            }
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

// Convert raw sing-box internal rule string (e.g. "network=udp => route(direct)") into a clean Proxifier-style rule name (#36)
inline std::string format_clash_rule_display(const std::string& raw_rule,
                                             const std::string& app_name,
                                             const ProxifierProfile& prof) {
    std::string r = raw_rule;
    // Strip any leftover "=u003e" or "=>" routing suffix
    size_t arrow = r.find("=>");
    if (arrow != std::string::npos) r = r.substr(0, arrow);
    while (!r.empty() && std::isspace(static_cast<unsigned char>(r.back()))) r.pop_back();
    while (!r.empty() && std::isspace(static_cast<unsigned char>(r.front()))) r.erase(r.begin());

    if (r.empty() || r == "final" || r == "Default") return "Default";
    if (r.find("ip_is_private=true") != std::string::npos) return "Local / Private Network";
    if (r.find("network=udp") != std::string::npos) return "UDP Direct";
    if (r.find("protocol=dns") != std::string::npos || r.find("hijack-dns") != std::string::npos) return "DNS (Encrypted DoH)";
    if (r.find("VIRUS.exe") != std::string::npos || r.find("sing-box.exe") != std::string::npos) return "Loop Guard (VIRUS)";

    // Match against active .ppx rules by process name when sing-box matched a process_path_regex rule
    if (!app_name.empty()) {
        std::string al = AdapterMonitor::to_lower_copy(app_name);
        for (const auto& pr : prof.rules) {
            if (!pr.enabled) continue;
            for (const auto& app : match::split_semicolon(pr.applications)) {
                std::string bl = AdapterMonitor::to_lower_copy(app);
                size_t sl = bl.find_last_of("\\/");
                if (sl != std::string::npos) bl = bl.substr(sl + 1);
                if (!bl.empty() && bl != "*" && bl == al) {
                    return pr.name.empty() ? "App Rule" : pr.name;
                }
            }
        }
    }
    if (r.find("process_path_regex=") != std::string::npos) return "Application Rule";
    if (r.find("domain_suffix=") != std::string::npos || r.find("domain=") != std::string::npos) return "Domain Rule";
    if (r.find("ip_cidr=") != std::string::npos) return "IP / CIDR Rule";
    if (r.find("port=") != std::string::npos || r.find("port_range=") != std::string::npos) return "Port Rule";
    return r;
}

// Map sing-box internal outbound tags ("direct", "virus-dpi", "adapter-N", "proxy-N") to friendly adapter/proxy names (#36)
inline std::string format_clash_outbound_display(const std::string& outbound,
                                                 const ProxifierProfile& prof,
                                                 const AppSettings& settings,
                                                 const std::string& active_uplink_name,
                                                 const std::map<std::string, std::string>& adapter_tags) {
    if (outbound == "virus-dpi") {
        return settings.effective_adapter_name() + " (GreenDPI)";
    }
    if (outbound == "direct" || outbound.empty()) {
        return active_uplink_name.empty() ? "Direct" : ("Direct (" + active_uplink_name + ")");
    }
    auto ait = adapter_tags.find(outbound);
    if (ait != adapter_tags.end() && !ait->second.empty()) {
        return "Direct (" + ait->second + ")";
    }
    if (outbound.rfind("proxy-", 0) == 0) {
        try {
            int pid = std::stoi(outbound.substr(6));
            if (const auto* px = prof.find_proxy(pid)) {
                return "Proxy " + proxy_type_to_string(px->type) + " " + px->address + ":" + std::to_string(px->port);
            }
        } catch (...) {}
    }
    return outbound;
}

class SingBoxBridge {
public:
    using LogCallback = std::function<void(int level, const std::string& msg)>;

    SingBoxBridge() = default;
    ~SingBoxBridge() { stop(); }

    void set_log_callback(LogCallback cb) {
        std::lock_guard lk(cb_mu_);
        log_cb_ = std::move(cb);
    }

    static bool is_process_elevated() {
#ifdef _WIN32
        BOOL elevated = FALSE;
        HANDLE tok = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            TOKEN_ELEVATION te{};
            DWORD sz = sizeof(te);
            if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &sz)) {
                elevated = (te.TokenIsElevated != 0);
            }
            CloseHandle(tok);
        }
        return elevated != FALSE;
#else
        return true;
#endif
    }

    static std::string find_binary(const std::string& exe_dir, const std::string& filename) {
        namespace fs = std::filesystem;
        std::vector<fs::path> candidates = {
            fs::u8path(exe_dir) / filename,
            fs::u8path(exe_dir) / "bin" / filename,
            fs::current_path() / filename,
            fs::current_path() / "bin" / filename
        };
        for (const auto& p : candidates) {
            std::error_code ec;
            if (fs::exists(p, ec) && fs::is_regular_file(p, ec)) {
                return p.string();
            }
        }
        return {};
    }

    bool start(const ProxifierProfile& prof, const std::string& exe_dir,
               bool direct_bypass = false, const std::vector<AdapterInfo>& adapters = {},
               const AppSettings& settings = AppSettings{}) {
        stop();
        exe_dir_ = exe_dir;
        clash_port_ = prof.options.singbox_clash_port;
        active_adapter_name_ = settings.effective_adapter_name();
        active_stack_ = settings_detail::sanitize_stack(settings.adapter_stack);
        config_path_ = (sb_detail::utf8_fs_path(exe_dir) / "singbox_runtime.json").string();

        if (!prof.options.tun_enabled || !settings.adapter_enabled) {
            set_status("TUN Disabled (Mixed Proxy + DPI Active)");
            emit_log(1, "[Sing-box] Virtual adapter disabled by settings — operating in User-Space Mixed Proxy + DPI mode on 127.0.0.1:" +
                        std::to_string(prof.options.local_proxy_port));
            return false;
        }

        if (!is_process_elevated()) {
            set_status("TUN Standby (Needs Admin) — Mixed Proxy Active");
            emit_log(2, "[Sing-box] Administrator privileges are required to create " + active_adapter_name_ +
                        " (wintun.dll). Use the Admin / SYSTEM / TI privilege slider in the top-right toolbar.");
            return false;
        }

        singbox_exe_ = find_binary(exe_dir, "sing-box.exe");
        std::string wintun = find_binary(exe_dir, "wintun.dll");
        if (singbox_exe_.empty()) {
            set_status("sing-box.exe not found (Mixed Proxy + DPI Active)");
            emit_log(2, "[Sing-box] sing-box.exe not found in app/bin directory — staying active in Mixed Proxy + DPI mode (127.0.0.1:" +
                        std::to_string(prof.options.local_proxy_port) + ")");
            return false;
        }

        active_log_output_.clear();
        if (settings.get_sb_bool("log.enabled")) {
            std::string lo = settings.get_sb("log.output");
            if (!lo.empty()) {
                std::filesystem::path lp = sb_detail::utf8_fs_path(lo);
                if (lp.is_relative()) lp = sb_detail::utf8_fs_path(exe_dir) / lp;
                active_log_output_ = lp.string();
            }
        }
        if (!write_config(prof, direct_bypass, adapters, settings)) {
            set_status("Config write failed");
            return false;
        }

        emit_log(1, "[Sing-box] Starting user-space " + active_stack_ + " L3 TUN (" + active_adapter_name_ +
                    ", MTU=" + std::to_string(settings.adapter_mtu) +
                    ", DPI=" + (settings.dpi_enabled ? "ON" : "OFF") +
                    ", wintun=" + (wintun.empty() ? "system-search" : "bundled") +
                    ", rules=" + std::to_string(prof.rules.size()) + ", 0 custom WFP drivers)");

        want_running_.store(true, std::memory_order_release);
        if (settings.gt_auto_firewall) ensure_singbox_firewall_rule(singbox_exe_);
        cleanup_stale_singbox_processes();
        if (!spawn_once()) {
            want_running_.store(false, std::memory_order_release);
            return false;
        }
        start_log_tailer();

        watchdog_ = std::thread([this]() {
            [[maybe_unused]] int rapid_restarts = 0;
            while (want_running_.load(std::memory_order_acquire)) {
#ifdef _WIN32
                HANDLE proc = nullptr;
                {
                    std::lock_guard lk(proc_mu_);
                    proc = proc_handle_;
                }
                if (proc) {
                    DWORD wr = WaitForSingleObject(proc, 400);
                    if (wr == WAIT_OBJECT_0 && want_running_.load(std::memory_order_acquire)) {
                        DWORD code = 0;
                        GetExitCodeProcess(proc, &code);
                        close_handles();
                        ++rapid_restarts;
                        if (rapid_restarts <= 3) {
                            emit_log(2, "[Sing-box Watchdog] Process exited (code=" + std::to_string(code) +
                                        ") — auto-restarting to keep VIRUS always active (attempt " + std::to_string(rapid_restarts) + "/3)");
                            std::this_thread::sleep_for(std::chrono::milliseconds(800));
                            if (want_running_.load(std::memory_order_acquire)) spawn_once();
                        } else {
                            set_status("TUN Error (See Output Log) — Mixed Proxy Active");
                            emit_log(0, "[Sing-box Watchdog] TUN could not stay up after 3 attempts (see [Sing-box] errors above). VIRUS remains active in Mixed Proxy + DPI mode.");
                            break;
                        }
                    }
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(300));
                }
#else
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
#endif
            }
        });
        return true;
    }

    // Fast live reload of Sing-box routing table when .ppx rules, adapter settings, NICs, or power state change (#44)
    bool reload(const ProxifierProfile& prof, bool direct_bypass, const std::vector<AdapterInfo>& adapters,
                const AppSettings& settings = AppSettings{}, bool force_restart = false) {
        if (!prof.options.tun_enabled || !settings.adapter_enabled) {
            if (is_running()) stop();
            return false;
        }
        if (exe_dir_.empty() || !is_process_elevated()) return false;
        std::string js = generate_singbox_config_json(prof, direct_bypass, adapters, settings);
        if (!force_restart && js == last_config_json_ && is_running()) return true; // No effective TUN config change
        return start(prof, exe_dir_, direct_bypass, adapters, settings);
    }

    void stop() {
        want_running_.store(false, std::memory_order_release);
        terminate_child();
        if (watchdog_.joinable()) watchdog_.join();
        close_handles();
        if (pipe_reader_.joinable()) pipe_reader_.join();
        if (log_tailer_.joinable()) log_tailer_.join();
        set_status("Stopped");
    }

    bool is_running() const {
        return child_pid_.load(std::memory_order_acquire) != 0;
    }

    uint32_t child_pid() const {
        return child_pid_.load(std::memory_order_acquire);
    }

    std::string status_text() const {
        std::lock_guard lk(st_mu_);
        return status_text_;
    }

    // Parses Sing-box Clash API (/connections) JSON regardless of key order (v1.14.8 emits {"chains":[ first, #32)
    static bool parse_clash_connections_json(const std::string& body,
                                             std::vector<ClashConnSnapshot>& out_conns,
                                             uint64_t& out_upload_total,
                                             uint64_t& out_download_total) {
        out_conns.clear();
        out_upload_total = 0;
        out_download_total = 0;
        if (body.empty()) return false;

        auto extract_u64 = [](const std::string& j, const std::string& key, size_t from = 0) -> uint64_t {
            std::string needle = "\"" + key + "\":";
            size_t p = j.find(needle, from);
            if (p == std::string::npos) return 0;
            p += needle.size();
            while (p < j.size() && (j[p] == ' ' || j[p] == '"')) ++p;
            uint64_t v = 0;
            while (p < j.size() && std::isdigit(static_cast<unsigned char>(j[p]))) {
                v = v * 10 + static_cast<uint64_t>(j[p] - '0');
                ++p;
            }
            return v;
        };
        auto extract_str = [](const std::string& j, const std::string& key, size_t from = 0) -> std::string {
            std::string needle = "\"" + key + "\":";
            size_t p = j.find(needle, from);
            if (p == std::string::npos) return {};
            p += needle.size();
            while (p < j.size() && j[p] == ' ') ++p;
            if (p >= j.size() || j[p] != '"') return {};
            ++p;
            std::string raw;
            while (p < j.size()) {
                if (j[p] == '\\' && p + 1 < j.size()) {
                    raw.push_back(j[p]);
                    raw.push_back(j[p + 1]);
                    p += 2;
                    continue;
                }
                if (j[p] == '"') break;
                raw.push_back(j[p++]);
            }
            return json_unescape_string(raw);
        };

        out_download_total = extract_u64(body, "downloadTotal");
        out_upload_total = extract_u64(body, "uploadTotal");

        size_t ckey = body.find("\"connections\":");
        if (ckey == std::string::npos) return true;
        size_t carr = body.find('[', ckey + 14);
        size_t cnull = body.find("null", ckey + 14);
        if (carr == std::string::npos || (cnull != std::string::npos && cnull < carr)) return true;

        size_t pos = carr + 1;
        while (pos < body.size()) {
            while (pos < body.size() && (body[pos] == ' ' || body[pos] == ',' || body[pos] == '\r' || body[pos] == '\n' || body[pos] == '\t')) ++pos;
            if (pos >= body.size() || body[pos] == ']') break;
            if (body[pos] != '{') {
                ++pos;
                continue;
            }
            size_t obj_start = pos;
            int depth = 0;
            bool in_str = false;
            bool escaped = false;
            size_t obj_end = obj_start;
            for (; obj_end < body.size(); ++obj_end) {
                char ch = body[obj_end];
                if (in_str) {
                    if (escaped) { escaped = false; }
                    else if (ch == '\\') { escaped = true; }
                    else if (ch == '"') { in_str = false; }
                } else {
                    if (ch == '"') in_str = true;
                    else if (ch == '{') ++depth;
                    else if (ch == '}') {
                        if (--depth == 0) { ++obj_end; break; }
                    }
                }
            }
            if (depth != 0) break;
            std::string obj = body.substr(obj_start, obj_end - obj_start);
            pos = obj_end;

            ClashConnSnapshot c;
            c.id = extract_str(obj, "id");
            if (c.id.empty()) continue;
            c.upload = extract_u64(obj, "upload");
            c.download = extract_u64(obj, "download");
            c.network = extract_str(obj, "network");
            std::transform(c.network.begin(), c.network.end(), c.network.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
            if (c.network.empty()) c.network = "TCP";

            std::string host = extract_str(obj, "host");
            std::string dst_ip = extract_str(obj, "destinationIP");
            c.target_host = !host.empty() ? host : dst_ip;
            c.target_port = static_cast<uint16_t>(extract_u64(obj, "destinationPort"));

            std::string proc_path = extract_str(obj, "processPath");
            std::string proc = extract_str(obj, "process");
            if (proc_path.empty() && proc.find_first_of("\\/") != std::string::npos) proc_path = proc;
            c.process_path = proc_path;
            std::string basis = !proc.empty() ? proc : proc_path;
            size_t sl = basis.find_last_of("\\/");
            c.app_name = (sl == std::string::npos) ? basis : basis.substr(sl + 1);
            if (c.app_name.empty()) c.app_name = "System/TUN";

            c.rule_name = extract_str(obj, "rule");
            if (c.rule_name.empty()) c.rule_name = "Default";

            size_t chp = obj.find("\"chains\":");
            if (chp != std::string::npos) {
                size_t br = obj.find('[', chp + 9);
                if (br != std::string::npos) {
                    size_t q1 = obj.find('"', br + 1);
                    size_t q2 = (q1 != std::string::npos) ? obj.find('"', q1 + 1) : std::string::npos;
                    if (q1 != std::string::npos && q2 != std::string::npos) {
                        c.outbound = obj.substr(q1 + 1, q2 - q1 - 1);
                    }
                }
            }
            if (c.outbound.empty()) c.outbound = "direct";
            out_conns.push_back(std::move(c));
        }
        return true;
    }

    // Polls Sing-box Clash API (/connections) for real-time system-wide TUN connections & traffic
    bool poll_clash_connections(std::vector<ClashConnSnapshot>& out_conns,
                                uint64_t& out_upload_total, uint64_t& out_download_total) const {
        out_conns.clear();
        out_upload_total = 0;
        out_download_total = 0;
#ifdef _WIN32
        if (!is_running() || clash_port_ == 0) return false;
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return false;
        DWORD to = 400;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(clash_port_);
        if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            closesocket(s);
            return false;
        }
        std::string req = "GET /connections HTTP/1.0\r\nHost: 127.0.0.1:" + std::to_string(clash_port_) + "\r\n\r\n";
        send(s, req.data(), static_cast<int>(req.size()), 0);
        std::string resp;
        char buf[8192];
        int n = 0;
        while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
            resp.append(buf, static_cast<size_t>(n));
            if (resp.size() > 4 * 1024 * 1024) break;
        }
        closesocket(s);

        size_t hdr_end = resp.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return false;
        std::string body = resp.substr(hdr_end + 4);
        return parse_clash_connections_json(body, out_conns, out_upload_total, out_download_total);
#else
        return false;
#endif
    }

private:
public:
    std::map<std::string, std::string> active_adapter_tags() const {
        std::lock_guard lk(st_mu_);
        return active_adapter_tags_;
    }

    std::string active_uplink_name() const {
        std::lock_guard lk(st_mu_);
        return active_uplink_name_;
    }

private:
    bool write_config(const ProxifierProfile& prof, bool direct_bypass, const std::vector<AdapterInfo>& adapters,
                      const AppSettings& settings) {
        {
            std::lock_guard lk(st_mu_);
            active_adapter_tags_.clear();
            active_uplink_name_.clear();
            for (const auto& a : adapters) {
                if (a.is_active_uplink && !a.is_virus_tun) { active_uplink_name_ = a.friendly_name; break; }
            }
            if (active_uplink_name_.empty()) {
                for (const auto& a : adapters) {
                    if (a.is_up && !a.is_virtual && !a.is_virus_tun) { active_uplink_name_ = a.friendly_name; break; }
                }
            }
            std::map<std::string, std::string> seen;
            int seq = 0;
            for (const auto& r : prof.rules) {
                if (!r.enabled || r.action_type != ActionType::DIRECT || r.bind_interface.empty()) continue;
                if (sb_detail::is_virus_dpi_adapter_ref(r.bind_interface, settings)) continue;
                std::string exact_if;
                if (sb_detail::resolve_adapter_up(r.bind_interface, adapters, exact_if)) {
                    std::string key = AdapterMonitor::to_lower_copy(exact_if);
                    if (seen.find(key) == seen.end()) {
                        std::string tag = "adapter-" + std::to_string(++seq);
                        seen[key] = tag;
                        active_adapter_tags_[tag] = exact_if;
                    }
                }
            }
        }
        std::string js = generate_singbox_config_json(prof, direct_bypass, adapters, settings);
        std::ofstream f(sb_detail::utf8_fs_path(config_path_), std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(js.data(), static_cast<std::streamsize>(js.size()));
        if (!f.good()) return false;
        last_config_json_ = std::move(js);
        return true;
    }

    void set_status(const std::string& s) {
        std::lock_guard lk(st_mu_);
        status_text_ = s;
    }

    void emit_log(int level, const std::string& msg) {
        LogCallback cb;
        {
            std::lock_guard lk(cb_mu_);
            cb = log_cb_;
        }
        if (cb) cb(level, msg);
    }

    bool spawn_once() {
#ifdef _WIN32
        if (pipe_reader_.joinable()) pipe_reader_.join();
        std::lock_guard lk(proc_mu_);
        if (!job_handle_) {
            job_handle_ = CreateJobObjectW(nullptr, nullptr);
            if (job_handle_) {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
                jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(job_handle_, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
            }
        }

        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        HANDLE hRead = nullptr, hWrite = nullptr;
        CreatePipe(&hRead, &hWrite, &sa, 0);
        if (hRead) SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

        std::string cmd_utf8 = "\"" + singbox_exe_ + "\" run -c \"" + config_path_ + "\"";
        int wlen = MultiByteToWideChar(CP_UTF8, 0, cmd_utf8.c_str(), -1, nullptr, 0);
        std::wstring cmd_w(static_cast<size_t>(wlen), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, cmd_utf8.c_str(), -1, cmd_w.data(), wlen);

        int dlen = MultiByteToWideChar(CP_UTF8, 0, exe_dir_.c_str(), -1, nullptr, 0);
        std::wstring dir_w(static_cast<size_t>(dlen), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, exe_dir_.c_str(), -1, dir_w.data(), dlen);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW | (hWrite ? STARTF_USESTDHANDLES : 0);
        si.wShowWindow = SW_HIDE;
        si.hStdOutput = hWrite;
        si.hStdError = hWrite;
        PROCESS_INFORMATION pi{};

        BOOL ok = CreateProcessW(nullptr, cmd_w.data(), nullptr, nullptr, hWrite ? TRUE : FALSE,
                                 CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, dir_w.c_str(), &si, &pi);
        if (hWrite) CloseHandle(hWrite);
        if (!ok) {
            if (hRead) CloseHandle(hRead);
            set_status("Spawn Failed (Mixed Proxy + DPI Active)");
            emit_log(0, "[Sing-box] CreateProcess failed (err=" + std::to_string(GetLastError()) + ")");
            return false;
        }
        if (job_handle_) AssignProcessToJobObject(job_handle_, pi.hProcess);
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);

        proc_handle_ = pi.hProcess;
        child_pid_.store(pi.dwProcessId, std::memory_order_release);
        set_status("Active (" + active_adapter_name_ + " / " + active_stack_ + ", PID " + std::to_string(pi.dwProcessId) + ")");
        emit_log(1, "[Sing-box] Engine ACTIVE (PID " + std::to_string(pi.dwProcessId) + ", JobObject-guarded, 0 custom kernel drivers)");

        if (hRead) {
            pipe_reader_ = std::thread([this, hRead]() {
                char buf[1024];
                DWORD got = 0;
                std::string pending;
                while (ReadFile(hRead, buf, sizeof(buf) - 1, &got, nullptr) && got > 0) {
                    pending.append(buf, got);
                    size_t nl = 0;
                    while ((nl = pending.find('\n')) != std::string::npos) {
                        std::string line = sb_detail::strip_ansi(pending.substr(0, nl));
                        pending.erase(0, nl + 1);
                        if (!line.empty() && line.back() == '\r') line.pop_back();
                        if (!line.empty()) {
                            int lvl = (line.find("FATAL") != std::string::npos || line.find("ERROR") != std::string::npos) ? 0 : 1;
                            emit_log(lvl, "[Sing-box] " + line);
                        }
                    }
                }
                CloseHandle(hRead);
            });
        }
        return true;
#else
        return false;
#endif
    }

    void cleanup_stale_singbox_processes() {
#ifdef _WIN32
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        uint32_t cur_child = child_pid_.load(std::memory_order_acquire);
        bool killed_any = false;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, L"sing-box.exe") == 0 && pe.th32ProcessID != cur_child) {
                    HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                    if (hp) {
                        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pe.th32ProcessID);
                        if (WaitForSingleObject(hp, 800) != WAIT_OBJECT_0) {
                            TerminateProcess(hp, 0);
                            WaitForSingleObject(hp, 1000);
                        }
                        CloseHandle(hp);
                        killed_any = true;
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        if (killed_any) {
            emit_log(1, "[Sing-box] Cleaned up stale orphaned sing-box.exe process before creating Wintun adapter");
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }
#endif
    }

    void start_log_tailer() {
        if (log_tailer_.joinable()) log_tailer_.join();
        if (active_log_output_.empty()) return;
        std::string path = active_log_output_;
        log_tailer_ = std::thread([this, path]() {
            std::streampos pos = 0;
            {
                std::ifstream init(sb_detail::utf8_fs_path(path), std::ios::binary | std::ios::ate);
                if (init) pos = init.tellg();
            }
            while (want_running_.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                std::ifstream f(sb_detail::utf8_fs_path(path), std::ios::binary);
                if (!f) continue;
                f.seekg(0, std::ios::end);
                std::streampos endp = f.tellg();
                if (endp < pos) pos = 0; // File truncated/rotated
                if (endp > pos) {
                    f.seekg(pos);
                    std::string line;
                    while (std::getline(f, line)) {
                        if (!line.empty() && line.back() == '\r') line.pop_back();
                        line = sb_detail::strip_ansi(line);
                        if (!line.empty()) {
                            int lvl = (line.find("FATAL") != std::string::npos || line.find("ERROR") != std::string::npos) ? 0 : 1;
                            emit_log(lvl, "[Sing-box] " + line);
                        }
                    }
                    f.clear();
                    pos = f.tellg();
                    if (pos == std::streampos(-1)) pos = endp;
                }
            }
        });
    }

    void terminate_child() {
#ifdef _WIN32
        bool had_proc = false;
        {
            std::lock_guard lk(proc_mu_);
            if (proc_handle_) {
                had_proc = true;
                DWORD pid = child_pid_.load(std::memory_order_acquire);
                // Graceful CTRL_BREAK_EVENT first so sing-box calls WintunCloseAdapter cleanly (#30)
                if (pid != 0) {
                    GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid);
                }
                if (WaitForSingleObject(proc_handle_, 2500) != WAIT_OBJECT_0) {
                    TerminateProcess(proc_handle_, 0);
                    WaitForSingleObject(proc_handle_, 1500);
                }
            }
            child_pid_.store(0, std::memory_order_release);
        }
        if (had_proc) {
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }
#endif
    }

    void close_handles() {
#ifdef _WIN32
        std::lock_guard lk(proc_mu_);
        if (proc_handle_) { CloseHandle(proc_handle_); proc_handle_ = nullptr; }
        if (job_handle_)  { CloseHandle(job_handle_);  job_handle_ = nullptr; }
        child_pid_.store(0, std::memory_order_release);
#endif
    }

    std::string exe_dir_;
    std::string singbox_exe_;
    std::string config_path_;
    std::string last_config_json_;
    std::string active_adapter_name_ = VIRUS_TUN_NAME;
    static void ensure_singbox_firewall_rule(const std::string& sb_exe) {
#ifdef _WIN32
        static bool checked = false;
        if (checked || sb_exe.empty()) return;
        checked = true;
        std::wstring cmd = L"netsh advfirewall firewall show rule name=\"VIRUS Sing-box Core\"";
        STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 1500);
            DWORD ec = 1;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            if (ec == 0) return;
        }
        std::wstring wexe = sb_detail::utf8_fs_path(sb_exe).wstring();
        std::wstring add_cmd = L"netsh advfirewall firewall add rule name=\"VIRUS Sing-box Core\" dir=in action=allow program=\"" + wexe + L"\" enable=yes profile=any";
        STARTUPINFOW si2{}; si2.cb = sizeof(si2); si2.dwFlags = STARTF_USESHOWWINDOW; si2.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi2{};
        if (CreateProcessW(nullptr, add_cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si2, &pi2)) {
            WaitForSingleObject(pi2.hProcess, 2000);
            CloseHandle(pi2.hThread);
            CloseHandle(pi2.hProcess);
        }
#else
        (void)sb_exe;
#endif
    }

    std::string active_stack_ = "gvisor";
    std::string active_log_output_;
    uint16_t clash_port_ = DEFAULT_SINGBOX_CLASH_PORT;
    std::atomic<bool> want_running_{false};
    std::atomic<uint32_t> child_pid_{0};
    std::thread watchdog_;
    std::thread pipe_reader_;
    std::thread log_tailer_;
    mutable std::mutex st_mu_;
    std::string status_text_ = "Initializing";
    std::string active_uplink_name_;
    std::map<std::string, std::string> active_adapter_tags_;
    std::mutex cb_mu_;
    LogCallback log_cb_;

#ifdef _WIN32
    std::mutex proc_mu_;
    HANDLE proc_handle_ = nullptr;
    HANDLE job_handle_ = nullptr;
#endif
};

} // namespace virus
