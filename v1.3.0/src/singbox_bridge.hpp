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

} // namespace sb_detail

// Compiles a ProxifierProfile (.ppx) + AppSettings (Adapter & DPI) directly into a sing-box v1.14.8 native JSON config:
// - Configurable Wintun adapter (name, IPv4/IPv6 CIDR, MTU, stack [mixed/system/gvisor], auto_route, strict_route, exclude_cidrs)
// - Merged GreenDPI-Circumvention outbound ("virus-dpi" -> 127.0.0.1:local_proxy_port) enabled by default
// - Physical uplink pinning so direct egress never loops into any virtual TUN adapter
// - Native Proxy Server outbounds + Physical Adapter bindings with automatic [Kill Switch] fallthrough
// - Clash API enabled for live GUI Connections, Traffic Graph, Statistics & Endpoint Logging
inline std::string generate_singbox_config_json(const ProxifierProfile& prof,
                                                bool direct_bypass = false,
                                                const std::vector<AdapterInfo>& adapters = {},
                                                const AppSettings& settings = AppSettings{}) {
    std::string tun_name = settings.effective_adapter_name();
    std::string ipv4 = settings.adapter_ipv4.empty() ? "172.19.0.1/30" : settings.adapter_ipv4;
    if (ipv4.find('/') == std::string::npos) ipv4 += "/30";
    std::vector<std::string> addrs = {ipv4};
    if (!settings.adapter_ipv6.empty()) addrs.push_back(settings.adapter_ipv6);

    int mtu = std::clamp(settings.adapter_mtu, 1280, 9000);
    std::string stack = settings_detail::sanitize_stack(settings.adapter_stack);
    auto excludes = sb_detail::split_csv(settings.adapter_exclude_cidrs);
    if (excludes.empty()) {
        excludes = {"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"};
    }
    std::string phys_uplink = sb_detail::find_active_physical_uplink(adapters);

    std::ostringstream os;
    os << "{\n"
       << "  \"log\": {\n"
       << "    \"level\": \"warn\",\n"
       << "    \"timestamp\": true\n"
       << "  },\n"
       << "  \"inbounds\": [\n"
       << "    {\n"
       << "      \"type\": \"tun\",\n"
       << "      \"tag\": \"virus-tun\",\n"
       << "      \"interface_name\": \"" << sb_detail::json_escape(tun_name) << "\",\n"
       << "      \"address\": " << sb_detail::json_str_array(addrs) << ",\n"
       << "      \"mtu\": " << mtu << ",\n"
       << "      \"auto_route\": " << (settings.adapter_auto_route ? "true" : "false") << ",\n"
       << "      \"strict_route\": " << (settings.adapter_strict_route ? "true" : "false") << ",\n"
       << "      \"stack\": \"" << sb_detail::json_escape(stack) << "\",\n"
       << "      \"route_exclude_address\": " << sb_detail::json_str_array(excludes) << "\n"
       << "    }\n"
       << "  ],\n"
       << "  \"outbounds\": [\n"
       << "    {\n"
       << "      \"type\": \"direct\",\n"
       << "      \"tag\": \"direct\"";
    if (!phys_uplink.empty()) {
        os << ",\n      \"bind_interface\": \"" << sb_detail::json_escape(phys_uplink) << "\"";
    }
    os << "\n    },\n"
       << "    {\n"
       << "      \"type\": \"socks\",\n"
       << "      \"tag\": \"virus-dpi\",\n"
       << "      \"server\": \"127.0.0.1\",\n"
       << "      \"server_port\": " << prof.options.local_proxy_port << ",\n"
       << "      \"version\": \"5\"\n"
       << "    }";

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
            if (px.auth_enabled && !px.username.empty()) {
                os << ",\n      \"username\": \"" << sb_detail::json_escape(px.username) << "\""
                   << ",\n      \"password\": \"" << sb_detail::json_escape(px.password) << "\"";
            }
            os << "\n    }";
        } else if (px.type == ProxyType::HTTP || px.type == ProxyType::HTTPS) {
            os << ",\n    {\n"
               << "      \"type\": \"http\",\n"
               << "      \"tag\": \"" << tag << "\",\n"
               << "      \"server\": \"" << sb_detail::json_escape(px.address) << "\",\n"
               << "      \"server_port\": " << px.port;
            if (px.auth_enabled && !px.username.empty()) {
                os << ",\n      \"username\": \"" << sb_detail::json_escape(px.username) << "\""
                   << ",\n      \"password\": \"" << sb_detail::json_escape(px.password) << "\"";
            }
            if (px.type == ProxyType::HTTPS) {
                os << ",\n      \"tls\": { \"enabled\": true }";
            }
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
                   << "      \"bind_interface\": \"" << sb_detail::json_escape(exact_if) << "\"\n"
                   << "    }";
            }
        }
    }

    os << "\n  ],\n";

    // Default egress: when DPI circumvention is enabled (default ON) and not bypassed, TCP traffic uses built-in virus-dpi
    bool use_dpi_default = settings.dpi_enabled && !direct_bypass;
    std::string default_direct_out = use_dpi_default ? "virus-dpi" : "direct";
    std::string final_outbound = default_direct_out;

    os << "  \"route\": {\n"
       << "    \"auto_detect_interface\": true,\n"
       << "    \"rules\": [\n";
    if (settings.adapter_sniff) {
        os << "      { \"action\": \"sniff\" },\n";
    }
    // Critical loop-guard (case-insensitive): VIRUS.exe, sing-box.exe, and private/UDP always bypass DPI proxy loop
    std::vector<std::string> guard_re = {
        sb_detail::proc_to_path_regex("VIRUS.exe"),
        sb_detail::proc_to_path_regex("sing-box.exe"),
        sb_detail::proc_to_path_regex("SingGreenRouter.exe"),
        sb_detail::proc_to_path_regex("GreenTunnel.exe"),
    };
    os << "      {\n"
       << "        \"process_path_regex\": " << sb_detail::json_str_array(guard_re) << ",\n"
       << "        \"outbound\": \"direct\"\n"
       << "      },\n"
       << "      {\n"
       << "        \"ip_is_private\": true,\n"
       << "        \"outbound\": \"direct\"\n"
       << "      },\n"
       << "      {\n"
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
                        // Explicitly routed via VIRUS's own DPI-circumvention adapter
                        out_tag = settings.dpi_enabled ? "virus-dpi" : "direct";
                    } else {
                        std::string exact_if;
                        if (!sb_detail::resolve_adapter_up(r.bind_interface, adapters, exact_if)) {
                            // Bound physical adapter is currently DOWN — skip rule so [Kill Switch] below takes effect!
                            continue;
                        }
                        auto it = if_tag_map.find(AdapterMonitor::to_lower_copy(exact_if));
                        out_tag = (it != if_tag_map.end()) ? it->second : "direct";
                    }
                } else {
                    // Explicit "Direct Only" rules stay direct without DPI splitting if named "Direct Only"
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
                        os << ",\n      { \"network\": [\"tcp\", \"udp\"], \"action\": \"reject\" }";
                    } else {
                        final_outbound = out_tag;
                    }
                    break;
                }
                continue;
            }

            os << ",\n      {\n";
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

    os << "\n    ],\n"
       << "    \"final\": \"" << sb_detail::json_escape(final_outbound) << "\"\n"
       << "  },\n"
       << "  \"experimental\": {\n"
       << "    \"clash_api\": {\n"
       << "      \"external_controller\": \"127.0.0.1:" << prof.options.singbox_clash_port << "\"\n"
       << "    }\n"
       << "  }\n"
       << "}\n";
    return os.str();
}

struct ClashConnSnapshot {
    std::string id;
    std::string app_name;
    std::string target_host;
    uint16_t target_port = 0;
    std::string network = "TCP";
    std::string rule_name;
    std::string outbound;
    uint64_t upload = 0;
    uint64_t download = 0;
};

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
                        " (wintun.dll). Use File -> Restart as Administrator for full system-wide routing.");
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
        if (!spawn_once()) {
            want_running_.store(false, std::memory_order_release);
            return false;
        }

        watchdog_ = std::thread([this]() {
            int rapid_restarts = 0;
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

    // Fast live reload of Sing-box routing table when .ppx rules, adapter settings, or NICs change
    bool reload(const ProxifierProfile& prof, bool direct_bypass, const std::vector<AdapterInfo>& adapters,
                const AppSettings& settings = AppSettings{}) {
        if (!prof.options.tun_enabled || !settings.adapter_enabled) {
            if (is_running()) stop();
            return false;
        }
        if (exe_dir_.empty() || !is_process_elevated()) return false;
        std::string js = generate_singbox_config_json(prof, direct_bypass, adapters, settings);
        if (js == last_config_json_ && is_running()) return true; // No effective TUN config change
        return start(prof, exe_dir_, direct_bypass, adapters, settings);
    }

    void stop() {
        want_running_.store(false, std::memory_order_release);
        terminate_child();
        if (watchdog_.joinable()) watchdog_.join();
        close_handles();
        if (pipe_reader_.joinable()) pipe_reader_.join();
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
        std::string req = "GET /connections HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(clash_port_) + "\r\nConnection: close\r\n\r\n";
        send(s, req.data(), static_cast<int>(req.size()), 0);
        std::string resp;
        char buf[4096];
        int n = 0;
        while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
            resp.append(buf, static_cast<size_t>(n));
            if (resp.size() > 512 * 1024) break;
        }
        closesocket(s);

        size_t hdr_end = resp.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return false;
        std::string body = resp.substr(hdr_end + 4);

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
            std::string needle = "\"" + key + "\":\"";
            size_t p = j.find(needle, from);
            if (p == std::string::npos) return {};
            p += needle.size();
            std::string res;
            while (p < j.size() && j[p] != '"') {
                if (j[p] == '\\' && p + 1 < j.size()) {
                    ++p;
                    if (j[p] == '\\' || j[p] == '"') res.push_back(j[p]);
                    else if (j[p] == 'n') res.push_back('\n');
                    else res.push_back(j[p]);
                } else {
                    res.push_back(j[p]);
                }
                ++p;
            }
            return res;
        };

        out_download_total = extract_u64(body, "downloadTotal");
        out_upload_total = extract_u64(body, "uploadTotal");

        size_t carr = body.find("\"connections\":[");
        if (carr == std::string::npos) return true;
        size_t pos = carr + 15;
        while (pos < body.size()) {
            size_t obj_start = body.find("{\"id\":\"", pos);
            if (obj_start == std::string::npos) break;
            int depth = 0;
            bool in_str = false;
            size_t obj_end = obj_start;
            for (; obj_end < body.size(); ++obj_end) {
                char ch = body[obj_end];
                if (ch == '"' && (obj_end == 0 || body[obj_end - 1] != '\\')) in_str = !in_str;
                else if (!in_str) {
                    if (ch == '{') ++depth;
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
            c.upload = extract_u64(obj, "upload");
            c.download = extract_u64(obj, "download");
            c.network = extract_str(obj, "network");
            std::transform(c.network.begin(), c.network.end(), c.network.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
            if (c.network.empty()) c.network = "TCP";

            std::string host = extract_str(obj, "host");
            std::string dst_ip = extract_str(obj, "destinationIP");
            c.target_host = !host.empty() ? host : dst_ip;
            c.target_port = static_cast<uint16_t>(extract_u64(obj, "destinationPort"));

            std::string proc = extract_str(obj, "process");
            if (proc.empty()) proc = extract_str(obj, "processPath");
            size_t sl = proc.find_last_of("\\/");
            c.app_name = (sl == std::string::npos) ? proc : proc.substr(sl + 1);
            if (c.app_name.empty()) c.app_name = "System/TUN";

            c.rule_name = extract_str(obj, "rule");
            if (c.rule_name.empty()) c.rule_name = "Default";

            size_t chp = obj.find("\"chains\":[");
            if (chp != std::string::npos) {
                size_t q1 = obj.find('"', chp + 10);
                size_t q2 = (q1 != std::string::npos) ? obj.find('"', q1 + 1) : std::string::npos;
                if (q1 != std::string::npos && q2 != std::string::npos) {
                    c.outbound = obj.substr(q1 + 1, q2 - q1 - 1);
                }
            }
            if (c.outbound.empty()) c.outbound = "direct";
            out_conns.push_back(std::move(c));
        }
        return true;
#else
        return false;
#endif
    }

private:
    bool write_config(const ProxifierProfile& prof, bool direct_bypass, const std::vector<AdapterInfo>& adapters,
                      const AppSettings& settings) {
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
                                 CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, dir_w.c_str(), &si, &pi);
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

    void terminate_child() {
#ifdef _WIN32
        bool had_proc = false;
        {
            std::lock_guard lk(proc_mu_);
            if (proc_handle_) {
                had_proc = true;
                TerminateProcess(proc_handle_, 0);
                WaitForSingleObject(proc_handle_, 2000);
            }
            child_pid_.store(0, std::memory_order_release);
        }
        // Brief Wintun handle release pause prevents Windows TUN re-creation contention on rapid profile switches
        if (had_proc) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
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
    std::string active_stack_ = "mixed";
    uint16_t clash_port_ = DEFAULT_SINGBOX_CLASH_PORT;
    std::atomic<bool> want_running_{false};
    std::atomic<uint32_t> child_pid_{0};
    std::thread watchdog_;
    std::thread pipe_reader_;
    mutable std::mutex st_mu_;
    std::string status_text_ = "Initializing";
    std::mutex cb_mu_;
    LogCallback log_cb_;

#ifdef _WIN32
    std::mutex proc_mu_;
    HANDLE proc_handle_ = nullptr;
    HANDLE job_handle_ = nullptr;
#endif
};

} // namespace virus
