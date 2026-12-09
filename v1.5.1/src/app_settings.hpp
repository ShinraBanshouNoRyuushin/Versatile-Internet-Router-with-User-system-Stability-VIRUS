#pragma once
#include "dpi_engine.hpp"
#include "singbox_params.hpp"
#include "version.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>

namespace virus {

struct AppSettings {
    // --- General & UI Persistence ---
    std::string last_profile_path;
    int output_level = 1; // 0=Err, 1=Normal, 2=Verbose, 3=Debug
    bool log_to_file = true;
    std::string log_file_path;
    bool direct_bypass = false;
    bool always_on_top = false;
    std::string privilege_level = "admin"; // "admin" | "system" | "trustedinstaller"
    int active_right_tab = 0;
    int win_x = -1;
    int win_y = -1;
    int win_w = 1180;
    int win_h = 760;
    bool win_maximized = false;

    // --- Sing-box Wintun Virtual Adapter Settings (Merged from GreenDPI-Circumvention) ---
    bool adapter_enabled = true;
    std::string adapter_name = VIRUS_TUN_NAME; // Customizable e.g. "VIRUS-TUN" or "DPI Circumvention"
    std::string adapter_ipv4 = "172.19.0.1/30";
    std::string adapter_ipv6 = "";
    int adapter_mtu = 1420; // 1280..9000
    std::string adapter_stack = "gvisor"; // "gvisor" | "mixed" | "system"
    int settings_schema_version = 2;
    bool adapter_auto_route = true;
    bool adapter_strict_route = false;
    bool adapter_sniff = true;
    std::string adapter_exclude_cidrs = "127.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16";

    // --- Built-In DPI Circumvention Settings (Merged from GreenDPI-Circumvention, ON by default) ---
    bool dpi_enabled = true;
    int dpi_fragment_size = 40;
    bool dpi_sni_midpoint = true;
    bool dpi_tls_records = false;
    int dpi_fragment_delay_ms = 0;

    // --- Encrypted DNS (DoH) Settings (Merged from GreenDPI-Circumvention, ON by default) ---
    bool doh_enabled = true;
    std::string doh_primary = "https://1.1.1.1/dns-query";
    std::string doh_fallback = "https://8.8.8.8/dns-query";

    // --- Full Sing-box Configuration Parameters (All 97+ parameters across Log/TUN/DNS/Route/Dial/NTP/Cert/Experimental) ---
    std::map<std::string, std::string> sb_params;

    DpiConfig to_dpi_config() const {
        DpiConfig d;
        d.enabled = dpi_enabled;
        d.fragment_size = std::clamp(dpi_fragment_size, 2, 1400);
        d.sni_midpoint_split = dpi_sni_midpoint;
        d.tls_records = dpi_tls_records;
        d.fragment_delay_ms = std::clamp(dpi_fragment_delay_ms, 0, 200);
        return d;
    }

    std::string effective_adapter_name() const {
        auto it = sb_params.find("tun.interface_name");
        if (it != sb_params.end() && !it->second.empty()) return it->second;
        return adapter_name.empty() ? std::string(VIRUS_TUN_NAME) : adapter_name;
    }

    std::string get_sb(const std::string& key) const {
        return sb_param_get(sb_params, key);
    }

    bool get_sb_bool(const std::string& key) const {
        return sb_param_bool(sb_params, key);
    }

    int get_sb_int(const std::string& key, int fallback = 0) const {
        return sb_param_int(sb_params, key, fallback);
    }

    // Keep legacy [Adapter] fields and [Singbox] tun.* parameters 100% synchronized
    void sync_adapter_to_sb_params() {
        sb_params["tun.interface_name"] = adapter_name.empty() ? std::string(VIRUS_TUN_NAME) : adapter_name;
        sb_params["tun.address_ipv4"] = adapter_ipv4.empty() ? "172.19.0.1/30" : adapter_ipv4;
        sb_params["tun.address_ipv6"] = adapter_ipv6;
        sb_params["tun.mtu"] = std::to_string(std::clamp(adapter_mtu, 1280, 9000));
        sb_params["tun.stack"] = adapter_stack.empty() ? "gvisor" : adapter_stack;
        sb_params["tun.auto_route"] = adapter_auto_route ? "true" : "false";
        sb_params["tun.strict_route"] = adapter_strict_route ? "true" : "false";
        sb_params["tun.sniff"] = adapter_sniff ? "true" : "false";
        sb_params["tun.route_exclude_address"] = adapter_exclude_cidrs;
    }

    void sync_sb_params_to_adapter() {
        std::string n = get_sb("tun.interface_name");
        if (!n.empty()) adapter_name = n;
        std::string v4 = get_sb("tun.address_ipv4");
        if (!v4.empty()) adapter_ipv4 = v4;
        adapter_ipv6 = get_sb("tun.address_ipv6");
        adapter_mtu = std::clamp(get_sb_int("tun.mtu", 1420), 1280, 9000);
        std::string st = get_sb("tun.stack");
        if (st == "mixed" || st == "system" || st == "gvisor") adapter_stack = st;
        adapter_auto_route = get_sb_bool("tun.auto_route");
        adapter_strict_route = get_sb_bool("tun.strict_route");
        adapter_sniff = get_sb_bool("tun.sniff");
        adapter_exclude_cidrs = get_sb("tun.route_exclude_address");
    }
};

namespace settings_detail {

inline std::string trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

inline bool parse_bool(std::string v, bool fallback) {
    v = trim(v);
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (v == "1" || v == "true" || v == "yes" || v == "on") return true;
    if (v == "0" || v == "false" || v == "no" || v == "off") return false;
    return fallback;
}

inline int parse_int(const std::string& v, int fallback) {
    try { return std::stoi(trim(v)); } catch (...) { return fallback; }
}

inline std::string sanitize_stack(std::string s) {
    s = trim(s);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "mixed" || s == "system" || s == "gvisor") return s;
    return "gvisor";
}

inline std::string sanitize_privilege_level(std::string s) {
    s = trim(s);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "system" || s == "sys") return "system";
    if (s == "trustedinstaller" || s == "ti" || s == "trusted_installer") return "trustedinstaller";
    return "admin";
}

inline std::string strip_legacy_overlapping_exclude(const std::string& csv) {
    std::vector<std::string> kept;
    std::stringstream ss(csv);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        std::string t = trim(tok);
        if (t.empty() || t == "172.16.0.0/12") continue;
        kept.push_back(t);
    }
    if (kept.empty()) return "127.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16";
    std::string out;
    for (size_t i = 0; i < kept.size(); ++i) {
        if (i) out += ", ";
        out += kept[i];
    }
    return out;
}

} // namespace settings_detail

inline std::string get_settings_path(const std::string& exe_dir) {
    return (std::filesystem::path(exe_dir) / "virus_settings.ini").string();
}

inline bool load_app_settings(const std::string& exe_dir, AppSettings& out) {
    std::ifstream f(get_settings_path(exe_dir), std::ios::binary);
    if (!f) return false;
    std::string line;
    bool had_sb_section = false;
    bool had_sb_log_enabled = false;
    bool had_legacy_log_disabled = false;
    bool legacy_log_disabled_val = false;
    int loaded_schema_ver = 1;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        line = settings_detail::trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line[0] == '[') {
            if (line == "[Singbox]") had_sb_section = true;
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = settings_detail::trim(line.substr(0, eq));
        std::string v = settings_detail::trim(line.substr(eq + 1));
        if (k.rfind("sb_", 0) == 0) {
            std::string sbk = k.substr(3);
            if (sbk == "log.disabled") {
                had_legacy_log_disabled = true;
                legacy_log_disabled_val = settings_detail::parse_bool(v, false);
                had_sb_section = true;
                continue;
            }
            if (sbk == "log.enabled") had_sb_log_enabled = true;
            if (find_singbox_param(sbk)) {
                out.sb_params[sbk] = v;
                had_sb_section = true;
            }
            continue;
        }
        if (k == "last_profile_path") out.last_profile_path = v;
        else if (k == "output_level") out.output_level = std::clamp(settings_detail::parse_int(v, 1), 0, 3);
        else if (k == "log_to_file") out.log_to_file = settings_detail::parse_bool(v, true);
        else if (k == "log_file_path") out.log_file_path = v;
        else if (k == "direct_bypass") out.direct_bypass = settings_detail::parse_bool(v, false);
        else if (k == "always_on_top") out.always_on_top = settings_detail::parse_bool(v, false);
        else if (k == "privilege_level") out.privilege_level = settings_detail::sanitize_privilege_level(v);
        else if (k == "settings_schema_version") loaded_schema_ver = std::max(1, settings_detail::parse_int(v, 1));
        else if (k == "active_right_tab") out.active_right_tab = std::clamp(settings_detail::parse_int(v, 0), 0, 1);
        else if (k == "win_x") out.win_x = settings_detail::parse_int(v, -1);
        else if (k == "win_y") out.win_y = settings_detail::parse_int(v, -1);
        else if (k == "win_w") out.win_w = std::clamp(settings_detail::parse_int(v, 1180), 640, 7680);
        else if (k == "win_h") out.win_h = std::clamp(settings_detail::parse_int(v, 760), 480, 4320);
        else if (k == "win_maximized") out.win_maximized = settings_detail::parse_bool(v, false);
        // Adapter settings
        else if (k == "adapter_enabled") out.adapter_enabled = settings_detail::parse_bool(v, true);
        else if (k == "adapter_name" && !v.empty()) out.adapter_name = v;
        else if (k == "adapter_ipv4" && !v.empty()) out.adapter_ipv4 = v;
        else if (k == "adapter_ipv6") out.adapter_ipv6 = v;
        else if (k == "adapter_mtu") out.adapter_mtu = std::clamp(settings_detail::parse_int(v, 1420), 1280, 9000);
        else if (k == "adapter_stack") out.adapter_stack = settings_detail::sanitize_stack(v);
        else if (k == "adapter_auto_route") out.adapter_auto_route = settings_detail::parse_bool(v, true);
        else if (k == "adapter_strict_route") out.adapter_strict_route = settings_detail::parse_bool(v, false);
        else if (k == "adapter_sniff") out.adapter_sniff = settings_detail::parse_bool(v, true);
        else if (k == "adapter_exclude_cidrs") out.adapter_exclude_cidrs = v;
        // DPI & DoH settings
        else if (k == "dpi_enabled") out.dpi_enabled = settings_detail::parse_bool(v, true);
        else if (k == "dpi_fragment_size") out.dpi_fragment_size = std::clamp(settings_detail::parse_int(v, 40), 2, 1400);
        else if (k == "dpi_sni_midpoint") out.dpi_sni_midpoint = settings_detail::parse_bool(v, true);
        else if (k == "dpi_tls_records") out.dpi_tls_records = settings_detail::parse_bool(v, false);
        else if (k == "dpi_fragment_delay_ms") out.dpi_fragment_delay_ms = std::clamp(settings_detail::parse_int(v, 0), 0, 200);
        else if (k == "doh_enabled") out.doh_enabled = settings_detail::parse_bool(v, true);
        else if (k == "doh_primary" && !v.empty()) out.doh_primary = v;
        else if (k == "doh_fallback" && !v.empty()) out.doh_fallback = v;
    }
    // Auto-migrate legacy v1.4.0 inverted sb_log.disabled -> positive sb_log.enabled (#29)
    if (!had_sb_log_enabled && had_legacy_log_disabled) {
        std::string lo = out.get_sb("log.output");
        if (!lo.empty()) {
            out.sb_params["log.enabled"] = "true";
        } else {
            out.sb_params["log.enabled"] = legacy_log_disabled_val ? "false" : "true";
        }
    }
    // Auto-migrate v1.5.0 schema (mixed -> gvisor) to eliminate Windows 11 pre-match TCP SYN drops (#33)
    if (loaded_schema_ver < 2) {
        if (out.adapter_stack == "mixed") out.adapter_stack = "gvisor";
        if (!out.sb_params.count("tun.stack") || out.sb_params["tun.stack"] == "mixed") {
            out.sb_params["tun.stack"] = "gvisor";
        }
    }
    out.settings_schema_version = 2;
    // Auto-migrate legacy 172.16.0.0/12 exclusion that overlapped VIRUS-TUN 172.19.0.1/30 (#27)
    if (out.adapter_exclude_cidrs.find("172.16.0.0/12") != std::string::npos) {
        out.adapter_exclude_cidrs = settings_detail::strip_legacy_overlapping_exclude(out.adapter_exclude_cidrs);
    }
    if (out.sb_params.count("tun.route_exclude_address") &&
        out.sb_params["tun.route_exclude_address"].find("172.16.0.0/12") != std::string::npos) {
        out.sb_params["tun.route_exclude_address"] = settings_detail::strip_legacy_overlapping_exclude(out.sb_params["tun.route_exclude_address"]);
    }
    if (!had_sb_section) {
        out.sync_adapter_to_sb_params();
    } else {
        out.sync_sb_params_to_adapter();
    }
    return true;
}

inline bool save_app_settings(const std::string& exe_dir, const AppSettings& s) {
    if (exe_dir.empty()) return false;
    std::string path = get_settings_path(exe_dir);
    std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f << "[VIRUS]\n"
          << "last_profile_path=" << s.last_profile_path << "\n"
          << "output_level=" << s.output_level << "\n"
          << "log_to_file=" << (s.log_to_file ? "true" : "false") << "\n"
          << "log_file_path=" << s.log_file_path << "\n"
          << "direct_bypass=" << (s.direct_bypass ? "true" : "false") << "\n"
          << "always_on_top=" << (s.always_on_top ? "true" : "false") << "\n"
          << "privilege_level=" << settings_detail::sanitize_privilege_level(s.privilege_level) << "\n"
          << "settings_schema_version=" << s.settings_schema_version << "\n"
          << "active_right_tab=" << s.active_right_tab << "\n"
          << "win_x=" << s.win_x << "\n"
          << "win_y=" << s.win_y << "\n"
          << "win_w=" << s.win_w << "\n"
          << "win_h=" << s.win_h << "\n"
          << "win_maximized=" << (s.win_maximized ? "true" : "false") << "\n\n"
          << "[Adapter]\n"
          << "adapter_enabled=" << (s.adapter_enabled ? "true" : "false") << "\n"
          << "adapter_name=" << s.effective_adapter_name() << "\n"
          << "adapter_ipv4=" << s.adapter_ipv4 << "\n"
          << "adapter_ipv6=" << s.adapter_ipv6 << "\n"
          << "adapter_mtu=" << s.adapter_mtu << "\n"
          << "adapter_stack=" << s.adapter_stack << "\n"
          << "adapter_auto_route=" << (s.adapter_auto_route ? "true" : "false") << "\n"
          << "adapter_strict_route=" << (s.adapter_strict_route ? "true" : "false") << "\n"
          << "adapter_sniff=" << (s.adapter_sniff ? "true" : "false") << "\n"
          << "adapter_exclude_cidrs=" << s.adapter_exclude_cidrs << "\n\n"
          << "[DPI]\n"
          << "dpi_enabled=" << (s.dpi_enabled ? "true" : "false") << "\n"
          << "dpi_fragment_size=" << s.dpi_fragment_size << "\n"
          << "dpi_sni_midpoint=" << (s.dpi_sni_midpoint ? "true" : "false") << "\n"
          << "dpi_tls_records=" << (s.dpi_tls_records ? "true" : "false") << "\n"
          << "dpi_fragment_delay_ms=" << s.dpi_fragment_delay_ms << "\n"
          << "doh_enabled=" << (s.doh_enabled ? "true" : "false") << "\n"
          << "doh_primary=" << s.doh_primary << "\n"
          << "doh_fallback=" << s.doh_fallback << "\n\n"
          << "[Singbox]\n";
        AppSettings eff = s;
        auto fill_if_absent = [&](const char* k, const std::string& v) {
            if (eff.sb_params.find(k) == eff.sb_params.end()) eff.sb_params[k] = v;
        };
        fill_if_absent("tun.interface_name", eff.effective_adapter_name());
        fill_if_absent("tun.address_ipv4", eff.adapter_ipv4);
        fill_if_absent("tun.address_ipv6", eff.adapter_ipv6);
        fill_if_absent("tun.mtu", std::to_string(eff.adapter_mtu));
        fill_if_absent("tun.stack", eff.adapter_stack);
        fill_if_absent("tun.auto_route", eff.adapter_auto_route ? "true" : "false");
        fill_if_absent("tun.strict_route", eff.adapter_strict_route ? "true" : "false");
        fill_if_absent("tun.sniff", eff.adapter_sniff ? "true" : "false");
        fill_if_absent("tun.route_exclude_address", eff.adapter_exclude_cidrs);
        for (const auto& m : all_singbox_params()) {
            f << "sb_" << m.key << "=" << eff.get_sb(m.key) << "\n";
        }
        if (!f.good()) return false;
    }
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::copy_file(tmp, path, std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::remove(tmp, ec);
    }
    return !ec;
}

} // namespace virus
