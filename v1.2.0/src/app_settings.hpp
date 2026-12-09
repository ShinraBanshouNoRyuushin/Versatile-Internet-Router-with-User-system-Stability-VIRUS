#pragma once
#include "dpi_engine.hpp"
#include "version.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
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
    std::string adapter_stack = "mixed"; // "mixed" | "system" | "gvisor"
    bool adapter_auto_route = true;
    bool adapter_strict_route = false;
    bool adapter_sniff = true;
    std::string adapter_exclude_cidrs = "127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16";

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
        return adapter_name.empty() ? std::string(VIRUS_TUN_NAME) : adapter_name;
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
    return "mixed";
}

} // namespace settings_detail

inline std::string get_settings_path(const std::string& exe_dir) {
    return (std::filesystem::path(exe_dir) / "virus_settings.ini").string();
}

inline bool load_app_settings(const std::string& exe_dir, AppSettings& out) {
    std::ifstream f(get_settings_path(exe_dir), std::ios::binary);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        line = settings_detail::trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = settings_detail::trim(line.substr(0, eq));
        std::string v = settings_detail::trim(line.substr(eq + 1));
        if (k == "last_profile_path") out.last_profile_path = v;
        else if (k == "output_level") out.output_level = std::clamp(settings_detail::parse_int(v, 1), 0, 3);
        else if (k == "log_to_file") out.log_to_file = settings_detail::parse_bool(v, true);
        else if (k == "log_file_path") out.log_file_path = v;
        else if (k == "direct_bypass") out.direct_bypass = settings_detail::parse_bool(v, false);
        else if (k == "always_on_top") out.always_on_top = settings_detail::parse_bool(v, false);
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
          << "doh_fallback=" << s.doh_fallback << "\n";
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
