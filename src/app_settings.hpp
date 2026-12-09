#pragma once
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace virus {

struct AppSettings {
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
          << "win_maximized=" << (s.win_maximized ? "true" : "false") << "\n";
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
