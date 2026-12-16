#pragma once
#include "ppx_config.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

namespace virus {

struct RuleEvaluationResult {
    std::string rule_name = "Default";
    ActionType action_type = ActionType::DIRECT;
    int action_id = 0;
    std::string bind_interface;
    std::string action_label = "Direct";
    bool loop_guarded = false;
};

namespace match {

inline std::string to_lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

inline std::string strip_quotes(std::string s) {
    s = detail::trim_copy(s);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        s = s.substr(1, s.size() - 2);
    }
    return detail::trim_copy(s);
}

inline std::vector<std::string> split_semicolon(const std::string& list) {
    std::vector<std::string> out;
    std::string cur;
    bool in_quotes = false;
    for (char c : list) {
        if (c == '"') {
            in_quotes = !in_quotes;
            cur.push_back(c);
        } else if (c == ';' && !in_quotes) {
            std::string tok = strip_quotes(cur);
            if (!tok.empty()) out.push_back(tok);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    std::string tok = strip_quotes(cur);
    if (!tok.empty()) out.push_back(tok);
    return out;
}

inline bool wildcard_match_ci(const std::string& pattern_raw, const std::string& text_raw) {
    std::string pat = to_lower_copy(pattern_raw);
    std::string txt = to_lower_copy(text_raw);
    size_t pi = 0, ti = 0, star = std::string::npos, match_ti = 0;
    while (ti < txt.size()) {
        if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == txt[ti])) {
            ++pi; ++ti;
        } else if (pi < pat.size() && pat[pi] == '*') {
            star = pi++;
            match_ti = ti;
        } else if (star != std::string::npos) {
            pi = star + 1;
            ti = ++match_ti;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '*') ++pi;
    return pi == pat.size();
}

inline bool parse_ipv4(const std::string& s, uint32_t& out_ip) {
    uint32_t octets[4] = {0, 0, 0, 0};
    int idx = 0;
    size_t i = 0;
    while (i < s.size() && idx < 4) {
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
        uint32_t val = 0;
        int digits = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) {
            val = val * 10 + static_cast<uint32_t>(s[i] - '0');
            if (val > 255) return false;
            ++i; ++digits;
        }
        if (digits == 0) return false;
        octets[idx++] = val;
        if (idx < 4) {
            if (i >= s.size() || s[i] != '.') return false;
            ++i;
        }
    }
    if (idx != 4 || i != s.size()) return false;
    out_ip = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    return true;
}

inline bool match_ip_token(const std::string& token, uint32_t ip) {
    size_t slash = token.find('/');
    if (slash != std::string::npos) {
        uint32_t net = 0;
        if (!parse_ipv4(detail::trim_copy(token.substr(0, slash)), net)) return false;
        int prefix = -1;
        try { prefix = std::stoi(detail::trim_copy(token.substr(slash + 1))); } catch (...) { return false; }
        if (prefix < 0 || prefix > 32) return false;
        uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
        return (ip & mask) == (net & mask);
    }
    size_t dash = token.find('-');
    if (dash != std::string::npos) {
        uint32_t lo = 0, hi = 0;
        if (parse_ipv4(detail::trim_copy(token.substr(0, dash)), lo) &&
            parse_ipv4(detail::trim_copy(token.substr(dash + 1)), hi)) {
            if (lo > hi) std::swap(lo, hi);
            return ip >= lo && ip <= hi;
        }
    }
    uint32_t exact = 0;
    if (parse_ipv4(token, exact)) return ip == exact;
    return false;
}

inline bool match_ports(const std::string& rule_ports, uint16_t port) {
    if (detail::trim_copy(rule_ports).empty() || detail::trim_copy(rule_ports) == "*") return true;
    for (const auto& tok : split_semicolon(rule_ports)) {
        size_t dash = tok.find('-');
        if (dash != std::string::npos) {
            try {
                int lo = std::stoi(detail::trim_copy(tok.substr(0, dash)));
                int hi = std::stoi(detail::trim_copy(tok.substr(dash + 1)));
                if (lo > hi) std::swap(lo, hi);
                if (port >= lo && port <= hi) return true;
            } catch (...) {}
        } else {
            try {
                if (port == static_cast<uint16_t>(std::stoi(tok))) return true;
            } catch (...) {}
        }
    }
    return false;
}

inline bool match_applications(const std::string& rule_apps, const std::string& app_name) {
    if (detail::trim_copy(rule_apps).empty() || detail::trim_copy(rule_apps) == "*") return true;
    std::string base = app_name;
    size_t slash = base.find_last_of("\\/");
    if (slash != std::string::npos) base = base.substr(slash + 1);
    for (const auto& tok : split_semicolon(rule_apps)) {
        if (wildcard_match_ci(tok, base) || wildcard_match_ci(tok, app_name)) return true;
    }
    return false;
}

inline bool match_targets(const std::string& rule_targets, const std::string& host, const std::string& ip_str, const std::string& computer_name) {
    if (detail::trim_copy(rule_targets).empty() || detail::trim_copy(rule_targets) == "*") return true;
    uint32_t target_ip = 0;
    bool has_ip = parse_ipv4(ip_str, target_ip) || parse_ipv4(host, target_ip);
    for (auto tok : split_semicolon(rule_targets)) {
        if (to_lower_copy(tok) == "%computername%" && !computer_name.empty()) {
            tok = computer_name;
        }
        if (has_ip && match_ip_token(tok, target_ip)) return true;
        if (!host.empty() && wildcard_match_ci(tok, host)) return true;
        if (!ip_str.empty() && wildcard_match_ci(tok, ip_str)) return true;
    }
    return false;
}

} // namespace match

class RuleEngine {
public:
    using AdapterUpCheck = std::function<bool(const std::string&)>;

    explicit RuleEngine(ProxifierProfile initial = make_default_profile(), std::string computer_name = "LOCALHOST")
        : profile_(std::move(initial)), computer_name_(std::move(computer_name)) {}

    void update_profile(ProxifierProfile next) {
        std::unique_lock lock(mu_);
        profile_ = std::move(next);
        ++generation_;
    }

    ProxifierProfile snapshot() const {
        std::shared_lock lock(mu_);
        return profile_;
    }

    uint64_t generation() const {
        return generation_.load(std::memory_order_relaxed);
    }

    void set_direct_bypass(bool bypass) {
        direct_bypass_.store(bypass, std::memory_order_release);
    }

    bool is_direct_bypass() const {
        return direct_bypass_.load(std::memory_order_acquire);
    }

    RuleEvaluationResult evaluate(const std::string& app_name,
                                  const std::string& target_host,
                                  const std::string& target_ip,
                                  uint16_t target_port,
                                  const AdapterUpCheck& is_adapter_up = nullptr) const {
        std::shared_lock lock(mu_);

        // 1. Connection Loop Detection
        if (profile_.options.connection_loop_detection) {
            std::string app_l = match::to_lower_copy(app_name);
            if (app_l == "virus.exe" || app_l == "sing-box.exe") {
                return {"Loop Guard", ActionType::DIRECT, 0, "", "Direct (Loop Guard)", true};
            }
            for (const auto& px : profile_.proxies) {
                if ((target_host == px.address || target_ip == px.address) && target_port == px.port) {
                    return {"Proxy Loop Guard", ActionType::DIRECT, 0, "", "Direct (Loop Guard)", true};
                }
            }
        }

        // 2. Live Direct Bypass mode
        if (direct_bypass_.load(std::memory_order_acquire)) {
            return {"Direct Bypass", ActionType::DIRECT, 0, "", "Direct (Bypass Active)", false};
        }

        // 3. Evaluate Proxifier rules top-to-bottom (first match wins)
        for (const auto& r : profile_.rules) {
            if (!r.enabled) continue;
            if (!match::match_applications(r.applications, app_name)) continue;
            if (!match::match_targets(r.targets, target_host, target_ip, computer_name_)) continue;
            if (!match::match_ports(r.ports, target_port)) continue;

            // If rule is bound to a specific Windows network adapter and that adapter is DOWN,
            // skip this rule so evaluation falls through to any [Kill Switch] rule below it.
            if (r.action_type == ActionType::DIRECT && !r.bind_interface.empty() && is_adapter_up) {
                if (!is_adapter_up(r.bind_interface)) continue;
            }

            RuleEvaluationResult res;
            res.rule_name = r.name.empty() ? "Unnamed" : r.name;
            res.action_type = r.action_type;
            res.action_id = r.action_id;
            res.bind_interface = r.bind_interface;
            res.action_label = profile_.format_action(r);
            return res;
        }

        return {"Default", ActionType::DIRECT, 0, "", "Direct", false};
    }

private:
    mutable std::shared_mutex mu_;
    ProxifierProfile profile_;
    std::string computer_name_;
    std::atomic<uint64_t> generation_{1};
    std::atomic<bool> direct_bypass_{false};
};

} // namespace virus
