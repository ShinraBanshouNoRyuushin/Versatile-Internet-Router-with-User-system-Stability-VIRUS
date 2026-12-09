#pragma once
#include "version.hpp"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace virus {

enum class ProxyType {
    SOCKS4,
    SOCKS5,
    HTTPS,
    HTTP,
    SHADOWSOCKS,
    VLESS,
    VMESS,
    TROJAN,
    WIREGUARD
};

inline std::string proxy_type_to_string(ProxyType t) {
    switch (t) {
        case ProxyType::SOCKS4:      return "SOCKS4";
        case ProxyType::SOCKS5:      return "SOCKS5";
        case ProxyType::HTTPS:       return "HTTPS";
        case ProxyType::HTTP:        return "HTTP";
        case ProxyType::SHADOWSOCKS: return "SHADOWSOCKS";
        case ProxyType::VLESS:       return "VLESS";
        case ProxyType::VMESS:       return "VMESS";
        case ProxyType::TROJAN:      return "TROJAN";
        case ProxyType::WIREGUARD:   return "WIREGUARD";
    }
    return "SOCKS5";
}

inline ProxyType string_to_proxy_type(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    if (s == "SOCKS4" || s == "SOCKS4A") return ProxyType::SOCKS4;
    if (s == "HTTPS")       return ProxyType::HTTPS;
    if (s == "HTTP")        return ProxyType::HTTP;
    if (s == "SHADOWSOCKS") return ProxyType::SHADOWSOCKS;
    if (s == "VLESS")       return ProxyType::VLESS;
    if (s == "VMESS")       return ProxyType::VMESS;
    if (s == "TROJAN")      return ProxyType::TROJAN;
    if (s == "WIREGUARD")   return ProxyType::WIREGUARD;
    return ProxyType::SOCKS5;
}

struct ProxyServer {
    int id = 100;
    ProxyType type = ProxyType::SOCKS5;
    std::string address = "127.0.0.1";
    uint16_t port = 1080;
    bool auth_enabled = false;
    std::string username;
    std::string password;
    std::string label;
    int options = 48; // Proxifier default option bitmask
    std::string extra_params; // Optional Sing-box protocol parameters (method/uuid/etc.)

    // Runtime health (not persisted to XML)
    bool health_checked = false;
    bool healthy = true;
    int last_latency_ms = -1;

    std::string display_name() const {
        std::string base = proxy_type_to_string(type) + " " + address + ":" + std::to_string(port);
        if (!label.empty()) return label + " (" + base + ")";
        return base;
    }
};

enum class ChainType {
    SIMPLE,
    REDUNDANCY,
    LOAD_BALANCING
};

inline std::string chain_type_to_string(ChainType t) {
    switch (t) {
        case ChainType::SIMPLE:         return "simple";
        case ChainType::REDUNDANCY:     return "redundancy";
        case ChainType::LOAD_BALANCING: return "load_balancing";
    }
    return "simple";
}

inline ChainType string_to_chain_type(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "redundancy" || s == "failover") return ChainType::REDUNDANCY;
    if (s == "load_balancing" || s == "loadbalancing") return ChainType::LOAD_BALANCING;
    return ChainType::SIMPLE;
}

struct ProxyChain {
    int id = 200;
    std::string name = "Proxy Chain";
    ChainType type = ChainType::SIMPLE;
    std::vector<int> proxy_ids;
    int redundancy_timeout_sec = 5;
};

enum class ActionType {
    DIRECT,
    BLOCK,
    PROXY,
    CHAIN
};

inline std::string action_type_to_string(ActionType t) {
    switch (t) {
        case ActionType::DIRECT: return "Direct";
        case ActionType::BLOCK:  return "Block";
        case ActionType::PROXY:  return "Proxy";
        case ActionType::CHAIN:  return "Chain";
    }
    return "Direct";
}

inline ActionType string_to_action_type(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "block") return ActionType::BLOCK;
    if (s == "proxy") return ActionType::PROXY;
    if (s == "chain") return ActionType::CHAIN;
    return ActionType::DIRECT;
}

struct ProxificationRule {
    bool enabled = true;
    std::string name = "Rule";
    std::string applications;   // Empty = Any
    std::string targets;        // Empty = Any
    std::string ports;          // Empty = Any
    ActionType action_type = ActionType::DIRECT;
    int action_id = 0;          // Proxy ID or Chain ID
    std::string bind_interface; // Optional Windows Adapter Friendly Name for Direct-via-Adapter routing (with Kill Switch fallthrough if Down)
};

struct ResolveOptions {
    bool auto_mode_detection = true;
    bool via_proxy = false;
    bool try_local_dns_first = true;
    bool exclude_simple_hostnames = true;
    bool exclude_localhost = true;
    bool exclude_self_hostname = true;
    bool exclude_local_domain = true;
    std::string exclusion_list = "localhost;%SimpleHostnames%;%ComputerName%;*.local;";
};

struct ProfileOptions {
    ResolveOptions resolve;
    bool http_proxies_support = true;
    bool handle_direct_connections = true;
    bool connection_loop_detection = true;
    bool process_services = false;
    bool process_other_users = false;
    // VIRUS-specific extensions (persisted cleanly inside <VirusExtensions>)
    bool tun_enabled = true;
    uint16_t local_proxy_port = DEFAULT_LOCAL_PROXY_PORT;
    uint16_t singbox_clash_port = DEFAULT_SINGBOX_CLASH_PORT;
    bool auto_failover_to_direct = true;
};

struct ProxifierProfile {
    std::string profile_name = "Default";
    std::string file_path;
    ProfileOptions options;
    std::vector<ProxyServer> proxies;
    std::vector<ProxyChain> chains;
    std::vector<ProxificationRule> rules;

    const ProxyServer* find_proxy(int id) const {
        for (const auto& p : proxies) if (p.id == id) return &p;
        return nullptr;
    }
    ProxyServer* find_proxy(int id) {
        for (auto& p : proxies) if (p.id == id) return &p;
        return nullptr;
    }
    const ProxyChain* find_chain(int id) const {
        for (const auto& c : chains) if (c.id == id) return &c;
        return nullptr;
    }
    int next_proxy_id() const {
        int mx = 99;
        for (const auto& p : proxies) mx = std::max(mx, p.id);
        return mx + 1;
    }
    int next_chain_id() const {
        int mx = 199;
        for (const auto& c : chains) mx = std::max(mx, c.id);
        return mx + 1;
    }
    std::string format_action(const ProxificationRule& r) const {
        if (r.action_type == ActionType::DIRECT) {
            if (!r.bind_interface.empty()) return "Direct via " + r.bind_interface;
            return "Direct";
        }
        if (r.action_type == ActionType::BLOCK) return "Block";
        if (r.action_type == ActionType::PROXY) {
            if (const auto* p = find_proxy(r.action_id)) return "Proxy " + p->display_name();
            return "Proxy #" + std::to_string(r.action_id);
        }
        if (r.action_type == ActionType::CHAIN) {
            if (const auto* c = find_chain(r.action_id)) return "Chain " + c->name;
            return "Chain #" + std::to_string(r.action_id);
        }
        return "Direct";
    }
};

inline ProxifierProfile make_default_profile() {
    ProxifierProfile p;
    p.profile_name = "Default";
    p.options.handle_direct_connections = true;
    p.options.connection_loop_detection = true;
    p.options.http_proxies_support = true;
    p.options.tun_enabled = true;

    ProxificationRule r_local;
    r_local.enabled = true;
    r_local.name = "Localhost";
    r_local.targets = "localhost; 127.0.0.1; ::1; %ComputerName%";
    r_local.action_type = ActionType::DIRECT;
    p.rules.push_back(r_local);

    ProxificationRule r_self;
    r_self.enabled = true;
    r_self.name = "VIRUS & Sing-box Loop Guard";
    r_self.applications = "VIRUS.exe; sing-box.exe";
    r_self.action_type = ActionType::DIRECT;
    p.rules.push_back(r_self);

    ProxificationRule r_default;
    r_default.enabled = true;
    r_default.name = "Default";
    r_default.action_type = ActionType::DIRECT;
    p.rules.push_back(r_default);

    return p;
}

namespace detail {

inline std::string xml_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 16);
    for (char c : in) {
        switch (c) {
            case '&':  out += "&amp;";  break;
            case '<':  out += "&lt;";   break;
            case '>':  out += "&gt;";   break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

inline std::string xml_unescape(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '&') {
            if (in.compare(i, 5, "&amp;") == 0)       { out += '&'; i += 4; }
            else if (in.compare(i, 4, "&lt;") == 0)   { out += '<'; i += 3; }
            else if (in.compare(i, 4, "&gt;") == 0)   { out += '>'; i += 3; }
            else if (in.compare(i, 6, "&quot;") == 0) { out += '"'; i += 5; }
            else if (in.compare(i, 6, "&apos;") == 0) { out += '\''; i += 5; }
            else out.push_back(in[i]);
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

inline std::string trim_copy(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

inline std::string extract_attr(const std::string& tag_header, const std::string& attr) {
    for (char q : {'"', '\''}) {
        std::string needle = attr + "=" + q;
        size_t pos = tag_header.find(needle);
        if (pos != std::string::npos) {
            pos += needle.size();
            size_t end = tag_header.find(q, pos);
            if (end != std::string::npos) {
                return xml_unescape(tag_header.substr(pos, end - pos));
            }
        }
    }
    return {};
}

inline bool attr_bool(const std::string& tag_header, const std::string& attr, bool fallback) {
    std::string v = extract_attr(tag_header, attr);
    if (v.empty()) return fallback;
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (v == "true" || v == "1" || v == "yes") return true;
    if (v == "false" || v == "0" || v == "no") return false;
    return fallback;
}

inline int attr_int(const std::string& tag_header, const std::string& attr, int fallback) {
    std::string v = extract_attr(tag_header, attr);
    if (v.empty()) return fallback;
    try { return std::stoi(v); } catch (...) { return fallback; }
}

inline std::string extract_tag_inner(const std::string& xml, const std::string& tag, size_t start_pos = 0, size_t* next_pos = nullptr) {
    std::string open = "<" + tag;
    size_t p = xml.find(open, start_pos);
    while (p != std::string::npos) {
        size_t after = p + open.size();
        if (after < xml.size() && (xml[after] == '>' || xml[after] == ' ' || xml[after] == '/' || xml[after] == '\t' || xml[after] == '\n' || xml[after] == '\r')) {
            break;
        }
        p = xml.find(open, after);
    }
    if (p == std::string::npos) {
        if (next_pos) *next_pos = std::string::npos;
        return {};
    }
    size_t gt = xml.find('>', p);
    if (gt == std::string::npos) {
        if (next_pos) *next_pos = std::string::npos;
        return {};
    }
    if (gt > p && xml[gt - 1] == '/') {
        if (next_pos) *next_pos = gt + 1;
        return {};
    }
    std::string close = "</" + tag + ">";
    size_t c = xml.find(close, gt + 1);
    if (c == std::string::npos) {
        if (next_pos) *next_pos = std::string::npos;
        return {};
    }
    if (next_pos) *next_pos = c + close.size();
    return xml.substr(gt + 1, c - (gt + 1));
}

inline std::string extract_tag_header(const std::string& xml, const std::string& tag, size_t start_pos = 0, size_t* tag_end = nullptr) {
    std::string open = "<" + tag;
    size_t p = xml.find(open, start_pos);
    while (p != std::string::npos) {
        size_t after = p + open.size();
        if (after < xml.size() && (xml[after] == '>' || xml[after] == ' ' || xml[after] == '/' || xml[after] == '\t' || xml[after] == '\n' || xml[after] == '\r')) {
            break;
        }
        p = xml.find(open, after);
    }
    if (p == std::string::npos) {
        if (tag_end) *tag_end = std::string::npos;
        return {};
    }
    size_t gt = xml.find('>', p);
    if (gt == std::string::npos) {
        if (tag_end) *tag_end = std::string::npos;
        return {};
    }
    if (tag_end) *tag_end = gt + 1;
    return xml.substr(p, gt - p + 1);
}

} // namespace detail

inline std::string serialize_ppx_xml(const ProxifierProfile& prof) {
    std::ostringstream os;
    os << "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
    os << "<ProxifierProfile version=\"102\" platform=\"Windows\" product_id=\"0\" product_minver=\"400\">\n";
    os << "  <Options>\n";
    os << "    <Resolve>\n";
    os << "      <AutoModeDetection enabled=\"" << (prof.options.resolve.auto_mode_detection ? "true" : "false") << "\"/>\n";
    os << "      <ViaProxy enabled=\"" << (prof.options.resolve.via_proxy ? "true" : "false") << "\">\n";
    os << "        <TryLocalDnsFirst enabled=\"" << (prof.options.resolve.try_local_dns_first ? "true" : "false") << "\"/>\n";
    os << "      </ViaProxy>\n";
    os << "      <ExclusionList ExcludeSimpleHostnames=\"" << (prof.options.resolve.exclude_simple_hostnames ? "true" : "false")
       << "\" ExcludeLocalhost=\"" << (prof.options.resolve.exclude_localhost ? "true" : "false")
       << "\" ExcludeSelfHostname=\"" << (prof.options.resolve.exclude_self_hostname ? "true" : "false")
       << "\" ExcludeLocalDomain=\"" << (prof.options.resolve.exclude_local_domain ? "true" : "false")
       << "\">" << detail::xml_escape(prof.options.resolve.exclusion_list) << "</ExclusionList>\n";
    os << "    </Resolve>\n";
    os << "    <Encryption mode=\"basic\"/>\n";
    os << "    <HttpProxiesSupport enabled=\"" << (prof.options.http_proxies_support ? "true" : "false") << "\"/>\n";
    os << "    <HandleDirectConnections enabled=\"" << (prof.options.handle_direct_connections ? "true" : "false") << "\"/>\n";
    os << "    <ConnectionLoopDetection enabled=\"" << (prof.options.connection_loop_detection ? "true" : "false") << "\"/>\n";
    os << "    <ProcessServices enabled=\"" << (prof.options.process_services ? "true" : "false") << "\"/>\n";
    os << "    <ProcessOtherUsers enabled=\"" << (prof.options.process_other_users ? "true" : "false") << "\"/>\n";
    os << "    <VirusExtensions tun_enabled=\"" << (prof.options.tun_enabled ? "true" : "false")
       << "\" local_proxy_port=\"" << prof.options.local_proxy_port
       << "\" singbox_clash_port=\"" << prof.options.singbox_clash_port
       << "\" auto_failover_to_direct=\"" << (prof.options.auto_failover_to_direct ? "true" : "false") << "\"/>\n";
    os << "  </Options>\n";

    os << "  <ProxyList>\n";
    for (const auto& px : prof.proxies) {
        os << "    <Proxy id=\"" << px.id << "\" type=\"" << proxy_type_to_string(px.type) << "\">\n";
        os << "      <Address>" << detail::xml_escape(px.address) << "</Address>\n";
        os << "      <Port>" << px.port << "</Port>\n";
        os << "      <Options>" << px.options << "</Options>\n";
        if (!px.label.empty()) {
            os << "      <Label>" << detail::xml_escape(px.label) << "</Label>\n";
        }
        if (px.auth_enabled) {
            os << "      <Authentication enabled=\"true\">\n";
            os << "        <Username>" << detail::xml_escape(px.username) << "</Username>\n";
            os << "        <Password>" << detail::xml_escape(px.password) << "</Password>\n";
            os << "      </Authentication>\n";
        }
        if (!px.extra_params.empty()) {
            os << "      <ExtraParams>" << detail::xml_escape(px.extra_params) << "</ExtraParams>\n";
        }
        os << "    </Proxy>\n";
    }
    os << "  </ProxyList>\n";

    os << "  <ChainList>\n";
    for (const auto& ch : prof.chains) {
        os << "    <Chain id=\"" << ch.id << "\" type=\"" << chain_type_to_string(ch.type) << "\">\n";
        os << "      <Name>" << detail::xml_escape(ch.name) << "</Name>\n";
        os << "      <RedundancyTimeout>" << ch.redundancy_timeout_sec << "</RedundancyTimeout>\n";
        for (int pid : ch.proxy_ids) {
            os << "      <Proxy enabled=\"true\">" << pid << "</Proxy>\n";
        }
        os << "    </Chain>\n";
    }
    os << "  </ChainList>\n";

    os << "  <RuleList>\n";
    for (const auto& r : prof.rules) {
        os << "    <Rule enabled=\"" << (r.enabled ? "true" : "false") << "\">\n";
        os << "      <Name>" << detail::xml_escape(r.name) << "</Name>\n";
        if (!r.applications.empty()) {
            os << "      <Applications>" << detail::xml_escape(r.applications) << "</Applications>\n";
        }
        if (!r.targets.empty()) {
            os << "      <Targets>" << detail::xml_escape(r.targets) << "</Targets>\n";
        }
        if (!r.ports.empty()) {
            os << "      <Ports>" << detail::xml_escape(r.ports) << "</Ports>\n";
        }
        if (r.action_type == ActionType::PROXY || r.action_type == ActionType::CHAIN) {
            os << "      <Action type=\"" << action_type_to_string(r.action_type) << "\">" << r.action_id << "</Action>\n";
        } else if (r.action_type == ActionType::DIRECT && !r.bind_interface.empty()) {
            os << "      <Action type=\"Direct\" interface=\"" << detail::xml_escape(r.bind_interface) << "\"/>\n";
        } else {
            os << "      <Action type=\"" << action_type_to_string(r.action_type) << "\"/>\n";
        }
        os << "    </Rule>\n";
    }
    os << "  </RuleList>\n";
    os << "</ProxifierProfile>\n";
    return os.str();
}

inline bool parse_ppx_xml(const std::string& raw_xml, ProxifierProfile& out) {
    std::string xml = raw_xml;
    // Strip UTF-8 BOM if present
    if (xml.size() >= 3 && static_cast<unsigned char>(xml[0]) == 0xEF &&
        static_cast<unsigned char>(xml[1]) == 0xBB && static_cast<unsigned char>(xml[2]) == 0xBF) {
        xml.erase(0, 3);
    }
    if (xml.find("<ProxifierProfile") == std::string::npos) return false;
    ProxifierProfile prof;

    std::string opts_xml = detail::extract_tag_inner(xml, "Options");
    if (!opts_xml.empty()) {
        std::string res_xml = detail::extract_tag_inner(opts_xml, "Resolve");
        if (!res_xml.empty()) {
            prof.options.resolve.auto_mode_detection = detail::attr_bool(detail::extract_tag_header(res_xml, "AutoModeDetection"), "enabled", true);
            prof.options.resolve.via_proxy = detail::attr_bool(detail::extract_tag_header(res_xml, "ViaProxy"), "enabled", false);
            prof.options.resolve.try_local_dns_first = detail::attr_bool(detail::extract_tag_header(res_xml, "TryLocalDnsFirst"), "enabled", true);
            std::string excl_hdr = detail::extract_tag_header(res_xml, "ExclusionList");
            if (!excl_hdr.empty()) {
                prof.options.resolve.exclude_simple_hostnames = detail::attr_bool(excl_hdr, "ExcludeSimpleHostnames", true);
                prof.options.resolve.exclude_localhost = detail::attr_bool(excl_hdr, "ExcludeLocalhost", true);
                prof.options.resolve.exclude_self_hostname = detail::attr_bool(excl_hdr, "ExcludeSelfHostname", true);
                prof.options.resolve.exclude_local_domain = detail::attr_bool(excl_hdr, "ExcludeLocalDomain", true);
                prof.options.resolve.exclusion_list = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(res_xml, "ExclusionList")));
            }
        }
        prof.options.http_proxies_support = detail::attr_bool(detail::extract_tag_header(opts_xml, "HttpProxiesSupport"), "enabled", true);
        prof.options.handle_direct_connections = detail::attr_bool(detail::extract_tag_header(opts_xml, "HandleDirectConnections"), "enabled", true);
        prof.options.connection_loop_detection = detail::attr_bool(detail::extract_tag_header(opts_xml, "ConnectionLoopDetection"), "enabled", true);
        prof.options.process_services = detail::attr_bool(detail::extract_tag_header(opts_xml, "ProcessServices"), "enabled", false);
        prof.options.process_other_users = detail::attr_bool(detail::extract_tag_header(opts_xml, "ProcessOtherUsers"), "enabled", false);

        std::string vext = detail::extract_tag_header(opts_xml, "VirusExtensions");
        if (!vext.empty()) {
            prof.options.tun_enabled = detail::attr_bool(vext, "tun_enabled", true);
            prof.options.local_proxy_port = static_cast<uint16_t>(detail::attr_int(vext, "local_proxy_port", DEFAULT_LOCAL_PROXY_PORT));
            prof.options.singbox_clash_port = static_cast<uint16_t>(detail::attr_int(vext, "singbox_clash_port", DEFAULT_SINGBOX_CLASH_PORT));
            prof.options.auto_failover_to_direct = detail::attr_bool(vext, "auto_failover_to_direct", true);
        }
    }

    // Parse ProxyList
    std::string plist = detail::extract_tag_inner(xml, "ProxyList");
    size_t pos = 0;
    while (pos != std::string::npos && pos < plist.size()) {
        size_t hdr_end = 0;
        std::string hdr = detail::extract_tag_header(plist, "Proxy", pos, &hdr_end);
        if (hdr.empty()) break;
        size_t next_p = std::string::npos;
        std::string inner = detail::extract_tag_inner(plist, "Proxy", pos, &next_p);
        ProxyServer px;
        px.id = detail::attr_int(hdr, "id", prof.next_proxy_id());
        px.type = string_to_proxy_type(detail::extract_attr(hdr, "type"));
        px.address = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Address")));
        std::string port_s = detail::trim_copy(detail::extract_tag_inner(inner, "Port"));
        try { px.port = static_cast<uint16_t>(std::stoi(port_s)); } catch (...) { px.port = 1080; }
        std::string opt_s = detail::trim_copy(detail::extract_tag_inner(inner, "Options"));
        if (!opt_s.empty()) { try { px.options = std::stoi(opt_s); } catch (...) {} }
        px.label = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Label")));
        px.extra_params = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "ExtraParams")));
        std::string auth_hdr = detail::extract_tag_header(inner, "Authentication");
        if (!auth_hdr.empty() && detail::attr_bool(auth_hdr, "enabled", false)) {
            px.auth_enabled = true;
            std::string auth_inner = detail::extract_tag_inner(inner, "Authentication");
            px.username = detail::xml_unescape(detail::extract_tag_inner(auth_inner, "Username"));
            px.password = detail::xml_unescape(detail::extract_tag_inner(auth_inner, "Password"));
        }
        if (!px.address.empty()) prof.proxies.push_back(std::move(px));
        pos = next_p;
    }

    // Parse ChainList
    std::string clist = detail::extract_tag_inner(xml, "ChainList");
    pos = 0;
    while (pos != std::string::npos && pos < clist.size()) {
        std::string hdr = detail::extract_tag_header(clist, "Chain", pos);
        if (hdr.empty()) break;
        size_t next_p = std::string::npos;
        std::string inner = detail::extract_tag_inner(clist, "Chain", pos, &next_p);
        ProxyChain ch;
        ch.id = detail::attr_int(hdr, "id", prof.next_chain_id());
        ch.type = string_to_chain_type(detail::extract_attr(hdr, "type"));
        ch.name = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Name")));
        std::string rt = detail::trim_copy(detail::extract_tag_inner(inner, "RedundancyTimeout"));
        if (!rt.empty()) { try { ch.redundancy_timeout_sec = std::stoi(rt); } catch (...) {} }
        size_t ppos = 0;
        while (ppos != std::string::npos && ppos < inner.size()) {
            std::string phdr = detail::extract_tag_header(inner, "Proxy", ppos);
            if (phdr.empty()) break;
            size_t pnext = std::string::npos;
            std::string pid_s = detail::trim_copy(detail::extract_tag_inner(inner, "Proxy", ppos, &pnext));
            if (detail::attr_bool(phdr, "enabled", true) && !pid_s.empty()) {
                try { ch.proxy_ids.push_back(std::stoi(pid_s)); } catch (...) {}
            }
            ppos = pnext;
        }
        prof.chains.push_back(std::move(ch));
        pos = next_p;
    }

    // Parse RuleList
    std::string rlist = detail::extract_tag_inner(xml, "RuleList");
    pos = 0;
    while (pos != std::string::npos && pos < rlist.size()) {
        std::string hdr = detail::extract_tag_header(rlist, "Rule", pos);
        if (hdr.empty()) break;
        size_t next_p = std::string::npos;
        std::string inner = detail::extract_tag_inner(rlist, "Rule", pos, &next_p);
        ProxificationRule r;
        r.enabled = detail::attr_bool(hdr, "enabled", true);
        r.name = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Name")));
        r.applications = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Applications")));
        r.targets = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Targets")));
        r.ports = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Ports")));
        std::string ahdr = detail::extract_tag_header(inner, "Action");
        r.action_type = string_to_action_type(detail::extract_attr(ahdr, "type"));
        r.bind_interface = detail::extract_attr(ahdr, "interface");
        if (r.bind_interface.empty()) r.bind_interface = detail::extract_attr(ahdr, "adapter");
        if (r.bind_interface.empty()) r.bind_interface = detail::xml_unescape(detail::trim_copy(detail::extract_tag_inner(inner, "Interface")));
        std::string aid = detail::trim_copy(detail::extract_tag_inner(inner, "Action"));
        if (!aid.empty()) { try { r.action_id = std::stoi(aid); } catch (...) {} }
        prof.rules.push_back(std::move(r));
        pos = next_p;
    }

    // Ensure a Default fallback rule always exists at bottom
    if (prof.rules.empty()) {
        ProxificationRule def;
        def.name = "Default";
        def.action_type = ActionType::DIRECT;
        prof.rules.push_back(def);
    }

    out = std::move(prof);
    return true;
}

inline bool save_ppx_file(const std::string& path, const ProxifierProfile& prof) {
    if (path.empty()) return false;
    std::string xml = serialize_ppx_xml(prof);
    std::ofstream f(std::filesystem::u8path(path), std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(xml.data(), static_cast<std::streamsize>(xml.size()));
    return f.good();
}

inline bool load_ppx_file(const std::string& path, ProxifierProfile& out) {
    if (path.empty()) return false;
    std::ifstream f(std::filesystem::u8path(path), std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    if (!parse_ppx_xml(ss.str(), out)) return false;
    out.file_path = path;
    size_t slash = path.find_last_of("\\/");
    std::string base = (slash == std::string::npos) ? path : path.substr(slash + 1);
    size_t dot = base.find_last_of('.');
    out.profile_name = (dot == std::string::npos) ? base : base.substr(0, dot);
    return true;
}

} // namespace virus
