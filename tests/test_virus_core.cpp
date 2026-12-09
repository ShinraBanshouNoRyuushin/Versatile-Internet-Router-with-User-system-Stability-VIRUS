#include "../src/app_settings.hpp"
#include "../src/dns_resolver.hpp"
#include "../src/dpi_engine.hpp"
#include "../src/ppx_config.hpp"
#include "../src/rule_engine.hpp"
#include "../src/singbox_bridge.hpp"
#include "../src/version.hpp"

#include <cassert>
#include <filesystem>
#include <iostream>
#include <string>

static int g_pass = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { std::cerr << "[FAIL] " << (msg) << " (" << __FILE__ << ":" << __LINE__ << ")\n"; return 1; } \
    ++g_pass; \
} while (0)

int main() {
    using namespace virus;

    // 1. Default profile & PPX XML round-trip (including bind_interface)
    ProxifierProfile prof = make_default_profile();
    ProxyServer px;
    px.id = 100;
    px.type = ProxyType::SOCKS5;
    px.address = "127.0.0.1";
    px.port = 1080;
    px.label = "LocalSOCKS";
    px.auth_enabled = true;
    px.username = "alice";
    px.password = "s3cr3t";
    prof.proxies.push_back(px);

    ProxyChain ch;
    ch.id = 200;
    ch.name = "RedundantChain";
    ch.type = ChainType::REDUNDANCY;
    ch.proxy_ids = {100};
    prof.chains.push_back(ch);

    ProxificationRule r1;
    r1.enabled = true;
    r1.name = "Browsers";
    r1.applications = "\"Google Chrome.exe\"; firefox.exe; msedge*";
    r1.targets = "*.example.com; 10.0.0.1-10.0.0.255; 192.168.0.0/16";
    r1.ports = "80; 443; 8000-8080";
    r1.action_type = ActionType::PROXY;
    r1.action_id = 100;
    prof.rules.insert(prof.rules.begin(), r1);

    ProxificationRule r_wifi;
    r_wifi.enabled = true;
    r_wifi.name = "Wi-Fi Selective";
    r_wifi.applications = "telegram.exe";
    r_wifi.action_type = ActionType::DIRECT;
    r_wifi.bind_interface = "Wi-Fi Adapter";
    prof.rules.insert(prof.rules.begin() + 1, r_wifi);

    ProxificationRule r_ks;
    r_ks.enabled = true;
    r_ks.name = "Wi-Fi Kill Switch";
    r_ks.applications = "telegram.exe";
    r_ks.action_type = ActionType::BLOCK;
    prof.rules.insert(prof.rules.begin() + 2, r_ks);

    ProxificationRule r_wcip;
    r_wcip.enabled = true;
    r_wcip.name = "Direct DPI Subnet";
    r_wcip.targets = "10.77.0.*";
    r_wcip.action_type = ActionType::DIRECT;
    prof.rules.insert(prof.rules.begin() + 3, r_wcip);

    std::string xml = serialize_ppx_xml(prof);
    CHECK(xml.find("<ProxifierProfile") != std::string::npos, "XML root present");
    CHECK(xml.find("<Proxy id=\"100\" type=\"SOCKS5\">") != std::string::npos, "XML proxy serialized");
    CHECK(xml.find("<Chain id=\"200\" type=\"redundancy\">") != std::string::npos, "XML chain serialized");
    CHECK(xml.find("interface=\"Wi-Fi Adapter\"") != std::string::npos, "XML bind_interface serialized");

    // Prepend UTF-8 BOM to verify BOM tolerance
    ProxifierProfile parsed;
    CHECK(parse_ppx_xml("\xEF\xBB\xBF" + xml, parsed), "PPX XML parse with BOM succeeded");
    CHECK(parsed.proxies.size() == 1, "Parsed 1 proxy");
    CHECK(parsed.proxies[0].username == "alice" && parsed.proxies[0].password == "s3cr3t", "Parsed proxy auth");
    CHECK(parsed.chains.size() == 1 && parsed.chains[0].type == ChainType::REDUNDANCY, "Parsed redundancy chain");
    CHECK(parsed.rules.size() == prof.rules.size(), "Parsed exact rule count");
    CHECK(parsed.rules[1].bind_interface == "Wi-Fi Adapter", "Parsed bind_interface attribute");

    // 2. Rule Engine evaluation (wildcards, CIDR, IP range, port range, quotes)
    RuleEngine eng(parsed, "MYPC");
    auto e1 = eng.evaluate("Google Chrome.exe", "api.example.com", "93.184.216.34", 443);
    CHECK(e1.action_type == ActionType::PROXY && e1.action_id == 100, "Quoted app + wildcard domain + port matched Proxy 100");

    auto e2 = eng.evaluate("msedge_beta.exe", "10.0.0.42", "10.0.0.42", 8042);
    CHECK(e2.action_type == ActionType::PROXY && e2.action_id == 100, "Wildcard app + IP range + port range matched");

    auto e3 = eng.evaluate("firefox.exe", "192.168.12.9", "192.168.12.9", 80);
    CHECK(e3.action_type == ActionType::PROXY && e3.action_id == 100, "CIDR target matched");

    auto e4 = eng.evaluate("firefox.exe", "192.168.12.9", "192.168.12.9", 22);
    CHECK(e4.action_type == ActionType::DIRECT && e4.rule_name == "Default", "Unmatched port fell through to Default");

    // 2b. Adapter-bound rule UP vs DOWN (Kill Switch fallthrough!)
    auto e_wifi_up = eng.evaluate("telegram.exe", "149.154.167.50", "149.154.167.50", 443,
                                  [](const std::string& ifn) { return ifn == "Wi-Fi Adapter"; });
    CHECK(e_wifi_up.action_type == ActionType::DIRECT && e_wifi_up.bind_interface == "Wi-Fi Adapter", "Adapter UP routed via Wi-Fi Adapter");

    auto e_wifi_down = eng.evaluate("telegram.exe", "149.154.167.50", "149.154.167.50", 443,
                                    [](const std::string&) { return false; });
    CHECK(e_wifi_down.action_type == ActionType::BLOCK && e_wifi_down.rule_name == "Wi-Fi Kill Switch", "Adapter DOWN engaged Kill Switch Block");

    // 3. Connection Loop Guard
    auto eloop1 = eng.evaluate("VIRUS.exe", "api.example.com", "93.184.216.34", 443);
    CHECK(eloop1.action_type == ActionType::DIRECT && eloop1.loop_guarded, "VIRUS.exe protected by loop guard");
    auto eloop2 = eng.evaluate("sing-box.exe", "api.example.com", "93.184.216.34", 443);
    CHECK(eloop2.action_type == ActionType::DIRECT && eloop2.loop_guarded, "sing-box.exe protected by loop guard");
    auto eloop3 = eng.evaluate("chrome.exe", "127.0.0.1", "127.0.0.1", 1080);
    CHECK(eloop3.action_type == ActionType::DIRECT && eloop3.loop_guarded, "Proxy server endpoint protected by loop guard");

    // 4. Instant Zero-Restart Direct Bypass toggle
    eng.set_direct_bypass(true);
    auto ebyp = eng.evaluate("firefox.exe", "api.example.com", "93.184.216.34", 443);
    CHECK(ebyp.action_type == ActionType::DIRECT && ebyp.rule_name == "Direct Bypass", "Direct bypass shifted live");
    eng.set_direct_bypass(false);
    auto eback = eng.evaluate("firefox.exe", "api.example.com", "93.184.216.34", 443);
    CHECK(eback.action_type == ActionType::PROXY && eback.action_id == 100, "Active routing restored live");

    // 5. Instant Zero-Restart Rule Hot-Swap (Block)
    uint64_t gen0 = eng.generation();
    parsed.rules[0].action_type = ActionType::BLOCK;
    eng.update_profile(parsed);
    CHECK(eng.generation() == gen0 + 1, "Generation incremented on atomic swap");
    auto eblk = eng.evaluate("firefox.exe", "api.example.com", "93.184.216.34", 443);
    CHECK(eblk.action_type == ActionType::BLOCK, "Hot-swapped Block rule applied immediately");

    // 6. Sing-box v1.14.8 native .ppx rule compiler (mixed TUN + virus-dpi + disable_color + default_interface)
    AdapterInfo wifi;
    wifi.friendly_name = "Wi-Fi Adapter";
    wifi.is_up = true;
    wifi.is_active_uplink = true;
    AppSettings sb_app_cfg;
    std::string sb_json = generate_singbox_config_json(parsed, false, {wifi}, sb_app_cfg);
    CHECK(sb_json.find("\"interface_name\": \"VIRUS-TUN\"") != std::string::npos, "Sing-box TUN interface name present");
    CHECK(sb_json.find("\"stack\": \"mixed\"") != std::string::npos, "Sing-box defaults to resilient mixed stack");
    CHECK(sb_json.find("\"tag\": \"virus-dpi\"") != std::string::npos, "Sing-box emits virus-dpi GreenDPI outbound by default");
    CHECK(sb_json.find("\"auto_detect_interface\": true") != std::string::npos && sb_json.find("\"default_interface\"") == std::string::npos, "Sing-box uses auto_detect_interface so loopback virus-dpi is never blocked by physical NIC");
    CHECK(sb_json.find("\"action\": \"sniff\"") != std::string::npos, "Sing-box sniff action enabled");
    CHECK(sb_json.find("\"process_path_regex\"") != std::string::npos && sb_json.find("VIRUS\\\\.exe$") != std::string::npos, "Sing-box uses case-insensitive process_path_regex for loop guard and rules");
    CHECK(sb_json.find("\"ip_is_private\": true") != std::string::npos, "Sing-box preserves private LAN routes");
    CHECK(sb_json.find("\"bind_interface\": \"Wi-Fi Adapter\"") != std::string::npos, "Sing-box compiled adapter-bound direct outbound");
    CHECK(sb_json.find("\"10.77.0.0/24\"") != std::string::npos, "Sing-box converted 10.77.0.* to 10.77.0.0/24");
    CHECK(sb_json.find("\"action\": \"reject\"") != std::string::npos, "Sing-box compiled Block rule as reject action");

    // 7. AppSettings persistent INI round-trip
    std::string tmp_dir = std::filesystem::temp_directory_path().string();
    AppSettings s_out;
    s_out.last_profile_path = "C:\\Profiles\\Eternal Dragon.ppx";
    s_out.output_level = 2;
    s_out.log_to_file = true;
    s_out.direct_bypass = true;
    s_out.always_on_top = true;
    s_out.active_right_tab = 1;
    s_out.win_w = 1366;
    s_out.win_h = 820;
    CHECK(save_app_settings(tmp_dir, s_out), "Saved virus_settings.ini");
    AppSettings s_in;
    CHECK(load_app_settings(tmp_dir, s_in), "Loaded virus_settings.ini");
    CHECK(s_in.last_profile_path == s_out.last_profile_path, "Restored last_profile_path");
    CHECK(s_in.output_level == 2 && s_in.log_to_file && s_in.direct_bypass && s_in.always_on_top, "Restored runtime toggles");
    CHECK(s_in.active_right_tab == 1 && s_in.win_w == 1366 && s_in.win_h == 820, "Restored window geometry & tab");
    std::error_code ec;
    std::filesystem::remove(get_settings_path(tmp_dir), ec);

    // 8. AppSettings v1.2.0 Adapter + GreenDPI + DoH persistence round-trip
    {
        AppSettings cfg_out;
        cfg_out.adapter_name = "Custom-VIRUS-TUN";
        cfg_out.adapter_ipv4 = "10.88.0.1/30";
        cfg_out.adapter_mtu = 1420;
        cfg_out.adapter_stack = "system";
        cfg_out.dpi_enabled = true;
        cfg_out.dpi_fragment_size = 32;
        cfg_out.dpi_sni_midpoint = true;
        cfg_out.dpi_tls_records = true;
        cfg_out.dpi_fragment_delay_ms = 5;
        cfg_out.doh_enabled = true;
        cfg_out.doh_primary = "https://1.1.1.1/dns-query";
        cfg_out.doh_fallback = "https://9.9.9.9/dns-query";
        CHECK(save_app_settings(tmp_dir, cfg_out), "Saved v1.2.0 adapter/DPI settings");
        AppSettings cfg_in;
        CHECK(load_app_settings(tmp_dir, cfg_in), "Loaded v1.2.0 adapter/DPI settings");
        CHECK(cfg_in.adapter_name == "Custom-VIRUS-TUN" && cfg_in.adapter_mtu == 1420 && cfg_in.adapter_stack == "system", "Restored custom adapter settings");
        CHECK(cfg_in.dpi_enabled && cfg_in.dpi_fragment_size == 32 && cfg_in.dpi_tls_records && cfg_in.dpi_fragment_delay_ms == 5, "Restored GreenDPI settings");
        CHECK(cfg_in.doh_enabled && cfg_in.doh_fallback == "https://9.9.9.9/dns-query", "Restored DoH settings");
        std::string custom_sb = generate_singbox_config_json(parsed, false, {wifi}, cfg_in);
        CHECK(custom_sb.find("\"interface_name\": \"Custom-VIRUS-TUN\"") != std::string::npos, "Custom adapter name compiled into sing-box JSON");
        CHECK(custom_sb.find("\"mtu\": 1420") != std::string::npos, "Custom MTU compiled into sing-box JSON");
        std::filesystem::remove(get_settings_path(tmp_dir), ec);
    }

    // 9. GreenDPI v4.8.1 Surgical SNI-Midpoint Split on 2.2 KB PQ ML-KEM TLS 1.3 ClientHello + HTTP Host Split + ANSI Strip
    {
        // Build realistic 2.2 KB TLS 1.3 ClientHello with SNI "blocked.example.org"
        std::string sni = "blocked.example.org";
        std::vector<uint8_t> sni_ext;
        // ext_type = 0x0000
        sni_ext.push_back(0x00); sni_ext.push_back(0x00);
        uint16_t list_len = static_cast<uint16_t>(3 + sni.size());
        uint16_t ext_len = static_cast<uint16_t>(2 + list_len);
        sni_ext.push_back(static_cast<uint8_t>(ext_len >> 8)); sni_ext.push_back(static_cast<uint8_t>(ext_len & 0xFF));
        sni_ext.push_back(static_cast<uint8_t>(list_len >> 8)); sni_ext.push_back(static_cast<uint8_t>(list_len & 0xFF));
        sni_ext.push_back(0x00); // host_name
        sni_ext.push_back(static_cast<uint8_t>(sni.size() >> 8)); sni_ext.push_back(static_cast<uint8_t>(sni.size() & 0xFF));
        sni_ext.insert(sni_ext.end(), sni.begin(), sni.end());

        // Add 2048-byte dummy PQ ML-KEM key_share extension (type 0x0033)
        std::vector<uint8_t> pq_ext;
        pq_ext.push_back(0x00); pq_ext.push_back(0x33);
        uint16_t pq_len = 2048;
        pq_ext.push_back(static_cast<uint8_t>(pq_len >> 8)); pq_ext.push_back(static_cast<uint8_t>(pq_len & 0xFF));
        pq_ext.insert(pq_ext.end(), pq_len, 0xAB);

        std::vector<uint8_t> exts;
        exts.insert(exts.end(), sni_ext.begin(), sni_ext.end());
        exts.insert(exts.end(), pq_ext.begin(), pq_ext.end());

        std::vector<uint8_t> body;
        body.push_back(0x03); body.push_back(0x03); // TLS 1.2 legacy version
        body.insert(body.end(), 32, 0x11);          // Random
        body.push_back(0x00);                       // Session ID len = 0
        body.push_back(0x00); body.push_back(0x02); body.push_back(0x13); body.push_back(0x01); // Cipher suites
        body.push_back(0x01); body.push_back(0x00); // Compression
        uint16_t exts_len = static_cast<uint16_t>(exts.size());
        body.push_back(static_cast<uint8_t>(exts_len >> 8)); body.push_back(static_cast<uint8_t>(exts_len & 0xFF));
        body.insert(body.end(), exts.begin(), exts.end());

        std::vector<uint8_t> hs;
        hs.push_back(0x01); // ClientHello
        uint32_t bl = static_cast<uint32_t>(body.size());
        hs.push_back(static_cast<uint8_t>((bl >> 16) & 0xFF));
        hs.push_back(static_cast<uint8_t>((bl >> 8) & 0xFF));
        hs.push_back(static_cast<uint8_t>(bl & 0xFF));
        hs.insert(hs.end(), body.begin(), body.end());

        std::vector<uint8_t> rec;
        rec.push_back(0x16); rec.push_back(0x03); rec.push_back(0x01);
        uint16_t rl = static_cast<uint16_t>(hs.size());
        rec.push_back(static_cast<uint8_t>(rl >> 8)); rec.push_back(static_cast<uint8_t>(rl & 0xFF));
        rec.insert(rec.end(), hs.begin(), hs.end());

        DpiConfig dcfg;
        dcfg.enabled = true;
        dcfg.sni_midpoint_split = true;
        dcfg.tls_records = false;
        auto segs = DpiEngine::build_fragments(rec.data(), rec.size(), dcfg.enabled, dcfg.fragment_size, dcfg.tls_records, dcfg.sni_midpoint_split);
        CHECK(segs.size() >= 2 && segs.size() <= 3, "PQ ML-KEM ClientHello split into 2-3 surgical TCP segments");
        std::vector<uint8_t> reassembled;
        bool full_sni_in_single_seg = false;
        for (const auto& sg : segs) {
            std::string sg_str(reinterpret_cast<const char*>(sg.data()), sg.size());
            if (sg_str.find(sni) != std::string::npos) full_sni_in_single_seg = true;
            reassembled.insert(reassembled.end(), sg.begin(), sg.end());
        }
        CHECK(!full_sni_in_single_seg, "SNI hostname cleanly severed across segments (DPI blind)");
        CHECK(reassembled == rec, "Surgical TCP segments reassemble byte-for-byte identically");

        // HTTP Host header split
        std::string http_req = "GET / HTTP/1.1\r\nHost: blocked.example.org\r\nUser-Agent: Test\r\n\r\n";
        auto hsegs = DpiEngine::build_fragments(reinterpret_cast<const uint8_t*>(http_req.data()), http_req.size(), dcfg.enabled, dcfg.fragment_size, dcfg.tls_records, dcfg.sni_midpoint_split);
        CHECK(hsegs.size() == 2, "HTTP Host header split into 2 segments");
        std::string h_re;
        for (const auto& sg : hsegs) h_re.append(reinterpret_cast<const char*>(sg.data()), sg.size());
        CHECK(h_re == http_req, "HTTP segments reassemble identically");

        // ANSI escape stripping
        std::string dirty = "\x1b[33mWARN\x1b[0m[0001] \x1b[38;5;208mtest\x1b[0m";
        CHECK(sb_detail::strip_ansi(dirty) == "WARN[0001] test", "strip_ansi removes ANSI color escapes cleanly");
    }

    std::cout << "[PASS] All " << g_pass << " VIRUS v1.3.0 C++23 core unit tests passed!\n";
    return 0;
}
