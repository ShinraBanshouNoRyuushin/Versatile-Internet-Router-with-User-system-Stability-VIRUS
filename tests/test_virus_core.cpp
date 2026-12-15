#include "../src/app_settings.hpp"
#include "../src/dns_resolver.hpp"
#include "../src/dpi_engine.hpp"
#include "../src/ppx_config.hpp"
#include "../src/rule_engine.hpp"
#include "../src/singbox_bridge.hpp"
#include "../src/virus_privilege.hpp"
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
    CHECK(sb_json.find("\"stack\": \"gvisor\"") != std::string::npos, "Sing-box defaults to resilient gvisor stack (#33)");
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

    // 10. v1.4.0 Native Sing-box DNS Engine (#22), Loopback Bind & find_process (#23), and All 107 Parameters Registry (#24, #25)
    {
        size_t pos_dns_sec = sb_json.find("\"dns\": {");
        size_t pos_hijack = sb_json.find("\"action\": \"hijack-dns\"");
        size_t pos_priv = sb_json.find("\"ip_is_private\": true");
        CHECK(pos_dns_sec != std::string::npos, "Sing-box native DNS section emitted (#22)");
        CHECK(sb_json.find("\"tag\": \"dns-primary\"") != std::string::npos, "Sing-box primary DoH DNS server emitted (#22)");
        CHECK(sb_json.find("\"default_domain_resolver\": \"dns-primary\"") != std::string::npos, "Sing-box default_domain_resolver emitted (#22)");
        CHECK(pos_hijack != std::string::npos && pos_priv != std::string::npos && pos_hijack < pos_priv,
              "hijack-dns rule placed BEFORE ip_is_private so Windows TUN DNS is never blackholed (#22)");
        CHECK(sb_json.find("\"inet4_bind_address\": \"127.0.0.1\"") != std::string::npos,
              "virus-dpi loopback outbound pinned to 127.0.0.1 (#23)");
        CHECK(sb_json.find("\"find_process\": true") != std::string::npos,
              "route.find_process explicitly enabled (#23)");

        const auto& all_p = all_singbox_params();
        CHECK(all_p.size() >= 100, "At least 100 sing-box parameters registered across all sections");
        for (const auto& pm : all_p) {
            CHECK(pm.key && pm.key[0] != '\0', "Param has key");
            CHECK(pm.label && pm.label[0] != '\0', "Param has label");
            CHECK(pm.json_path && pm.json_path[0] != '\0', "Param has json_path");
            CHECK(pm.function_desc && pm.function_desc[0] != '\0', "Param has '?' function_desc");
            CHECK(pm.what_it_does && pm.what_it_does[0] != '\0', "Param has '?' what_it_does");
            CHECK(pm.use_case && pm.use_case[0] != '\0', "Param has '?' use_case");
            CHECK(pm.example && pm.example[0] != '\0', "Param has '?' example");
            std::string htxt = format_param_help_text(pm);
            CHECK(htxt.find("Function:") != std::string::npos && htxt.find("Example:") != std::string::npos,
                  "Formatted '?' help text contains Function and Example");
        }

        // Round-trip [Singbox] sb_params in virus_settings.ini
        AppSettings sb_out;
        sb_out.sb_params["log.level"] = "debug";
        sb_out.sb_params["tun.mtu"] = "1400";
        sb_out.sb_params["dns.strategy"] = "ipv4_only";
        sb_out.sb_params["cache.enabled"] = "true";
        CHECK(save_app_settings(tmp_dir, sb_out), "Saved [Singbox] sb_params");
        AppSettings sb_in;
        CHECK(load_app_settings(tmp_dir, sb_in), "Loaded [Singbox] sb_params");
        CHECK(sb_in.get_sb("log.level") == "debug" && sb_in.get_sb("tun.mtu") == "1400" &&
              sb_in.get_sb("dns.strategy") == "ipv4_only" && sb_in.get_sb("cache.enabled") == "true",
              "Restored all custom [Singbox] sb_params from virus_settings.ini");
        std::filesystem::remove(get_settings_path(tmp_dir), ec);
    }

    // 11. v1.5.0 Fixes: TUN Subnet Non-Overlap + DNS Detour (#27), Privilege Persistence (#28), Positive log.enabled (#29)
    {
        CHECK(sb_detail::ipv4_cidrs_overlap("172.16.0.0/12", "172.19.0.1/30"), "172.16.0.0/12 overlaps 172.19.0.1/30");
        CHECK(!sb_detail::ipv4_cidrs_overlap("192.168.0.0/16", "172.19.0.1/30"), "192.168.0.0/16 does not overlap 172.19.0.1/30");
        CHECK(sb_json.find("172.16.0.0/12") == std::string::npos, "Default sing-box JSON never excludes 172.16.0.0/12 (#27)");
        CHECK(sb_json.find("\"detour\": \"direct\"") != std::string::npos, "DNS servers explicitly detour via direct (#27)");
        CHECK(sb_json.find("\"disabled\": false") != std::string::npos, "log.enabled=true emits JSON disabled:false (#29)");

        // Even if caller forces 172.16.0.0/12 into route_exclude_address, generator auto-strips it!
        AppSettings bad_excl;
        bad_excl.sb_params["tun.route_exclude_address"] = "127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16";
        std::string clean_js = generate_singbox_config_json(prof, false, {}, bad_excl);
        CHECK(clean_js.find("172.16.0.0/12") == std::string::npos, "Auto-sanitizer strips overlapping 172.16.0.0/12 (#27)");
        CHECK(clean_js.find("192.168.0.0/16") != std::string::npos, "Auto-sanitizer preserves non-overlapping 192.168.0.0/16 (#27)");

        // Legacy v1.4.0 INI auto-migration test
        std::string mig_dir = (std::filesystem::temp_directory_path() / "virus_v150_mig_test").string();
        std::filesystem::create_directories(mig_dir, ec);
        {
            std::ofstream f(get_settings_path(mig_dir), std::ios::binary | std::ios::trunc);
            f << "[VIRUS]\nprivilege_level=system\n"
              << "[Adapter]\nadapter_exclude_cidrs=127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16\n"
              << "[Singbox]\nsb_log.disabled=true\nsb_log.output=sing-box.log\n"
              << "sb_tun.route_exclude_address=127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16\n";
        }
        AppSettings mig;
        CHECK(load_app_settings(mig_dir, mig), "Loaded legacy v1.4.0 INI");
        CHECK(mig.privilege_level == "system", "Persisted privilege_level=system restored (#28)");
        CHECK(mig.get_sb_bool("log.enabled") == true, "Legacy sb_log.disabled with log.output migrated to log.enabled=true (#29)");
        CHECK(mig.get_sb("tun.route_exclude_address").find("172.16.0.0/12") == std::string::npos,
              "Legacy 172.16.0.0/12 stripped during INI migration (#27)");
        std::filesystem::remove_all(mig_dir, ec);

        // Privilege enum parsing
        CHECK(parse_privilege_level("admin") == PrivilegeLevel::Admin, "Parse admin privilege");
        CHECK(parse_privilege_level("SYSTEM") == PrivilegeLevel::System, "Parse SYSTEM privilege");
        CHECK(parse_privilege_level("TI") == PrivilegeLevel::TrustedInstaller, "Parse TI privilege");
        CHECK(parse_privilege_level("trustedinstaller") == PrivilegeLevel::TrustedInstaller, "Parse trustedinstaller privilege");
    }

    // 12. v1.5.1 Fixes: sing-box v1.14.8 Clash API JSON key-order parser (#32) + gvisor default & migration (#33)
    {
        const std::string sb1148_json =
            R"({"connections":[{"chains":["virus-dpi"],"download":2048,"id":"fe2a0b48-1a82-4004-8479-79e4607390cf","metadata":{"destinationIP":"104.16.132.229","destinationPort":"443","dnsMode":"normal","host":"cloudflare.com","network":"tcp","processPath":"C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe","sourceIP":"172.19.0.1","sourcePort":"52764","type":"tun/virus-tun"},"rule":"process_path_regex=brave.exe","rulePayload":"","start":"2026-12-09T15:59:03Z","upload":512}],"downloadTotal":2048,"memory":4227072,"uploadTotal":512})";
        std::vector<ClashConnSnapshot> parsed;
        uint64_t up_tot = 0, dn_tot = 0;
        CHECK(SingBoxBridge::parse_clash_connections_json(sb1148_json, parsed, up_tot, dn_tot),
              "parse_clash_connections_json succeeds on sing-box v1.14.8 JSON (#32)");
        CHECK(up_tot == 512 && dn_tot == 2048, "uploadTotal/downloadTotal parsed (#32)");
        CHECK(parsed.size() == 1, "Parsed 1 connection when {""chains"":[ precedes ""id"" (#32)");
        if (!parsed.empty()) {
            CHECK(parsed[0].id == "fe2a0b48-1a82-4004-8479-79e4607390cf", "Connection ID parsed (#32)");
            CHECK(parsed[0].app_name == "brave.exe", "processPath basename parsed (#32)");
            CHECK(parsed[0].target_host == "cloudflare.com" && parsed[0].target_port == 443, "host & port parsed (#32)");
            CHECK(parsed[0].outbound == "virus-dpi", "chains[0] outbound parsed (#32)");
            CHECK(parsed[0].network == "TCP", "network uppercased (#32)");
        }

        AppSettings def_s;
        CHECK(def_s.adapter_stack == "gvisor", "Default TUN stack is gvisor (#33)");

        std::string mig150_dir = (std::filesystem::temp_directory_path() / "virus_v150_to_v151_mig").string();
        std::filesystem::create_directories(mig150_dir, ec);
        {
            std::ofstream f(get_settings_path(mig150_dir), std::ios::binary | std::ios::trunc);
            f << "[Adapter]\nadapter_stack=mixed\n[Singbox]\nsb_tun.stack=mixed\n";
        }
        AppSettings mig151;
        CHECK(load_app_settings(mig150_dir, mig151), "Loaded v1.5.0 INI");
        CHECK(mig151.adapter_stack == "gvisor" && mig151.get_sb("tun.stack") == "gvisor",
              "v1.5.0 mixed stack auto-migrated to gvisor (#33)");
        std::filesystem::remove_all(mig150_dir, ec);
    }

    // 14. v1.6.0 Regression Suite (#35, #36, #37, #40): Icons/ProcessPath, RFC 8259 \uXXXX, Rule/Adapter Display, GreenTunnel & Tray INI
    {
        // #36: RFC 8259 \u003e JSON unescape (no more "=u003e")
        const std::string esc_json =
            R"JSON({"connections":[{"chains":["direct"],"download":32,"id":"c-esc-1","metadata":{"destinationIP":"74.125.250.129","destinationPort":"19302","host":"stun.l.google.com","network":"udp","processPath":"C:\\Categorized Software\\qBittorrent\\qbittorrent.exe","type":"tun/virus-tun"},"rule":"network=udp =\u003e route(direct)","rulePayload":"","upload":40},{"chains":["virus-dpi"],"download":128,"id":"c-esc-2","metadata":{"destinationIP":"104.16.132.229","destinationPort":"443","host":"nyaa.si","network":"tcp","processPath":"C:\\Program Files\\Brave\\brave.exe","type":"tun/virus-tun"},"rule":"ip_is_private=true =\u003e route(direct)","rulePayload":"","upload":64}],"downloadTotal":160,"uploadTotal":104})JSON";
        std::vector<ClashConnSnapshot> snap;
        uint64_t up = 0, dn = 0;
        CHECK(SingBoxBridge::parse_clash_connections_json(esc_json, snap, up, dn), "parse_clash_connections_json decodes \\u003e (#36)");
        CHECK(snap.size() == 2, "Parsed 2 connections with \\u003e escapes (#36)");
        if (snap.size() == 2) {
            CHECK(snap[0].rule_name.find("u003e") == std::string::npos, "Zero raw u003e in parsed rule_name (#36)");
            CHECK(snap[0].rule_name.find("=>") != std::string::npos, "\\u003e decoded to '>' in rule_name (#36)");
            CHECK(snap[0].process_path == R"(C:\Categorized Software\qBittorrent\qbittorrent.exe)", "Full process_path preserved for icon extraction (#35)");
            CHECK(snap[0].app_name == "qbittorrent.exe", "Clean basename extracted (#36)");
        }

        // #36: Clean Proxifier-style rule & adapter display
        ProxifierProfile prof;
        ProxificationRule r1; r1.enabled = true; r1.name = "Torrent DPI"; r1.applications = "qbittorrent.exe"; r1.action_type = ActionType::DIRECT; r1.bind_interface = "VIRUS-TUN";
        prof.rules.push_back(r1);
        ProxyServer ps1; ps1.id = 100; ps1.type = ProxyType::SOCKS5; ps1.address = "10.0.0.5"; ps1.port = 1080; ps1.label = "Tokyo SOCKS5";
        prof.proxies.push_back(ps1);
        AppSettings s160;
        s160.adapter_name = "VIRUS-TUN";
        std::map<std::string, std::string> ad_tags{{"adapter-0", "Phone USB Tethering"}};

        CHECK(format_clash_rule_display("network=udp => route(direct)", "qbittorrent.exe", prof) == "UDP Direct", "UDP rule mapped cleanly (#36)");
        CHECK(format_clash_rule_display("ip_is_private=true => route(direct)", "qbittorrent.exe", prof) == "Local / Private Network", "Private IP rule mapped cleanly (#36)");
        CHECK(format_clash_rule_display("process_name=qbittorrent.exe => route(virus-dpi)", "qbittorrent.exe", prof) == "Torrent DPI", "Process rule mapped to profile rule name (#36)");
        CHECK(format_clash_outbound_display("direct", prof, s160, "Wi-Fi Adapter", ad_tags) == "Direct (Wi-Fi Adapter)", "direct outbound shows friendly uplink (#36)");
        CHECK(format_clash_outbound_display("virus-dpi", prof, s160, "Wi-Fi Adapter", ad_tags) == "VIRUS-TUN (GreenDPI)", "virus-dpi outbound shows friendly adapter (#36)");
        CHECK(format_clash_outbound_display("adapter-0", prof, s160, "Wi-Fi Adapter", ad_tags) == "Direct (Phone USB Tethering)", "adapter-0 shows friendly adapter name (#36)");
        CHECK(format_clash_outbound_display("proxy-100", prof, s160, "Wi-Fi Adapter", ad_tags) == "Proxy SOCKS5 10.0.0.5:1080", "proxy-100 shows friendly proxy label (#36)");

        // #37 & #40: Full GreenTunnel options & Close/Minimize to Tray INI persistence
        std::string tmp160 = (std::filesystem::temp_directory_path() / "virus_v160_settings_test").string();
        std::filesystem::create_directories(tmp160, ec);
        AppSettings w160;
        w160.close_to_tray = true;
        w160.minimize_to_tray = true;
        w160.gt_bind_host = "0.0.0.0";
        w160.gt_proxy_port = 18080;
        w160.gt_https_only = true;
        w160.gt_system_proxy = true;
        w160.gt_allow_lan = true;
        w160.gt_auto_firewall = false;
        w160.gt_outbound_ip = "192.168.18.39";
        w160.gt_silent_mode = true;
        w160.gt_dns_mode = "dot";
        w160.gt_dot_host = "dns.google";
        w160.gt_dot_port = 853;
        w160.gt_plain_dns = "9.9.9.9";
        w160.gt_ip_family = "dual";
        w160.gt_strict_encrypted_dns = true;
        w160.gt_dns_cache_size = 4096;
        CHECK(save_app_settings(tmp160, w160), "save_app_settings v1.6.0 succeeded (#37, #40)");

        AppSettings r160;
        CHECK(load_app_settings(tmp160, r160), "load_app_settings v1.6.0 succeeded (#37, #40)");
        CHECK(r160.close_to_tray && r160.minimize_to_tray, "Close/Minimize to Tray persisted (#40)");
        CHECK(r160.gt_bind_host == "0.0.0.0" && r160.gt_proxy_port == 18080, "GreenTunnel host/port persisted (#37)");
        CHECK(r160.gt_https_only && r160.gt_system_proxy && r160.gt_allow_lan && !r160.gt_auto_firewall && r160.gt_silent_mode,
              "GreenTunnel boolean flags persisted (#37)");
        CHECK(r160.gt_outbound_ip == "192.168.18.39", "GreenTunnel outbound_ip persisted (#37)");
        CHECK(r160.gt_dns_mode == "dot" && r160.gt_dot_host == "dns.google" && r160.gt_dot_port == 853 &&
              r160.gt_plain_dns == "9.9.9.9" && r160.gt_ip_family == "dual" &&
              r160.gt_strict_encrypted_dns && r160.gt_dns_cache_size == 4096,
              "GreenTunnel DNS mode/DoT/plain/family/strict/cache persisted (#37)");
        std::filesystem::remove_all(tmp160, ec);
    }

    // --- v1.6.1 Regression Tests (#44-#48) ---
    {
        // #45: Build a realistic 1,800+ byte Post-Quantum TLS 1.3 ClientHello (X25519MLKEM768)
        // where a 1,216-byte key_share extension precedes server_name (release-assets.githubusercontent.com)
        std::string host = "release-assets.githubusercontent.com";
        std::vector<uint8_t> exts;
        // Extension 1: key_share (0x0033) of 1,216 bytes (simulating Chrome ML-KEM PQ key share)
        exts.push_back(0x00); exts.push_back(0x33);
        exts.push_back(static_cast<uint8_t>((1216 >> 8) & 0xFF));
        exts.push_back(static_cast<uint8_t>(1216 & 0xFF));
        exts.insert(exts.end(), 1216, 0xAB);
        // Extension 2: padding (0x0015) of 300 bytes to push SNI past the 1,380-byte MSS boundary
        exts.push_back(0x00); exts.push_back(0x15);
        exts.push_back(static_cast<uint8_t>((300 >> 8) & 0xFF));
        exts.push_back(static_cast<uint8_t>(300 & 0xFF));
        exts.insert(exts.end(), 300, 0x00);
        // Extension 3: server_name (0x0000) containing release-assets.githubusercontent.com
        uint16_t hlen = static_cast<uint16_t>(host.size());
        uint16_t sni_list_len = static_cast<uint16_t>(3 + hlen);
        uint16_t sni_ext_len = static_cast<uint16_t>(2 + sni_list_len);
        exts.push_back(0x00); exts.push_back(0x00);
        exts.push_back(static_cast<uint8_t>((sni_ext_len >> 8) & 0xFF));
        exts.push_back(static_cast<uint8_t>(sni_ext_len & 0xFF));
        exts.push_back(static_cast<uint8_t>((sni_list_len >> 8) & 0xFF));
        exts.push_back(static_cast<uint8_t>(sni_list_len & 0xFF));
        exts.push_back(0x00); // host_name type
        exts.push_back(static_cast<uint8_t>((hlen >> 8) & 0xFF));
        exts.push_back(static_cast<uint8_t>(hlen & 0xFF));
        exts.insert(exts.end(), host.begin(), host.end());

        std::vector<uint8_t> body;
        body.push_back(0x01); // ClientHello
        body.push_back(0x00); body.push_back(0x00); body.push_back(0x00); // placeholder length
        body.push_back(0x03); body.push_back(0x03); // TLS 1.2 legacy version
        body.insert(body.end(), 32, 0x11); // Random
        body.push_back(0x00); // Session ID len 0
        body.push_back(0x00); body.push_back(0x02); body.push_back(0x13); body.push_back(0x01); // Cipher suite
        body.push_back(0x01); body.push_back(0x00); // Compression
        body.push_back(static_cast<uint8_t>((exts.size() >> 8) & 0xFF));
        body.push_back(static_cast<uint8_t>(exts.size() & 0xFF));
        body.insert(body.end(), exts.begin(), exts.end());
        size_t hs_len = body.size() - 4;
        body[1] = static_cast<uint8_t>((hs_len >> 16) & 0xFF);
        body[2] = static_cast<uint8_t>((hs_len >> 8) & 0xFF);
        body[3] = static_cast<uint8_t>(hs_len & 0xFF);

        std::vector<uint8_t> pq_ch;
        pq_ch.push_back(0x16); pq_ch.push_back(0x03); pq_ch.push_back(0x01);
        pq_ch.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
        pq_ch.push_back(static_cast<uint8_t>(body.size() & 0xFF));
        pq_ch.insert(pq_ch.end(), body.begin(), body.end());

        // Before-fix proof: single 1,380-byte MSS read misses SNI, while expected_tls_client_hello_size detects truncation!
        CHECK(pq_ch.size() > 1500, "PQ ClientHello exceeds 1,380-byte MSS (#45)");
        CHECK(DpiEngine::expected_tls_client_hello_size(pq_ch.data(), 1380) == pq_ch.size(),
              "expected_tls_client_hello_size detects full PQ ClientHello size from truncated 1,380B first segment (#45)");
        CHECK(!DpiEngine::find_sni_in_handshake(pq_ch.data() + 5, 1380 - 5).has_value(),
              "Truncated 1,380B first segment misses SNI (confirming v1.6.0 root cause, #45)");
        // After-fix proof: reassembled full PQ ClientHello finds exact SNI and splits right through midpoint!
        auto span = DpiEngine::find_sni_in_handshake(pq_ch.data() + 5, pq_ch.size() - 5);
        CHECK(span.has_value() && span->host == host,
              "Reassembled full PQ ClientHello locates release-assets.githubusercontent.com SNI (#45)");
        auto frags = DpiEngine::build_fragments(pq_ch.data(), pq_ch.size(), true, 40, false, true);
        CHECK(frags.size() == 3, "Reassembled PQ ClientHello produces surgical 3-segment SNI-midpoint split (#45)");
        std::vector<uint8_t> rejoined;
        for (const auto& f : frags) rejoined.insert(rejoined.end(), f.begin(), f.end());
        CHECK(rejoined == pq_ch, "Rejoined PQ ClientHello fragments are byte-for-byte lossless (#45)");
        // Verify SNI string does NOT appear intact in any single fragment
        bool intact_in_any = false;
        for (const auto& f : frags) {
            std::string fs(reinterpret_cast<const char*>(f.data()), f.size());
            if (fs.find(host) != std::string::npos) intact_in_any = true;
        }
        CHECK(!intact_in_any, "SNI release-assets.githubusercontent.com is split across TCP segments (0 intact copies, #45)");

        // #47: Multi-IP DNS A-record response parsing (simulating Fastly 4-IP answer for release-assets.githubusercontent.com)
        std::vector<uint8_t> dns_resp = {
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01
        };
        uint8_t fastly_oct3[4] = {108, 109, 110, 111};
        for (uint8_t o3 : fastly_oct3) {
            uint8_t rr[] = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 185, 199, o3, 133};
            dns_resp.insert(dns_resp.end(), std::begin(rr), std::end(rr));
        }
        auto all_ips = EncryptedDnsResolver::extract_all_ipv4_from_dns_response(dns_resp.data(), dns_resp.size());
        CHECK(all_ips.size() == 4 && all_ips[0] == "185.199.108.133" && all_ips[3] == "185.199.111.133",
              "extract_all_ipv4_from_dns_response returns all 4 Fastly edge IPs for failover (#47)");

        // #44: AdapterMonitor consume_force_restart_flag defaults false
        AdapterMonitor am_test;
        CHECK(!am_test.consume_force_restart_flag(), "AdapterMonitor force_restart flag defaults false (#44)");
    }

    std::cout << "[PASS] All " << g_pass << " VIRUS v1.6.1 C++23 core unit tests passed!\n";
    return 0;
}
