#include "../src/app_settings.hpp"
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

    // 6. Sing-box v1.14.8 native .ppx rule compiler (gVisor TUN + proxy + bind_interface + reject + wildcard CIDR)
    AdapterInfo wifi;
    wifi.friendly_name = "Wi-Fi Adapter";
    wifi.is_up = true;
    std::string sb_json = generate_singbox_config_json(parsed, false, {wifi});
    CHECK(sb_json.find("\"interface_name\": \"VIRUS-TUN\"") != std::string::npos, "Sing-box TUN interface name present");
    CHECK(sb_json.find("\"stack\": \"gvisor\"") != std::string::npos, "Sing-box uses user-space gVisor stack");
    CHECK(sb_json.find("\"action\": \"sniff\"") != std::string::npos, "Sing-box sniff action enabled");
    CHECK(sb_json.find("\"VIRUS.exe\"") != std::string::npos, "Sing-box excludes VIRUS.exe from TUN loop");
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

    std::cout << "[PASS] All " << g_pass << " VIRUS v1.1.0 C++23 core unit tests passed!\n";
    return 0;
}
