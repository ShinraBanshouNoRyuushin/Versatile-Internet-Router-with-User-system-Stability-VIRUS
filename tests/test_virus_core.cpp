#include "../src/ppx_config.hpp"
#include "../src/rule_engine.hpp"
#include "../src/singbox_bridge.hpp"
#include "../src/version.hpp"

#include <cassert>
#include <iostream>
#include <string>

static int g_pass = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { std::cerr << "[FAIL] " << (msg) << " (" << __FILE__ << ":" << __LINE__ << ")\n"; return 1; } \
    ++g_pass; \
} while (0)

int main() {
    using namespace virus;

    // 1. Default profile & PPX XML round-trip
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

    std::string xml = serialize_ppx_xml(prof);
    CHECK(xml.find("<ProxifierProfile") != std::string::npos, "XML root present");
    CHECK(xml.find("<Proxy id=\"100\" type=\"SOCKS5\">") != std::string::npos, "XML proxy serialized");
    CHECK(xml.find("<Chain id=\"200\" type=\"redundancy\">") != std::string::npos, "XML chain serialized");

    ProxifierProfile parsed;
    CHECK(parse_ppx_xml(xml, parsed), "PPX XML parse succeeded");
    CHECK(parsed.proxies.size() == 1, "Parsed 1 proxy");
    CHECK(parsed.proxies[0].username == "alice" && parsed.proxies[0].password == "s3cr3t", "Parsed proxy auth");
    CHECK(parsed.chains.size() == 1 && parsed.chains[0].type == ChainType::REDUNDANCY, "Parsed redundancy chain");
    CHECK(parsed.rules.size() == prof.rules.size(), "Parsed exact rule count");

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

    // 6. Sing-box v1.14.8 config generation (gVisor user-space TUN, zero custom WFP driver)
    std::string sb_json = generate_singbox_config_json(parsed);
    CHECK(sb_json.find("\"interface_name\": \"VIRUS-TUN\"") != std::string::npos, "Sing-box TUN interface name present");
    CHECK(sb_json.find("\"stack\": \"gvisor\"") != std::string::npos, "Sing-box uses user-space gVisor stack");
    CHECK(sb_json.find("\"VIRUS.exe\"") != std::string::npos, "Sing-box excludes VIRUS.exe from TUN loop");
    CHECK(sb_json.find("\"ip_is_private\": true") != std::string::npos, "Sing-box preserves private LAN routes");

    std::cout << "[PASS] All " << g_pass << " VIRUS C++23 core unit tests passed!\n";
    return 0;
}
