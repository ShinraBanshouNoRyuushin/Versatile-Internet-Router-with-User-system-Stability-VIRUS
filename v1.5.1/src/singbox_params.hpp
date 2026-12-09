#pragma once
#include <algorithm>
#include <cctype>
#include <map>
#include <string>
#include <vector>

namespace virus {

enum class SbCtrlType {
    TEXT = 0,
    INT = 1,
    BOOL = 2,
    COMBO = 3
};

struct SingboxParamMeta {
    const char* key;           // INI key under [Singbox]
    int tab;                   // 0=Log, 1=TUN Adapter, 2=DNS, 3=Route & Dial, 4=NTP & Certs, 5=Experimental
    const char* label;         // Human-readable GUI label
    const char* json_path;     // Exact sing-box JSON path
    SbCtrlType ctrl;           // Widget type
    const char* options;       // Pipe-separated dropdown options for COMBO (empty otherwise)
    const char* default_val;   // Safe default value
    const char* function_desc; // What this parameter is and its function
    const char* what_it_does;  // What it can do / behavioral impact
    const char* use_case;      // Practical use case
    const char* example;       // Concrete valid example
    const char* platform_note; // Platform compatibility & validation note
};

inline const char* singbox_tab_name(int tab) {
    switch (tab) {
        case 0: return "Log";
        case 1: return "TUN Adapter (All)";
        case 2: return "DNS Engine";
        case 3: return "Route & Dial";
        case 4: return "NTP & Certs";
        case 5: return "Experimental";
        case 6: return "JSON & Check";
        default: return "Other";
    }
}

inline const std::vector<SingboxParamMeta>& all_singbox_params() {
    static const std::vector<SingboxParamMeta> kParams = {
        // ==================== TAB 0: LOG ====================
        {
            "log.enabled", 0, "Enable Logging", "log.disabled (inverted)", SbCtrlType::BOOL, "", "true",
            "Enables sing-box engine logging (sets JSON log.disabled = false when checked, true when unchecked).",
            "When checked, sing-box writes diagnostic logs to Log Output File (if set) AND streams live into VIRUS Output.",
            "Keep ON (checked) to inspect routing, DNS, and TUN diagnostics; uncheck only to silence all sing-box logs.",
            "true (enabled -> JSON log.disabled=false) | false (silenced -> JSON log.disabled=true)",
            "All platforms (Windows/Linux/macOS)."
        },
        {
            "log.level", 0, "Log Level", "log.level", SbCtrlType::COMBO, "trace|debug|info|warn|error|fatal|panic", "warn",
            "Sets the minimum severity verbosity emitted by sing-box.",
            "Controls how much diagnostic detail appears in the VIRUS Output panel: trace/debug/info show every connection & rule match; warn/error show only anomalies.",
            "Switch to 'info' or 'debug' to inspect per-connection DNS, SNI sniffing, and rule-matching traces live.",
            "warn (normal) | info (live routing trace) | debug (deep packet/DNS diagnostics)",
            "All platforms."
        },
        {
            "log.output", 0, "Log Output File", "log.output", SbCtrlType::TEXT, "", "",
            "Optional file path where sing-box writes its own raw log output instead of stderr.",
            "Redirects sing-box logs directly to a dedicated file on disk. Leave blank to stream live into VIRUS's Output panel and virus_live.log.",
            "Set a path like 'singbox_raw.log' if you want a separate raw sing-box log file alongside VIRUS.",
            "singbox_raw.log (empty = stream to VIRUS Output)",
            "All platforms."
        },
        {
            "log.timestamp", 0, "Include Timestamps", "log.timestamp", SbCtrlType::BOOL, "", "true",
            "Prepends wall-clock timestamps to every sing-box log line.",
            "Makes it easy to correlate sing-box events with VIRUS connection timestamps and packet captures.",
            "Keep enabled for accurate troubleshooting timelines.",
            "true",
            "All platforms."
        },

        // ==================== TAB 1: TUN ADAPTER (ALL PARAMETERS) ====================
        {
            "tun.interface_name", 1, "Interface Name", "inbounds[tun].interface_name", SbCtrlType::TEXT, "", "VIRUS-TUN",
            "Names the virtual Wintun network adapter created in Windows Network Connections.",
            "Identifies VIRUS's L3 virtual interface in ncpa.cpl, PowerShell Get-NetAdapter, and VIRUS's Proxification Rules Action dropdown.",
            "Keep 'VIRUS-TUN' or rename to match an existing profile (e.g., 'DPI Circumvention').",
            "VIRUS-TUN",
            "All platforms (Windows Wintun)."
        },
        {
            "tun.address_ipv4", 1, "IPv4 Address CIDR", "inbounds[tun].address[0]", SbCtrlType::TEXT, "", "172.19.0.1/30",
            "Assigns the IPv4 address and subnet mask to the virtual TUN adapter.",
            "The first usable peer IP (172.19.0.2 for 172.19.0.1/30) automatically becomes the Windows TUN DNS endpoint intercepted by sing-box.",
            "Change only if 172.19.0.0/30 conflicts with a corporate VPN or local Docker subnet.",
            "172.19.0.1/30 (or 10.77.0.1/30)",
            "All platforms."
        },
        {
            "tun.address_ipv6", 1, "IPv6 Address CIDR", "inbounds[tun].address[1]", SbCtrlType::TEXT, "", "",
            "Optional IPv6 address and prefix length assigned to the virtual TUN adapter.",
            "Enables transparent interception of IPv6 traffic through VIRUS-TUN when your ISP provides native IPv6.",
            "Leave blank on IPv4-only networks; set 'fdfe:dcba:9876::1/126' to capture IPv6 traffic.",
            "fdfe:dcba:9876::1/126",
            "All platforms."
        },
        {
            "tun.mtu", 1, "Adapter MTU", "inbounds[tun].mtu", SbCtrlType::INT, "", "1420",
            "Sets the Maximum Transmission Unit (bytes) of the virtual TUN interface.",
            "Controls maximum IP packet size before fragmentation. Lower MTU avoids fragmentation over PPPoE/USB-tethering/mobile; higher MTU boosts local throughput.",
            "Use 1420 for Wi-Fi/tethering stability, 1280 for strict cellular/464XLAT, or 9000 for high-speed loopback/LAN.",
            "1420 (range 1280-9000)",
            "All platforms."
        },
        {
            "tun.stack", 1, "TUN Network Stack", "inbounds[tun].stack", SbCtrlType::COMBO, "gvisor|mixed|system", "gvisor",
            "Selects the TCP/UDP packet-processing stack used by the TUN inbound.",
            "'gvisor' runs full user-space TCP/UDP netstack (immune to Windows Firewall/WFP NAT-back SYN drops); 'mixed' uses Windows OS TCP + gVisor UDP; 'system' uses OS TCP/UDP.",
            "Keep 'gvisor' on Windows 11 to prevent TCP SYN drops at pre-match; use 'mixed' only if Windows Firewall explicitly allows sing-box.exe.",
            "mixed | system | gvisor",
            "All platforms."
        },
        {
            "tun.auto_route", 1, "Auto Route", "inbounds[tun].auto_route", SbCtrlType::BOOL, "", "true",
            "Automatically installs OS default routes pointing system traffic into VIRUS-TUN.",
            "Enables zero-manual-proxy transparent interception of all applications without changing Windows System Proxy settings.",
            "Keep ON for transparent Proxifier-style routing; turn OFF only if you manage Windows routes manually.",
            "true",
            "All platforms (Windows/Linux/macOS)."
        },
        {
            "tun.strict_route", 1, "Strict Route", "inbounds[tun].strict_route", SbCtrlType::BOOL, "", "false",
            "Enforces strict OS routing rules when auto_route is active.",
            "Prevents non-TUN bypass leaks and forces ICMP/DNS/unsupported subnets into TUN. May disrupt LAN/hotspot discovery on some Windows setups.",
            "Enable if you need maximum leak prevention; keep OFF for smoother local LAN, WSL, and Wi-Fi roaming.",
            "false (or true for strict leak-lock)",
            "All platforms."
        },
        {
            "tun.route_address", 1, "Include Route CIDRs", "inbounds[tun].route_address", SbCtrlType::TEXT, "", "",
            "Comma-separated IPv4/IPv6 CIDRs to route into TUN instead of the default 0.0.0.0/0.",
            "Restricts transparent interception strictly to specific destination subnets rather than capturing all internet traffic.",
            "Leave empty to intercept all internet traffic; specify CIDRs like '1.1.1.0/24, 185.178.208.0/24' for targeted routing.",
            "0.0.0.0/1, 128.0.0.0/1",
            "All platforms (requires auto_route=true)."
        },
        {
            "tun.route_exclude_address", 1, "Exclude Route CIDRs", "inbounds[tun].route_exclude_address", SbCtrlType::TEXT, "", "127.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16",
            "Comma-separated IP CIDRs bypassed from TUN routing at the OS routing-table level (auto-sanitized against TUN subnet overlap).",
            "Keeps loopback, LAN devices, routers, and link-local addresses direct without ever excluding VIRUS-TUN's own 172.19.0.1/30 subnet or DNS peer IP.",
            "Add corporate or game-server subnets here; VIRUS automatically strips any CIDR that overlaps tun.address_ipv4 so DNS never blackholes.",
            "127.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16",
            "All platforms (requires auto_route=true)."
        },
        {
            "tun.route_address_set", 1, "Route Address Rule-Sets", "inbounds[tun].route_address_set", SbCtrlType::TEXT, "", "",
            "Comma-separated rule-set tags whose IP CIDRs are added to TUN include routes.",
            "Dynamically populates OS routes from external sing-box rule-set definitions.",
            "Advanced Linux nftables/auto_redirect setups referencing defined route.rule_set tags.",
            "geoip-cloudflare",
            "Linux (requires nftables + auto_redirect)."
        },
        {
            "tun.route_exclude_address_set", 1, "Exclude Address Rule-Sets", "inbounds[tun].route_exclude_address_set", SbCtrlType::TEXT, "", "",
            "Comma-separated rule-set tags whose IP CIDRs are excluded from TUN routes.",
            "Bypass specific country/ASN IP ranges directly at firewall level.",
            "Advanced Linux nftables/auto_redirect setups.",
            "geoip-cn",
            "Linux (requires nftables + auto_redirect)."
        },
        {
            "tun.endpoint_independent_nat", 1, "Endpoint-Independent NAT", "inbounds[tun].endpoint_independent_nat", SbCtrlType::BOOL, "", "false",
            "Enables Full-Cone (Endpoint-Independent) NAT mapping for UDP connections in TUN.",
            "Allows inbound UDP packets from any remote peer to reach an established UDP socket (improves P2P, WebRTC, VoIP, and gaming NAT type).",
            "Turn ON for qBittorrent DHT/uTP, Discord voice, or P2P games; slightly increases UDP NAT memory usage.",
            "true (for P2P/gaming) | false (default)",
            "All platforms."
        },
        {
            "tun.udp_timeout", 1, "UDP NAT Timeout", "inbounds[tun].udp_timeout", SbCtrlType::TEXT, "", "5m",
            "Duration before idle UDP NAT mappings are expired and reclaimed.",
            "Controls how long inactive UDP sessions stay in memory. Uses Go duration syntax (e.g. 60s, 5m).",
            "Keep '5m' for general browsing/QUIC; lower to '1m' under heavy torrent UDP floods to save handles.",
            "5m (or 60s, 3m)",
            "All platforms."
        },
        {
            "tun.gso", 1, "Generic Seg. Offload (GSO)", "inbounds[tun].gso", SbCtrlType::BOOL, "", "false",
            "Enables Generic Segmentation Offload on the TUN device.",
            "Batches multiple TCP segments into larger frames between kernel and user space to boost throughput.",
            "Linux-only acceleration for high-bandwidth (>1 Gbps) links; ignored/omitted on Windows.",
            "false (Linux-only)",
            "Linux only (auto-omitted on Windows to prevent check failure)."
        },
        {
            "tun.multi_queue", 1, "Multi-Queue TUN", "inbounds[tun].multi_queue", SbCtrlType::BOOL, "", "false",
            "Enables multi-queue parallel packet queues on supported TUN drivers.",
            "Distributes packet I/O across multiple CPU cores under heavy load.",
            "High-throughput Linux servers; leave OFF on Windows Wintun.",
            "false",
            "Linux only."
        },
        {
            "tun.loopback_address", 1, "Loopback Addresses", "inbounds[tun].loopback_address", SbCtrlType::TEXT, "", "",
            "Comma-separated additional IP addresses treated as loopback by TUN.",
            "Prevents routing loops for custom virtual loopback IPs used by local services.",
            "Leave empty normally; add e.g. '10.7.0.1' if running a secondary local loopback daemon.",
            "10.7.0.1",
            "All platforms (sing-box 1.12+)."
        },
        {
            "tun.include_interface", 1, "Include Interfaces", "inbounds[tun].include_interface", SbCtrlType::TEXT, "", "",
            "Comma-separated interface names restricted to enter TUN routing.",
            "Limits auto_route interception only to traffic originating from listed interfaces. Conflicts with exclude_interface.",
            "Router/gateway setups forwarding a specific LAN NIC (e.g. 'lan0').",
            "lan0",
            "Linux only (requires auto_route)."
        },
        {
            "tun.exclude_interface", 1, "Exclude Interfaces", "inbounds[tun].exclude_interface", SbCtrlType::TEXT, "", "",
            "Comma-separated interface names excluded from TUN interception.",
            "Traffic from listed interfaces bypasses TUN. Conflicts with include_interface.",
            "Exclude bridge or virtual interfaces like 'br-lan' on Linux gateways.",
            "br-lan, pppoe-wan",
            "Linux only (requires auto_route)."
        },
        {
            "tun.include_uid", 1, "Include UIDs", "inbounds[tun].include_uid", SbCtrlType::TEXT, "", "",
            "Comma-separated numeric user IDs whose traffic is routed into TUN.",
            "Routes only processes owned by specific OS UIDs into TUN.",
            "Linux/Android per-user split tunneling.",
            "0, 1000",
            "Linux / Android only."
        },
        {
            "tun.include_uid_range", 1, "Include UID Ranges", "inbounds[tun].include_uid_range", SbCtrlType::TEXT, "", "",
            "Comma-separated 'start:end' UID ranges routed into TUN.",
            "Matches a range of user IDs for TUN capture.",
            "Linux/Android multi-user routing.",
            "1000:99999",
            "Linux / Android only."
        },
        {
            "tun.exclude_uid", 1, "Exclude UIDs", "inbounds[tun].exclude_uid", SbCtrlType::TEXT, "", "",
            "Comma-separated numeric user IDs excluded from TUN routing.",
            "Processes owned by these UIDs bypass TUN directly.",
            "Exclude system daemon UIDs on Linux/Android.",
            "1000",
            "Linux / Android only."
        },
        {
            "tun.exclude_uid_range", 1, "Exclude UID Ranges", "inbounds[tun].exclude_uid_range", SbCtrlType::TEXT, "", "",
            "Comma-separated 'start:end' UID ranges excluded from TUN.",
            "Excludes a block of UIDs from TUN capture.",
            "Linux/Android split tunneling.",
            "1000:99999",
            "Linux / Android only."
        },
        {
            "tun.include_android_user", 1, "Include Android Users", "inbounds[tun].include_android_user", SbCtrlType::TEXT, "", "",
            "Comma-separated Android user profile IDs routed into TUN.",
            "Restricts Android VPN capture to specific user profiles (e.g. main + work profile).",
            "Android graphical clients only.",
            "0, 10",
            "Android only."
        },
        {
            "tun.include_package", 1, "Include Packages", "inbounds[tun].include_package", SbCtrlType::TEXT, "", "",
            "Comma-separated Android package names routed into TUN.",
            "Per-app allow-list on Android.",
            "Android only (on Windows, use VIRUS Proxification Rules instead).",
            "com.android.chrome",
            "Android only."
        },
        {
            "tun.exclude_package", 1, "Exclude Packages", "inbounds[tun].exclude_package", SbCtrlType::TEXT, "", "",
            "Comma-separated Android package names excluded from TUN.",
            "Per-app bypass list on Android.",
            "Android only (on Windows, use VIRUS Proxification Rules instead).",
            "com.android.vending",
            "Android only."
        },
        {
            "tun.auto_redirect", 1, "Auto Redirect (nftables)", "inbounds[tun].auto_redirect", SbCtrlType::BOOL, "", "false",
            "Automatically configures Linux nftables/iptables to redirect TCP into TUN.",
            "Accelerates Linux TCP interception without full L3 TUN copy overhead.",
            "Linux gateways with auto_route enabled.",
            "false",
            "Linux only."
        },
        {
            "tun.iproute2_table_index", 1, "iproute2 Table Index", "inbounds[tun].iproute2_table_index", SbCtrlType::INT, "", "2022",
            "Routing table index created by Linux auto_route.",
            "Avoids collisions with existing iproute2 policy routing tables.",
            "Linux systems running multiple VPNs simultaneously.",
            "2022",
            "Linux only."
        },
        {
            "tun.iproute2_rule_index", 1, "iproute2 Rule Index", "inbounds[tun].iproute2_rule_index", SbCtrlType::INT, "", "9000",
            "Start priority index for Linux iproute2 policy rules.",
            "Controls ordering relative to other Linux ip rules.",
            "Linux advanced routing setups.",
            "9000",
            "Linux only."
        },
        {
            "tun.exclude_mptcp", 1, "Exclude MPTCP", "inbounds[tun].exclude_mptcp", SbCtrlType::BOOL, "", "false",
            "Excludes Multipath TCP (MPTCP) traffic from Linux auto_redirect.",
            "Prevents breaking MPTCP subflows on Linux.",
            "Linux kernels with MPTCP enabled.",
            "false",
            "Linux only (sing-box 1.13+)."
        },
        {
            "tun.http_proxy_enabled", 1, "Platform HTTP Proxy", "inbounds[tun].platform.http_proxy.enabled", SbCtrlType::BOOL, "", "false",
            "Configures OS platform HTTP proxy settings alongside the TUN adapter.",
            "Points system-proxy-aware apps to a local HTTP proxy while TUN handles everything else.",
            "Keep OFF in VIRUS (VIRUS operates cleanly without altering Windows System Proxy).",
            "false",
            "Windows / macOS / Android."
        },
        {
            "tun.http_proxy_server", 1, "Platform Proxy Server", "inbounds[tun].platform.http_proxy.server", SbCtrlType::TEXT, "", "127.0.0.1",
            "Hostname or IP of the platform HTTP proxy advertised when Platform HTTP Proxy is enabled.",
            "Used only when tun.http_proxy_enabled is true.",
            "Set to 127.0.0.1 to point to VIRUS's local mixed proxy.",
            "127.0.0.1",
            "Windows / macOS / Android."
        },
        {
            "tun.http_proxy_port", 1, "Platform Proxy Port", "inbounds[tun].platform.http_proxy.server_port", SbCtrlType::INT, "", "10808",
            "TCP port of the platform HTTP proxy when Platform HTTP Proxy is enabled.",
            "Matches VIRUS's local mixed HTTP/SOCKS5 port (default 10808).",
            "Use 10808 unless you changed local_proxy_port.",
            "10808",
            "Windows / macOS / Android."
        },
        {
            "tun.http_proxy_bypass_domain", 1, "Platform Proxy Bypass", "inbounds[tun].platform.http_proxy.bypass_domain", SbCtrlType::TEXT, "", "",
            "Comma-separated domains bypassed by the platform HTTP proxy.",
            "Prevents local/intranet domains from using the OS HTTP proxy.",
            "Used only when Platform HTTP Proxy is enabled.",
            "localhost, *.local",
            "Windows / macOS / Android."
        },
        {
            "tun.http_proxy_match_domain", 1, "Platform Proxy Match", "inbounds[tun].platform.http_proxy.match_domain", SbCtrlType::TEXT, "", "",
            "Comma-separated domains matched exclusively by the platform HTTP proxy.",
            "Limits OS HTTP proxy forwarding to listed domains.",
            "Used only when Platform HTTP Proxy is enabled.",
            "*.example.com",
            "macOS / Apple platforms."
        },
        {
            "tun.sniff", 1, "Protocol Sniffing (Rule)", "route.rules[0].action=sniff", SbCtrlType::BOOL, "", "true",
            "Inspects the first packet of every intercepted connection to detect TLS SNI, HTTP Host, QUIC, and DNS.",
            "Enables domain-based routing rules and DNS hijacking even when applications connect by raw IP.",
            "MUST stay ON so sing-box can identify DNS packets for hijack-dns and TLS SNI for host rules.",
            "true",
            "All platforms (emitted as modern sing-box 1.11+ sniff rule action)."
        },
        {
            "tun.sniff_protocols", 1, "Sniff Protocols (sniffer)", "route.rules[0].sniffer", SbCtrlType::TEXT, "", "",
            "Comma-separated list of protocol sniffers enabled on the route sniff action (empty = all sniffers enabled).",
            "Restricts protocol inspection to specific protocols (http, tls, quic, dns, bittorrent, dtls, ssh, rdp) to reduce CPU or skip unwanted sniffers.",
            "Leave empty to sniff all protocols, or set 'http, tls, quic, dns' for minimal-overhead web/DNS sniffing.",
            "http, tls, quic, dns",
            "All platforms (sing-box v1.14+ route sniff action)."
        },
        {
            "tun.sniff_timeout", 1, "Sniff Timeout", "route.rules[0].timeout", SbCtrlType::TEXT, "", "300ms",
            "Maximum time sing-box waits for initial bytes when sniffing protocol metadata.",
            "Prevents server-speaks-first protocols (like SSH/SMTP) from hanging during sniff.",
            "Keep '300ms' (sing-box default) for responsive TLS/HTTP detection.",
            "300ms",
            "All platforms."
        },

        // ==================== TAB 2: DNS ENGINE ====================
        {
            "dns.enabled", 2, "Enable Sing-box DNS", "dns", SbCtrlType::BOOL, "", "true",
            "Enables sing-box's built-in DNS engine for TUN DNS resolution.",
            "CRITICAL FOR WINDOWS TUN: When VIRUS-TUN is active, Windows sends DNS queries to 172.19.0.2:53. Enabling this prevents the DNS blackhole so all apps stay online!",
            "ALWAYS keep ON whenever VIRUS-TUN auto_route is enabled.",
            "true",
            "All platforms (Required for Windows TUN internet access)."
        },
        {
            "dns.hijack_dns", 2, "Hijack TUN DNS (Port 53)", "route.rules[dns].action=hijack-dns", SbCtrlType::BOOL, "", "true",
            "Intercepts all DNS protocol traffic entering VIRUS-TUN and answers it through sing-box's DNS engine.",
            "Captures Windows queries to 172.19.0.2:53 and ISP port-53 queries, preventing ISP DNS poisoning and DNS blackholing.",
            "ALWAYS keep ON with VIRUS-TUN so browsers, Taiga, Telegram, and qBittorrent resolve hostnames reliably.",
            "true",
            "All platforms."
        },
        {
            "dns.primary_type", 2, "Primary DNS Protocol", "dns.servers[0].type", SbCtrlType::COMBO, "https|tls|quic|udp|tcp|local", "https",
            "Selects the transport protocol for the primary sing-box DNS server.",
            "'https' (DoH) and 'tls' (DoT) encrypt DNS queries to defeat ISP DNS spoofing; 'udp'/'local' use plaintext DNS.",
            "Keep 'https' (Encrypted DNS-over-HTTPS) for DPI circumvention and privacy.",
            "https | tls | quic | udp | tcp | local",
            "All platforms (sing-box 1.12+ typed DNS server format)."
        },
        {
            "dns.primary_server", 2, "Primary DNS Server", "dns.servers[0].server", SbCtrlType::TEXT, "", "1.1.1.1",
            "IP address (or hostname) of the primary upstream DNS server.",
            "Using a direct IP like 1.1.1.1 avoids bootstrap DNS loops when TUN starts.",
            "Use '1.1.1.1' (Cloudflare), '8.8.8.8' (Google), or '9.9.9.9' (Quad9).",
            "1.1.1.1",
            "All platforms."
        },
        {
            "dns.primary_port", 2, "Primary DNS Port", "dns.servers[0].server_port", SbCtrlType::INT, "", "443",
            "Port number for the primary DNS server.",
            "Standard ports: 443 for HTTPS/DoH, 853 for TLS/QUIC, 53 for UDP/TCP.",
            "Set 443 for https, 853 for tls/quic, 53 for udp/tcp.",
            "443",
            "All platforms."
        },
        {
            "dns.primary_path", 2, "Primary DoH Path", "dns.servers[0].path", SbCtrlType::TEXT, "", "/dns-query",
            "HTTP URL path used when Primary DNS Protocol is 'https'.",
            "Appended to https://<server>:<port><path> for RFC 8484 DoH queries.",
            "Keep '/dns-query' for Cloudflare, Google, and Quad9.",
            "/dns-query",
            "All platforms (used when primary_type=https)."
        },
        {
            "dns.fallback_type", 2, "Fallback DNS Protocol", "dns.servers[1].type", SbCtrlType::COMBO, "udp|https|tls|tcp|local", "udp",
            "Transport protocol for the secondary fallback DNS server.",
            "Provides resilience if the primary DoH server is unreachable or blocked.",
            "Use 'udp' (8.8.8.8:53) or 'https' (8.8.8.8:443).",
            "udp | https | tls | tcp | local",
            "All platforms."
        },
        {
            "dns.fallback_server", 2, "Fallback DNS Server", "dns.servers[1].server", SbCtrlType::TEXT, "", "8.8.8.8",
            "IP address of the fallback DNS server.",
            "Used for fallback queries and local bootstrap if needed.",
            "Use '8.8.8.8' (Google) or your router IP.",
            "8.8.8.8",
            "All platforms."
        },
        {
            "dns.fallback_port", 2, "Fallback DNS Port", "dns.servers[1].server_port", SbCtrlType::INT, "", "53",
            "Port number for the fallback DNS server.",
            "53 for UDP/TCP, 443 for HTTPS, 853 for TLS.",
            "53 (for udp) or 443 (for https).",
            "53",
            "All platforms."
        },
        {
            "dns.strategy", 2, "DNS IP Strategy", "dns.strategy", SbCtrlType::COMBO, "prefer_ipv4|prefer_ipv6|ipv4_only|ipv6_only|", "prefer_ipv4",
            "Default IP-family preference when resolving domain names.",
            "'prefer_ipv4' or 'ipv4_only' prevents broken IPv6 blackholes on IPv4-only Windows networks.",
            "Keep 'prefer_ipv4' (or 'ipv4_only' if IPv6 is disabled on your ISP).",
            "prefer_ipv4 | ipv4_only | prefer_ipv6 | ipv6_only",
            "All platforms."
        },
        {
            "dns.disable_cache", 2, "Disable DNS Cache", "dns.disable_cache", SbCtrlType::BOOL, "", "false",
            "Disables sing-box's in-memory DNS response cache.",
            "Forces every DNS query to hit the upstream server. Conflicts with Optimistic Cache.",
            "Keep OFF for fast browsing; enable only when debugging live DNS record changes.",
            "false",
            "All platforms."
        },
        {
            "dns.disable_expire", 2, "Disable Cache Expire", "dns.disable_expire", SbCtrlType::BOOL, "", "false",
            "Prevents cached DNS records from expiring based on TTL.",
            "Serves cached IPs indefinitely until sing-box restarts. Conflicts with Optimistic Cache.",
            "Keep OFF so CDN IPs (Cloudflare, YouTube, Steam) stay fresh.",
            "false",
            "All platforms."
        },
        {
            "dns.cache_capacity", 2, "DNS Cache Capacity", "dns.cache_capacity", SbCtrlType::INT, "", "0",
            "Maximum LRU DNS cache entries (values < 1024 use sing-box default).",
            "Caps memory usage of the DNS cache on long-running sessions.",
            "Leave 0 (default) or set 4096 for heavy browsing/torrenting.",
            "0 (default) or 4096",
            "All platforms (sing-box 1.11+)."
        },
        {
            "dns.optimistic", 2, "Optimistic DNS Cache", "dns.optimistic", SbCtrlType::BOOL, "", "false",
            "Serves slightly expired DNS cache entries immediately while refreshing in the background.",
            "Eliminates DNS lookup latency spikes on frequently visited sites. Conflicts with disable_cache/disable_expire.",
            "Turn ON for snappier web browsing.",
            "true (with 3d timeout) | false",
            "All platforms (sing-box 1.14+)."
        },
        {
            "dns.optimistic_timeout", 2, "Optimistic Cache Window", "dns.optimistic.timeout", SbCtrlType::TEXT, "", "3d",
            "Maximum age an expired DNS record can be served optimistically.",
            "Used only when Optimistic DNS Cache is enabled.",
            "Keep '3d' (default).",
            "3d",
            "All platforms (sing-box 1.14+)."
        },
        {
            "dns.timeout", 2, "DNS Query Timeout", "dns.timeout", SbCtrlType::TEXT, "", "10s",
            "Maximum time sing-box waits for an upstream DNS reply.",
            "Prevents slow/blocked DNS servers from stalling apps indefinitely.",
            "Keep '10s' (or '5s' for faster failover).",
            "10s (or 5s)",
            "All platforms (sing-box 1.14+)."
        },
        {
            "dns.reverse_mapping", 2, "DNS Reverse Mapping", "dns.reverse_mapping", SbCtrlType::BOOL, "", "true",
            "Stores IP-to-domain reverse mappings after answering DNS queries.",
            "Allows VIRUS Connections table & logs to display real hostnames (e.g. nyaa.si) even for raw IP TCP sockets!",
            "Keep ON so Connections & Output logs show domain names cleanly.",
            "true",
            "All platforms."
        },
        {
            "dns.client_subnet", 2, "EDNS0 Client Subnet", "dns.client_subnet", SbCtrlType::TEXT, "", "",
            "Optional IP/CIDR sent in EDNS0-Client-Subnet OPT record with DNS queries.",
            "Helps geo-distributed CDNs return the nearest edge server.",
            "Leave empty for privacy; set a regional CIDR if CDN geo-routing is suboptimal.",
            "1.2.3.0/24",
            "All platforms (sing-box 1.9+)."
        },
        {
            "dns.fakeip_enabled", 2, "Enable FakeIP DNS", "dns.servers[fakeip]", SbCtrlType::BOOL, "", "false",
            "Adds a synthetic FakeIP DNS server returning RFC 2544 placeholder IPs.",
            "Avoids real DNS round-trips before proxy connect; requires apps to accept synthetic IPs.",
            "Keep OFF for normal Proxifier/GreenDPI compatibility (some torrent/LAN apps dislike FakeIP).",
            "false",
            "All platforms."
        },
        {
            "dns.fakeip_inet4_range", 2, "FakeIP IPv4 Range", "dns.servers[fakeip].inet4_range", SbCtrlType::TEXT, "", "198.18.0.0/15",
            "IPv4 CIDR pool used when FakeIP DNS is enabled.",
            "Synthetic IPs allocated from this range map 1:1 back to domain names inside sing-box.",
            "Keep '198.18.0.0/15' (standard benchmark subnet).",
            "198.18.0.0/15",
            "All platforms."
        },
        {
            "dns.fakeip_inet6_range", 2, "FakeIP IPv6 Range", "dns.servers[fakeip].inet6_range", SbCtrlType::TEXT, "", "fc00::/18",
            "IPv6 CIDR pool used when FakeIP DNS is enabled.",
            "Synthetic IPv6 addresses allocated for AAAA FakeIP queries.",
            "Keep 'fc00::/18'.",
            "fc00::/18",
            "All platforms."
        },

        // ==================== TAB 3: ROUTE & DIAL ====================
        {
            "route.auto_detect_interface", 3, "Auto Detect Interface", "route.auto_detect_interface", SbCtrlType::BOOL, "", "true",
            "Automatically detects the default physical uplink NIC to prevent TUN routing loops.",
            "Binds outbound connections to the active physical NIC unless overridden by outbound.bind_interface or inet4_bind_address (like VIRUS's 127.0.0.1 pin for GreenDPI).",
            "Keep ON on Windows so switching between Wi-Fi and USB Tethering works automatically.",
            "true",
            "Windows / Linux / macOS."
        },
        {
            "route.default_interface", 3, "Default Interface Override", "route.default_interface", SbCtrlType::TEXT, "", "",
            "Explicitly forces all non-bound outbounds to use a named network interface.",
            "Overrides auto_detect_interface. Leave blank unless you want to lock all egress to one specific adapter name.",
            "Leave empty (VIRUS already pins adapter rules & loopback cleanly).",
            "Wi-Fi Adapter (empty = auto)",
            "Windows / Linux / macOS."
        },
        {
            "route.find_process", 3, "Find Process (App Match)", "route.find_process", SbCtrlType::BOOL, "", "true",
            "Resolves the owning Windows executable name & path for every intercepted TCP/UDP socket.",
            "Powers Proxifier-style per-application routing (e.g. taiga.exe, brave.exe, telegram.exe) and displays real app names in VIRUS Connections.",
            "ALWAYS keep ON for per-application routing!",
            "true",
            "Windows / Linux / macOS / Android."
        },
        {
            "route.find_neighbor", 3, "Find Neighbor (ARP/MAC)", "route.find_neighbor", SbCtrlType::BOOL, "", "false",
            "Resolves source MAC address and neighbor hostname from OS ARP/NDP tables.",
            "Allows matching LAN client devices by MAC address or hostname in gateway mode.",
            "Keep OFF on single-PC desktop setups; enable on LAN routers.",
            "false",
            "All platforms (sing-box 1.14+)."
        },
        {
            "route.default_mark", 3, "Default Routing Mark", "route.default_mark", SbCtrlType::INT, "", "0",
            "Default Linux netfilter fwmark applied to outbound sockets.",
            "Prevents routing loops with Linux policy routing/iptables.",
            "Linux only (0 = disabled).",
            "0 (or 255 on Linux)",
            "Linux only."
        },
        {
            "route.override_android_vpn", 3, "Override Android VPN", "route.override_android_vpn", SbCtrlType::BOOL, "", "false",
            "Allows Android VPN interface to be used as upstream when auto_detect_interface is ON.",
            "Android-specific VPN chaining option.",
            "Android only; keep OFF on Windows.",
            "false",
            "Android only."
        },
        {
            "route.default_domain_resolver", 3, "Default Domain Resolver", "route.default_domain_resolver", SbCtrlType::TEXT, "", "dns-primary",
            "DNS server tag used by outbounds/direct connections to resolve hostnames.",
            "Required by sing-box 1.14+ whenever outbounds dial domain names without per-outbound resolvers.",
            "Keep 'dns-primary' (matches VIRUS's generated primary DNS server tag).",
            "dns-primary",
            "All platforms (sing-box 1.12+)."
        },
        {
            "route.final_override", 3, "Final Outbound Override", "route.final", SbCtrlType::COMBO, "|direct|virus-dpi", "",
            "Optional override for the fallback outbound tag when no .ppx rule matches.",
            "Leave empty to let your active .ppx Default rule decide; set 'virus-dpi' to force all unmatched traffic through GreenDPI, or 'direct' for direct uplink.",
            "Leave empty for standard .ppx control.",
            "(empty = .ppx Default) | direct | virus-dpi",
            "All platforms."
        },
        {
            "dial.connect_timeout", 3, "Dial Connect Timeout", "outbounds[].connect_timeout", SbCtrlType::TEXT, "", "10s",
            "Maximum duration to wait when establishing an outbound TCP connection.",
            "Prevents hung sockets from lingering when a remote server or proxy is unreachable.",
            "Keep '10s' (or '5s' for fast failover).",
            "10s (or 5s)",
            "All platforms."
        },
        {
            "dial.tcp_fast_open", 3, "TCP Fast Open (TFO)", "outbounds[].tcp_fast_open", SbCtrlType::BOOL, "", "false",
            "Enables RFC 7413 TCP Fast Open on outbound sockets.",
            "Can save 1 RTT on repeat TLS handshakes, though some ISPs/firewalls drop TFO SYN payloads.",
            "Keep OFF unless you know your ISP/proxy supports TFO cleanly.",
            "false",
            "All platforms."
        },
        {
            "dial.tcp_multi_path", 3, "TCP Multi-Path (MPTCP)", "outbounds[].tcp_multi_path", SbCtrlType::BOOL, "", "false",
            "Enables Multipath TCP on supported outbound sockets.",
            "Allows a single TCP flow to utilize multiple network paths simultaneously.",
            "Keep OFF on standard Windows setups.",
            "false",
            "Linux / macOS / Go 1.21+."
        },
        {
            "dial.disable_tcp_keep_alive", 3, "Disable TCP Keep-Alive", "outbounds[].disable_tcp_keep_alive", SbCtrlType::BOOL, "", "false",
            "Disables OS TCP keep-alive probes on outbound connections.",
            "Saves minor background battery/packets on mobile, but dead NAT connections take longer to detect.",
            "Keep OFF on desktop Windows.",
            "false",
            "All platforms (sing-box 1.13+)."
        },
        {
            "dial.tcp_keep_alive", 3, "TCP Keep-Alive Idle", "outbounds[].tcp_keep_alive", SbCtrlType::TEXT, "", "5m",
            "Initial idle time before sending the first TCP keep-alive probe.",
            "Keeps long-lived connections (Telegram, IRC, SSH, Taiga) alive across stateful ISP NATs.",
            "Keep '5m' (sing-box default) or lower to '60s' behind aggressive NATs.",
            "5m",
            "All platforms (sing-box 1.13+)."
        },
        {
            "dial.tcp_keep_alive_interval", 3, "TCP Keep-Alive Interval", "outbounds[].tcp_keep_alive_interval", SbCtrlType::TEXT, "", "75s",
            "Time between subsequent TCP keep-alive probes after idle period.",
            "Controls how quickly broken outbound sockets are detected and closed.",
            "Keep '75s' (default).",
            "75s",
            "All platforms (sing-box 1.13+)."
        },
        {
            "dial.udp_fragment", 3, "Allow UDP Fragmentation", "outbounds[].udp_fragment", SbCtrlType::BOOL, "", "false",
            "Allows IP fragmentation on large outbound UDP datagrams.",
            "Helpful if QUIC/WireGuard packets exceed path MTU on restrictive ISPs.",
            "Keep OFF unless large UDP/QUIC packets are being dropped.",
            "false",
            "All platforms."
        },
        {
            "dial.reuse_addr", 3, "Reuse Socket Address", "outbounds[].reuse_addr", SbCtrlType::BOOL, "", "false",
            "Sets SO_REUSEADDR on outbound dial sockets.",
            "Allows faster port reuse when binding explicit local addresses.",
            "Keep OFF normally.",
            "false",
            "All platforms."
        },
        {
            "dial.routing_mark", 3, "Outbound Routing Mark", "outbounds[].routing_mark", SbCtrlType::INT, "", "0",
            "Per-outbound Linux netfilter routing mark.",
            "Linux-only fwmark for custom policy routing.",
            "Leave 0 on Windows.",
            "0",
            "Linux only."
        },

        // ==================== TAB 4: NTP & CERTS ====================
        {
            "ntp.enabled", 4, "Enable Built-in NTP", "ntp.enabled", SbCtrlType::BOOL, "", "false",
            "Enables sing-box's internal Network Time Protocol clock synchronization.",
            "Ensures accurate TLS/TOTP timestamps inside sing-box even if the host PC clock drifts.",
            "Turn ON if your Windows clock drifts and causes TLS certificate time errors.",
            "true | false",
            "All platforms."
        },
        {
            "ntp.server", 4, "NTP Server", "ntp.server", SbCtrlType::TEXT, "", "time.apple.com",
            "Hostname or IP of the upstream NTP time server.",
            "Used by sing-box to synchronize its internal clock when NTP is enabled.",
            "Use 'time.apple.com', 'time.google.com', or 'pool.ntp.org'.",
            "time.apple.com",
            "All platforms."
        },
        {
            "ntp.server_port", 4, "NTP Server Port", "ntp.server_port", SbCtrlType::INT, "", "123",
            "UDP port of the NTP server.",
            "Standard NTP uses UDP port 123.",
            "Keep 123.",
            "123",
            "All platforms."
        },
        {
            "ntp.interval", 4, "NTP Sync Interval", "ntp.interval", SbCtrlType::TEXT, "", "30m",
            "How often sing-box re-syncs its internal clock with the NTP server.",
            "Uses Go duration format (e.g. 30m, 1h).",
            "Keep '30m'.",
            "30m",
            "All platforms."
        },
        {
            "ntp.write_to_system", 4, "Write NTP to OS Clock", "ntp.write_to_system", SbCtrlType::BOOL, "", "false",
            "Writes synchronized NTP time back to the operating system clock.",
            "Requires administrator privileges; adjusts Windows system clock automatically.",
            "Keep OFF unless Windows Time service (w32time) is disabled.",
            "false",
            "All platforms (requires Admin)."
        },
        {
            "cert.store", 4, "Root CA Certificate Store", "certificate.store", SbCtrlType::COMBO, "system|mozilla|chrome", "system",
            "Selects which Root CA certificate bundle sing-box trusts for TLS/DoH connections.",
            "'system' uses Windows Certificate Store; 'mozilla' or 'chrome' uses embedded CA bundles.",
            "Keep 'system' on Windows (or switch to 'mozilla' if Windows root CAs are outdated).",
            "system | mozilla | chrome",
            "All platforms (sing-box 1.12+)."
        },
        {
            "cert.certificate_path", 4, "Extra CA Cert File Paths", "certificate.certificate_path", SbCtrlType::TEXT, "", "",
            "Comma-separated PEM file paths of additional trusted CA certificates.",
            "Allows trusting custom corporate/self-signed proxy TLS certificates.",
            "Leave empty unless using a private TLS proxy with a custom CA.",
            "C:\\certs\\my_ca.pem",
            "All platforms."
        },
        {
            "cert.certificate_directory_path", 4, "Extra CA Cert Directories", "certificate.certificate_directory_path", SbCtrlType::TEXT, "", "",
            "Comma-separated directories containing additional trusted PEM certificates.",
            "Loads all .pem/.crt files from listed folders into sing-box's TLS trust store.",
            "Leave empty for standard public internet browsing.",
            "C:\\certs\\ca_dir",
            "All platforms."
        },

        // ==================== TAB 5: EXPERIMENTAL ====================
        {
            "cache.enabled", 5, "Enable Cache File (bbolt)", "experimental.cache_file.enabled", SbCtrlType::BOOL, "", "false",
            "Enables sing-box's persistent on-disk cache database (cache.db).",
            "Persists selected proxy modes, FakeIP mappings, and DNS cache across restarts.",
            "Turn ON if you use FakeIP or want persistent Clash mode selection.",
            "false | true",
            "All platforms."
        },
        {
            "cache.path", 5, "Cache File Path", "experimental.cache_file.path", SbCtrlType::TEXT, "", "cache.db",
            "File path for sing-box's persistent cache database.",
            "Stored relative to VIRUS.exe folder unless an absolute path is given.",
            "Keep 'cache.db'.",
            "cache.db",
            "All platforms."
        },
        {
            "cache.cache_id", 5, "Cache Identifier", "experimental.cache_file.cache_id", SbCtrlType::TEXT, "", "",
            "Optional namespace key inside cache.db.",
            "Separates cached state between multiple profiles sharing one cache.db.",
            "Leave empty for default single-profile cache.",
            "eternal-dragon",
            "All platforms."
        },
        {
            "cache.store_fakeip", 5, "Store FakeIP in Cache", "experimental.cache_file.store_fakeip", SbCtrlType::BOOL, "", "false",
            "Persists FakeIP-to-domain mappings inside cache.db.",
            "Prevents broken connections for cached browser IPs after a restart when FakeIP is ON.",
            "Enable only if FakeIP DNS is enabled.",
            "false",
            "All platforms."
        },
        {
            "cache.store_rdrc", 5, "Store Rejected DNS Cache", "experimental.cache_file.store_rdrc", SbCtrlType::BOOL, "", "false",
            "Persists rejected DNS response cache in cache.db.",
            "Speeds up repeated lookups of blocked/ad domains.",
            "Optional; requires Cache File enabled.",
            "false",
            "All platforms."
        },
        {
            "cache.rdrc_timeout", 5, "RDRC Cache Timeout", "experimental.cache_file.rdrc_timeout", SbCtrlType::TEXT, "", "7d",
            "Expiration window for stored rejected DNS responses.",
            "Uses Go duration syntax (e.g. 24h, 7d).",
            "Keep '7d'.",
            "7d",
            "All platforms."
        },
        {
            "clash.external_controller", 5, "Clash API Controller", "experimental.clash_api.external_controller", SbCtrlType::TEXT, "", "127.0.0.1:19090",
            "HTTP REST controller address exposed by sing-box for live connection telemetry.",
            "VIRUS polls this endpoint every second to populate the Connections table, Traffic Graph, and Statistics tab!",
            "Keep '127.0.0.1:19090' (do not leave empty or VIRUS live TUN telemetry stops).",
            "127.0.0.1:19090",
            "All platforms."
        },
        {
            "clash.external_ui", 5, "Clash External Web UI Dir", "experimental.clash_api.external_ui", SbCtrlType::TEXT, "", "",
            "Optional folder path hosting a static Clash web dashboard (e.g. MetacubeXD / Yacd).",
            "Serves a browser-accessible dashboard at http://127.0.0.1:19090/ui/.",
            "Leave empty unless you want an optional browser dashboard alongside VIRUS GUI.",
            "ui",
            "All platforms."
        },
        {
            "clash.external_ui_download_url", 5, "External UI Download URL", "experimental.clash_api.external_ui_download_url", SbCtrlType::TEXT, "", "",
            "Optional ZIP URL for sing-box to auto-download an External UI if the folder is missing.",
            "Auto-fetches a static web dashboard archive on startup.",
            "Leave empty for offline/self-contained operation.",
            "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
            "All platforms."
        },
        {
            "clash.secret", 5, "Clash API Bearer Secret", "experimental.clash_api.secret", SbCtrlType::TEXT, "", "",
            "Optional Bearer token required to authenticate Clash API requests.",
            "Secures the Clash API if you bind external_controller to a LAN IP instead of 127.0.0.1.",
            "Keep empty when bound strictly to 127.0.0.1.",
            "my-local-secret",
            "All platforms."
        },
        {
            "clash.default_mode", 5, "Clash Default Mode", "experimental.clash_api.default_mode", SbCtrlType::COMBO, "rule|global|direct", "rule",
            "Initial routing mode reported by Clash API.",
            "'rule' evaluates all Proxification Rules; 'direct'/'global' are standard Clash modes.",
            "Keep 'rule' for Proxifier-style rule evaluation.",
            "rule | global | direct",
            "All platforms."
        },
        {
            "clash.allow_origin", 5, "CORS Allowed Origins", "experimental.clash_api.access_control_allow_origin", SbCtrlType::TEXT, "", "",
            "Comma-separated CORS origins allowed to access the Clash API.",
            "Permits browser dashboards on other ports to query Clash API.",
            "Leave empty unless using a remote web UI.",
            "*",
            "All platforms."
        },
        {
            "clash.allow_private_network", 5, "CORS Private Network", "experimental.clash_api.access_control_allow_private_network", SbCtrlType::BOOL, "", "false",
            "Sets Access-Control-Allow-Private-Network header on Clash API responses.",
            "Required by Chromium browsers when a public HTTPS dashboard connects to 127.0.0.1.",
            "Keep OFF unless using a hosted web UI.",
            "false",
            "All platforms."
        },
        {
            "v2ray.listen", 5, "V2Ray gRPC API Listen", "experimental.v2ray_api.listen", SbCtrlType::TEXT, "", "",
            "Optional gRPC address for V2Ray-compatible stats API.",
            "Exposes V2Ray gRPC traffic counters when compiled with with_v2ray_api.",
            "Leave empty unless integrating external V2Ray stats tools.",
            "127.0.0.1:10085",
            "Requires sing-box built with v2ray_api tag."
        },
        {
            "v2ray.stats_enabled", 5, "V2Ray Stats Enabled", "experimental.v2ray_api.stats.enabled", SbCtrlType::BOOL, "", "false",
            "Enables per-inbound/outbound byte counters in V2Ray gRPC API.",
            "Used only when v2ray.listen is set.",
            "Keep OFF normally (VIRUS already tracks live stats natively).",
            "false",
            "Requires sing-box built with v2ray_api tag."
        },
        {
            "debug.listen", 5, "Go pprof Debug Listen", "experimental.debug.listen", SbCtrlType::TEXT, "", "",
            "Optional HTTP address for Go pprof CPU/heap/goroutine profiler.",
            "Allows profiling sing-box memory and goroutines via http://127.0.0.1:6060/debug/pprof/.",
            "Leave empty for normal operation; set '127.0.0.1:6060' for deep memory profiling.",
            "127.0.0.1:6060",
            "All platforms."
        },
        {
            "debug.gc_percent", 5, "Go GC Target Percent", "experimental.debug.gc_percent", SbCtrlType::INT, "", "0",
            "Overrides Go runtime GOGC garbage-collection aggressiveness (0 = default 100).",
            "Lower values (e.g. 50) reduce RAM footprint at slight CPU cost; higher values reduce GC pauses.",
            "Leave 0 (default) or set 50 on low-RAM systems.",
            "0 (default) | 50 (low RAM)",
            "All platforms."
        },
        {
            "debug.max_stack", 5, "Go Max Stack Bytes", "experimental.debug.max_stack", SbCtrlType::INT, "", "0",
            "Overrides Go runtime maximum goroutine stack size in bytes (0 = default).",
            "Advanced Go runtime safety limit.",
            "Leave 0 (default).",
            "0",
            "All platforms."
        },
        {
            "debug.max_threads", 5, "Go Max OS Threads", "experimental.debug.max_threads", SbCtrlType::INT, "", "0",
            "Overrides Go runtime maximum OS thread count (0 = default 10000).",
            "Advanced Go runtime resource cap.",
            "Leave 0 (default).",
            "0",
            "All platforms."
        },
        {
            "debug.panic_on_fault", 5, "Debug Panic On Fault", "experimental.debug.panic_on_fault", SbCtrlType::BOOL, "", "false",
            "Converts unexpected memory faults into Go panics with stack traces.",
            "Developer diagnostics only.",
            "Keep OFF.",
            "false",
            "All platforms."
        }
    };
    return kParams;
}

inline const SingboxParamMeta* find_singbox_param(const std::string& key) {
    for (const auto& m : all_singbox_params()) {
        if (key == m.key) return &m;
    }
    return nullptr;
}

inline std::string sb_param_get(const std::map<std::string, std::string>& overrides, const std::string& key) {
    auto it = overrides.find(key);
    if (it != overrides.end()) return it->second;
    if (const auto* m = find_singbox_param(key)) return m->default_val;
    return {};
}

inline bool sb_param_bool(const std::map<std::string, std::string>& overrides, const std::string& key) {
    std::string v = sb_param_get(overrides, key);
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return (v == "1" || v == "true" || v == "yes" || v == "on");
}

inline int sb_param_int(const std::map<std::string, std::string>& overrides, const std::string& key, int fallback = 0) {
    std::string v = sb_param_get(overrides, key);
    try { return v.empty() ? fallback : std::stoi(v); } catch (...) { return fallback; }
}

inline std::string format_param_help_text(const SingboxParamMeta& m) {
    std::string out;
    out += "Parameter: " + std::string(m.label) + "\r\n";
    out += "Config Key / JSON Path: " + std::string(m.json_path) + "\r\n";
    out += "Default: " + (std::string(m.default_val).empty() ? std::string("(empty)") : std::string(m.default_val)) + "\r\n\r\n";
    out += "Function:\r\n  " + std::string(m.function_desc) + "\r\n\r\n";
    out += "What It Can Do:\r\n  " + std::string(m.what_it_does) + "\r\n\r\n";
    out += "Use Case:\r\n  " + std::string(m.use_case) + "\r\n\r\n";
    out += "Example:\r\n  " + std::string(m.example) + "\r\n\r\n";
    out += "Platform & Notes:\r\n  " + std::string(m.platform_note);
    return out;
}

} // namespace virus
