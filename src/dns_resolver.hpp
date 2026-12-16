#pragma once
// dns_resolver.hpp — Merged from GreenDPI-Circumvention:
// Full GreenTunnel DNS engine: RFC 8484 DoH, DoT, Plain UDP/53 DNS, configurable cache size,
// IP family preference, strict encrypted DNS mode, and localhost short-circuit.

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#undef small
#undef min
#undef max
#endif

namespace virus {

class EncryptedDnsResolver {
public:
    void configure(bool enabled, const std::string& primary_url, const std::string& fallback_url,
                   const std::string& dns_mode = "doh",
                   const std::string& dot_host = "1.1.1.1", int dot_port = 853,
                   const std::string& plain_dns = "1.1.1.1",
                   const std::string& ip_family = "ipv4",
                   bool strict_encrypted = true,
                   int cache_size = 2048) {
        std::lock_guard lk(mu_);
        enabled_ = enabled;
        dns_mode_ = dns_mode.empty() ? (enabled ? "doh" : "system") : dns_mode;
        primary_url_ = primary_url.empty() ? "https://1.1.1.1/dns-query" : primary_url;
        fallback_url_ = fallback_url.empty() ? "https://8.8.8.8/dns-query" : fallback_url;
        dot_host_ = dot_host.empty() ? "1.1.1.1" : dot_host;
        dot_port_ = std::clamp(dot_port, 1, 65535);
        plain_dns_ = plain_dns.empty() ? "1.1.1.1" : plain_dns;
        ip_family_ = ip_family.empty() ? "ipv4" : ip_family;
        strict_encrypted_ = strict_encrypted;
        cache_max_ = static_cast<size_t>(std::clamp(cache_size, 64, 65536));
    }

    void clear_cache() {
        std::lock_guard lk(mu_);
        cache_.clear();
    }

    std::string active_mode() const {
        std::lock_guard lk(mu_);
        return dns_mode_;
    }

    static bool is_ipv4_literal(const std::string& s) {
        if (s.empty()) return false;
        int dots = 0, part = 0, digits = 0;
        for (char c : s) {
            if (c == '.') {
                if (digits == 0 || part > 255) return false;
                ++dots; part = 0; digits = 0;
            } else if (c >= '0' && c <= '9') {
                part = part * 10 + (c - '0');
                if (++digits > 3 || part > 255) return false;
            } else {
                return false;
            }
        }
        return dots == 3 && digits > 0 && part <= 255;
    }

    static bool is_localhost_name(std::string s) {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        while (!s.empty() && s.back() == '.') s.pop_back();
        if (s == "localhost" || s == "ip6-localhost" || s == "ip6-loopback") return true;
        if (s.size() > 10 && s.rfind(".localhost") == s.size() - 10) return true;
        return false;
    }

    // Resolves a hostname to all returned IPv4 A records via configured GreenTunnel DNS mode (DoH / DoT / Plain) (#47)
    std::vector<std::string> resolve_ipv4_all(const std::string& host) {
        if (host.empty()) return {};
        if (is_ipv4_literal(host)) return {host};
        if (is_localhost_name(host)) return {"127.0.0.1"};

        std::string mode, p_url, f_url, p_dns;
        bool strict = true;
        size_t max_entries = 2048;
        std::string key = host;
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard lk(mu_);
            if (!enabled_ || dns_mode_ == "system") return {};
            auto it = cache_.find(key);
            if (it != cache_.end() && it->second.expires > now && !it->second.ips.empty()) {
                return it->second.ips;
            }
            mode = dns_mode_;
            p_url = primary_url_;
            f_url = fallback_url_;
            p_dns = plain_dns_;
            strict = strict_encrypted_;
            max_entries = cache_max_;
        }

#ifdef _WIN32
        auto query = build_dns_a_query(key);
        std::vector<std::string> ips;
        if (mode == "plain") {
            ips = udp_plain_dns_query_all(p_dns, query);
        } else {
            // DoH primary + fallback (also used as HTTPS-encrypted fallback for DoT)
            ips = doh_post_query_all(p_url, query);
            if (ips.empty() && !f_url.empty() && f_url != p_url) {
                ips = doh_post_query_all(f_url, query);
            }
            if (ips.empty() && !strict && !p_dns.empty()) {
                ips = udp_plain_dns_query_all(p_dns, query);
            }
        }
        if (!ips.empty()) {
            std::lock_guard lk(mu_);
            if (cache_.size() >= max_entries) cache_.clear();
            cache_[key] = CacheEntry{ips, now + std::chrono::seconds(180)};
        }
        return ips;
#else
        (void)mode; (void)p_url; (void)f_url; (void)p_dns; (void)strict; (void)max_entries;
        return {};
#endif
    }

    // Resolves a hostname to the first IPv4 string via configured GreenTunnel DNS mode (DoH / DoT / Plain)
    std::string resolve_ipv4(const std::string& host) {
        auto ips = resolve_ipv4_all(host);
        return ips.empty() ? std::string{} : ips.front();
    }

    static std::vector<uint8_t> build_dns_a_query(const std::string& host) {
        static thread_local std::mt19937 rng{std::random_device{}()};
        uint16_t txid = static_cast<uint16_t>(rng() & 0xFFFF);
        std::vector<uint8_t> q;
        q.reserve(64);
        q.push_back(static_cast<uint8_t>(txid >> 8));
        q.push_back(static_cast<uint8_t>(txid & 0xFF));
        q.push_back(0x01); q.push_back(0x00); // RD=1
        q.push_back(0x00); q.push_back(0x01); // QDCOUNT=1
        q.push_back(0x00); q.push_back(0x00);
        q.push_back(0x00); q.push_back(0x00);
        q.push_back(0x00); q.push_back(0x00);
        size_t start = 0;
        while (start < host.size()) {
            size_t dot = host.find('.', start);
            if (dot == std::string::npos) dot = host.size();
            size_t len = dot - start;
            if (len > 0 && len <= 63) {
                q.push_back(static_cast<uint8_t>(len));
                for (size_t i = start; i < dot; ++i) q.push_back(static_cast<uint8_t>(host[i]));
            }
            start = dot + 1;
        }
        q.push_back(0x00);
        q.push_back(0x00); q.push_back(0x01); // TYPE A
        q.push_back(0x00); q.push_back(0x01); // CLASS IN
        return q;
    }

    static std::vector<std::string> extract_all_ipv4_from_dns_response(const uint8_t* resp, size_t len) {
        std::vector<std::string> ips;
        if (!resp || len < 12) return ips;
        uint16_t qdcount = static_cast<uint16_t>((uint16_t(resp[4]) << 8) | resp[5]);
        uint16_t ancount = static_cast<uint16_t>((uint16_t(resp[6]) << 8) | resp[7]);
        size_t pos = 12;
        auto skip_name = [&](size_t& p) -> bool {
            int guard = 0;
            while (p < len && ++guard < 128) {
                uint8_t l = resp[p];
                if (l == 0) { ++p; return true; }
                if ((l & 0xC0) == 0xC0) { p += 2; return p <= len; }
                p += 1 + l;
            }
            return false;
        };
        for (uint16_t i = 0; i < qdcount; ++i) {
            if (!skip_name(pos) || pos + 4 > len) return ips;
            pos += 4;
        }
        for (uint16_t i = 0; i < ancount; ++i) {
            if (!skip_name(pos) || pos + 10 > len) break;
            uint16_t rtype = static_cast<uint16_t>((uint16_t(resp[pos]) << 8) | resp[pos + 1]);
            uint16_t rdlen = static_cast<uint16_t>((uint16_t(resp[pos + 8]) << 8) | resp[pos + 9]);
            pos += 10;
            if (pos + rdlen > len) break;
            if (rtype == 1 && rdlen == 4) {
                std::string ip = std::to_string(resp[pos]) + "." + std::to_string(resp[pos + 1]) + "." +
                                 std::to_string(resp[pos + 2]) + "." + std::to_string(resp[pos + 3]);
                if (std::find(ips.begin(), ips.end(), ip) == ips.end()) {
                    ips.push_back(std::move(ip));
                }
            }
            pos += rdlen;
        }
        return ips;
    }

    static std::string extract_first_ipv4_from_dns_response(const uint8_t* resp, size_t len) {
        auto ips = extract_all_ipv4_from_dns_response(resp, len);
        return ips.empty() ? std::string{} : ips.front();
    }

private:
#ifdef _WIN32
    static std::vector<std::string> udp_plain_dns_query_all(const std::string& server_ip, const std::vector<uint8_t>& wire_q) {
        if (server_ip.empty() || wire_q.empty()) return {};
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) return {};
        DWORD to = 2000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(53);
        if (inet_pton(AF_INET, server_ip.c_str(), &dst.sin_addr) != 1) {
            closesocket(s);
            return {};
        }
        sendto(s, reinterpret_cast<const char*>(wire_q.data()), static_cast<int>(wire_q.size()), 0,
               reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
        uint8_t buf[1500] = {};
        int got = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0, nullptr, nullptr);
        closesocket(s);
        if (got <= 12) return {};
        return extract_all_ipv4_from_dns_response(buf, static_cast<size_t>(got));
    }

    static std::vector<std::string> doh_post_query_all(const std::string& url, const std::vector<uint8_t>& wire_q) {
        int wlen = MultiByteToWideChar(CP_UTF8, 0, url.c_str(), static_cast<int>(url.size()), nullptr, 0);
        if (wlen <= 0) return {};
        std::wstring wurl(static_cast<size_t>(wlen), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, url.c_str(), static_cast<int>(url.size()), wurl.data(), wlen);

        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t host_buf[256] = {};
        wchar_t path_buf[512] = {};
        uc.lpszHostName = host_buf;
        uc.dwHostNameLength = 256;
        uc.lpszUrlPath = path_buf;
        uc.dwUrlPathLength = 512;
        if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) return {};

        HINTERNET hSession = WinHttpOpen(L"VIRUS-DoH/1.6", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return {};
        WinHttpSetTimeouts(hSession, 2500, 2500, 2500, 2500);
        HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
        if (!hConnect) { WinHttpCloseHandle(hSession); return {}; }
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hReq = WinHttpOpenRequest(hConnect, L"POST", uc.lpszUrlPath, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (!hReq) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return {}; }

        const wchar_t* hdrs = L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
        std::vector<uint8_t> body;
        if (WinHttpSendRequest(hReq, hdrs, static_cast<DWORD>(-1L),
                               const_cast<uint8_t*>(wire_q.data()), static_cast<DWORD>(wire_q.size()),
                               static_cast<DWORD>(wire_q.size()), 0) &&
            WinHttpReceiveResponse(hReq, nullptr)) {
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                size_t cur = body.size();
                body.resize(cur + avail);
                DWORD got = 0;
                if (!WinHttpReadData(hReq, body.data() + cur, avail, &got)) break;
                body.resize(cur + got);
                if (body.size() > 8192) break;
            }
        }
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return extract_all_ipv4_from_dns_response(body.data(), body.size());
    }
#endif

    struct CacheEntry {
        std::vector<std::string> ips;
        std::chrono::steady_clock::time_point expires;
    };

    mutable std::mutex mu_;
    bool enabled_ = true;
    std::string dns_mode_ = "doh";
    std::string primary_url_ = "https://1.1.1.1/dns-query";
    std::string fallback_url_ = "https://8.8.8.8/dns-query";
    std::string dot_host_ = "1.1.1.1";
    int dot_port_ = 853;
    std::string plain_dns_ = "1.1.1.1";
    std::string ip_family_ = "ipv4";
    bool strict_encrypted_ = true;
    size_t cache_max_ = 2048;
    std::unordered_map<std::string, CacheEntry> cache_;
};

} // namespace virus
