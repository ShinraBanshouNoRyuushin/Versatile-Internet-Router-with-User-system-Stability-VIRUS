#pragma once
// dns_resolver.hpp — Merged from GreenDPI-Circumvention:
// RFC 8484 Encrypted DNS-over-HTTPS (DoH) resolver with TTL cache and localhost short-circuit.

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
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#endif

namespace virus {

class EncryptedDnsResolver {
public:
    void configure(bool enabled, const std::string& primary_url, const std::string& fallback_url) {
        std::lock_guard lk(mu_);
        enabled_ = enabled;
        primary_url_ = primary_url.empty() ? "https://1.1.1.1/dns-query" : primary_url;
        fallback_url_ = fallback_url.empty() ? "https://8.8.8.8/dns-query" : fallback_url;
    }

    void clear_cache() {
        std::lock_guard lk(mu_);
        cache_.clear();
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

    // Resolves a hostname to an IPv4 string via Encrypted DoH (returns empty string if disabled/unavailable so caller falls back cleanly)
    std::string resolve_ipv4(const std::string& host) {
        if (host.empty() || is_ipv4_literal(host)) return host;
        if (is_localhost_name(host)) return "127.0.0.1";

        std::string p_url, f_url;
        std::string key = host;
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard lk(mu_);
            if (!enabled_) return {};
            auto it = cache_.find(key);
            if (it != cache_.end() && it->second.expires > now) {
                return it->second.ip;
            }
            p_url = primary_url_;
            f_url = fallback_url_;
        }

#ifdef _WIN32
        auto query = build_dns_a_query(key);
        std::string ip = doh_post_query(p_url, query);
        if (ip.empty() && !f_url.empty() && f_url != p_url) {
            ip = doh_post_query(f_url, query);
        }
        if (!ip.empty()) {
            std::lock_guard lk(mu_);
            if (cache_.size() > 2048) cache_.clear();
            cache_[key] = CacheEntry{ip, now + std::chrono::seconds(180)};
        }
        return ip;
#else
        return {};
#endif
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

    static std::string extract_first_ipv4_from_dns_response(const uint8_t* resp, size_t len) {
        if (!resp || len < 12) return {};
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
            if (!skip_name(pos) || pos + 4 > len) return {};
            pos += 4;
        }
        for (uint16_t i = 0; i < ancount; ++i) {
            if (!skip_name(pos) || pos + 10 > len) return {};
            uint16_t rtype = static_cast<uint16_t>((uint16_t(resp[pos]) << 8) | resp[pos + 1]);
            uint16_t rdlen = static_cast<uint16_t>((uint16_t(resp[pos + 8]) << 8) | resp[pos + 9]);
            pos += 10;
            if (pos + rdlen > len) return {};
            if (rtype == 1 && rdlen == 4) {
                return std::to_string(resp[pos]) + "." + std::to_string(resp[pos + 1]) + "." +
                       std::to_string(resp[pos + 2]) + "." + std::to_string(resp[pos + 3]);
            }
            pos += rdlen;
        }
        return {};
    }

private:
#ifdef _WIN32
    static std::string doh_post_query(const std::string& url, const std::vector<uint8_t>& wire_q) {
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

        HINTERNET hSession = WinHttpOpen(L"VIRUS-DoH/1.2", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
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
        return extract_first_ipv4_from_dns_response(body.data(), body.size());
    }
#endif

    struct CacheEntry {
        std::string ip;
        std::chrono::steady_clock::time_point expires;
    };

    std::mutex mu_;
    bool enabled_ = true;
    std::string primary_url_ = "https://1.1.1.1/dns-query";
    std::string fallback_url_ = "https://8.8.8.8/dns-query";
    std::unordered_map<std::string, CacheEntry> cache_;
};

} // namespace virus
