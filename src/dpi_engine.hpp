#pragma once
// dpi_engine.hpp — Merged from GreenDPI-Circumvention v4.8.1:
// Surgical 2-3 segment SNI-midpoint TLS ClientHello fragmentation, optional RFC 8446 TLS record framing,
// and HTTP Host header splitting in pure C++23 (zero kernel drivers).

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <utility>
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
#undef small
#undef min
#undef max
#endif

namespace virus {

struct DpiConfig {
    bool enabled = true;            // Enabled by default (merged GreenDPI-Circumvention)
    int fragment_size = 40;         // Leading chunk size (bytes)
    bool sni_midpoint_split = true; // Surgical 2-3 segment SNI-midpoint split
    bool tls_records = false;       // Optional RFC 8446 TLS record framing
    int fragment_delay_ms = 0;      // Optional inter-fragment delay (ms)
};

struct SniSpan {
    size_t start = 0;
    size_t end = 0;
    std::string host;
};

class DpiEngine {
public:
    static bool is_tls_client_hello(const uint8_t* data, size_t len) {
        return data && len >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01;
    }

    // Returns full expected TLS record byte length (5 + rec_len, capped at 16384) for a ClientHello,
    // or 0 if not a TLS ClientHello. Used to reassemble Post-Quantum (X25519MLKEM768) multi-segment ClientHellos (#45).
    static size_t expected_tls_client_hello_size(const uint8_t* data, size_t len) {
        if (!is_tls_client_hello(data, len)) return 0;
        uint16_t rec_len = static_cast<uint16_t>((uint16_t(data[3]) << 8) | data[4]);
        if (rec_len == 0) return 0;
        size_t total = 5 + static_cast<size_t>(rec_len);
        return std::min<size_t>(total, 16384);
    }

    static bool is_http_request(const uint8_t* data, size_t len) {
        if (!data || len < 4) return false;
        static const char* methods[] = {"GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC"};
        for (const char* m : methods) {
            if (std::equal(m, m + 4, reinterpret_cast<const char*>(data))) return true;
        }
        return false;
    }

    static std::optional<SniSpan> find_sni_in_handshake(const uint8_t* body, size_t len) {
        if (!body || len < 42 || body[0] != 0x01) return std::nullopt;
        size_t pos = 4 + 2 + 32;
        if (pos >= len) return std::nullopt;
        pos += 1 + body[pos];
        if (pos + 2 > len) return std::nullopt;
        uint16_t cs_len = static_cast<uint16_t>((uint16_t(body[pos]) << 8) | body[pos + 1]);
        pos += 2 + cs_len;
        if (pos + 1 > len) return std::nullopt;
        pos += 1 + body[pos];
        if (pos + 2 > len) return std::nullopt;
        uint16_t ext_total = static_cast<uint16_t>((uint16_t(body[pos]) << 8) | body[pos + 1]);
        pos += 2;
        size_t ext_end = std::min(len, pos + static_cast<size_t>(ext_total));
        while (pos + 4 <= ext_end) {
            uint16_t ext_type = static_cast<uint16_t>((uint16_t(body[pos]) << 8) | body[pos + 1]);
            uint16_t ext_len  = static_cast<uint16_t>((uint16_t(body[pos + 2]) << 8) | body[pos + 3]);
            pos += 4;
            if (ext_type == 0x0000 && pos + 5 <= ext_end) {
                uint16_t name_len = static_cast<uint16_t>((uint16_t(body[pos + 3]) << 8) | body[pos + 4]);
                size_t start = pos + 5;
                size_t end = start + name_len;
                if (end <= ext_end) {
                    std::string host(reinterpret_cast<const char*>(body + start), name_len);
                    return SniSpan{start, end, host};
                }
            }
            if (ext_len > ext_end - pos) break;
            pos += ext_len;
        }
        return std::nullopt;
    }

    static size_t find_raw_tcp_split_offset(const uint8_t* payload, size_t len, bool sni_mid, size_t fallback_chunk) {
        if (!payload || len < 6) return 0;
        if (is_tls_client_hello(payload, len)) {
            uint16_t rec_len = static_cast<uint16_t>((uint16_t(payload[3]) << 8) | payload[4]);
            size_t body_len = std::min(len - 5, static_cast<size_t>(rec_len));
            if (sni_mid) {
                if (auto span = find_sni_in_handshake(payload + 5, body_len)) {
                    size_t mid = 5 + span->start + std::max<size_t>(1, (span->end - span->start) / 2);
                    if (mid > 0 && mid < len) return mid;
                }
            }
            return std::min(len - 1, std::max<size_t>(2, fallback_chunk));
        }
        if (is_http_request(payload, len)) {
            std::string lower(reinterpret_cast<const char*>(payload), len);
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            size_t idx = lower.find("\r\nhost:");
            if (idx != std::string::npos) {
                size_t eol = lower.find("\r\n", idx + 2);
                if (eol != std::string::npos && eol > idx + 10) {
                    return (idx + 7 + eol) / 2;
                }
            }
            return std::min(len - 1, std::max<size_t>(2, fallback_chunk));
        }
        return 0;
    }

    static std::vector<std::vector<uint8_t>> build_fragments(
        const uint8_t* data, size_t len,
        bool enabled, int chunk_size, bool tls_records, bool sni_mid) {
        std::vector<std::vector<uint8_t>> out;
        if (!enabled || !data || len == 0) {
            if (data && len > 0) out.emplace_back(data, data + len);
            return out;
        }
        size_t cs = chunk_size > 0 ? static_cast<size_t>(chunk_size) : 40;

        if (is_tls_client_hello(data, len)) {
            uint16_t rec_len = static_cast<uint16_t>((uint16_t(data[3]) << 8) | data[4]);
            size_t end = 5 + static_cast<size_t>(rec_len);
            if (tls_records && end <= len) {
                const uint8_t* body = data + 5;
                size_t blen = static_cast<size_t>(rec_len);
                std::vector<std::pair<size_t, size_t>> segs;
                if (sni_mid) {
                    if (auto span = find_sni_in_handshake(body, blen)) {
                        size_t mid = span->start + std::max<size_t>(1, (span->end - span->start) / 2);
                        segs.push_back({0, mid});
                        segs.push_back({mid, blen});
                    }
                }
                if (segs.empty()) segs.push_back({0, blen});

                for (auto [a, b] : segs) {
                    for (size_t i = a; i < b; i += cs) {
                        size_t n = std::min(cs, b - i);
                        std::vector<uint8_t> rec;
                        rec.reserve(5 + n);
                        rec.push_back(data[0]);
                        rec.push_back(data[1]);
                        rec.push_back(data[2]);
                        rec.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
                        rec.push_back(static_cast<uint8_t>(n & 0xFF));
                        rec.insert(rec.end(), body + i, body + i + n);
                        out.push_back(std::move(rec));
                    }
                }
                if (end < len) out.emplace_back(data + end, data + len);
                return out;
            }
            size_t cut = find_raw_tcp_split_offset(data, len, sni_mid, cs);
            if (sni_mid && cut > 0 && cut < len) {
                if (cut > cs) {
                    out.emplace_back(data, data + cs);
                    out.emplace_back(data + cs, data + cut);
                } else {
                    out.emplace_back(data, data + cut);
                }
                out.emplace_back(data + cut, data + len);
                return out;
            }
            for (size_t i = 0; i < len; i += cs) {
                size_t n = std::min(cs, len - i);
                out.emplace_back(data + i, data + i + n);
            }
            return out;
        }

        if (is_http_request(data, len)) {
            size_t cut = find_raw_tcp_split_offset(data, len, true, cs);
            if (cut > 0 && cut < len) {
                if (cut > cs) {
                    out.emplace_back(data, data + cs);
                    out.emplace_back(data + cs, data + cut);
                } else {
                    out.emplace_back(data, data + cut);
                }
                out.emplace_back(data + cut, data + len);
                return out;
            }
            for (size_t i = 0; i < len; i += cs) {
                size_t n = std::min(cs, len - i);
                out.emplace_back(data + i, data + i + n);
            }
            return out;
        }

        out.emplace_back(data, data + len);
        return out;
    }

#ifdef _WIN32
    // Sends first client payload with surgical DPI fragmentation & TCP_NODELAY flush
    static bool send_payload_with_dpi(SOCKET s, const uint8_t* data, size_t len, const DpiConfig& cfg, bool& did_split_out) {
        did_split_out = false;
        auto send_raw = [&](const uint8_t* buf, size_t n) -> bool {
            size_t sent = 0;
            while (sent < n) {
                int r = send(s, reinterpret_cast<const char*>(buf + sent), static_cast<int>(n - sent), 0);
                if (r <= 0) return false;
                sent += static_cast<size_t>(r);
            }
            return true;
        };

        if (!cfg.enabled || (!is_tls_client_hello(data, len) && !is_http_request(data, len))) {
            return send_raw(data, len);
        }

        auto frags = build_fragments(data, len, cfg.enabled, cfg.fragment_size, cfg.tls_records, cfg.sni_midpoint_split);
        if (frags.size() <= 1) return send_raw(data, len);

        BOOL nodelay = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        for (size_t i = 0; i < frags.size(); ++i) {
            if (!send_raw(frags[i].data(), frags[i].size())) return false;
            if (i + 1 < frags.size()) {
                int dms = std::max(cfg.fragment_delay_ms, 1);
                std::this_thread::sleep_for(std::chrono::milliseconds(dms));
            }
        }
        did_split_out = true;
        return true;
    }
#endif
};

} // namespace virus
