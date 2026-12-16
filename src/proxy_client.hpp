#pragma once
#include "ppx_config.hpp"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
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
#undef small
#undef min
#undef max
#endif

namespace virus {

#ifdef _WIN32

class UniqueSocket {
public:
    UniqueSocket() = default;
    explicit UniqueSocket(SOCKET s) : sock_(s) {}
    ~UniqueSocket() { reset(); }

    UniqueSocket(const UniqueSocket&) = delete;
    UniqueSocket& operator=(const UniqueSocket&) = delete;

    UniqueSocket(UniqueSocket&& o) noexcept : sock_(o.sock_) { o.sock_ = INVALID_SOCKET; }
    UniqueSocket& operator=(UniqueSocket&& o) noexcept {
        if (this != &o) { reset(); sock_ = o.sock_; o.sock_ = INVALID_SOCKET; }
        return *this;
    }

    SOCKET get() const { return sock_; }
    bool valid() const { return sock_ != INVALID_SOCKET; }
    SOCKET release() { SOCKET s = sock_; sock_ = INVALID_SOCKET; return s; }
    void reset(SOCKET s = INVALID_SOCKET) {
        if (sock_ != INVALID_SOCKET) {
            shutdown(sock_, SD_BOTH);
            closesocket(sock_);
        }
        sock_ = s;
    }

private:
    SOCKET sock_ = INVALID_SOCKET;
};

namespace net {

inline bool send_all(SOCKET s, const void* data, size_t len) {
    const char* p = static_cast<const char*>(data);
    size_t sent = 0;
    while (sent < len) {
        int n = send(s, p + sent, static_cast<int>(len - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline bool recv_exact(SOCKET s, void* data, size_t len) {
    char* p = static_cast<char*>(data);
    size_t got = 0;
    while (got < len) {
        int n = recv(s, p + got, static_cast<int>(len - got), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

inline std::string base64_encode(const std::string& in) {
    static constexpr char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    int val = 0, valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(tbl[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(tbl[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

inline UniqueSocket connect_tcp(const std::string& host, uint16_t port, uint32_t bind_if_index, int timeout_ms, std::string& err_out) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        err_out = "DNS resolve failed for " + host + " (err=" + std::to_string(rc) + ")";
        return {};
    }

    UniqueSocket sock;
    bool is_loopback = (host == "127.0.0.1" || host == "localhost" || host == "::1");

    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        UniqueSocket s(socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        if (!s.valid()) continue;

        int nodelay = 1;
        setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

        // Pin direct outbound sockets (IPv4 & IPv6) to physical uplink NIC to prevent VIRUS-TUN routing loops (#47)
        if (bind_if_index != 0 && !is_loopback) {
            if (p->ai_family == AF_INET) {
                DWORD if_net = htonl(bind_if_index);
                setsockopt(s.get(), IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
            } else if (p->ai_family == AF_INET6) {
                DWORD if_v6 = htonl(bind_if_index);
                setsockopt(s.get(), IPPROTO_IPV6, IPV6_UNICAST_IF, reinterpret_cast<const char*>(&if_v6), sizeof(if_v6));
            }
        }

        // Non-blocking connect with timeout
        u_long nb = 1;
        ioctlsocket(s.get(), FIONBIO, &nb);
        int cr = connect(s.get(), p->ai_addr, static_cast<int>(p->ai_addrlen));
        bool connected = (cr == 0);
        if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_ZERO(&efds);
            FD_SET(s.get(), &wfds); FD_SET(s.get(), &efds);
            timeval tv{};
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            int sr = select(0, nullptr, &wfds, &efds, &tv);
            if (sr > 0 && FD_ISSET(s.get(), &wfds)) {
                int so_err = 0;
                int so_len = sizeof(so_err);
                if (getsockopt(s.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &so_len) == 0 && so_err == 0) {
                    connected = true;
                }
            }
        }
        if (connected) {
            nb = 0;
            ioctlsocket(s.get(), FIONBIO, &nb);
            BOOL ka = TRUE;
            setsockopt(s.get(), SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&ka), sizeof(ka));
            DWORD rw_to = 60000;
            setsockopt(s.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rw_to), sizeof(rw_to));
            setsockopt(s.get(), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&rw_to), sizeof(rw_to));
            sock = std::move(s);
            break;
        }
    }
    freeaddrinfo(res);
    if (!sock.valid()) {
        err_out = "TCP connect failed to " + host + ":" + std::to_string(port);
    }
    return sock;
}

inline bool socks5_handshake(SOCKET s, const ProxyServer& px, const std::string& target_host, uint16_t target_port, std::string& err_out) {
    std::vector<uint8_t> greeting;
    if (px.auth_enabled && !px.username.empty()) {
        greeting = {0x05, 0x02, 0x00, 0x02};
    } else {
        greeting = {0x05, 0x01, 0x00};
    }
    if (!send_all(s, greeting.data(), greeting.size())) { err_out = "SOCKS5 greeting send failed"; return false; }
    uint8_t resp[2] = {};
    if (!recv_exact(s, resp, 2) || resp[0] != 0x05) { err_out = "SOCKS5 invalid greeting response"; return false; }

    if (resp[1] == 0x02) {
        std::vector<uint8_t> auth;
        auth.push_back(0x01);
        auth.push_back(static_cast<uint8_t>(std::min<size_t>(px.username.size(), 255)));
        auth.insert(auth.end(), px.username.begin(), px.username.begin() + std::min<size_t>(px.username.size(), 255));
        auth.push_back(static_cast<uint8_t>(std::min<size_t>(px.password.size(), 255)));
        auth.insert(auth.end(), px.password.begin(), px.password.begin() + std::min<size_t>(px.password.size(), 255));
        if (!send_all(s, auth.data(), auth.size())) { err_out = "SOCKS5 auth send failed"; return false; }
        uint8_t aresp[2] = {};
        if (!recv_exact(s, aresp, 2) || aresp[1] != 0x00) { err_out = "SOCKS5 authentication rejected"; return false; }
    } else if (resp[1] != 0x00) {
        err_out = "SOCKS5 unsupported auth method";
        return false;
    }

    // CONNECT request
    std::vector<uint8_t> req;
    req.push_back(0x05);
    req.push_back(0x01); // CONNECT
    req.push_back(0x00); // RSV
    in_addr ipv4{};
    if (inet_pton(AF_INET, target_host.c_str(), &ipv4) == 1) {
        req.push_back(0x01);
        const auto* b = reinterpret_cast<const uint8_t*>(&ipv4);
        req.insert(req.end(), b, b + 4);
    } else {
        req.push_back(0x03);
        uint8_t hlen = static_cast<uint8_t>(std::min<size_t>(target_host.size(), 255));
        req.push_back(hlen);
        req.insert(req.end(), target_host.begin(), target_host.begin() + hlen);
    }
    req.push_back(static_cast<uint8_t>((target_port >> 8) & 0xFF));
    req.push_back(static_cast<uint8_t>(target_port & 0xFF));
    if (!send_all(s, req.data(), req.size())) { err_out = "SOCKS5 CONNECT send failed"; return false; }

    uint8_t hdr[4] = {};
    if (!recv_exact(s, hdr, 4) || hdr[0] != 0x05 || hdr[1] != 0x00) {
        err_out = "SOCKS5 CONNECT rejected (rep=" + std::to_string(hdr[1]) + ")";
        return false;
    }
    size_t skip = 0;
    if (hdr[3] == 0x01) skip = 4 + 2;
    else if (hdr[3] == 0x04) skip = 16 + 2;
    else if (hdr[3] == 0x03) {
        uint8_t dlen = 0;
        if (!recv_exact(s, &dlen, 1)) return false;
        skip = static_cast<size_t>(dlen) + 2;
    }
    if (skip > 0) {
        std::vector<uint8_t> dummy(skip);
        if (!recv_exact(s, dummy.data(), skip)) return false;
    }
    return true;
}

inline bool socks4_handshake(SOCKET s, const ProxyServer& px, const std::string& target_host, uint16_t target_port, std::string& err_out) {
    std::vector<uint8_t> req;
    req.push_back(0x04);
    req.push_back(0x01);
    req.push_back(static_cast<uint8_t>((target_port >> 8) & 0xFF));
    req.push_back(static_cast<uint8_t>(target_port & 0xFF));
    in_addr ipv4{};
    bool is_ip = (inet_pton(AF_INET, target_host.c_str(), &ipv4) == 1);
    if (is_ip) {
        const auto* b = reinterpret_cast<const uint8_t*>(&ipv4);
        req.insert(req.end(), b, b + 4);
    } else {
        // SOCKS4a
        req.push_back(0); req.push_back(0); req.push_back(0); req.push_back(1);
    }
    if (!px.username.empty()) req.insert(req.end(), px.username.begin(), px.username.end());
    req.push_back(0x00);
    if (!is_ip) {
        req.insert(req.end(), target_host.begin(), target_host.end());
        req.push_back(0x00);
    }
    if (!send_all(s, req.data(), req.size())) { err_out = "SOCKS4 send failed"; return false; }
    uint8_t resp[8] = {};
    if (!recv_exact(s, resp, 8) || resp[1] != 0x5A) {
        err_out = "SOCKS4 CONNECT rejected (code=" + std::to_string(resp[1]) + ")";
        return false;
    }
    return true;
}

inline bool http_connect_handshake(SOCKET s, const ProxyServer& px, const std::string& target_host, uint16_t target_port, std::string& err_out) {
    std::string req = "CONNECT " + target_host + ":" + std::to_string(target_port) + " HTTP/1.1\r\n"
                      "Host: " + target_host + ":" + std::to_string(target_port) + "\r\n";
    if (px.auth_enabled && !px.username.empty()) {
        req += "Proxy-Authorization: Basic " + base64_encode(px.username + ":" + px.password) + "\r\n";
    }
    req += "Proxy-Connection: Keep-Alive\r\n\r\n";
    if (!send_all(s, req.data(), req.size())) { err_out = "HTTP CONNECT send failed"; return false; }

    std::string resp;
    char ch = 0;
    while (resp.size() < 8192) {
        int n = recv(s, &ch, 1, 0);
        if (n <= 0) { err_out = "HTTP CONNECT EOF"; return false; }
        resp.push_back(ch);
        if (resp.size() >= 4 && resp.compare(resp.size() - 4, 4, "\r\n\r\n") == 0) break;
    }
    if (resp.find(" 200 ") == std::string::npos && resp.find(" 200\r") == std::string::npos) {
        err_out = "HTTP CONNECT rejected: " + resp.substr(0, std::min<size_t>(resp.find('\r'), 80));
        return false;
    }
    return true;
}

inline bool tunnel_step(SOCKET s, const ProxyServer& px, const std::string& next_host, uint16_t next_port, std::string& err_out) {
    switch (px.type) {
        case ProxyType::SOCKS4: return socks4_handshake(s, px, next_host, next_port, err_out);
        case ProxyType::HTTP:
        case ProxyType::HTTPS:  return http_connect_handshake(s, px, next_host, next_port, err_out);
        case ProxyType::SOCKS5:
        default:                return socks5_handshake(s, px, next_host, next_port, err_out);
    }
}

inline UniqueSocket connect_via_proxy(const ProxyServer& px, const std::string& target_host, uint16_t target_port,
                                      uint32_t bind_if_index, int timeout_ms, std::string& err_out) {
    UniqueSocket s = connect_tcp(px.address, px.port, bind_if_index, timeout_ms, err_out);
    if (!s.valid()) return {};
    if (!tunnel_step(s.get(), px, target_host, target_port, err_out)) return {};
    return s;
}

inline UniqueSocket connect_via_chain(const ProxyChain& chain, const ProxifierProfile& prof,
                                      const std::string& target_host, uint16_t target_port,
                                      uint32_t bind_if_index, int timeout_ms,
                                      std::atomic<uint64_t>& rr_counter,
                                      std::string& used_desc, std::string& err_out) {
    std::vector<const ProxyServer*> hops;
    for (int pid : chain.proxy_ids) {
        if (const auto* px = prof.find_proxy(pid)) hops.push_back(px);
    }
    if (hops.empty()) { err_out = "Empty proxy chain"; return {}; }

    if (chain.type == ChainType::REDUNDANCY) {
        for (const auto* px : hops) {
            std::string e;
            UniqueSocket s = connect_via_proxy(*px, target_host, target_port, bind_if_index, chain.redundancy_timeout_sec * 1000, e);
            if (s.valid()) {
                used_desc = chain.name + " -> " + px->display_name();
                return s;
            }
            err_out = e;
        }
        return {};
    }

    if (chain.type == ChainType::LOAD_BALANCING) {
        size_t start = static_cast<size_t>(rr_counter.fetch_add(1, std::memory_order_relaxed) % hops.size());
        for (size_t i = 0; i < hops.size(); ++i) {
            const auto* px = hops[(start + i) % hops.size()];
            std::string e;
            UniqueSocket s = connect_via_proxy(*px, target_host, target_port, bind_if_index, timeout_ms, e);
            if (s.valid()) {
                used_desc = chain.name + " [LB] -> " + px->display_name();
                return s;
            }
            err_out = e;
        }
        return {};
    }

    // SIMPLE hop-by-hop chain
    UniqueSocket s = connect_tcp(hops[0]->address, hops[0]->port, bind_if_index, timeout_ms, err_out);
    if (!s.valid()) return {};
    for (size_t i = 0; i < hops.size(); ++i) {
        std::string nh = (i + 1 < hops.size()) ? hops[i + 1]->address : target_host;
        uint16_t np = (i + 1 < hops.size()) ? hops[i + 1]->port : target_port;
        if (!tunnel_step(s.get(), *hops[i], nh, np, err_out)) return {};
    }
    used_desc = chain.name + " (" + std::to_string(hops.size()) + " hops)";
    return s;
}

struct ProxyCheckResult {
    bool ok = false;
    int latency_ms = -1;
    std::string message;
};

inline ProxyCheckResult check_proxy_live(const ProxyServer& px, const std::string& test_host = "1.1.1.1", uint16_t test_port = 80, uint32_t bind_if = 0) {
    ProxyCheckResult r;
    auto t0 = std::chrono::steady_clock::now();
    std::string err;
    UniqueSocket s = connect_via_proxy(px, test_host, test_port, bind_if, 4000, err);
    auto t1 = std::chrono::steady_clock::now();
    r.latency_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());
    if (s.valid()) {
        r.ok = true;
        r.message = "PASS — Connected via " + px.display_name() + " in " + std::to_string(r.latency_ms) + " ms";
    } else {
        r.ok = false;
        r.message = "FAIL — " + err;
    }
    return r;
}

} // namespace net
#endif

} // namespace virus
