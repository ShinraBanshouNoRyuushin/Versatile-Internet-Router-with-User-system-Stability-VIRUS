#pragma once
#include "version.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#endif

namespace virus {

struct AdapterInfo {
    std::string friendly_name;
    std::string description;
    uint32_t if_index = 0;
    std::string ipv4;
    std::string gateway;
    std::string dns_servers;
    uint64_t link_speed_mbps = 0;
    uint32_t metric = 0;
    bool is_up = false;
    bool is_virtual = false;
    bool is_virus_tun = false;
    bool is_active_uplink = false;
};

class AdapterMonitor {
public:
    using LogCallback = std::function<void(int level, const std::string& msg)>;
    using ChangeCallback = std::function<void()>;

    AdapterMonitor() = default;
    ~AdapterMonitor() { stop(); }

    void set_log_callback(LogCallback cb) {
        std::lock_guard lk(cb_mu_);
        log_cb_ = std::move(cb);
    }

    void set_change_callback(ChangeCallback cb) {
        std::lock_guard lk(cb_mu_);
        change_cb_ = std::move(cb);
    }

    void set_virus_adapter_name(const std::string& name) {
        std::lock_guard lk(mu_);
        virus_adapter_name_ = name.empty() ? std::string(VIRUS_TUN_NAME) : name;
    }

    std::string virus_adapter_name() const {
        std::lock_guard lk(mu_);
        return virus_adapter_name_;
    }

    void start() {
        if (running_.exchange(true)) return;
        refresh_now();
        worker_ = std::thread([this]() {
            while (running_.load(std::memory_order_acquire)) {
                for (int i = 0; i < 30 && running_.load(std::memory_order_acquire); ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                if (!running_.load(std::memory_order_acquire)) break;
                refresh_now();
            }
        });
    }

    void stop() {
        running_.store(false, std::memory_order_release);
        if (worker_.joinable()) worker_.join();
    }

    std::vector<AdapterInfo> snapshot() const {
        std::lock_guard lk(mu_);
        return adapters_;
    }

    uint32_t active_uplink_if_index() const {
        return active_uplink_if_.load(std::memory_order_acquire);
    }

    bool consume_force_restart_flag() {
        return force_restart_needed_.exchange(false, std::memory_order_acq_rel);
    }

    std::string active_uplink_name() const {
        std::lock_guard lk(mu_);
        return active_uplink_name_;
    }

    std::string active_uplink_summary() const {
        std::lock_guard lk(mu_);
        return active_uplink_desc_;
    }

    bool has_virus_tun_up() const {
        std::lock_guard lk(mu_);
        for (const auto& a : adapters_) {
            if (a.is_virus_tun && a.is_up) return true;
        }
        return false;
    }

    static std::string to_lower_copy(std::string s) {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }

    // Checks whether a named adapter is currently UP and returns its exact Windows friendly name & ifIndex
    bool find_up_adapter(const std::string& query_name, std::string& exact_name_out, uint32_t& if_index_out) const {
        if (query_name.empty()) return false;
        std::string ql = to_lower_copy(query_name);
        std::lock_guard lk(mu_);
        // If user explicitly bound to VIRUS's own adapter, report it UP (routed via built-in DPI engine -> physical uplink)
        if (ql == to_lower_copy(virus_adapter_name_) || ql == to_lower_copy(VIRUS_TUN_NAME)) {
            exact_name_out = virus_adapter_name_;
            if_index_out = active_uplink_if_.load(std::memory_order_acquire);
            return true;
        }
        // Exact match first
        for (const auto& a : adapters_) {
            if (a.is_up && !a.is_virus_tun && to_lower_copy(a.friendly_name) == ql) {
                exact_name_out = a.friendly_name;
                if_index_out = a.if_index;
                return true;
            }
        }
        // Substring fallback
        for (const auto& a : adapters_) {
            if (a.is_up && !a.is_virus_tun && to_lower_copy(a.friendly_name).find(ql) != std::string::npos) {
                exact_name_out = a.friendly_name;
                if_index_out = a.if_index;
                return true;
            }
        }
        return false;
    }

    void refresh_now() {
        std::vector<AdapterInfo> found;
        uint32_t best_if = 0;
        std::string best_name;
        std::string best_desc = "Auto (System Default)";
        [[maybe_unused]] uint32_t best_score = 0xFFFFFFFFu;
        std::string up_signature;
        std::string custom_tun_l;
        {
            std::lock_guard lk(mu_);
            custom_tun_l = to_lower_copy(virus_adapter_name_);
        }

#ifdef _WIN32
        ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
        ULONG buf_len = 32768;
        std::vector<uint8_t> buf(buf_len);
        ULONG ret = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                         reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
        if (ret == ERROR_BUFFER_OVERFLOW) {
            buf.resize(buf_len);
            ret = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                       reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
        }
        if (ret == NO_ERROR) {
            auto wide_to_utf8 = [](const wchar_t* ws) -> std::string {
                if (!ws || !*ws) return {};
                int need = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
                if (need <= 1) return {};
                std::string out(static_cast<size_t>(need - 1), '\0');
                WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), need, nullptr, nullptr);
                return out;
            };

            for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
                if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

                AdapterInfo info;
                info.friendly_name = wide_to_utf8(aa->FriendlyName);
                info.description = wide_to_utf8(aa->Description);
                info.if_index = aa->IfIndex;
                info.metric = aa->Ipv4Metric;
                info.is_up = (aa->OperStatus == IfOperStatusUp);

                // Guard against Windows returning UINT64_MAX (~0ULL) for disconnected/unknown NICs
                if (info.is_up && aa->TransmitLinkSpeed != ~0ULL && aa->TransmitLinkSpeed > 0 && aa->TransmitLinkSpeed < 100000000000000ULL) {
                    info.link_speed_mbps = aa->TransmitLinkSpeed / 1000000ULL;
                } else {
                    info.link_speed_mbps = 0;
                }

                std::string fn_l = to_lower_copy(info.friendly_name);
                std::string desc_l = to_lower_copy(info.description);
                bool is_tun_desc = (desc_l.find("wintun") != std::string::npos || desc_l.find("sing-tun") != std::string::npos);
                info.is_virus_tun = (fn_l == custom_tun_l) ||
                                    (fn_l.find("virus-tun") != std::string::npos) ||
                                    (fn_l.find("virus") != std::string::npos && is_tun_desc);
                info.is_virtual = info.is_virus_tun ||
                                  is_tun_desc ||
                                  desc_l.find("tunnel") != std::string::npos ||
                                  desc_l.find("wireguard") != std::string::npos ||
                                  desc_l.find("virtual") != std::string::npos ||
                                  desc_l.find("tap-") != std::string::npos ||
                                  desc_l.find("loopback") != std::string::npos ||
                                  desc_l.find("hyper-v") != std::string::npos ||
                                  desc_l.find("vmware") != std::string::npos ||
                                  desc_l.find("vethernet") != std::string::npos ||
                                  aa->IfType == IF_TYPE_TUNNEL ||
                                  aa->IfType == 53; // IF_TYPE_PROP_VIRTUAL

                // First IPv4
                for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                    if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                        char ipbuf[INET_ADDRSTRLEN] = {};
                        auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                        if (inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) {
                            info.ipv4 = ipbuf;
                            break;
                        }
                    }
                }
                // First IPv4 gateway
                for (auto* gw = aa->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
                    if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
                        char gwbuf[INET_ADDRSTRLEN] = {};
                        auto* sin = reinterpret_cast<sockaddr_in*>(gw->Address.lpSockaddr);
                        if (inet_ntop(AF_INET, &sin->sin_addr, gwbuf, sizeof(gwbuf))) {
                            info.gateway = gwbuf;
                            break;
                        }
                    }
                }
                // DNS servers
                std::string dns_list;
                for (auto* dn = aa->FirstDnsServerAddress; dn != nullptr; dn = dn->Next) {
                    if (dn->Address.lpSockaddr && dn->Address.lpSockaddr->sa_family == AF_INET) {
                        char dbuf[INET_ADDRSTRLEN] = {};
                        auto* sin = reinterpret_cast<sockaddr_in*>(dn->Address.lpSockaddr);
                        if (inet_ntop(AF_INET, &sin->sin_addr, dbuf, sizeof(dbuf))) {
                            if (!dns_list.empty()) dns_list += ", ";
                            dns_list += dbuf;
                        }
                    }
                }
                info.dns_servers = dns_list;

                // Select best real physical uplink (skip APIPA 169.254.x.x, skip VIRUS-TUN, require UP + IPv4 + Gateway)
                bool is_apipa = info.ipv4.rfind("169.254.", 0) == 0;
                if (info.is_up && !info.is_virus_tun && !info.ipv4.empty() && !is_apipa && !info.gateway.empty()) {
                    uint32_t score = info.metric + (info.is_virtual ? 500u : 0u);
                    if (score < best_score) {
                        best_score = score;
                        best_if = info.if_index;
                        best_name = info.friendly_name;
                        best_desc = info.friendly_name + " (" + info.ipv4 + ", if=" + std::to_string(info.if_index) + ")";
                    }
                }
                if (info.is_up && !info.is_virus_tun) {
                    up_signature += info.friendly_name + "|" + info.ipv4 + ";";
                }
                found.push_back(std::move(info));
            }
        }
#endif

        for (auto& a : found) {
            if (best_if != 0 && a.if_index == best_if) a.is_active_uplink = true;
        }

        uint32_t prev_if = active_uplink_if_.exchange(best_if, std::memory_order_acq_rel);
        bool adapters_changed = false;
        {
            std::lock_guard lk(mu_);
            if (!last_up_signature_.empty() && last_up_signature_ != up_signature) {
                adapters_changed = true;
            }
            last_up_signature_ = up_signature;
            adapters_ = std::move(found);
            active_uplink_name_ = best_name;
            active_uplink_desc_ = best_desc;
        }

        bool uplink_recovered = (had_initial_refresh_ && prev_if == 0 && best_if != 0);
        bool uplink_switched  = (prev_if != 0 && best_if != 0 && prev_if != best_if);
        had_initial_refresh_ = true;
        if (uplink_switched) {
            emit_log(1, "[Adapter Monitor] Live uplink failover detected: ifIndex " +
                        std::to_string(prev_if) + " -> " + best_desc);
        } else if (uplink_recovered) {
            emit_log(1, "[Adapter Monitor] Physical uplink recovered after drop/sleep: " + best_desc);
        }
        if (uplink_recovered || uplink_switched) {
            force_restart_needed_.store(true, std::memory_order_release);
        }
        if (adapters_changed || uplink_recovered || uplink_switched) {
            ChangeCallback cb;
            {
                std::lock_guard lk(cb_mu_);
                cb = change_cb_;
            }
            if (cb) cb();
        }
    }

private:
    void emit_log(int level, const std::string& msg) {
        LogCallback cb;
        {
            std::lock_guard lk(cb_mu_);
            cb = log_cb_;
        }
        if (cb) cb(level, msg);
    }

    mutable std::mutex mu_;
    std::mutex cb_mu_;
    LogCallback log_cb_;
    ChangeCallback change_cb_;
    std::vector<AdapterInfo> adapters_;
    std::string last_up_signature_;
    std::string virus_adapter_name_ = VIRUS_TUN_NAME;
    std::atomic<uint32_t> active_uplink_if_{0};
    std::atomic<bool> force_restart_needed_{false};
    bool had_initial_refresh_ = false;
    std::string active_uplink_name_;
    std::string active_uplink_desc_ = "Detecting...";
    std::atomic<bool> running_{false};
    std::thread worker_;
};

} // namespace virus
