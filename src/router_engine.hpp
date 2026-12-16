#pragma once
#include "adapter_monitor.hpp"
#include "app_settings.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "ppx_config.hpp"
#include "proxy_client.hpp"
#include "rule_engine.hpp"
#include "singbox_bridge.hpp"
#include "stability_guard.hpp"
#include "version.hpp"
#include "virus_privilege.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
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

enum class ConnStatus {
    CONNECTING,
    ACTIVE,
    CLOSED,
    FAILED,
    BLOCKED
};

inline std::string conn_status_to_string(ConnStatus s) {
    switch (s) {
        case ConnStatus::CONNECTING: return "Connecting";
        case ConnStatus::ACTIVE:     return "Active";
        case ConnStatus::CLOSED:     return "Closed";
        case ConnStatus::FAILED:     return "Failed";
        case ConnStatus::BLOCKED:    return "Blocked";
    }
    return "Active";
}

struct ConnectionRecord {
    uint64_t id = 0;
    std::string app_name = "Unknown";
    std::string process_path;
    uint32_t pid = 0;
    bool is_64bit = true;
    std::string target_host;
    uint16_t target_port = 0;
    std::string protocol = "TCP";
    std::string rule_name = "Default";
    std::string action_desc = "Direct";
    ConnStatus status = ConnStatus::CONNECTING;
    uint64_t bytes_sent = 0;
    uint64_t bytes_recv = 0;
    std::chrono::steady_clock::time_point start_tp;
    std::chrono::steady_clock::time_point end_tp;
    std::string error_msg;
};

enum class LogSeverity {
    ERR = 0,
    NORMAL = 1,
    VERBOSE = 2,
    DBG = 3
};

struct LogEntry {
    uint64_t seq = 0;
    std::string timestamp; // [MM.DD HH:MM:SS]
    LogSeverity severity = LogSeverity::NORMAL;
    int color_kind = 0; // 0=normal, 1=open/green, 2=proxy/blue, 3=error/red, 4=close/gray, 5=system/teal
    std::string text;
};

struct TrafficSample {
    double in_kbps = 0.0;
    double out_kbps = 0.0;
};

struct RouterStats {
    uint64_t active_connections = 0;
    uint64_t total_connections = 0;
    uint64_t failed_connections = 0;
    uint64_t blocked_connections = 0;
    uint64_t total_sent_bytes = 0;
    uint64_t total_recv_bytes = 0;
    double current_in_kbps = 0.0;
    double current_out_kbps = 0.0;
    uint64_t uptime_sec = 0;
};

inline std::string format_bytes(uint64_t b) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(1);
    if (b >= 1073741824ULL) os << (static_cast<double>(b) / 1073741824.0) << " GB";
    else if (b >= 1048576ULL) os << (static_cast<double>(b) / 1048576.0) << " MB";
    else if (b >= 1024ULL) os << (static_cast<double>(b) / 1024.0) << " KB";
    else os << b << " B";
    return os.str();
}

inline std::string format_timestamp_now() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_local{};
#ifdef _WIN32
    localtime_s(&tm_local, &tt);
#else
    localtime_r(&tt, &tm_local);
#endif
    std::ostringstream os;
    os << "[" << std::setw(2) << std::setfill('0') << (tm_local.tm_mon + 1) << "."
       << std::setw(2) << std::setfill('0') << tm_local.tm_mday << " "
       << std::setw(2) << std::setfill('0') << tm_local.tm_hour << ":"
       << std::setw(2) << std::setfill('0') << tm_local.tm_min << ":"
       << std::setw(2) << std::setfill('0') << tm_local.tm_sec << "]";
    return os.str();
}

#ifdef _WIN32
inline std::string get_local_computer_name() {
    char buf[256] = {};
    DWORD sz = sizeof(buf);
    if (GetComputerNameA(buf, &sz) && sz > 0) return std::string(buf, sz);
    return "LOCALHOST";
}

inline void resolve_local_client_process(uint16_t client_port_host_order, std::string& app_name, std::string& process_path_out, uint32_t& pid_out, bool& is_64bit) {
    app_name = "LocalClient";
    process_path_out.clear();
    pid_out = 0;
    is_64bit = true;

    ULONG sz = 0;
    GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (sz == 0) return;
    std::vector<uint8_t> buf(sz);
    if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) return;

    auto* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    uint16_t port_net = htons(client_port_host_order);
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        if (static_cast<uint16_t>(tbl->table[i].dwLocalPort) == port_net &&
            tbl->table[i].dwLocalAddr == htonl(INADDR_LOOPBACK)) {
            pid_out = tbl->table[i].dwOwningPid;
            break;
        }
    }
    if (pid_out == 0) return;

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid_out);
    if (hp) {
        wchar_t path_w[MAX_PATH * 2] = {};
        DWORD plen = MAX_PATH * 2;
        if (QueryFullProcessImageNameW(hp, 0, path_w, &plen) && plen > 0) {
            int ulen = WideCharToMultiByte(CP_UTF8, 0, path_w, static_cast<int>(plen), nullptr, 0, nullptr, nullptr);
            if (ulen > 0) {
                std::string full(static_cast<size_t>(ulen), '\0');
                WideCharToMultiByte(CP_UTF8, 0, path_w, static_cast<int>(plen), full.data(), ulen, nullptr, nullptr);
                process_path_out = full;
                size_t sl = full.find_last_of("\\/");
                app_name = (sl == std::string::npos) ? full : full.substr(sl + 1);
            }
        }
        BOOL wow64 = FALSE;
        if (IsWow64Process(hp, &wow64)) is_64bit = !wow64;
        CloseHandle(hp);
    }
}
#endif

class RouterEngine {
public:
    RouterEngine()
        : rule_engine_(make_default_profile(),
#ifdef _WIN32
                       get_local_computer_name()
#else
                       "LOCALHOST"
#endif
          ),
          start_tp_(std::chrono::steady_clock::now()) {
        traffic_history_.resize(TRAFFIC_HISTORY_SAMPLES);
    }

    ~RouterEngine() { stop(); }

    bool start(const ProxifierProfile& initial_profile, const std::string& exe_dir,
               uint16_t control_port = DEFAULT_CONTROL_API_PORT,
               bool initial_log_to_file = true,
               bool initial_direct_bypass = false,
               const AppSettings& initial_settings = AppSettings{}) {
        if (running_.exchange(true)) return true;
        exe_dir_ = exe_dir;
        control_port_ = control_port;
        start_tp_ = std::chrono::steady_clock::now();
        {
            std::lock_guard lk(settings_mu_);
            app_settings_ = initial_settings;
        }
        adapter_monitor_.set_virus_adapter_name(initial_settings.effective_adapter_name());
        doh_resolver_.configure(initial_settings.doh_enabled, initial_settings.doh_primary, initial_settings.doh_fallback,
                                initial_settings.gt_dns_mode, initial_settings.gt_dot_host, initial_settings.gt_dot_port,
                                initial_settings.gt_plain_dns, initial_settings.gt_ip_family,
                                initial_settings.gt_strict_encrypted_dns, initial_settings.gt_dns_cache_size);
        rule_engine_.update_profile(initial_profile);
        rule_engine_.set_direct_bypass(initial_direct_bypass);

        set_log_to_file(initial_log_to_file);

        adapter_monitor_.set_log_callback([this](int lvl, const std::string& m) {
            add_log(static_cast<LogSeverity>(lvl), 5, m);
        });
        adapter_monitor_.set_change_callback([this]() {
            if (!running_.load(std::memory_order_acquire)) return;
            bool force_rst = adapter_monitor_.consume_force_restart_flag();
            doh_resolver_.clear_cache();
            if (force_rst) close_all_active_connections();
            auto prof = rule_engine_.snapshot();
            singbox_.reload(prof, rule_engine_.is_direct_bypass(), adapter_monitor_.snapshot(), get_app_settings(), force_rst);
        });
        singbox_.set_log_callback([this](int lvl, const std::string& m) {
            add_log(static_cast<LogSeverity>(lvl), lvl == 0 ? 3 : 5, m);
        });

        adapter_monitor_.start();
        add_log(LogSeverity::NORMAL, 5, "VIRUS v" + std::string(VIRUS_VERSION) + " started — Zero-Kernel-Driver User-Space Router Active (Profile: " +
                initial_profile.profile_name + ", DPI: " + (initial_settings.dpi_enabled ? "ON [SNI-Midpoint]" : "OFF") +
                ", DoH: " + (initial_settings.doh_enabled ? "ON" : "OFF") + ")");

#ifdef _WIN32
        uint16_t port = initial_profile.options.local_proxy_port;
        if (!start_proxy_listener(port)) {
            add_log(LogSeverity::ERR, 3, "Failed to bind local Mixed Proxy listener on 127.0.0.1:" + std::to_string(port));
            running_.store(false);
            return false;
        }
        add_log(LogSeverity::NORMAL, 5, "Local Mixed SOCKS5/HTTP + GreenDPI Router listening on 127.0.0.1:" + std::to_string(port));

        start_control_listener(control_port_);
        singbox_.start(initial_profile, exe_dir_, initial_direct_bypass, adapter_monitor_.snapshot(), initial_settings);

        sampler_thread_ = std::thread([this]() { bandwidth_sampler_loop(); });
#endif
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        add_log(LogSeverity::NORMAL, 5, "Shutting down VIRUS engine cleanly...");
        singbox_.stop();
        adapter_monitor_.stop();
#ifdef _WIN32
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        if (control_sock_ != INVALID_SOCKET) {
            closesocket(control_sock_);
            control_sock_ = INVALID_SOCKET;
        }
        close_all_active_connections();
        if (accept_thread_.joinable()) accept_thread_.join();
        if (control_thread_.joinable()) control_thread_.join();
        if (sampler_thread_.joinable()) sampler_thread_.join();
#endif
        std::lock_guard lk(log_file_mu_);
        if (log_file_.is_open()) log_file_.close();
    }

    // Live profile update — NEVER overwrites user's loaded .ppx unless save_to_disk == true
    void apply_profile(const ProxifierProfile& prof, bool save_to_disk = false, bool reload_tun = true) {
        rule_engine_.update_profile(prof);
        add_log(LogSeverity::NORMAL, 5, "Profile '" + prof.profile_name + "' applied live (gen=" +
                std::to_string(rule_engine_.generation()) + ", zero restart, rules=" +
                std::to_string(prof.rules.size()) + ", proxies=" + std::to_string(prof.proxies.size()) + ")");
        if (save_to_disk && !exe_dir_.empty()) {
            std::string p = prof.file_path.empty() ? (exe_dir_ + "\\Default.ppx") : prof.file_path;
            if (!save_ppx_file(p, prof)) {
                add_log(LogSeverity::ERR, 3, "Failed to save profile to " + p);
            }
        }
        if (reload_tun && running_.load(std::memory_order_acquire) && singbox_.is_running()) {
            singbox_.reload(prof, rule_engine_.is_direct_bypass(), adapter_monitor_.snapshot(), get_app_settings());
        }
    }

    AppSettings get_app_settings() const {
        std::lock_guard lk(settings_mu_);
        return app_settings_;
    }

    void apply_app_settings(const AppSettings& s, bool reload_tun = true) {
        {
            std::lock_guard lk(settings_mu_);
            app_settings_ = s;
        }
        adapter_monitor_.set_virus_adapter_name(s.effective_adapter_name());
        doh_resolver_.configure(s.doh_enabled, s.doh_primary, s.doh_fallback,
                                s.gt_dns_mode, s.gt_dot_host, s.gt_dot_port,
                                s.gt_plain_dns, s.gt_ip_family,
                                s.gt_strict_encrypted_dns, s.gt_dns_cache_size);
        doh_resolver_.clear_cache();
        add_log(LogSeverity::NORMAL, 5, "Adapter & DPI settings applied live (Adapter=" + s.effective_adapter_name() +
                ", Stack=" + s.adapter_stack + ", MTU=" + std::to_string(s.adapter_mtu) +
                ", DPI=" + (s.dpi_enabled ? "ON" : "OFF") + ", DoH=" + (s.doh_enabled ? "ON" : "OFF") + ")");
        if (reload_tun && running_.load(std::memory_order_acquire)) {
            singbox_.reload(rule_engine_.snapshot(), rule_engine_.is_direct_bypass(), adapter_monitor_.snapshot(), s);
        }
    }

    uint64_t dpi_splits_count() const {
        return dpi_splits_count_.load(std::memory_order_relaxed);
    }

    uint64_t power_resume_count() const {
        return power_resume_count_.load(std::memory_order_relaxed);
    }

    uint64_t pq_clienthello_reassembled() const {
        return pq_clienthello_reassembled_.load(std::memory_order_relaxed);
    }

    // Called on Windows WM_POWERBROADCAST PBT_APMSUSPEND (#44)
    void on_system_suspend() {
        if (!running_.load(std::memory_order_acquire)) return;
        add_log(LogSeverity::NORMAL, 5, "[Power] Windows entering sleep/standby — closing active relay sockets & clearing DNS cache");
        doh_resolver_.clear_cache();
#ifdef _WIN32
        close_all_active_connections();
#endif
    }

    // Called on Windows WM_POWERBROADCAST PBT_APMRESUMEAUTOMATIC / PBT_APMRESUMESUSPEND or /api/power/resume (#44)
    void on_system_resume(bool bypass_debounce = false) {
        if (!running_.load(std::memory_order_acquire)) return;
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        int64_t prev_ms = last_resume_ms_.load(std::memory_order_acquire);
        if (!bypass_debounce && prev_ms > 0 && (now_ms - prev_ms) < 5000) return;
        last_resume_ms_.store(now_ms, std::memory_order_release);
        if (resume_in_progress_.exchange(true, std::memory_order_acq_rel)) return;

        std::thread([this]() {
            struct Guard {
                std::atomic<bool>& flag;
                ~Guard() { flag.store(false, std::memory_order_release); }
            } guard{resume_in_progress_};

            add_log(LogSeverity::NORMAL, 5, "[Power] Windows resumed from sleep — flushing DNS cache, waiting for physical uplink, and recycling VIRUS-TUN...");
            doh_resolver_.clear_cache();
#ifdef _WIN32
            close_all_active_connections();
#endif
            // Wait up to 6s for Wi-Fi/Ethernet DHCP & default gateway to re-associate after wake
            for (int attempt = 0; attempt < 12 && running_.load(std::memory_order_acquire); ++attempt) {
                adapter_monitor_.refresh_now();
                if (adapter_monitor_.active_uplink_if_index() != 0) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            }
            if (!running_.load(std::memory_order_acquire)) return;
            doh_resolver_.clear_cache();
            auto prof = rule_engine_.snapshot();
            auto cfg = get_app_settings();
            singbox_.reload(prof, rule_engine_.is_direct_bypass(), adapter_monitor_.snapshot(), cfg, /*force_restart=*/true);
            power_resume_count_.fetch_add(1, std::memory_order_relaxed);
            add_log(LogSeverity::NORMAL, 5, "[Power] Post-sleep recovery complete (uplink=" +
                    adapter_monitor_.active_uplink_summary() + ", singbox_pid=" +
                    std::to_string(singbox_.child_pid()) + ")");
        }).detach();
    }

    ProxifierProfile get_profile() const { return rule_engine_.snapshot(); }
    RuleEngine& rules() { return rule_engine_; }
    AdapterMonitor& adapters() { return adapter_monitor_; }
    SingBoxBridge& singbox() { return singbox_; }
    const std::string& exe_dir() const { return exe_dir_; }

    void set_ui_app_icons_count(int n) { ui_app_icons_count_.store(n); }
    int ui_app_icons_count() const { return ui_app_icons_count_.load(); }

    void set_direct_bypass(bool bypass, bool sync_tun = true) {
        rule_engine_.set_direct_bypass(bypass);
        add_log(LogSeverity::NORMAL, 5, bypass
            ? "Routing Mode shifted LIVE -> DIRECT BYPASS (normal connection, zero restart)"
            : "Routing Mode shifted LIVE -> ACTIVE ROUTING (Proxifier rules engaged, zero restart)");
        if (sync_tun && running_.load(std::memory_order_acquire) && singbox_.is_running()) {
            singbox_.reload(rule_engine_.snapshot(), bypass, adapter_monitor_.snapshot(), get_app_settings());
        }
    }

    bool is_direct_bypass() const { return rule_engine_.is_direct_bypass(); }

    void set_output_level(LogSeverity lvl) { output_level_.store(static_cast<int>(lvl), std::memory_order_relaxed); }
    LogSeverity output_level() const { return static_cast<LogSeverity>(output_level_.load(std::memory_order_relaxed)); }

    void set_log_to_file(bool enable, const std::string& path = "") {
        std::lock_guard lk(log_file_mu_);
        bool was_enabled = log_to_file_;
        log_to_file_ = enable;
        if (!path.empty()) log_file_path_ = path;
        else if (log_file_path_.empty() && !exe_dir_.empty()) log_file_path_ = exe_dir_ + "\\virus_live.log";
        if (log_to_file_) {
            if (!log_file_.is_open() && !log_file_path_.empty()) {
                log_file_.open(std::filesystem::u8path(log_file_path_), std::ios::app);
                // Backfill in-memory logs when toggled on mid-session so the log file is never missing earlier events
                if (!was_enabled && log_file_.is_open()) {
                    std::lock_guard llk(log_mu_);
                    for (const auto& e : logs_) {
                        log_file_ << e.text << "\n";
                    }
                    log_file_.flush();
                }
            }
        } else if (log_file_.is_open()) {
            log_file_.close();
        }
    }
    bool is_log_to_file() const { return log_to_file_; }

    void add_log(LogSeverity sev, int color_kind, const std::string& msg) {
        if (static_cast<int>(sev) > output_level_.load(std::memory_order_relaxed)) return;
        LogEntry e;
        e.seq = ++log_seq_;
        e.timestamp = format_timestamp_now();
        e.severity = sev;
        e.color_kind = color_kind;
        e.text = e.timestamp + " " + msg;
        {
            std::lock_guard lk(log_mu_);
            logs_.push_back(e);
            while (logs_.size() > MAX_LOG_ENTRIES) logs_.pop_front();
        }
        {
            std::lock_guard lk(log_file_mu_);
            if (log_to_file_ && log_file_.is_open()) {
                log_file_ << e.text << "\n";
                log_file_.flush();
            }
        }
    }

    std::vector<LogEntry> get_logs_since(uint64_t after_seq) const {
        std::lock_guard lk(log_mu_);
        std::vector<LogEntry> out;
        for (const auto& l : logs_) {
            if (l.seq > after_seq) out.push_back(l);
        }
        return out;
    }

    void clear_logs() {
        std::lock_guard lk(log_mu_);
        logs_.clear();
    }

    std::vector<ConnectionRecord> get_connections_snapshot() const {
        std::lock_guard lk(conn_mu_);
        std::vector<ConnectionRecord> out;
        out.reserve(connections_.size());
        for (const auto& c : connections_) out.push_back(c->rec);
        return out;
    }

    void close_connection_by_id(uint64_t cid) {
#ifdef _WIN32
        std::lock_guard lk(conn_mu_);
        for (auto& c : connections_) {
            if (c->rec.id == cid) {
                if (c->client_sock != INVALID_SOCKET) shutdown(c->client_sock, SD_BOTH);
                if (c->remote_sock != INVALID_SOCKET) shutdown(c->remote_sock, SD_BOTH);
                break;
            }
        }
#else
        (void)cid;
#endif
    }

    void clear_closed_connections() {
        std::lock_guard lk(conn_mu_);
        connections_.erase(
            std::remove_if(connections_.begin(), connections_.end(),
                           [](const auto& c) { return c->rec.status != ConnStatus::ACTIVE && c->rec.status != ConnStatus::CONNECTING; }),
            connections_.end());
    }

    void reset_stats() {
        total_conns_.store(0);
        failed_conns_.store(0);
        blocked_conns_.store(0);
        total_sent_.store(0);
        total_recv_.store(0);
        std::lock_guard lk(traffic_mu_);
        for (auto& s : traffic_history_) s = {};
    }

    std::vector<TrafficSample> get_traffic_history() const {
        std::lock_guard lk(traffic_mu_);
        return std::vector<TrafficSample>(traffic_history_.begin(), traffic_history_.end());
    }

    RouterStats get_stats() const {
        RouterStats st;
        st.active_connections = active_conns_.load(std::memory_order_relaxed);
        st.total_connections = total_conns_.load(std::memory_order_relaxed);
        st.failed_connections = failed_conns_.load(std::memory_order_relaxed);
        st.blocked_connections = blocked_conns_.load(std::memory_order_relaxed);
        st.total_sent_bytes = total_sent_.load(std::memory_order_relaxed);
        st.total_recv_bytes = total_recv_.load(std::memory_order_relaxed);
        st.uptime_sec = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start_tp_).count());
        std::lock_guard lk(traffic_mu_);
        if (!traffic_history_.empty()) {
            st.current_in_kbps = traffic_history_.back().in_kbps;
            st.current_out_kbps = traffic_history_.back().out_kbps;
        }
        return st;
    }

    StabilitySnapshot get_stability() const {
        return sample_stability(singbox_.child_pid());
    }

private:
    struct LiveConn {
        ConnectionRecord rec;
        std::string clash_id;
#ifdef _WIN32
        SOCKET client_sock = INVALID_SOCKET;
        SOCKET remote_sock = INVALID_SOCKET;
#endif
    };

    void enforce_closed_cap_locked() {
        size_t closed_cnt = 0;
        for (auto it = connections_.begin(); it != connections_.end(); ) {
            bool is_done = ((*it)->rec.status != ConnStatus::ACTIVE && (*it)->rec.status != ConnStatus::CONNECTING);
            if (is_done && ++closed_cnt > MAX_CLOSED_CONNECTIONS) {
                it = connections_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::shared_ptr<LiveConn> register_connection(const std::string& app, uint32_t pid, bool is64,
                                                  const std::string& host, uint16_t port,
                                                  const std::string& rule, const std::string& action,
                                                  const std::string& proto = "TCP",
                                                  const std::string& proc_path = "") {
        auto lc = std::make_shared<LiveConn>();
        lc->rec.id = ++conn_id_seq_;
        lc->rec.app_name = app;
        lc->rec.process_path = proc_path;
        lc->rec.pid = pid;
        lc->rec.is_64bit = is64;
        lc->rec.target_host = host;
        lc->rec.target_port = port;
        lc->rec.protocol = proto;
        lc->rec.rule_name = rule;
        lc->rec.action_desc = action;
        lc->rec.status = ConnStatus::CONNECTING;
        lc->rec.start_tp = std::chrono::steady_clock::now();

        total_conns_.fetch_add(1, std::memory_order_relaxed);
        active_conns_.fetch_add(1, std::memory_order_relaxed);

        std::lock_guard lk(conn_mu_);
        connections_.push_front(lc);
        enforce_closed_cap_locked();
        return lc;
    }

    void finish_connection(const std::shared_ptr<LiveConn>& lc, ConnStatus final_status, const std::string& err = "") {
        {
            std::lock_guard lk(conn_mu_);
            lc->rec.status = final_status;
            lc->rec.end_tp = std::chrono::steady_clock::now();
            lc->rec.error_msg = err;
#ifdef _WIN32
            lc->client_sock = INVALID_SOCKET;
            lc->remote_sock = INVALID_SOCKET;
#endif
        }
        active_conns_.fetch_sub(1, std::memory_order_relaxed);
        if (final_status == ConnStatus::FAILED) failed_conns_.fetch_add(1, std::memory_order_relaxed);
        if (final_status == ConnStatus::BLOCKED) blocked_conns_.fetch_add(1, std::memory_order_relaxed);
    }

#ifdef _WIN32
    void close_all_active_connections() {
        std::lock_guard lk(conn_mu_);
        for (auto& c : connections_) {
            if (c->client_sock != INVALID_SOCKET) shutdown(c->client_sock, SD_BOTH);
            if (c->remote_sock != INVALID_SOCKET) shutdown(c->remote_sock, SD_BOTH);
        }
    }

    bool start_proxy_listener(uint16_t port) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return false;
        int opt = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        {
            AppSettings cur_s = get_app_settings();
            if (cur_s.gt_allow_lan || cur_s.gt_bind_host == "0.0.0.0") {
                addr.sin_addr.s_addr = htonl(INADDR_ANY);
            } else if (!cur_s.gt_bind_host.empty() && inet_pton(AF_INET, cur_s.gt_bind_host.c_str(), &addr.sin_addr) == 1) {
                // bound to configured host
            } else {
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
        }
        addr.sin_port = htons(port);
        if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(s, SOMAXCONN) != 0) {
            closesocket(s);
            return false;
        }
        listen_sock_ = s;
        accept_thread_ = std::thread([this]() {
            while (running_.load(std::memory_order_acquire)) {
                sockaddr_in cli{};
                int clen = sizeof(cli);
                SOCKET cs = accept(listen_sock_, reinterpret_cast<sockaddr*>(&cli), &clen);
                if (cs == INVALID_SOCKET) break;
                uint16_t cli_port = ntohs(cli.sin_port);
                std::thread([this, cs, cli_port]() { handle_client(cs, cli_port); }).detach();
            }
        });
        return true;
    }

    void handle_client(SOCKET raw_cs, uint16_t cli_port) {
        UniqueSocket client(raw_cs);
        DWORD to = 30000;
        setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));

        std::string app_name;
        std::string proc_path;
        uint32_t pid = 0;
        bool is64 = true;
        resolve_local_client_process(cli_port, app_name, proc_path, pid, is64);

        uint8_t first = 0;
        if (recv(client.get(), reinterpret_cast<char*>(&first), 1, MSG_PEEK) <= 0) return;

        std::string target_host;
        uint16_t target_port = 0;
        bool is_socks5 = (first == 0x05);
        std::string http_initial_payload;
        bool is_http_connect = false;

        if (is_socks5) {
            uint8_t hdr[2] = {};
            if (!net::recv_exact(client.get(), hdr, 2) || hdr[0] != 0x05) return;
            std::vector<uint8_t> methods(hdr[1]);
            if (hdr[1] > 0 && !net::recv_exact(client.get(), methods.data(), hdr[1])) return;
            uint8_t sel[2] = {0x05, 0x00};
            if (!net::send_all(client.get(), sel, 2)) return;

            uint8_t req[4] = {};
            if (!net::recv_exact(client.get(), req, 4) || req[0] != 0x05 || req[1] != 0x01) {
                uint8_t rep[10] = {0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                net::send_all(client.get(), rep, 10);
                return;
            }
            if (req[3] == 0x01) {
                uint8_t ip4[4] = {};
                if (!net::recv_exact(client.get(), ip4, 4)) return;
                char ipbuf[INET_ADDRSTRLEN] = {};
                inet_ntop(AF_INET, ip4, ipbuf, sizeof(ipbuf));
                target_host = ipbuf;
            } else if (req[3] == 0x03) {
                uint8_t dlen = 0;
                if (!net::recv_exact(client.get(), &dlen, 1)) return;
                target_host.resize(dlen);
                if (dlen > 0 && !net::recv_exact(client.get(), target_host.data(), dlen)) return;
            } else if (req[3] == 0x04) {
                uint8_t ip6[16] = {};
                if (!net::recv_exact(client.get(), ip6, 16)) return;
                char ipbuf[INET6_ADDRSTRLEN] = {};
                inet_ntop(AF_INET6, ip6, ipbuf, sizeof(ipbuf));
                target_host = ipbuf;
            } else {
                return;
            }
            uint8_t pbuf[2] = {};
            if (!net::recv_exact(client.get(), pbuf, 2)) return;
            target_port = static_cast<uint16_t>((static_cast<uint16_t>(pbuf[0]) << 8) | pbuf[1]);
        } else {
            std::string req_hdr;
            char ch = 0;
            while (req_hdr.size() < 16384) {
                int n = recv(client.get(), &ch, 1, 0);
                if (n <= 0) return;
                req_hdr.push_back(ch);
                if (req_hdr.size() >= 4 && req_hdr.compare(req_hdr.size() - 4, 4, "\r\n\r\n") == 0) break;
            }
            size_t eol = req_hdr.find("\r\n");
            if (eol == std::string::npos) return;
            std::string line = req_hdr.substr(0, eol);
            std::istringstream ls(line);
            std::string method, uri, ver;
            ls >> method >> uri >> ver;
            if (method == "CONNECT") {
                is_http_connect = true;
                size_t col = uri.rfind(':');
                if (col == std::string::npos) return;
                target_host = uri.substr(0, col);
                try { target_port = static_cast<uint16_t>(std::stoi(uri.substr(col + 1))); } catch (...) { return; }
            } else {
                std::string rest = uri;
                if (rest.rfind("http://", 0) == 0) rest = rest.substr(7);
                size_t slash = rest.find('/');
                std::string hostport = (slash == std::string::npos) ? rest : rest.substr(0, slash);
                std::string path = (slash == std::string::npos) ? "/" : rest.substr(slash);
                size_t col = hostport.rfind(':');
                if (col != std::string::npos) {
                    target_host = hostport.substr(0, col);
                    try { target_port = static_cast<uint16_t>(std::stoi(hostport.substr(col + 1))); } catch (...) { target_port = 80; }
                } else {
                    target_host = hostport;
                    target_port = 80;
                }
                if (get_app_settings().gt_https_only) {
                    const char* rej = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
                    net::send_all(client.get(), rej, std::strlen(rej));
                    return;
                }
                http_initial_payload = method + " " + path + " " + ver + req_hdr.substr(eol);
            }
        }

        ProxifierProfile prof = rule_engine_.snapshot();
        AppSettings cur_cfg = get_app_settings();
        DpiConfig dpi_cfg = cur_cfg.to_dpi_config();
        bool from_singbox_tun = (AdapterMonitor::to_lower_copy(app_name) == "sing-box.exe");

        RuleEvaluationResult eval;
        if (from_singbox_tun) {
            // Arrived from VIRUS-TUN via virus-dpi outbound: apply GreenDPI + DoH directly out physical uplink
            eval.rule_name = cur_cfg.effective_adapter_name() + " [DPI]";
            eval.action_type = ActionType::DIRECT;
            eval.action_label = dpi_cfg.enabled ? "Direct (GreenDPI)" : "Direct";
        } else {
            auto is_up_fn = [this](const std::string& name) {
                std::string ex; uint32_t idx = 0;
                return adapter_monitor_.find_up_adapter(name, ex, idx);
            };
            eval = rule_engine_.evaluate(app_name, target_host, target_host, target_port, is_up_fn);
        }

        bool apply_dpi = false;
        if (eval.action_type == ActionType::DIRECT && dpi_cfg.enabled && !rule_engine_.is_direct_bypass()) {
            if (from_singbox_tun || eval.bind_interface.empty() || sb_detail::is_virus_dpi_adapter_ref(eval.bind_interface, cur_cfg)) {
                apply_dpi = true;
            }
        }

        auto lc = register_connection(app_name, pid, is64, target_host, target_port, eval.rule_name,
                                      (apply_dpi && eval.action_label.find("DPI") == std::string::npos) ? (eval.action_label + " [DPI]") : eval.action_label,
                                      "TCP", proc_path);
        std::string app_tag = app_name + (is64 ? " *64" : "") + (pid ? " (" + std::to_string(pid) + ")" : "");
        std::string target_str = target_host + ":" + std::to_string(target_port);

        if (eval.action_type == ActionType::BLOCK) {
            if (is_socks5) {
                uint8_t rep[10] = {0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                net::send_all(client.get(), rep, 10);
            } else if (is_http_connect) {
                const char* forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
                net::send_all(client.get(), forbidden, std::strlen(forbidden));
            }
            finish_connection(lc, ConnStatus::BLOCKED, "Blocked by rule " + eval.rule_name);
            add_log(LogSeverity::NORMAL, 3, app_tag + " - " + target_str + " blocked by rule \"" + eval.rule_name + "\"");
            return;
        }

        uint32_t bind_if = adapter_monitor_.active_uplink_if_index();
        if (bind_if == 0) {
            adapter_monitor_.refresh_now();
            bind_if = adapter_monitor_.active_uplink_if_index();
        }
        if (!eval.bind_interface.empty() && !sb_detail::is_virus_dpi_adapter_ref(eval.bind_interface, cur_cfg)) {
            std::string ex; uint32_t custom_if = 0;
            if (adapter_monitor_.find_up_adapter(eval.bind_interface, ex, custom_if)) bind_if = custom_if;
        }
        std::string err;
        std::string used_desc = (apply_dpi && eval.action_label.find("DPI") == std::string::npos) ? (eval.action_label + " [DPI]") : eval.action_label;
        UniqueSocket remote;

        if (eval.action_type == ActionType::DIRECT) {
            std::vector<std::string> dial_targets;
            if (cur_cfg.doh_enabled && !EncryptedDnsResolver::is_ipv4_literal(target_host) && !EncryptedDnsResolver::is_localhost_name(target_host)) {
                dial_targets = doh_resolver_.resolve_ipv4_all(target_host);
            }
            if (dial_targets.empty()) {
                dial_targets.push_back(target_host);
            } else if (!cur_cfg.gt_strict_encrypted_dns) {
                dial_targets.push_back(target_host);
            }
            for (size_t ti = 0; ti < dial_targets.size(); ++ti) {
                int attempt_to = (dial_targets.size() > 1 && ti + 1 < dial_targets.size()) ? 4500 : 8000;
                remote = net::connect_tcp(dial_targets[ti], target_port, bind_if, attempt_to, err);
                if (remote.valid()) break;
            }
        } else if (eval.action_type == ActionType::PROXY) {
            if (const auto* px = prof.find_proxy(eval.action_id)) {
                remote = net::connect_via_proxy(*px, target_host, target_port, bind_if, 8000, err);
                if (!remote.valid() && prof.options.auto_failover_to_direct) {
                    add_log(LogSeverity::VERBOSE, 3, app_tag + " - proxy failed (" + err + "), smart auto-failover -> Direct");
                    remote = net::connect_tcp(target_host, target_port, bind_if, 8000, err);
                    if (remote.valid()) used_desc = "Direct (Failover)";
                }
            } else {
                err = "Proxy ID #" + std::to_string(eval.action_id) + " not found";
            }
        } else if (eval.action_type == ActionType::CHAIN) {
            if (const auto* ch = prof.find_chain(eval.action_id)) {
                remote = net::connect_via_chain(*ch, prof, target_host, target_port, bind_if, 8000, rr_counter_, used_desc, err);
            } else {
                err = "Chain ID #" + std::to_string(eval.action_id) + " not found";
            }
        }

        if (!remote.valid()) {
            if (is_socks5) {
                uint8_t rep[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                net::send_all(client.get(), rep, 10);
            } else if (is_http_connect) {
                const char* badgw = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
                net::send_all(client.get(), badgw, std::strlen(badgw));
            }
            finish_connection(lc, ConnStatus::FAILED, err);
            add_log(LogSeverity::ERR, 3, app_tag + " - " + target_str + " error : " + err);
            return;
        }

        if (is_socks5) {
            uint8_t ok_rep[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            if (!net::send_all(client.get(), ok_rep, 10)) { finish_connection(lc, ConnStatus::FAILED, "Client disconnected"); return; }
        } else if (is_http_connect) {
            const char* ok_http = "HTTP/1.1 200 Connection Established\r\n\r\n";
            if (!net::send_all(client.get(), ok_http, std::strlen(ok_http))) { finish_connection(lc, ConnStatus::FAILED, "Client disconnected"); return; }
        } else if (!http_initial_payload.empty()) {
            bool did_split = false;
            bool ok_fwd = apply_dpi
                ? DpiEngine::send_payload_with_dpi(remote.get(), reinterpret_cast<const uint8_t*>(http_initial_payload.data()), http_initial_payload.size(), dpi_cfg, did_split)
                : net::send_all(remote.get(), http_initial_payload.data(), http_initial_payload.size());
            if (!ok_fwd) {
                finish_connection(lc, ConnStatus::FAILED, "Initial HTTP forward failed");
                return;
            }
            if (did_split) dpi_splits_count_.fetch_add(1, std::memory_order_relaxed);
            lc->rec.bytes_sent += http_initial_payload.size();
            total_sent_.fetch_add(http_initial_payload.size(), std::memory_order_relaxed);
            interval_sent_.fetch_add(http_initial_payload.size(), std::memory_order_relaxed);
        }

        {
            std::lock_guard lk(conn_mu_);
            lc->rec.status = ConnStatus::ACTIVE;
            lc->rec.action_desc = used_desc;
            lc->client_sock = client.get();
            lc->remote_sock = remote.get();
        }
        int col_k = (eval.action_type == ActionType::DIRECT) ? 1 : 2;
        if (!cur_cfg.gt_silent_mode) {
            add_log(LogSeverity::NORMAL, col_k, app_tag + " - " + target_str + " open through " + used_desc + " (Rule: " + eval.rule_name + ")");
        }

        BOOL c_ka = TRUE;
        setsockopt(client.get(), SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&c_ka), sizeof(c_ka));
        std::vector<char> buf(65536);
        bool first_client_chunk = http_initial_payload.empty();
        bool client_eof = false;
        bool remote_eof = false;

        while (running_.load(std::memory_order_acquire) && !(client_eof && remote_eof)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            if (!client_eof) FD_SET(client.get(), &rfds);
            if (!remote_eof) FD_SET(remote.get(), &rfds);
            timeval tv{1, 0};
            int sr = select(0, &rfds, nullptr, nullptr, &tv);
            if (sr < 0) break;
            if (sr == 0) continue;

            if (!client_eof && FD_ISSET(client.get(), &rfds)) {
                int n = recv(client.get(), buf.data(), static_cast<int>(buf.size()), 0);
                if (n < 0) break;
                if (n == 0) {
                    // Graceful TCP half-close: propagate FIN to remote while letting remote drain (#46)
                    client_eof = true;
                    shutdown(remote.get(), SD_SEND);
                } else {
                    size_t payload_len = static_cast<size_t>(n);
                    bool send_ok = false;
                    if (first_client_chunk && apply_dpi) {
                        // Reassemble multi-segment Post-Quantum TLS ClientHello (e.g. Chrome X25519MLKEM768 ~1.8KB)
                        // so SNI-midpoint fragmentation always sees the full ClientHello even across MSS boundaries (#45)
                        size_t expected_tls = DpiEngine::expected_tls_client_hello_size(
                            reinterpret_cast<const uint8_t*>(buf.data()), payload_len);
                        if (expected_tls > payload_len && expected_tls <= buf.size()) {
                            auto t_start = std::chrono::steady_clock::now();
                            bool got_more = false;
                            while (payload_len < expected_tls && running_.load(std::memory_order_acquire)) {
                                auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t_start).count();
                                if (elapsed_ms >= 500) break;
                                fd_set tfds;
                                FD_ZERO(&tfds);
                                FD_SET(client.get(), &tfds);
                                timeval ttv{0, 150000};
                                if (select(0, &tfds, nullptr, nullptr, &ttv) <= 0) break;
                                int m = recv(client.get(), buf.data() + payload_len,
                                             static_cast<int>(expected_tls - payload_len), 0);
                                if (m <= 0) break;
                                payload_len += static_cast<size_t>(m);
                                got_more = true;
                            }
                            if (got_more) pq_clienthello_reassembled_.fetch_add(1, std::memory_order_relaxed);
                        }
                        bool did_split = false;
                        send_ok = DpiEngine::send_payload_with_dpi(
                            remote.get(), reinterpret_cast<const uint8_t*>(buf.data()), payload_len, dpi_cfg, did_split);
                        if (did_split) dpi_splits_count_.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        send_ok = net::send_all(remote.get(), buf.data(), payload_len);
                    }
                    first_client_chunk = false;
                    if (!send_ok) break;
                    lc->rec.bytes_sent += payload_len;
                    total_sent_.fetch_add(payload_len, std::memory_order_relaxed);
                    interval_sent_.fetch_add(payload_len, std::memory_order_relaxed);
                }
            }
            if (!remote_eof && FD_ISSET(remote.get(), &rfds)) {
                int n = recv(remote.get(), buf.data(), static_cast<int>(buf.size()), 0);
                if (n < 0) break;
                if (n == 0) {
                    // Graceful TCP half-close: propagate FIN to client while letting client drain (#46)
                    remote_eof = true;
                    shutdown(client.get(), SD_SEND);
                } else {
                    if (!net::send_all(client.get(), buf.data(), static_cast<size_t>(n))) break;
                    lc->rec.bytes_recv += static_cast<uint64_t>(n);
                    total_recv_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                    interval_recv_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                }
            }
        }

        finish_connection(lc, ConnStatus::CLOSED);
        if (!cur_cfg.gt_silent_mode) {
            add_log(LogSeverity::NORMAL, 4, app_tag + " - " + target_str + " close, " +
                    std::to_string(lc->rec.bytes_sent) + " bytes sent, " +
                    std::to_string(lc->rec.bytes_recv) + " bytes received");
        }
    }

    // Syncs real system-wide TUN connections & traffic from Sing-box Clash API into VIRUS live GUI
    void poll_singbox_telemetry() {
        std::vector<ClashConnSnapshot> snap;
        uint64_t up_tot = 0, dn_tot = 0;
        if (!singbox_.poll_clash_connections(snap, up_tot, dn_tot)) return;

        // Track TUN byte deltas for live Traffic Graph & Statistics
        if (up_tot >= last_clash_up_) {
            uint64_t du = up_tot - last_clash_up_;
            if (du > 0) {
                total_sent_.fetch_add(du, std::memory_order_relaxed);
                interval_sent_.fetch_add(du, std::memory_order_relaxed);
            }
        }
        if (dn_tot >= last_clash_dn_) {
            uint64_t dd = dn_tot - last_clash_dn_;
            if (dd > 0) {
                total_recv_.fetch_add(dd, std::memory_order_relaxed);
                interval_recv_.fetch_add(dd, std::memory_order_relaxed);
            }
        }
        last_clash_up_ = up_tot;
        last_clash_dn_ = dn_tot;

        ProxifierProfile cur_prof = rule_engine_.snapshot();
        AppSettings cur_set = get_app_settings();
        std::string uplink_name = singbox_.active_uplink_name();
        auto ad_tags = singbox_.active_adapter_tags();
        std::set<std::string> seen_ids;
        for (const auto& c : snap) {
            seen_ids.insert(c.id);
            auto it = clash_conns_.find(c.id);
            if (it == clash_conns_.end()) {
                std::string clean_rule = format_clash_rule_display(c.rule_name, c.app_name, cur_prof);
                std::string act = format_clash_outbound_display(c.outbound, cur_prof, cur_set, uplink_name, ad_tags);
                auto lc = register_connection(c.app_name, 0, false, c.target_host, c.target_port, clean_rule, act, c.network, c.process_path);
                lc->clash_id = c.id;
                {
                    std::lock_guard lk(conn_mu_);
                    lc->rec.status = ConnStatus::ACTIVE;
                    lc->rec.bytes_sent = c.upload;
                    lc->rec.bytes_recv = c.download;
                }
                clash_conns_[c.id] = lc;
                int ck = (c.outbound == "direct") ? 1 : 2;
                if (!cur_set.gt_silent_mode) {
                    add_log(LogSeverity::NORMAL, ck, c.app_name + " - " + c.target_host + ":" + std::to_string(c.target_port) +
                            " [" + c.network + "] open through " + act + " (Rule: " + clean_rule + ")");
                }
            } else {
                std::lock_guard lk(conn_mu_);
                it->second->rec.bytes_sent = c.upload;
                it->second->rec.bytes_recv = c.download;
            }
        }

        // Mark vanished TUN connections as closed
        for (auto it = clash_conns_.begin(); it != clash_conns_.end(); ) {
            if (seen_ids.find(it->first) == seen_ids.end()) {
                auto lc = it->second;
                finish_connection(lc, ConnStatus::CLOSED);
                add_log(LogSeverity::VERBOSE, 4, lc->rec.app_name + " - " + lc->rec.target_host + ":" +
                        std::to_string(lc->rec.target_port) + " close, " +
                        std::to_string(lc->rec.bytes_sent) + " bytes sent, " +
                        std::to_string(lc->rec.bytes_recv) + " bytes received");
                it = clash_conns_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void bandwidth_sampler_loop() {
        while (running_.load(std::memory_order_acquire)) {
            for (int i = 0; i < 10 && running_.load(std::memory_order_acquire); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (i == 4 || i == 9) poll_singbox_telemetry();
            }
            if (!running_.load(std::memory_order_acquire)) break;
            uint64_t s = interval_sent_.exchange(0, std::memory_order_relaxed);
            uint64_t r = interval_recv_.exchange(0, std::memory_order_relaxed);
            TrafficSample ts;
            ts.in_kbps = static_cast<double>(r) / 1024.0;
            ts.out_kbps = static_cast<double>(s) / 1024.0;
            std::lock_guard lk(traffic_mu_);
            traffic_history_.push_back(ts);
            while (traffic_history_.size() > TRAFFIC_HISTORY_SAMPLES) traffic_history_.pop_front();
        }
    }

    // Lightweight local HTTP telemetry & hot-reload control API (127.0.0.1:19091)
    void start_control_listener(uint16_t port) {
        if (port == 0) return;
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return;
        int opt = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(s, 16) != 0) {
            closesocket(s);
            return;
        }
        control_sock_ = s;
        control_thread_ = std::thread([this]() {
            while (running_.load(std::memory_order_acquire)) {
                SOCKET cs = accept(control_sock_, nullptr, nullptr);
                if (cs == INVALID_SOCKET) break;
                handle_control_request(cs);
            }
        });
    }

    void handle_control_request(SOCKET raw_cs) {
        UniqueSocket cs(raw_cs);
        DWORD to = 5000;
        setsockopt(cs.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
        std::string req;
        char buf[4096];
        int n = recv(cs.get(), buf, sizeof(buf) - 1, 0);
        if (n <= 0) return;
        req.assign(buf, static_cast<size_t>(n));
        size_t hdr_end = req.find("\r\n\r\n");
        std::string body;
        if (hdr_end != std::string::npos) {
            body = req.substr(hdr_end + 4);
            size_t clp = req.find("Content-Length:");
            if (clp == std::string::npos) clp = req.find("content-length:");
            if (clp != std::string::npos && clp < hdr_end) {
                size_t cl = 0;
                try { cl = static_cast<size_t>(std::stoul(req.substr(clp + 15))); } catch (...) {}
                while (body.size() < cl) {
                    int m = recv(cs.get(), buf, sizeof(buf), 0);
                    if (m <= 0) break;
                    body.append(buf, static_cast<size_t>(m));
                }
            }
        }

        std::ostringstream resp_json;
        int code = 200;
        if (req.rfind("GET /api/status", 0) == 0) {
            auto st = get_stats();
            auto stb = get_stability();
            auto prof = get_profile();
            resp_json << "{"
                      << "\"version\":\"" << VIRUS_VERSION << "\","
                      << "\"profile_name\":\"" << sb_detail::json_escape(prof.profile_name) << "\","
                      << "\"rule_generation\":" << rule_engine_.generation() << ","
                      << "\"direct_bypass\":" << (is_direct_bypass() ? "true" : "false") << ","
                      << "\"singbox_running\":" << (singbox_.is_running() ? "true" : "false") << ","
                      << "\"singbox_pid\":" << singbox_.child_pid() << ","
                      << "\"virus_tun_up\":" << (adapter_monitor_.has_virus_tun_up() ? "true" : "false") << ","
                      << "\"active_uplink_if\":" << adapter_monitor_.active_uplink_if_index() << ","
                      << "\"active_connections\":" << st.active_connections << ","
                      << "\"total_connections\":" << st.total_connections << ","
                      << "\"failed_connections\":" << st.failed_connections << ","
                      << "\"blocked_connections\":" << st.blocked_connections << ","
                      << "\"total_sent_bytes\":" << st.total_sent_bytes << ","
                      << "\"total_recv_bytes\":" << st.total_recv_bytes << ","
                      << "\"private_mb\":" << std::fixed << std::setprecision(2) << stb.private_mb << ","
                      << "\"working_set_mb\":" << stb.working_set_mb << ","
                      << "\"handles\":" << stb.handle_count << ","
                      << "\"gdi_objects\":" << stb.gdi_objects << ","
                      << "\"user_objects\":" << stb.user_objects << ","
                      << "\"dpi_enabled\":" << (get_app_settings().dpi_enabled ? "true" : "false") << ","
                      << "\"dpi_splits\":" << dpi_splits_count_.load(std::memory_order_relaxed) << ","
                      << "\"pq_clienthello_reassembled\":" << pq_clienthello_reassembled_.load(std::memory_order_relaxed) << ","
                      << "\"power_resume_count\":" << power_resume_count_.load(std::memory_order_relaxed) << ","
                      << "\"doh_enabled\":" << (get_app_settings().doh_enabled ? "true" : "false") << ","
                      << "\"adapter_name\":\"" << sb_detail::json_escape(get_app_settings().effective_adapter_name()) << "\","
                      << "\"adapter_stack\":\"" << sb_detail::json_escape(get_app_settings().adapter_stack) << "\","
                      << "\"adapter_mtu\":" << get_app_settings().adapter_mtu << ","
                      << "\"privilege_level\":\"" << privilege_level_name(PrivilegeManager::instance().active_level()) << "\","
                      << "\"privilege_badge\":\"" << sb_detail::json_escape(PrivilegeManager::instance().active_badge_text()) << "\","
                      << "\"is_elevated\":" << (is_process_elevated() ? "true" : "false") << ","
                      << "\"close_to_tray\":" << (get_app_settings().close_to_tray ? "true" : "false") << ","
                      << "\"minimize_to_tray\":" << (get_app_settings().minimize_to_tray ? "true" : "false") << ","
                      << "\"gt_dns_mode\":\"" << sb_detail::json_escape(get_app_settings().gt_dns_mode) << "\","
                      << "\"gt_https_only\":" << (get_app_settings().gt_https_only ? "true" : "false") << ","
                      << "\"gt_allow_lan\":" << (get_app_settings().gt_allow_lan ? "true" : "false") << ","
                      << "\"gt_strict_encrypted_dns\":" << (get_app_settings().gt_strict_encrypted_dns ? "true" : "false") << ","
                      << "\"gt_dns_cache_size\":" << get_app_settings().gt_dns_cache_size << ","
                      << "\"gt_ip_family\":\"" << sb_detail::json_escape(get_app_settings().gt_ip_family) << "\","
                      << "\"app_icons_count\":" << ui_app_icons_count_.load() << "," << "\"zero_wfp_kernel_driver\":true"
                      << "}";
        } else if (req.rfind("GET /api/connections", 0) == 0) {
            auto conns = get_connections_snapshot();
            resp_json << "{\"connections\":[";
            for (size_t i = 0; i < conns.size() && i < 100; ++i) {
                if (i) resp_json << ",";
                const auto& c = conns[i];
                resp_json << "{\"app\":\"" << sb_detail::json_escape(c.app_name) << "\","
                          << "\"path\":\"" << sb_detail::json_escape(c.process_path) << "\","
                          << "\"target\":\"" << sb_detail::json_escape(c.target_host) << ":" << c.target_port << "\","
                          << "\"rule\":\"" << sb_detail::json_escape(c.rule_name) << "\","
                          << "\"action\":\"" << sb_detail::json_escape(c.action_desc) << "\","
                          << "\"proto\":\"" << sb_detail::json_escape(c.protocol) << "\"}";
            }
            resp_json << "]}";
        } else if (req.rfind("POST /api/profile", 0) == 0) {
            ProxifierProfile next;
            if (parse_ppx_xml(body, next)) {
                apply_profile(next, false, false);
                resp_json << "{\"ok\":true,\"generation\":" << rule_engine_.generation() << "}";
            } else {
                code = 400;
                resp_json << "{\"ok\":false,\"error\":\"Invalid PPX XML\"}";
            }
        } else if (req.rfind("POST /api/bypass/on", 0) == 0) {
            set_direct_bypass(true, false);
            resp_json << "{\"ok\":true,\"direct_bypass\":true}";
        } else if (req.rfind("POST /api/bypass/off", 0) == 0) {
            set_direct_bypass(false, false);
            resp_json << "{\"ok\":true,\"direct_bypass\":false}";
        } else if (req.rfind("POST /api/power/resume", 0) == 0) {
            on_system_resume(/*bypass_debounce=*/true);
            resp_json << "{\"ok\":true,\"triggered\":true}";
        } else if (req.rfind("POST /api/privilege/", 0) == 0) {
            size_t sp = req.find(' ', 20);
            std::string target_s = (sp == std::string::npos) ? req.substr(20) : req.substr(20, sp - 20);
            PrivilegeLevel tgt = parse_privilege_level(target_s);
            auto pr = PrivilegeManager::instance().switch_to(tgt);
            if (pr.ok) {
                AppSettings s = get_app_settings();
                s.privilege_level = privilege_level_name(pr.active);
                {
                    std::lock_guard lk(settings_mu_);
                    app_settings_.privilege_level = s.privilege_level;
                }
                save_app_settings(exe_dir_, s);
                add_log(LogSeverity::NORMAL, 5, "[Privilege] " + pr.message);
            } else {
                add_log(LogSeverity::ERR, 3, "[Privilege] " + pr.message);
            }
            resp_json << "{\"ok\":" << (pr.ok ? "true" : "false")
                      << ",\"needs_uac\":" << (pr.needs_uac ? "true" : "false")
                      << ",\"active\":\"" << privilege_level_name(pr.active) << "\""
                      << ",\"badge\":\"" << sb_detail::json_escape(PrivilegeManager::instance().active_badge_text()) << "\""
                      << ",\"message\":\"" << sb_detail::json_escape(pr.message) << "\"}";
        } else {
            code = 404;
            resp_json << "{\"error\":\"not_found\"}";
        }

        std::string b = resp_json.str();
        std::ostringstream http;
        http << "HTTP/1.1 " << code << (code == 200 ? " OK" : " Error") << "\r\n"
             << "Content-Type: application/json\r\n"
             << "Content-Length: " << b.size() << "\r\n"
             << "Connection: close\r\n\r\n" << b;
        std::string hs = http.str();
        net::send_all(cs.get(), hs.data(), hs.size());
    }
#endif

    RuleEngine rule_engine_;
    AdapterMonitor adapter_monitor_;
    SingBoxBridge singbox_;
    mutable std::mutex settings_mu_;
    AppSettings app_settings_;
    EncryptedDnsResolver doh_resolver_;
    std::atomic<uint64_t> dpi_splits_count_{0};
    std::atomic<uint64_t> pq_clienthello_reassembled_{0};
    std::atomic<uint64_t> power_resume_count_{0};
    std::atomic<int64_t> last_resume_ms_{0};
    std::atomic<bool> resume_in_progress_{false};
    std::string exe_dir_;
    uint16_t control_port_ = DEFAULT_CONTROL_API_PORT;
    std::chrono::steady_clock::time_point start_tp_;

    std::atomic<bool> running_{false};
    std::atomic<int> output_level_{static_cast<int>(LogSeverity::NORMAL)};
    std::atomic<uint64_t> conn_id_seq_{0};
    std::atomic<uint64_t> log_seq_{0};
    std::atomic<uint64_t> rr_counter_{0};

    std::atomic<uint64_t> active_conns_{0};
    std::atomic<uint64_t> total_conns_{0};
    std::atomic<uint64_t> failed_conns_{0};
    std::atomic<uint64_t> blocked_conns_{0};
    std::atomic<uint64_t> total_sent_{0};
    std::atomic<uint64_t> total_recv_{0};
    std::atomic<uint64_t> interval_sent_{0};
    std::atomic<uint64_t> interval_recv_{0};
    std::atomic<int> ui_app_icons_count_{0};

    mutable std::mutex conn_mu_;
    std::deque<std::shared_ptr<LiveConn>> connections_;
    std::map<std::string, std::shared_ptr<LiveConn>> clash_conns_;
    uint64_t last_clash_up_ = 0;
    uint64_t last_clash_dn_ = 0;

    mutable std::mutex log_mu_;
    std::deque<LogEntry> logs_;

    std::mutex log_file_mu_;
    bool log_to_file_ = false;
    std::string log_file_path_;
    std::ofstream log_file_;

    mutable std::mutex traffic_mu_;
    std::deque<TrafficSample> traffic_history_;

#ifdef _WIN32
    SOCKET listen_sock_ = INVALID_SOCKET;
    SOCKET control_sock_ = INVALID_SOCKET;
    std::thread accept_thread_;
    std::thread control_thread_;
    std::thread sampler_thread_;
#endif
};

} // namespace virus
