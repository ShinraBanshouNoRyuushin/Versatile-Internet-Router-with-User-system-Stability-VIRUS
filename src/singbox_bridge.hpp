#pragma once
#include "ppx_config.hpp"
#include "version.hpp"
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace virus {

inline std::string generate_singbox_config_json(const ProxifierProfile& prof) {
    std::ostringstream os;
    os << "{\n"
       << "  \"log\": {\n"
       << "    \"level\": \"warn\",\n"
       << "    \"timestamp\": true\n"
       << "  },\n"
       << "  \"inbounds\": [\n"
       << "    {\n"
       << "      \"type\": \"tun\",\n"
       << "      \"tag\": \"virus-tun\",\n"
       << "      \"interface_name\": \"" << VIRUS_TUN_NAME << "\",\n"
       << "      \"address\": [\"172.19.0.1/30\"],\n"
       << "      \"mtu\": 1420,\n"
       << "      \"auto_route\": true,\n"
       << "      \"strict_route\": false,\n"
       << "      \"stack\": \"gvisor\",\n"
       << "      \"route_exclude_address\": [\n"
       << "        \"127.0.0.0/8\",\n"
       << "        \"10.0.0.0/8\",\n"
       << "        \"172.16.0.0/12\",\n"
       << "        \"192.168.0.0/16\",\n"
       << "        \"169.254.0.0/16\"\n"
       << "      ]\n"
       << "    }\n"
       << "  ],\n"
       << "  \"outbounds\": [\n"
       << "    {\n"
       << "      \"type\": \"socks\",\n"
       << "      \"tag\": \"virus-router\",\n"
       << "      \"server\": \"127.0.0.1\",\n"
       << "      \"server_port\": " << prof.options.local_proxy_port << ",\n"
       << "      \"version\": \"5\"\n"
       << "    },\n"
       << "    {\n"
       << "      \"type\": \"direct\",\n"
       << "      \"tag\": \"direct\"\n"
       << "    }\n"
       << "  ],\n"
       << "  \"route\": {\n"
       << "    \"auto_detect_interface\": true,\n"
       << "    \"rules\": [\n"
       << "      {\n"
       << "        \"process_name\": [\"VIRUS.exe\", \"sing-box.exe\"],\n"
       << "        \"outbound\": \"direct\"\n"
       << "      },\n"
       << "      {\n"
       << "        \"ip_is_private\": true,\n"
       << "        \"outbound\": \"direct\"\n"
       << "      }\n"
       << "    ],\n"
       << "    \"final\": \"virus-router\"\n"
       << "  },\n"
       << "  \"experimental\": {\n"
       << "    \"clash_api\": {\n"
       << "      \"external_controller\": \"127.0.0.1:" << prof.options.singbox_clash_port << "\"\n"
       << "    }\n"
       << "  }\n"
       << "}\n";
    return os.str();
}

class SingBoxBridge {
public:
    using LogCallback = std::function<void(int level, const std::string& msg)>;

    SingBoxBridge() = default;
    ~SingBoxBridge() { stop(); }

    void set_log_callback(LogCallback cb) {
        std::lock_guard lk(cb_mu_);
        log_cb_ = std::move(cb);
    }

    static std::string find_binary(const std::string& exe_dir, const std::string& filename) {
        namespace fs = std::filesystem;
        std::vector<fs::path> candidates = {
            fs::path(exe_dir) / filename,
            fs::path(exe_dir) / "bin" / filename,
            fs::current_path() / filename,
            fs::current_path() / "bin" / filename
        };
        for (const auto& p : candidates) {
            std::error_code ec;
            if (fs::exists(p, ec) && fs::is_regular_file(p, ec)) {
                return p.string();
            }
        }
        return {};
    }

    bool start(const ProxifierProfile& prof, const std::string& exe_dir) {
        stop();
        exe_dir_ = exe_dir;
        config_path_ = (std::filesystem::path(exe_dir) / "singbox_runtime.json").string();

        if (!prof.options.tun_enabled) {
            set_status("TUN Disabled (Mixed Proxy Mode Active)");
            emit_log(1, "[Sing-box] TUN disabled by profile — operating in User-Space Mixed Proxy mode on 127.0.0.1:" +
                        std::to_string(prof.options.local_proxy_port));
            return false;
        }

        singbox_exe_ = find_binary(exe_dir, "sing-box.exe");
        std::string wintun = find_binary(exe_dir, "wintun.dll");
        if (singbox_exe_.empty()) {
            set_status("sing-box.exe not found (Mixed Proxy Mode Active)");
            emit_log(2, "[Sing-box] sing-box.exe not found in app/bin directory — staying active in Mixed Proxy mode (127.0.0.1:" +
                        std::to_string(prof.options.local_proxy_port) + ")");
            return false;
        }

        // Write clean runtime JSON
        {
            std::ofstream f(config_path_, std::ios::binary | std::ios::trunc);
            if (!f) {
                set_status("Config write failed");
                return false;
            }
            std::string js = generate_singbox_config_json(prof);
            f.write(js.data(), static_cast<std::streamsize>(js.size()));
        }

        emit_log(1, "[Sing-box] Starting user-space gVisor L3 TUN (" + std::string(VIRUS_TUN_NAME) +
                    ", wintun=" + (wintun.empty() ? "system-search" : "bundled") + ", zero custom WFP driver)");

        want_running_.store(true, std::memory_order_release);
        if (!spawn_once()) {
            want_running_.store(false, std::memory_order_release);
            return false;
        }

        // Always-up watchdog thread
        watchdog_ = std::thread([this]() {
            int rapid_restarts = 0;
            while (want_running_.load(std::memory_order_acquire)) {
#ifdef _WIN32
                HANDLE proc = nullptr;
                {
                    std::lock_guard lk(proc_mu_);
                    proc = proc_handle_;
                }
                if (proc) {
                    DWORD wr = WaitForSingleObject(proc, 400);
                    if (wr == WAIT_OBJECT_0 && want_running_.load(std::memory_order_acquire)) {
                        DWORD code = 0;
                        GetExitCodeProcess(proc, &code);
                        close_handles();
                        ++rapid_restarts;
                        if (rapid_restarts <= 3) {
                            emit_log(2, "[Sing-box Watchdog] Process exited (code=" + std::to_string(code) +
                                        ") — auto-restarting to keep VIRUS always active (attempt " + std::to_string(rapid_restarts) + "/3)");
                            std::this_thread::sleep_for(std::chrono::milliseconds(800));
                            if (want_running_.load(std::memory_order_acquire)) spawn_once();
                        } else {
                            set_status("TUN Standby (Needs Admin) — Mixed Proxy Active");
                            emit_log(2, "[Sing-box Watchdog] TUN could not stay up (requires Administrator for Wintun). VIRUS remains 100% active in Mixed Proxy mode.");
                            break;
                        }
                    }
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(300));
                }
#else
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
#endif
            }
        });
        return true;
    }

    void stop() {
        want_running_.store(false, std::memory_order_release);
        terminate_child();
        if (watchdog_.joinable()) watchdog_.join();
        close_handles();
        set_status("Stopped");
    }

    bool is_running() const {
        return child_pid_.load(std::memory_order_acquire) != 0;
    }

    uint32_t child_pid() const {
        return child_pid_.load(std::memory_order_acquire);
    }

    std::string status_text() const {
        std::lock_guard lk(st_mu_);
        return status_text_;
    }

private:
    void set_status(const std::string& s) {
        std::lock_guard lk(st_mu_);
        status_text_ = s;
    }

    void emit_log(int level, const std::string& msg) {
        LogCallback cb;
        {
            std::lock_guard lk(cb_mu_);
            cb = log_cb_;
        }
        if (cb) cb(level, msg);
    }

    bool spawn_once() {
#ifdef _WIN32
        std::lock_guard lk(proc_mu_);
        if (!job_handle_) {
            job_handle_ = CreateJobObjectW(nullptr, nullptr);
            if (job_handle_) {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
                jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(job_handle_, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
            }
        }

        std::string cmd_utf8 = "\"" + singbox_exe_ + "\" run -c \"" + config_path_ + "\"";
        int wlen = MultiByteToWideChar(CP_UTF8, 0, cmd_utf8.c_str(), -1, nullptr, 0);
        std::wstring cmd_w(static_cast<size_t>(wlen), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, cmd_utf8.c_str(), -1, cmd_w.data(), wlen);

        int dlen = MultiByteToWideChar(CP_UTF8, 0, exe_dir_.c_str(), -1, nullptr, 0);
        std::wstring dir_w(static_cast<size_t>(dlen), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, exe_dir_.c_str(), -1, dir_w.data(), dlen);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};

        BOOL ok = CreateProcessW(nullptr, cmd_w.data(), nullptr, nullptr, FALSE,
                                 CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, dir_w.c_str(), &si, &pi);
        if (!ok) {
            set_status("Spawn Failed (Mixed Proxy Active)");
            emit_log(2, "[Sing-box] CreateProcess failed (err=" + std::to_string(GetLastError()) + ")");
            return false;
        }
        if (job_handle_) AssignProcessToJobObject(job_handle_, pi.hProcess);
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);

        proc_handle_ = pi.hProcess;
        child_pid_.store(pi.dwProcessId, std::memory_order_release);
        set_status("Active (TUN VIRUS-TUN + gVisor, PID " + std::to_string(pi.dwProcessId) + ")");
        emit_log(1, "[Sing-box] Engine ACTIVE (PID " + std::to_string(pi.dwProcessId) + ", JobObject-guarded, 0 custom kernel drivers)");
        return true;
#else
        return false;
#endif
    }

    void terminate_child() {
#ifdef _WIN32
        std::lock_guard lk(proc_mu_);
        if (proc_handle_) {
            TerminateProcess(proc_handle_, 0);
            WaitForSingleObject(proc_handle_, 2000);
        }
        child_pid_.store(0, std::memory_order_release);
#endif
    }

    void close_handles() {
#ifdef _WIN32
        std::lock_guard lk(proc_mu_);
        if (proc_handle_) { CloseHandle(proc_handle_); proc_handle_ = nullptr; }
        if (job_handle_)  { CloseHandle(job_handle_);  job_handle_ = nullptr; }
        child_pid_.store(0, std::memory_order_release);
#endif
    }

    std::string exe_dir_;
    std::string singbox_exe_;
    std::string config_path_;
    std::atomic<bool> want_running_{false};
    std::atomic<uint32_t> child_pid_{0};
    std::thread watchdog_;
    mutable std::mutex st_mu_;
    std::string status_text_ = "Initializing";
    std::mutex cb_mu_;
    LogCallback log_cb_;

#ifdef _WIN32
    std::mutex proc_mu_;
    HANDLE proc_handle_ = nullptr;
    HANDLE job_handle_ = nullptr;
#endif
};

} // namespace virus
