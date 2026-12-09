#pragma once

#include <algorithm>
#include <cctype>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#endif

namespace virus {

enum class PrivilegeLevel : int {
    Admin            = 0,
    System           = 1,
    TrustedInstaller = 2
};

inline std::string privilege_level_name(PrivilegeLevel lvl) {
    switch (lvl) {
        case PrivilegeLevel::Admin:            return "admin";
        case PrivilegeLevel::System:           return "system";
        case PrivilegeLevel::TrustedInstaller: return "trustedinstaller";
    }
    return "admin";
}

inline const char* privilege_level_short(PrivilegeLevel lvl) {
    switch (lvl) {
        case PrivilegeLevel::Admin:            return "Admin";
        case PrivilegeLevel::System:           return "SYSTEM";
        case PrivilegeLevel::TrustedInstaller: return "TI";
    }
    return "Admin";
}

inline const wchar_t* privilege_level_label_w(PrivilegeLevel lvl) {
    switch (lvl) {
        case PrivilegeLevel::Admin:            return L"Administrator";
        case PrivilegeLevel::System:           return L"NT AUTHORITY\\SYSTEM";
        case PrivilegeLevel::TrustedInstaller: return L"NT SERVICE\\TrustedInstaller";
    }
    return L"Administrator";
}

inline PrivilegeLevel parse_privilege_level(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (s == "system" || s == "sys" || s == "1") return PrivilegeLevel::System;
    if (s == "trustedinstaller" || s == "ti" || s == "trusted_installer" || s == "2") return PrivilegeLevel::TrustedInstaller;
    return PrivilegeLevel::Admin;
}

struct PrivilegeSwitchResult {
    bool           ok        = false;
    bool           needs_uac = false;
    PrivilegeLevel active    = PrivilegeLevel::Admin;
    unsigned long  win32_err = 0;
    std::string    message;
};

#ifdef _WIN32

namespace priv_detail {

inline bool enable_token_privilege(HANDLE tok, const wchar_t* priv_name) noexcept {
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, priv_name, &luid)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount           = 1;
    tp.Privileges[0].Luid       = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr)) return false;
    return GetLastError() == ERROR_SUCCESS;
}

inline void enable_useful_privileges(HANDLE tok) noexcept {
    static constexpr const wchar_t* kPrivs[] = {
        L"SeDebugPrivilege",
        L"SeBackupPrivilege",
        L"SeRestorePrivilege",
        L"SeTakeOwnershipPrivilege",
        L"SeSecurityPrivilege",
        L"SeImpersonatePrivilege",
    };
    for (const wchar_t* p : kPrivs) {
        enable_token_privilege(tok, p);
    }
}

inline DWORD find_process_id_by_name(const wchar_t* target_exe) noexcept {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD found = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, target_exe) == 0) {
                found = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

inline bool start_trusted_installer_service(DWORD* out_pid = nullptr) noexcept {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"TrustedInstaller", SERVICE_QUERY_STATUS | SERVICE_START);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    bool running = false;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
        if (ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0) {
            running = true;
            if (out_pid) *out_pid = ssp.dwProcessId;
        } else {
            StartServiceW(svc, 0, nullptr);
            for (int i = 0; i < 30; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                         reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
                    ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0) {
                    running = true;
                    if (out_pid) *out_pid = ssp.dwProcessId;
                    break;
                }
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return running;
}

inline HANDLE duplicate_process_impersonation_token(DWORD pid, DWORD* out_err = nullptr) noexcept {
    HANDLE hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hproc) hproc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hproc) {
        if (out_err) *out_err = GetLastError();
        return nullptr;
    }
    HANDLE htok = nullptr;
    if (!OpenProcessToken(hproc, TOKEN_DUPLICATE | TOKEN_QUERY, &htok)) {
        if (out_err) *out_err = GetLastError();
        CloseHandle(hproc);
        return nullptr;
    }
    HANDLE himp = nullptr;
    if (!DuplicateTokenEx(htok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenImpersonation, &himp)) {
        if (out_err) *out_err = GetLastError();
        CloseHandle(htok);
        CloseHandle(hproc);
        return nullptr;
    }
    enable_useful_privileges(himp);
    CloseHandle(htok);
    CloseHandle(hproc);
    return himp;
}

} // namespace priv_detail

inline bool is_process_elevated() noexcept {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION elev{};
    DWORD cb = 0;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &cb);
    CloseHandle(tok);
    return ok && elev.TokenIsElevated != 0;
}

class ScopedThreadPrivilege {
public:
    explicit ScopedThreadPrivilege(HANDLE duplicated_token) noexcept : tok_(duplicated_token) {
        if (tok_) applied_ = (SetThreadToken(nullptr, tok_) != FALSE);
    }
    ~ScopedThreadPrivilege() noexcept {
        if (applied_) SetThreadToken(nullptr, nullptr);
        if (tok_) CloseHandle(tok_);
    }
    ScopedThreadPrivilege(const ScopedThreadPrivilege&) = delete;
    ScopedThreadPrivilege& operator=(const ScopedThreadPrivilege&) = delete;
private:
    HANDLE tok_ = nullptr;
    bool applied_ = false;
};

class PrivilegeManager {
public:
    static PrivilegeManager& instance() noexcept {
        static PrivilegeManager mgr;
        return mgr;
    }

    ~PrivilegeManager() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        RevertToSelf();
        if (active_token_) {
            CloseHandle(active_token_);
            active_token_ = nullptr;
        }
    }

    PrivilegeLevel active_level() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return active_level_;
    }

    std::string active_badge_text() const {
        std::lock_guard<std::mutex> lk(mtx_);
        switch (active_level_) {
            case PrivilegeLevel::Admin:
                return is_process_elevated() ? "Administrator" : "Standard User (Needs UAC)";
            case PrivilegeLevel::System:
                return "NT AUTHORITY\\SYSTEM";
            case PrivilegeLevel::TrustedInstaller:
                return "NT SERVICE\\TrustedInstaller";
        }
        return "Administrator";
    }

    HANDLE duplicate_worker_token() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!active_token_ || active_level_ == PrivilegeLevel::Admin) return nullptr;
        HANDLE dup = nullptr;
        if (!DuplicateTokenEx(active_token_, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenImpersonation, &dup)) {
            return nullptr;
        }
        return dup;
    }

    PrivilegeSwitchResult switch_to(PrivilegeLevel target) {
        std::lock_guard<std::mutex> lk(mtx_);
        PrivilegeSwitchResult res{};

        RevertToSelf();
        if (active_token_) {
            CloseHandle(active_token_);
            active_token_ = nullptr;
        }
        active_level_ = PrivilegeLevel::Admin;

        if (target == PrivilegeLevel::Admin) {
            if (!is_process_elevated()) {
                res.ok = false;
                res.needs_uac = true;
                res.active = PrivilegeLevel::Admin;
                res.win32_err = ERROR_ACCESS_DENIED;
                res.message = "Administrator privilege requires UAC elevation.";
                return res;
            }
            res.ok = true;
            res.active = PrivilegeLevel::Admin;
            res.message = "Switched privilege context to Administrator.";
            return res;
        }

        if (!is_process_elevated()) {
            res.ok = false;
            res.needs_uac = true;
            res.active = PrivilegeLevel::Admin;
            res.win32_err = ERROR_ACCESS_DENIED;
            res.message = std::string(privilege_level_short(target)) + " privilege requires Administrator elevation (UAC).";
            return res;
        }

        HANDLE hself = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hself)) {
            priv_detail::enable_useful_privileges(hself);
            CloseHandle(hself);
        }

        DWORD sys_pid = priv_detail::find_process_id_by_name(L"winlogon.exe");
        if (sys_pid == 0) sys_pid = priv_detail::find_process_id_by_name(L"lsass.exe");
        if (sys_pid == 0) {
            res.ok = false;
            res.win32_err = ERROR_NOT_FOUND;
            res.message = "Could not locate SYSTEM host process (winlogon.exe/lsass.exe).";
            return res;
        }

        DWORD err = 0;
        HANDLE sys_tok = priv_detail::duplicate_process_impersonation_token(sys_pid, &err);
        if (!sys_tok) {
            res.ok = false;
            res.win32_err = err;
            res.message = "Failed to duplicate SYSTEM token (Win32 error " + std::to_string(err) + ").";
            return res;
        }

        if (!ImpersonateLoggedOnUser(sys_tok)) {
            err = GetLastError();
            CloseHandle(sys_tok);
            res.ok = false;
            res.win32_err = err;
            res.message = "ImpersonateLoggedOnUser(SYSTEM) failed (Win32 error " + std::to_string(err) + ").";
            return res;
        }

        if (target == PrivilegeLevel::System) {
            active_token_ = sys_tok;
            active_level_ = PrivilegeLevel::System;
            res.ok = true;
            res.active = PrivilegeLevel::System;
            res.message = "Elevated privilege context to NT AUTHORITY\\SYSTEM.";
            return res;
        }

        DWORD ti_pid = 0;
        priv_detail::start_trusted_installer_service(&ti_pid);
        if (ti_pid == 0) ti_pid = priv_detail::find_process_id_by_name(L"TrustedInstaller.exe");
        if (ti_pid == 0) {
            RevertToSelf();
            CloseHandle(sys_tok);
            res.ok = false;
            res.win32_err = ERROR_SERVICE_NOT_ACTIVE;
            res.message = "Could not start or locate TrustedInstaller.exe service.";
            return res;
        }

        HANDLE ti_tok = priv_detail::duplicate_process_impersonation_token(ti_pid, &err);
        if (!ti_tok) {
            RevertToSelf();
            CloseHandle(sys_tok);
            res.ok = false;
            res.win32_err = err;
            res.message = "Failed to duplicate TrustedInstaller token (Win32 error " + std::to_string(err) + ").";
            return res;
        }

        RevertToSelf();
        CloseHandle(sys_tok);

        if (!ImpersonateLoggedOnUser(ti_tok)) {
            err = GetLastError();
            CloseHandle(ti_tok);
            res.ok = false;
            res.win32_err = err;
            res.message = "ImpersonateLoggedOnUser(TrustedInstaller) failed (Win32 error " + std::to_string(err) + ").";
            return res;
        }

        active_token_ = ti_tok;
        active_level_ = PrivilegeLevel::TrustedInstaller;
        res.ok = true;
        res.active = PrivilegeLevel::TrustedInstaller;
        res.message = "Elevated privilege context to NT SERVICE\\TrustedInstaller.";
        return res;
    }

    static bool relaunch_elevated(HWND parent, PrivilegeLevel target) noexcept {
        wchar_t exe[MAX_PATH * 2]{};
        if (GetModuleFileNameW(nullptr, exe, static_cast<DWORD>(MAX_PATH * 2)) == 0) return false;
        std::string pname = privilege_level_name(target);
        std::wstring params = L"--relaunch --privilege " + std::wstring(pname.begin(), pname.end());
        HINSTANCE h = ShellExecuteW(parent, L"runas", exe, params.c_str(), nullptr, SW_SHOWNORMAL);
        return reinterpret_cast<INT_PTR>(h) > 32;
    }

private:
    PrivilegeManager() = default;
    mutable std::mutex mtx_{};
    HANDLE active_token_ = nullptr;
    PrivilegeLevel active_level_ = PrivilegeLevel::Admin;
};

#else

inline bool is_process_elevated() noexcept { return true; }

class PrivilegeManager {
public:
    static PrivilegeManager& instance() noexcept {
        static PrivilegeManager mgr;
        return mgr;
    }
    PrivilegeLevel active_level() const noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        return active_level_;
    }
    std::string active_badge_text() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return privilege_level_short(active_level_);
    }
    PrivilegeSwitchResult switch_to(PrivilegeLevel target) {
        std::lock_guard<std::mutex> lk(mtx_);
        active_level_ = target;
        PrivilegeSwitchResult r;
        r.ok = true;
        r.active = target;
        r.message = std::string("Switched privilege context to ") + privilege_level_short(target) + " (POSIX test stub).";
        return r;
    }
private:
    PrivilegeManager() = default;
    mutable std::mutex mtx_{};
    PrivilegeLevel active_level_ = PrivilegeLevel::Admin;
};

#endif

} // namespace virus
