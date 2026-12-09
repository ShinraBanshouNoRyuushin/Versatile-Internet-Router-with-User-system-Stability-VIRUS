#include "app_settings.hpp"
#include "gui_main.hpp"
#include "router_engine.hpp"
#include "version.hpp"
#include "virus_privilege.hpp"
#include <chrono>
#include <thread>

#include <filesystem>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <gdiplus.h>
#include <shellapi.h>

static std::string get_exe_dir_utf8() {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
    std::wstring w(buf, n);
    size_t sl = w.find_last_of(L"\\/");
    if (sl != std::wstring::npos) w.resize(sl);
    return virus::ui::wide_to_utf8(w);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    SetProcessDPIAware();

    // Parse CLI args early so --relaunch can wait for the outgoing instance to release its mutex (#28)
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    uint16_t control_port = virus::DEFAULT_CONTROL_API_PORT;
    bool cli_no_tun = false;
    bool cli_relaunch = false;
    uint16_t cli_proxy_port = 0;
    std::string cli_ppx;
    std::string cli_privilege;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::string a = virus::ui::wide_to_utf8(argv[i]);
            if (a == "--no-tun") cli_no_tun = true;
            else if (a == "--relaunch") cli_relaunch = true;
            else if (a == "--privilege" && i + 1 < argc) {
                cli_privilege = virus::settings_detail::sanitize_privilege_level(virus::ui::wide_to_utf8(argv[++i]));
            } else if (a == "--proxy-port" && i + 1 < argc) {
                try { cli_proxy_port = static_cast<uint16_t>(std::stoi(virus::ui::wide_to_utf8(argv[++i]))); } catch (...) {}
            } else if (a == "--control-port" && i + 1 < argc) {
                try { control_port = static_cast<uint16_t>(std::stoi(virus::ui::wide_to_utf8(argv[++i]))); } catch (...) {}
            } else if (a.size() > 4 && a.substr(a.size() - 4) == ".ppx") {
                cli_ppx = a;
            }
        }
        LocalFree(argv);
    }

    // Single-instance check (with clean handover wait on Restart as Admin / --relaunch)
    HANDLE hMutex = nullptr;
    int max_attempts = cli_relaunch ? 50 : 1;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        hMutex = CreateMutexW(nullptr, TRUE, L"Local\\VIRUS_SingleInstance_Mutex_v1");
        if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(hMutex);
            hMutex = nullptr;
            if (attempt + 1 < max_attempts) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            HWND prev = FindWindowW(L"VIRUS_MainWindowClass", nullptr);
            if (prev) {
                ShowWindow(prev, SW_RESTORE);
                SetForegroundWindow(prev);
            }
            return 0;
        }
        break;
    }

    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    Gdiplus::GdiplusStartupInput gdi_in{};
    ULONG_PTR gdi_tok = 0;
    Gdiplus::GdiplusStartup(&gdi_tok, &gdi_in, nullptr);

    std::string exe_dir = get_exe_dir_utf8();
    virus::AppSettings settings;
    virus::load_app_settings(exe_dir, settings);

    virus::ProxifierProfile prof = virus::make_default_profile();
    std::string default_ppx = exe_dir + "\\Default.ppx";

    if (!cli_privilege.empty()) {
        settings.privilege_level = cli_privilege;
    }
    // Restore persisted Privilege Context (Admin / SYSTEM / TrustedInstaller) when elevated (#28)
    virus::PrivilegeSwitchResult startup_priv_res{};
    if (virus::is_process_elevated()) {
        auto target_priv = virus::parse_privilege_level(settings.privilege_level);
        if (target_priv != virus::PrivilegeLevel::Admin) {
            startup_priv_res = virus::PrivilegeManager::instance().switch_to(target_priv);
            if (!startup_priv_res.ok) {
                settings.privilege_level = "admin";
            }
        }
    }

    bool loaded_ok = false;
    if (!cli_ppx.empty()) {
        loaded_ok = virus::load_ppx_file(cli_ppx, prof);
    } else if (!settings.last_profile_path.empty() && std::filesystem::exists([](const std::string& _s){ return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(_s.data()), _s.size())); }(settings.last_profile_path))) {
        loaded_ok = virus::load_ppx_file(settings.last_profile_path, prof);
    }
    if (!loaded_ok) {
        if (std::filesystem::exists([](const std::string& _s){ return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(_s.data()), _s.size())); }(default_ppx))) {
            virus::load_ppx_file(default_ppx, prof);
        } else {
            prof.file_path = default_ppx;
            virus::save_ppx_file(default_ppx, prof);
        }
    }
    if (cli_no_tun) prof.options.tun_enabled = false;
    if (cli_proxy_port != 0) prof.options.local_proxy_port = cli_proxy_port;

    settings.last_profile_path = prof.file_path;
    virus::save_app_settings(exe_dir, settings);

    virus::RouterEngine engine;
    engine.set_output_level(static_cast<virus::LogSeverity>(settings.output_level));
    engine.start(prof, exe_dir, control_port, settings.log_to_file, settings.direct_bypass, settings);
    if (!startup_priv_res.message.empty()) {
        engine.add_log(startup_priv_res.ok ? virus::LogSeverity::NORMAL : virus::LogSeverity::ERR,
                       startup_priv_res.ok ? 5 : 3, "[Privilege] " + startup_priv_res.message);
    }

    virus::ui::MainWindow win(engine, settings);
    int exit_code = 0;
    if (win.create(hInst, nCmdShow)) {
        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        exit_code = static_cast<int>(msg.wParam);
    }

    engine.stop();
    Gdiplus::GdiplusShutdown(gdi_tok);
    WSACleanup();
    if (hMutex) CloseHandle(hMutex);
    return exit_code;
}
#else
int main() { return 0; }
#endif
