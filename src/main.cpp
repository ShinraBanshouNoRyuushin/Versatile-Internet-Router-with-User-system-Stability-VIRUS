#include "gui_main.hpp"
#include "router_engine.hpp"
#include "version.hpp"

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

    // Single-instance check (activates existing VIRUS window just like Proxifier)
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\VIRUS_SingleInstance_Mutex_v1");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND prev = FindWindowW(L"VIRUS_MainWindowClass", nullptr);
        if (prev) {
            ShowWindow(prev, SW_RESTORE);
            SetForegroundWindow(prev);
        }
        CloseHandle(hMutex);
        return 0;
    }

    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    Gdiplus::GdiplusStartupInput gdi_in{};
    ULONG_PTR gdi_tok = 0;
    Gdiplus::GdiplusStartup(&gdi_tok, &gdi_in, nullptr);

    std::string exe_dir = get_exe_dir_utf8();
    virus::ProxifierProfile prof = virus::make_default_profile();
    std::string default_ppx = exe_dir + "\\Default.ppx";

    // Parse CLI args: optional profile.ppx, --no-tun, --proxy-port N, --control-port N
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    uint16_t control_port = virus::DEFAULT_CONTROL_API_PORT;
    bool cli_no_tun = false;
    uint16_t cli_proxy_port = 0;
    std::string cli_ppx;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::string a = virus::ui::wide_to_utf8(argv[i]);
            if (a == "--no-tun") cli_no_tun = true;
            else if (a == "--proxy-port" && i + 1 < argc) {
                try { cli_proxy_port = static_cast<uint16_t>(std::stoi(virus::ui::wide_to_utf8(argv[++i]))); } catch (...) {}
            } else if (a == "--control-port" && i + 1 < argc) {
                try { control_port = static_cast<uint16_t>(std::stoi(virus::ui::wide_to_utf8(argv[++i]))); } catch (...) {}
            } else if (a.size() > 4 && a.substr(a.size() - 4) == ".ppx") {
                cli_ppx = a;
            }
        }
        LocalFree(argv);
    }

    if (!cli_ppx.empty()) {
        virus::load_ppx_file(cli_ppx, prof);
    } else if (std::filesystem::exists(default_ppx)) {
        virus::load_ppx_file(default_ppx, prof);
    } else {
        virus::save_ppx_file(default_ppx, prof);
        prof.file_path = default_ppx;
    }
    if (cli_no_tun) prof.options.tun_enabled = false;
    if (cli_proxy_port != 0) prof.options.local_proxy_port = cli_proxy_port;

    virus::RouterEngine engine;
    engine.start(prof, exe_dir, control_port);

    virus::ui::MainWindow win(engine);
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
