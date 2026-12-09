#pragma once
#include "ppx_config.hpp"
#include "app_settings.hpp"
#include "singbox_bridge.hpp"
#include "proxy_client.hpp"
#include "router_engine.hpp"
#include "stability_guard.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <string>
#include <vector>

namespace virus::ui {

inline std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

inline std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

inline std::string get_window_text_utf8(HWND h) {
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring w(static_cast<size_t>(len + 1), L'\0');
    GetWindowTextW(h, w.data(), len + 1);
    w.resize(static_cast<size_t>(len));
    return wide_to_utf8(w);
}

inline HFONT create_ui_font(int pt = 9, bool bold = false, const wchar_t* face = L"Segoe UI") {
    HDC hdc = GetDC(nullptr);
    int h = -MulDiv(pt, GetDeviceCaps(hdc, LOGPIXELSY), 72);
    ReleaseDC(nullptr, hdc);
    return CreateFontW(h, 0, 0, 0, bold ? FW_SEMIBOLD : FW_NORMAL, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_SWISS, face);
}

inline void run_modal_loop(HWND dlg, HWND parent, bool& done_flag) {
    if (parent) EnableWindow(parent, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);
    MSG msg{};
    while (!done_flag && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (parent) {
        EnableWindow(parent, TRUE);
        SetForegroundWindow(parent);
    }
    DestroyWindow(dlg);
}

// ---------- Add / Edit Proxy Server Sub-Dialog ----------
inline bool show_proxy_edit_dialog(HWND parent, ProxyServer& px, bool is_new) {
    struct State {
        ProxyServer* px;
        bool ok = false;
        bool done = false;
        HFONT font = nullptr;
        HWND ed_addr, ed_port, cb_type, ed_label, chk_auth, ed_user, ed_pass;
    } st{&px};

    static const wchar_t* CLS = L"VIRUS_ProxyEditDlg";
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                auto* cs = reinterpret_cast<CREATESTRUCTW*>(l);
                SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
                return 0;
            }
            if (!s) return DefWindowProcW(h, m, w, l);
            if (m == WM_COMMAND) {
                int id = LOWORD(w);
                if (id == IDOK) {
                    s->px->address = detail::trim_copy(get_window_text_utf8(s->ed_addr));
                    try { s->px->port = static_cast<uint16_t>(std::stoi(get_window_text_utf8(s->ed_port))); } catch (...) { s->px->port = 1080; }
                    int sel = static_cast<int>(SendMessageW(s->cb_type, CB_GETCURSEL, 0, 0));
                    const ProxyType types[] = {ProxyType::SOCKS5, ProxyType::SOCKS4, ProxyType::HTTPS, ProxyType::HTTP,
                                               ProxyType::SHADOWSOCKS, ProxyType::VLESS, ProxyType::VMESS, ProxyType::TROJAN, ProxyType::WIREGUARD};
                    if (sel >= 0 && sel < 9) s->px->type = types[sel];
                    s->px->label = detail::trim_copy(get_window_text_utf8(s->ed_label));
                    s->px->auth_enabled = (SendMessageW(s->chk_auth, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->px->username = get_window_text_utf8(s->ed_user);
                    s->px->password = get_window_text_utf8(s->ed_pass);
                    if (s->px->address.empty()) {
                        MessageBoxW(h, L"Please enter a proxy server address.", L"VIRUS — Proxy Server", MB_ICONWARNING);
                        return 0;
                    }
                    s->ok = true;
                    s->done = true;
                    return 0;
                }
                if (id == IDCANCEL) { s->done = true; return 0; }
                if (id == 3005) {
                    BOOL en = (SendMessageW(s->chk_auth, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    EnableWindow(s->ed_user, en);
                    EnableWindow(s->ed_pass, en);
                    return 0;
                }
            }
            if (m == WM_CLOSE) { s->done = true; return 0; }
            return DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = CLS;
        RegisterClassExW(&wc);
        reg = true;
    }

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 420, H = 310;
    int X = pr.left + ((pr.right - pr.left) - W) / 2;
    int Y = pr.top + ((pr.bottom - pr.top) - H) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, CLS, is_new ? L"Add Proxy Server" : L"Edit Proxy Server",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, X, Y, W, H, parent, nullptr, GetModuleHandleW(nullptr), &st);
    st.font = create_ui_font(9);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id = 0, DWORD ex = 0) {
        HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);
        return c;
    };

    mk(L"STATIC", L"Address:", 0, 16, 18, 80, 20);
    st.ed_addr = mk(L"EDIT", utf8_to_wide(px.address).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 100, 15, 190, 23, 3001, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Port:", 0, 300, 18, 36, 20);
    st.ed_port = mk(L"EDIT", std::to_wstring(px.port).c_str(), WS_TABSTOP | ES_NUMBER, 338, 15, 58, 23, 3002, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"Protocol:", 0, 16, 52, 80, 20);
    st.cb_type = mk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 100, 49, 296, 180, 3003);
    const wchar_t* pnames[] = {L"SOCKS Version 5", L"SOCKS Version 4", L"HTTPS", L"HTTP",
                               L"Shadowsocks (Sing-box)", L"VLESS (Sing-box)", L"VMess (Sing-box)", L"Trojan (Sing-box)", L"WireGuard (Sing-box)"};
    for (auto* pn : pnames) SendMessageW(st.cb_type, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(pn));
    int cur_sel = 0;
    if (px.type == ProxyType::SOCKS4) cur_sel = 1;
    else if (px.type == ProxyType::HTTPS) cur_sel = 2;
    else if (px.type == ProxyType::HTTP) cur_sel = 3;
    else if (px.type == ProxyType::SHADOWSOCKS) cur_sel = 4;
    else if (px.type == ProxyType::VLESS) cur_sel = 5;
    else if (px.type == ProxyType::VMESS) cur_sel = 6;
    else if (px.type == ProxyType::TROJAN) cur_sel = 7;
    else if (px.type == ProxyType::WIREGUARD) cur_sel = 8;
    SendMessageW(st.cb_type, CB_SETCURSEL, cur_sel, 0);

    mk(L"STATIC", L"Label:", 0, 16, 86, 80, 20);
    st.ed_label = mk(L"EDIT", utf8_to_wide(px.label).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 100, 83, 296, 23, 3004, WS_EX_CLIENTEDGE);

    st.chk_auth = mk(L"BUTTON", L"Enable Authentication", WS_TABSTOP | BS_AUTOCHECKBOX, 16, 120, 200, 22, 3005);
    SendMessageW(st.chk_auth, BM_SETCHECK, px.auth_enabled ? BST_CHECKED : BST_UNCHECKED, 0);

    mk(L"STATIC", L"Username:", 0, 32, 150, 70, 20);
    st.ed_user = mk(L"EDIT", utf8_to_wide(px.username).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 110, 147, 286, 23, 3006, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Password:", 0, 32, 182, 70, 20);
    st.ed_pass = mk(L"EDIT", utf8_to_wide(px.password).c_str(), WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 110, 179, 286, 23, 3007, WS_EX_CLIENTEDGE);
    EnableWindow(st.ed_user, px.auth_enabled);
    EnableWindow(st.ed_pass, px.auth_enabled);

    mk(L"BUTTON", L"OK", WS_TABSTOP | BS_DEFPUSHBUTTON, 224, 228, 82, 28, IDOK);
    mk(L"BUTTON", L"Cancel", WS_TABSTOP | BS_PUSHBUTTON, 314, 228, 82, 28, IDCANCEL);

    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    return st.ok;
}

// ---------- Proxy Servers & Chains Dialog (Proxifier v4 Style) ----------
inline bool show_proxy_servers_dialog(HWND parent, ProxifierProfile& prof, uint32_t bind_if) {
    struct State {
        ProxifierProfile working;
        uint32_t bind_if = 0;
        bool ok = false;
        bool done = false;
        HFONT font = nullptr;
        HWND lv_proxies = nullptr;
        HWND lv_chains = nullptr;
        HWND st_check = nullptr;

        void populate() {
            ListView_DeleteAllItems(lv_proxies);
            for (size_t i = 0; i < working.proxies.size(); ++i) {
                const auto& p = working.proxies[i];
                LVITEMW it{};
                it.mask = LVIF_TEXT;
                it.iItem = static_cast<int>(i);
                std::wstring id_s = std::to_wstring(p.id);
                it.pszText = id_s.data();
                ListView_InsertItem(lv_proxies, &it);
                std::wstring addr = utf8_to_wide(p.address);
                std::wstring port = std::to_wstring(p.port);
                std::wstring proto = utf8_to_wide(proxy_type_to_string(p.type));
                std::wstring lbl = utf8_to_wide(p.label.empty() ? "-" : p.label);
                std::wstring hst = p.health_checked ? (p.healthy ? (L"OK (" + std::to_wstring(p.last_latency_ms) + L" ms)") : L"FAIL") : L"Ready";
                ListView_SetItemText(lv_proxies, static_cast<int>(i), 1, addr.data());
                ListView_SetItemText(lv_proxies, static_cast<int>(i), 2, port.data());
                ListView_SetItemText(lv_proxies, static_cast<int>(i), 3, proto.data());
                ListView_SetItemText(lv_proxies, static_cast<int>(i), 4, lbl.data());
                ListView_SetItemText(lv_proxies, static_cast<int>(i), 5, hst.data());
            }
            ListView_DeleteAllItems(lv_chains);
            for (size_t i = 0; i < working.chains.size(); ++i) {
                const auto& c = working.chains[i];
                LVITEMW it{};
                it.mask = LVIF_TEXT;
                it.iItem = static_cast<int>(i);
                std::wstring nm = utf8_to_wide(c.name);
                it.pszText = nm.data();
                ListView_InsertItem(lv_chains, &it);
                std::wstring tp = utf8_to_wide(chain_type_to_string(c.type));
                std::string hops;
                for (size_t k = 0; k < c.proxy_ids.size(); ++k) {
                    if (k) hops += " -> ";
                    hops += "#" + std::to_string(c.proxy_ids[k]);
                }
                std::wstring hw = utf8_to_wide(hops);
                ListView_SetItemText(lv_chains, static_cast<int>(i), 1, tp.data());
                ListView_SetItemText(lv_chains, static_cast<int>(i), 2, hw.data());
            }
        }
    } st{prof, bind_if};

    static const wchar_t* CLS = L"VIRUS_ProxyServersDlg";
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
                return 0;
            }
            if (!s) return DefWindowProcW(h, m, w, l);
            if (m == WM_COMMAND) {
                int id = LOWORD(w);
                int sel = ListView_GetNextItem(s->lv_proxies, -1, LVNI_SELECTED);
                if (id == 4001) { // Add Proxy
                    ProxyServer px;
                    px.id = s->working.next_proxy_id();
                    if (show_proxy_edit_dialog(h, px, true)) {
                        s->working.proxies.push_back(px);
                        s->populate();
                    }
                    return 0;
                }
                if (id == 4002 && sel >= 0 && sel < static_cast<int>(s->working.proxies.size())) { // Edit
                    if (show_proxy_edit_dialog(h, s->working.proxies[static_cast<size_t>(sel)], false)) {
                        s->populate();
                    }
                    return 0;
                }
                if (id == 4003 && sel >= 0 && sel < static_cast<int>(s->working.proxies.size())) { // Remove
                    s->working.proxies.erase(s->working.proxies.begin() + sel);
                    s->populate();
                    return 0;
                }
                if (id == 4004 && sel >= 0 && sel < static_cast<int>(s->working.proxies.size())) { // Check Proxy
                    auto& px = s->working.proxies[static_cast<size_t>(sel)];
                    SetWindowTextW(s->st_check, L"Checking proxy connectivity...");
                    UpdateWindow(s->st_check);
                    auto res = net::check_proxy_live(px, "1.1.1.1", 80, s->bind_if);
                    px.health_checked = true;
                    px.healthy = res.ok;
                    px.last_latency_ms = res.latency_ms;
                    SetWindowTextW(s->st_check, utf8_to_wide(res.message).c_str());
                    s->populate();
                    return 0;
                }
                if (id == 4005) { // Create Redundancy Chain from existing proxies
                    if (s->working.proxies.empty()) {
                        MessageBoxW(h, L"Add at least one proxy server before creating a chain.", L"VIRUS — Proxy Chains", MB_ICONINFORMATION);
                        return 0;
                    }
                    ProxyChain ch;
                    ch.id = s->working.next_chain_id();
                    ch.name = "Failover Chain #" + std::to_string(s->working.chains.size() + 1);
                    ch.type = ChainType::REDUNDANCY;
                    for (const auto& p : s->working.proxies) ch.proxy_ids.push_back(p.id);
                    s->working.chains.push_back(ch);
                    s->populate();
                    return 0;
                }
                if (id == 4006) { // Remove Chain
                    int csel = ListView_GetNextItem(s->lv_chains, -1, LVNI_SELECTED);
                    if (csel >= 0 && csel < static_cast<int>(s->working.chains.size())) {
                        s->working.chains.erase(s->working.chains.begin() + csel);
                        s->populate();
                    }
                    return 0;
                }
                if (id == IDOK) { s->ok = true; s->done = true; return 0; }
                if (id == IDCANCEL) { s->done = true; return 0; }
            }
            if (m == WM_CLOSE) { s->done = true; return 0; }
            return DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = CLS;
        RegisterClassExW(&wc);
        reg = true;
    }

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 680, H = 480;
    int X = pr.left + ((pr.right - pr.left) - W) / 2;
    int Y = pr.top + ((pr.bottom - pr.top) - H) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, CLS, L"Proxy Servers — VIRUS",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, X, Y, W, H, parent, nullptr, GetModuleHandleW(nullptr), &st);
    st.font = create_ui_font(9);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id = 0, DWORD ex = 0) {
        HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);
        return c;
    };

    mk(L"STATIC", L"Proxy Servers (SOCKS4/5, HTTP/HTTPS, and Sing-box Versatile Protocols):", 0, 14, 10, 520, 18);
    st.lv_proxies = mk(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER, 14, 32, 540, 200, 4010);
    ListView_SetExtendedListViewStyle(st.lv_proxies, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    auto add_col = [](HWND lv, int idx, const wchar_t* name, int w) {
        LVCOLUMNW c{}; c.mask = LVCF_TEXT | LVCF_WIDTH; c.cx = w; c.pszText = const_cast<wchar_t*>(name);
        ListView_InsertColumn(lv, idx, &c);
    };
    add_col(st.lv_proxies, 0, L"ID", 45);
    add_col(st.lv_proxies, 1, L"Address", 150);
    add_col(st.lv_proxies, 2, L"Port", 58);
    add_col(st.lv_proxies, 3, L"Protocol", 92);
    add_col(st.lv_proxies, 4, L"Label", 95);
    add_col(st.lv_proxies, 5, L"Status", 92);

    mk(L"BUTTON", L"Add...", 0, 566, 32, 92, 28, 4001);
    mk(L"BUTTON", L"Edit...", 0, 566, 66, 92, 28, 4002);
    mk(L"BUTTON", L"Remove", 0, 566, 100, 92, 28, 4003);
    mk(L"BUTTON", L"Check", 0, 566, 142, 92, 28, 4004);

    st.st_check = mk(L"STATIC", L"Select a proxy and click Check to test live latency & connectivity.", SS_NOPREFIX, 14, 238, 640, 20, 4011);

    mk(L"STATIC", L"Proxy Chains (Simple / Redundancy Failover / Load Balancing):", 0, 14, 266, 520, 18);
    st.lv_chains = mk(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER, 14, 288, 540, 105, 4012);
    ListView_SetExtendedListViewStyle(st.lv_chains, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    add_col(st.lv_chains, 0, L"Chain Name", 170);
    add_col(st.lv_chains, 1, L"Type", 120);
    add_col(st.lv_chains, 2, L"Proxies", 240);

    mk(L"BUTTON", L"Create Chain", 0, 566, 288, 92, 28, 4005);
    mk(L"BUTTON", L"Remove Chain", 0, 566, 322, 92, 28, 4006);

    mk(L"BUTTON", L"OK", BS_DEFPUSHBUTTON, 476, 406, 86, 28, IDOK);
    mk(L"BUTTON", L"Cancel", 0, 572, 406, 86, 28, IDCANCEL);

    st.populate();
    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    if (st.ok) {
        prof = std::move(st.working);
        return true;
    }
    return false;
}

// ---------- Add / Edit Rule Sub-Dialog ----------
inline bool show_rule_edit_dialog(HWND parent, ProxificationRule& rule, const ProxifierProfile& prof, bool is_new,
                                  const std::vector<AdapterInfo>& adapters = {},
                                  const std::string& virus_adapter_name = "VIRUS-TUN") {
    struct ActionOpt { ActionType type; int id; std::string bind_if; std::wstring label; };
    struct State {
        ProxificationRule* rule;
        std::vector<ActionOpt> opts;
        bool ok = false;
        bool done = false;
        HFONT font = nullptr;
        HWND ed_name, ed_apps, ed_targets, ed_ports, cb_action;
    } st{&rule};

    st.opts.push_back({ActionType::DIRECT, 0, "", L"Direct (Default / GreenDPI)"});
    st.opts.push_back({ActionType::BLOCK, 0, "", L"Block"});

    // Always expose VIRUS's own virtual adapter first so users can explicitly route apps through it
    std::string vname = virus_adapter_name.empty() ? "VIRUS-TUN" : virus_adapter_name;
    std::string vname_lo = AdapterMonitor::to_lower_copy(vname);
    bool v_is_up = false;
    for (const auto& a : adapters) {
        if (a.is_virus_tun || AdapterMonitor::to_lower_copy(a.friendly_name) == vname_lo) {
            if (a.is_up) v_is_up = true;
        }
    }
    bool seen_rule_if = rule.bind_interface.empty();
    if (AdapterMonitor::to_lower_copy(rule.bind_interface) == vname_lo) seen_rule_if = true;
    st.opts.push_back({
        ActionType::DIRECT, 0, vname,
        utf8_to_wide("Direct via Adapter: " + vname + (v_is_up ? " [VIRUS DPI TUN - Up]" : " [VIRUS DPI TUN]"))
    });

    for (const auto& a : adapters) {
        if (a.friendly_name.empty()) continue;
        std::string lo = AdapterMonitor::to_lower_copy(a.friendly_name);
        if (lo == vname_lo) continue; // Already listed at top as VIRUS's own adapter
        if (lo == AdapterMonitor::to_lower_copy(rule.bind_interface)) seen_rule_if = true;
        std::string tag = a.is_virus_tun ? (a.is_up ? " [VIRUS TUN - Up]" : " [VIRUS TUN]")
                                         : (a.is_up ? " [Up]" : " [Down]");
        st.opts.push_back({ActionType::DIRECT, 0, a.friendly_name, utf8_to_wide("Direct via Adapter: " + a.friendly_name + tag)});
    }
    if (!seen_rule_if && !rule.bind_interface.empty()) {
        st.opts.push_back({ActionType::DIRECT, 0, rule.bind_interface, utf8_to_wide("Direct via Adapter: " + rule.bind_interface + " [Offline]")});
    }
    for (const auto& p : prof.proxies) {
        st.opts.push_back({ActionType::PROXY, p.id, "", utf8_to_wide("Proxy " + p.display_name())});
    }
    for (const auto& c : prof.chains) {
        st.opts.push_back({ActionType::CHAIN, c.id, "", utf8_to_wide("Chain " + c.name)});
    }

    static const wchar_t* CLS = L"VIRUS_RuleEditDlg";
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
                return 0;
            }
            if (!s) return DefWindowProcW(h, m, w, l);
            if (m == WM_COMMAND) {
                int id = LOWORD(w);
                if (id == IDOK) {
                    s->rule->name = detail::trim_copy(get_window_text_utf8(s->ed_name));
                    if (s->rule->name.empty()) s->rule->name = "Rule";
                    s->rule->applications = detail::trim_copy(get_window_text_utf8(s->ed_apps));
                    s->rule->targets = detail::trim_copy(get_window_text_utf8(s->ed_targets));
                    s->rule->ports = detail::trim_copy(get_window_text_utf8(s->ed_ports));
                    int sel = static_cast<int>(SendMessageW(s->cb_action, CB_GETCURSEL, 0, 0));
                    if (sel >= 0 && sel < static_cast<int>(s->opts.size())) {
                        s->rule->action_type = s->opts[static_cast<size_t>(sel)].type;
                        s->rule->action_id = s->opts[static_cast<size_t>(sel)].id;
                        s->rule->bind_interface = s->opts[static_cast<size_t>(sel)].bind_if;
                    }
                    s->ok = true;
                    s->done = true;
                    return 0;
                }
                if (id == IDCANCEL) { s->done = true; return 0; }
            }
            if (m == WM_CLOSE) { s->done = true; return 0; }
            return DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = CLS;
        RegisterClassExW(&wc);
        reg = true;
    }

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 480, H = 310;
    int X = pr.left + ((pr.right - pr.left) - W) / 2;
    int Y = pr.top + ((pr.bottom - pr.top) - H) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, CLS, is_new ? L"Add Proxification Rule" : L"Edit Proxification Rule",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, X, Y, W, H, parent, nullptr, GetModuleHandleW(nullptr), &st);
    st.font = create_ui_font(9);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id = 0, DWORD ex = 0) {
        HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);
        return c;
    };

    mk(L"STATIC", L"Name:", 0, 16, 18, 92, 20);
    st.ed_name = mk(L"EDIT", utf8_to_wide(rule.name).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 114, 15, 340, 23, 5001, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"Applications:", 0, 16, 54, 92, 20);
    st.ed_apps = mk(L"EDIT", utf8_to_wide(rule.applications).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 114, 51, 340, 23, 5002, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"(e.g. chrome.exe; firefox.exe; empty = Any)", 0, 114, 76, 340, 16);

    mk(L"STATIC", L"Target hosts:", 0, 16, 102, 92, 20);
    st.ed_targets = mk(L"EDIT", utf8_to_wide(rule.targets).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 114, 99, 340, 23, 5003, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"(e.g. *.example.com; 192.168.0.0/16; 10.0.0.1-10.0.0.255)", 0, 114, 124, 340, 16);

    mk(L"STATIC", L"Target ports:", 0, 16, 150, 92, 20);
    st.ed_ports = mk(L"EDIT", utf8_to_wide(rule.ports).c_str(), WS_TABSTOP | ES_AUTOHSCROLL, 114, 147, 340, 23, 5004, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"Action:", 0, 16, 188, 92, 20);
    st.cb_action = mk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 114, 185, 340, 180, 5005);
    int cur = 0;
    for (size_t i = 0; i < st.opts.size(); ++i) {
        SendMessageW(st.cb_action, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(st.opts[i].label.c_str()));
        if (st.opts[i].type == rule.action_type) {
            if (rule.action_type == ActionType::DIRECT && AdapterMonitor::to_lower_copy(st.opts[i].bind_if) == AdapterMonitor::to_lower_copy(rule.bind_interface)) cur = static_cast<int>(i);
            else if (rule.action_type == ActionType::BLOCK) cur = static_cast<int>(i);
            else if ((rule.action_type == ActionType::PROXY || rule.action_type == ActionType::CHAIN) && st.opts[i].id == rule.action_id) cur = static_cast<int>(i);
        }
    }
    SendMessageW(st.cb_action, CB_SETCURSEL, cur, 0);

    mk(L"BUTTON", L"OK", WS_TABSTOP | BS_DEFPUSHBUTTON, 282, 230, 82, 28, IDOK);
    mk(L"BUTTON", L"Cancel", WS_TABSTOP | BS_PUSHBUTTON, 372, 230, 82, 28, IDCANCEL);

    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    return st.ok;
}

// ---------- Proxification Rules Dialog (Proxifier v4 Style) ----------
inline bool show_rules_dialog(HWND parent, ProxifierProfile& prof, const std::vector<AdapterInfo>& adapters = {},
                              const std::string& virus_adapter_name = "VIRUS-TUN") {
    struct State {
        ProxifierProfile working;
        std::vector<AdapterInfo> adapters;
        std::string virus_adapter_name;
        bool ok = false;
        bool done = false;
        bool populating = false;
        HFONT font = nullptr;
        HWND lv_rules = nullptr;

        void populate(int select_idx = -1) {
            populating = true;
            ListView_DeleteAllItems(lv_rules);
            for (size_t i = 0; i < working.rules.size(); ++i) {
                const auto& r = working.rules[i];
                LVITEMW it{};
                it.mask = LVIF_TEXT;
                it.iItem = static_cast<int>(i);
                std::wstring nm = utf8_to_wide(r.name);
                it.pszText = nm.data();
                ListView_InsertItem(lv_rules, &it);
                ListView_SetCheckState(lv_rules, static_cast<int>(i), r.enabled ? TRUE : FALSE);
                std::wstring apps = utf8_to_wide(r.applications.empty() ? "Any" : r.applications);
                std::wstring tgts = utf8_to_wide(r.targets.empty() ? "Any" : r.targets);
                std::wstring prts = utf8_to_wide(r.ports.empty() ? "Any" : r.ports);
                std::wstring act = utf8_to_wide(working.format_action(r));
                ListView_SetItemText(lv_rules, static_cast<int>(i), 1, apps.data());
                ListView_SetItemText(lv_rules, static_cast<int>(i), 2, tgts.data());
                ListView_SetItemText(lv_rules, static_cast<int>(i), 3, prts.data());
                ListView_SetItemText(lv_rules, static_cast<int>(i), 4, act.data());
            }
            if (select_idx >= 0 && select_idx < static_cast<int>(working.rules.size())) {
                ListView_SetItemState(lv_rules, select_idx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            }
            populating = false;
        }
    } st{prof, adapters, virus_adapter_name};

    static const wchar_t* CLS = L"VIRUS_RulesDlg";
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
                return 0;
            }
            if (!s) return DefWindowProcW(h, m, w, l);
            if (m == WM_NOTIFY && !s->populating) {
                auto* nm = reinterpret_cast<NMHDR*>(l);
                if (nm->hwndFrom == s->lv_rules && nm->code == LVN_ITEMCHANGED) {
                    auto* nmlv = reinterpret_cast<NMLISTVIEW*>(l);
                    if ((nmlv->uChanged & LVIF_STATE) && nmlv->iItem >= 0 && nmlv->iItem < static_cast<int>(s->working.rules.size())) {
                        BOOL chk = ListView_GetCheckState(s->lv_rules, nmlv->iItem);
                        s->working.rules[static_cast<size_t>(nmlv->iItem)].enabled = (chk != FALSE);
                    }
                }
            }
            if (m == WM_COMMAND) {
                int id = LOWORD(w);
                int sel = ListView_GetNextItem(s->lv_rules, -1, LVNI_SELECTED);
                if (id == 6001) { // Add
                    ProxificationRule r;
                    r.name = "New Rule";
                    if (show_rule_edit_dialog(h, r, s->working, true, s->adapters, s->virus_adapter_name)) {
                        // Insert right above Default rule if present
                        size_t pos = s->working.rules.empty() ? 0 : s->working.rules.size() - 1;
                        s->working.rules.insert(s->working.rules.begin() + static_cast<ptrdiff_t>(pos), r);
                        s->populate(static_cast<int>(pos));
                    }
                    return 0;
                }
                if (id == 6002 && sel >= 0 && sel < static_cast<int>(s->working.rules.size())) { // Edit
                    if (show_rule_edit_dialog(h, s->working.rules[static_cast<size_t>(sel)], s->working, false, s->adapters, s->virus_adapter_name)) {
                        s->populate(sel);
                    }
                    return 0;
                }
                if (id == 6003 && sel >= 0 && sel < static_cast<int>(s->working.rules.size())) { // Remove
                    if (s->working.rules.size() > 1) {
                        s->working.rules.erase(s->working.rules.begin() + sel);
                        s->populate(std::max(0, sel - 1));
                    }
                    return 0;
                }
                if (id == 6004 && sel > 0 && sel < static_cast<int>(s->working.rules.size())) { // Move Up
                    std::swap(s->working.rules[static_cast<size_t>(sel)], s->working.rules[static_cast<size_t>(sel - 1)]);
                    s->populate(sel - 1);
                    return 0;
                }
                if (id == 6005 && sel >= 0 && sel + 1 < static_cast<int>(s->working.rules.size())) { // Move Down
                    std::swap(s->working.rules[static_cast<size_t>(sel)], s->working.rules[static_cast<size_t>(sel + 1)]);
                    s->populate(sel + 1);
                    return 0;
                }
                if (id == IDOK) { s->ok = true; s->done = true; return 0; }
                if (id == IDCANCEL) { s->done = true; return 0; }
            }
            if (m == WM_CLOSE) { s->done = true; return 0; }
            return DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = CLS;
        RegisterClassExW(&wc);
        reg = true;
    }

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 740, H = 440;
    int X = pr.left + ((pr.right - pr.left) - W) / 2;
    int Y = pr.top + ((pr.bottom - pr.top) - H) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, CLS, L"Proxification Rules — VIRUS (Live Zero-Restart)",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, X, Y, W, H, parent, nullptr, GetModuleHandleW(nullptr), &st);
    st.font = create_ui_font(9);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id = 0) {
        HWND c = CreateWindowExW(0, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);
        return c;
    };

    mk(L"STATIC", L"Rules are processed top-to-bottom. Changes apply immediately with ZERO restart:", 0, 14, 10, 600, 18);
    st.lv_rules = mk(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER, 14, 32, 600, 320, 6010);
    ListView_SetExtendedListViewStyle(st.lv_rules, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_CHECKBOXES);
    auto add_col = [](HWND lv, int idx, const wchar_t* name, int w) {
        LVCOLUMNW c{}; c.mask = LVCF_TEXT | LVCF_WIDTH; c.cx = w; c.pszText = const_cast<wchar_t*>(name);
        ListView_InsertColumn(lv, idx, &c);
    };
    add_col(st.lv_rules, 0, L"Name", 135);
    add_col(st.lv_rules, 1, L"Applications", 120);
    add_col(st.lv_rules, 2, L"Target Hosts", 135);
    add_col(st.lv_rules, 3, L"Ports", 70);
    add_col(st.lv_rules, 4, L"Action", 132);

    mk(L"BUTTON", L"Add...", 0, 626, 32, 92, 28, 6001);
    mk(L"BUTTON", L"Edit...", 0, 626, 66, 92, 28, 6002);
    mk(L"BUTTON", L"Remove", 0, 626, 100, 92, 28, 6003);
    mk(L"BUTTON", L"Move Up", 0, 626, 150, 92, 28, 6004);
    mk(L"BUTTON", L"Move Down", 0, 626, 184, 92, 28, 6005);

    mk(L"BUTTON", L"OK", BS_DEFPUSHBUTTON, 536, 366, 86, 28, IDOK);
    mk(L"BUTTON", L"Cancel", 0, 632, 366, 86, 28, IDCANCEL);

    st.populate(0);
    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    if (st.ok) {
        prof = std::move(st.working);
        return true;
    }
    return false;
}

// ---------- Name Resolution Dialog (Proxifier v4 Style) ----------
inline bool show_name_resolution_dialog(HWND parent, ProxifierProfile& prof) {
    struct State {
        ResolveOptions res;
        bool ok = false;
        bool done = false;
        HFONT font = nullptr;
        HWND chk_auto, chk_via, chk_local, chk_excl_simple, chk_excl_lh, ed_excl;
    } st{prof.options.resolve};

    static const wchar_t* CLS = L"VIRUS_NameResDlg";
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
                return 0;
            }
            if (!s) return DefWindowProcW(h, m, w, l);
            if (m == WM_COMMAND) {
                if (LOWORD(w) == IDOK) {
                    s->res.auto_mode_detection = (SendMessageW(s->chk_auto, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->res.via_proxy = (SendMessageW(s->chk_via, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->res.try_local_dns_first = (SendMessageW(s->chk_local, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->res.exclude_simple_hostnames = (SendMessageW(s->chk_excl_simple, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->res.exclude_localhost = (SendMessageW(s->chk_excl_lh, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->res.exclusion_list = detail::trim_copy(get_window_text_utf8(s->ed_excl));
                    s->ok = true;
                    s->done = true;
                    return 0;
                }
                if (LOWORD(w) == IDCANCEL) { s->done = true; return 0; }
            }
            if (m == WM_CLOSE) { s->done = true; return 0; }
            return DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = CLS;
        RegisterClassExW(&wc);
        reg = true;
    }

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 470, H = 300;
    int X = pr.left + ((pr.right - pr.left) - W) / 2;
    int Y = pr.top + ((pr.bottom - pr.top) - H) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, CLS, L"Name Resolution — VIRUS",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, X, Y, W, H, parent, nullptr, GetModuleHandleW(nullptr), &st);
    st.font = create_ui_font(9);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id = 0, DWORD ex = 0) {
        HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);
        return c;
    };

    st.chk_auto = mk(L"BUTTON", L"Detect DNS settings automatically", BS_AUTOCHECKBOX, 16, 16, 420, 22);
    st.chk_via = mk(L"BUTTON", L"Resolve hostnames through proxy (prevent DNS leaks)", BS_AUTOCHECKBOX, 16, 44, 420, 22);
    st.chk_local = mk(L"BUTTON", L"Try to resolve through local DNS service first", BS_AUTOCHECKBOX, 34, 72, 400, 22);
    st.chk_excl_simple = mk(L"BUTTON", L"Exclude simple hostnames (without dots)", BS_AUTOCHECKBOX, 16, 104, 420, 22);
    st.chk_excl_lh = mk(L"BUTTON", L"Exclude localhost and local computer name", BS_AUTOCHECKBOX, 16, 132, 420, 22);

    SendMessageW(st.chk_auto, BM_SETCHECK, st.res.auto_mode_detection ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(st.chk_via, BM_SETCHECK, st.res.via_proxy ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(st.chk_local, BM_SETCHECK, st.res.try_local_dns_first ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(st.chk_excl_simple, BM_SETCHECK, st.res.exclude_simple_hostnames ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(st.chk_excl_lh, BM_SETCHECK, st.res.exclude_localhost ? BST_CHECKED : BST_UNCHECKED, 0);

    mk(L"STATIC", L"Remote DNS Exclusion List:", 0, 16, 166, 250, 18);
    st.ed_excl = mk(L"EDIT", utf8_to_wide(st.res.exclusion_list).c_str(), ES_AUTOHSCROLL, 16, 188, 428, 23, 0, WS_EX_CLIENTEDGE);

    mk(L"BUTTON", L"OK", BS_DEFPUSHBUTTON, 272, 224, 82, 28, IDOK);
    mk(L"BUTTON", L"Cancel", 0, 362, 224, 82, 28, IDCANCEL);

    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    if (st.ok) {
        prof.options.resolve = st.res;
        return true;
    }
    return false;
}


// ---------- Adapter & Full GreenTunnel / GreenDPI Settings Dialog (v1.6.0, #37) ----------
inline bool show_adapter_dpi_settings_dialog(HWND parent, AppSettings& settings) {
    struct State {
        AppSettings working;
        bool ok = false;
        bool done = false;
        HFONT font = nullptr;
        HFONT font_b = nullptr;
        // Group 1: Virtual Network Adapter
        HWND chk_tun_en, chk_auto_fw, ed_name, ed_ipv4, ed_ipv6, ed_out_ip, ed_mtu, cb_stack;
        HWND chk_auto_route, chk_strict_route, chk_sniff, ed_excl;
        // Group 2: ALL GreenTunnel / GreenDPI-Circumvention Options
        HWND chk_dpi_en, chk_sni_mid, chk_tls_rec, chk_https_only;
        HWND chk_allow_lan, chk_sys_proxy, chk_silent;
        HWND ed_frag_sz, ed_frag_delay, ed_gt_host, ed_gt_port;
        HWND cb_dns_mode, cb_ip_fam, chk_doh_en, chk_strict_dns;
        HWND ed_doh_pri, ed_doh_fb, ed_dot_host, ed_dot_port, ed_dns_cache, ed_plain_dns;

        void load_to_controls() {
            SendMessageW(chk_tun_en, BM_SETCHECK, working.adapter_enabled ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_auto_fw, BM_SETCHECK, working.gt_auto_firewall ? BST_CHECKED : BST_UNCHECKED, 0);
            SetWindowTextW(ed_name, utf8_to_wide(working.effective_adapter_name()).c_str());
            SetWindowTextW(ed_ipv4, utf8_to_wide(working.adapter_ipv4).c_str());
            SetWindowTextW(ed_ipv6, utf8_to_wide(working.adapter_ipv6).c_str());
            SetWindowTextW(ed_out_ip, utf8_to_wide(working.gt_outbound_ip).c_str());
            SetWindowTextW(ed_mtu, std::to_wstring(working.adapter_mtu).c_str());
            int stack_idx = 0; // 0=gvisor (Default), 1=mixed, 2=system
            if (working.adapter_stack == "mixed") stack_idx = 1;
            else if (working.adapter_stack == "system") stack_idx = 2;
            SendMessageW(cb_stack, CB_SETCURSEL, stack_idx, 0);
            SendMessageW(chk_auto_route, BM_SETCHECK, working.adapter_auto_route ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_strict_route, BM_SETCHECK, working.adapter_strict_route ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_sniff, BM_SETCHECK, working.adapter_sniff ? BST_CHECKED : BST_UNCHECKED, 0);
            SetWindowTextW(ed_excl, utf8_to_wide(working.adapter_exclude_cidrs).c_str());

            SendMessageW(chk_dpi_en, BM_SETCHECK, working.dpi_enabled ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_sni_mid, BM_SETCHECK, working.dpi_sni_midpoint ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_tls_rec, BM_SETCHECK, working.dpi_tls_records ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_https_only, BM_SETCHECK, working.gt_https_only ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_allow_lan, BM_SETCHECK, working.gt_allow_lan ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_sys_proxy, BM_SETCHECK, working.gt_system_proxy ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_silent, BM_SETCHECK, working.gt_silent_mode ? BST_CHECKED : BST_UNCHECKED, 0);
            SetWindowTextW(ed_frag_sz, std::to_wstring(working.dpi_fragment_size).c_str());
            SetWindowTextW(ed_frag_delay, std::to_wstring(working.dpi_fragment_delay_ms).c_str());
            SetWindowTextW(ed_gt_host, utf8_to_wide(working.gt_bind_host).c_str());
            SetWindowTextW(ed_gt_port, std::to_wstring(working.gt_proxy_port).c_str());

            int dm_idx = 0; // 0=doh, 1=dot, 2=plain, 3=system
            if (working.gt_dns_mode == "dot") dm_idx = 1;
            else if (working.gt_dns_mode == "plain") dm_idx = 2;
            else if (working.gt_dns_mode == "system") dm_idx = 3;
            SendMessageW(cb_dns_mode, CB_SETCURSEL, dm_idx, 0);

            int fam_idx = 0; // 0=ipv4, 1=ipv6, 2=dual
            if (working.gt_ip_family == "ipv6") fam_idx = 1;
            else if (working.gt_ip_family == "dual") fam_idx = 2;
            SendMessageW(cb_ip_fam, CB_SETCURSEL, fam_idx, 0);

            SendMessageW(chk_doh_en, BM_SETCHECK, working.doh_enabled ? BST_CHECKED : BST_UNCHECKED, 0);
            SendMessageW(chk_strict_dns, BM_SETCHECK, working.gt_strict_encrypted_dns ? BST_CHECKED : BST_UNCHECKED, 0);
            SetWindowTextW(ed_doh_pri, utf8_to_wide(working.doh_primary).c_str());
            SetWindowTextW(ed_doh_fb, utf8_to_wide(working.doh_fallback).c_str());
            SetWindowTextW(ed_dot_host, utf8_to_wide(working.gt_dot_host).c_str());
            SetWindowTextW(ed_dot_port, std::to_wstring(working.gt_dot_port).c_str());
            SetWindowTextW(ed_dns_cache, std::to_wstring(working.gt_dns_cache_size).c_str());
            SetWindowTextW(ed_plain_dns, utf8_to_wide(working.gt_plain_dns).c_str());
        }
    } st{settings};

    static const wchar_t* CLS = L"VIRUS_AdapterDpiDlg";
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
                return 0;
            }
            if (!s) return DefWindowProcW(h, m, w, l);
            if (m == WM_COMMAND) {
                int id = LOWORD(w);
                if (id == 7101) { // Reset Defaults
                    AppSettings def;
                    s->working.adapter_enabled = def.adapter_enabled;
                    s->working.adapter_name = def.adapter_name;
                    s->working.adapter_ipv4 = def.adapter_ipv4;
                    s->working.adapter_ipv6 = def.adapter_ipv6;
                    s->working.adapter_mtu = def.adapter_mtu;
                    s->working.adapter_stack = def.adapter_stack;
                    s->working.adapter_auto_route = def.adapter_auto_route;
                    s->working.adapter_strict_route = def.adapter_strict_route;
                    s->working.adapter_sniff = def.adapter_sniff;
                    s->working.adapter_exclude_cidrs = def.adapter_exclude_cidrs;
                    s->working.dpi_enabled = def.dpi_enabled;
                    s->working.dpi_fragment_size = def.dpi_fragment_size;
                    s->working.dpi_sni_midpoint = def.dpi_sni_midpoint;
                    s->working.dpi_tls_records = def.dpi_tls_records;
                    s->working.dpi_fragment_delay_ms = def.dpi_fragment_delay_ms;
                    s->working.gt_bind_host = def.gt_bind_host;
                    s->working.gt_proxy_port = def.gt_proxy_port;
                    s->working.gt_https_only = def.gt_https_only;
                    s->working.gt_system_proxy = def.gt_system_proxy;
                    s->working.gt_allow_lan = def.gt_allow_lan;
                    s->working.gt_auto_firewall = def.gt_auto_firewall;
                    s->working.gt_outbound_ip = def.gt_outbound_ip;
                    s->working.gt_silent_mode = def.gt_silent_mode;
                    s->working.gt_dns_mode = def.gt_dns_mode;
                    s->working.doh_enabled = def.doh_enabled;
                    s->working.doh_primary = def.doh_primary;
                    s->working.doh_fallback = def.doh_fallback;
                    s->working.gt_dot_host = def.gt_dot_host;
                    s->working.gt_dot_port = def.gt_dot_port;
                    s->working.gt_plain_dns = def.gt_plain_dns;
                    s->working.gt_ip_family = def.gt_ip_family;
                    s->working.gt_strict_encrypted_dns = def.gt_strict_encrypted_dns;
                    s->working.gt_dns_cache_size = def.gt_dns_cache_size;
                    s->load_to_controls();
                    return 0;
                }
                if (id == IDOK) {
                    s->working.adapter_enabled = (SendMessageW(s->chk_tun_en, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.gt_auto_firewall = (SendMessageW(s->chk_auto_fw, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.adapter_name = detail::trim_copy(get_window_text_utf8(s->ed_name));
                    if (s->working.adapter_name.empty()) s->working.adapter_name = "VIRUS-TUN";
                    s->working.adapter_ipv4 = detail::trim_copy(get_window_text_utf8(s->ed_ipv4));
                    if (s->working.adapter_ipv4.empty()) s->working.adapter_ipv4 = "172.19.0.1/30";
                    s->working.adapter_ipv6 = detail::trim_copy(get_window_text_utf8(s->ed_ipv6));
                    s->working.gt_outbound_ip = detail::trim_copy(get_window_text_utf8(s->ed_out_ip));
                    try {
                        int mtu = std::stoi(detail::trim_copy(get_window_text_utf8(s->ed_mtu)));
                        s->working.adapter_mtu = std::clamp(mtu, 1280, 9000);
                    } catch (...) { s->working.adapter_mtu = 1420; }
                    int sidx = static_cast<int>(SendMessageW(s->cb_stack, CB_GETCURSEL, 0, 0));
                    s->working.adapter_stack = (sidx == 1) ? "mixed" : (sidx == 2 ? "system" : "gvisor");
                    s->working.adapter_auto_route = (SendMessageW(s->chk_auto_route, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.adapter_strict_route = (SendMessageW(s->chk_strict_route, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.adapter_sniff = (SendMessageW(s->chk_sniff, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.adapter_exclude_cidrs = detail::trim_copy(get_window_text_utf8(s->ed_excl));

                    s->working.dpi_enabled = (SendMessageW(s->chk_dpi_en, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.dpi_sni_midpoint = (SendMessageW(s->chk_sni_mid, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.dpi_tls_records = (SendMessageW(s->chk_tls_rec, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.gt_https_only = (SendMessageW(s->chk_https_only, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.gt_allow_lan = (SendMessageW(s->chk_allow_lan, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.gt_system_proxy = (SendMessageW(s->chk_sys_proxy, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.gt_silent_mode = (SendMessageW(s->chk_silent, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    try {
                        int fsz = std::stoi(detail::trim_copy(get_window_text_utf8(s->ed_frag_sz)));
                        s->working.dpi_fragment_size = std::clamp(fsz, 2, 1400);
                    } catch (...) { s->working.dpi_fragment_size = 40; }
                    try {
                        int fdl = std::stoi(detail::trim_copy(get_window_text_utf8(s->ed_frag_delay)));
                        s->working.dpi_fragment_delay_ms = std::clamp(fdl, 0, 500);
                    } catch (...) { s->working.dpi_fragment_delay_ms = 0; }
                    s->working.gt_bind_host = detail::trim_copy(get_window_text_utf8(s->ed_gt_host));
                    if (s->working.gt_bind_host.empty()) s->working.gt_bind_host = "127.0.0.1";
                    try {
                        int gp = std::stoi(detail::trim_copy(get_window_text_utf8(s->ed_gt_port)));
                        s->working.gt_proxy_port = std::clamp(gp, 1024, 65535);
                    } catch (...) { s->working.gt_proxy_port = DEFAULT_LOCAL_PROXY_PORT; }

                    int dm_idx = static_cast<int>(SendMessageW(s->cb_dns_mode, CB_GETCURSEL, 0, 0));
                    s->working.gt_dns_mode = (dm_idx == 1) ? "dot" : (dm_idx == 2 ? "plain" : (dm_idx == 3 ? "system" : "doh"));
                    int fam_idx = static_cast<int>(SendMessageW(s->cb_ip_fam, CB_GETCURSEL, 0, 0));
                    s->working.gt_ip_family = (fam_idx == 1) ? "ipv6" : (fam_idx == 2 ? "dual" : "ipv4");

                    s->working.doh_enabled = (SendMessageW(s->chk_doh_en, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.gt_strict_encrypted_dns = (SendMessageW(s->chk_strict_dns, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    s->working.doh_primary = detail::trim_copy(get_window_text_utf8(s->ed_doh_pri));
                    if (s->working.doh_primary.empty()) s->working.doh_primary = "https://1.1.1.1/dns-query";
                    s->working.doh_fallback = detail::trim_copy(get_window_text_utf8(s->ed_doh_fb));
                    if (s->working.doh_fallback.empty()) s->working.doh_fallback = "https://8.8.8.8/dns-query";
                    s->working.gt_dot_host = detail::trim_copy(get_window_text_utf8(s->ed_dot_host));
                    if (s->working.gt_dot_host.empty()) s->working.gt_dot_host = "1.1.1.1";
                    try {
                        int dp = std::stoi(detail::trim_copy(get_window_text_utf8(s->ed_dot_port)));
                        s->working.gt_dot_port = std::clamp(dp, 1, 65535);
                    } catch (...) { s->working.gt_dot_port = 853; }
                    try {
                        int cs = std::stoi(detail::trim_copy(get_window_text_utf8(s->ed_dns_cache)));
                        s->working.gt_dns_cache_size = std::clamp(cs, 64, 65536);
                    } catch (...) { s->working.gt_dns_cache_size = 2048; }
                    s->working.gt_plain_dns = detail::trim_copy(get_window_text_utf8(s->ed_plain_dns));
                    if (s->working.gt_plain_dns.empty()) s->working.gt_plain_dns = "1.1.1.1";

                    s->ok = true;
                    s->done = true;
                    return 0;
                }
                if (id == IDCANCEL) { s->done = true; return 0; }
            }
            if (m == WM_CLOSE) { s->done = true; return 0; }
            return DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = CLS;
        RegisterClassExW(&wc);
        reg = true;
    }

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 700, H = 664;
    int X = std::max(10, static_cast<int>(pr.left + ((pr.right - pr.left) - W) / 2));
    int Y = std::max(10, static_cast<int>(pr.top + ((pr.bottom - pr.top) - H) / 2));

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, CLS, L"Adapter & GreenDPI Settings — VIRUS",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, X, Y, W, H, parent, nullptr, GetModuleHandleW(nullptr), &st);
    st.font = create_ui_font(9, false);
    st.font_b = create_ui_font(9, true);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id = 0, DWORD ex = 0, bool bold = false) {
        HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(bold ? st.font_b : st.font), TRUE);
        return c;
    };

    // Group 1: Virtual Network Adapter (Sing-box Wintun)
    mk(L"BUTTON", L"Virtual Network Adapter (Sing-box Wintun — Zero Custom Kernel Driver)", BS_GROUPBOX, 14, 10, 656, 194, 0, 0, true);
    st.chk_tun_en = mk(L"BUTTON", L"Enable VIRUS Virtual TUN Adapter", BS_AUTOCHECKBOX | WS_TABSTOP, 28, 30, 260, 20);
    st.chk_auto_fw = mk(L"BUTTON", L"Auto Windows Firewall Rule", BS_AUTOCHECKBOX | WS_TABSTOP, 360, 30, 220, 20);

    mk(L"STATIC", L"Adapter Name:", 0, 28, 58, 96, 18);
    st.ed_name = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 128, 55, 208, 22, 7001, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"TUN Stack:", 0, 360, 58, 76, 18);
    st.cb_stack = mk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 444, 55, 210, 110, 7002);
    SendMessageW(st.cb_stack, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"gvisor (Default)"));
    SendMessageW(st.cb_stack, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"mixed"));
    SendMessageW(st.cb_stack, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"system"));

    mk(L"STATIC", L"IPv4 CIDR:", 0, 28, 86, 96, 18);
    st.ed_ipv4 = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 128, 83, 208, 22, 7003, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"MTU:", 0, 360, 86, 76, 18);
    st.ed_mtu = mk(L"EDIT", L"", WS_TABSTOP | ES_NUMBER, 444, 83, 210, 22, 7004, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"IPv6 CIDR:", 0, 28, 114, 96, 18);
    st.ed_ipv6 = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 128, 111, 208, 22, 7005, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Outbound IP:", 0, 360, 114, 82, 18);
    st.ed_out_ip = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 444, 111, 210, 22, 7011, WS_EX_CLIENTEDGE);

    st.chk_auto_route = mk(L"BUTTON", L"Auto Route", BS_AUTOCHECKBOX | WS_TABSTOP, 28, 142, 110, 20);
    st.chk_strict_route = mk(L"BUTTON", L"Strict Route", BS_AUTOCHECKBOX | WS_TABSTOP, 160, 142, 120, 20);
    st.chk_sniff = mk(L"BUTTON", L"Protocol Sniffing (TLS/HTTP)", BS_AUTOCHECKBOX | WS_TABSTOP, 360, 142, 230, 20);

    mk(L"STATIC", L"Exclude CIDRs:", 0, 28, 171, 96, 18);
    st.ed_excl = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 128, 168, 526, 22, 7006, WS_EX_CLIENTEDGE);

    // Group 2: ALL GreenTunnel / GreenDPI-Circumvention Options
    mk(L"BUTTON", L"GreenTunnel / GreenDPI Circumvention && Encrypted DNS (All Options)", BS_GROUPBOX, 14, 212, 656, 364, 0, 0, true);
    st.chk_dpi_en = mk(L"BUTTON", L"Enable DPI Circumvention (Default: ON)", BS_AUTOCHECKBOX | WS_TABSTOP, 28, 234, 290, 20);
    st.chk_sni_mid = mk(L"BUTTON", L"Surgical SNI-Midpoint Split (PQ ML-KEM Safe)", BS_AUTOCHECKBOX | WS_TABSTOP, 340, 234, 316, 20);

    st.chk_tls_rec = mk(L"BUTTON", L"TLS Record Split (--tls-records)", BS_AUTOCHECKBOX | WS_TABSTOP, 28, 258, 290, 20);
    st.chk_https_only = mk(L"BUTTON", L"HTTPS-Only Mode (--https-only)", BS_AUTOCHECKBOX | WS_TABSTOP, 340, 258, 300, 20);

    st.chk_allow_lan = mk(L"BUTTON", L"Allow LAN Proxy (0.0.0.0)", BS_AUTOCHECKBOX | WS_TABSTOP, 28, 282, 190, 20);
    st.chk_sys_proxy = mk(L"BUTTON", L"Windows System Proxy", BS_AUTOCHECKBOX | WS_TABSTOP, 236, 282, 180, 20);
    st.chk_silent = mk(L"BUTTON", L"Silent Mode (--silent)", BS_AUTOCHECKBOX | WS_TABSTOP, 444, 282, 200, 20);

    mk(L"STATIC", L"Chunk (B):", 0, 28, 312, 70, 18);
    st.ed_frag_sz = mk(L"EDIT", L"", WS_TABSTOP | ES_NUMBER, 100, 309, 64, 22, 7007, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Delay (ms):", 0, 178, 312, 72, 18);
    st.ed_frag_delay = mk(L"EDIT", L"", WS_TABSTOP | ES_NUMBER, 252, 309, 64, 22, 7008, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Bind Host:", 0, 336, 312, 68, 18);
    st.ed_gt_host = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 408, 309, 114, 22, 7012, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Port:", 0, 534, 312, 36, 18);
    st.ed_gt_port = mk(L"EDIT", L"", WS_TABSTOP | ES_NUMBER, 574, 309, 80, 22, 7013, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"DNS Mode (--dns):", 0, 28, 344, 116, 18);
    st.cb_dns_mode = mk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 148, 341, 188, 120, 7014);
    SendMessageW(st.cb_dns_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Over HTTPS (DoH)"));
    SendMessageW(st.cb_dns_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Over TLS (DoT)"));
    SendMessageW(st.cb_dns_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Plain UDP DNS"));
    SendMessageW(st.cb_dns_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"System DNS (Off)"));

    mk(L"STATIC", L"IP Family (--family):", 0, 360, 344, 122, 18);
    st.cb_ip_fam = mk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 488, 341, 166, 110, 7015);
    SendMessageW(st.cb_ip_fam, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ipv4 (Default)"));
    SendMessageW(st.cb_ip_fam, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ipv6"));
    SendMessageW(st.cb_ip_fam, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"dual (IPv4 + IPv6)"));

    st.chk_doh_en = mk(L"BUTTON", L"Enable Encrypted DNS (Prevent ISP Poisoning)", BS_AUTOCHECKBOX | WS_TABSTOP, 28, 372, 300, 20);
    st.chk_strict_dns = mk(L"BUTTON", L"Strict Encrypted DNS (No Plain Fallback)", BS_AUTOCHECKBOX | WS_TABSTOP, 340, 372, 310, 20);

    mk(L"STATIC", L"Primary DoH URL:", 0, 28, 402, 116, 18);
    st.ed_doh_pri = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 148, 399, 506, 22, 7009, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"Fallback DoH URL:", 0, 28, 432, 116, 18);
    st.ed_doh_fb = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 148, 429, 506, 22, 7010, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"DoT Host (--dot):", 0, 28, 462, 116, 18);
    st.ed_dot_host = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 148, 459, 188, 22, 7016, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"DoT Port:", 0, 352, 462, 62, 18);
    st.ed_dot_port = mk(L"EDIT", L"", WS_TABSTOP | ES_NUMBER, 418, 459, 68, 22, 7017, WS_EX_CLIENTEDGE);
    mk(L"STATIC", L"DNS Cache:", 0, 502, 462, 74, 18);
    st.ed_dns_cache = mk(L"EDIT", L"", WS_TABSTOP | ES_NUMBER, 580, 459, 74, 22, 7018, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"Plain DNS Server:", 0, 28, 492, 116, 18);
    st.ed_plain_dns = mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 148, 489, 188, 22, 7019, WS_EX_CLIENTEDGE);

    mk(L"STATIC", L"All GreenTunnel v3 / GreenDPI-Circumvention options persist in virus_settings.ini and apply live.",
       0, 28, 528, 626, 36);

    mk(L"BUTTON", L"Reset Defaults", WS_TABSTOP, 14, 588, 120, 28, 7101);
    mk(L"BUTTON", L"OK", WS_TABSTOP | BS_DEFPUSHBUTTON, 492, 588, 86, 28, IDOK);
    mk(L"BUTTON", L"Cancel", WS_TABSTOP, 584, 588, 86, 28, IDCANCEL);

    st.load_to_controls();
    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    DeleteObject(st.font_b);
    if (st.ok) {
        st.working.sync_adapter_to_sb_params();
        settings = std::move(st.working);
        return true;
    }
    return false;
}


// =========================================================================
// 7. Full Sing-box Configuration Dialog (All 107 Parameters + Per-Param '?' Help + Live JSON Check)
// =========================================================================
inline bool show_singbox_config_dialog(HWND parent, AppSettings& settings,
                                       const ProxifierProfile& prof,
                                       const std::vector<AdapterInfo>& adapters,
                                       const std::string& exe_dir,
                                       int initial_tab = 0) {
    struct RowCtrl {
        size_t param_idx = 0;
        HWND lbl = nullptr;
        HWND input = nullptr;
        HWND btn_help = nullptr;
        int base_y = 0;
    };

    struct State {
        AppSettings working;
        const ProxifierProfile* prof = nullptr;
        const std::vector<AdapterInfo>* adapters = nullptr;
        std::string exe_dir;
        HFONT font = nullptr;
        HFONT font_b = nullptr;
        HFONT font_mono = nullptr;
        HWND dlg = nullptr;
        HWND tab = nullptr;
        HWND scroll_pane = nullptr;
        HWND ed_json = nullptr;
        HWND btn_refresh = nullptr;
        HWND btn_check = nullptr;
        HWND lbl_check = nullptr;
        int cur_tab = 0;
        int scroll_y = 0;
        int content_h = 0;
        std::vector<RowCtrl> rows;
        bool ok = false;
        bool done = false;

        std::string read_row_value(const RowCtrl& rc) const {
            const auto& m = all_singbox_params()[rc.param_idx];
            if (m.ctrl == SbCtrlType::BOOL) {
                return (SendMessageW(rc.input, BM_GETCHECK, 0, 0) == BST_CHECKED) ? "true" : "false";
            } else if (m.ctrl == SbCtrlType::COMBO) {
                int sel = static_cast<int>(SendMessageW(rc.input, CB_GETCURSEL, 0, 0));
                if (sel < 0) return m.default_val;
                int len = static_cast<int>(SendMessageW(rc.input, CB_GETLBTEXTLEN, sel, 0));
                if (len <= 0) return {};
                std::wstring w(static_cast<size_t>(len) + 1, L'\0');
                SendMessageW(rc.input, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(w.data()));
                w.resize(static_cast<size_t>(len));
                std::string s = wide_to_utf8(w);
                return (s == "(empty)") ? std::string{} : s;
            }
            return get_window_text_utf8(rc.input);
        }

        void save_current_tab_values() {
            for (const auto& rc : rows) {
                const auto& m = all_singbox_params()[rc.param_idx];
                working.sb_params[m.key] = read_row_value(rc);
            }
            working.sync_sb_params_to_adapter();
        }

        void clear_rows() {
            for (auto& rc : rows) {
                if (rc.lbl) DestroyWindow(rc.lbl);
                if (rc.input) DestroyWindow(rc.input);
                if (rc.btn_help) DestroyWindow(rc.btn_help);
            }
            rows.clear();
            scroll_y = 0;
            content_h = 0;
        }

        void reposition_scroll() {
            if (!scroll_pane) return;
            RECT pr{};
            GetClientRect(scroll_pane, &pr);
            int view_h = std::max(100, static_cast<int>(pr.bottom - pr.top));
            int max_scroll = std::max(0, content_h - view_h);
            scroll_y = std::clamp(scroll_y, 0, max_scroll);

            SCROLLINFO si{sizeof(si)};
            si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
            si.nMin = 0;
            si.nMax = std::max(0, content_h - 1);
            si.nPage = static_cast<UINT>(view_h);
            si.nPos = scroll_y;
            SetScrollInfo(scroll_pane, SB_VERT, &si, TRUE);

            HDWP hdwp = BeginDeferWindowPos(static_cast<int>(rows.size() * 3));
            for (const auto& rc : rows) {
                int y = rc.base_y - scroll_y;
                if (hdwp) {
                    if (rc.lbl) hdwp = DeferWindowPos(hdwp, rc.lbl, nullptr, 14, y + 4, 226, 20, SWP_NOZORDER | SWP_NOSIZE);
                    if (rc.input) {
                        const auto& m = all_singbox_params()[rc.param_idx];
                        int iy = (m.ctrl == SbCtrlType::BOOL) ? (y + 3) : (y + 1);
                        hdwp = DeferWindowPos(hdwp, rc.input, nullptr, 246, iy, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
                    }
                    if (rc.btn_help) hdwp = DeferWindowPos(hdwp, rc.btn_help, nullptr, 766, y + 1, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
                }
            }
            if (hdwp) EndDeferWindowPos(hdwp);
            InvalidateRect(scroll_pane, nullptr, TRUE);
        }

        void refresh_json_preview() {
            save_current_tab_values();
            std::string js = generate_singbox_config_json(*prof, working.direct_bypass, *adapters, working);
            std::string crlf;
            crlf.reserve(js.size() + 256);
            for (char c : js) {
                if (c == '\n') crlf += "\r\n";
                else crlf.push_back(c);
            }
            SetWindowTextW(ed_json, utf8_to_wide(crlf).c_str());
        }

        void populate_tab(int t) {
            cur_tab = t;
            clear_rows();
            bool is_json = (t == 6);
            ShowWindow(scroll_pane, is_json ? SW_HIDE : SW_SHOW);
            ShowWindow(ed_json, is_json ? SW_SHOW : SW_HIDE);
            ShowWindow(btn_refresh, is_json ? SW_SHOW : SW_HIDE);
            ShowWindow(btn_check, is_json ? SW_SHOW : SW_HIDE);
            ShowWindow(lbl_check, is_json ? SW_SHOW : SW_HIDE);

            if (is_json) {
                refresh_json_preview();
                return;
            }

            HINSTANCE hi = GetModuleHandleW(nullptr);
            const auto& params = all_singbox_params();
            int y = 12;
            for (size_t i = 0; i < params.size(); ++i) {
                const auto& m = params[i];
                if (m.tab != t) continue;

                RowCtrl rc;
                rc.param_idx = i;
                rc.base_y = y;

                std::wstring wlbl = utf8_to_wide(std::string(m.label) + ":");
                rc.lbl = CreateWindowExW(0, L"STATIC", wlbl.c_str(),
                                         WS_CHILD | WS_VISIBLE | SS_LEFT,
                                         14, y + 4, 226, 20, scroll_pane, nullptr, hi, nullptr);
                SendMessageW(rc.lbl, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

                std::string cur_val = working.get_sb(m.key);
                if (m.ctrl == SbCtrlType::BOOL) {
                    std::string kl = m.key;
                    std::string ll = m.label;
                    bool is_neg = (kl.find("disable") != std::string::npos || ll.find("Disable") != std::string::npos);
                    std::wstring wchk = utf8_to_wide(std::string(is_neg ? "Yes   (" : "Enabled   (") + m.json_path + ")");
                    rc.input = CreateWindowExW(0, L"BUTTON", wchk.c_str(),
                                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                               246, y + 3, 510, 20, scroll_pane,
                                               reinterpret_cast<HMENU>(static_cast<intptr_t>(9000 + i)), hi, nullptr);
                    SendMessageW(rc.input, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
                    bool bv = (cur_val == "true" || cur_val == "1");
                    SendMessageW(rc.input, BM_SETCHECK, bv ? BST_CHECKED : BST_UNCHECKED, 0);
                } else if (m.ctrl == SbCtrlType::COMBO) {
                    rc.input = CreateWindowExW(0, L"COMBOBOX", L"",
                                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                                               246, y + 1, 510, 160, scroll_pane,
                                               reinterpret_cast<HMENU>(static_cast<intptr_t>(9000 + i)), hi, nullptr);
                    SendMessageW(rc.input, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
                    std::string opts = m.options;
                    size_t start = 0;
                    int idx = 0, sel_idx = 0;
                    while (true) {
                        size_t bar = opts.find('|', start);
                        std::string tok = (bar == std::string::npos) ? opts.substr(start) : opts.substr(start, bar - start);
                        std::wstring wtok = utf8_to_wide(tok.empty() ? "(empty)" : tok);
                        SendMessageW(rc.input, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wtok.c_str()));
                        if (tok == cur_val) sel_idx = idx;
                        ++idx;
                        if (bar == std::string::npos) break;
                        start = bar + 1;
                    }
                    SendMessageW(rc.input, CB_SETCURSEL, sel_idx, 0);
                } else {
                    DWORD estyle = WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL;
                    if (m.ctrl == SbCtrlType::INT) estyle |= ES_NUMBER;
                    rc.input = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", utf8_to_wide(cur_val).c_str(),
                                               estyle, 246, y + 1, 510, 23, scroll_pane,
                                               reinterpret_cast<HMENU>(static_cast<intptr_t>(9000 + i)), hi, nullptr);
                    SendMessageW(rc.input, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
                }

                rc.btn_help = CreateWindowExW(0, L"BUTTON", L"?",
                                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                              766, y + 1, 30, 23, scroll_pane,
                                              reinterpret_cast<HMENU>(static_cast<intptr_t>(8000 + i)), hi, nullptr);
                SendMessageW(rc.btn_help, WM_SETFONT, reinterpret_cast<WPARAM>(font_b), TRUE);

                rows.push_back(rc);
                y += 33;
            }
            content_h = y + 14;
            reposition_scroll();
        }
    };

    State st;
    st.working = settings;
    st.working.sync_adapter_to_sb_params();
    st.prof = &prof;
    st.adapters = &adapters;
    st.exe_dir = exe_dir;
    st.font = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    st.font_b = CreateFontW(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    st.font_mono = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");

    auto scroll_proc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
        State* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(l);
            SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }
        if (!s) return DefWindowProcW(h, m, w, l);
        switch (m) {
            case WM_VSCROLL: {
                int code = LOWORD(w);
                if (code == SB_LINEUP) s->scroll_y -= 33;
                else if (code == SB_LINEDOWN) s->scroll_y += 33;
                else if (code == SB_PAGEUP) s->scroll_y -= 264;
                else if (code == SB_PAGEDOWN) s->scroll_y += 264;
                else if (code == SB_THUMBTRACK || code == SB_THUMBPOSITION) {
                    SCROLLINFO si{sizeof(si)};
                    si.fMask = SIF_TRACKPOS;
                    GetScrollInfo(h, SB_VERT, &si);
                    s->scroll_y = si.nTrackPos;
                }
                s->reposition_scroll();
                return 0;
            }
            case WM_MOUSEWHEEL: {
                int delta = GET_WHEEL_DELTA_WPARAM(w);
                s->scroll_y -= (delta / WHEEL_DELTA) * 66;
                s->reposition_scroll();
                return 0;
            }
            case WM_COMMAND: {
                int id = LOWORD(w);
                if (id >= 8000 && id < 8000 + static_cast<int>(all_singbox_params().size())) {
                    const auto& pm = all_singbox_params()[static_cast<size_t>(id - 8000)];
                    std::wstring wtitle = utf8_to_wide(std::string("Sing-box Parameter Help — ") + pm.label);
                    std::wstring wbody = utf8_to_wide(format_param_help_text(pm));
                    MessageBoxW(s->dlg, wbody.c_str(), wtitle.c_str(), MB_OK | MB_ICONINFORMATION);
                    return 0;
                }
                break;
            }
        }
        return DefWindowProcW(h, m, w, l);
    };

    auto dlg_proc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
        State* s = reinterpret_cast<State*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(l);
            SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }
        if (!s) return DefWindowProcW(h, m, w, l);
        switch (m) {
            case WM_APP + 10: {
                int nt = std::clamp(static_cast<int>(w), 0, 6);
                s->save_current_tab_values();
                TabCtrl_SetCurSel(s->tab, nt);
                s->populate_tab(nt);
                return 0;
            }
            case WM_MOUSEWHEEL:
                if (s->cur_tab != 6 && s->scroll_pane) {
                    return SendMessageW(s->scroll_pane, WM_MOUSEWHEEL, w, l);
                }
                break;
            case WM_NOTIFY: {
                auto* nm = reinterpret_cast<NMHDR*>(l);
                if (nm->hwndFrom == s->tab && nm->code == TCN_SELCHANGE) {
                    s->save_current_tab_values();
                    int sel = TabCtrl_GetCurSel(s->tab);
                    s->populate_tab(sel);
                    return 0;
                }
                break;
            }
            case WM_COMMAND: {
                int id = LOWORD(w);
                if (id == 7301) { // Reset All Defaults
                    s->working.sb_params.clear();
                    for (const auto& pm : all_singbox_params()) {
                        s->working.sb_params[pm.key] = pm.default_val;
                    }
                    s->working.sync_sb_params_to_adapter();
                    s->populate_tab(s->cur_tab);
                    return 0;
                }
                if (id == 7302) { // Refresh JSON
                    s->refresh_json_preview();
                    SetWindowTextW(s->lbl_check, L"JSON refreshed from current settings.");
                    return 0;
                }
                if (id == 7303) { // Validate with sing-box check
                    s->refresh_json_preview();
                    std::string js = generate_singbox_config_json(*s->prof, s->working.direct_bypass, *s->adapters, s->working);
                    std::string out;
                    bool pass = run_singbox_check(s->exe_dir, js, out);
                    std::string summary = (pass ? "[PASS] " : "[ERROR] ") + out;
                    SetWindowTextW(s->lbl_check, utf8_to_wide(summary).c_str());
                    return 0;
                }
                if (id == IDOK) {
                    s->save_current_tab_values();
                    s->ok = true;
                    s->done = true;
                    return 0;
                }
                if (id == IDCANCEL) {
                    s->done = true;
                    return 0;
                }
                break;
            }
            case WM_CLOSE:
                s->done = true;
                return 0;
        }
        return DefWindowProcW(h, m, w, l);
    };

    HINSTANCE hi = GetModuleHandleW(nullptr);
    WNDCLASSEXW swc{sizeof(swc)};
    swc.lpfnWndProc = scroll_proc;
    swc.hInstance = hi;
    swc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    swc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    swc.lpszClassName = L"VIRUS_SbScrollPane";
    RegisterClassExW(&swc);

    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = dlg_proc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"VIRUS_DlgSingboxConfig";
    RegisterClassExW(&wc);

    RECT pr{};
    GetWindowRect(parent, &pr);
    int W = 880, H = 640;
    int X = std::max(10, static_cast<int>(pr.left + ((pr.right - pr.left) - W) / 2));
    int Y = std::max(10, static_cast<int>(pr.top + ((pr.bottom - pr.top) - H) / 2));
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName,
                               L"Sing-box Full Configuration (All Parameters + '?' Help) — VIRUS",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                               X, Y, W, H, parent, nullptr, hi, &st);
    st.dlg = dlg;

    HWND banner = CreateWindowExW(0, L"STATIC",
        L"  Configure EVERY sing-box parameter across all sections. Click [?] beside any option for Function, Capabilities, Use Case & Example.",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE | SS_NOPREFIX, 12, 8, 842, 22, dlg, nullptr, hi, nullptr);
    SendMessageW(banner, WM_SETFONT, reinterpret_cast<WPARAM>(st.font_b), TRUE);

    st.tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                             12, 34, 842, 514, dlg, reinterpret_cast<HMENU>(7300), hi, nullptr);
    SendMessageW(st.tab, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);

    const wchar_t* tab_labels[7] = {
        L"Log (4)", L"TUN Adapter (All 37)", L"DNS Engine (21)",
        L"Route && Dial (17)", L"NTP && Certs (8)", L"Experimental (20)", L"Live JSON && Check"
    };
    for (int i = 0; i < 7; ++i) {
        TCITEMW ti{};
        ti.mask = TCIF_TEXT;
        ti.pszText = const_cast<wchar_t*>(tab_labels[i]);
        TabCtrl_InsertItem(st.tab, i, &ti);
    }

    st.scroll_pane = CreateWindowExW(WS_EX_CLIENTEDGE, L"VIRUS_SbScrollPane", L"",
                                     WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_CLIPCHILDREN,
                                     20, 66, 826, 474, dlg, nullptr, hi, &st);

    st.ed_json = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                 WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                 20, 66, 826, 412, dlg, nullptr, hi, nullptr);
    SendMessageW(st.ed_json, WM_SETFONT, reinterpret_cast<WPARAM>(st.font_mono), TRUE);

    st.btn_refresh = CreateWindowExW(0, L"BUTTON", L"Refresh JSON", WS_CHILD | WS_TABSTOP,
                                     20, 486, 114, 26, dlg, reinterpret_cast<HMENU>(7302), hi, nullptr);
    SendMessageW(st.btn_refresh, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);

    st.btn_check = CreateWindowExW(0, L"BUTTON", L"Validate (sing-box check)", WS_CHILD | WS_TABSTOP,
                                   142, 486, 178, 26, dlg, reinterpret_cast<HMENU>(7303), hi, nullptr);
    SendMessageW(st.btn_check, WM_SETFONT, reinterpret_cast<WPARAM>(st.font_b), TRUE);

    st.lbl_check = CreateWindowExW(0, L"STATIC", L"Click 'Validate (sing-box check)' to verify generated JSON with bundled sing-box.exe.",
                                   WS_CHILD | SS_LEFT | SS_CENTERIMAGE,
                                   330, 486, 516, 26, dlg, nullptr, hi, nullptr);
    SendMessageW(st.lbl_check, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);

    HWND b_reset = CreateWindowExW(0, L"BUTTON", L"Reset All Defaults", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                   12, 560, 136, 28, dlg, reinterpret_cast<HMENU>(7301), hi, nullptr);
    SendMessageW(b_reset, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);

    HWND b_ok = CreateWindowExW(0, L"BUTTON", L"Apply && Save", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                646, 560, 108, 28, dlg, reinterpret_cast<HMENU>(IDOK), hi, nullptr);
    SendMessageW(b_ok, WM_SETFONT, reinterpret_cast<WPARAM>(st.font_b), TRUE);

    HWND b_cancel = CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                    762, 560, 92, 28, dlg, reinterpret_cast<HMENU>(IDCANCEL), hi, nullptr);
    SendMessageW(b_cancel, WM_SETFONT, reinterpret_cast<WPARAM>(st.font), TRUE);

    int clamped_tab = std::clamp(initial_tab, 0, 6);
    TabCtrl_SetCurSel(st.tab, clamped_tab);
    st.populate_tab(clamped_tab);

    run_modal_loop(dlg, parent, st.done);
    DeleteObject(st.font);
    DeleteObject(st.font_b);
    DeleteObject(st.font_mono);
    if (st.ok) {
        settings = std::move(st.working);
        return true;
    }
    return false;
}

} // namespace virus::ui
#endif
