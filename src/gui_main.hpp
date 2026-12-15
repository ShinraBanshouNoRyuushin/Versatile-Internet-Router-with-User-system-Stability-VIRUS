#pragma once
#include "app_settings.hpp"
#include "gui_dialogs.hpp"
#include "router_engine.hpp"
#include "version.hpp"
#include "virus_privilege.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <gdiplus.h>
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <string>
#include <cctype>
#include <unordered_map>
#include <vector>

namespace virus::ui {

// Menu & Command IDs
enum CmdId : int {
    IDM_FILE_NEW = 1001,
    IDM_FILE_LOAD = 1002,
    IDM_FILE_SAVE = 1003,
    IDM_FILE_SAVE_AS = 1004,
    IDM_FILE_EXIT = 1006,
    IDM_PRIV_ADMIN = 1007,
    IDM_PRIV_SYSTEM = 1008,
    IDM_PRIV_TI = 1009,

    IDM_PROF_PROXIES = 1101,
    IDM_PROF_RULES = 1102,
    IDM_PROF_DNS = 1103,
    IDM_PROF_BYPASS = 1104,
    IDM_PROF_DIRECT = 1105,
    IDM_PROF_LOOP = 1106,
    IDM_PROF_FAILOVER = 1107,
    IDM_PROF_ADAPTER_DPI = 1108,
    IDM_PROF_SINGBOX_CFG = 1109,

    IDM_LOG_ERR = 1201,
    IDM_LOG_NORMAL = 1202,
    IDM_LOG_VERBOSE = 1203,
    IDM_LOG_DEBUG = 1204,
    IDM_LOG_FILE = 1205,
    IDM_LOG_CLEAR = 1206,

    IDM_VIEW_ADAPTERS = 1301,
    IDM_VIEW_STATS = 1302,
    IDM_VIEW_TOPMOST = 1303,
    IDM_VIEW_TRAY = 1304,
    IDM_TRAY_SHOW = 1305,
    IDM_VIEW_CLOSE_TRAY = 1306,
    IDM_VIEW_MIN_TRAY = 1307,

    IDM_HELP_STABILITY = 1401,
    IDM_HELP_ABOUT = 1402,

    IDB_CONN_CLOSE = 1501,
    IDB_CONN_KILL = 1502,
    IDB_CONN_CLEAR = 1503,
    IDB_CONN_ADDRULE = 1504,

    WM_TRAYICON = WM_APP + 10
};

class MainWindow {
public:
    MainWindow(RouterEngine& engine, AppSettings& settings) : engine_(engine), settings_(settings) {}
    ~MainWindow() {
        remove_tray_icon();
        if (font_ui_) DeleteObject(font_ui_);
        if (font_bold_) DeleteObject(font_bold_);
        if (font_mono_) DeleteObject(font_mono_);
        if (br_header_) DeleteObject(br_header_);
        if (icon_big_) DestroyIcon(icon_big_);
        if (icon_small_) DestroyIcon(icon_small_);
        if (img_apps_) ImageList_Destroy(img_apps_);
    }

    bool create(HINSTANCE hInst, int nCmdShow) {
        hinst_ = hInst;
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&icc);

        font_ui_ = create_ui_font(9, false, L"Segoe UI");
        font_bold_ = create_ui_font(9, true, L"Segoe UI");
        font_mono_ = create_ui_font(9, false, L"Consolas");
        br_header_ = CreateSolidBrush(RGB(232, 238, 247));

        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = wnd_proc_thunk;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        icon_big_ = reinterpret_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
        icon_small_ = reinterpret_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
        wc.hIcon = icon_big_ ? icon_big_ : LoadIconW(nullptr, IDI_SHIELD);
        wc.hIconSm = icon_small_ ? icon_small_ : wc.hIcon;
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"VIRUS_MainWindowClass";
        RegisterClassExW(&wc);

        int wx = (settings_.win_x >= 0) ? settings_.win_x : CW_USEDEFAULT;
        int wy = (settings_.win_y >= 0) ? settings_.win_y : CW_USEDEFAULT;
        hwnd_ = CreateWindowExW(0, wc.lpszClassName,
                                L"VIRUS — Default.ppx [Versatile Internet Router with User-system Stability]",
                                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                wx, wy, settings_.win_w, settings_.win_h,
                                nullptr, build_menu(), hInst, this);
        if (!hwnd_) return false;

        build_children();
        if (settings_.active_right_tab == 1) {
            TabCtrl_SetCurSel(tab_right_, 1);
            ShowWindow(lv_stats_, SW_HIDE);
            ShowWindow(lv_adapters_, SW_SHOW);
        }
        if (settings_.always_on_top) {
            topmost_ = true;
            SetWindowPos(hwnd_, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        }
        layout_children();
        add_tray_icon();
        sync_menu_checks();

        SetTimer(hwnd_, 1, 500, nullptr);
        ShowWindow(hwnd_, settings_.win_maximized ? SW_SHOWMAXIMIZED : nCmdShow);
        UpdateWindow(hwnd_);
        return true;
    }

    HWND hwnd() const { return hwnd_; }

private:
    static LRESULT CALLBACK wnd_proc_thunk(HWND h, UINT m, WPARAM w, LPARAM l) {
        MainWindow* self = nullptr;
        if (m == WM_NCCREATE) {
            self = reinterpret_cast<MainWindow*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
            SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            self->hwnd_ = h;
        } else {
            self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        }
        return self ? self->wnd_proc(h, m, w, l) : DefWindowProcW(h, m, w, l);
    }

    HMENU build_menu() {
        HMENU bar = CreateMenu();

        HMENU m_file = CreatePopupMenu();
        AppendMenuW(m_file, MF_STRING, IDM_FILE_NEW, L"&New Profile");
        AppendMenuW(m_file, MF_STRING, IDM_FILE_LOAD, L"&Load / Import Profile (.ppx)...");
        AppendMenuW(m_file, MF_STRING, IDM_FILE_SAVE, L"&Save Profile");
        AppendMenuW(m_file, MF_STRING, IDM_FILE_SAVE_AS, L"Save / Export Profile &As...");
        AppendMenuW(m_file, MF_SEPARATOR, 0, nullptr);
        HMENU m_priv = CreatePopupMenu();
        AppendMenuW(m_priv, MF_STRING, IDM_PRIV_ADMIN, L"&Administrator");
        AppendMenuW(m_priv, MF_STRING, IDM_PRIV_SYSTEM, L"NT AUTHORITY\\&SYSTEM");
        AppendMenuW(m_priv, MF_STRING, IDM_PRIV_TI, L"NT SERVICE\\&TrustedInstaller (TI)");
        AppendMenuW(m_file, MF_POPUP, reinterpret_cast<UINT_PTR>(m_priv), L"&Privilege Context");
        AppendMenuW(m_file, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m_file, MF_STRING, IDM_FILE_EXIT, L"E&xit");
        AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(m_file), L"&File");

        HMENU m_prof = CreatePopupMenu();
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_PROXIES, L"&Proxy Servers...");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_RULES, L"Proxification &Rules...");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_ADAPTER_DPI, L"&Adapter && DPI Settings...");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_SINGBOX_CFG, L"&Sing-box Full Configuration (All Options)...");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_DNS, L"&Name Resolution...");
        AppendMenuW(m_prof, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_BYPASS, L"Direct &Bypass Mode (Instant Zero-Restart)");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_DIRECT, L"Handle &Direct Connections");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_LOOP, L"Connection &Loop Detection");
        AppendMenuW(m_prof, MF_STRING, IDM_PROF_FAILOVER, L"Smart &Auto-Failover to Direct");
        AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(m_prof), L"&Profile");

        HMENU m_log = CreatePopupMenu();
        AppendMenuW(m_log, MF_STRING, IDM_LOG_ERR, L"Output Level: &Error Only");
        AppendMenuW(m_log, MF_STRING, IDM_LOG_NORMAL, L"Output Level: &Normal");
        AppendMenuW(m_log, MF_STRING, IDM_LOG_VERBOSE, L"Output Level: &Verbose");
        AppendMenuW(m_log, MF_STRING, IDM_LOG_DEBUG, L"Output Level: &Debug");
        AppendMenuW(m_log, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m_log, MF_STRING, IDM_LOG_FILE, L"&Log Output to File");
        AppendMenuW(m_log, MF_STRING, IDM_LOG_CLEAR, L"&Clear Output");
        AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(m_log), L"&Log");

        HMENU m_view = CreatePopupMenu();
        AppendMenuW(m_view, MF_STRING, IDM_VIEW_STATS, L"Show &Statistics Tab");
        AppendMenuW(m_view, MF_STRING, IDM_VIEW_ADAPTERS, L"Show &Adapters & Uplink Tab");
        AppendMenuW(m_view, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m_view, MF_STRING, IDM_VIEW_TOPMOST, L"&Always on Top");
        AppendMenuW(m_view, MF_STRING, IDM_VIEW_CLOSE_TRAY, L"&Close to System Tray");
        AppendMenuW(m_view, MF_STRING, IDM_VIEW_MIN_TRAY, L"&Minimize to System Tray");
        AppendMenuW(m_view, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m_view, MF_STRING, IDM_VIEW_TRAY, L"&Hide to Tray Now");
        AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(m_view), L"&View");

        HMENU m_help = CreatePopupMenu();
        AppendMenuW(m_help, MF_STRING, IDM_HELP_STABILITY, L"System &Stability Self-Check...");
        AppendMenuW(m_help, MF_STRING, IDM_HELP_ABOUT, L"&About VIRUS...");
        AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(m_help), L"&Help");

        menu_ = bar;
        return bar;
    }

    void build_children() {
        // 1. Custom GDI+ Toolbar Strip (Proxifier v4 crisp top icon bar)
        WNDCLASSEXW twc{sizeof(twc)};
        twc.lpfnWndProc = toolbar_proc_thunk;
        twc.hInstance = hinst_;
        twc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        twc.lpszClassName = L"VIRUS_ToolbarClass";
        RegisterClassExW(&twc);
        hwnd_toolbar_ = CreateWindowExW(0, twc.lpszClassName, L"", WS_CHILD | WS_VISIBLE, 0, 0, 100, 36, hwnd_, nullptr, hinst_, this);

        // 2. Connections Pane Header + Left Mini-Toolbar + ListView
        lbl_conns_ = CreateWindowExW(0, L"STATIC", L"  Connections", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_CENTERIMAGE, 0, 0, 100, 22, hwnd_, nullptr, hinst_, nullptr);
        SendMessageW(lbl_conns_, WM_SETFONT, reinterpret_cast<WPARAM>(font_bold_), TRUE);

        auto mk_btn = [&](const wchar_t* txt, int id) {
            HWND b = CreateWindowExW(0, L"BUTTON", txt, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 48, 26, hwnd_, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), hinst_, nullptr);
            SendMessageW(b, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui_), TRUE);
            return b;
        };
        btn_conn_close_ = mk_btn(L"Close", IDB_CONN_CLOSE);
        btn_conn_kill_ = mk_btn(L"End", IDB_CONN_KILL);
        btn_conn_clear_ = mk_btn(L"Clear", IDB_CONN_CLEAR);
        btn_conn_rule_ = mk_btn(L"+Rule", IDB_CONN_ADDRULE);

        lv_conns_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                    WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                    0, 0, 100, 100, hwnd_, reinterpret_cast<HMENU>(2001), hinst_, nullptr);
        ListView_SetExtendedListViewStyle(lv_conns_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
        SendMessageW(lv_conns_, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui_), TRUE);
        init_app_icon_list();
        auto add_col = [](HWND lv, int idx, const wchar_t* title, int w) {
            LVCOLUMNW c{}; c.mask = LVCF_TEXT | LVCF_WIDTH; c.cx = w; c.pszText = const_cast<wchar_t*>(title);
            ListView_InsertColumn(lv, idx, &c);
        };
        add_col(lv_conns_, 0, L"Application", 185);
        add_col(lv_conns_, 1, L"Target", 230);
        add_col(lv_conns_, 2, L"Time / Status", 125);
        add_col(lv_conns_, 3, L"Rule : Proxy", 250);
        add_col(lv_conns_, 4, L"Sent", 90);
        add_col(lv_conns_, 5, L"Received", 95);
        add_col(lv_conns_, 6, L"Proto", 60);

        // 3. Middle-Left: Traffic Graph Pane (Proxifier exact Blue=In, Green=Out, White=Avg)
        lbl_traffic_ = CreateWindowExW(0, L"STATIC", L"  Traffic (Blue = Incoming, Green = Outgoing, White = Average)", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_CENTERIMAGE, 0, 0, 100, 22, hwnd_, nullptr, hinst_, nullptr);
        SendMessageW(lbl_traffic_, WM_SETFONT, reinterpret_cast<WPARAM>(font_bold_), TRUE);

        WNDCLASSEXW gwc{sizeof(gwc)};
        gwc.lpfnWndProc = graph_proc_thunk;
        gwc.hInstance = hinst_;
        gwc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        gwc.lpszClassName = L"VIRUS_TrafficGraphClass";
        RegisterClassExW(&gwc);
        hwnd_graph_ = CreateWindowExW(WS_EX_CLIENTEDGE, gwc.lpszClassName, L"", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, hwnd_, nullptr, hinst_, this);

        // 4. Middle-Right: Tabbed Statistics & Live Network Adapters Pane
        tab_right_ = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 100, 100, hwnd_, reinterpret_cast<HMENU>(2002), hinst_, nullptr);
        SendMessageW(tab_right_, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui_), TRUE);
        TCITEMW ti{}; ti.mask = TCIF_TEXT;
        ti.pszText = const_cast<wchar_t*>(L"Statistics");
        TabCtrl_InsertItem(tab_right_, 0, &ti);
        ti.pszText = const_cast<wchar_t*>(L"Adapters && Uplink");
        TabCtrl_InsertItem(tab_right_, 1, &ti);

        lv_stats_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                    WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_NOCOLUMNHEADER,
                                    0, 0, 100, 100, hwnd_, reinterpret_cast<HMENU>(2003), hinst_, nullptr);
        ListView_SetExtendedListViewStyle(lv_stats_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
        SendMessageW(lv_stats_, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui_), TRUE);
        add_col(lv_stats_, 0, L"Metric", 215);
        add_col(lv_stats_, 1, L"Value", 310);

        lv_adapters_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                       WS_CHILD | LVS_REPORT | LVS_SINGLESEL,
                                       0, 0, 100, 100, hwnd_, reinterpret_cast<HMENU>(2004), hinst_, nullptr);
        ListView_SetExtendedListViewStyle(lv_adapters_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
        SendMessageW(lv_adapters_, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui_), TRUE);
        add_col(lv_adapters_, 0, L"Adapter", 115);
        add_col(lv_adapters_, 1, L"IPv4", 98);
        add_col(lv_adapters_, 2, L"Gateway", 92);
        add_col(lv_adapters_, 3, L"Speed", 78);
        add_col(lv_adapters_, 4, L"Role / Status", 165);

        // 5. Bottom Pane: Live Color-Coded Output Log
        lbl_output_ = CreateWindowExW(0, L"STATIC", L"  Output (Live System & Network Endpoints Log)", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_CENTERIMAGE | SS_NOPREFIX, 0, 0, 100, 22, hwnd_, nullptr, hinst_, nullptr);
        SendMessageW(lbl_output_, WM_SETFONT, reinterpret_cast<WPARAM>(font_bold_), TRUE);

        lb_output_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                     WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | LBS_NOINTEGRALHEIGHT | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
                                     0, 0, 100, 100, hwnd_, reinterpret_cast<HMENU>(2005), hinst_, nullptr);
        SendMessageW(lb_output_, WM_SETFONT, reinterpret_cast<WPARAM>(font_mono_), TRUE);
        SendMessageW(lb_output_, LB_SETITEMHEIGHT, 0, 18);

        // 6. Status Bar
        hwnd_status_ = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, hwnd_, nullptr, hinst_, nullptr);
        SendMessageW(hwnd_status_, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui_), TRUE);
    }

    void layout_children() {
        RECT rc{};
        GetClientRect(hwnd_, &rc);
        int W = rc.right - rc.left;
        int H = rc.bottom - rc.top;
        if (W < 200 || H < 200) return;

        int tb_h = 36;
        int sb_h = 24;
        MoveWindow(hwnd_toolbar_, 0, 0, W, tb_h, TRUE);
        MoveWindow(hwnd_status_, 0, H - sb_h, W, sb_h, TRUE);
        int parts[5] = {static_cast<int>(W * 0.14), static_cast<int>(W * 0.29), static_cast<int>(W * 0.54), static_cast<int>(W * 0.74), -1};
        SendMessageW(hwnd_status_, SB_SETPARTS, 5, reinterpret_cast<LPARAM>(parts));

        int body_y = tb_h + 2;
        int body_h = H - tb_h - sb_h - 4;
        int conn_h = static_cast<int>(body_h * 0.36);
        int mid_h  = static_cast<int>(body_h * 0.30);
        int out_h  = body_h - conn_h - mid_h - 8;

        // Top: Connections
        MoveWindow(lbl_conns_, 4, body_y, W - 8, 22, TRUE);
        int cy = body_y + 22;
        int ch = std::max(60, conn_h - 22);
        int mini_w = 54;
        MoveWindow(btn_conn_close_, 4, cy + 2, 50, 26, TRUE);
        MoveWindow(btn_conn_kill_,  4, cy + 32, 50, 26, TRUE);
        MoveWindow(btn_conn_clear_, 4, cy + 62, 50, 26, TRUE);
        MoveWindow(btn_conn_rule_,  4, cy + 92, 50, 26, TRUE);
        MoveWindow(lv_conns_, 4 + mini_w, cy, W - 8 - mini_w, ch, TRUE);

        // Middle Split: Left = Traffic Graph, Right = Tabbed Statistics / Adapters
        int my = body_y + conn_h + 4;
        int half_w = (W - 12) / 2;
        MoveWindow(lbl_traffic_, 4, my, half_w, 22, TRUE);
        MoveWindow(hwnd_graph_, 4, my + 22, half_w, std::max(60, mid_h - 22), TRUE);

        int rx = 8 + half_w;
        int rw = W - rx - 4;
        MoveWindow(tab_right_, rx, my, rw, mid_h, TRUE);
        RECT tr{rx, my, rx + rw, my + mid_h};
        TabCtrl_AdjustRect(tab_right_, FALSE, &tr);
        MoveWindow(lv_stats_, tr.left + 2, tr.top + 2, tr.right - tr.left - 4, tr.bottom - tr.top - 4, TRUE);
        MoveWindow(lv_adapters_, tr.left + 2, tr.top + 2, tr.right - tr.left - 4, tr.bottom - tr.top - 4, TRUE);

        // Bottom: Live Output Log
        int oy = my + mid_h + 4;
        MoveWindow(lbl_output_, 4, oy, W - 8, 22, TRUE);
        MoveWindow(lb_output_, 4, oy + 22, W - 8, std::max(60, out_h - 22), TRUE);
    }

    // ---------- Toolbar Painting & Clicks (Includes Persistent Admin / SYSTEM / TI Tri-Slider) ----------
    struct TbBtn { int cmd; const wchar_t* label; int x; int w; };
    std::vector<TbBtn> tb_buttons() const {
        bool byp = engine_.is_direct_bypass();
        bool dpi_on = engine_.get_app_settings().dpi_enabled;
        return {
            {IDM_PROF_PROXIES,     L"Proxies",         6, 58},
            {IDM_PROF_RULES,       L"Rules",           68, 46},
            {IDM_PROF_ADAPTER_DPI, dpi_on ? L"TUN/DPI: ON" : L"TUN/DPI", 118, 86},
            {IDM_PROF_SINGBOX_CFG, L"Sing-box Config", 208, 98},
            {IDM_PROF_DNS,         L"Name Res.",       310, 66},
            {IDM_FILE_LOAD,        L"Load .ppx",       380, 62},
            {IDM_FILE_SAVE_AS,     L"Save .ppx",       446, 62},
            {IDM_PROF_BYPASS,      byp ? L"Mode: BYPASS" : L"Mode: ACTIVE", 512, 94},
            {IDM_VIEW_ADAPTERS,    L"Adapters",        610, 64},
            {IDM_HELP_STABILITY,   L"Stability",       678, 60},
            {IDM_LOG_CLEAR,        L"Clear Log",       742, 62},
        };
    }

    RECT priv_slider_rect(int tb_width) const {
        int sw = 186;
        int sx = std::max(810, tb_width - sw - 8);
        return RECT{sx, 4, sx + sw, 32};
    }

    static LRESULT CALLBACK toolbar_proc_thunk(HWND h, UINT m, WPARAM w, LPARAM l) {
        MainWindow* self = (m == WM_NCCREATE)
            ? reinterpret_cast<MainWindow*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams)
            : reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        if (!self) return DefWindowProcW(h, m, w, l);
        auto hit_test_tb = [&](int mx, int my, int& out_btn, int& out_priv) {
            out_btn = -1;
            out_priv = -1;
            RECT rc{}; GetClientRect(h, &rc);
            if (my >= 4 && my <= 32) {
                auto btns = self->tb_buttons();
                for (size_t i = 0; i < btns.size(); ++i) {
                    if (mx >= btns[i].x && mx <= btns[i].x + btns[i].w) {
                        out_btn = static_cast<int>(i);
                        return;
                    }
                }
                RECT sr = self->priv_slider_rect(rc.right);
                if (mx >= sr.left && mx <= sr.right && my >= sr.top && my <= sr.bottom) {
                    int seg_w = (sr.right - sr.left) / 3;
                    out_priv = std::clamp<int>(static_cast<int>(mx - sr.left) / std::max(1, seg_w), 0, 2);
                }
            }
        };

        if (m == WM_MOUSEMOVE) {
            if (!self->tb_tracking_mouse_) {
                TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
                TrackMouseEvent(&tme);
                self->tb_tracking_mouse_ = true;
            }
            int mx = static_cast<int>(static_cast<short>(LOWORD(l)));
            int my = static_cast<int>(static_cast<short>(HIWORD(l)));
            int nb = -1, np = -1;
            hit_test_tb(mx, my, nb, np);
            if (nb != self->tb_hover_idx_ || np != self->priv_hover_idx_) {
                self->tb_hover_idx_ = nb;
                self->priv_hover_idx_ = np;
                InvalidateRect(h, nullptr, FALSE);
            }
            return 0;
        }
        if (m == WM_MOUSELEAVE) {
            self->tb_tracking_mouse_ = false;
            if (self->tb_hover_idx_ != -1 || self->priv_hover_idx_ != -1 ||
                self->tb_press_idx_ != -1 || self->priv_press_idx_ != -1) {
                self->tb_hover_idx_ = -1;
                self->priv_hover_idx_ = -1;
                self->tb_press_idx_ = -1;
                self->priv_press_idx_ = -1;
                InvalidateRect(h, nullptr, FALSE);
            }
            return 0;
        }
        if (m == WM_SETCURSOR) {
            if (self->tb_hover_idx_ >= 0 || self->priv_hover_idx_ >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            SetCursor(LoadCursorW(nullptr, IDC_ARROW));
            return TRUE;
        }
        if (m == WM_LBUTTONDOWN) {
            int mx = static_cast<int>(static_cast<short>(LOWORD(l)));
            int my = static_cast<int>(static_cast<short>(HIWORD(l)));
            int nb = -1, np = -1;
            hit_test_tb(mx, my, nb, np);
            self->tb_press_idx_ = nb;
            self->priv_press_idx_ = np;
            if (nb >= 0 || np >= 0) SetCapture(h);
            InvalidateRect(h, nullptr, FALSE);
            return 0;
        }
        if (m == WM_PAINT) {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(h, &ps);
            RECT rc{}; GetClientRect(h, &rc);
            Gdiplus::Graphics g(hdc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            Gdiplus::LinearGradientBrush bg(Gdiplus::Point(0, 0), Gdiplus::Point(0, rc.bottom),
                                            Gdiplus::Color(255, 246, 248, 252), Gdiplus::Color(255, 228, 234, 244));
            g.FillRectangle(&bg, 0, 0, rc.right, rc.bottom);
            Gdiplus::Pen sep(Gdiplus::Color(255, 190, 200, 215));
            g.DrawLine(&sep, 0, rc.bottom - 1, rc.right, rc.bottom - 1);

            Gdiplus::Font font(L"Segoe UI", 9.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);
            Gdiplus::Font font_b(L"Segoe UI", 9.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
            Gdiplus::StringFormat sf;
            sf.SetAlignment(Gdiplus::StringAlignmentCenter);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

            auto btns = self->tb_buttons();
            for (size_t idx = 0; idx < btns.size(); ++idx) {
                const auto& b = btns[idx];
                bool is_hover = (static_cast<int>(idx) == self->tb_hover_idx_);
                bool is_press = (static_cast<int>(idx) == self->tb_press_idx_ && is_hover);
                Gdiplus::RectF r(static_cast<Gdiplus::REAL>(b.x), 4.0f, static_cast<Gdiplus::REAL>(b.w), 28.0f);
                bool is_mode = (b.cmd == IDM_PROF_BYPASS);
                bool is_dpi = (b.cmd == IDM_PROF_ADAPTER_DPI);
                bool is_sb = (b.cmd == IDM_PROF_SINGBOX_CFG);

                Gdiplus::Color fill_top = Gdiplus::Color(255, 255, 255, 255);
                Gdiplus::Color fill_bot = Gdiplus::Color(255, 242, 246, 252);
                Gdiplus::Color border = Gdiplus::Color(255, 176, 188, 206);
                Gdiplus::Color text_c = Gdiplus::Color(255, 28, 36, 48);

                if (is_dpi && self->engine_.get_app_settings().dpi_enabled) {
                    fill_top = is_press ? Gdiplus::Color(255, 186, 224, 248) : (is_hover ? Gdiplus::Color(255, 206, 236, 254) : Gdiplus::Color(255, 234, 247, 255));
                    fill_bot = is_press ? Gdiplus::Color(255, 168, 212, 242) : (is_hover ? Gdiplus::Color(255, 184, 226, 250) : Gdiplus::Color(255, 214, 238, 252));
                    border = is_hover ? Gdiplus::Color(255, 14, 108, 178) : Gdiplus::Color(255, 36, 132, 196);
                    text_c = Gdiplus::Color(255, 10, 68, 118);
                } else if (is_sb) {
                    fill_top = is_press ? Gdiplus::Color(255, 206, 200, 252) : (is_hover ? Gdiplus::Color(255, 222, 218, 255) : Gdiplus::Color(255, 240, 238, 255));
                    fill_bot = is_press ? Gdiplus::Color(255, 192, 184, 248) : (is_hover ? Gdiplus::Color(255, 204, 198, 252) : Gdiplus::Color(255, 226, 222, 252));
                    border = is_hover ? Gdiplus::Color(255, 76, 52, 196) : Gdiplus::Color(255, 98, 76, 210);
                    text_c = Gdiplus::Color(255, 52, 30, 146);
                } else if (is_mode) {
                    if (self->engine_.is_direct_bypass()) {
                        fill_top = is_press ? Gdiplus::Color(255, 252, 222, 148) : (is_hover ? Gdiplus::Color(255, 255, 234, 176) : Gdiplus::Color(255, 255, 246, 216));
                        fill_bot = is_press ? Gdiplus::Color(255, 246, 208, 126) : (is_hover ? Gdiplus::Color(255, 252, 222, 152) : Gdiplus::Color(255, 252, 236, 190));
                        border = is_hover ? Gdiplus::Color(255, 188, 124, 10) : Gdiplus::Color(255, 210, 150, 20);
                        text_c = Gdiplus::Color(255, 120, 74, 0);
                    } else {
                        fill_top = is_press ? Gdiplus::Color(255, 176, 232, 196) : (is_hover ? Gdiplus::Color(255, 198, 242, 214) : Gdiplus::Color(255, 230, 250, 236));
                        fill_bot = is_press ? Gdiplus::Color(255, 158, 222, 182) : (is_hover ? Gdiplus::Color(255, 176, 232, 198) : Gdiplus::Color(255, 210, 242, 222));
                        border = is_hover ? Gdiplus::Color(255, 22, 128, 62) : Gdiplus::Color(255, 45, 155, 85);
                        text_c = Gdiplus::Color(255, 12, 92, 42);
                    }
                } else if (is_press) {
                    fill_top = Gdiplus::Color(255, 196, 220, 252);
                    fill_bot = Gdiplus::Color(255, 178, 208, 248);
                    border = Gdiplus::Color(255, 30, 96, 210);
                    text_c = Gdiplus::Color(255, 14, 52, 126);
                } else if (is_hover) {
                    fill_top = Gdiplus::Color(255, 232, 244, 255);
                    fill_bot = Gdiplus::Color(255, 208, 230, 255);
                    border = Gdiplus::Color(255, 48, 118, 232);
                    text_c = Gdiplus::Color(255, 18, 64, 148);
                }

                Gdiplus::LinearGradientBrush br(Gdiplus::Point(b.x, 4), Gdiplus::Point(b.x, 32), fill_top, fill_bot);
                Gdiplus::Pen pn(border, (is_hover || is_press) ? 1.5f : 1.0f);
                g.FillRectangle(&br, r);
                g.DrawRectangle(&pn, r);
                if (!is_press) {
                    Gdiplus::Pen shadow(Gdiplus::Color(60, 120, 140, 170), 1.0f);
                    g.DrawLine(&shadow, r.X + 1.0f, r.Y + r.Height + 1.0f, r.X + r.Width - 1.0f, r.Y + r.Height + 1.0f);
                }
                Gdiplus::RectF tr = r;
                if (is_press) { tr.Y += 1.0f; }
                Gdiplus::SolidBrush tb(text_c);
                g.DrawString(b.label, -1, (is_mode || is_hover) ? &font_b : &font, tr, &sf, &tb);
            }

            // Draw VOID-style Interactive Tri-Slider: Admin | SYSTEM | TI (#28, hover #41)
            {
                RECT sr = self->priv_slider_rect(rc.right);
                int sx = sr.left, sy = sr.top, sw = sr.right - sr.left, sh = sr.bottom - sr.top;
                int seg_w = sw / 3;
                PrivilegeLevel cur_p = PrivilegeManager::instance().active_level();
                int active_idx = static_cast<int>(cur_p);
                bool elev = is_process_elevated();

                Gdiplus::SolidBrush track_bg(Gdiplus::Color(255, 222, 228, 238));
                Gdiplus::Pen track_bd(self->priv_hover_idx_ >= 0 ? Gdiplus::Color(255, 52, 112, 212) : Gdiplus::Color(255, 165, 178, 198),
                                      self->priv_hover_idx_ >= 0 ? 1.5f : 1.0f);
                g.FillRectangle(&track_bg, sx, sy, sw, sh);

                // Hover highlight on inactive tri-slider segment
                if (self->priv_hover_idx_ >= 0 && self->priv_hover_idx_ != active_idx) {
                    Gdiplus::SolidBrush hbr(Gdiplus::Color(255, 202, 216, 238));
                    g.FillRectangle(&hbr, sx + self->priv_hover_idx_ * seg_w + 2, sy + 2, seg_w - 4, sh - 4);
                }

                // Active thumb fill (Steel Blue = Admin, Amber = SYSTEM, Crimson = TI, Slate = Unelevated)
                Gdiplus::Color thumb_c = !elev
                    ? Gdiplus::Color(255, 110, 120, 136)
                    : (active_idx == 0 ? Gdiplus::Color(255, 30, 111, 217)
                       : (active_idx == 1 ? Gdiplus::Color(255, 217, 119, 6)
                          : Gdiplus::Color(255, 185, 28, 28)));
                Gdiplus::SolidBrush thumb_br(thumb_c);
                g.FillRectangle(&thumb_br, sx + active_idx * seg_w + 2, sy + 2, seg_w - 4, sh - 4);
                g.DrawRectangle(&track_bd, sx, sy, sw, sh);

                const wchar_t* labels[3] = {L"Admin", L"SYSTEM", L"TI"};
                Gdiplus::Font font_s(L"Segoe UI", 8.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
                for (int i = 0; i < 3; ++i) {
                    Gdiplus::RectF seg_r(static_cast<Gdiplus::REAL>(sx + i * seg_w), static_cast<Gdiplus::REAL>(sy),
                                         static_cast<Gdiplus::REAL>(seg_w), static_cast<Gdiplus::REAL>(sh));
                    Gdiplus::SolidBrush tbr(i == active_idx
                        ? Gdiplus::Color(255, 255, 255, 255)
                        : Gdiplus::Color(255, 48, 58, 72));
                    g.DrawString(labels[i], -1, &font_s, seg_r, &sf, &tbr);
                }
            }
            EndPaint(h, &ps);
            return 0;
        }
        if (m == WM_LBUTTONUP) {
            if (GetCapture() == h) ReleaseCapture();
            int mx = static_cast<int>(static_cast<short>(LOWORD(l)));
            int my = static_cast<int>(static_cast<short>(HIWORD(l)));
            int nb = -1, np = -1;
            hit_test_tb(mx, my, nb, np);
            self->tb_press_idx_ = -1;
            self->priv_press_idx_ = -1;
            InvalidateRect(h, nullptr, FALSE);
            if (np >= 0) {
                int cmd = (np == 0) ? IDM_PRIV_ADMIN : (np == 1 ? IDM_PRIV_SYSTEM : IDM_PRIV_TI);
                SendMessageW(self->hwnd_, WM_COMMAND, static_cast<WPARAM>(cmd), 0);
                return 0;
            }
            if (nb >= 0) {
                auto btns = self->tb_buttons();
                if (static_cast<size_t>(nb) < btns.size()) {
                    SendMessageW(self->hwnd_, WM_COMMAND, static_cast<WPARAM>(btns[static_cast<size_t>(nb)].cmd), 0);
                }
            }
            return 0;
        }
        return DefWindowProcW(h, m, w, l);
    }

    // ---------- Traffic Graph Painting (Proxifier Exact: Blue=In, Green=Out, White=Avg) ----------
    static LRESULT CALLBACK graph_proc_thunk(HWND h, UINT m, WPARAM w, LPARAM l) {
        MainWindow* self = (m == WM_NCCREATE)
            ? reinterpret_cast<MainWindow*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams)
            : reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (m == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        if (!self) return DefWindowProcW(h, m, w, l);
        if (m == WM_ERASEBKGND) return 1;
        if (m == WM_PAINT) {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(h, &ps);
            RECT rc{}; GetClientRect(h, &rc);
            int W = rc.right - rc.left;
            int H = rc.bottom - rc.top;
            HDC mem = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
            HGDIOBJ old = SelectObject(mem, bmp);

            Gdiplus::Graphics g(mem);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.Clear(Gdiplus::Color(255, 20, 24, 30));

            auto hist = self->engine_.get_traffic_history();
            double max_v = 10.0;
            for (const auto& s : hist) max_v = std::max({max_v, s.in_kbps, s.out_kbps});
            max_v *= 1.15;

            // Horizontal black/grid rate lines
            Gdiplus::Pen grid_p(Gdiplus::Color(255, 48, 56, 68));
            Gdiplus::Font f_lbl(L"Segoe UI", 8.0f);
            Gdiplus::SolidBrush br_lbl(Gdiplus::Color(255, 175, 185, 200));
            for (int i = 1; i <= 4; ++i) {
                int y = H - (H * i) / 5;
                g.DrawLine(&grid_p, 0, y, W, y);
                double rate = (max_v * i) / 5.0;
                std::wostringstream ws;
                ws << std::fixed << std::setprecision(1) << rate << L" KB/s";
                g.DrawString(ws.str().c_str(), -1, &f_lbl, Gdiplus::PointF(6.0f, static_cast<Gdiplus::REAL>(y - 13)), &br_lbl);
            }

            if (hist.size() >= 2 && W > 10 && H > 10) {
                std::vector<Gdiplus::PointF> pts_in, pts_out, pts_avg;
                pts_in.reserve(hist.size());
                pts_out.reserve(hist.size());
                pts_avg.reserve(hist.size());
                double sum = 0.0;
                for (size_t i = 0; i < hist.size(); ++i) {
                    float x = static_cast<float>(i) * static_cast<float>(W - 1) / static_cast<float>(hist.size() - 1);
                    float yi = static_cast<float>(H - 2) - static_cast<float>((hist[i].in_kbps / max_v) * (H - 12));
                    float yo = static_cast<float>(H - 2) - static_cast<float>((hist[i].out_kbps / max_v) * (H - 12));
                    sum += (hist[i].in_kbps + hist[i].out_kbps) * 0.5;
                    double avg = sum / static_cast<double>(i + 1);
                    float ya = static_cast<float>(H - 2) - static_cast<float>((avg / max_v) * (H - 12));
                    pts_in.emplace_back(x, std::clamp(yi, 2.0f, static_cast<float>(H - 2)));
                    pts_out.emplace_back(x, std::clamp(yo, 2.0f, static_cast<float>(H - 2)));
                    pts_avg.emplace_back(x, std::clamp(ya, 2.0f, static_cast<float>(H - 2)));
                }
                Gdiplus::Pen pen_in(Gdiplus::Color(255, 56, 152, 255), 2.0f);   // Blue = Incoming
                Gdiplus::Pen pen_out(Gdiplus::Color(255, 58, 214, 110), 2.0f);  // Green = Outgoing
                Gdiplus::Pen pen_avg(Gdiplus::Color(220, 240, 244, 250), 1.2f); // White = Average
                g.DrawLines(&pen_in, pts_in.data(), static_cast<INT>(pts_in.size()));
                g.DrawLines(&pen_out, pts_out.data(), static_cast<INT>(pts_out.size()));
                g.DrawLines(&pen_avg, pts_avg.data(), static_cast<INT>(pts_avg.size()));
            }

            BitBlt(hdc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(h, &ps);
            return 0;
        }
        return DefWindowProcW(h, m, w, l);
    }

    void refresh_ui() {
        // 1. Update Connections ListView
        auto conns = engine_.get_connections_snapshot();
        size_t show_n = std::min<size_t>(conns.size(), 250);
        conn_cache_.assign(conns.begin(), conns.begin() + static_cast<ptrdiff_t>(show_n));

        SendMessageW(lv_conns_, WM_SETREDRAW, FALSE, 0);
        int cur_cnt = ListView_GetItemCount(lv_conns_);
        if (cur_cnt > static_cast<int>(show_n)) {
            for (int i = cur_cnt - 1; i >= static_cast<int>(show_n); --i) ListView_DeleteItem(lv_conns_, i);
        }
        auto now = std::chrono::steady_clock::now();
        for (size_t i = 0; i < show_n; ++i) {
            const auto& c = conn_cache_[i];
            std::string app = c.app_name + (c.pid ? (c.is_64bit ? " *64 (" : " (") + std::to_string(c.pid) + ")" : "");
            std::string tgt = c.target_host + ":" + std::to_string(c.target_port);
            auto ref_tp = (c.status == ConnStatus::ACTIVE || c.status == ConnStatus::CONNECTING) ? now : c.end_tp;
            auto sec = std::chrono::duration_cast<std::chrono::seconds>(ref_tp - c.start_tp).count();
            std::ostringstream ts;
            ts << std::setw(2) << std::setfill('0') << (sec / 60) << ":" << std::setw(2) << std::setfill('0') << (sec % 60);
            if (c.status != ConnStatus::ACTIVE) ts << " " << conn_status_to_string(c.status);
            std::string rp = c.rule_name + " : " + c.action_desc;

            std::wstring w0 = utf8_to_wide(app), w1 = utf8_to_wide(tgt), w2 = utf8_to_wide(ts.str()),
                         w3 = utf8_to_wide(rp), w4 = utf8_to_wide(format_bytes(c.bytes_sent)),
                         w5 = utf8_to_wide(format_bytes(c.bytes_recv)), w6 = utf8_to_wide(c.protocol);
            int icon_idx = get_app_icon_index(c.process_path, c.app_name, c.pid);
            if (static_cast<int>(i) >= cur_cnt) {
                LVITEMW it{}; it.mask = LVIF_TEXT | LVIF_IMAGE; it.iItem = static_cast<int>(i); it.iImage = icon_idx; it.pszText = w0.data();
                ListView_InsertItem(lv_conns_, &it);
            } else {
                LVITEMW it{}; it.mask = LVIF_TEXT | LVIF_IMAGE; it.iItem = static_cast<int>(i); it.iSubItem = 0; it.iImage = icon_idx; it.pszText = w0.data();
                ListView_SetItem(lv_conns_, &it);
            }
            ListView_SetItemText(lv_conns_, static_cast<int>(i), 1, w1.data());
            ListView_SetItemText(lv_conns_, static_cast<int>(i), 2, w2.data());
            ListView_SetItemText(lv_conns_, static_cast<int>(i), 3, w3.data());
            ListView_SetItemText(lv_conns_, static_cast<int>(i), 4, w4.data());
            ListView_SetItemText(lv_conns_, static_cast<int>(i), 5, w5.data());
            ListView_SetItemText(lv_conns_, static_cast<int>(i), 6, w6.data());
        }
        SendMessageW(lv_conns_, WM_SETREDRAW, TRUE, 0);

        // 2. Update Statistics & Adapters
        auto st = engine_.get_stats();
        auto stb = engine_.get_stability();
        auto prof = engine_.get_profile();

        std::ostringstream up;
        up << (st.uptime_sec / 3600) << "h " << ((st.uptime_sec % 3600) / 60) << "m " << (st.uptime_sec % 60) << "s";
        std::ostringstream mem_s;
        mem_s << std::fixed << std::setprecision(1) << stb.private_mb << " MB Priv / " << stb.working_set_mb << " MB WS | H:" << stb.handle_count << " | GDI:" << stb.gdi_objects;

        std::vector<std::pair<std::string, std::string>> rows = {
            {"Privilege Context", PrivilegeManager::instance().active_badge_text()},
            {"Routing Mode", engine_.is_direct_bypass() ? "DIRECT BYPASS (Zero-Restart)" : "ACTIVE PROXIFIER ROUTING"},
            {"Sing-box Engine", engine_.singbox().status_text()},
            {"GreenDPI Circumvention", std::string(engine_.get_app_settings().dpi_enabled ? "ON (SNI-Midpoint)" : "OFF") + " | Splits: " + std::to_string(engine_.dpi_splits_count()) + " | DoH: " + (engine_.get_app_settings().doh_enabled ? "ON" : "OFF")},
            {"Virtual Adapter", engine_.get_app_settings().effective_adapter_name() + " (" + engine_.get_app_settings().adapter_stack + ", MTU " + std::to_string(engine_.get_app_settings().adapter_mtu) + ")"},
            {"Custom WFP Kernel Driver", "NONE (0 Fecf kernel pool risk)"},
            {"Active Connections", std::to_string(st.active_connections)},
            {"Total Processed", std::to_string(st.total_connections)},
            {"Failed / Blocked", std::to_string(st.failed_connections) + " / " + std::to_string(st.blocked_connections)},
            {"Total Sent / Received", format_bytes(st.total_sent_bytes) + " / " + format_bytes(st.total_recv_bytes)},
            {"Uptime", up.str()},
            {"Local Mixed Proxy", "127.0.0.1:" + std::to_string(prof.options.local_proxy_port)},
            {"User-System Stability", mem_s.str()},
        };
        if (ListView_GetItemCount(lv_stats_) != static_cast<int>(rows.size())) {
            ListView_DeleteAllItems(lv_stats_);
            for (size_t i = 0; i < rows.size(); ++i) {
                std::wstring k = utf8_to_wide(rows[i].first), v = utf8_to_wide(rows[i].second);
                LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = static_cast<int>(i); it.pszText = k.data();
                ListView_InsertItem(lv_stats_, &it);
                ListView_SetItemText(lv_stats_, static_cast<int>(i), 1, v.data());
            }
        } else {
            for (size_t i = 0; i < rows.size(); ++i) {
                std::wstring v = utf8_to_wide(rows[i].second);
                ListView_SetItemText(lv_stats_, static_cast<int>(i), 1, v.data());
            }
        }

        // Refresh Adapters ListView every 4 ticks (~2s)
        if (++tick_counter_ % 4 == 1) {
            auto ads = engine_.adapters().snapshot();
            SendMessageW(lv_adapters_, WM_SETREDRAW, FALSE, 0);
            ListView_DeleteAllItems(lv_adapters_);
            for (size_t i = 0; i < ads.size(); ++i) {
                const auto& a = ads[i];
                std::wstring w0 = utf8_to_wide(a.friendly_name);
                std::wstring w1 = utf8_to_wide(a.ipv4.empty() ? "-" : a.ipv4);
                std::wstring w2 = utf8_to_wide(a.gateway.empty() ? "-" : a.gateway);
                std::wstring w3 = (a.link_speed_mbps >= 1000) ? (std::to_wstring(a.link_speed_mbps / 1000) + L" Gbps") : (a.link_speed_mbps > 0 ? (std::to_wstring(a.link_speed_mbps) + L" Mbps") : L"-");
                std::string role = a.is_virus_tun ? ("VIRUS DPI TUN (" + engine_.get_app_settings().adapter_stack + ")")
                                 : (a.is_active_uplink ? "ACTIVE UPLINK" : (a.is_up ? (a.is_virtual ? "Virtual Up" : "Physical Up") : "Down"));
                std::wstring w4 = utf8_to_wide(role);
                LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = static_cast<int>(i); it.pszText = w0.data();
                ListView_InsertItem(lv_adapters_, &it);
                ListView_SetItemText(lv_adapters_, static_cast<int>(i), 1, w1.data());
                ListView_SetItemText(lv_adapters_, static_cast<int>(i), 2, w2.data());
                ListView_SetItemText(lv_adapters_, static_cast<int>(i), 3, w3.data());
                ListView_SetItemText(lv_adapters_, static_cast<int>(i), 4, w4.data());
            }
            SendMessageW(lv_adapters_, WM_SETREDRAW, TRUE, 0);
        }

        // 3. Append new live logs to Output pane
        auto new_logs = engine_.get_logs_since(last_log_seq_);
        if (!new_logs.empty()) {
            for (const auto& l : new_logs) {
                last_log_seq_ = l.seq;
                std::wstring wt = utf8_to_wide(l.text);
                LRESULT idx = SendMessageW(lb_output_, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wt.c_str()));
                if (idx >= 0) SendMessageW(lb_output_, LB_SETITEMDATA, static_cast<WPARAM>(idx), static_cast<LPARAM>(l.color_kind));
            }
            while (SendMessageW(lb_output_, LB_GETCOUNT, 0, 0) > 1500) {
                SendMessageW(lb_output_, LB_DELETESTRING, 0, 0);
            }
            LRESULT cnt = SendMessageW(lb_output_, LB_GETCOUNT, 0, 0);
            if (cnt > 0) SendMessageW(lb_output_, LB_SETTOPINDEX, static_cast<WPARAM>(cnt - 1), 0);
        }

        // 4. Repaint Traffic Graph + Update Status Bar
        InvalidateRect(hwnd_graph_, nullptr, FALSE);
        std::wostringstream s0, s1, s2, s3, s4;
        s0 << L" Active: " << st.active_connections << L" (" << st.total_connections << L" total)";
        s1 << std::fixed << std::setprecision(1) << L" \u2193 " << st.current_in_kbps << L" KB/s  \u2191 " << st.current_out_kbps << L" KB/s";
        s2 << L" " << utf8_to_wide(engine_.singbox().status_text());
        s3 << L" Uplink: " << utf8_to_wide(engine_.adapters().active_uplink_summary());
        s4 << std::fixed << std::setprecision(1) << L" RAM: " << stb.private_mb << L" MB | H:" << stb.handle_count << L" | 0 WFP Drv";
        SendMessageW(hwnd_status_, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(s0.str().c_str()));
        SendMessageW(hwnd_status_, SB_SETTEXTW, 1, reinterpret_cast<LPARAM>(s1.str().c_str()));
        SendMessageW(hwnd_status_, SB_SETTEXTW, 2, reinterpret_cast<LPARAM>(s2.str().c_str()));
        SendMessageW(hwnd_status_, SB_SETTEXTW, 3, reinterpret_cast<LPARAM>(s3.str().c_str()));
        SendMessageW(hwnd_status_, SB_SETTEXTW, 4, reinterpret_cast<LPARAM>(s4.str().c_str()));
    }

    void sync_menu_checks() {
        auto prof = engine_.get_profile();
        CheckMenuItem(menu_, IDM_PROF_BYPASS, engine_.is_direct_bypass() ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_PROF_DIRECT, prof.options.handle_direct_connections ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_PROF_LOOP, prof.options.connection_loop_detection ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_PROF_FAILOVER, prof.options.auto_failover_to_direct ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_LOG_FILE, engine_.is_log_to_file() ? MF_CHECKED : MF_UNCHECKED);
        int lvl = static_cast<int>(engine_.output_level());
        CheckMenuItem(menu_, IDM_LOG_ERR,     lvl == 0 ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_LOG_NORMAL,  lvl == 1 ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_LOG_VERBOSE, lvl == 2 ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_LOG_DEBUG,   lvl == 3 ? MF_CHECKED : MF_UNCHECKED);
        auto pl = PrivilegeManager::instance().active_level();
        CheckMenuItem(menu_, IDM_PRIV_ADMIN,  pl == PrivilegeLevel::Admin ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_PRIV_SYSTEM, pl == PrivilegeLevel::System ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_PRIV_TI,     pl == PrivilegeLevel::TrustedInstaller ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_VIEW_TOPMOST, topmost_ ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_VIEW_CLOSE_TRAY, settings_.close_to_tray ? MF_CHECKED : MF_UNCHECKED);
        CheckMenuItem(menu_, IDM_VIEW_MIN_TRAY, settings_.minimize_to_tray ? MF_CHECKED : MF_UNCHECKED);

        std::wstring title = L"VIRUS — " + utf8_to_wide(prof.profile_name) + L".ppx [Versatile Internet Router with User-system Stability]";
        SetWindowTextW(hwnd_, title.c_str());
        InvalidateRect(hwnd_toolbar_, nullptr, FALSE);
    }

    void persist_settings() {
        auto prof = engine_.get_profile();
        if (!prof.file_path.empty()) settings_.last_profile_path = prof.file_path;
        settings_.output_level = static_cast<int>(engine_.output_level());
        settings_.log_to_file = engine_.is_log_to_file();
        settings_.direct_bypass = engine_.is_direct_bypass();
        settings_.always_on_top = topmost_;
        settings_.privilege_level = privilege_level_name(PrivilegeManager::instance().active_level());
        settings_.active_right_tab = TabCtrl_GetCurSel(tab_right_) == 1 ? 1 : 0;
        if (hwnd_ && IsWindow(hwnd_)) {
            WINDOWPLACEMENT wp{sizeof(wp)};
            if (GetWindowPlacement(hwnd_, &wp)) {
                settings_.win_maximized = (wp.showCmd == SW_SHOWMAXIMIZED);
                settings_.win_x = wp.rcNormalPosition.left;
                settings_.win_y = wp.rcNormalPosition.top;
                settings_.win_w = std::max(640, static_cast<int>(wp.rcNormalPosition.right - wp.rcNormalPosition.left));
                settings_.win_h = std::max(480, static_cast<int>(wp.rcNormalPosition.bottom - wp.rcNormalPosition.top));
            }
        }
        save_app_settings(engine_.exe_dir(), settings_);
    }

    void add_tray_icon() {
        nid_.cbSize = sizeof(nid_);
        nid_.hWnd = hwnd_;
        nid_.uID = 1;
        nid_.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid_.uCallbackMessage = WM_TRAYICON;
        nid_.hIcon = icon_small_ ? icon_small_ : (icon_big_ ? icon_big_ : LoadIconW(nullptr, IDI_SHIELD));
        wcsncpy(nid_.szTip, L"VIRUS — Active User-Space Router", 127);
        Shell_NotifyIconW(NIM_ADD, &nid_);
        tray_added_ = true;
    }

    void remove_tray_icon() {
        if (tray_added_) {
            Shell_NotifyIconW(NIM_DELETE, &nid_);
            tray_added_ = false;
        }
    }

    LRESULT wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
        switch (m) {
            case WM_SIZE:
                layout_children();
                InvalidateRect(hwnd_, nullptr, TRUE);
                return 0;

            case WM_TIMER:
                if (w == 1) refresh_ui();
                return 0;

            case WM_CTLCOLORSTATIC: {
                HWND ctl = reinterpret_cast<HWND>(l);
                if (ctl == lbl_conns_ || ctl == lbl_traffic_ || ctl == lbl_output_) {
                    HDC hdc = reinterpret_cast<HDC>(w);
                    SetBkColor(hdc, RGB(232, 238, 247));
                    SetTextColor(hdc, RGB(28, 42, 68));
                    return reinterpret_cast<LRESULT>(br_header_);
                }
                break;
            }

            case WM_DRAWITEM: {
                auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(l);
                if (dis->CtlID == 2005 && dis->itemID != static_cast<UINT>(-1)) {
                    int len = static_cast<int>(SendMessageW(lb_output_, LB_GETTEXTLEN, dis->itemID, 0));
                    std::wstring txt(static_cast<size_t>(std::max(0, len) + 1), L'\0');
                    SendMessageW(lb_output_, LB_GETTEXT, dis->itemID, reinterpret_cast<LPARAM>(txt.data()));
                    int kind = static_cast<int>(dis->itemData);
                    COLORREF bg = (dis->itemState & ODS_SELECTED) ? RGB(215, 232, 252) : RGB(255, 255, 255);
                    COLORREF fg = RGB(30, 34, 40);
                    if (kind == 1) fg = RGB(20, 120, 48);      // Direct / Open green
                    else if (kind == 2) fg = RGB(18, 86, 195); // Proxy blue
                    else if (kind == 3) fg = RGB(195, 28, 28); // Error / Blocked red
                    else if (kind == 4) fg = RGB(110, 118, 128);// Closed gray
                    else if (kind == 5) fg = RGB(0, 108, 128); // System / Adapter teal

                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(dis->hDC, &dis->rcItem, br);
                    DeleteObject(br);
                    SetBkMode(dis->hDC, TRANSPARENT);
                    SetTextColor(dis->hDC, fg);
                    RECT tr = dis->rcItem;
                    tr.left += 6;
                    DrawTextW(dis->hDC, txt.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    return TRUE;
                }
                break;
            }

            case WM_NOTIFY: {
                auto* nm = reinterpret_cast<NMHDR*>(l);
                if (nm->hwndFrom == tab_right_ && nm->code == TCN_SELCHANGE) {
                    int sel = TabCtrl_GetCurSel(tab_right_);
                    ShowWindow(lv_stats_, sel == 0 ? SW_SHOW : SW_HIDE);
                    ShowWindow(lv_adapters_, sel == 1 ? SW_SHOW : SW_HIDE);
                    persist_settings();
                    return 0;
                }
                if (nm->hwndFrom == lv_conns_ && nm->code == NM_CUSTOMDRAW) {
                    auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(l);
                    if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                    if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                        size_t idx = static_cast<size_t>(cd->nmcd.dwItemSpec);
                        if (idx < conn_cache_.size()) {
                            switch (conn_cache_[idx].status) {
                                case ConnStatus::CONNECTING: cd->clrText = RGB(18, 86, 195); break;
                                case ConnStatus::CLOSED:     cd->clrText = RGB(115, 122, 132); break;
                                case ConnStatus::FAILED:
                                case ConnStatus::BLOCKED:    cd->clrText = RGB(195, 28, 28); break;
                                case ConnStatus::ACTIVE:     cd->clrText = RGB(18, 24, 32); break;
                            }
                        }
                        return CDRF_DODEFAULT;
                    }
                }
                break;
            }

            case WM_TRAYICON:
                if (l == WM_LBUTTONUP || l == WM_LBUTTONDBLCLK) {
                    restore_from_tray();
                } else if (l == WM_RBUTTONUP) {
                    POINT pt{}; GetCursorPos(&pt);
                    HMENU pm = CreatePopupMenu();
                    AppendMenuW(pm, MF_STRING, IDM_TRAY_SHOW, L"Show VIRUS");
                    AppendMenuW(pm, MF_STRING, IDM_PROF_BYPASS, engine_.is_direct_bypass() ? L"Switch to Active Routing" : L"Switch to Direct Bypass");
                    AppendMenuW(pm, MF_SEPARATOR, 0, nullptr);
                    AppendMenuW(pm, MF_STRING | (settings_.close_to_tray ? MF_CHECKED : MF_UNCHECKED), IDM_VIEW_CLOSE_TRAY, L"Close to System Tray");
                    AppendMenuW(pm, MF_STRING | (settings_.minimize_to_tray ? MF_CHECKED : MF_UNCHECKED), IDM_VIEW_MIN_TRAY, L"Minimize to System Tray");
                    AppendMenuW(pm, MF_SEPARATOR, 0, nullptr);
                    AppendMenuW(pm, MF_STRING, IDM_FILE_EXIT, L"Exit VIRUS");
                    SetForegroundWindow(hwnd_);
                    TrackPopupMenu(pm, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
                    DestroyMenu(pm);
                }
                return 0;

            case WM_COMMAND: {
                int id = LOWORD(w);
                if (id == IDM_FILE_NEW) {
                    auto def = make_default_profile();
                    def.file_path = engine_.exe_dir() + "\\Default.ppx";
                    engine_.apply_profile(def, true);
                    persist_settings();
                    sync_menu_checks();
                    return 0;
                }
                if (id == IDM_FILE_LOAD) {
                    wchar_t path[MAX_PATH] = {};
                    OPENFILENAMEW ofn{sizeof(ofn)};
                    ofn.hwndOwner = hwnd_;
                    ofn.lpstrFilter = L"Proxifier Profile (*.ppx)\0*.ppx\0All Files (*.*)\0*.*\0";
                    ofn.lpstrFile = path;
                    ofn.nMaxFile = MAX_PATH;
                    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                    if (GetOpenFileNameW(&ofn)) {
                        ProxifierProfile loaded;
                        if (load_ppx_file(wide_to_utf8(path), loaded)) {
                            // Strictly read-only on load (never overwrite user's original .ppx file!)
                            engine_.apply_profile(loaded, false);
                            persist_settings();
                            sync_menu_checks();
                        } else {
                            MessageBoxW(hwnd_, L"Failed to parse .ppx XML profile.", L"VIRUS", MB_ICONERROR);
                        }
                    }
                    return 0;
                }
                if (id == IDM_FILE_SAVE) {
                    auto prof = engine_.get_profile();
                    if (prof.file_path.empty()) {
                        SendMessageW(hwnd_, WM_COMMAND, IDM_FILE_SAVE_AS, 0);
                        return 0;
                    }
                    if (save_ppx_file(prof.file_path, prof)) {
                        engine_.add_log(LogSeverity::NORMAL, 5, "Saved profile to " + prof.file_path);
                        persist_settings();
                    } else {
                        MessageBoxW(hwnd_, L"Failed to write profile file to disk.", L"VIRUS", MB_ICONERROR);
                    }
                    return 0;
                }
                if (id == IDM_FILE_SAVE_AS) {
                    auto prof = engine_.get_profile();
                    std::wstring init = utf8_to_wide(prof.profile_name.empty() ? "VIRUS_Profile.ppx" : (prof.profile_name + ".ppx"));
                    wchar_t path[MAX_PATH] = {};
                    wcsncpy(path, init.c_str(), MAX_PATH - 1);
                    OPENFILENAMEW ofn{sizeof(ofn)};
                    ofn.hwndOwner = hwnd_;
                    ofn.lpstrFilter = L"Proxifier Profile (*.ppx)\0*.ppx\0";
                    ofn.lpstrFile = path;
                    ofn.nMaxFile = MAX_PATH;
                    ofn.lpstrDefExt = L"ppx";
                    ofn.Flags = OFN_OVERWRITEPROMPT;
                    if (GetSaveFileNameW(&ofn)) {
                        std::string sp = wide_to_utf8(path);
                        prof.file_path = sp;
                        size_t sl = sp.find_last_of("\\/");
                        std::string base = (sl == std::string::npos) ? sp : sp.substr(sl + 1);
                        size_t dt = base.find_last_of('.');
                        prof.profile_name = (dt == std::string::npos) ? base : base.substr(0, dt);
                        if (save_ppx_file(sp, prof)) {
                            engine_.apply_profile(prof, false, false);
                            engine_.add_log(LogSeverity::NORMAL, 5, "Saved profile to " + sp);
                            persist_settings();
                            sync_menu_checks();
                        } else {
                            MessageBoxW(hwnd_, L"Failed to save profile file.", L"VIRUS", MB_ICONERROR);
                        }
                    }
                    return 0;
                }
                if (id == IDM_PRIV_ADMIN || id == IDM_PRIV_SYSTEM || id == IDM_PRIV_TI) {
                    PrivilegeLevel tgt = (id == IDM_PRIV_ADMIN) ? PrivilegeLevel::Admin
                                       : (id == IDM_PRIV_SYSTEM ? PrivilegeLevel::System : PrivilegeLevel::TrustedInstaller);
                    handle_privilege_switch(tgt);
                    return 0;
                }
                if (id == IDM_FILE_EXIT) { force_exit_ = true; persist_settings(); DestroyWindow(hwnd_); return 0; }
                if (id == IDM_PROF_PROXIES) {
                    auto prof = engine_.get_profile();
                    if (show_proxy_servers_dialog(hwnd_, prof, engine_.adapters().active_uplink_if_index())) {
                        engine_.apply_profile(prof, true);
                        persist_settings();
                        sync_menu_checks();
                    }
                    return 0;
                }
                if (id == IDM_PROF_RULES) {
                    auto prof = engine_.get_profile();
                    if (show_rules_dialog(hwnd_, prof, engine_.adapters().snapshot(), settings_.effective_adapter_name())) {
                        engine_.apply_profile(prof, true);
                        persist_settings();
                        sync_menu_checks();
                    }
                    return 0;
                }
                if (id == IDM_PROF_ADAPTER_DPI) {
                    if (show_adapter_dpi_settings_dialog(hwnd_, settings_)) {
                        engine_.apply_app_settings(settings_, true);
                        persist_settings();
                        sync_menu_checks();
                        refresh_ui();
                    }
                    return 0;
                }
                if (id == IDM_PROF_SINGBOX_CFG) {
                    auto prof = engine_.get_profile();
                    if (show_singbox_config_dialog(hwnd_, settings_, prof, engine_.adapters().snapshot(), engine_.exe_dir())) {
                        engine_.apply_app_settings(settings_, true);
                        persist_settings();
                        sync_menu_checks();
                        refresh_ui();
                    }
                    return 0;
                }
                if (id == IDM_PROF_DNS) {
                    auto prof = engine_.get_profile();
                    if (show_name_resolution_dialog(hwnd_, prof)) {
                        engine_.apply_profile(prof, true);
                        persist_settings();
                        sync_menu_checks();
                    }
                    return 0;
                }
                if (id == IDM_PROF_BYPASS) {
                    engine_.set_direct_bypass(!engine_.is_direct_bypass());
                    persist_settings();
                    sync_menu_checks();
                    return 0;
                }
                if (id == IDM_PROF_DIRECT || id == IDM_PROF_LOOP || id == IDM_PROF_FAILOVER) {
                    auto prof = engine_.get_profile();
                    if (id == IDM_PROF_DIRECT) prof.options.handle_direct_connections = !prof.options.handle_direct_connections;
                    if (id == IDM_PROF_LOOP) prof.options.connection_loop_detection = !prof.options.connection_loop_detection;
                    if (id == IDM_PROF_FAILOVER) prof.options.auto_failover_to_direct = !prof.options.auto_failover_to_direct;
                    engine_.apply_profile(prof, true);
                    persist_settings();
                    sync_menu_checks();
                    return 0;
                }
                if (id >= IDM_LOG_ERR && id <= IDM_LOG_DEBUG) {
                    engine_.set_output_level(static_cast<LogSeverity>(id - IDM_LOG_ERR));
                    persist_settings();
                    sync_menu_checks();
                    return 0;
                }
                if (id == IDM_LOG_FILE) {
                    engine_.set_log_to_file(!engine_.is_log_to_file());
                    persist_settings();
                    sync_menu_checks();
                    return 0;
                }
                if (id == IDM_LOG_CLEAR) {
                    engine_.clear_logs();
                    SendMessageW(lb_output_, LB_RESETCONTENT, 0, 0);
                    return 0;
                }
                if (id == IDM_TRAY_SHOW) {
                    restore_from_tray();
                    return 0;
                }
                if (id == IDM_VIEW_STATS) {
                    TabCtrl_SetCurSel(tab_right_, 0);
                    ShowWindow(lv_stats_, SW_SHOW);
                    ShowWindow(lv_adapters_, SW_HIDE);
                    persist_settings();
                    return 0;
                }
                if (id == IDM_VIEW_ADAPTERS) {
                    TabCtrl_SetCurSel(tab_right_, 1);
                    ShowWindow(lv_stats_, SW_HIDE);
                    ShowWindow(lv_adapters_, SW_SHOW);
                    persist_settings();
                    return 0;
                }
                if (id == IDM_VIEW_TOPMOST) {
                    topmost_ = !topmost_;
                    SetWindowPos(hwnd_, topmost_ ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                    sync_menu_checks();
                    persist_settings();
                    return 0;
                }
                if (id == IDM_VIEW_CLOSE_TRAY) {
                    settings_.close_to_tray = !settings_.close_to_tray;
                    engine_.apply_app_settings(settings_, false);
                    sync_menu_checks();
                    persist_settings();
                    return 0;
                }
                if (id == IDM_VIEW_MIN_TRAY) {
                    settings_.minimize_to_tray = !settings_.minimize_to_tray;
                    engine_.apply_app_settings(settings_, false);
                    sync_menu_checks();
                    persist_settings();
                    return 0;
                }
                if (id == IDM_VIEW_TRAY) {
                    hide_to_tray();
                    return 0;
                }
                if (id == IDM_HELP_STABILITY) {
                    std::wstring rep = utf8_to_wide(format_stability_report(engine_.get_stability()));
                    MessageBoxW(hwnd_, rep.c_str(), L"VIRUS — User-System Stability Self-Check", MB_ICONINFORMATION);
                    return 0;
                }
                if (id == IDM_HELP_ABOUT) {
                    std::wstring msg = L"Versatile Internet Router with User-system Stability (VIRUS) v" + std::wstring(VIRUS_VERSION_W) +
                                       L"\r\n\r\nC++23 Proxifier-Compatible User-Space Traffic Router\r\n"
                                       L"Backend: Sing-box (Mixed/System/gVisor Wintun) + Merged GreenDPI (SNI-Midpoint + DoH)\r\n"
                                       L"Kernel Drivers: ZERO custom WFP drivers (100% immune to Fecf pool leaks)";
                    MessageBoxW(hwnd_, msg.c_str(), L"About VIRUS", MB_ICONINFORMATION);
                    return 0;
                }
                if (id == IDB_CONN_CLOSE) {
                    int sel = ListView_GetNextItem(lv_conns_, -1, LVNI_SELECTED);
                    if (sel >= 0 && sel < static_cast<int>(conn_cache_.size())) {
                        engine_.close_connection_by_id(conn_cache_[static_cast<size_t>(sel)].id);
                    }
                    return 0;
                }
                if (id == IDB_CONN_KILL) {
                    int sel = ListView_GetNextItem(lv_conns_, -1, LVNI_SELECTED);
                    if (sel >= 0 && sel < static_cast<int>(conn_cache_.size()) && conn_cache_[static_cast<size_t>(sel)].pid != 0) {
                        HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, conn_cache_[static_cast<size_t>(sel)].pid);
                        if (hp) { TerminateProcess(hp, 1); CloseHandle(hp); }
                    }
                    return 0;
                }
                if (id == IDB_CONN_CLEAR) {
                    engine_.clear_closed_connections();
                    refresh_ui();
                    return 0;
                }
                if (id == IDB_CONN_ADDRULE) {
                    int sel = ListView_GetNextItem(lv_conns_, -1, LVNI_SELECTED);
                    auto prof = engine_.get_profile();
                    ProxificationRule r;
                    if (sel >= 0 && sel < static_cast<int>(conn_cache_.size())) {
                        r.name = "Rule for " + conn_cache_[static_cast<size_t>(sel)].app_name;
                        r.applications = conn_cache_[static_cast<size_t>(sel)].app_name;
                    }
                    if (show_rule_edit_dialog(hwnd_, r, prof, true, engine_.adapters().snapshot(), settings_.effective_adapter_name())) {
                        size_t pos = prof.rules.empty() ? 0 : prof.rules.size() - 1;
                        prof.rules.insert(prof.rules.begin() + static_cast<ptrdiff_t>(pos), r);
                        engine_.apply_profile(prof, true);
                        persist_settings();
                    }
                    return 0;
                }
                break;
            }

            case WM_POWERBROADCAST:
                if (w == PBT_APMSUSPEND) {
                    engine_.on_system_suspend();
                    return TRUE;
                }
                if (w == PBT_APMRESUMEAUTOMATIC || w == PBT_APMRESUMESUSPEND) {
                    engine_.on_system_resume();
                    return TRUE;
                }
                break;

            case WM_SYSCOMMAND:
                if ((w & 0xFFF0) == SC_MINIMIZE && settings_.minimize_to_tray) {
                    hide_to_tray();
                    return 0;
                }
                break;

            case WM_CLOSE:
                if (settings_.close_to_tray && !force_exit_) {
                    hide_to_tray();
                    return 0;
                }
                persist_settings();
                DestroyWindow(hwnd_);
                return 0;

            case WM_DESTROY:
                KillTimer(hwnd_, 1);
                remove_tray_icon();
                PostQuitMessage(0);
                return 0;
        }
        return DefWindowProcW(h, m, w, l);
    }

    void init_app_icon_list() {
        img_apps_ = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 32, 32);
        if (!img_apps_) return;
        SHFILEINFOW sfi{};
        HICON def_ico = nullptr;
        if (SHGetFileInfoW(L".exe", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                           SHGFI_USEFILEATTRIBUTES | SHGFI_ICON | SHGFI_SMALLICON) && sfi.hIcon) {
            def_ico = sfi.hIcon;
        } else {
            def_ico = LoadIconW(nullptr, IDI_APPLICATION);
        }
        if (def_ico) {
            ImageList_AddIcon(img_apps_, def_ico);
            if (sfi.hIcon) DestroyIcon(sfi.hIcon);
        }
        ListView_SetImageList(lv_conns_, img_apps_, LVSIL_SMALL);
        engine_.set_ui_app_icons_count(ImageList_GetImageCount(img_apps_));
    }

    int get_app_icon_index(const std::string& process_path, const std::string& app_name, uint32_t pid) {
        if (!img_apps_) return 0;
        std::string key = !process_path.empty() ? process_path : app_name;
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (key.empty()) return 0;
        auto it = app_icon_cache_.find(key);
        if (it != app_icon_cache_.end()) return it->second;

        std::wstring wpath;
        if (!process_path.empty()) {
            wpath = utf8_to_wide(process_path);
        } else if (pid != 0) {
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (hp) {
                wchar_t buf[MAX_PATH * 2] = {};
                DWORD sz = MAX_PATH * 2;
                if (QueryFullProcessImageNameW(hp, 0, buf, &sz) && sz > 0) wpath.assign(buf, sz);
                CloseHandle(hp);
            }
        }
        if (wpath.empty() && !app_name.empty()) {
            std::wstring wapp = utf8_to_wide(app_name);
            wchar_t found[MAX_PATH * 2] = {};
            if (SearchPathW(nullptr, wapp.c_str(), nullptr, MAX_PATH * 2, found, nullptr) > 0) {
                wpath = found;
            }
        }

        int icon_idx = 0;
        if (!wpath.empty()) {
            SHFILEINFOW sfi{};
            if (SHGetFileInfoW(wpath.c_str(), 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_SMALLICON) && sfi.hIcon) {
                int added = ImageList_AddIcon(img_apps_, sfi.hIcon);
                DestroyIcon(sfi.hIcon);
                if (added >= 0) {
                    icon_idx = added;
                    engine_.set_ui_app_icons_count(ImageList_GetImageCount(img_apps_));
                }
            }
        }
        if (app_icon_cache_.size() > 512) app_icon_cache_.clear();
        app_icon_cache_[key] = icon_idx;
        return icon_idx;
    }

    void hide_to_tray() {
        was_maximized_ = (IsZoomed(hwnd_) != FALSE);
        persist_settings();
        ShowWindow(hwnd_, SW_HIDE);
    }

    void restore_from_tray() {
        if (!IsWindowVisible(hwnd_)) {
            ShowWindow(hwnd_, (was_maximized_ || settings_.win_maximized) ? SW_SHOWMAXIMIZED : SW_SHOW);
        } else if (IsIconic(hwnd_)) {
            ShowWindow(hwnd_, SW_RESTORE);
        }
        SetForegroundWindow(hwnd_);
    }

    void relaunch_with_privilege(PrivilegeLevel target) {
        settings_.privilege_level = privilege_level_name(target);
        persist_settings();
        if (PrivilegeManager::relaunch_elevated(hwnd_, target)) {
            engine_.stop();
            DestroyWindow(hwnd_);
        } else {
            engine_.add_log(LogSeverity::ERR, 3, "[Privilege] UAC elevation was cancelled or blocked by Windows.");
        }
    }

    void handle_privilege_switch(PrivilegeLevel target) {
        auto res = PrivilegeManager::instance().switch_to(target);
        if (res.needs_uac) {
            relaunch_with_privilege(target);
            return;
        }
        if (res.ok) {
            settings_.privilege_level = privilege_level_name(res.active);
            persist_settings();
            engine_.add_log(LogSeverity::NORMAL, 5, "[Privilege] " + res.message);
        } else {
            engine_.add_log(LogSeverity::ERR, 3, "[Privilege] " + res.message);
            MessageBoxW(hwnd_, utf8_to_wide(res.message).c_str(), L"VIRUS — Privilege Context", MB_ICONWARNING);
        }
        sync_menu_checks();
        refresh_ui();
    }

    RouterEngine& engine_;
    AppSettings& settings_;
    HINSTANCE hinst_ = nullptr;
    HWND hwnd_ = nullptr;
    HMENU menu_ = nullptr;
    HWND hwnd_toolbar_ = nullptr;
    HWND lbl_conns_ = nullptr, btn_conn_close_ = nullptr, btn_conn_kill_ = nullptr, btn_conn_clear_ = nullptr, btn_conn_rule_ = nullptr;
    HWND lv_conns_ = nullptr;
    HWND lbl_traffic_ = nullptr, hwnd_graph_ = nullptr;
    HWND tab_right_ = nullptr, lv_stats_ = nullptr, lv_adapters_ = nullptr;
    HWND lbl_output_ = nullptr, lb_output_ = nullptr;
    HWND hwnd_status_ = nullptr;

    HFONT font_ui_ = nullptr, font_bold_ = nullptr, font_mono_ = nullptr;
    HBRUSH br_header_ = nullptr;
    HICON icon_big_ = nullptr, icon_small_ = nullptr;
    NOTIFYICONDATAW nid_{};
    HIMAGELIST img_apps_ = nullptr;
    std::unordered_map<std::string, int> app_icon_cache_;
    bool tray_added_ = false;
    bool topmost_ = false;
    bool was_maximized_ = false;
    bool force_exit_ = false;
    int tb_hover_idx_ = -1;
    int tb_press_idx_ = -1;
    int priv_hover_idx_ = -1;
    int priv_press_idx_ = -1;
    bool tb_tracking_mouse_ = false;
    uint64_t last_log_seq_ = 0;
    uint64_t tick_counter_ = 0;
    std::vector<ConnectionRecord> conn_cache_;
};

} // namespace virus::ui
#endif
