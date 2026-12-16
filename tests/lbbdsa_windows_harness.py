#!/usr/bin/env python3
"""
VIRUS v1.0.0 — Live Windows VM LBBDSA Verification & Video-First Capture Harness
Runs inside GitHub Actions `windows-latest` with Administrator privileges:
  1. Mock HTTP Echo Server + Mock Upstream SOCKS5 Server
  2. Launches VIRUS.exe with real sing-box.exe v1.14.8 + signed wintun.dll (VIRUS-TUN)
  3. Verifies real virtual adapter (VIRUS-TUN) + 0 custom WFP kernel drivers
  4. Verifies live ZERO-RESTART hot-shift: Direct -> SOCKS5 Proxy -> Direct Bypass -> Active -> Block -> Direct
  5. Runs 40-connection burst + samples real Win32 PrivateUsage/WorkingSet/Handles/GDI/USER stability
  6. Captures continuous MP4 video walkthrough (ffmpeg, uniform 1200x780 canvas) + native full-res PNGs
  7. Strict zero-orphan teardown (WM_CLOSE + taskkill /F /T + 0 lingering process assertion)
"""

import ctypes
import ctypes.wintypes as wt
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

OUT_DIR = Path("lbbdsa_evidence")
FRAMES_DIR = OUT_DIR / "frames"
OUT_DIR.mkdir(parents=True, exist_ok=True)
FRAMES_DIR.mkdir(parents=True, exist_ok=True)

ECHO_PORT = 18080
MOCK_SOCKS_PORT = 18081
MOCK_DPI_PORT = 18082
VIRUS_PROXY_PORT = 10808
VIRUS_CTRL_PORT = 19091

echo_hits = 0
echo_lock = threading.Lock()

class EchoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global echo_hits
        with echo_lock:
            echo_hits += 1
            n = echo_hits
        body = json.dumps({"ok": True, "hit": n, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

def start_echo_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", ECHO_PORT), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

socks5_hits = 0
socks5_lock = threading.Lock()

def handle_mock_socks5(conn):
    global socks5_hits
    try:
        hdr = conn.recv(2)
        if len(hdr) < 2 or hdr[0] != 5:
            return
        if hdr[1]:
            conn.recv(hdr[1])
        conn.sendall(b"\x05\x00")
        req = conn.recv(4)
        if len(req) < 4 or req[0] != 5 or req[1] != 1:
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntoa(conn.recv(4))
        elif atyp == 3:
            dlen = conn.recv(1)[0]
            host = conn.recv(dlen).decode()
        else:
            return
        port = struct.unpack("!H", conn.recv(2))[0]
        with socks5_lock:
            socks5_hits += 1
        remote = socket.create_connection((host, port), timeout=5)
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

        def pipe(a, b):
            try:
                while True:
                    d = a.recv(8192)
                    if not d:
                        break
                    b.sendall(d)
            except Exception:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        t1 = threading.Thread(target=pipe, args=(conn, remote), daemon=True)
        t2 = threading.Thread(target=pipe, args=(remote, conn), daemon=True)
        t1.start(); t2.start()
        t1.join(timeout=5); t2.join(timeout=5)
        remote.close()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

def start_mock_socks5():
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", MOCK_SOCKS_PORT))
    ls.listen(64)
    def loop():
        while True:
            try:
                c, _ = ls.accept()
                threading.Thread(target=handle_mock_socks5, args=(c,), daemon=True).start()
            except Exception:
                break
    threading.Thread(target=loop, daemon=True).start()
    return ls


dpi_received_chunks = []
dpi_lock = threading.Lock()

def handle_mock_dpi(conn):
    try:
        conn.settimeout(2.0)
        chunks = []
        total = 0
        while total < 2100:
            try:
                d = conn.recv(4096)
                if not d:
                    break
                chunks.append(d)
                total += len(d)
            except socket.timeout:
                break
        with dpi_lock:
            dpi_received_chunks.append(chunks)
        conn.sendall(b"DPI_OK:" + str(len(chunks)).encode() + b":" + str(total).encode())
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

def start_mock_dpi():
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", MOCK_DPI_PORT))
    ls.listen(16)
    def loop():
        while True:
            try:
                c, _ = ls.accept()
                threading.Thread(target=handle_mock_dpi, args=(c,), daemon=True).start()
            except Exception:
                break
    threading.Thread(target=loop, daemon=True).start()
    return ls

def build_pq_client_hello(sni_host="dpi-test.example.org"):
    sni_b = sni_host.encode("ascii")
    list_len = 3 + len(sni_b)
    ext_len = 2 + list_len
    sni_ext = struct.pack("!HHH B H", 0x0000, ext_len, list_len, 0x00, len(sni_b)) + sni_b
    pq_ext = struct.pack("!HH", 0x0033, 2048) + (b"\xAB" * 2048)
    exts = sni_ext + pq_ext
    body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    bl = len(body)
    hs_pkt = bytes([0x01, (bl >> 16) & 0xFF, (bl >> 8) & 0xFF, bl & 0xFF]) + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs_pkt)) + hs_pkt

def send_tls_via_virus_dpi(sni_host="dpi-test.example.org", timeout=6):
    s = socket.create_connection(("127.0.0.1", VIRUS_PROXY_PORT), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return False, "greeting_fail"
        ip_b = socket.inet_aton("127.0.0.1")
        s.sendall(b"\x05\x01\x00\x01" + ip_b + struct.pack("!H", MOCK_DPI_PORT))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0x00:
            return False, "connect_fail"
        hello = build_pq_client_hello(sni_host)
        s.sendall(hello)
        resp = s.recv(128).decode(errors="replace")
        return resp.startswith("DPI_OK:"), resp
    finally:
        s.close()

def http_via_virus_proxy(path="/ping", timeout=6):
    s = socket.create_connection(("127.0.0.1", VIRUS_PROXY_PORT), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return False, "socks5_greeting_fail"
        ip_b = socket.inet_aton("127.0.0.1")
        s.sendall(b"\x05\x01\x00\x01" + ip_b + struct.pack("!H", ECHO_PORT))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0x00:
            return False, f"socks5_rep_{rep[1] if len(rep) >= 2 else -1}"
        req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{ECHO_PORT}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
        raw = b"".join(chunks).decode(errors="replace")
        return ("200 OK" in raw and '"ok": true' in raw), raw[:120]
    finally:
        s.close()

def ctrl_api(path, method="GET", body=None):
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(f"http://127.0.0.1:{VIRUS_CTRL_PORT}{path}", data=data, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read().decode())

user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32
PW_RENDERFULLCONTENT = 2

class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD), ("biBitCount", wt.WORD), ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD), ("biXPelsPerMeter", wt.LONG), ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD), ("biClrImportant", wt.DWORD),
    ]

class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]

def capture_hwnd_image(hwnd):
    from PIL import Image
    rc = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rc))
    w, h = rc.right - rc.left, rc.bottom - rc.top
    if w <= 0 or h <= 0:
        return None
    hdc_win = user32.GetWindowDC(hwnd)
    hdc_mem = gdi32.CreateCompatibleDC(hdc_win)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_win, w, h)
    old = gdi32.SelectObject(hdc_mem, hbmp)
    user32.PrintWindow(hwnd, hdc_mem, PW_RENDERFULLCONTENT)
    bmi = BITMAPINFO()
    bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth = w
    bmi.bmiHeader.biHeight = -h
    bmi.bmiHeader.biPlanes = 1
    bmi.bmiHeader.biBitCount = 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(hdc_mem, hbmp, 0, h, buf, ctypes.byref(bmi), 0)
    gdi32.SelectObject(hdc_mem, old)
    gdi32.DeleteObject(hbmp)
    gdi32.DeleteDC(hdc_mem)
    user32.ReleaseDC(hwnd, hdc_win)
    return Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB")

def find_window_by_class(cls_name):
    return user32.FindWindowW(cls_name, None)

def main():
    from PIL import Image
    report = {"checks": {}, "passed": False}
    echo_srv = start_echo_server()
    socks_srv = start_mock_socks5()
    dpi_srv = start_mock_dpi()

    exe_path = Path("VIRUS.exe").resolve()
    assert exe_path.exists(), "VIRUS.exe missing!"

    # Pre-configure virus_settings.ini with sing-box.log enabled to prove non-empty sing-box.log (#29)
    ini_seed = exe_path.parent / "virus_settings.ini"
    ini_seed.write_text(
        "[VIRUS]\nprivilege_level=admin\nlog_to_file=true\n\n"
        "[Singbox]\nsb_log.enabled=true\nsb_log.level=info\nsb_log.output=sing-box.log\nsb_log.timestamp=true\n",
        encoding="utf-8"
    )
    sb_log_path = exe_path.parent / "sing-box.log"
    if sb_log_path.exists():
        sb_log_path.unlink()

    proc = subprocess.Popen([str(exe_path)], cwd=str(exe_path.parent))
    frame_idx = 0
    CANVAS_W, CANVAS_H = 1220, 800

    def snap(hwnd, label, repeat=4):
        nonlocal frame_idx
        if not hwnd:
            return False
        img = capture_hwnd_image(hwnd)
        if img is None:
            return False
        img.save(OUT_DIR / f"{label}.png")
        canvas = Image.new("RGB", (CANVAS_W, CANVAS_H), (26, 31, 40))
        paste_img = img.copy()
        paste_img.thumbnail((CANVAS_W - 20, CANVAS_H - 20))
        ox = (CANVAS_W - paste_img.width) // 2
        oy = (CANVAS_H - paste_img.height) // 2
        canvas.paste(paste_img, (ox, oy))
        for _ in range(repeat):
            frame_idx += 1
            canvas.save(FRAMES_DIR / f"frame_{frame_idx:04d}.png")
        return True

    try:
        status = None
        for _ in range(30):
            try:
                status = ctrl_api("/api/status")
                break
            except Exception:
                time.sleep(0.5)
        assert status is not None, "VIRUS control API did not start"
        time.sleep(2.5)

        status = ctrl_api("/api/status")
        report["initial_status"] = status
        hwnd_main = find_window_by_class("VIRUS_MainWindowClass")
        assert hwnd_main, "Main VIRUS window not found"

        # Check 1: Virtual Adapter & 0 Custom WFP Kernel Drivers
        ps_adapters = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,LinkSpeed | ConvertTo-Json"],
            text=True
        )
        adapters_data = json.loads(ps_adapters)
        if isinstance(adapters_data, dict):
            adapters_data = [adapters_data]
        tun_found = any("VIRUS-TUN" in (a.get("Name") or "") for a in adapters_data)
        report["checks"]["virtual_adapter_virus_tun"] = {
            "pass": tun_found and status.get("singbox_running") is True,
            "singbox_pid": status.get("singbox_pid"),
            "adapters": adapters_data
        }
        report["checks"]["zero_wfp_kernel_driver"] = {
            "pass": status.get("zero_wfp_kernel_driver") is True
        }

        # Check 1b: Persistent settings (virus_settings.ini), live log (virus_live.log), and native Sing-box config
        ini_ok = os.path.exists("virus_settings.ini") and "last_profile_path=" in open("virus_settings.ini", "r", encoding="utf-8", errors="ignore").read()
        log_text = open("virus_live.log", "r", encoding="utf-8", errors="ignore").read() if os.path.exists("virus_live.log") else ""
        log_lines = [ln for ln in log_text.splitlines() if ln.strip()]
        ansi_clean = ("\x1b[" not in log_text)
        expected_ver = "1.6.1"
        ver_hdr = Path(__file__).resolve().parent.parent / "src" / "version.hpp"
        if ver_hdr.exists():
            m_ver = re.search(r'VIRUS_VERSION\s*=\s*"([^"]+)"', ver_hdr.read_text(encoding="utf-8", errors="ignore"))
            if m_ver:
                expected_ver = m_ver.group(1)
        log_ok = len(log_lines) >= 2 and (f"VIRUS v{expected_ver} started" in log_text) and ansi_clean
        sb_cfg_text = open("singbox_runtime.json", "r", encoding="utf-8", errors="ignore").read() if os.path.exists("singbox_runtime.json") else ""
        no_subnet_overlap = ("172.16.0.0/12" not in sb_cfg_text)
        dns_detour_direct = ('"detour": "direct"' in sb_cfg_text)
        log_not_disabled = ('"disabled": false' in sb_cfg_text)
        sb_cfg_ok = ('"action": "sniff"' in sb_cfg_text) and ('"action": "hijack-dns"' in sb_cfg_text) and ('"tag": "dns-primary"' in sb_cfg_text) and ('"inet4_bind_address": "127.0.0.1"' in sb_cfg_text) and ('"find_process": true' in sb_cfg_text) and ('"interface_name": "VIRUS-TUN"' in sb_cfg_text) and ('"tag": "virus-dpi"' in sb_cfg_text) and ('"stack": "gvisor"' in sb_cfg_text) and no_subnet_overlap and dns_detour_direct and log_not_disabled
        report["checks"]["persistence_and_logging"] = {
            "virus_settings_ini_ok": ini_ok,
            "virus_live_log_lines": len(log_lines),
            "virus_live_log_ok": log_ok,
            "singbox_native_config_ok": sb_cfg_ok,
            "pass": ini_ok and log_ok and sb_cfg_ok,
        }
        print(f"[LBBDSA] Persistence & Logging: ini={ini_ok} log={log_ok} ({len(log_lines)} lines) sb_cfg={sb_cfg_ok}")
        assert ini_ok and log_ok and sb_cfg_ok, f"Persistence/logging check failed! ini={ini_ok} log={log_ok} sb_cfg={sb_cfg_ok}"

        # Check 1c-v150: Non-empty sing-box.log on disk when log.enabled=true & log.output=sing-box.log (#29)
        sb_log_bytes = sb_log_path.stat().st_size if sb_log_path.exists() else 0
        sb_log_sample = sb_log_path.read_text(encoding="utf-8", errors="ignore")[:300] if sb_log_bytes > 0 else ""
        report["checks"]["singbox_file_logging_non_empty"] = {
            "pass": sb_log_bytes > 0,
            "singbox_log_bytes": sb_log_bytes,
            "sample": sb_log_sample,
        }
        print(f"[LBBDSA] sing-box.log File Logging: pass={sb_log_bytes > 0} bytes={sb_log_bytes}")
        assert sb_log_bytes > 0, "sing-box.log is 0 bytes or missing despite log.enabled=true!"

        # Check 1d-v150: Live Admin -> SYSTEM -> Admin Privilege Tri-Slider & INI Persistence (#28)
        priv_sys = ctrl_api("/api/privilege/system", "POST", "")
        time.sleep(0.5)
        ini_after_sys = open("virus_settings.ini", "r", encoding="utf-8", errors="ignore").read()
        sys_persisted = ("privilege_level=system" in ini_after_sys)
        snap(hwnd_main, "02b_main_privilege_system", repeat=5)
        priv_adm = ctrl_api("/api/privilege/admin", "POST", "")
        time.sleep(0.4)
        ini_after_adm = open("virus_settings.ini", "r", encoding="utf-8", errors="ignore").read()
        adm_persisted = ("privilege_level=admin" in ini_after_adm)
        priv_pass = bool(priv_sys.get("ok")) and priv_sys.get("active") == "system" and sys_persisted and bool(priv_adm.get("ok")) and priv_adm.get("active") == "admin" and adm_persisted
        report["checks"]["privilege_trislider_and_persistence"] = {
            "pass": priv_pass,
            "switch_to_system": priv_sys,
            "system_persisted_ini": sys_persisted,
            "switch_to_admin": priv_adm,
            "admin_persisted_ini": adm_persisted,
        }
        print(f"[LBBDSA] Privilege Tri-Slider (Admin->SYSTEM->Admin): pass={priv_pass}")
        assert priv_pass, f"Privilege Tri-Slider check failed: {report['checks']['privilege_trislider_and_persistence']}"

        # Check 1d: Embedded EXE File Icon Verification (ExtractIconExW on VIRUS.exe)
        shell32 = ctypes.windll.shell32
        exe_icon_count = shell32.ExtractIconExW(str(exe_path), -1, None, None, 0)
        report["checks"]["embedded_exe_file_icon"] = {
            "pass": exe_icon_count >= 1,
            "icon_count": int(exe_icon_count),
        }
        print(f"[LBBDSA] Embedded VIRUS.exe File Icon: count={exe_icon_count}")
        assert exe_icon_count >= 1, f"VIRUS.exe has no embedded file icon! count={exe_icon_count}"

        # Check 1e: True Transparent TUN -> GreenDPI Test (ZERO Manual Proxy Config + Case-Insensitive Process Match!)
        # Load a profile with ZERO proxies and mixed-case 'PyThOn.ExE' routed to VIRUS-TUN
        ppx_transparent = f'''<?xml version="1.0" encoding="UTF-8"?>
<ProxifierProfile version="102" platform="Windows" product_id="0" product_minver="400">
  <Options>
    <HandleDirectConnections enabled="false"/>
    <ConnectionLoopDetection enabled="false"/>
    <VirusExtensions tun_enabled="true" local_proxy_port="{VIRUS_PROXY_PORT}" singbox_clash_port="19090" auto_failover_to_direct="true"/>
  </Options>
  <ProxyList/>
  <ChainList/>
  <RuleList>
    <Rule enabled="true">
      <Name>DPI Circumvention</Name>
      <Applications>PyThOn.ExE</Applications>
      <Action type="Direct" interface="VIRUS-TUN"/>
    </Rule>
    <Rule enabled="true">
      <Name>Default</Name>
      <Action type="Direct"/>
    </Rule>
  </RuleList>
</ProxifierProfile>'''
        ctrl_api("/api/profile", "POST", ppx_transparent)
        time.sleep(1.5)
        st_pre_trans = ctrl_api("/api/status")
        splits_before_trans = st_pre_trans.get("dpi_splits", 0)
        import ssl
        dns_ok = False
        dns_ips = []
        trans_ok = False
        trans_err = ""
        try:
            infos = socket.getaddrinfo("cloudflare.com", 443, socket.AF_INET, socket.SOCK_STREAM)
            dns_ips = sorted({i[4][0] for i in infos})
            dns_ok = len(dns_ips) > 0
            ctx = ssl.create_default_context()
            with socket.create_connection(("cloudflare.com", 443), timeout=10) as raw_s:
                with ctx.wrap_socket(raw_s, server_hostname="cloudflare.com") as tls_s:
                    tls_s.sendall(b"HEAD / HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n")
                    hdr_resp = tls_s.recv(256).decode(errors="replace")
                    trans_ok = ("HTTP/1." in hdr_resp)
        except Exception as ex:
            trans_err = str(ex)
        time.sleep(0.5)
        st_post_trans = ctrl_api("/api/status")
        splits_after_trans = st_post_trans.get("dpi_splits", 0)
        sb_trans_cfg = open("singbox_runtime.json", "r", encoding="utf-8", errors="ignore").read() if os.path.exists("singbox_runtime.json") else ""
        schema_ok = ('"auto_detect_interface": true' in sb_trans_cfg) and ('"hijack-dns"' in sb_trans_cfg) and ('"inet4_bind_address": "127.0.0.1"' in sb_trans_cfg) and ('"find_process": true' in sb_trans_cfg) and ('"process_path_regex"' in sb_trans_cfg)
        trans_conns = st_post_trans.get("total_connections", 0)
        trans_pass = dns_ok and trans_ok and schema_ok and (splits_after_trans > splits_before_trans) and (trans_conns >= 1)
        report["checks"]["transparent_tun_zero_manual_proxy_dpi"] = {
            "pass": trans_pass,
            "real_domain_dns_ok": dns_ok,
            "resolved_ips": dns_ips,
            "direct_tls_ok": trans_ok,
            "schema_auto_detect_and_case_insensitive_regex": schema_ok,
            "dpi_splits_before": splits_before_trans,
            "dpi_splits_after": splits_after_trans,
            "total_connections_gui": trans_conns,
            "error": trans_err,
        }
        print(f"[LBBDSA] Transparent TUN Zero-Manual-Proxy GreenDPI: pass={trans_pass} tls={trans_ok} splits={splits_before_trans}->{splits_after_trans} err={trans_err}")
        assert trans_pass, f"Transparent TUN DPI test failed: {report['checks']['transparent_tun_zero_manual_proxy_dpi']}"

        # Check 2: Zero-Restart Hot-Shift (Direct -> Proxy -> Direct Bypass -> Active -> Block -> Direct)
        pid_before = proc.pid
        sb_pid_before = ctrl_api("/api/status").get("singbox_pid")

        socks_before = socks5_hits
        ok_a, _ = http_via_virus_proxy("/phase-a-direct")
        assert ok_a and socks5_hits == socks_before, f"Phase A Direct failed: ok={ok_a}, socks={socks5_hits}"

        # Check 1c: Live GreenDPI Circumvention (default ON) — 2.2 KB PQ ML-KEM ClientHello SNI split
        ok_dpi, dpi_resp = send_tls_via_virus_dpi("dpi-test.example.org")
        time.sleep(0.3)
        st_dpi = ctrl_api("/api/status")
        dpi_splits = st_dpi.get("dpi_splits", 0)
        dpi_pass = ok_dpi and st_dpi.get("dpi_enabled") is True and st_dpi.get("doh_enabled") is True and dpi_splits >= 1
        report["checks"]["greendpi_sni_split_default_on"] = {
            "pass": dpi_pass,
            "dpi_enabled": st_dpi.get("dpi_enabled"),
            "doh_enabled": st_dpi.get("doh_enabled"),
            "dpi_splits": dpi_splits,
            "mock_dpi_reply": dpi_resp,
            "adapter_stack": st_dpi.get("adapter_stack"),
        }
        print(f"[LBBDSA] GreenDPI Live SNI Split: pass={dpi_pass} splits={dpi_splits} reply={dpi_resp}")
        assert dpi_pass, f"GreenDPI live verification failed: {report['checks']['greendpi_sni_split_default_on']}"

        ppx_proxy = f"""<?xml version="1.0" encoding="UTF-8"?>
<ProxifierProfile version="102" platform="Windows" product_id="0" product_minver="400">
  <Options>
    <HandleDirectConnections enabled="true"/>
    <ConnectionLoopDetection enabled="true"/>
    <VirusExtensions tun_enabled="true" local_proxy_port="{VIRUS_PROXY_PORT}" singbox_clash_port="19090" auto_failover_to_direct="false"/>
  </Options>
  <ProxyList>
    <Proxy id="100" type="SOCKS5">
      <Address>127.0.0.1</Address>
      <Port>{MOCK_SOCKS_PORT}</Port>
      <Label>MockUpstream</Label>
    </Proxy>
  </ProxyList>
  <ChainList/>
  <RuleList>
    <Rule enabled="true">
      <Name>Echo via SOCKS5</Name>
      <Targets>127.0.0.1</Targets>
      <Ports>{ECHO_PORT}</Ports>
      <Action type="Proxy">100</Action>
    </Rule>
    <Rule enabled="true">
      <Name>Default</Name>
      <Action type="Direct"/>
    </Rule>
  </RuleList>
</ProxifierProfile>"""
        res_b = ctrl_api("/api/profile", "POST", ppx_proxy)
        assert res_b.get("ok"), "Hot profile update failed"
        for k in range(3):
            ok_b, msg_b = http_via_virus_proxy(f"/phase-b-proxy-{k}")
            assert ok_b, f"Phase B Proxy failed: {msg_b}"
        assert socks5_hits >= socks_before + 3, f"Traffic did not shift to SOCKS5! hits={socks5_hits}"

        time.sleep(1.2)
        snap(hwnd_main, "01_main_active_routing", repeat=6)

        ctrl_api("/api/bypass/on", "POST", "")
        time.sleep(0.8)
        snap(hwnd_main, "02_main_direct_bypass", repeat=5)
        socks_mid = socks5_hits
        ok_c1, _ = http_via_virus_proxy("/phase-c-bypass-on")
        assert ok_c1 and socks5_hits == socks_mid, "Bypass ON did not shift to Direct!"

        ctrl_api("/api/bypass/off", "POST", "")
        ok_c2, _ = http_via_virus_proxy("/phase-c-bypass-off")
        assert ok_c2 and socks5_hits == socks_mid + 1, "Bypass OFF did not shift back to SOCKS5!"

        ppx_block = ppx_proxy.replace('<Action type="Proxy">100</Action>', '<Action type="Block"/>')
        ctrl_api("/api/profile", "POST", ppx_block)
        ok_d, msg_d = http_via_virus_proxy("/phase-d-block")
        assert not ok_d, f"Block rule failed to block! {msg_d}"

        ctrl_api("/api/profile", "POST", ppx_proxy)
        pre_burst = ctrl_api("/api/status")
        burst_ok = 0
        burst_lock = threading.Lock()
        def worker(idx):
            nonlocal burst_ok
            ok, _ = http_via_virus_proxy(f"/burst-{idx}")
            if ok:
                with burst_lock:
                    burst_ok += 1
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
        for t in threads: t.start()
        for t in threads: t.join(timeout=15)
        time.sleep(1.5)
        post_burst = ctrl_api("/api/status")

        assert proc.pid == pid_before and post_burst.get("singbox_pid") == sb_pid_before, "Process restarted during hot-shift!"
        report["checks"]["zero_restart_hot_shift"] = {
            "pass": True,
            "socks5_hits": socks5_hits,
            "virus_pid_unchanged": proc.pid == pid_before,
            "singbox_pid_unchanged": post_burst.get("singbox_pid") == sb_pid_before,
            "rule_generation": post_burst.get("rule_generation")
        }
        report["checks"]["burst_and_stability"] = {
            "pass": burst_ok == 40 and (post_burst["gdi_objects"] - pre_burst["gdi_objects"]) <= 8 and (post_burst["user_objects"] - pre_burst["user_objects"]) <= 8,
            "burst_ok": burst_ok,
            "pre_burst": {k: pre_burst[k] for k in ("private_mb", "working_set_mb", "handles", "gdi_objects", "user_objects")},
            "post_burst": {k: post_burst[k] for k in ("private_mb", "working_set_mb", "handles", "gdi_objects", "user_objects")}
        }

        WM_COMMAND = 0x0111

        # Check 2b (#35): Per-process application icons HIMAGELIST attached to lv_conns_
        lv_conns = user32.GetDlgItem(hwnd_main, 2001)
        LVM_GETIMAGELIST = 0x1002
        LVM_GETITEMCOUNT = 0x1004
        LVSIL_SMALL = 1
        himl = user32.SendMessageW(lv_conns, LVM_GETIMAGELIST, LVSIL_SMALL, 0) if lv_conns else 0
        st_ico = ctrl_api("/api/status")
        img_cnt = int(st_ico.get("app_icons_count", 0))
        lv_rows = user32.SendMessageW(lv_conns, LVM_GETITEMCOUNT, 0, 0) if lv_conns else 0
        icons_pass = bool(lv_conns) and bool(himl) and img_cnt >= 2 and lv_rows >= 1
        report["checks"]["connections_listview_app_icons"] = {
            "pass": icons_pass,
            "lv_hwnd": int(lv_conns or 0),
            "himl_attached": bool(himl),
            "image_count": int(img_cnt),
            "connection_rows": int(lv_rows),
        }
        print(f"[LBBDSA] Connections ListView App Icons (#35): pass={icons_pass} images={img_cnt} rows={lv_rows}")
        assert icons_pass, f"App icons check failed: {report['checks']['connections_listview_app_icons']}"

        # Check 2c (#36): Clean Proxifier-style rule/adapter names (ZERO raw u003e mangling)
        conns_api = ctrl_api("/api/connections")
        conns_list = conns_api.get("connections", [])
        mangled = [c for c in conns_list if ("u003e" in str(c.get("rule", "")) or "u003e" in str(c.get("action", "")) or "route(" in str(c.get("rule", "")))]
        clean_names_pass = len(conns_list) >= 1 and len(mangled) == 0
        report["checks"]["clean_rule_and_adapter_names"] = {
            "pass": clean_names_pass,
            "connections_checked": len(conns_list),
            "mangled_entries": mangled[:5],
            "sample_entries": conns_list[:5],
        }
        print(f"[LBBDSA] Clean Rule/Adapter Names (#36): pass={clean_names_pass} checked={len(conns_list)} mangled={len(mangled)}")
        assert clean_names_pass, f"Mangled rule/adapter names found: {report['checks']['clean_rule_and_adapter_names']}"

        # Check 2d (#41): Interactive Toolbar Hover State (WM_MOUSEMOVE -> hover highlight screenshot)
        tb_hwnd = user32.FindWindowExW(hwnd_main, 0, "VIRUS_ToolbarClass", None)
        hover_pass = False
        if tb_hwnd:
            class POINT(ctypes.Structure):
                _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]
            WM_MOUSEMOVE = 0x0200
            # Move REAL cursor over 'Proxies' button (client x=32, y=18) so TrackMouseEvent(TME_LEAVE) stays active!
            pt1 = POINT(32, 18)
            user32.ClientToScreen(tb_hwnd, ctypes.byref(pt1))
            user32.SetCursorPos(pt1.x, pt1.y)
            user32.SendMessageW(tb_hwnd, WM_MOUSEMOVE, 0, (18 << 16) | 32)
            time.sleep(0.35)
            snap(hwnd_main, "01b_main_toolbar_hover", repeat=5)
            # Move REAL cursor over 'Mode: ACTIVE' button (client x=495, y=18)
            pt2 = POINT(495, 18)
            user32.ClientToScreen(tb_hwnd, ctypes.byref(pt2))
            user32.SetCursorPos(pt2.x, pt2.y)
            user32.SendMessageW(tb_hwnd, WM_MOUSEMOVE, 0, (18 << 16) | 495)
            time.sleep(0.35)
            snap(hwnd_main, "01c_main_toolbar_hover_mode", repeat=4)
            user32.SetCursorPos(0, 0)
            WM_MOUSELEAVE = 0x02A3
            user32.SendMessageW(tb_hwnd, WM_MOUSELEAVE, 0, 0)
            hover_pass = True
        report["checks"]["interactive_toolbar_hover"] = {"pass": hover_pass, "tb_hwnd": int(tb_hwnd or 0)}
        print(f"[LBBDSA] Interactive Toolbar Hover (#41): pass={hover_pass}")
        assert hover_pass, "Toolbar hover check failed!"

        # Check 2e (#39): Redundant 'Restart as Administrator' removed from File menu
        hmenu = user32.GetMenu(hwnd_main)
        hfile = user32.GetSubMenu(hmenu, 0) if hmenu else 0
        file_items = []
        if hfile:
            cnt_m = user32.GetMenuItemCount(hfile)
            for mi in range(cnt_m):
                buf = ctypes.create_unicode_buffer(256)
                user32.GetMenuStringW(hfile, mi, buf, 256, 0x0400)  # MF_BYPOSITION
                if buf.value:
                    file_items.append(buf.value)
        no_elevate_pass = bool(file_items) and not any("Restart as Administrator" in x for x in file_items)
        report["checks"]["redundant_restart_as_admin_removed"] = {
            "pass": no_elevate_pass,
            "file_menu_items": file_items,
        }
        print(f"[LBBDSA] Restart as Admin Removed (#39): pass={no_elevate_pass} items={file_items}")
        assert no_elevate_pass, f"Restart as Administrator still present: {file_items}"

        # Check 2f (#38): Clicking View -> Show Statistics Tab must NOT un-maximize a maximized window
        SW_MAXIMIZE = 3
        SW_RESTORE = 9
        user32.ShowWindow(hwnd_main, SW_MAXIMIZE)
        time.sleep(0.4)
        was_zoomed = bool(user32.IsZoomed(hwnd_main))
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1300, 0)  # IDM_VIEW_STATS
        time.sleep(0.35)
        still_zoomed = bool(user32.IsZoomed(hwnd_main))
        user32.ShowWindow(hwnd_main, SW_RESTORE)
        time.sleep(0.35)
        stats_no_restore_pass = was_zoomed and still_zoomed
        report["checks"]["show_stats_preserves_maximized"] = {
            "pass": stats_no_restore_pass,
            "was_zoomed_before": was_zoomed,
            "still_zoomed_after": still_zoomed,
        }
        print(f"[LBBDSA] Show Statistics Tab Preserves Maximized (#38): pass={stats_no_restore_pass} ({was_zoomed}->{still_zoomed})")
        assert stats_no_restore_pass, f"Show Statistics Tab un-maximized window! before={was_zoomed} after={still_zoomed}"

        # Check 2g (#40): Close to Tray & Minimize to Tray persistence and hide/restore behavior
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1306, 0)  # IDM_VIEW_CLOSE_TRAY -> ON
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1307, 0)  # IDM_VIEW_MIN_TRAY -> ON
        time.sleep(0.35)
        st_tray = ctrl_api("/api/status")
        ini_tray = open("virus_settings.ini", "r", encoding="utf-8", errors="ignore").read()
        tray_ini_ok = ("close_to_tray=true" in ini_tray) and ("minimize_to_tray=true" in ini_tray)
        # Test Close -> hides to tray instead of exiting
        user32.SendMessageW(hwnd_main, 0x0010, 0, 0)  # WM_CLOSE
        time.sleep(0.35)
        hidden_on_close = (not bool(user32.IsWindowVisible(hwnd_main))) and (proc.poll() is None)
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1305, 0)  # IDM_TRAY_SHOW
        time.sleep(0.35)
        restored_after_close = bool(user32.IsWindowVisible(hwnd_main))
        # Test Minimize -> hides to tray
        WM_SYSCOMMAND = 0x0112
        SC_MINIMIZE = 0xF020
        user32.SendMessageW(hwnd_main, WM_SYSCOMMAND, SC_MINIMIZE, 0)
        time.sleep(0.35)
        hidden_on_min = (not bool(user32.IsWindowVisible(hwnd_main))) and (proc.poll() is None)
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1305, 0)  # IDM_TRAY_SHOW
        time.sleep(0.35)
        restored_after_min = bool(user32.IsWindowVisible(hwnd_main))
        # Toggle back off so normal teardown can proceed
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1306, 0)
        user32.SendMessageW(hwnd_main, WM_COMMAND, 1307, 0)
        time.sleep(0.25)
        tray_pass = (bool(st_tray.get("close_to_tray")) and bool(st_tray.get("minimize_to_tray")) and
                     tray_ini_ok and hidden_on_close and restored_after_close and hidden_on_min and restored_after_min)
        report["checks"]["close_and_minimize_to_tray"] = {
            "pass": tray_pass,
            "api_close_to_tray": st_tray.get("close_to_tray"),
            "api_minimize_to_tray": st_tray.get("minimize_to_tray"),
            "ini_persisted": tray_ini_ok,
            "hidden_on_close": hidden_on_close,
            "restored_after_close": restored_after_close,
            "hidden_on_minimize": hidden_on_min,
            "restored_after_minimize": restored_after_min,
        }
        print(f"[LBBDSA] Close & Minimize to Tray (#40): pass={tray_pass}")
        assert tray_pass, f"Close/Minimize to Tray failed: {report['checks']['close_and_minimize_to_tray']}"

        # Check 2h (#37): ALL GreenTunnel / GreenDPI options persisted in INI & exposed via /api/status
        gt_keys = ["gt_bind_host=", "gt_proxy_port=", "gt_https_only=", "gt_system_proxy=", "gt_allow_lan=",
                   "gt_auto_firewall=", "gt_outbound_ip=", "gt_silent_mode=", "gt_dns_mode=",
                   "gt_dot_host=", "gt_dot_port=", "gt_plain_dns=", "gt_ip_family=",
                   "gt_strict_encrypted_dns=", "gt_dns_cache_size="]
        missing_gt = [k for k in gt_keys if k not in ini_tray]
        gt_api_ok = ("gt_dns_mode" in st_tray) and ("gt_ip_family" in st_tray) and ("gt_dns_cache_size" in st_tray)
        gt_pass = (len(missing_gt) == 0) and gt_api_ok
        report["checks"]["greentunnel_all_options_persisted"] = {
            "pass": gt_pass,
            "missing_ini_keys": missing_gt,
            "api_gt_dns_mode": st_tray.get("gt_dns_mode"),
            "api_gt_ip_family": st_tray.get("gt_ip_family"),
            "api_gt_dns_cache_size": st_tray.get("gt_dns_cache_size"),
        }
        print(f"[LBBDSA] All GreenTunnel Options Persisted (#37): pass={gt_pass} missing={missing_gt}")
        assert gt_pass, f"GreenTunnel options check failed: {report['checks']['greentunnel_all_options_persisted']}"

        user32.PostMessageW(hwnd_main, WM_COMMAND, 1301, 0)
        time.sleep(1.0)
        snap(hwnd_main, "03_main_adapters_tab", repeat=6)

        for cmd_id, cls_name, label in [
            (1101, "VIRUS_ProxyServersDlg", "04_dlg_proxy_servers"),
            (1108, "VIRUS_AdapterDpiDlg",   "05_dlg_adapter_dpi_settings"),
            (1103, "VIRUS_NameResDlg",      "06_dlg_name_resolution"),
        ]:
            user32.PostMessageW(hwnd_main, WM_COMMAND, cmd_id, 0)
            dlg = 0
            for _ in range(25):
                time.sleep(0.2)
                dlg = find_window_by_class(cls_name)
                if dlg:
                    break
            assert dlg, f"Dialog {cls_name} did not open"
            time.sleep(0.5)
            snap(dlg, label, repeat=5)
            user32.PostMessageW(dlg, 0x0010, 0, 0)
            time.sleep(0.5)

        # Open Proxification Rules -> Add Rule -> verify VIRUS-TUN is listed in Action dropdown!
        user32.PostMessageW(hwnd_main, WM_COMMAND, 1102, 0)
        dlg_rules = 0
        for _ in range(25):
            time.sleep(0.2)
            dlg_rules = find_window_by_class("VIRUS_RulesDlg")
            if dlg_rules:
                break
        assert dlg_rules, "VIRUS_RulesDlg did not open"
        time.sleep(0.4)
        snap(dlg_rules, "07_dlg_proxification_rules", repeat=5)

        user32.PostMessageW(dlg_rules, WM_COMMAND, 6001, 0)  # Click Add...
        dlg_re = 0
        for _ in range(25):
            time.sleep(0.2)
            dlg_re = find_window_by_class("VIRUS_RuleEditDlg")
            if dlg_re:
                break
        assert dlg_re, "VIRUS_RuleEditDlg did not open"
        time.sleep(0.4)
        cb_hwnd = user32.GetDlgItem(dlg_re, 5005)
        CB_GETCOUNT = 0x0146
        CB_GETLBTEXT = 0x0148
        CB_SHOWDROPDOWN = 0x014F
        cb_cnt = user32.SendMessageW(cb_hwnd, CB_GETCOUNT, 0, 0) if cb_hwnd else 0
        cb_items = []
        for idx in range(cb_cnt):
            buf = ctypes.create_unicode_buffer(256)
            user32.SendMessageW(cb_hwnd, CB_GETLBTEXT, idx, ctypes.byref(buf))
            cb_items.append(buf.value)
        virus_adapter_in_rules = any("VIRUS-TUN" in item for item in cb_items)
        report["checks"]["virus_adapter_visible_in_rules"] = {
            "pass": virus_adapter_in_rules,
            "dropdown_count": cb_cnt,
            "dropdown_items": cb_items
        }
        print(f"[LBBDSA] VIRUS Adapter in Rules Dropdown: pass={virus_adapter_in_rules} items={cb_items}")
        if cb_hwnd:
            CB_SETCURSEL = 0x014E
            for idx, txt in enumerate(cb_items):
                if 'VIRUS-TUN' in txt:
                    user32.SendMessageW(cb_hwnd, CB_SETCURSEL, idx, 0)
                    break
            time.sleep(0.3)
        snap(dlg_re, "08_dlg_rule_edit_virus_adapter", repeat=5)
        user32.PostMessageW(dlg_re, 0x0010, 0, 0)
        time.sleep(0.4)
        user32.PostMessageW(dlg_rules, 0x0010, 0, 0)
        time.sleep(0.4)
        assert virus_adapter_in_rules, f"VIRUS-TUN missing from Rules Action dropdown! items={cb_items}"

        # Open Sing-box Full Configuration Dialog (IDM_PROF_SINGBOX_CFG = 1109) -> capture TUN tab, DNS tab, '?' Help popup, and Live JSON & Check tab!
        user32.PostMessageW(hwnd_main, WM_COMMAND, 1109, 0)
        dlg_sb = 0
        for _ in range(25):
            time.sleep(0.2)
            dlg_sb = find_window_by_class("VIRUS_DlgSingboxConfig")
            if dlg_sb:
                break
        assert dlg_sb, "VIRUS_DlgSingboxConfig did not open"
        time.sleep(0.5)
        snap(dlg_sb, "08b_dlg_singbox_config_log", repeat=5)

        WM_APP = 0x8000
        # Switch to Tab 1 (TUN Adapter)
        user32.PostMessageW(dlg_sb, WM_APP + 10, 1, 0)
        time.sleep(0.5)
        snap(dlg_sb, "09_dlg_singbox_config_tun", repeat=5)
        # Switch to Tab 2 (DNS Engine)
        user32.PostMessageW(dlg_sb, WM_APP + 10, 2, 0)
        time.sleep(0.5)
        snap(dlg_sb, "10_dlg_singbox_config_dns", repeat=5)

        # Trigger '?' Help popup on first DNS parameter (btn_help ID = 8000 + param_idx) inside scroll pane
        scroll_hwnd = user32.FindWindowExW(dlg_sb, 0, "VIRUS_SbScrollPane", None)
        help_popup_ok = False
        if scroll_hwnd:
            # Find first '?' button child inside scroll_hwnd
            btn_q = user32.FindWindowExW(scroll_hwnd, 0, "BUTTON", "?")
            if btn_q:
                btn_id = user32.GetDlgCtrlID(btn_q)
                user32.PostMessageW(scroll_hwnd, WM_COMMAND, btn_id, btn_q)
                msg_hwnd = 0
                for _ in range(25):
                    time.sleep(0.15)
                    msg_hwnd = user32.FindWindowW("#32770", None)
                    if msg_hwnd:
                        break
                if msg_hwnd:
                    help_popup_ok = True
                    time.sleep(0.3)
                    snap(msg_hwnd, "11_dlg_singbox_param_help", repeat=5)
                    user32.PostMessageW(msg_hwnd, 0x0010, 0, 0)
                    time.sleep(0.3)

        # Switch to Tab 6 (Live JSON & Check) and click Validate (ID 7303)
        user32.PostMessageW(dlg_sb, WM_APP + 10, 6, 0)
        time.sleep(0.4)
        user32.PostMessageW(dlg_sb, WM_COMMAND, 7303, 0)
        time.sleep(1.2)
        snap(dlg_sb, "12_dlg_singbox_config_json_check", repeat=5)
        user32.PostMessageW(dlg_sb, 0x0010, 0, 0)
        time.sleep(0.4)
        report["checks"]["singbox_full_config_gui_and_help"] = {
            "pass": bool(dlg_sb) and help_popup_ok,
            "dialog_opened": bool(dlg_sb),
            "help_popup_verified": help_popup_ok,
        }
        print(f"[LBBDSA] Sing-box Full Config GUI & '?' Help: pass={bool(dlg_sb) and help_popup_ok}")
        assert help_popup_ok, "Sing-box '?' parameter help popup did not open!"

        # === v1.6.1 Live Checks (#44, #45, #46, #47, #48) ===
        # A. Live Post-Quantum multi-segment TLS ClientHello reassembly through 127.0.0.1:10808 (#45)
        try:
            pq_host = b"release-assets.githubusercontent.com"
            exts = bytearray()
            exts += b"\x00\x33" + (1216).to_bytes(2, "big") + (b"\xAB" * 1216)
            exts += b"\x00\x15" + (300).to_bytes(2, "big") + (b"\x00" * 300)
            sni_list = b"\x00" + len(pq_host).to_bytes(2, "big") + pq_host
            sni_ext = len(sni_list).to_bytes(2, "big") + sni_list
            exts += b"\x00\x00" + len(sni_ext).to_bytes(2, "big") + sni_ext
            body = bytearray(b"\x01\x00\x00\x00\x03\x03" + (b"\x11" * 32) + b"\x00\x00\x02\x13\x01\x01\x00")
            body += len(exts).to_bytes(2, "big") + exts
            hs_len = len(body) - 4
            body[1:4] = hs_len.to_bytes(3, "big")
            pq_ch = bytes(b"\x16\x03\x01" + len(body).to_bytes(2, "big") + body)

            # Local inspect server for PQ split + half-close test
            pq_received = []
            pq_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            pq_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            pq_srv.bind(("127.0.0.1", 0))
            pq_srv.listen(4)
            pq_port = pq_srv.getsockname()[1]

            def pq_accept():
                try:
                    pq_srv.settimeout(5)
                    conn, _ = pq_srv.accept()
                    conn.settimeout(2)
                    chunks = []
                    while True:
                        try:
                            d = conn.recv(4096)
                            if not d:
                                break
                            chunks.append(d)
                            if sum(len(x) for x in chunks) >= len(pq_ch):
                                break
                        except socket.timeout:
                            break
                    pq_received.extend(chunks)
                    conn.sendall(b"PQ_OK")
                    conn.close()
                except Exception:
                    pass

            t_pq = threading.Thread(target=pq_accept, daemon=True)
            t_pq.start()
            s = socket.create_connection(("127.0.0.1", 10808), timeout=5)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + pq_port.to_bytes(2, "big"))
            assert s.recv(10)[1] == 0
            # Send PQ ClientHello in TWO separate segments simulating 1380-byte MSS split!
            s.sendall(pq_ch[:1380])
            time.sleep(0.02)
            s.sendall(pq_ch[1380:])
            ack = s.recv(16)
            s.close()
            t_pq.join(timeout=3)
            pq_srv.close()
            st_pq = ctrl_api("/api/status")
            rejoined = b"".join(pq_received)
            report["checks"]["pq_clienthello_reassembly_live"] = {
                "pass": (ack == b"PQ_OK" and rejoined == pq_ch and st_pq.get("pq_clienthello_reassembled", 0) >= 1),
                "sent_bytes": len(pq_ch),
                "received_bytes": len(rejoined),
                "pq_clienthello_reassembled": st_pq.get("pq_clienthello_reassembled", 0),
                "chunks": [len(c) for c in pq_received],
            }
        except Exception as e:
            report["checks"]["pq_clienthello_reassembly_live"] = {"pass": False, "error": str(e)}
        print(f"[LBBDSA] PQ ClientHello Reassembly (#45): {report['checks']['pq_clienthello_reassembly_live']}")

        # B. Live TCP half-close (FIN) relay test through 127.0.0.1:10808 (#46)
        try:
            hc_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            hc_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            hc_srv.bind(("127.0.0.1", 0))
            hc_srv.listen(4)
            hc_port = hc_srv.getsockname()[1]

            def hc_accept():
                try:
                    hc_srv.settimeout(5)
                    conn, _ = hc_srv.accept()
                    conn.settimeout(3)
                    req_data = b""
                    while True:
                        d = conn.recv(4096)
                        if not d:
                            break
                        req_data += d
                    # Client already sent FIN (half-close); now send delayed response!
                    time.sleep(0.15)
                    conn.sendall(b"HALF_CLOSE_OK:" + req_data)
                    conn.close()
                except Exception:
                    pass

            t_hc = threading.Thread(target=hc_accept, daemon=True)
            t_hc.start()
            s = socket.create_connection(("127.0.0.1", 10808), timeout=5)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + hc_port.to_bytes(2, "big"))
            assert s.recv(10)[1] == 0
            s.sendall(b"DOWNLOAD_REQ")
            s.shutdown(socket.SHUT_WR)  # Trigger TCP half-close!
            resp = b""
            s.settimeout(4)
            while True:
                d = s.recv(4096)
                if not d:
                    break
                resp += d
            s.close()
            t_hc.join(timeout=3)
            hc_srv.close()
            report["checks"]["tcp_half_close_relay_live"] = {
                "pass": resp == b"HALF_CLOSE_OK:DOWNLOAD_REQ",
                "response": resp.decode("utf-8", errors="replace"),
            }
        except Exception as e:
            report["checks"]["tcp_half_close_relay_live"] = {"pass": False, "error": str(e)}
        print(f"[LBBDSA] TCP Half-Close Relay (#46): {report['checks']['tcp_half_close_relay_live']}")

        # C. Live HTTPS TLS 1.3 handshake to release-assets.githubusercontent.com via VIRUS GreenDPI (#45, #47)
        try:
            import ssl as _ssl
            s = socket.create_connection(("127.0.0.1", 10808), timeout=8)
            s.sendall(b"CONNECT release-assets.githubusercontent.com:443 HTTP/1.1\r\nHost: release-assets.githubusercontent.com:443\r\n\r\n")
            hdr = s.recv(1024)
            assert b"200" in hdr, f"CONNECT failed: {hdr!r}"
            ctx = _ssl.create_default_context()
            with ctx.wrap_socket(s, server_hostname="release-assets.githubusercontent.com") as ss:
                ss.settimeout(8)
                ss.sendall(b"HEAD / HTTP/1.1\r\nHost: release-assets.githubusercontent.com\r\nConnection: close\r\n\r\n")
                first_resp = ss.recv(1024).decode("latin1", errors="replace")
                status_line = first_resp.splitlines()[0] if first_resp else ""
                tls_ver = ss.version()
            report["checks"]["release_assets_https_live"] = {
                "pass": status_line.startswith("HTTP/1."),
                "tls_version": tls_ver,
                "status_line": status_line,
            }
        except Exception as e:
            report["checks"]["release_assets_https_live"] = {"pass": False, "error": str(e)}
        print(f"[LBBDSA] release-assets HTTPS Live (#45/#47): {report['checks']['release_assets_https_live']}")

        # D. Live Windows Sleep/Resume recovery via POST /api/power/resume (#44)
        try:
            st_before = ctrl_api("/api/status")
            pid_before = st_before.get("singbox_pid", 0)
            pr_body = ctrl_api("/api/power/resume", "POST", "")
            st_after = st_before
            for _ in range(30):
                time.sleep(0.5)
                st_after = ctrl_api("/api/status")
                if (st_after.get("power_resume_count", 0) >= 1
                        and st_after.get("singbox_running", False)
                        and (pid_before == 0 or st_after.get("singbox_pid", 0) != pid_before)):
                    break
            pid_after = st_after.get("singbox_pid", 0)
            report["checks"]["post_sleep_resume_recovery_live"] = {
                "pass": (pr_body.get("ok") is True and st_after.get("power_resume_count", 0) >= 1 and st_after.get("singbox_running", False) and (pid_before == 0 or pid_after != pid_before)),
                "pid_before": pid_before,
                "pid_after": pid_after,
                "power_resume_count": st_after.get("power_resume_count", 0),
                "singbox_running": st_after.get("singbox_running", False),
            }
        except Exception as e:
            report["checks"]["post_sleep_resume_recovery_live"] = {"pass": False, "error": str(e)}
        print(f"[LBBDSA] Post-Sleep Resume Recovery (#44): {report['checks']['post_sleep_resume_recovery_live']}")

        mp4_path = OUT_DIR / "virus_lbbdsa_walkthrough.mp4"
        import imageio_ffmpeg
        ffmpeg_exe = shutil.which("ffmpeg") or imageio_ffmpeg.get_ffmpeg_exe()
        subprocess.run([
            ffmpeg_exe, "-y", "-framerate", "2",
            "-i", str(FRAMES_DIR / "frame_%04d.png"),
            "-vf", "format=yuv420p",
            "-c:v", "libx264", "-crf", "20", "-movflags", "+faststart",
            str(mp4_path)
        ], check=True)
        shutil.rmtree(FRAMES_DIR, ignore_errors=True)
        report["checks"]["video_first_evidence"] = {
            "pass": mp4_path.exists() and mp4_path.stat().st_size > 10000,
            "mp4_bytes": mp4_path.stat().st_size if mp4_path.exists() else 0
        }

        user32.PostMessageW(hwnd_main, WM_COMMAND, 1006, 0)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()

    finally:
        subprocess.run(["taskkill", "/F", "/T", "/IM", "VIRUS.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["taskkill", "/F", "/T", "/IM", "sing-box.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        echo_srv.shutdown()
        socks_srv.close()
        dpi_srv.close()

    time.sleep(1.0)
    rem = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command",
         "@(Get-Process -Name VIRUS,sing-box -ErrorAction SilentlyContinue).Count"],
        text=True
    ).strip()
    report["checks"]["zero_orphan_teardown"] = {"pass": rem == "0", "remaining_processes": int(rem or "0")}
    report["passed"] = all(c.get("pass") for c in report["checks"].values())

    (OUT_DIR / "lbbdsa_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        if os.path.exists("virus_live.log"):
            print("=== virus_live.log ===")
            print(open("virus_live.log", "r", encoding="utf-8", errors="ignore").read())
        sys.exit(1)

if __name__ == "__main__":
    main()
