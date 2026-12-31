# rac_chrome_seed_login.py <user-data-dir> [token_or_dash] <start_url> [proxy_url_or_direct]
# Token input: prefer stdin (argv[2] == "-" or omitted), fallback argv[2] for backward compat (never exposed on cmdline).
# Live-CDP seeding (no headless pre-seed, no offline SQLite race):
#   - If Chrome for this EXACT profile is already visible & CDP-reachable: write fresh cookies IN MEMORY via CDP, open new tab to start_url, bring to front. NEVER close/kill user's window.
#   - Otherwise launch ONE visible Chrome with --remote-debugging-address=127.0.0.1 (bound to loopback only) -> CDP set cookies -> Page.navigate to start_url -> verify cookies present -> close WebSocket ONLY (browser stays open!).
# Seeds BOTH xhx_token and electron_xhx_token (+ electron_raccoon_token) non-HttpOnly on .xiaohuanxiong.com because official Next.js frontend (module 37645/13089/86899) reads electron_xhx_token (n.K) on IAM cookie auth and xhx_token fallback.
# Process queries use pure ctypes Toolhelp32 + PEB (~0.05s), never PowerShell. Mutual exclusion via Windows named Mutex.
import sys
import os
import re
import json
import time
import socket
import ctypes
import subprocess
import urllib.request
import base64
import ctypes.wintypes as wt

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

k32 = ctypes.windll.kernel32
ntdll = ctypes.windll.ntdll
for _fn, _rest in (("OpenProcess", ctypes.c_void_p), ("CreateMutexW", ctypes.c_void_p), ("CreateToolhelp32Snapshot", ctypes.c_void_p),
                   ("GetCurrentProcess", ctypes.c_void_p), ("GetCurrentProcessId", wt.DWORD), ("CloseHandle", wt.BOOL)):
    try:
        getattr(k32, _fn).restype = _rest
    except Exception:
        pass

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

CLEAN_CHROME_ENV = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "ws_proxy", "wss_proxy")}
CLEAN_CHROME_ENV["NO_PROXY"] = "*"
CLEAN_CHROME_ENV["no_proxy"] = "*"
_la = CLEAN_CHROME_ENV.get("LOCALAPPDATA") or ""
if _la and os.path.basename(os.path.normpath(_la)).lower() == "local" and os.path.basename(os.path.dirname(os.path.normpath(_la))).lower() == "appdata":
    _real_up = os.path.dirname(os.path.dirname(os.path.normpath(_la)))
    CLEAN_CHROME_ENV["USERPROFILE"] = _real_up
    CLEAN_CHROME_ENV["HOME"] = _real_up


def local_json_get(url, timeout=1.0):
    return json.loads(NO_PROXY_OPENER.open(url, timeout=timeout).read())


def local_ws_connect(ws_url, timeout=5):
    import websocket
    ws = websocket.create_connection(ws_url, timeout=timeout, suppress_origin=True, http_no_proxy=["127.0.0.1", "localhost", "::1"])
    ws.settimeout(timeout)
    return ws


class PE32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", wt.LONG), ("dwFlags", wt.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class PBI(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", wt.LONG), ("PebBaseAddress", ctypes.c_void_p), ("AffinityMask", ctypes.c_size_t),
        ("BasePriority", wt.LONG), ("UniqueProcessId", ctypes.c_void_p), ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


def _handle_arg(h):
    return ctypes.c_void_p(int(h)) if h else ctypes.c_void_p(0)


def read_mem(h, addr, n):
    # CRITICAL: use c_ubyte (unsigned) not c_byte (signed): c_byte stores 0x80..0xFF as negative ints and bytes(...) raises ValueError!
    buf = (ctypes.c_ubyte * n)()
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(_handle_arg(h), ctypes.c_void_p(int(addr)), buf, n, ctypes.byref(got))
    if not ok or got.value == 0:
        return b""
    return ctypes.string_at(ctypes.byref(buf), got.value)


def cmdline_of(pid):
    h = k32.OpenProcess(0x0400 | 0x0010, False, int(pid))  # QUERY_INFORMATION | VM_READ
    if not h:
        return ""
    try:
        pbi, rl = PBI(), wt.DWORD()
        if ntdll.NtQueryInformationProcess(_handle_arg(h), 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(rl)) != 0 or not pbi.PebBaseAddress:
            return ""
        peb = read_mem(h, int(pbi.PebBaseAddress), 0x28)
        if len(peb) < 0x28:
            return ""
        pp = int.from_bytes(peb[0x20:0x28], "little")
        us = read_mem(h, pp + 0x70, 16)  # RTL_USER_PROCESS_PARAMETERS.CommandLine offset 0x70 on x64
        if len(us) < 16:
            return ""
        ln = int.from_bytes(us[0:2], "little")
        bp = int.from_bytes(us[8:16], "little")
        if not bp or not ln or ln > 32768:
            return ""
        return read_mem(h, bp, ln).decode("utf-16-le", errors="replace")
    except Exception:
        return ""
    finally:
        k32.CloseHandle(_handle_arg(h))


def udir_of(cmd):
    m = re.search(r'--user-data-dir=("([^"]+)"|(\S+))', cmd or "", re.I)
    if not m:
        return ""
    val = m.group(2) if m.group(2) is not None else m.group(3)
    return os.path.normcase(os.path.normpath(val))


def chrome_roots_for_profile(udir):
    target = os.path.normcase(os.path.normpath(udir))
    snap = k32.CreateToolhelp32Snapshot(2, 0)
    pids = []
    if snap and snap != ctypes.c_void_p(-1).value:
        try:
            te = PE32()
            te.dwSize = ctypes.sizeof(PE32)
            if k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(te)):
                while True:
                    if str(te.szExeFile).lower() == "chrome.exe":
                        pids.append(int(te.th32ProcessID))
                    if not k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(te)):
                        break
        finally:
            k32.CloseHandle(_handle_arg(snap))
    out = []
    for pid in pids:
        cl = cmdline_of(pid)
        if not cl or "--type=" in cl.lower():
            continue
        if udir_of(cl) == target:
            special = "--headless" in cl.lower()
            out.append((pid, special))
    return out


def chrome_procs_exact(udir):
    target = os.path.normcase(os.path.normpath(udir))
    snap = k32.CreateToolhelp32Snapshot(2, 0)
    pids = []
    if snap and snap != ctypes.c_void_p(-1).value:
        try:
            te = PE32()
            te.dwSize = ctypes.sizeof(PE32)
            if k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(te)):
                while True:
                    if str(te.szExeFile).lower() == "chrome.exe":
                        pids.append(int(te.th32ProcessID))
                    if not k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(te)):
                        break
        finally:
            k32.CloseHandle(_handle_arg(snap))
    return [pid for pid in pids if udir_of(cmdline_of(pid)) == target]


def terminate_pids(pids):
    for pid in pids:
        try:
            h = k32.OpenProcess(0x0001 | 0x100000, False, int(pid))
            if h:
                k32.TerminateProcess(_handle_arg(h), 1)
                k32.CloseHandle(_handle_arg(h))
        except Exception:
            pass


def pid_alive(pid):
    h = k32.OpenProcess(0x100000, False, int(pid))
    if not h:
        return False
    try:
        return k32.WaitForSingleObject(_handle_arg(h), 0) != 0
    finally:
        k32.CloseHandle(_handle_arg(h))


def is_headless_in_cmd(cl):
    return "--headless" in (cl or "").lower()


def port_from_cmd(cmd):
    m = re.search(r'--remote-debugging-port=(\d+)', cmd or "", re.I)
    return int(m.group(1)) if m else 0


class ProfileMutex:
    def __init__(self, udir):
        import hashlib
        key = hashlib.sha256(os.path.normcase(os.path.normpath(udir)).encode("utf-8")).hexdigest()[:24]
        self.name = "Local\\rac-seed-mutex-" + key
        self.h = None

    def acquire(self, timeout_ms=20000):
        self.h = k32.CreateMutexW(None, False, self.name)
        if not self.h:
            return False
        r = k32.WaitForSingleObject(ctypes.c_void_p(self.h), int(timeout_ms))
        return r in (0, 0x80)

    def release(self):
        if self.h:
            try:
                k32.ReleaseMutex(ctypes.c_void_p(self.h))
                k32.CloseHandle(_handle_arg(self.h))
            except Exception:
                pass
            self.h = None


def find_chrome_exe():
    local = os.environ.get("LOCALAPPDATA", "")
    for c in [
        os.environ.get("RACCOON_CHROME_PATH") or "",
        os.path.join(local, "Google", "Chrome", "Application", "chrome.exe") if local else "",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]:
        if c and os.path.isfile(c):
            return c
    return ""


def visible_window_count_for_pids(pids):
    target = set(int(p) for p in pids)
    if not target:
        return 0
    user32 = ctypes.windll.user32
    cnt = [0]

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(hwnd, lp):
        if user32.IsWindowVisible(hwnd):
            pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if int(pid.value) in target and user32.GetWindowTextLengthW(hwnd) > 0:
                cnt[0] += 1
        return True

    try:
        user32.EnumWindows(cb, 0)
    except Exception:
        pass
    return cnt[0]


def bring_profile_windows_front(pids):
    target = set(int(p) for p in pids)
    if not target:
        return
    user32 = ctypes.windll.user32

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(hwnd, lp):
        if user32.IsWindowVisible(hwnd):
            pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if int(pid.value) in target and user32.GetWindowTextLengthW(hwnd) > 0:
                try:
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                    user32.SetForegroundWindow(hwnd)
                except Exception:
                    pass
        return True

    try:
        user32.EnumWindows(cb, 0)
    except Exception:
        pass


def jwt_exp_seconds(token):
    try:
        pl = str(token).split(".")[1]
        pl += "=" * (-len(pl) % 4)
        exp = int(json.loads(base64.urlsafe_b64decode(pl.encode("ascii"))).get("exp") or 0)
        return exp if exp > time.time() + 60 else 0
    except Exception:
        return 0


def set_login_cookies_cdp(ws, token, cookie_domain=".xiaohuanxiong.com"):
    rpc_id = [100]

    def rpc(method, params=None):
        rpc_id[0] += 1
        mid = rpc_id[0]
        ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + 5.0
        while time.time() < deadline:
            msg = json.loads(ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method} err: {str(msg['error'])[:120]}")
                return msg.get("result", {})
        raise RuntimeError(f"rpc timeout {method}")

    rpc("Network.enable")
    is_vendor = cookie_domain.endswith("xiaohuanxiong.com")
    exp = jwt_exp_seconds(token) or (int(time.time()) + 14 * 86400)
    # Frontend official module 37645/13089/86899 reads electron_xhx_token (n.K) for IAM cookie mode;
    # also seed xhx_token and electron_raccoon_token so both cookie paths and Bearer fallback see the same login.
    names = ["xhx_token", "electron_xhx_token", "electron_raccoon_token"] if is_vendor else ["xhx_token"]
    urls_check = ["https://www.xiaohuanxiong.com/", "https://xiaohuanxiong.com/"] if is_vendor else [f"http://{cookie_domain}/"]
    # Clean only our three token cookie names on the domain variants (never wipe unrelated cookies / preferences)
    domains_try = [".xiaohuanxiong.com", "www.xiaohuanxiong.com", "xiaohuanxiong.com"] if is_vendor else [cookie_domain]
    for name in names:
        for d in domains_try:
            try:
                rpc("Network.deleteCookies", {"name": name, "domain": d, "path": "/"})
            except Exception:
                pass
    ok_count = 0
    for name in names:
        r = rpc("Network.setCookie", {
            "name": name, "value": token, "domain": cookie_domain, "path": "/",
            "secure": is_vendor, "httpOnly": False, "sameSite": "Lax", "expires": exp,
        })
        if r.get("success") is True:
            ok_count += 1
    got = rpc("Network.getCookies", {"urls": urls_check}).get("cookies", [])
    matched = [c for c in got if c.get("name") in names and c.get("value") == token and not c.get("httpOnly")]
    return ok_count >= 1 and len(matched) >= 1


def navigate_page_cdp(ws, start_url, is_local_test):
    # Navigate target page to start_url and bring its tab to front
    ws.send(json.dumps({"id": 301, "method": "Page.enable"}))
    ws.send(json.dumps({"id": 302, "method": "Page.navigate", "params": {"url": start_url}}))
    deadline = time.time() + 6.0
    nav_ok = False
    while time.time() < deadline:
        try:
            m = json.loads(ws.recv())
            if m.get("id") == 302:
                nav_ok = "result" in m and "errorText" not in m.get("result", {})
                break
        except Exception:
            break
    try:
        ws.send(json.dumps({"id": 303, "method": "Page.bringToFront"}))
    except Exception:
        pass
    return nav_ok


def connect_browser_cdp(port, timeout_s=8.0, page_ws=False):
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            data = local_json_get(f"http://127.0.0.1:{port}/json/list", timeout=1.0)
            pages = [x for x in data if x.get("type") == "page"]
            if page_ws and pages:
                return local_ws_connect(pages[0]["webSocketDebuggerUrl"], timeout=5), pages[0].get("id")
            v = local_json_get(f"http://127.0.0.1:{port}/json/version", timeout=1.0)
            bws = v.get("webSocketDebuggerUrl")
            if bws:
                return local_ws_connect(bws, timeout=5), None
        except Exception as e:
            last_err = str(e)[:100]
        time.sleep(0.15)
    raise RuntimeError("CDP connect timeout: " + last_err)


def launch_visible_with_cdp(chrome_exe, udir, proxy_arg):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    args = [
        chrome_exe, f"--user-data-dir={udir}", "--no-first-run", "--no-default-browser-check",
        "--no-proxy-server" if proxy_arg in ("", "direct", "__DIRECT__") else f"--proxy-server={proxy_arg}",
        "--remote-debugging-address=127.0.0.1", f"--remote-debugging-port={port}",
        "about:blank",
    ]
    if proxy_arg not in ("", "direct", "__DIRECT__") and (proxy_arg.startswith("http") or proxy_arg.startswith("socks")):
        args.append("--proxy-bypass-list=127.0.0.1;localhost")
    flags = 0x00000008 | 0x00000200 | 0x01000000  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB
    common = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, env=CLEAN_CHROME_ENV)
    try:
        proc = subprocess.Popen(args, creationflags=flags, **common)
    except Exception:
        proc = subprocess.Popen(args, creationflags=0x8 | 0x200, **common)
    return proc, port


def main():
    t0 = time.time()
    udir = sys.argv[1]
    arg2 = sys.argv[2] if len(sys.argv) > 2 else "-"
    if arg2 in ("-", ""):
        token = sys.stdin.read().strip()
        start_url = sys.argv[3] if len(sys.argv) > 3 else "https://www.xiaohuanxiong.com/work?lang=zh"
    else:
        token = arg2
        start_url = sys.argv[3] if len(sys.argv) > 3 else "https://www.xiaohuanxiong.com/work?lang=zh"
    proxy_arg = sys.argv[4] if len(sys.argv) > 4 else ""

    if not token:
        print(json.dumps({"ok": False, "error": "empty token"}), flush=True)
        return 1
    chrome_exe = find_chrome_exe()
    if not chrome_exe:
        print(json.dumps({"ok": False, "error": "chrome.exe not found"}), flush=True)
        return 1
    os.makedirs(udir, exist_ok=True)

    cookie_domain = os.environ.get("RACCOON_SEED_COOKIE_DOMAIN_OVERRIDE") or ".xiaohuanxiong.com"
    if os.environ.get("RACCOON_CHECKIN_OPEN_URL_OVERRIDE"):
        start_url = os.environ["RACCOON_CHECKIN_OPEN_URL_OVERRIDE"]

    mtx = ProfileMutex(udir)
    if not mtx.acquire(20000):
        print(json.dumps({"ok": False, "error": "profile busy (another seed in progress)"}), flush=True)
        return 1

    ws = None
    try:
        # 1. Check existing root Chrome processes for this exact user-data-dir
        roots = chrome_roots_for_profile(udir)
        headless_roots = [pid for pid, special in roots if special]
        visible_roots = [pid for pid in roots if pid not in headless_roots]

        # Clean ONLY orphan headless instances of THIS profile (they hold the profile lock and swallow windows!)
        if headless_roots:
            terminate_pids(headless_roots)
            dl = time.time() + 4.0
            while time.time() < dl and any(pid_alive(p) for p in headless_roots):
                time.sleep(0.12)
            # also clean any remaining chrome procs for this udir IF no visible window remains
            still_vis = [p for p, _sp in chrome_roots_for_profile(udir) if not _sp]
            if not still_vis:
                rem = chrome_procs_exact(udir)
                if rem:
                    terminate_pids(rem)
                    dl2 = time.time() + 3.0
                    while time.time() < dl2 and chrome_procs_exact(udir):
                        time.sleep(0.1)

        # 2. Case A: visible Chrome already running on this profile
        visible_roots = [p for p, _sp in chrome_roots_for_profile(udir) if not _sp]
        if visible_roots:
            reused = True
            # Try CDP attach to running visible window to update cookies in memory WITHOUT closing any window
            cdp_ports = []
            for pid in visible_roots:
                pt = port_from_cmd(cmdline_of(pid))
                if pt and pt not in cdp_ports:
                    cdp_ports.append(pt)
            # also try saved .ck_cdp_port hint if running Chrome's cmdline port isn't reachable
            try:
                hint = open(os.path.join(udir, ".ck_cdp_port"), encoding="utf-8").read().strip()
                if hint.isdigit() and int(hint) not in cdp_ports:
                    cdp_ports.append(int(hint))
            except Exception:
                pass
            # also try DevToolsActivePort file
            dap = os.path.join(udir, "DevToolsActivePort")
            if os.path.exists(dap):
                try:
                    p_line = open(dap, encoding="utf-8").read().splitlines()[0].strip()
                    if p_line.isdigit() and int(p_line) not in cdp_ports:
                        cdp_ports.append(int(p_line))
                except Exception:
                    pass

            cookies_live_updated = False
            reused_tab_nav = False
            if cdp_ports:
                for pt in cdp_ports[:3]:
                    w = None
                    try:
                        pages_now = local_json_get(f"http://127.0.0.1:{pt}/json/list", timeout=2.0)
                        # Prefer an existing vendor/work page or our start_url tab (avoids accumulating duplicate tabs on repeated clicks)
                        target_pg = None
                        for pg in pages_now:
                            u_pg = str(pg.get("url") or "")
                            if pg.get("type") == "page" and ("xiaohuanxiong.com" in u_pg or (u_pg and u_pg != "about:blank")):
                                target_pg = pg
                                break
                        if target_pg and target_pg.get("webSocketDebuggerUrl"):
                            w = local_ws_connect(target_pg["webSocketDebuggerUrl"], timeout=5)
                        else:
                            w, _ = connect_browser_cdp(pt, timeout_s=2.0, page_ws=True)
                        cookies_live_updated = set_login_cookies_cdp(w, token, cookie_domain)
                        try:
                            navigate_page_cdp(w, start_url, start_url.startswith("http://127.0.0.1"))
                            reused_tab_nav = True
                        except Exception:
                            pass
                        w.close()
                        w = None
                        if cookies_live_updated or reused_tab_nav:
                            break
                    except Exception:
                        try:
                            if w: w.close()
                        except Exception:
                            pass
            if not reused_tab_nav:
                # Fallback: open start_url in a tab via chrome CLI forward to the RUNNING browser process (never spawns a second Chrome)
                launch_args = [chrome_exe, f"--user-data-dir={udir}"]
                if proxy_arg in ("", "direct", "__DIRECT__"):
                    launch_args.append("--no-proxy-server")
                launch_args.append(start_url)
                try:
                    subprocess.Popen(launch_args, creationflags=0x8 | 0x200 | 0x1000000, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, env=CLEAN_CHROME_ENV)
                except Exception:
                    pass
            time.sleep(1.2)
            cur_vis_roots = [p for p, _sp in chrome_roots_for_profile(udir) if not _sp]
            bring_profile_windows_front(cur_vis_roots)
            # Verify at least one root is still alive (window opened / reused)
            ok_open = bool(chrome_roots_for_profile(udir))
            print(json.dumps({
                "ok": ok_open, "pid": cur_vis_roots[0] if cur_vis_roots else (visible_roots[0]),
                "seeded": cookies_live_updated, "cookies_live_updated": cookies_live_updated,
                "reused_running": True, "mode": "reuse_live_window",
                "persisted": cookies_live_updated, "elapsed": round(time.time() - t0, 2),
                "dir": udir, "url": start_url,
            }, ensure_ascii=False), flush=True)
            return 0 if ok_open else 1

        # 3. Case B: no visible window running -> launch ONE visible Chrome with loopback-only CDP, seed cookies in memory, navigate, close CDP only
        proc, dbg_port = launch_visible_with_cdp(chrome_exe, udir, proxy_arg)
        # Connect to browser-level CDP to create a clean page target (or use first page target)
        data_pages = []
        deadline = time.time() + 10.0
        last_err = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"launched Chrome exited early rc={proc.returncode}")
            try:
                data_pages = [x for x in local_json_get(f"http://127.0.0.1:{dbg_port}/json/list", timeout=1.0) if x.get("type") == "page"]
                if data_pages:
                    break
            except Exception as e:
                last_err = str(e)[:100]
            time.sleep(0.12)
        if not data_pages:
            raise RuntimeError("new Chrome CDP pages not ready: " + last_err)

        ws = local_ws_connect(data_pages[0]["webSocketDebuggerUrl"], timeout=6)
        cookies_ok = set_login_cookies_cdp(ws, token, cookie_domain)
        if not cookies_ok:
            raise RuntimeError("CDP setCookie did not verify token in browser cookie store")
        nav_ok = navigate_page_cdp(ws, start_url, start_url.startswith("http://127.0.0.1"))
        try:
            ws.close()
        except Exception:
            pass
        ws = None

        # Give navigation 1.5s to commit so window shows the target URL, then verify process + visible window exist
        time.sleep(1.5)
        cur_vis = [p for p, _sp in chrome_roots_for_profile(udir) if not _sp]
        root_pid = cur_vis[0] if cur_vis else proc.pid
        bring_profile_windows_front(cur_vis)

        # Save port hint for next run's live in-memory cookie refresh
        try:
            with open(os.path.join(udir, ".ck_cdp_port"), "w", encoding="utf-8") as f:
                f.write(str(dbg_port))
        except Exception:
            pass

        still_alive = pid_alive(root_pid) or bool(chrome_roots_for_profile(udir))
        print(json.dumps({
            "ok": bool(still_alive), "pid": root_pid, "seeded": True,
            "cookies_live_updated": True, "persisted": True,
            "reused_running": False, "mode": "visible_cdp_direct",
            "nav_ok": nav_ok, "elapsed": round(time.time() - t0, 2),
            "dir": udir, "url": start_url,
        }, ensure_ascii=False), flush=True)
        return 0 if still_alive else 1
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)[:260], "elapsed": round(time.time() - t0, 2)}), flush=True)
        return 1
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        mtx.release()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        import traceback
        print(json.dumps({"ok": False, "error": str(e)[:300], "trace": traceback.format_exc()[-300:]}), flush=True)
        sys.exit(1)
