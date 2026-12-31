#!/usr/bin/env python3
# raccoon v9.1 pure native Chrome keeper (runs under pythonw.exe, outside magpie-bun).
# - Owns ONLY the Chrome instance it starts, via a Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
# - Chrome starts CREATE_SUSPENDED -> assigned to Job -> main thread resumed: every child renderer/gpu/utility
#   process inherits the Job. Terminating the Job can NEVER touch another Chrome (e.g. a newer login window).
# - On --close-file appearing: WM_CLOSE to this Job's windows (graceful exit -> cookies/session saved), then
#   TerminateJobObject after a grace period. Exits cleanly when Chrome closes itself or timeout is reached.
# - Zero PowerShell / taskkill subprocesses (pure ctypes).
import argparse, ctypes, ctypes.wintypes as W, os, re, signal, struct, sys, time

u32 = ctypes.windll.user32
k32 = ctypes.windll.kernel32

CreateProcessW = k32.CreateProcessW
CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, W.BOOL, W.DWORD, ctypes.c_void_p, W.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
CreateProcessW.restype = W.BOOL

CreateJobObjectW = k32.CreateJobObjectW
CreateJobObjectW.argtypes = [ctypes.c_void_p, W.LPCWSTR]
CreateJobObjectW.restype = ctypes.c_void_p

SetInformationJobObject = k32.SetInformationJobObject
SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, W.DWORD]
SetInformationJobObject.restype = W.BOOL

AssignProcessToJobObject = k32.AssignProcessToJobObject
AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
AssignProcessToJobObject.restype = W.BOOL

TerminateJobObject = k32.TerminateJobObject
TerminateJobObject.argtypes = [ctypes.c_void_p, W.UINT]
TerminateJobObject.restype = W.BOOL

QueryInformationJobObject = k32.QueryInformationJobObject
QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD)]
QueryInformationJobObject.restype = W.BOOL

ResumeThread = k32.ResumeThread
ResumeThread.argtypes = [ctypes.c_void_p]
ResumeThread.restype = W.DWORD

CloseHandle = k32.CloseHandle
CloseHandle.argtypes = [ctypes.c_void_p]

WaitForSingleObject = k32.WaitForSingleObject
WaitForSingleObject.argtypes = [ctypes.c_void_p, W.DWORD]
WaitForSingleObject.restype = W.DWORD

JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JobObjectBasicProcessIdList = 3
CREATE_SUSPENDED = 0x00000004
DETACHED_PROCESS = 0x00000008
CREATE_UNICODE_ENVIRONMENT = 0x00000400


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [("ReadOperationCount", ctypes.c_ulonglong), ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong), ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong), ("OtherTransferCount", ctypes.c_ulonglong)]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", W.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", W.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", W.DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
                ("dwX", W.DWORD), ("dwY", W.DWORD), ("dwXSize", W.DWORD), ("dwYSize", W.DWORD),
                ("dwXCountChars", W.DWORD), ("dwYCountChars", W.DWORD), ("dwFillAttribute", W.DWORD),
                ("dwFlags", W.DWORD), ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", ctypes.c_void_p),
                ("hStdOutput", ctypes.c_void_p), ("hStdError", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", ctypes.c_void_p), ("hThread", ctypes.c_void_p),
                ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]


def _read_mem(h, addr, n):
    buf = (ctypes.c_ubyte * n)()
    got = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        return b""
    return bytes(buf[:got.value])


class _PBI(ctypes.Structure):
    _fields_ = [("ExitStatus", ctypes.c_long), ("PebBaseAddress", ctypes.c_void_p), ("AffinityMask", ctypes.c_size_t),
                ("BasePriority", ctypes.c_long), ("UniqueProcessId", ctypes.c_void_p), ("InheritedFromUniqueProcessId", ctypes.c_void_p)]


class _PE32(ctypes.Structure):
    _fields_ = [("dwSize", W.DWORD), ("cntUsage", W.DWORD), ("th32ProcessID", W.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", W.DWORD), ("cntThreads", W.DWORD),
                ("th32ParentProcessID", W.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", W.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


def _cmdline_of(pid):
    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not h:
        return ""
    try:
        pbi, rl = _PBI(), ctypes.c_ulong()
        if ctypes.windll.ntdll.NtQueryInformationProcess(ctypes.c_void_p(h), 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(rl)) != 0 or not pbi.PebBaseAddress:
            return ""
        peb = _read_mem(h, int(pbi.PebBaseAddress), 0x28)
        if len(peb) < 0x28:
            return ""
        pp = int.from_bytes(peb[0x20:0x28], "little")
        us = _read_mem(h, pp + 0x70, 16)
        if len(us) < 16:
            return ""
        ln = int.from_bytes(us[0:2], "little")
        bp = int.from_bytes(us[8:16], "little")
        if not bp or ln == 0 or ln > 8192:
            return ""
        return _read_mem(h, bp, ln).decode("utf-16-le", errors="replace")
    finally:
        k32.CloseHandle(h)


def _udir_of(cmd):
    m = re.search(r'--user-data-dir=("([^"]+)"|(\S+))', cmd or "", re.I)
    if not m:
        return ""
    return os.path.normpath(m.group(2) if m.group(2) is not None else m.group(3)).lower()


def _existing_pids_for_dir(target_dir):
    t = os.path.normpath(target_dir).lower()
    snap = k32.CreateToolhelp32Snapshot(2, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    pids = []
    try:
        te = _PE32()
        te.dwSize = ctypes.sizeof(_PE32)
        if k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(te)):
            while True:
                if str(te.szExeFile).lower() == "chrome.exe":
                    pids.append(int(te.th32ProcessID))
                if not k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(te)):
                    break
    finally:
        k32.CloseHandle(ctypes.c_void_p(snap))
    out = []
    for pid in pids:
        cmd = _cmdline_of(pid)
        if cmd and _udir_of(cmd) == t:
            out.append(pid)
    return out


def cleanup_existing_sync(target_dir, logf):
    """Run BEFORE creating our new Chrome. Kills any leftover Chrome bound to this exact profile dir
    and waits until all of them have exited so Chrome's singleton lock is free."""
    old = _existing_pids_for_dir(target_dir)
    if not old:
        return
    log_line(logf, f"pre-launch cleanup of {len(old)} leftover Chrome procs for this profile")
    for pid in old:
        h = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
        if h:
            k32.TerminateProcess(h, 0)
            k32.CloseHandle(h)
    dl = time.time() + 6.0
    while time.time() < dl and _existing_pids_for_dir(target_dir):
        time.sleep(0.15)
    time.sleep(0.4)  # allow profile lock file release


def log_line(path, msg):
    if not path:
        return
    try:
        t = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".%03dZ" % int((time.time() % 1) * 1000)
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{t} [keeper] {msg}\n")
    except Exception:
        pass


def job_pids(job):
    need = W.DWORD(0)
    # buffer for 512 pids + count header (ULONG NumberOfAssignedProcesses, ULONG NumberOfProcessIdsInList, then ULONG_PTR list)
    for size in (8 + 512 * 8, 8 + 4096 * 8):
        buf = ctypes.create_string_buffer(size)
        if QueryInformationJobObject(job, JobObjectBasicProcessIdList, buf, size, ctypes.byref(need)):
            count = struct.unpack_from("<I", buf, 4)[0]
            out = []
            off = 8
            for _ in range(count):
                if off + 8 > size:
                    break
                pid = struct.unpack_from("<Q", buf, off)[0]
                if pid:
                    out.append(int(pid))
                off += 8
            return out
    return []


def wm_close_job_windows(job):
    pids = set(job_pids(job))
    if not pids:
        return 0
    n = 0
    @ctypes.WINFUNCTYPE(ctypes.c_bool, W.HWND, W.LPARAM)
    def cb(hwnd, lp):
        nonlocal n
        wp = W.DWORD()
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(wp))
        if wp.value in pids and u32.IsWindowVisible(hwnd):
            u32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            n += 1
        return True
    u32.EnumWindows(cb, 0)
    return n


def build_env_block():
    # Keep inherited environment, ensure profile vars are consistent with real USERPROFILE so Chrome's
    # SHGetFolderPath / updater path resolution never fails.
    up = os.environ.get("USERPROFILE") or ""
    env = dict(os.environ)
    if up and os.path.isdir(up):
        drive, tail = os.path.splitdrive(up)
        if drive:
            env["HOMEDRIVE"] = drive
            env["HOMEPATH"] = tail
        env["APPDATA"] = env.get("APPDATA") or (up + r"\AppData\Roaming")
        env["LOCALAPPDATA"] = env.get("LOCALAPPDATA") or (up + r"\AppData\Local")
    # Ensure TEMP/TMP point to an existing directory
    tmp = env.get("TEMP") or ""
    if not tmp or not os.path.isdir(tmp):
        t2 = (up + r"\AppData\Local\Temp") if up else r"C:\Windows\Temp"
        env["TEMP"] = t2
        env["TMP"] = t2
    items = [f"{k}={v}" for k, v in env.items() if k and "=" not in k]
    # Windows wants sorted (case-insensitive) environment strings
    items.sort(key=lambda s: s.upper())
    return ("\x00".join(items) + "\x00\x00").encode("utf-16-le")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--close-file", required=True)
    ap.add_argument("--url-file", required=True)
    ap.add_argument("--chrome", required=True)
    ap.add_argument("--log", default="")
    ap.add_argument("--proxy", default="")
    ap.add_argument("--timeout-min", type=int, default=15)
    args = ap.parse_args()

    target_dir = os.path.normpath(args.dir)
    os.makedirs(target_dir, exist_ok=True)
    cleanup_existing_sync(target_dir, args.log)
    with open(args.url_file, "r", encoding="utf-8") as f:
        start_url = f.read().strip()

    job = CreateJobObjectW(None, None)
    if not job:
        log_line(args.log, "CreateJobObjectW FAILED err=" + str(ctypes.get_last_error()))
        return 2
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not SetInformationJobObject(job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)):
        log_line(args.log, "SetInformationJobObject FAILED err=" + str(ctypes.get_last_error()))

    args_list = [
        args.chrome,
        "--user-data-dir=" + target_dir,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-session-crashed-bubble",
        "--hide-crash-restore-bubble",
        "--lang=zh-CN",
        "--window-position=60,30",
        "--window-size=1280,900",
    ]
    if args.proxy:
        args_list.append("--proxy-server=" + args.proxy)
        args_list.append("--proxy-bypass-list=127.0.0.1;localhost")
    else:
        args_list.append("--no-proxy-server")
    args_list.append(start_url)

    cmdline = subprocess_quote_list(args_list)
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    env_block = build_env_block()
    env_buf = (ctypes.c_wchar * (len(env_block) // 2)).from_buffer_copy(env_block)

    flags = CREATE_SUSPENDED | DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT
    ok = CreateProcessW(None, ctypes.c_wchar_p(cmdline), None, None, False, flags, env_buf, target_dir, ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        log_line(args.log, "CreateProcessW FAILED err=" + str(ctypes.get_last_error()))
        CloseHandle(job)
        return 3

    assigned = AssignProcessToJobObject(job, pi.hProcess)
    log_line(args.log, f"launched chrome pid={pi.dwProcessId} assignedJob={bool(assigned)} dir={os.path.basename(target_dir)}")
    ResumeThread(pi.hThread)
    CloseHandle(pi.hThread)

    deadline = time.time() + max(1, args.timeout_min) * 60
    empty_since = None
    close_at = None
    close_file = args.close_file
    gone_file = close_file + ".gone"
    closed_by_flag = False
    try:
        if os.path.exists(gone_file):
            os.remove(gone_file)
    except Exception:
        pass

    try:
        while time.time() < deadline:
            now = time.time()
            if close_at is None and os.path.exists(close_file):
                try:
                    os.remove(close_file)
                except Exception:
                    pass
                close_at = now + 1.0  # let the success page paint for 1s before closing
                log_line(args.log, "close-file received -> WM_CLOSE scheduled")
            if close_at is not None and now >= close_at:
                closed_n = wm_close_job_windows(job)
                log_line(args.log, f"WM_CLOSE sent to {closed_n} windows")
                # grace period for clean shutdown (cookie flush)
                gdeadline = time.time() + 2.5
                while time.time() < gdeadline:
                    if not job_pids(job):
                        break
                    time.sleep(0.15)
                remaining = job_pids(job)
                if remaining:
                    TerminateJobObject(job, 0)
                    log_line(args.log, f"TerminateJobObject forced {len(remaining)} remaining processes")
                else:
                    log_line(args.log, "chrome exited cleanly via WM_CLOSE")
                closed_by_flag = True
                break

            pids = job_pids(job)
            if not pids:
                if empty_since is None:
                    empty_since = now
                elif now - empty_since > 2.5:
                    if not job_pids(job):
                        log_line(args.log, "chrome processes all gone -> keeper exiting")
                        break
            else:
                empty_since = None

            # responsiveness: poll close-file quickly (0.25s) normally
            time.sleep(0.25)

        # final cleanup of our own Job only
        if job_pids(job):
            wm_close_job_windows(job)
            time.sleep(0.8)
            if job_pids(job):
                TerminateJobObject(job, 0)
    finally:
        CloseHandle(pi.hProcess)
        CloseHandle(job)
        if not closed_by_flag:
            try:
                with open(gone_file, "w") as f:
                    f.write("gone")
            except Exception:
                pass
    return 0


def subprocess_quote_list(args_list):
    out = []
    for a in args_list:
        s = str(a)
        if not s or any(ch in s for ch in ' \t"'):
            # escape embedded quotes and trailing backslashes per MS CRT rules
            res = '"'
            bs = 0
            for ch in s:
                if ch == "\\":
                    bs += 1
                elif ch == '"':
                    res += "\\" * (bs * 2 + 1) + '"'
                    bs = 0
                else:
                    res += "\\" * bs + ch
                    bs = 0
            res += "\\" * (bs * 2) + '"'
            out.append(res)
        else:
            out.append(s)
    return " ".join(out)


if __name__ == "__main__":
    sys.exit(main() or 0)
