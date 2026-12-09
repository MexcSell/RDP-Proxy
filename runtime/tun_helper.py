"""Elevated helper for All programs mode (Windows). Started by tun.py with administrator rights.

Usage: python.exe -I tun_helper.py <port> <nonce>

It connects back to the program on 127.0.0.1:<port>, proves it was started by it with
<nonce>, receives the sing-box configuration, and runs sing-box until the program says
"stop" or the connection closes (the program exited or crashed). It reads no files of
the user's profile: the elevated account may differ from the user's.

Nothing here deletes a network adapter, and sing-box is never allowed to close its own:
Wintun's close removes the adapter and sweeps away other programs' hidden or disabled
Wintun adapters (see adapters.py). sing-box is ended instead; Windows then takes the
adapter's routes away and keeps the adapter as a hidden device, which the next start reuses.
"""
import collections
import ctypes as ct
import json
import socket
import subprocess
import sys
import threading
import time
from ctypes import wintypes as wt
from pathlib import Path

from adapters import refusal, report, risky, snapshot
from tun import SING_BOX, SING_BOX_SHA256, file_sha256

STARTUP_GRACE = 4.0   # seconds sing-box must stay up before Start reports success
SETTLE = 1.0          # seconds for Windows to update its device list after sing-box ends


def kill_on_close_job(process):
    """A job object that ends sing-box if this helper dies for any reason."""
    kernel = ct.WinDLL("kernel32", use_last_error=True)

    class Limits(ct.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ct.c_int64), ("PerJobUserTimeLimit", ct.c_int64),
                    ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ct.c_size_t),
                    ("MaximumWorkingSetSize", ct.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                    ("Affinity", ct.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]

    class IoCounters(ct.Structure):
        _fields_ = [(name, ct.c_uint64) for name in ("ReadOps", "WriteOps", "OtherOps",
                                                       "ReadBytes", "WriteBytes", "OtherBytes")]

    class ExtendedLimits(ct.Structure):
        _fields_ = [("Basic", Limits), ("Io", IoCounters), ("ProcessMemoryLimit", ct.c_size_t),
                    ("JobMemoryLimit", ct.c_size_t), ("PeakProcessMemoryUsed", ct.c_size_t),
                    ("PeakJobMemoryUsed", ct.c_size_t)]

    kernel.CreateJobObjectW.restype = wt.HANDLE
    kernel.CreateJobObjectW.argtypes = [ct.c_void_p, wt.LPCWSTR]
    kernel.SetInformationJobObject.argtypes = [wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD]
    kernel.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    limits = ExtendedLimits()
    limits.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not job or not kernel.SetInformationJobObject(job, 9, ct.byref(limits), ct.sizeof(limits)):
        raise ct.WinError(ct.get_last_error())
    if not kernel.AssignProcessToJobObject(job, wt.HANDLE(int(process._handle))):
        raise ct.WinError(ct.get_last_error())
    return job  # Kept open for the helper's lifetime; Windows closes it when the helper exits.


def ensure_hidden_console():
    """sing-box, a console program, shares this hidden console instead of opening a window."""
    kernel, user = ct.WinDLL("kernel32"), ct.WinDLL("user32")
    kernel.GetConsoleWindow.restype = wt.HWND
    if not kernel.GetConsoleWindow():
        kernel.AllocConsole()
    window = kernel.GetConsoleWindow()
    if window:
        user.ShowWindow(window, 0)  # SW_HIDE


def flush_dns_cache():
    try:
        ct.WinDLL("dnsapi").DnsFlushResolverCache()
    except (OSError, AttributeError):
        pass


def main():
    port, nonce = int(sys.argv[1]), sys.argv[2]
    ensure_hidden_console()
    conn = socket.create_connection(("127.0.0.1", port), timeout=30)
    stream = conn.makefile("rwb")

    def tell(message):
        stream.write(json.dumps(message).encode() + b"\n")
        stream.flush()

    tell({"hello": nonce})
    request = json.loads(stream.readline() or b"{}")
    config = request.get("config")
    if not isinstance(config, dict):
        return
    # Wintun removes other programs' disabled Wintun adapters when sing-box creates its
    # own, so sing-box is not started while one exists. If Windows can't list the
    # adapters, All programs mode starts as before, unchecked.
    before = snapshot()
    blocking = risky(before)
    if blocking:
        tell({"error": refusal(blocking)})
        return
    try:
        if file_sha256(SING_BOX) != SING_BOX_SHA256:
            raise ValueError("sing-box.exe is not the expected file.")
        process = subprocess.Popen(
            [str(SING_BOX), "run", "-c", "stdin", "-D", str(SING_BOX.parent), "--disable-color"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=str(SING_BOX.parent), creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    except (OSError, ValueError) as exc:
        tell({"error": f"sing-box could not be started: {exc}"})
        return
    job = kill_on_close_job(process)
    log = collections.deque(maxlen=40)  # Kept in memory only: it names destinations.

    def read_log():
        for line in process.stdout:
            log.append(line.decode("utf-8", "replace").rstrip())

    threading.Thread(target=read_log, daemon=True).start()
    process.stdin.write(json.dumps(config).encode())
    process.stdin.close()
    deadline = time.monotonic() + STARTUP_GRACE
    while time.monotonic() < deadline and process.poll() is None:
        time.sleep(0.1)
    if process.poll() is not None:
        time.sleep(0.2)
        tell({"error": "sing-box stopped while starting.", "log": list(log)})
        return
    started = snapshot()
    notice = (report(before, started, "since All programs mode started") if before is not None
              else "Windows could not list its network adapters, so this start was not checked for removed adapters.")
    tell({"ok": True, "notice": notice})

    # Run until the program asks to stop, the connection closes, or sing-box exits.
    conn.settimeout(0.5)
    reason = None
    while reason is None:
        if process.poll() is not None:
            reason = "exited"
            break
        try:
            data = conn.recv(4096)
            if not data or b"stop" in data:
                reason = "stop"
        except socket.timeout:
            continue
        except OSError:
            reason = "stop"
    if reason == "exited":
        time.sleep(SETTLE)
        try:
            tell({"error": f"sing-box exited (code {process.returncode}).", "log": list(log),
                  "notice": report(started, snapshot(), "while All programs mode ran")})
        except OSError:
            pass
        return
    # Ended, not asked to stop: asked, sing-box would close the adapter through Wintun,
    # which deletes it and sweeps other programs' adapters.
    try:
        process.kill()
        process.wait(10)
    except (OSError, subprocess.TimeoutExpired):
        pass
    flush_dns_cache()  # sing-box would have done this on a normal close
    time.sleep(SETTLE)
    try:
        tell({"stopped": True,
              "notice": report(started, snapshot(), "while All programs mode ran")})
    except OSError:
        pass
    del job


if __name__ == "__main__":
    main()
