"""Elevated helper for All programs mode (Windows). Started by tun.py with administrator rights.

Usage: python.exe -I tun_helper.py <port> <nonce>

It connects back to the program on 127.0.0.1:<port>, proves it was started by it with
<nonce>, receives the sing-box configuration, and runs sing-box until the program says
"stop" or the connection closes (the program exited or crashed). It reads no files of
the user's profile: the elevated account may differ from the user's.
"""
import collections
import ctypes as ct
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from ctypes import wintypes as wt
from pathlib import Path

from tun import SING_BOX, SING_BOX_SHA256, file_sha256

STARTUP_GRACE = 4.0   # seconds sing-box must stay up before Start reports success
STOP_GRACE = 10.0     # seconds to clean up after Ctrl+Break before it is killed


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
    """sing-box shares this console so that Ctrl+Break can stop it cleanly."""
    kernel, user = ct.WinDLL("kernel32"), ct.WinDLL("user32")
    kernel.GetConsoleWindow.restype = wt.HWND
    if not kernel.GetConsoleWindow():
        kernel.AllocConsole()
    window = kernel.GetConsoleWindow()
    if window:
        user.ShowWindow(window, 0)  # SW_HIDE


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
    tell({"ok": True})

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
        time.sleep(0.2)
        try:
            tell({"error": f"sing-box exited (code {process.returncode}).", "log": list(log)})
        except OSError:
            pass
        return
    # Ctrl+Break lets sing-box remove its routes and adapter; kill it only if it hangs.
    try:
        os.kill(process.pid, signal.CTRL_BREAK_EVENT)
        process.wait(STOP_GRACE)
    except (OSError, subprocess.TimeoutExpired):
        process.kill()
        process.wait(5)
    try:
        tell({"stopped": True})
    except OSError:
        pass
    del job


if __name__ == "__main__":
    main()
