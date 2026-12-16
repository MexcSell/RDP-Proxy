"""Accept a loopback connection only from a program run by this computer's current user.

Windows: the TCP table names the process that owns the client end of the
connection, and that process's token names its user. Linux (development and
tests): /proc/net/tcp names the user directly. Anything that cannot be
identified is refused.
"""
import os
import asyncio
import contextlib
import json
from pathlib import Path
import subprocess
import socket
import struct

# LocalSystem can already do anything on the PC, so refusing it adds nothing.
SYSTEM_SID = "S-1-5-18"
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER = 1
TCP_TABLE_OWNER_PID_CONNECTIONS = 4
ERROR_INSUFFICIENT_BUFFER = 122

_win = None
_own_sid = None
HELPER = Path(__file__).resolve().parent / "native" / "programs.exe"


class OwnerChecks:
    """Read one fresh Windows TCP table for peers already waiting for an identity check."""
    def __init__(self):
        self.pending = []
        self.task = None

    async def check(self, writer):
        future = asyncio.get_running_loop().create_future()
        self.pending.append((writer, future))
        if self.task is None:
            self.task = asyncio.create_task(self.run())
        return await future

    async def run(self):
        batch = []
        try:
            while self.pending:
                batch, self.pending = self.pending, []
                try:
                    table = await asyncio.to_thread(read_tcp_table)
                except OSError:
                    table = None
                for writer, future in batch:
                    if not future.done():
                        future.set_result(table is not None and same_user(writer, table))
        finally:
            self.task = None
            for _, future in batch + self.pending:
                if not future.done():
                    future.set_result(False)
            self.pending.clear()


async def check_user(writer):
    if os.name != "nt":
        return same_user(writer)
    loop = asyncio.get_running_loop()
    if not hasattr(loop, "_paired_owners"):
        loop._paired_owners = OwnerChecks()
    return await loop._paired_owners.check(writer)


def same_user(writer, table=None):
    """True when the program on the other end of this loopback connection runs as us."""
    try:
        peer = writer.get_extra_info("peername")
        local = writer.get_extra_info("sockname")
        if not peer or not local:
            return False
        peer, local = tuple(peer[:2]), tuple(local[:2])
        if os.name == "nt":
            return _windows(peer, local, table)
        if os.path.exists("/proc/net/tcp"):
            return _linux(peer, local)
        return True  # Other development platforms: the loopback binding is the only limit.
    except (OSError, ValueError, struct.error):
        return False


def _api():
    global _win
    if _win is None:
        import ctypes as ct
        from ctypes import wintypes as wt
        iphlp = ct.WinDLL("iphlpapi")
        kernel = ct.WinDLL("kernel32", use_last_error=True)
        advapi = ct.WinDLL("advapi32", use_last_error=True)
        iphlp.GetExtendedTcpTable.argtypes = [ct.c_void_p, ct.POINTER(wt.DWORD), wt.BOOL,
                                              wt.ULONG, ct.c_int, wt.ULONG]
        iphlp.GetExtendedTcpTable.restype = wt.DWORD
        kernel.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        kernel.OpenProcess.restype = wt.HANDLE
        kernel.CloseHandle.argtypes = [wt.HANDLE]
        kernel.CloseHandle.restype = wt.BOOL
        kernel.GetCurrentProcess.argtypes = []
        kernel.GetCurrentProcess.restype = wt.HANDLE
        kernel.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ct.POINTER(wt.DWORD)]
        kernel.K32EnumProcesses.argtypes = [ct.POINTER(wt.DWORD), wt.DWORD, ct.POINTER(wt.DWORD)]
        kernel.LocalFree.argtypes = [ct.c_void_p]
        kernel.LocalFree.restype = ct.c_void_p
        advapi.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ct.POINTER(wt.HANDLE)]
        advapi.OpenProcessToken.restype = wt.BOOL
        advapi.GetTokenInformation.argtypes = [wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD,
                                               ct.POINTER(wt.DWORD)]
        advapi.GetTokenInformation.restype = wt.BOOL
        advapi.ConvertSidToStringSidW.argtypes = [ct.c_void_p, ct.POINTER(ct.c_void_p)]
        advapi.ConvertSidToStringSidW.restype = wt.BOOL
        _win = (ct, wt, iphlp, kernel, advapi)
    return _win


def _owning_pid(peer, local):
    """PID of the process whose socket is peer -> local (the client end of our connection)."""
    return table_owner(read_tcp_table(), peer, local)


def read_tcp_table():
    ct, wt, iphlp, _, _ = _api()
    need = 16384
    for _ in range(4):
        buf = ct.create_string_buffer(need)
        size = wt.DWORD(need)
        err = iphlp.GetExtendedTcpTable(buf, ct.byref(size), False, 2, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        if err == 0:
            break
        if err != ERROR_INSUFFICIENT_BUFFER:
            raise OSError(err, "GetExtendedTcpTable failed")
        need = size.value + 4096
    else:
        raise OSError("The TCP table kept growing.")
    return buf.raw


def table_owner(table, peer, local):
    # Search in native code, checking both endpoints in the same complete row.
    # Port DWORDs have two unused high bytes. Never reuse a PID across requests.
    if len(table) < 4:
        return None
    count = struct.unpack_from("<I", table)[0]
    end = 4 + 24 * count
    if end > len(table):
        return None
    client = socket.inet_aton(peer[0]) + struct.pack("!H", peer[1])
    server = socket.inet_aton(local[0]) + struct.pack("!H", local[1])
    pos = table.find(client, 8, end)
    while pos >= 0:
        if (pos - 8) % 24 == 0 and table.startswith(server, pos + 8):
            return struct.unpack_from("<I", table, pos + 16)[0]
        pos = table.find(client, pos + 1, end)
    return None


def _process_sid(handle):
    ct, wt, _, kernel, advapi = _api()
    token = wt.HANDLE()
    if not advapi.OpenProcessToken(handle, TOKEN_QUERY, ct.byref(token)):
        raise ct.WinError(ct.get_last_error())
    try:
        size = wt.DWORD(0)
        advapi.GetTokenInformation(token, TOKEN_USER, None, 0, ct.byref(size))
        if not size.value:
            raise ct.WinError(ct.get_last_error())
        buf = ct.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, TOKEN_USER, buf, size, ct.byref(size)):
            raise ct.WinError(ct.get_last_error())
        sid = ct.c_void_p.from_buffer(buf).value  # TOKEN_USER starts with the SID pointer.
        text = ct.c_void_p()
        if not advapi.ConvertSidToStringSidW(sid, ct.byref(text)):
            raise ct.WinError(ct.get_last_error())
        try:
            return ct.wstring_at(text.value)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)


# Adapted from common/process/searcher_windows.go in the upstream source.
# Keep the existing four-tuple TCP lookup and restrict the picker to our user.
def process_path(pid):
    global _own_sid
    ct, wt, _, kernel, _ = _api()
    if _own_sid is None:
        _own_sid = _process_sid(kernel.GetCurrentProcess())
    handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        if _process_sid(handle) != _own_sid:
            return None
        size = wt.DWORD(32768)
        path = ct.create_unicode_buffer(size.value)
        if kernel.QueryFullProcessImageNameW(handle, 0, path, ct.byref(size)):
            return path.value
    except OSError:
        return None
    finally:
        kernel.CloseHandle(handle)


def running_programs():
    helper = HELPER
    if os.name == "nt" and helper.is_file():
        try:
            data = subprocess.run([str(helper)], stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=4, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
            programs = json.loads(data.stdout)
            if isinstance(programs, list) and all(isinstance(p, str) for p in programs):
                return sorted((p for p in programs if os.path.normcase(p) != os.path.normcase(str(helper))),
                              key=lambda p: (os.path.basename(p).lower(), p.lower()))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    ct, wt, _, kernel, _ = _api()
    ids = (wt.DWORD * 32768)()
    used = wt.DWORD()
    if not kernel.K32EnumProcesses(ids, ct.sizeof(ids), ct.byref(used)):
        raise ct.WinError(ct.get_last_error())
    paths = {}
    for pid in ids[:used.value // ct.sizeof(wt.DWORD)]:
        path = process_path(pid)
        if path and path.lower().endswith(".exe"):
            paths[path.lower()] = path
    return sorted(paths.values(), key=lambda p: (os.path.basename(p).lower(), p.lower()))


def client_pid(writer):
    if os.name != "nt":
        return None
    try:
        return _owning_pid(writer.get_extra_info("peername"), writer.get_extra_info("sockname"))
    except (OSError, ValueError, struct.error):
        return None


class ProgramMatcher:
    """Serialize lookups on private pipes, with one native child per active filter."""
    def __init__(self, paths):
        self.paths = list(paths)
        self.lock = asyncio.Lock()
        self.child = None

    async def match(self, pid):
        async with self.lock:
            try:
                async with asyncio.timeout(3):
                    if self.child is None:
                        self.child = await asyncio.create_subprocess_exec(
                            str(HELPER), "--filter", stdin=asyncio.subprocess.PIPE,
                            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW)
                        self.child.stdin.write(json.dumps(self.paths).encode() + b"\n")
                    self.child.stdin.write(str(pid).encode("ascii") + b"\n")
                    await self.child.stdin.drain()
                    reply = await self.child.stdout.readline()
                    if reply not in (b"true\n", b"false\n", b"null\n"):
                        raise ValueError("Unexpected process lookup response")
                    return json.loads(reply)
            except (OSError, ValueError, asyncio.CancelledError) as error:
                # Discard the entire pipe on cancellation so a subsequent
                # connection can never consume the previous decision.
                await self.close()
                if isinstance(error, asyncio.CancelledError):
                    raise
                return None

    async def close(self):
        child, self.child = self.child, None
        if child:
            child.stdin.close()
            try:
                await asyncio.wait_for(child.wait(), 1)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    child.kill()
                await child.wait()


def _windows(peer, local, table=None):
    global _own_sid
    _, _, _, kernel, _ = _api()
    pid = _owning_pid(peer, local) if table is None else table_owner(table, peer, local)
    if not pid:
        return False
    if pid == os.getpid():
        return True
    if _own_sid is None:
        _own_sid = _process_sid(kernel.GetCurrentProcess())
    handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    try:
        sid = _process_sid(handle)
    finally:
        kernel.CloseHandle(handle)
    return sid in (_own_sid, SYSTEM_SID)


def _linux(peer, local):
    def key(addr):
        return "%08X:%04X" % (struct.unpack("=I", socket.inet_aton(addr[0]))[0], addr[1])
    want = (key(peer), key(local))
    with open("/proc/net/tcp", encoding="ascii") as table:
        next(table)
        for line in table:
            fields = line.split()
            if (fields[1], fields[2]) == want:
                return int(fields[7]) == os.getuid()
    return False
