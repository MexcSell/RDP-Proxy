"""Accept a loopback connection only from a program run by this computer's current user.

Windows: the TCP table names the process that owns the client end of the
connection, and that process's token names its user. Linux (development and
tests): /proc/net/tcp names the user directly. Anything that cannot be
identified is refused.
"""
import os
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


def same_user(writer):
    """True when the program on the other end of this loopback connection runs as us."""
    try:
        peer = writer.get_extra_info("peername")
        local = writer.get_extra_info("sockname")
        if not peer or not local:
            return False
        peer, local = tuple(peer[:2]), tuple(local[:2])
        if os.name == "nt":
            return _windows(peer, local)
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
    ct, wt, iphlp, _, _ = _api()
    want = (socket.inet_aton(peer[0]), peer[1], socket.inet_aton(local[0]), local[1])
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
    # MIB_TCPTABLE_OWNER_PID: a DWORD count, then rows of six DWORDs. Addresses and the
    # low 16 bits of the ports are in network byte order.
    count = struct.unpack_from("<I", buf, 0)[0]
    for i in range(min(count, (need - 4) // 24)):
        _, laddr, lport, raddr, rport, pid = struct.unpack_from("<6I", buf, 4 + 24 * i)
        row = (struct.pack("<I", laddr), socket.ntohs(lport & 0xFFFF),
               struct.pack("<I", raddr), socket.ntohs(rport & 0xFFFF))
        if row == want:
            return pid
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


def _windows(peer, local):
    global _own_sid
    _, _, _, kernel, _ = _api()
    pid = _owning_pid(peer, local)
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
