"""Windows packet and Virtual Ethernet routing via the local authenticated listener."""
import asyncio
import ctypes
import json
import subprocess

import hashlib
import ipaddress
import os
import re
import struct
from pathlib import Path

PACKET = Path(__file__).resolve().parent / "packet"
HASHES = {
    "route.exe": "01e83c5712fbe8f46d0b0ea78b31814cfdb1fa54f4224c83820b440c76cb63bd",
    "WinDivert.dll": "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    "WinDivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
}


def verify_files():
    for name, digest in HASHES.items():
        with (PACKET / name).open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != digest:
                raise ValueError(f"Invalid {name}. Restore the application package.")


def rdp_port():
    import winreg
    key = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as entry:
        port, kind = winreg.QueryValueEx(entry, "PortNumber")
        if kind != winreg.REG_DWORD or not 1 <= port <= 65535:
            raise ValueError("Windows RDP port could not be verified.")
        return port


def astrill_udp_ports():
    """Keep UDP sockets already owned by Astrill off the packet path."""
    from ctypes import wintypes as wt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = wt.HANDLE
    roots = tuple(os.path.normcase(os.path.join(os.environ[k], "Astrill", ""))
                  for k in ("ProgramFiles", "ProgramFiles(x86)") if k in os.environ)
    table = ctypes.WinDLL("iphlpapi").GetExtendedUdpTable
    ports = set()
    owners = {}
    for family, stride, offset in ((2, 12, 4), (23, 28, 20)):
        size = wt.DWORD(16384)
        for _ in range(4):
            data = ctypes.create_string_buffer(size.value)
            err = table(data, ctypes.byref(size), False, family, 1, 0)
            if err == 0:
                break
            if err != 122:
                raise ctypes.WinError(err)
        else:
            raise ValueError("Unable to verify active VPN ports.")
        for row in range(struct.unpack_from("<I", data)[0]):
            pos = 4 + row * stride + offset
            pid = struct.unpack_from("<I", data, pos + 4)[0]
            if pid not in owners:
                owners[pid] = False
                h = kernel.OpenProcess(0x1000, False, pid)
                if h:
                    try:
                        path = ctypes.create_unicode_buffer(32768)
                        length = wt.DWORD(len(path))
                        if kernel.QueryFullProcessImageNameW(wt.HANDLE(h), 0, path, ctypes.byref(length)):
                            owners[pid] = os.path.normcase(path.value).startswith(roots)
                    finally:
                        kernel.CloseHandle(wt.HANDLE(h))
            if owners[pid]:
                ports.add(struct.unpack_from("!H", data, pos)[0])
    return ports


# WinDivert compiles at most 256 tests (WINDIVERT_FILTER_MAXLEN); keep a margin.
FILTER_TESTS = 240


def filter_tests(rule):
    """The number of field tests in a WinDivert rule: one compiled test each."""
    return sum(word not in ("and", "or", "not") for word in re.findall(r"\b[a-zA-Z][\w.]*", rule))


def ip_tests(networks, exclude):
    """WinDivert tests for an IP filter: each listed network, or its complement."""
    for net in networks:
        first, last = net.network_address, net.broadcast_address
        if first == last:
            yield f"ip.DstAddr {'!=' if exclude else '=='} {first}"
        elif exclude:
            yield f"(ip.DstAddr < {first} or ip.DstAddr > {last})"
        else:
            yield f"(ip.DstAddr >= {first} and ip.DstAddr <= {last})"


def packet_filter(servers, direct, port, vpn_ports=(), ip_filter=None):
    """ip_filter, for Local Proxy, is (mode, networks) from the IP filter: "only" captures
    just the listed public networks, "exclude" leaves them outside capture like Direct IPs.
    DNS stays captured in "only" mode, so names still resolve through the proxy."""
    # Keep RDP outside capture in both directions, even before user space starts.
    rdp = " or ".join("(" + proto + "".join(f" and {proto}.{side}Port != {number}"
                      for number in sorted({3389, port}) for side in ("Src", "Dst")) + ")"
                      for proto in ("tcp", "udp"))
    vpn = "".join(f" and (tcp or udp.SrcPort != {number})" for number in sorted(vpn_ports))
    exceptions = sorted({str(ipaddress.IPv4Address(ip)) for ip in (*servers, *direct)})
    exclude = "".join(f" and ip.DstAddr != {ip}" for ip in exceptions)
    mode, networks = ip_filter or ("all", ())
    selected = ""
    if mode == "exclude" and networks:
        exclude += "".join(" and " + test for test in ip_tests(networks, True))
    elif mode == "only" and networks:
        selected = " and (" + " or ".join(ip_tests(networks, False)) + ")"
    public = ("ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0"
              " and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255)"
              " and (ip.DstAddr < 100.64.0.0 or ip.DstAddr > 100.127.255.255)"
              " and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255)"
              " and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)"
              " and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255)"
              " and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)")
    rule = (f"outbound and !loopback and ({rdp}){vpn} and "
            f"((ip{exclude} and ((({public}){selected}) or tcp.DstPort == 53 or udp.DstPort == 53)) or "
            "(ipv6 and ipv6.DstAddr >= 2000:: and ipv6.DstAddr < 4000:: and "
            "(udp or (tcp.Syn and !tcp.Ack))))")
    if filter_tests(rule) > FILTER_TESTS:
        raise ValueError("The IP filter has too many entries for All programs. "
                         "Combine addresses into wider ranges, such as 192.0.2.0/24.")
    return rule



def attach_job(process):
    # Kill the tunnel if the desktop crashes. Assign before sending any configuration.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = ctypes.c_void_p
    job = ctypes.c_void_p(kernel.CreateJobObjectW(None, None))
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, Windows x64
    limits = (ctypes.c_uint32 * 36)()
    limits[4] = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not (kernel.SetInformationJobObject(job, 9, limits, ctypes.sizeof(limits))
            and kernel.AssignProcessToJobObject(job, ctypes.c_void_p(int(process._handle)))):
        error = ctypes.get_last_error()
        kernel.CloseHandle(job)
        raise ctypes.WinError(error)
    return job


class DesktopTunnel:
    packet_backend = True
    backend_options = True
    notice = progress = failure = stop_notice = ""
    on_exit = process = job = watcher = None

    async def start_packets(self, servers, direct, local_port, auth, udp, *, tcp=True, ip_filter=None):
        await self._start(servers, direct, local_port, auth, udp, tcp, False, ip_filter)

    async def start_ethernet(self, servers, direct, local_port, auth, udp, *, tcp=True, ip_filter=None):
        await self._start(servers, direct, local_port, auth, udp, tcp, True, ip_filter)

    async def _start(self, servers, direct, local_port, auth, udp, tcp, ethernet, ip_filter=None):
        if self.process is not None:
            raise ValueError("Stop the current router before starting another one.")
        self.failure = self.notice = self.stop_notice = ""
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise ValueError("Run Open-Proxy.cmd as administrator for all-program routing.")
        await asyncio.to_thread(verify_files)
        port = rdp_port()
        rule = packet_filter(servers, direct, port, await asyncio.to_thread(astrill_udp_ports), ip_filter)
        config = {"UDP": udp, "BlockTCP": not tcp, "User": auth[0].decode(),
                  "Password": auth[1].decode(), "Port": local_port, "Filter": rule}
        if ethernet:
            from tap_device import ensure_device
            self.progress = "Preparing the persistent Virtual Ethernet adapter…"
            try:
                config["TapGUID"], config["TapIndex"] = await asyncio.to_thread(ensure_device)
            finally:
                self.progress = ""
        process = self.process = subprocess.Popen(
            [str(PACKET / "route.exe")], cwd=PACKET,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            self.job = attach_job(process)
            with process.stdin:
                process.stdin.write(json.dumps(config).encode())
            async with asyncio.timeout(32):
                line = await asyncio.to_thread(process.stdout.readline)
                if line.strip() == b"ready":
                    if ethernet:
                        self.notice = "Virtual Ethernet is active. WinDivert handles other eligible connections."
                    self.watcher = asyncio.create_task(self.watch(process))
                    return
            raise ValueError("Routing failed. " + line.decode(errors="replace")[:300])
        except TimeoutError:
            raise ValueError("Timed out starting the Windows router.") from None
        finally:
            if not self.watcher:
                await self.stop()

    async def watch(self, process):
        while await asyncio.to_thread(process.stdout.readline):
            pass
        if self.process is process:
            self.failure = "The proxy router exited. Windows routing has resumed."
            if self.on_exit:
                self.on_exit()

    async def stop(self):
        process, self.process = self.process, None
        if process is None:
            return
        if self.job:
            ctypes.windll.kernel32.CloseHandle(self.job)
            self.job = None
        elif process.poll() is None:
            process.kill()
        await asyncio.to_thread(process.wait)
        if self.watcher:
            await self.watcher
            self.watcher = None
        process.stdin.close()
        process.stdout.close()
