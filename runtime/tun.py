"""All programs mode on Local.

A virtual network adapter (sing-box with its built-in Wintun driver) takes every
program's TCP and UDP traffic and hands it to Local's SOCKS5 server, which sends it
through the tunnel to the Host. Creating the adapter needs administrator rights, so
sing-box runs under tun_helper.py in a separate, elevated process:

  this program  --(loopback socket: config, then "stop")-->  tun_helper.py (elevated)
                                                               `-- sing-box.exe (job object)

The configuration, which contains the SOCKS5 password, travels only over that socket.
When this program exits or crashes, the socket closes and the helper ends sing-box.
Windows then takes the adapter's routes away; the adapter itself is never deleted and
stays as a hidden device that the next start reuses (see adapters.py for why).
"""
import asyncio
import contextlib
import hashlib
import json
import os
import secrets
import socket
import ssl
import sys
import threading
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SING_BOX = HERE / "sing-box" / "sing-box.exe"
# sing-box 1.14.8, windows-amd64 release (GitHub SagerNet/sing-box). The helper refuses
# to run any other file, because it runs with administrator rights.
SING_BOX_SHA256 = "3d017d140f8036abbadb1d66da82511a79db26312e46b2df03f19ec89f5cec1f"
# Where a missing or wrong sing-box.exe is fetched from: the official release archive.
# A copy from a Git clone without Git LFS, or from a GitHub "Download ZIP", has only a
# small text pointer in place of sing-box.exe.
RELEASE_URL = "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-windows-amd64.zip"
RELEASE_SHA256 = "2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6"
RELEASE_MEMBER = "sing-box-1.14.8-windows-amd64/sing-box.exe"
RELEASE_MAX = 64 << 20

ADAPTER = "PairedAppProxy"
# 198.18.0.0/15 is reserved for benchmarking, so it can't clash with real networks.
ADAPTER_ADDRESS = "198.18.0.1/30"
DNS_SERVER = "1.1.1.1"  # Reached over TCP through the Host, so lookups leave from the Host.
# Kept off the adapter: they stay on Local's own network (the Host refuses them anyway).
LOCAL_NETWORKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                  "100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32"]
START_TIMEOUT = 120  # The administrator prompt waits for the user.


def build_config(main_ip, direct_ips, socks_port, socks_auth, strict=True, dns_over_https=False):
    """sing-box 1.14 configuration for All programs mode.

    main_ip is the Host IP, or the proxy server's addresses (a list) in proxy server mode:
    the program's own connection to them must stay off the adapter. strict=False turns off
    strict_route, for programs such as VirtualBox-based emulators (MuMu Player) that lose
    their network under it; DNS and IPv6 may then leave on Local's own connection.
    dns_over_https sends lookups as HTTPS (port 443), which HTTP proxies usually allow."""
    user, password = (x.decode() for x in socks_auth)
    servers = [main_ip] if isinstance(main_ip, str) else list(main_ip)
    exclude = [*(f"{ip}/32" for ip in servers), *(f"{ip}/32" for ip in direct_ips), *LOCAL_NETWORKS]
    dns = ({"type": "https", "tag": "host-dns", "server": DNS_SERVER, "detour": "host"} if dns_over_https
           else {"type": "tcp", "tag": "host-dns", "server": DNS_SERVER, "detour": "host"})
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [dns],
            "strategy": "ipv4_only",  # The Host carries IPv4 only.
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": ADAPTER,
            # No IPv6 address: with strict_route, IPv6 is unreachable; without it, IPv6 uses
            # Local's own connection.
            "address": [ADAPTER_ADDRESS],
            "auto_route": True,
            # On: Windows blocks DNS outside the adapter and IPv6 is unreachable (no leaks).
            "strict_route": bool(strict),
            # The tunnel to the Host, the Direct IPs and local networks keep their own routes.
            "route_exclude_address": exclude,
        }],
        "outbounds": [
            {"type": "socks", "tag": "host", "server": "127.0.0.1", "server_port": socks_port,
             "version": "5", "username": user, "password": password},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "auto_detect_interface": True,
            "final": "host",
            "rules": [
                # Traffic to the adapter's own address would loop.
                {"ip_cidr": [ADAPTER_ADDRESS.split("/")[0] + "/32"], "action": "reject", "method": "drop"},
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                # Windows LAN discovery and multicast have no use on the Internet.
                {"network": "udp", "port": [135, 137, 138, 139, 5353], "action": "reject"},
                {"ip_cidr": ["224.0.0.0/3"], "action": "reject"},
                # QUIC (HTTP/3) is refused so browsers fall back to TCP, which the tunnel
                # carries far better than UDP-inside-TCP.
                {"protocol": "quic", "action": "reject"},
                # ping can't go through a SOCKS5 proxy; it uses Local's own connection.
                {"network": "icmp", "outbound": "direct"},
            ],
        },
    }


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


class Cancelled(Exception):
    pass


def fetch_sing_box(proxy_url=None, progress=None, cancel=None, url=None):
    """Download the release archive and install sing-box.exe from it.

    proxy_url sends the download through Local's HTTP proxy, so it leaves from the Host
    like everything else. Both the archive and sing-box.exe must match their pinned
    SHA-256, so a wrong file is never installed."""
    url = url or RELEASE_URL
    folder = SING_BOX.parent
    archive = folder / "sing-box-download.zip.part"
    unpacked = folder / "sing-box.exe.part"
    handlers = [urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url} if proxy_url else {}),
                urllib.request.HTTPSHandler(context=ssl.create_default_context())]
    opener = urllib.request.build_opener(*handlers)
    try:
        folder.mkdir(exist_ok=True)
        digest = hashlib.sha256()
        with opener.open(urllib.request.Request(url, headers={"User-Agent": "PairedAppProxy"}), timeout=30) as response, \
                open(archive, "wb") as out:
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            while block := response.read(1 << 18):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                done += len(block)
                if done > RELEASE_MAX:
                    raise ValueError("The sing-box download is larger than expected.")
                digest.update(block)
                out.write(block)
                if progress is not None:
                    progress(done, total)
        if digest.hexdigest() != RELEASE_SHA256:
            raise ValueError("The downloaded sing-box archive is not the expected file.")
        digest = hashlib.sha256()
        with zipfile.ZipFile(archive) as z, z.open(RELEASE_MEMBER) as source, open(unpacked, "wb") as out:
            while block := source.read(1 << 20):
                digest.update(block)
                out.write(block)
        if digest.hexdigest() != SING_BOX_SHA256:
            raise ValueError("The downloaded sing-box.exe is not the expected file.")
        os.replace(unpacked, SING_BOX)
    finally:
        archive.unlink(missing_ok=True)
        unpacked.unlink(missing_ok=True)


def sing_box_ok():
    return SING_BOX.is_file() and file_sha256(SING_BOX) == SING_BOX_SHA256


def run_elevated(executable, parameters):
    """Start a hidden process with administrator rights (shows the UAC prompt)."""
    import ctypes as ct
    from ctypes import wintypes as wt

    class ShellExecuteInfo(ct.Structure):
        _fields_ = [("cbSize", wt.DWORD), ("fMask", wt.ULONG), ("hwnd", wt.HWND),
                    ("lpVerb", wt.LPCWSTR), ("lpFile", wt.LPCWSTR), ("lpParameters", wt.LPCWSTR),
                    ("lpDirectory", wt.LPCWSTR), ("nShow", ct.c_int), ("hInstApp", wt.HINSTANCE),
                    ("lpIDList", ct.c_void_p), ("lpClass", wt.LPCWSTR), ("hkeyClass", wt.HKEY),
                    ("dwHotKey", wt.DWORD), ("hIconOrMonitor", wt.HANDLE), ("hProcess", wt.HANDLE)]

    SEE_MASK_NOCLOSEPROCESS, SW_HIDE, ERROR_CANCELLED = 0x40, 0, 1223
    shell = ct.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ct.POINTER(ShellExecuteInfo)]
    shell.ShellExecuteExW.restype = wt.BOOL
    info = ShellExecuteInfo(cbSize=ct.sizeof(ShellExecuteInfo),
                            # python.exe gets its own (hidden) console, which tun_helper.py
                            # needs to stop sing-box with Ctrl+Break.
                            fMask=SEE_MASK_NOCLOSEPROCESS,
                            lpVerb="runas", lpFile=str(executable), lpParameters=parameters,
                            lpDirectory=str(HERE), nShow=SW_HIDE)
    if not shell.ShellExecuteExW(ct.byref(info)):
        error = ct.get_last_error()
        if error == ERROR_CANCELLED:
            raise ValueError("Administrator approval was declined. All programs mode needs it to create the network adapter.")
        raise ct.WinError(error)
    if info.hProcess:
        ct.WinDLL("kernel32").CloseHandle(wt.HANDLE(info.hProcess))


class TunMode:
    """Starts and stops the elevated sing-box helper."""

    def __init__(self, launcher=None, on_exit=None):
        self.launcher = launcher or run_elevated   # replaced in tests
        self.on_exit = on_exit                     # called when sing-box stops on its own
        self.reader = self.writer = None
        self.watch = None
        self.failure = ""
        self.progress = ""                         # shown in the panel while downloading
        self.notice = ""                           # adapters that disappeared during start
        self.stop_notice = ""                      # ...or while it ran, reported at stop

    @property
    def running(self):
        return self.writer is not None

    async def prepare(self, proxy_url=None):
        """Make sure the pinned sing-box.exe is in place, downloading it if needed."""
        if await asyncio.to_thread(sing_box_ok):
            return
        cancel = threading.Event()

        def progress(done, total):
            mb = 1 << 20
            self.progress = (f"Downloading sing-box: {done / mb:.1f} of {total / mb:.1f} MB" if total
                             else f"Downloading sing-box: {done / mb:.1f} MB")

        self.progress = "Downloading sing-box (about 32 MB, once)..."
        try:
            await asyncio.to_thread(fetch_sing_box, proxy_url, progress, cancel)
        except BaseException as exc:
            cancel.set()  # Start was cancelled: the download thread stops at its next block.
            if isinstance(exc, (OSError, ValueError, zipfile.BadZipFile, KeyError)):
                raise ValueError(
                    "runtime\\sing-box\\sing-box.exe is missing or not the expected file, and "
                    f"downloading it failed ({str(exc)[:160] or type(exc).__name__}). Download "
                    f"{RELEASE_URL.rsplit('/', 1)[1]} from {RELEASE_URL.rsplit('/', 1)[0]} "
                    "and copy sing-box.exe from it into runtime\\sing-box.") from exc
            raise
        finally:
            self.progress = ""

    async def start(self, config, proxy_url=None):
        if self.running:
            return
        await self.prepare(proxy_url)
        self.failure = ""
        nonce = secrets.token_hex(16)
        connected = asyncio.get_running_loop().create_future()

        async def accept(reader, writer):
            if connected.done():
                writer.close()
                return
            try:
                hello = json.loads(await asyncio.wait_for(reader.readline(), 10))
            except (ValueError, TimeoutError, OSError):
                writer.close()
                return
            if not secrets.compare_digest(str(hello.get("hello", "")), nonce):
                writer.close()
                return
            connected.set_result((reader, writer))

        server = await asyncio.start_server(accept, "127.0.0.1", 0, family=socket.AF_INET)
        port = server.sockets[0].getsockname()[1]
        python = Path(sys.executable).with_name("python.exe")  # console build: sing-box shares its console
        helper = HERE / "tun_helper.py"
        writer = None
        try:
            # The prompt blocks this thread until the user answers. If Start is cancelled
            # meanwhile, the helper later finds the port closed and exits.
            await asyncio.to_thread(self.launcher, python, f'-I "{helper}" {port} {nonce}')
            async with asyncio.timeout(START_TIMEOUT):
                reader, writer = await connected
            server.close()
            writer.write(json.dumps({"config": config}).encode() + b"\n")
            await writer.drain()
            async with asyncio.timeout(30):
                answer = json.loads(await reader.readline() or b"{}")
            if not answer.get("ok"):
                raise ValueError(describe(answer, "All programs mode could not start."))
            self.notice, self.stop_notice = str(answer.get("notice") or "")[:600], ""
        except BaseException as exc:
            if writer is not None:
                writer.close()  # The helper stops sing-box when the connection closes.
            if isinstance(exc, TimeoutError):
                raise ValueError("All programs mode did not start. Approve the administrator prompt, then try Start again.") from exc
            raise
        finally:
            server.close()
            if not connected.done():
                connected.cancel()
        self.reader, self.writer = reader, writer
        self.watch = asyncio.create_task(self.watch_helper())

    async def watch_helper(self):
        """Report sing-box stopping on its own (the adapter is gone then)."""
        try:
            line = await self.reader.readline()
            answer = json.loads(line) if line else {}
            self.stop_notice = str(answer.get("notice") or "")[:600]
            if not answer.get("stopped"):
                self.failure = describe(answer, "All programs mode stopped unexpectedly.")
                if self.stop_notice:
                    self.failure = (self.failure + " " + self.stop_notice)[:1300]
        except (ValueError, OSError):
            self.failure = "All programs mode stopped unexpectedly."
        finally:
            writer, self.writer, self.reader = self.writer, None, None
            if writer is not None:
                writer.close()
            if self.failure and self.on_exit is not None:
                self.on_exit()

    async def stop(self):
        writer, watch = self.writer, self.watch
        if writer is None:
            return
        with contextlib.suppress(OSError, RuntimeError):
            writer.write(b'{"stop": true}\n')
            await writer.drain()
        # The helper answers "stopped" once sing-box has ended and Windows has taken its routes away.
        with contextlib.suppress(TimeoutError, asyncio.CancelledError):
            await asyncio.wait_for(asyncio.shield(watch), 15)
        self.failure = ""
        if not watch.done():
            watch.cancel()
            await asyncio.gather(watch, return_exceptions=True)


def describe(answer, fallback):
    text = str(answer.get("error") or fallback)
    log = [line for line in answer.get("log", []) if line.strip()][-3:]
    if log:
        text += " sing-box: " + " | ".join(line.strip()[-200:] for line in log)
    return text[:700]
