import asyncio
import collections
import contextlib
import hashlib
import hmac
import ipaddress
import secrets
import socket
import ssl
import struct
import time

from identity import TLS_NAME, load, make_code, parse_code, save, server_context, server_identity
from upstream import ProxyRefused, UpstreamUdp, address, SETUP_BUDGET
from windows_egress import open_upstream, udp_endpoint, AstrillUnavailable
from traffic import TrafficPolicy
from peer import check_user

MAIN_PORT = 8443
LISTEN_ALL = "0.0.0.0"  # Host accepts the tunnel on every network interface.
LOCAL_PORT = 1080
LOCAL_IP = "127.0.0.1"
TIMEOUT = 12
CHUNK = 32768
# Concurrent connections per tunnel listener. In All programs mode every TCP flow, UDP
# association (up to UDP_IDLE) and warm connection counts, for a whole desktop.
CAPACITY = 1024
MAGIC = b"PAP1"
# Warm connections: Local keeps a few TLS connections to the Host open and verified, so a
# new application connection skips the TCP and TLS handshakes. The Host drops a connection
# that sends nothing for TIMEOUT seconds, so each warm one is used or replaced well before.
POOL_MIN, POOL_MAX = 2, 16
POOL_AGE = 8.0
POOL_IDLE = 60.0  # Stop keeping warm connections after this long without traffic.
EMPTY_BIND = b"\x00" * 6


class Refused(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


async def send(writer, data):
    writer.write(data)
    await writer.drain()


def abort(writer):
    if writer is not None:
        writer.transport.abort()


def full_hostname(host):
    """host as an absolute DNS name, or None unless it is a full Internet hostname."""
    labels = host.rstrip(".").split(".")
    if (len(labels) < 2 or len(host.rstrip(".")) > 253 or
        any(not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-"
            or any(not (c.isascii() and (c.isalnum() or c == "-")) for c in label) for label in labels)):
        return None
    # An absolute DNS query also avoids the Host's local search suffixes.
    return host.rstrip(".") + "."


async def read_target(reader, udp=False):
    """Read a SOCKS5 request. Returns (request bytes, host, port); request[1] is the command:
    1 CONNECT, or 3 UDP ASSOCIATE when udp=True (then host and port may be zero)."""
    ver, cmd, reserved, kind = await reader.readexactly(4)
    if ver != 5 or reserved != 0:
        raise Refused(1, "Invalid SOCKS5 request.")
    if cmd != 1 and not (udp and cmd == 3):
        raise Refused(7, "Only TCP CONNECT and UDP ASSOCIATE are supported.")
    if kind == 1:
        raw = await reader.readexactly(4)
        host = socket.inet_ntop(socket.AF_INET, raw)
    elif kind == 3:
        n = (await reader.readexactly(1))[0]
        name = await reader.readexactly(n)
        try:
            host = full_hostname(name.decode("ascii"))
        except UnicodeError as exc:
            raise Refused(8, "Invalid target hostname.") from exc
        if host is None:
            raise Refused(8, "A full Internet hostname is required.")
        raw = bytes([n]) + name
    else:
        raise Refused(8, "This proxy uses IPv4 Internet destinations.")
    port_bytes = await reader.readexactly(2)
    port = int.from_bytes(port_bytes, "big")
    if not port and cmd == 1:
        raise Refused(1, "Invalid port.")
    return bytes((5, cmd, 0, kind)) + raw + port_bytes, host, port


def is_local_address(ip):
    """True when ip belongs to one of this computer's own network interfaces."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((ip, 0))
            return True
        except OSError:
            return False


def public_target(ip, source):
    addr = ipaddress.IPv4Address(ip)
    # Never let a Local reach services on the Host itself through its own addresses.
    return (addr.is_global and not addr.is_multicast and not addr.is_reserved
            and not addr.is_loopback and str(addr) != source and not is_local_address(str(addr)))


async def dial_destination(host, port, source):
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, family=socket.AF_INET,
                                                            type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise Refused(4, "DNS lookup failed on the Host.") from exc
    # Connect to the exact addresses checked here. Never resolve the hostname again.
    candidates = list(dict.fromkeys(info[4][0] for info in infos if public_target(info[4][0], source)))
    if not candidates:
        raise Refused(2, "The destination is outside the public IPv4 Internet.")
    async def connect(ip):
        async with asyncio.timeout(5):
            return await asyncio.open_connection(ip, port, family=socket.AF_INET, local_addr=(source, 0))

    if len(candidates) == 1:
        try:
            return await connect(candidates[0])
        except OSError as error:
            raise Refused(5, "The destination could not be reached from the Host.") from error
    # Stagger TCP setup only. No application bytes go to losing connections.
    pending, winner = set(), None
    remaining = collections.deque(candidates)
    try:
        while remaining or pending:
            if remaining and len(pending) < 2:
                pending.add(asyncio.create_task(connect(remaining.popleft())))
            done, _ = await asyncio.wait(pending, timeout=0.25 if remaining and len(pending)<2 else None,
                                         return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                pending.remove(task)
                try:
                    winner = task.result()
                    break
                except OSError:
                    pass
            if winner:
                break
    finally:
        for task in pending:
            task.cancel()
        try:
            for result in await asyncio.gather(*pending, return_exceptions=True):
                if isinstance(result, tuple):
                    result[1].close()
        except BaseException:
            if winner:
                winner[1].close()
            raise
    if winner:
        return winner
    raise Refused(5, "The destination could not be reached from the Host.")


def socks_reply(code=0, udp_port=0):
    bind = socket.inet_aton(LOCAL_IP) + struct.pack("!H", udp_port) if udp_port else EMPTY_BIND
    return bytes((5, code, 0, 1)) + bind


# UDP through the tunnel. After the "U" operation both sides exchange frames: a 2-byte
# length, then the SOCKS5 UDP address (ATYP, address, port) and the datagram. A SOCKS5 UDP
# datagram minus its first three bytes (RSV, FRAG) is exactly that. Length 0 ends it.
UDP_IDLE = 300          # seconds without datagrams before an association closes
UDP_QUEUE = 512         # datagrams waiting for the tunnel; more are dropped, as UDP allows
UDP_BUFFER = 1 << 20    # bytes queued towards the tunnel before datagrams are dropped
UDP_PEERS = 512         # remote endpoints a Host association accepts replies from


class Meter:
    """Bytes this PC received (down) and sent (up) through the tunnel. The panel turns
    two readings into a speed."""
    __slots__ = ("down", "up")

    def __init__(self):
        self.down = self.up = 0


class LocalUdp(asyncio.DatagramProtocol):
    """Local's UDP relay port for one SOCKS5 UDP ASSOCIATE."""
    def __init__(self, policy=None, path=None):
        self.transport, self.peer = None, None
        self.queue = asyncio.Queue(UDP_QUEUE)
        self.policy, self.path = policy, path
        self.direct = None
        self.direct_queue = asyncio.Queue(UDP_QUEUE)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) < 10 or data[:3] != b"\0\0\0" or data[3] not in (1, 3):
            return  # Fragmented, IPv6 or malformed datagrams are dropped.
        offset = 8 if data[3] == 1 else 5 + data[4]
        if len(data) < offset + 2 or data[offset:offset+2] == b"\0\0":
            return
        if self.peer is None:
            self.peer = addr
        if addr != self.peer:
            return
        queue = self.queue
        if self.policy:
            try:
                host = socket.inet_ntoa(data[4:8]) if data[3] == 1 else data[5:offset].decode("ascii")
            except UnicodeError:
                return
            action = self.policy.route("udp", host, self.path)
            if action == "block":
                return
            if action == "direct":
                queue = self.direct_queue
        if len(data) - 3 <= 0xFFFF:
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(data[3:])


class DirectUdp(asyncio.DatagramProtocol):
    def __init__(self, local):
        self.local = local
        self.peers = collections.OrderedDict()

    def datagram_received(self, data, addr):
        if addr in self.peers and self.local.peer:
            header = b"\0\0\0\x01" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])
            self.local.transport.sendto(header + data, self.local.peer)


async def relay_udp_direct(local):
    loop = asyncio.get_running_loop()
    transport, receiver = await loop.create_datagram_endpoint(
        lambda: DirectUdp(local), local_addr=("0.0.0.0", 0), family=socket.AF_INET)
    try:
        while True:
            data = await local.direct_queue.get()
            try:
                if data[0] == 1:
                    ip, rest = socket.inet_ntoa(data[1:5]), data[5:]
                else:
                    end = data[1] + 2
                    host, rest = full_hostname(data[2:end].decode("ascii")), data[end:]
                    if not host:
                        continue
                    async with asyncio.timeout(5):
                        infos = await loop.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
                    ip = infos[0][4][0]
                endpoint = (ip, int.from_bytes(rest[:2], "big"))
                if endpoint not in receiver.peers and not public_target(ip, ""):
                    continue
                receiver.peers[endpoint] = True
                receiver.peers.move_to_end(endpoint)
                if len(receiver.peers) > UDP_PEERS:
                    receiver.peers.popitem(last=False)
                transport.sendto(rest[2:], endpoint)
            except (OSError, IndexError, ValueError):
                continue
    finally:
        transport.close()


class HostUdp(asyncio.DatagramProtocol):
    """The Host's Internet-side UDP socket for one association."""
    def __init__(self, writer, peers, meter):
        self.writer, self.peers, self.meter = writer, peers, meter

    def datagram_received(self, data, addr):
        # Like a port-restricted NAT: only endpoints this association sent to may answer.
        if (addr[0], addr[1]) not in self.peers or len(data) > 0xFFFF - 7:
            return
        if self.writer.transport.get_write_buffer_size() > UDP_BUFFER:
            return  # The tunnel is backed up: drop, as a congested network would.
        payload = b"\x01" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1]) + data
        self.writer.write(struct.pack("!H", len(payload)) + payload)
        self.meter.up += len(payload)


async def relay_udp_local(control, udp, tls_r, tls_w, meter=None):
    """Carry one association until the SOCKS client closes its TCP connection."""
    meter = meter or Meter()

    async def up():
        while True:
            payload = await udp.queue.get()
            await send(tls_w, struct.pack("!H", len(payload)) + payload)
            meter.up += len(payload)

    async def down():
        while n := int.from_bytes(await tls_r.readexactly(2), "big"):
            payload = await tls_r.readexactly(n)
            meter.down += n
            if udp.peer is not None:
                udp.transport.sendto(b"\0\0\0" + payload, udp.peer)

    async def hold():
        while await control.read(4096):
            pass

    tasks = [asyncio.create_task(f()) for f in (up, down, hold)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        with contextlib.suppress(OSError, RuntimeError):
            await send(tls_w, b"\0\0")  # End of association.
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def relay_udp_host(reader, writer, source, meter=None):
    meter = meter or Meter()
    loop = asyncio.get_running_loop()
    peers = collections.OrderedDict()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: HostUdp(writer, peers, meter), local_addr=(source, 0), family=socket.AF_INET)
    names = {}
    try:
        while True:
            async with asyncio.timeout(UDP_IDLE):
                n = int.from_bytes(await reader.readexactly(2), "big")
                if not n:
                    return
                payload = await reader.readexactly(n)
            meter.down += n
            try:
                if payload[0] == 1:
                    ip, rest = socket.inet_ntop(socket.AF_INET, payload[1:5]), payload[5:]
                elif payload[0] == 3:
                    size = payload[1]
                    host = full_hostname(payload[2:2 + size].decode("ascii"))
                    rest = payload[2 + size:]
                    if host is None:
                        continue
                    if host not in names:
                        if len(names) > 256:
                            names.clear()
                        infos = await loop.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
                        names[host] = infos[0][4][0]
                    ip = names[host]
                else:
                    continue
                port, data = int.from_bytes(rest[:2], "big"), rest[2:]
            except (IndexError, UnicodeError, OSError):
                continue
            # The same rule as TCP: public IPv4 only, never the Host itself. Endpoints already
            # in peers passed this check, so a stream of datagrams is checked once.
            if len(rest) < 2 or not port:
                continue
            if (ip, port) not in peers and not public_target(ip, source):
                continue
            peers[(ip, port)] = True
            peers.move_to_end((ip, port))
            if len(peers) > UDP_PEERS:
                peers.popitem(last=False)
            transport.sendto(data, (ip, port))
    finally:
        transport.close()


class HttpStream:
    """Adapt paired frames or a raw upstream to the HTTP parser without another socket."""
    def __init__(self, reader, writer, paired, meter):
        self.reader, self.writer, self.paired, self.meter = reader, writer, paired, meter
        self.remaining = self.received = 0
        self.eof = False

    async def read(self, limit):
        if self.eof:
            return b""
        if self.paired:
            if not self.remaining:
                self.remaining = int.from_bytes(await self.reader.readexactly(2), "big")
                if not self.remaining:
                    self.eof = True
                    return b""
                if self.remaining > CHUNK:
                    raise ValueError("Invalid data frame.")
            data = await self.reader.readexactly(min(limit, self.remaining))
            self.remaining -= len(data)
        else:
            data = await self.reader.read(limit)
        self.received += len(data)
        self.meter.down += len(data)
        return data

    def write(self, data):
        if self.paired:
            for offset in range(0, len(data), CHUNK):
                part = data[offset:offset+CHUNK]
                self.writer.write(struct.pack("!H", len(part)) + part)
        else:
            self.writer.write(data)
        self.meter.up += len(data)

    async def drain(self):
        await self.writer.drain()


async def relay(plain_r, plain_w, tls_r, tls_w, confirm=None, meter=None, initial=b""):
    # Explicit EOF records preserve TCP half-closes across TLS in each direction.
    # confirm, if given, reads the Host's answer before any data flows back.
    meter = meter or Meter()

    async def to_tls():
        for offset in range(0, len(initial), CHUNK):
            data = initial[offset:offset + CHUNK]
            await send(tls_w, struct.pack("!H", len(data)) + data)
            meter.up += len(data)
        while True:
            data = await plain_r.read(CHUNK)
            await send(tls_w, struct.pack("!H", len(data)) + data)
            meter.up += len(data)
            if not data:
                return

    async def from_tls():
        if confirm is not None:
            await confirm(tls_r)
        while True:
            n = int.from_bytes(await tls_r.readexactly(2), "big")
            if n == 0:
                if plain_w.can_write_eof():
                    plain_w.write_eof()
                    await plain_w.drain()
                return
            if n > CHUNK:
                raise ValueError("Invalid data frame.")
            meter.down += n
            await send(plain_w, await tls_r.readexactly(n))

    tasks = [asyncio.create_task(f()) for f in (to_tls, from_tls)]
    try:
        await asyncio.gather(*tasks)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def pipe(plain_r, plain_w, far_r, far_w, meter=None, upstream=None):
    """Proxy server mode: copy both ways between the application and the proxy server's
    stream, keeping half-closes, and count the bytes for the speed display."""
    meter = meter or Meter()

    async def copy(source, dest, up):
        start = time.monotonic()
        downloaded = 0
        while data := await source.read(CHUNK):
            await send(dest, data)
            if up:
                meter.up += len(data)
            else:
                meter.down += len(data)
                downloaded += len(data)
        if upstream and not up:
            upstream.record_transfer(far_w.get_extra_info("peername")[0], downloaded, time.monotonic() - start)
        if dest.can_write_eof():
            dest.write_eof()
            await dest.drain()

    tasks = [asyncio.create_task(copy(plain_r, far_w, True)), asyncio.create_task(copy(far_r, plain_w, False))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def relay_udp_upstream(control, udp, upstream_control, relay, meter=None, require_astrill=False):
    """Proxy server mode: carry one SOCKS5 UDP association through the proxy's UDP relay."""
    meter = meter or Meter()
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(relay[0], relay[1], family=socket.AF_INET, type=socket.SOCK_DGRAM)
    relay = infos[0][4]

    def deliver(payload):
        meter.down += len(payload)
        if udp.peer is not None:
            udp.transport.sendto(b"\0\0\0" + payload, udp.peer)

    far, _ = await udp_endpoint(lambda: UpstreamUdp(relay, deliver), relay, require_astrill)

    async def up():
        while True:
            payload = await udp.queue.get()
            far.sendto(b"\0\0\0" + payload, relay)
            meter.up += len(payload)

    async def hold(reader):
        while await reader.read(4096):
            pass

    # The association ends when the application or the proxy server closes its control
    # connection, or after UDP_IDLE seconds without datagrams.
    tasks = [asyncio.create_task(up()), asyncio.create_task(hold(control)),
             asyncio.create_task(hold(upstream_control))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        far.close()


class Proxy:
    def __init__(self, folder, main_ip="", main_port=MAIN_PORT, local_port=LOCAL_PORT):
        self.folder = folder
        self.main_ip = main_ip
        self.main_port = main_port
        self.local_port = local_port
        self.role = ""
        self.listener = None
        self.connections = set()
        self.gate = asyncio.Lock()
        self.code = ""
        self.context = None
        self.fingerprint = b""
        self.token = b""
        self.count = 0
        self.upstream = None                 # proxy server mode: an upstream.Upstream
        self.pin_upstream = False            # All programs: UDP relays must be upstream.ips
        self.meter = Meter()
        self.last = ""
        self.pool = []                       # (expires, reader, writer), verified and unused
        self.pool_task = None
        self.pool_wake = asyncio.Event()     # set when a warm connection is used up
        self.recent = collections.deque()    # times of tunnel opens in the last POOL_AGE s: pool size
        self.last_use = 0.0                  # last tunnel open: the pool stays warm POOL_IDLE s after it
        # The local SOCKS5 port is used only by this program. A new password at each
        # launch keeps other programs and other users on this PC out of the tunnel.
        self.socks_auth = (b"pap", secrets.token_urlsafe(24).encode())
        self.app_auth = (b"apps", secrets.token_urlsafe(24).encode())
        self.policy = TrafficPolicy()

    def status(self):
        return {"role": self.role, "running": self.listener is not None,
                "paired": (self.folder / "end.bin").exists(), "completed": self.count,
                "active": len(self.connections), "last": self.last,
                # Totals and the time they were read: the panel shows the speed between readings.
                "down": self.meter.down, "up": self.meter.up, "clock": round(time.monotonic(), 3),
                "main": f"{self.main_ip}:{self.main_port}" if self.main_ip else "", "port": self.main_port, "local": f"{LOCAL_IP}:{self.local_port}"}

    async def start(self, role, code=""):
        async with self.gate:
            if self.listener is not None:
                if role == self.role:
                    return self.status()
                raise ValueError("Stop the current role before starting another.")
            if role == "end" and not self.main_ip:
                raise ValueError("Enter the Host IP first (Edit addresses).")
            if role == "proxy" and self.upstream is None:
                raise ValueError("Enter the proxy server first (Edit proxy).")
            self.last, self.count = "", 0
            self.app_auth = (b"apps", secrets.token_urlsafe(24).encode())
            try:
                if role == "main":
                    identity = server_identity(self.folder)
                    self.context = server_context(identity, self.folder)
                    self.code = make_code(identity)
                    self.token = bytes.fromhex(identity["token"])
                    addr, port, handler = LISTEN_ALL, self.main_port, self.serve_main
                elif role == "end":
                    path = self.folder / "end.bin"
                    if not code and path.exists():
                        code = load(path)["code"]
                    self.fingerprint, self.token = parse_code(code)
                    self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    self.context.minimum_version = ssl.TLSVersion.TLSv1_3
                    # The out-of-band SHA-256 pin authenticates this private identity.
                    # remote() checks it before sending the access secret or destination.
                    self.context.check_hostname = False
                    self.context.verify_mode = ssl.CERT_NONE
                    _, probe = await self.remote(b"P")
                    probe.close()
                    addr, port, handler = LOCAL_IP, self.local_port, self.serve_end
                elif role == "proxy":
                    try:
                        if not getattr(self.upstream, "udp_only", False):
                            await self.upstream.check()
                    except ProxyRefused as exc:
                        # A proxy that only refuses the test destination still works.
                        if exc.fault:
                            raise ValueError(str(exc)) from exc
                    addr, port, handler = LOCAL_IP, self.local_port, self.serve_end
                else:
                    raise ValueError("Choose Host, Local or Proxy server.")
                try:
                    tls_options = ({"ssl": self.context, "ssl_handshake_timeout": TIMEOUT,
                                    "ssl_shutdown_timeout": 2} if role == "main" else {})
                    self.listener = await asyncio.start_server(
                        lambda r, w: self.accept(handler, r, w), addr, port,
                        family=socket.AF_INET, start_serving=False, **tls_options)
                except OSError as exc:
                    if role == "main":
                        raise ValueError(f"Cannot listen on port {port}. Check that no other program uses it.") from exc
                    raise ValueError(f"Cannot listen on {addr}:{port}. Close the app already using this port.") from exc
                if role == "end":
                    save(path, {"code": code})
                self.role = role
                await self.listener.start_serving()
            except BaseException:
                await self.clear()
                raise
            return self.status()

    async def stop(self):
        async with self.gate:
            await self.clear()
            return self.status()

    async def clear(self):
        listener, self.listener = self.listener, None
        if listener:
            listener.close()
            if hasattr(listener, "abort_clients"):
                listener.abort_clients()
        tasks = list(self.connections)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if listener:
            await listener.wait_closed()
        await self.drain_pool()
        await self.policy.close()
        self.role, self.code, self.token, self.fingerprint, self.context = "", "", b"", b"", None

    def accept(self, handler, reader, writer):
        if not self.listener or len(self.connections) >= CAPACITY:
            abort(writer)
            return
        task = asyncio.create_task(self.handle(handler, reader, writer))
        self.connections.add(task)

        def finished(t):
            self.connections.discard(t)
            if t.cancelled():
                abort(writer)
        task.add_done_callback(finished)

    async def handle(self, handler, reader, writer):
        try:
            await handler(reader, writer)
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, TimeoutError):
            pass
        except (OSError, ValueError, Refused) as exc:
            if self.role == "end":
                self.last = str(exc)[:240]
        finally:
            writer.close()
            if asyncio.current_task().cancelling():
                abort(writer)

    def host_error(self, exc, stage):
        """A readable error for a failed connection to the Host, or None to re-raise."""
        if isinstance(exc, AstrillUnavailable):
            return ValueError(str(exc))
        if isinstance(exc, TimeoutError) or getattr(exc, "winerror", None) == 121:
            return ValueError(f"Connection timed out while {stage} at {self.main_ip}:{self.main_port}. Check network stability and whether the Host is running, then try Start again.")
        if isinstance(exc, (OSError, EOFError)) and not isinstance(exc, asyncio.CancelledError):
            return ValueError(f"Could not reach the paired Host at {self.main_ip}:{self.main_port}. Check Start, the inbound firewall rule, and any upstream port forward.")
        return None

    async def dial_host(self):
        """A new TLS connection to the Host whose certificate matches the pairing code."""
        writer = None
        stage = "connecting to the Host"
        try:
            async with asyncio.timeout(TIMEOUT):
                reader, writer = await open_upstream(
                    self.main_ip, self.main_port, ssl=self.context, server_hostname=TLS_NAME,
                    require_astrill=self.policy.egress == "astrill",
                    ssl_handshake_timeout=TIMEOUT, ssl_shutdown_timeout=2)
                stage = "verifying the pairing code"
                cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if not hmac.compare_digest(hashlib.sha256(cert).digest(), self.fingerprint):
                    raise ValueError("The Host's certificate does not match the pairing code.")
                return reader, writer
        except BaseException as exc:
            abort(writer)
            error = self.host_error(exc, stage)
            if error:
                raise error from exc
            raise

    async def remote(self, op, request=b"", wait=True):
        """Open a tunnel. The access token, operation and request go out in one write
        (the Host reads them in order), so no round trip is spent waiting for "Y".
        With wait=False the caller reads the Host's answer itself (see confirm)."""
        if op != b"P":
            self.note_demand()
        warm = self.take_warm()
        while True:
            reader, writer = warm if warm else await self.dial_host()
            try:
                async with asyncio.timeout(TIMEOUT):
                    await send(writer, MAGIC + self.token + op + request)
                    if not wait:
                        return reader, writer
                    answer = await reader.readexactly(1)
            except BaseException as exc:
                abort(writer)
                if warm and not isinstance(exc, asyncio.CancelledError):
                    warm = None  # The warm connection went stale: retry once on a new one.
                    continue
                if isinstance(exc, asyncio.IncompleteReadError) and op not in (b"P", b"T"):
                    raise ValueError("The Host closed the connection. Update the Host to this version.") from exc
                error = self.host_error(exc, "waiting for the Host")
                if error:
                    raise error from exc
                raise
            if answer != b"Y":
                abort(writer)
                raise ValueError("The Host rejected this pairing code. Copy its current code.")
            return reader, writer

    async def confirm(self, reader):
        """Read the Host's answer to an optimistic tunnel: "Y", then the SOCKS status."""
        async with asyncio.timeout(TIMEOUT * 2):
            if await reader.readexactly(1) != b"Y":
                self.last = "The Host rejected this pairing code. Copy its current code."
                raise ConnectionError(self.last)
            if (await reader.readexactly(1))[0] != 0:
                raise ConnectionError("The Host could not open the destination.")

    def take_warm(self):
        now = time.monotonic()
        while self.pool:
            expires, reader, writer = self.pool.pop()
            if expires > now and not writer.is_closing() and not reader.at_eof():
                self.pool_wake.set()  # Replace it right away.
                return reader, writer
            writer.close()
        return None

    def note_demand(self):
        self.last_use = time.monotonic()
        self.recent.append(self.last_use)
        if self.role == "end" and self.listener and (self.pool_task is None or self.pool_task.done()):
            self.pool_task = asyncio.create_task(self.keep_warm())

    async def keep_warm(self):
        """Keep enough verified connections ready for the recent rate of new tunnels."""
        try:
            while self.listener is not None and time.monotonic() - self.last_use < POOL_IDLE:
                now = time.monotonic()
                for entry in [e for e in self.pool if e[0] <= now]:
                    self.pool.remove(entry)
                    entry[2].close()
                while self.recent and self.recent[0] < now - POOL_AGE:
                    self.recent.popleft()
                missing = max(POOL_MIN, min(POOL_MAX, len(self.recent))) - len(self.pool)
                if missing > 0:
                    results = await asyncio.gather(*(self.dial_host() for _ in range(missing)),
                                                   return_exceptions=True)
                    failed = False
                    for result in results:
                        if isinstance(result, asyncio.CancelledError):
                            raise result
                        if isinstance(result, BaseException):
                            failed = True
                        else:
                            self.pool.append((time.monotonic() + POOL_AGE, *result))
                    if failed:
                        await asyncio.sleep(2)  # The Host is unreachable: don't hammer it.
                try:
                    await asyncio.wait_for(self.pool_wake.wait(), 0.5)
                except TimeoutError:
                    pass
                self.pool_wake.clear()
        finally:
            if self.pool_task is asyncio.current_task():
                self.pool_task = None
            if self.listener is None or time.monotonic() - self.last_use >= POOL_IDLE:
                for _, _, writer in self.pool:
                    writer.close()
                self.pool.clear()

    async def drain_pool(self):
        task, self.pool_task = self.pool_task, None
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        for _, _, writer in self.pool:
            abort(writer)
        self.pool.clear()
        self.recent.clear()
        self.last_use = 0.0

    async def serve_main(self, reader, writer):
        dest = None
        source = writer.get_extra_info("sockname")[0]
        try:
            async with asyncio.timeout(TIMEOUT):
                header = await reader.readexactly(37)
                if header[:4] != MAGIC or not hmac.compare_digest(header[4:36], self.token):
                    await send(writer, b"N")
                    return
                op = header[-1:]
                if op not in (b"P", b"T", b"U"):
                    return
                await send(writer, b"Y")
                if op == b"P":
                    return
                udp = op == b"U"
            if udp:
                self.count += 1
                return await relay_udp_host(reader, writer, source, self.meter)
            async with asyncio.timeout(TIMEOUT):
                try:
                    _, host, port = await read_target(reader)
                    dr, dest = await dial_destination(host, port, source)
                except Refused as exc:
                    await send(writer, bytes([exc.code]))
                    return
                await send(writer, b"\x00")
            self.count += 1
            await relay(dr, dest, reader, writer, meter=self.meter)
        finally:
            if dest:
                dest.close()
                if asyncio.current_task().cancelling():
                    abort(dest)

    async def web_connect(self, reader, writer, host, port, ready, forward=None):
        """The same-user HTTP listener already applied the caller's traffic policy."""
        if not self.listener or len(self.connections) >= CAPACITY:
            raise ConnectionError("Proxy is unavailable")
        task = asyncio.current_task()
        self.connections.add(task)
        remote = None
        try:
            async with asyncio.timeout(SETUP_BUDGET + 3 if self.role == "proxy" else TIMEOUT):
                target = address(host, port)
                if target[0] == 3 and not full_hostname(target[2:-2].decode("ascii")):
                    raise ValueError("Invalid hostname")
                paired = self.role == "end"
                if paired:
                    rr, remote = await self.remote(b"T", b"\x05\x01\x00" + target, wait=False)
                elif self.role == "proxy":
                    rr, remote = await self.upstream.connect(host, port)
                else:
                    raise ConnectionError("Proxy is stopped")
                if forward:
                    if paired:
                        await self.confirm(rr)
                else:
                    first = await ready()
                self.count += 1
            if forward:
                start = time.monotonic()
                stream = HttpStream(rr, remote, paired, self.meter)
                await forward(stream)
                if not paired:
                    self.upstream.record_transfer(remote.get_extra_info("peername")[0], stream.received, time.monotonic()-start)
            elif paired:
                await relay(reader, writer, rr, remote, confirm=self.confirm, meter=self.meter, initial=first)
            else:
                if first:
                    await send(remote, first)
                    self.meter.up += len(first)
                await pipe(reader, writer, rr, remote, self.meter, self.upstream)
        except ProxyRefused as exc:
            if exc.fault:
                self.last = str(exc)[:240]
            raise
        finally:
            self.connections.discard(task)
            if remote:
                remote.close()
                if task.cancelling():
                    abort(remote)

    async def serve_end(self, reader, writer):
        remote = udp = None
        direct = False
        direct_task = None
        try:
            async with asyncio.timeout(TIMEOUT * 2):
                ver, n = await reader.readexactly(2)
                if ver != 5:
                    return
                if 2 not in await reader.readexactly(n):
                    await send(writer, b"\x05\xff")
                    return
                await send(writer, b"\x05\x02")
                ver, n = await reader.readexactly(2)
                user = await reader.readexactly(n)
                password = await reader.readexactly((await reader.readexactly(1))[0])
                expected = self.socks_auth[0] + b"\0" + self.socks_auth[1]
                supplied = user + b"\0" + password
                app = hmac.compare_digest(supplied, b"\0".join(self.app_auth))
                if ver != 1 or not (hmac.compare_digest(supplied, expected) or (app and await check_user(writer))):
                    await send(writer, b"\x01\x01")
                    return
                await send(writer, b"\x01\x00")
                # Optimistic connect: tell the application it is connected as soon as the
                # request is on its way, so its first data (a TLS ClientHello, say) travels
                # with it. If the Host then refuses, the application sees the connection close.
                try:
                    req, host, port = await read_target(reader, udp=True)
                    policy = self.policy if app else None
                    path = await policy.identify(writer) if app else None
                    if app:
                        action = policy.program_route("udp", path) if req[1] == 3 else policy.route("tcp", host, path)
                        if action == "block":
                            raise Refused(2, "Blocked by the traffic policy.")
                        direct = action == "direct"
                    if direct and req[1] == 1:
                        rr, remote = await dial_destination(host, port, "0.0.0.0")
                    elif direct:
                        _, udp = await asyncio.get_running_loop().create_datagram_endpoint(
                            lambda: LocalUdp(policy, path), local_addr=(LOCAL_IP, 0), family=socket.AF_INET)
                    elif self.role == "proxy":
                        # Proxy server mode: wait for the proxy's answer, so a refusal
                        # reaches the application as a SOCKS5 error.
                        if req[1] == 3:
                            rr, remote, udp_relay = await self.upstream.udp_associate()
                            infos = await asyncio.get_running_loop().getaddrinfo(
                                udp_relay[0], udp_relay[1], family=socket.AF_INET, type=socket.SOCK_DGRAM)
                            udp_relay = infos[0][4]
                            if self.pin_upstream and udp_relay[0] not in self.upstream.ips:
                                # Only the proxy's own addresses stay off the virtual adapter:
                                # datagrams to another relay address would loop back here.
                                raise ProxyRefused(7, "The proxy's UDP relay is at another address, "
                                                      "which All programs mode can't use.", fault=False)
                            _, udp = await asyncio.get_running_loop().create_datagram_endpoint(
                                lambda: LocalUdp(policy, path), local_addr=(LOCAL_IP, 0), family=socket.AF_INET)
                        else:
                            rr, remote = await self.upstream.connect(host, port)
                    elif req[1] == 3:
                        # UDP waits for the Host's "Y": a Host without UDP support says nothing.
                        rr, remote = await self.remote(b"U")
                        _, udp = await asyncio.get_running_loop().create_datagram_endpoint(
                            lambda: LocalUdp(policy, path), local_addr=(LOCAL_IP, 0), family=socket.AF_INET)
                    else:
                        rr, remote = await self.remote(b"T", req, wait=False)
                    result = 0
                except Refused as exc:
                    result = exc.code
                except ProxyRefused as exc:
                    result = exc.code
                    if exc.fault:  # the proxy itself failed, not just this destination
                        self.last = str(exc)[:240]
                except (ValueError, OSError, EOFError) as exc:
                    self.last = str(exc)[:240]
                    result = 1
                port = udp.transport.get_extra_info("sockname")[1] if udp else 0
                await send(writer, socks_reply(result, port))
                if result != 0:
                    return
            self.count += 1
            if udp and app and (direct or policy.ip_mode != "all"):
                direct_task = asyncio.create_task(relay_udp_direct(udp))
            if direct and udp:
                while await reader.read(4096):
                    pass
            elif direct:
                await pipe(reader, writer, rr, remote)
            elif self.role == "proxy":
                if udp:
                    await relay_udp_upstream(reader, udp, rr, udp_relay, self.meter,
                                             self.policy.egress == "astrill")
                else:
                    await pipe(reader, writer, rr, remote, self.meter, self.upstream)
            elif udp:
                await relay_udp_local(reader, udp, rr, remote, self.meter)
            else:
                await relay(reader, writer, rr, remote, confirm=self.confirm, meter=self.meter)
        finally:
            if direct_task:
                direct_task.cancel()
                await asyncio.gather(direct_task, return_exceptions=True)
            if udp:
                udp.transport.close()
            if remote:
                remote.close()
                if asyncio.current_task().cancelling():
                    abort(remote)
