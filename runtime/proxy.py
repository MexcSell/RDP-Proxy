import asyncio
import base64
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

import h11
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from identity import TLS_NAME, load, make_code, parse_code, save, server_context, server_identity
from upstream import (CHALLENGE, DATAGRAMS, NONCE, ProxyRefused, UpstreamUdp, address, SETUP_BUDGET,
                      login_keys, proof)
from windows_egress import open_upstream, udp_endpoint, AstrillUnavailable
from traffic import TrafficPolicy
from peer import check_user
from routing import event, forward_http, parse_target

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
AUTH_DELAY = 1.0  # Host Proxy: seconds before answering a wrong login, to slow guessing
# Roles whose traffic leaves through an upstream.Upstream: Proxy (any SOCKS5 or HTTP proxy)
# and Local Proxy (a Host Proxy run by this program on another PC).
UPSTREAM_ROLES = ("proxy", "client")
AUTH_LIMIT, AUTH_WINDOW = 10, 60.0  # wrong logins per client IP within the window before it is refused


class Refused(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class HostTooOld(ValueError):
    """The Host closed the connection instead of answering an operation it doesn't know."""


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


async def read_target(reader, udp=False, datagrams=False):
    """Read a SOCKS5 request. Returns (request bytes, host, port); request[1] is the command:
    1 CONNECT, 3 UDP ASSOCIATE when udp=True, or DATAGRAMS when datagrams=True (for both,
    host and port may be zero)."""
    ver, cmd, reserved, kind = await reader.readexactly(4)
    if ver != 5 or reserved != 0:
        raise Refused(1, "Invalid SOCKS5 request.")
    if cmd != 1 and not (udp and cmd == 3) and not (datagrams and cmd == DATAGRAMS):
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

# The datagram path ("V" operation) carries the same association, but its datagrams travel
# between Local and the Host as UDP packets on the tunnel port instead of inside the TCP
# tunnel, so a lost packet delays only itself, as on a VPN's UDP mode. The TLS connection
# hands Local a fresh 256-bit key and session id, and still bounds the association.
# Each packet: session id (8) | counter (8) | AES-256-GCM(kind (1) + SOCKS5 UDP address +
# data) + tag (16). Each direction has its own nonces, and the receiver drops replays.
# Until a probe is answered, and for a datagram too big for one UDP packet, the TCP frames
# are used instead.
PROBE, ACK, DATA = 0, 1, 2
SEAL = 8 + 8 + 1 + 16           # bytes the datagram path adds to an association payload
# Largest sealed packet. Bigger ones would be split into IP fragments, which NAT routers and
# firewalls often drop; those datagrams use the TCP frames instead. Games, calls and QUIC fit.
UDP_PACKET = 1400
REPLAY_WINDOW = 1024            # late packets accepted, as long as each arrives only once
UDP_SOCKET_BUFFER = 4 << 20     # roomy socket buffers absorb bursts instead of dropping them
KEEPALIVE = 10.0                # Local probes this often, which also keeps NAT mappings open
PATH_LOST = 35.0                # no answer for this long: back to the TCP frames
OLD_HOST_RETRY = 300.0          # after a Host without the datagram path, use "U" this long


def tune(transport):
    sock = transport.get_extra_info("socket")
    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        with contextlib.suppress(OSError, AttributeError):
            sock.setsockopt(socket.SOL_SOCKET, option, UDP_SOCKET_BUFFER)


class Sealer:
    """AES-256-GCM for one association's datagrams. direction: 0 on Local, 1 on the Host."""
    def __init__(self, key, sid, direction):
        self.aead, self.sid = AESGCM(key), sid
        self.mine, self.theirs = struct.pack("!I", direction), struct.pack("!I", 1 - direction)
        self.counter = self.top = self.seen = 0

    def seal(self, kind, payload):
        self.counter += 1
        counter = self.counter.to_bytes(8, "big")
        return self.sid + counter + self.aead.encrypt(self.mine + counter, bytes((kind,)) + payload, self.sid)

    def open(self, packet):
        """(kind, payload) of an authentic packet not seen before, otherwise None."""
        if len(packet) < SEAL or packet[:8] != self.sid:
            return None
        n = int.from_bytes(packet[8:16], "big")
        if n == 0 or (n <= self.top and (self.top - n >= REPLAY_WINDOW or self.seen >> (self.top - n) & 1)):
            return None
        try:
            plain = self.aead.decrypt(self.theirs + packet[8:16], packet[16:], self.sid)
        except InvalidTag:
            return None
        if n > self.top:
            shift = n - self.top
            self.seen = (self.seen << shift | 1) & ((1 << REPLAY_WINDOW) - 1) if shift < REPLAY_WINDOW else 1
            self.top = n
        else:
            self.seen |= 1 << (self.top - n)
        return plain[0], plain[1:]


class HostPort(asyncio.DatagramProtocol):
    """The Host's UDP tunnel port on one of its addresses, shared by the associations whose
    TLS connection arrived on that address."""
    def __init__(self, channels):
        self.channels, self.transport = channels, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        channel = self.channels.get(data[:8])
        if channel is not None:
            channel.received(data, addr)

    def error_received(self, exc):
        pass  # An ICMP error about one Local must not close the shared port.


class HostChannel:
    """The Host's end of one association's datagram path."""
    def __init__(self, port, key, sid):
        self.port, self.sealer = port, Sealer(key, sid, 1)
        self.peer = None        # Local's address as last seen; a NAT may change it
        self.active = False     # Local's latest datagram came by UDP: answer the same way
        self.deliver = None

    def received(self, packet, addr):
        opened = self.sealer.open(packet)
        if opened is None:
            return
        kind, payload = opened
        self.peer = addr
        if kind == PROBE and self.deliver is not None:  # answer once the relay is ready
            self.port.transport.sendto(self.sealer.seal(ACK, payload[:16]), addr)
        elif kind == DATA and self.deliver is not None:
            self.active = True
            self.deliver(payload)

    def send(self, payload):
        """Send one datagram to Local by UDP; False when it has to use the TCP frames."""
        if (not self.active or self.peer is None or len(payload) + SEAL > UDP_PACKET
                or self.port.transport.is_closing()):
            return False
        self.port.transport.sendto(self.sealer.seal(DATA, payload), self.peer)
        return True


class LocalChannel(asyncio.DatagramProtocol):
    """Local's end of one association's datagram path."""
    def __init__(self, key, sid, host):
        self.sealer, self.host = Sealer(key, sid, 0), host
        self.transport = self.deliver = None
        self.ready = asyncio.Event()    # the Host answers: datagrams may use UDP
        self.answered = 0.0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        opened = self.sealer.open(data)
        if opened is None:
            return
        kind, payload = opened
        self.answered = time.monotonic()
        if kind == ACK:
            self.ready.set()
        elif kind == DATA and self.deliver is not None:
            self.deliver(payload)

    def error_received(self, exc):
        pass  # For example ICMP port unreachable while UDP is blocked: keep probing.

    def send(self, payload):
        """Send one datagram to the Host by UDP; False when it has to use the TCP frames."""
        if not self.ready.is_set() or len(payload) + SEAL > UDP_PACKET or self.transport.is_closing():
            return False
        self.transport.sendto(self.sealer.seal(DATA, payload), self.host)
        return True

    async def keep(self):
        """Probe until the Host answers, then keep the path and any NAT mapping alive.
        When the answers stop, datagrams go back to the TCP frames until they resume."""
        delay = 0.1
        while True:
            self.transport.sendto(self.sealer.seal(PROBE, b""), self.host)
            await asyncio.sleep(delay)
            if self.ready.is_set():
                if time.monotonic() - self.answered > PATH_LOST:
                    self.ready.clear()
                    delay = 0.5
                else:
                    delay = KEEPALIVE
            else:
                delay = min(delay * 2, KEEPALIVE)

    async def check(self, seconds):
        """True when the Host answers a probe within seconds."""
        task = asyncio.create_task(self.keep())
        try:
            async with asyncio.timeout(seconds):
                await self.ready.wait()
            return True
        except TimeoutError:
            return False
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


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
    def __init__(self, reply, peers):
        self.reply, self.peers = reply, peers

    def datagram_received(self, data, addr):
        # Like a port-restricted NAT: only endpoints this association sent to may answer.
        if (addr[0], addr[1]) not in self.peers or len(data) > 0xFFFF - 7:
            return
        self.reply(b"\x01" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1]) + data)


async def relay_udp_local(control, udp, tls_r, tls_w, meter=None, channel=None):
    """Carry one association until the SOCKS client closes its TCP connection. With a
    datagram path (channel), datagrams use UDP to the Host whenever the Host answers."""
    meter = meter or Meter()

    def deliver(payload):
        meter.down += len(payload)
        if udp.peer is not None:
            udp.transport.sendto(b"\0\0\0" + payload, udp.peer)

    async def up():
        while True:
            payload = await udp.queue.get()
            if channel is None or not channel.send(payload):
                await send(tls_w, struct.pack("!H", len(payload)) + payload)
            meter.up += len(payload)

    async def down():
        while n := int.from_bytes(await tls_r.readexactly(2), "big"):
            deliver(await tls_r.readexactly(n))

    async def hold():
        while await control.read(4096):
            pass

    jobs = [up, down, hold]
    if channel is not None:
        channel.deliver = deliver
        jobs.append(channel.keep)
    tasks = [asyncio.create_task(f()) for f in jobs]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        with contextlib.suppress(OSError, RuntimeError):
            await send(tls_w, b"\0\0")  # End of association.
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def relay_udp_host(reader, writer, source, meter=None, channel=None):
    """Carry one association on the Host. Datagrams from Local arrive in the TCP frames or,
    with a datagram path (channel), by UDP; answers go back the way Local last sent."""
    meter = meter or Meter()
    loop = asyncio.get_running_loop()
    peers = collections.OrderedDict()
    names, waiting, lookups = {}, {}, set()
    last = loop.time()

    def reply(payload):
        if channel is None or not channel.send(payload):
            if writer.transport.get_write_buffer_size() > UDP_BUFFER:
                return  # The tunnel is backed up: drop, as a congested network would.
            writer.write(struct.pack("!H", len(payload)) + payload)
        meter.up += len(payload)

    transport, _ = await loop.create_datagram_endpoint(
        lambda: HostUdp(reply, peers), local_addr=(source, 0), family=socket.AF_INET)

    async def lookup(host):
        try:
            async with asyncio.timeout(5):
                infos = await loop.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
            if len(names) > 256:
                names.clear()
            names[host] = infos[0][4][0]
        except (OSError, TimeoutError, IndexError):
            pass
        for payload in waiting.pop(host, ()):
            if host in names:
                forward(payload)

    def forward(payload):
        nonlocal last
        last = loop.time()
        try:
            if payload[0] == 1:
                ip, rest = socket.inet_ntop(socket.AF_INET, payload[1:5]), payload[5:]
            elif payload[0] == 3:
                size = payload[1]
                host = full_hostname(payload[2:2 + size].decode("ascii"))
                rest = payload[2 + size:]
                if host is None:
                    return
                ip = names.get(host)
                if ip is None:
                    # Resolve once per name; datagrams meanwhile wait (a few) for the answer.
                    if host not in waiting:
                        if len(waiting) >= 16:
                            return
                        waiting[host] = []
                        task = asyncio.create_task(lookup(host))
                        lookups.add(task)
                        task.add_done_callback(lookups.discard)
                    if len(waiting[host]) < 16:
                        waiting[host].append(payload)
                    return
            else:
                return
            port, data = int.from_bytes(rest[:2], "big"), rest[2:]
        except (IndexError, UnicodeError, OSError):
            return
        # The same rule as TCP: public IPv4 only, never the Host itself. Endpoints already
        # in peers passed this check, so a stream of datagrams is checked once.
        if len(rest) < 2 or not port:
            return
        if (ip, port) not in peers and not public_target(ip, source):
            return
        peers[(ip, port)] = True
        peers.move_to_end((ip, port))
        if len(peers) > UDP_PEERS:
            peers.popitem(last=False)
        transport.sendto(data, (ip, port))

    def arrived(payload):
        meter.down += len(payload)
        forward(payload)

    async def frames():
        while n := int.from_bytes(await reader.readexactly(2), "big"):
            payload = await reader.readexactly(n)
            if channel is not None and len(payload) + SEAL <= UDP_PACKET:
                channel.active = False  # Local is using the TCP frames: answer there too.
            arrived(payload)

    if channel is not None:
        channel.deliver = arrived
    reading = asyncio.create_task(frames())
    try:
        # The association ends when Local ends it or after UDP_IDLE s without datagrams.
        while (idle := loop.time() - last) < UDP_IDLE:
            done, _ = await asyncio.wait({reading}, timeout=UDP_IDLE - idle)
            if done:
                reading.result()
                return
    finally:
        if channel is not None:
            channel.deliver = None
        for task in (reading, *lookups):
            task.cancel()
        await asyncio.gather(reading, *lookups, return_exceptions=True)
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
        self.host_proxy = None               # Host Proxy: {"port", "user", "password"}
        self.auth_failures = {}              # Host Proxy: client IP -> times of wrong logins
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
        # The datagram path: on the Host, the UDP tunnel port per local address and the
        # associations using it; on Local, when to try the "V" operation again.
        self.udp_ports = {}
        self.channels = {}
        self.udp_gate = asyncio.Lock()
        self.datagrams_after = 0.0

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
            if role == "client" and self.upstream is None:
                raise ValueError("Enter the Host Proxy first (Edit Host Proxy).")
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
                elif role in UPSTREAM_ROLES:
                    try:
                        if not getattr(self.upstream, "udp_only", False):
                            await self.upstream.check()
                    except ProxyRefused as exc:
                        # A proxy that only refuses the test destination still works.
                        if exc.fault:
                            raise ValueError(str(exc)) from exc
                    addr, port, handler = LOCAL_IP, self.local_port, self.serve_end
                elif role == "server":
                    if not self.host_proxy:
                        raise ValueError("Save the port and login first (Edit port and login).")
                    addr, port, handler = LISTEN_ALL, self.host_proxy["port"], self.serve_public
                else:
                    raise ValueError("Choose Host, Local, Proxy, Host Proxy or Local Proxy.")
                try:
                    tls_options = ({"ssl": self.context, "ssl_handshake_timeout": TIMEOUT,
                                    "ssl_shutdown_timeout": 2} if role == "main" else {})
                    self.listener = await asyncio.start_server(
                        lambda r, w: self.accept(handler, r, w), addr, port,
                        family=socket.AF_INET, start_serving=False, **tls_options)
                except OSError as exc:
                    if role in ("main", "server"):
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
        for port in self.udp_ports.values():
            port.transport.close()
        self.udp_ports.clear()
        self.channels.clear()
        self.datagrams_after = 0.0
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
                    raise HostTooOld("The Host closed the connection. Update the Host to this version.") from exc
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
                if op not in (b"P", b"T", b"U", b"V"):
                    return
                await send(writer, b"Y")
                if op == b"P":
                    return
                udp = op in (b"U", b"V")
            if udp:
                self.count += 1
                channel = None
                if op == b"V":
                    channel, key = await self.host_channel(source)
                try:
                    if op == b"V":
                        # Offer the datagram path: a fresh key and session id, or 0 without one.
                        await send(writer, b"\x01" + channel.sealer.sid + key if channel else b"\x00")
                    return await relay_udp_host(reader, writer, source, self.meter, channel)
                finally:
                    if channel is not None:
                        self.channels.pop(channel.sealer.sid, None)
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

    def locked_out(self, ip):
        now = time.monotonic()
        times = [t for t in self.auth_failures.get(ip, ()) if now - t < AUTH_WINDOW]
        if times:
            self.auth_failures[ip] = times
        else:
            self.auth_failures.pop(ip, None)
        return len(times) >= AUTH_LIMIT

    def failed_login(self, ip):
        if len(self.auth_failures) > 4096:
            self.auth_failures.clear()  # bounded memory; the limit is a brake, not a ban list
        self.auth_failures.setdefault(ip, []).append(time.monotonic())

    def login_matches(self, user, password, login):
        expected = (login["user"] + "\0" + login["password"]).encode()
        return hmac.compare_digest(user + b"\0" + password, expected)

    async def serve_public(self, reader, writer):
        """Host Proxy: SOCKS5 or HTTP from other computers, with the saved login.
        Like the Host, it reaches only public IPv4 destinations, never this PC or its LAN,
        and each connection leaves from the address the client connected to."""
        login = self.host_proxy
        source = writer.get_extra_info("sockname")[0]
        if ipaddress.IPv4Address(source).is_loopback:
            source = "0.0.0.0"  # A client on this PC: leave by normal routing, not loopback.
        client = writer.get_extra_info("peername")[0]
        if self.locked_out(client):
            return  # Too many wrong logins from this address in the last minute.
        async with asyncio.timeout(TIMEOUT):
            first = await reader.readexactly(1)
        if first == b"\x05":
            return await self.serve_public_socks(reader, writer, source, login, client)
        return await self.serve_public_http(first, reader, writer, source, login, client)

    async def challenge_login(self, reader, writer, login, client):
        """Local Proxy's CHALLENGE login (see upstream.py). Returns the session's datagram key,
        or None when the connection is to end: a wrong login, or an address locked out."""
        nonce = secrets.token_bytes(NONCE)
        await send(writer, bytes((5, CHALLENGE)) + nonce)
        ver, n = await reader.readexactly(2)
        user = await reader.readexactly(n)
        theirs, supplied = await reader.readexactly(NONCE), await reader.readexactly(32)
        if self.locked_out(client):
            return None  # Checked again here: connections opened in advance get no extra guesses.
        expected = login["user"].encode()
        client_key, server_key, key = login_keys(login["password"].encode(), expected, nonce, theirs)
        same_user = hmac.compare_digest(user, expected)
        same_proof = hmac.compare_digest(supplied, proof(client_key, b"client"))
        if ver != 1 or not (same_user and same_proof):
            self.failed_login(client)
            await asyncio.sleep(AUTH_DELAY)
            await send(writer, b"\x01\x01")
            return None
        await send(writer, b"\x01\x00" + proof(server_key, b"server"))
        return key

    async def serve_public_socks(self, reader, writer, source, login, client):
        dest = channel = None
        try:
            async with asyncio.timeout(TIMEOUT):
                n = (await reader.readexactly(1))[0]
                methods = await reader.readexactly(n)
                key = None
                if CHALLENGE in methods:
                    # Local Proxy: the password stays off the wire and UDP gets a key.
                    if (key := await self.challenge_login(reader, writer, login, client)) is None:
                        return
                elif 2 in methods:
                    await send(writer, b"\x05\x02")
                    ver, n = await reader.readexactly(2)
                    user = await reader.readexactly(n)
                    password = await reader.readexactly((await reader.readexactly(1))[0])
                    if self.locked_out(client):
                        return  # Checked again here: connections opened in advance get no extra guesses.
                    if ver != 1 or not self.login_matches(user, password, login):
                        self.failed_login(client)
                        await asyncio.sleep(AUTH_DELAY)
                        await send(writer, b"\x01\x01")
                        return
                    await send(writer, b"\x01\x00")
                else:
                    await send(writer, b"\x05\xff")   # a login is always required
                    return
                try:
                    # TCP CONNECT, and Local Proxy's DATAGRAMS. Standard UDP ASSOCIATE is
                    # answered "command not supported".
                    req, host, port = await read_target(reader, datagrams=key is not None)
                    if req[1] == 1:
                        dr, dest = await dial_destination(host, port, source)
                except Refused as exc:
                    await send(writer, socks_reply(exc.code))
                    return
                if req[1] == DATAGRAMS:
                    # The UDP port has the TCP port's number, on the address this connection
                    # arrived on, so the port forward that brought it can cover UDP too.
                    # Without it (port 0, no session id) the datagrams travel as TCP frames.
                    channel, _ = await self.host_channel(writer.get_extra_info("sockname")[0], key)
            if req[1] == DATAGRAMS:
                try:
                    async with asyncio.timeout(TIMEOUT):
                        udp_port = self.listener.sockets[0].getsockname()[1] if channel else 0
                        await send(writer, b"\x05\x00\x00\x01" + bytes(4) + struct.pack("!H", udp_port)
                                   + (channel.sealer.sid if channel else bytes(8)))
                    self.count += 1
                    return await relay_udp_host(reader, writer, source, self.meter, channel)
                finally:
                    if channel is not None:  # also when the answer above could not be sent
                        self.channels.pop(channel.sealer.sid, None)
            async with asyncio.timeout(TIMEOUT):
                await send(writer, socks_reply(0))
            self.count += 1
            # Like the Host: up is what this PC sends to the client, down what it receives.
            await pipe(dr, dest, reader, writer, self.meter)
        finally:
            if dest:
                dest.close()
                if asyncio.current_task().cancelling():
                    abort(dest)

    async def serve_public_http(self, first, reader, writer, source, login, peer):
        client = h11.Connection(h11.SERVER)
        client.receive_data(first)
        dest = None

        async def answer(status, reason, headers=()):
            # IDLE: the request itself was malformed; h11 still allows an error response.
            if client.our_state in (h11.SEND_RESPONSE, h11.IDLE):
                await send(writer, client.send(h11.Response(status_code=status, reason=reason, headers=[
                    *headers, (b"content-length", b"0"), (b"connection", b"close")])))

        try:
            async with asyncio.timeout(TIMEOUT):
                req = await event(client, reader)
                if not isinstance(req, h11.Request):
                    return
                supplied = [v for k, v in req.headers if k == b"proxy-authorization"]
                if supplied and self.locked_out(peer):
                    return
                try:
                    scheme, _, encoded = supplied[0].partition(b" ")
                    user, _, password = base64.b64decode(encoded.strip(), validate=True).partition(b":")
                    ok = len(supplied) == 1 and scheme.lower() == b"basic" and self.login_matches(user, password, login)
                except (IndexError, ValueError):
                    ok = False
                if not ok:
                    if supplied:
                        self.failed_login(peer)
                        await asyncio.sleep(AUTH_DELAY)
                    return await answer(407, b"Proxy Authentication Required",
                                        [(b"proxy-authenticate", b'Basic realm="proxy"')])
                target, port = parse_target(req)
                if any(k == b"upgrade" for k, _ in req.headers):
                    raise ValueError("Upgrades are not supported.")
                host = target.hostname
                try:
                    ipaddress.IPv4Address(host)
                except ValueError:
                    host = full_hostname(host)
                    if host is None:
                        raise Refused(8, "A full Internet hostname is required.")
                dr, dest = await dial_destination(host, port, source)
            self.count += 1
            if req.method == b"CONNECT":
                await send(writer, client.send(h11.Response(status_code=200, reason=b"Connection Established", headers=[])))
                extra, _ = client.trailing_data
                if extra:
                    await send(dest, extra)
                    self.meter.down += len(extra)
                return await pipe(dr, dest, reader, writer, self.meter)
            stream = HttpStream(reader, writer, False, self.meter)   # counts the client side
            await forward_http(req, target, client, stream, stream, dr, dest)
        except Refused as exc:
            await answer(403 if exc.code == 2 else 502, b"Forbidden" if exc.code == 2 else b"Bad Gateway")
        except (ValueError, UnicodeError, h11.ProtocolError):
            with contextlib.suppress(h11.ProtocolError):
                await answer(400, b"Bad Request")
        finally:
            if dest:
                dest.close()
                if asyncio.current_task().cancelling():
                    abort(dest)

    async def host_channel(self, source, key=None):
        """A datagram path on the UDP port with the tunnel's TCP port number, on the address
        the tunnel arrived on, so a port forward of TCP and UDP 8443 covers both. (None, b"")
        when that UDP port can't be opened. key: a fresh one unless the login gave one."""
        async with self.udp_gate:
            port = self.udp_ports.get(source)
            if port is None or port.transport.is_closing():
                try:
                    transport, port = await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: HostPort(self.channels), family=socket.AF_INET,
                        local_addr=(source, self.listener.sockets[0].getsockname()[1]))
                except (OSError, AttributeError, IndexError):
                    return None, b""
                tune(transport)
                self.udp_ports[source] = port
        key, sid = key or secrets.token_bytes(32), secrets.token_bytes(8)
        while sid in self.channels:
            sid = secrets.token_bytes(8)
        channel = self.channels[sid] = HostChannel(port, key, sid)
        return channel, key

    async def open_udp(self):
        """Open a UDP association on the Host: (reader, writer, datagram path or None).
        A Host without the datagram path gets the older "U" operation."""
        if time.monotonic() >= self.datagrams_after:
            try:
                reader, writer = await self.remote(b"V")
            except HostTooOld:
                self.datagrams_after = time.monotonic() + OLD_HOST_RETRY
            else:
                try:
                    async with asyncio.timeout(TIMEOUT):
                        offer = await reader.readexactly(1)
                        sid, key = (await reader.readexactly(8), await reader.readexactly(32)) if offer == b"\x01" else (b"", b"")
                except BaseException:
                    abort(writer)
                    raise
                channel = None
                if sid:
                    host = (self.main_ip, self.main_port)
                    try:
                        transport, channel = await udp_endpoint(lambda: LocalChannel(key, sid, host), host,
                                                                self.policy.egress == "astrill")
                        tune(transport)
                    except OSError:
                        channel = None  # The TCP frames still carry the association.
                return reader, writer, channel
        reader, writer = await self.remote(b"U")
        return reader, writer, None

    async def web_connect(self, reader, writer, host, port, ready, forward=None):
        """The same-user HTTP listener already applied the caller's traffic policy."""
        if not self.listener or len(self.connections) >= CAPACITY:
            raise ConnectionError("Proxy is unavailable")
        task = asyncio.current_task()
        self.connections.add(task)
        remote = None
        try:
            async with asyncio.timeout(SETUP_BUDGET + 3 if self.role in UPSTREAM_ROLES else TIMEOUT):
                target = address(host, port)
                if target[0] == 3 and not full_hostname(target[2:-2].decode("ascii")):
                    raise ValueError("Invalid hostname")
                paired = self.role == "end"
                if paired:
                    rr, remote = await self.remote(b"T", b"\x05\x01\x00" + target, wait=False)
                elif self.role in UPSTREAM_ROLES:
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
        remote = udp = channel = None
        direct = False
        direct_task = None
        try:
            async with asyncio.timeout(TIMEOUT * 2):
                ver, n = await reader.readexactly(2)
                if ver != 5:
                    return
                methods = await reader.readexactly(n)
                # Local Proxy: apps of this Windows user need no login, as on the HTTP listener,
                # so no app asks for one, even an app that also offers a login. The traffic
                # filters still apply. This program's own clients offer only the login.
                if self.role == "client" and 0 in methods and await check_user(writer):
                    await send(writer, b"\x05\x00")
                    app = True
                elif 2 in methods:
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
                else:
                    await send(writer, b"\x05\xff")
                    return
                # Optimistic connect: tell the application it is connected as soon as the
                # request is on its way, so its first data (a TLS ClientHello, say) travels
                # with it. If the Host then refuses, the application sees the connection close.
                try:
                    req, host, port = await read_target(reader, udp=True)
                    policy = self.policy if app else None
                    path = await policy.identify(writer) if app else None
                    if app:
                        action = (policy.program_route("udp", path) if req[1] == 3
                                  else await policy.resolve_route("tcp", host, path) if self.role == "client"
                                  else policy.route("tcp", host, path))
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
                    elif self.role == "client":
                        if req[1] == 3:
                            # Local Proxy: sealed datagrams to the Host Proxy's UDP port, with
                            # the control connection carrying them whenever UDP doesn't get through.
                            rr, remote, far, sid, key = await self.upstream.datagram_associate()
                            if sid:
                                try:
                                    transport, channel = await udp_endpoint(
                                        lambda: LocalChannel(key, sid, far), far, self.policy.egress == "astrill")
                                    tune(transport)
                                except OSError:
                                    channel = None
                            _, udp = await asyncio.get_running_loop().create_datagram_endpoint(
                                lambda: LocalUdp(policy, path), local_addr=(LOCAL_IP, 0), family=socket.AF_INET)
                        else:
                            rr, remote = await self.upstream.connect(host, port)
                    elif req[1] == 3:
                        # UDP waits for the Host's "Y": a Host without UDP support says nothing.
                        rr, remote, channel = await self.open_udp()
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
            elif self.role == "client" and not udp:
                await pipe(reader, writer, rr, remote, self.meter, self.upstream)
            elif udp:
                # Local through the Host, and Local Proxy: the same frames and datagram path.
                await relay_udp_local(reader, udp, rr, remote, self.meter, channel)
            else:
                await relay(reader, writer, rr, remote, confirm=self.confirm, meter=self.meter)
        finally:
            if direct_task:
                direct_task.cancel()
                await asyncio.gather(direct_task, return_exceptions=True)
            if udp:
                udp.transport.close()
            if channel is not None:
                channel.transport.close()
            if remote:
                remote.close()
                if asyncio.current_task().cancelling():
                    abort(remote)
