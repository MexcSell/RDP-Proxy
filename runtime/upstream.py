"""Proxy server mode: Local's traffic goes to a SOCKS5 or HTTP proxy instead of the Host.

The proxy's address, port, username and password are entered in the control panel and
saved encrypted (see split_app.py). This module speaks the client side of both protocols.
"""
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import secrets
import socket
import struct
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from windows_egress import open_upstream, AstrillUnavailable

KINDS = ("socks5", "http")
TIMEOUT = 12
# A fresh handshake may recover a stuck proxy connection. Keep the total below
# the local SOCKS listener (24s) and the packet helper (25s).
SETUP_BUDGET = 20
RETRY_AFTER = 8
HEAD_LIMIT = 16384

# Local Proxy and Host Proxy speak SOCKS5 with two private extensions, used only when both
# ends are this program. CHALLENGE is a login method: the Host Proxy sends a nonce, Local
# Proxy answers with its own nonce and a proof derived from the password, and the Host
# Proxy proves back that it knows the password too. The password never crosses the wire,
# and the same derivation gives the key for that session's UDP datagrams. DATAGRAMS is a
# command: a UDP association whose datagrams use the Host Proxy's UDP port (the same
# number as its TCP port), sealed with that key, with the TCP connection as the fallback.
CHALLENGE = 0x80
DATAGRAMS = 0x83
NONCE = 32


def login_keys(password, user, server_nonce, client_nonce):
    """(client proof key, server proof key, datagram key) for one login."""
    material = HKDF(algorithm=hashes.SHA256(), length=96, salt=server_nonce + client_nonce,
                    info=b"PAP Host Proxy 1\0" + user).derive(password)
    return material[:32], material[32:64], material[64:]


def proof(key, label):
    return hmac.new(key, label, hashlib.sha256).digest()


class ProxyRefused(Exception):
    """The proxy server refused a request. code is the SOCKS5 reply code to pass on.
    fault is True when the proxy itself failed (unreachable, login, wrong type), which the
    panel shows; a refused destination only fails that one connection."""

    def __init__(self, code, message, fault=True):
        super().__init__(message)
        self.code, self.fault = code, fault


def valid_host(host):
    """An IPv4 address or a DNS name for the proxy server, or None."""
    host = host.strip().rstrip(".")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        labels = host.split(".")
        if (not host or len(host) > 253 or
            any(not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-"
                or any(not (c.isascii() and (c.isalnum() or c == "-")) for c in label) for label in labels)):
            return None
        return host.lower()
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return None
    return str(ip)


def describe(kind):
    return "SOCKS5" if kind == "socks5" else "HTTP"


async def send(writer, data):
    writer.write(data)
    await writer.drain()


@dataclass
class Endpoint:
    latency: float = 0
    mbps: float = 0
    failures: int = 0
    until: float = 0
    busy: int = 0
    sampled: float = 0

    def cost(self):
        # Give unmeasured addresses one opportunity before preferring the
        # quickest healthy path. Bound the influence of large bulk transfers.
        return (self.latency + 0.03 * self.busy + 0.10 * self.failures) / (1 + min(1, self.mbps / 100))


class Upstream:
    """One configured proxy server. ips are its IPv4 addresses, resolved once at Start:
    All programs mode keeps exactly these addresses off the virtual adapter."""

    def __init__(self, kind, host, port, user="", password="", ips=()):
        if kind not in KINDS:
            raise ValueError("Choose SOCKS5 or HTTP.")
        self.kind, self.host, self.port = kind, host, port
        self.user, self.password = user, password
        self.ips = list(ips)
        self.challenge = False   # Local Proxy: log in to a Host Proxy without sending the password
        self.challenge_only = False  # ...and never fall back to the plain login (once one succeeded)
        self.legacy = False      # the Host Proxy took the plain login: an older version, without UDP
        self.verified = False    # a challenge login succeeded
        self.require_astrill = False
        self.stats = {}
        self.dials = 0
        self.prepare_tcp = False
        self.socks_fallback = False
        self._ready = {}
        self._preparing = set()
        self._active_setups = 0

    def _expire(self, writer):
        if self._ready.pop(writer, None):
            writer.close()

    def _store(self, reader, writer, destination=None):
        # A CONNECT stream is usable only for its exact destination. Other entries
        # have finished SOCKS authentication but have not issued CONNECT yet.
        expiry = asyncio.get_running_loop().call_later(10, self._expire, writer)
        self._ready[writer] = reader, destination, expiry

    def _take(self, host, port):
        for writer, (reader, destination, expiry) in tuple(self._ready.items()):
            if destination and destination != (host, port):
                continue
            expiry.cancel()
            del self._ready[writer]
            if writer.is_closing() or reader.at_eof() or reader.exception():
                writer.close()
                continue
            return reader, writer, destination is not None
        return None

    async def _prepare(self):
        writer = None
        try:
            async with asyncio.timeout(RETRY_AFTER):
                reader, writer = await self.dial()
                await self.socks_login(reader, writer)
            self._store(reader, writer)
            writer = None
        except (OSError, EOFError, ProxyRefused):
            pass  # Speculation must never fail an application connection.
        finally:
            if writer:
                writer.close()

    def _refill(self):
        if not self.prepare_tcp or self.kind != "socks5":
            return
        # Only refill after demand, never on an idle timer.
        if self._active_setups <= 1 and len(self._preparing) + len(self._ready) < 3:
            task = asyncio.create_task(self._prepare())
            self._preparing.add(task)
            task.add_done_callback(self._preparing.discard)

    async def close(self):
        self.prepare_tcp = False
        tasks = list(self._preparing)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for writer, (_, _, expiry) in self._ready.items():
            expiry.cancel()
            writer.close()
        self._ready.clear()

    def health(self):
        now = time.monotonic()
        return [{"ip": ip, "latency_ms": round(e.latency * 1000, 2), "mbps": round(e.mbps, 2),
                 "failures": e.failures, "cooldown": e.until > now}
                for ip in self.ips for e in [self.stats.get(ip, Endpoint())]]

    def record_transfer(self, ip, size, seconds):
        endpoint = self.stats.get(ip)
        if endpoint and size >= 256 * 1024 and seconds > 0:
            rate = 8 * size / seconds / 1_000_000
            endpoint.mbps = rate if not endpoint.mbps else 0.75 * endpoint.mbps + 0.25 * rate

    @property
    def label(self):
        if self.challenge:
            return f"Host Proxy {self.host}:{self.port}"
        return f"{describe(self.kind)} proxy {self.host}:{self.port}"

    async def resolve(self):
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                self.host, self.port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"The proxy server name {self.host} could not be found.") from exc
        self.ips = list(dict.fromkeys(info[4][0] for info in infos))
        return self.ips

    async def dial(self):
        """A TCP connection to the proxy server itself."""
        if not self.ips:
            await self.resolve()
        last = None
        now = time.monotonic()
        candidates = [(ip, self.stats.setdefault(ip, Endpoint())) for ip in self.ips]
        ready = [(ip, e) for ip, e in candidates if e.until <= now]
        if not ready and candidates:
            # Permit one probe if every address is cooling down.
            ready = [min(candidates, key=lambda item: item[1].until)]
            if ready[0][1].busy:
                raise ProxyRefused(1, "The proxy is recovering. Try again shortly.")
        ready.sort(key=lambda item: item[1].cost())
        self.dials += 1
        if len(ready) > 1 and self.dials % 16 == 0:
            # Periodically reassess a healthy alternative with a normal new connection.
            idle = [item for item in ready[1:] if not item[1].busy and not item[1].failures]
            if idle:
                sample = min(idle, key=lambda item: item[1].sampled)
                ready.remove(sample)
                ready.insert(0, sample)
        for ip, endpoint in ready:
            started = time.monotonic()
            remaining = 10 - (started - now)
            if remaining <= 0:
                break
            endpoint.busy += 1
            endpoint.sampled = started
            try:
                connection = await asyncio.wait_for(
                    open_upstream(ip, self.port, require_astrill=self.require_astrill),
                    min(remaining, 3 if len(ready) > 1 else 6))
                latency = time.monotonic() - started
                endpoint.latency = latency if not endpoint.latency else 0.75 * endpoint.latency + 0.25 * latency
                endpoint.failures = endpoint.until = 0
                return connection
            except AstrillUnavailable as exc:
                last = exc
            except (OSError, TimeoutError) as exc:
                endpoint.failures += 1
                endpoint.until = time.monotonic() + min(60, 2 ** min(6, endpoint.failures))
                last = exc
            finally:
                endpoint.busy -= 1
        if isinstance(last, AstrillUnavailable):
            raise ProxyRefused(1, str(last)) from last
        raise ProxyRefused(1, f"The {self.label} could not be reached. Check the address, the port "
                              f"and Local's network.") from last

    async def connect(self, host, port):
        self._active_setups += 1
        try:
            return await self._connect(host, port)
        finally:
            self._active_setups -= 1

    async def _connect(self, host, port):
        """Retry transient setup failures only. Never replay client data or dial direct."""
        host = host.rstrip(".")
        if self.kind == "socks5" or self.socks_fallback:
            request = b"\x05\x01\x00" + address(host, port)
        deadline = time.monotonic() + SETUP_BUDGET
        for attempt in range(2):
            writer = None
            use_socks = self.kind == "socks5" or (attempt == 1 and self.socks_fallback)
            phase = "connecting to the server"
            try:
                remaining = deadline - time.monotonic()
                # A stalled HTTP handshake gets one fresh connection on the same endpoint.
                first_wait = 4 if self.socks_fallback else RETRY_AFTER
                async with asyncio.timeout(remaining if attempt else min(first_wait, remaining)):
                    prepared = self._take(host, port) if not attempt else None
                    if prepared:
                        reader, writer, connected = prepared
                        if connected:
                            self._refill()
                            return reader, writer
                    else:
                        reader, writer = await self.dial()
                    if use_socks:
                        if not prepared:
                            phase = "negotiating the SOCKS5 login"
                            await self.socks_login(reader, writer)
                        phase = "waiting for SOCKS5 CONNECT"
                        await send(writer, request)
                        await read_reply(reader, self.label)
                    else:
                        phase = "waiting for HTTP CONNECT"
                        await self.http_connect(reader, writer, host, port)
                self._refill()
                return reader, writer
            except BaseException as exc:
                if writer is not None:
                    writer.close()
                transient = isinstance(exc, (TimeoutError, asyncio.IncompleteReadError, ConnectionError))
                if isinstance(exc, ProxyRefused):
                    # Explicit refusals, policy failures and login errors are final.
                    transient = isinstance(exc.__cause__, (TimeoutError, ConnectionError))
                if not transient:
                    raise
                if not attempt and time.monotonic() < deadline:
                    continue
                if isinstance(exc, ProxyRefused):
                    raise
                reason = "timed out" if isinstance(exc, TimeoutError) else "failed"
                raise ProxyRefused(1, f"The {self.label} {reason} while {phase} after two attempts.") from exc

    async def socks_login(self, reader, writer):
        """Log in. Returns the datagram key after a CHALLENGE login, otherwise None."""
        if self.challenge:
            # An older Host Proxy knows only the plain login. Once this Host Proxy has done the
            # challenge, the plain one isn't offered: nobody on the path can ask for the password.
            methods = bytes((CHALLENGE,)) if self.challenge_only else bytes((CHALLENGE, 2))
        else:
            methods = b"\x00\x02" if self.user else b"\x00"
        await send(writer, b"\x05" + bytes([len(methods)]) + methods)
        ver, method = await reader.readexactly(2)
        if ver != 5:
            raise ProxyRefused(1, f"{self.host}:{self.port} is not a SOCKS5 proxy. Check the proxy type.")
        if method == CHALLENGE and self.challenge:
            server_nonce, mine = await reader.readexactly(NONCE), secrets.token_bytes(NONCE)
            user = self.user.encode()
            client_key, server_key, datagram_key = login_keys(self.password.encode(), user, server_nonce, mine)
            await send(writer, b"\x01" + bytes([len(user)]) + user + mine + proof(client_key, b"client"))
            if (await reader.readexactly(2))[1] != 0:
                raise ProxyRefused(2, f"The {self.label} rejected the user name or password.")
            if not hmac.compare_digest(await reader.readexactly(32), proof(server_key, b"server")):
                raise ProxyRefused(1, f"The {self.label} does not know this password. Check the address and port.")
            self.legacy, self.verified = False, True
            return datagram_key
        if method == 2:
            self.legacy = self.challenge
            user, password = self.user.encode(), self.password.encode()
            await send(writer, b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
            if (await reader.readexactly(2))[1] != 0:
                raise ProxyRefused(2, f"The {self.label} rejected the username or password.")
        elif method == 0xFF and self.challenge_only:
            raise ProxyRefused(1, f"The {self.label} no longer offers the secure login it used before. "
                                  "If that PC now runs an older version, save the Host Proxy again under "
                                  "Edit Host Proxy to allow its plain login.")
        elif method == 0xFF and not self.user:
            raise ProxyRefused(2, f"The {self.label} needs a username and password.")
        elif method != 0:
            raise ProxyRefused(1, f"The {self.label} offered no login method this program supports.")

    async def http_connect(self, reader, writer, host, port):
        authority = f"{host}:{port}"
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
        if self.user:
            token = base64.b64encode(f"{self.user}:{self.password}".encode()).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {token}")
        await send(writer, ("\r\n".join(lines) + "\r\n\r\n").encode())
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except asyncio.LimitOverrunError as exc:
            raise ProxyRefused(1, f"The {self.label} sent an invalid answer.") from exc
        if len(head) > HEAD_LIMIT:
            raise ProxyRefused(1, f"The {self.label} sent an invalid answer.")
        status = head.split(b"\r\n", 1)[0].split(b" ", 2)
        if len(status) < 2 or not status[0].startswith(b"HTTP/"):
            raise ProxyRefused(1, f"{self.host}:{self.port} is not an HTTP proxy. Check the proxy type.")
        code = status[1]
        if code == b"200":
            return
        if code == b"407":
            raise ProxyRefused(2, f"The {self.label} rejected the username or password."
                                  if self.user else f"The {self.label} needs a username and password.")
        if self.socks_fallback and code in (b"502", b"503", b"504"):
            raise ConnectionError("HTTP proxy gateway unavailable")
        if code == b"403":
            raise ProxyRefused(2, f"The {self.label} refused the destination {authority}.", fault=False)
        raise ProxyRefused(5, f"The {self.label} could not connect to {authority} "
                              f"(HTTP {code.decode('ascii', 'replace')}).", fault=False)

    async def check(self):
        """At Start: the proxy answers and accepts the login (one test connection)."""
        reader, writer = await self.connect("1.1.1.1", 443)
        if self.prepare_tcp:
            self._store(reader, writer, ("1.1.1.1", 443))
        else:
            writer.close()

    async def udp_associate(self):
        """SOCKS5 UDP ASSOCIATE. Returns (control reader, control writer, relay address).
        The association lasts while the control connection stays open."""
        if self.kind != "socks5":
            raise ProxyRefused(7, "An HTTP proxy carries TCP only, so UDP (games, voice calls) "
                                  "can't go through it.", fault=False)
        reader, writer = await self.dial()
        try:
            async with asyncio.timeout(TIMEOUT):
                await self.socks_login(reader, writer)
                await send(writer, b"\x05\x03\x00\x01" + bytes(6))
                host, port = await read_reply(reader, self.label, udp=True)
        except BaseException as exc:
            writer.close()
            if isinstance(exc, TimeoutError):
                raise ProxyRefused(1, f"The {self.label} did not answer in time.") from exc
            if isinstance(exc, (asyncio.IncompleteReadError, ConnectionError)):
                raise ProxyRefused(1, f"The {self.label} closed the connection.") from exc
            raise
        # A server that answers 0.0.0.0 means "the address you reached me on".
        if host in ("0.0.0.0", "::"):
            host = writer.get_extra_info("peername")[0]
        return reader, writer, (host, port)

    async def datagram_associate(self):
        """Local Proxy: a UDP association on the Host Proxy. Returns (control reader,
        control writer, the Host Proxy's UDP address, session id, key). The session id is
        empty when the Host Proxy has no UDP port: the datagrams then travel as frames on the
        control connection, as they also do whenever UDP stops getting through."""
        if self.legacy:  # known from an earlier login; cleared when a login shows an update
            raise ProxyRefused(7, f"The {self.label} is an older version without UDP. "
                                  "Update the program on that PC.", fault=False)
        reader, writer = await self.dial()
        try:
            async with asyncio.timeout(TIMEOUT):
                key = await self.socks_login(reader, writer)
                if key is None:
                    raise ProxyRefused(7, f"The {self.label} is an older version without UDP. "
                                          "Update the program on that PC.", fault=False)
                await send(writer, bytes((5, DATAGRAMS, 0, 1)) + bytes(6))
                _, udp_port = await read_reply(reader, self.label, udp=True)
                sid = await reader.readexactly(8)
        except BaseException as exc:
            writer.close()
            if isinstance(exc, TimeoutError):
                raise ProxyRefused(1, f"The {self.label} did not answer in time.") from exc
            if isinstance(exc, (asyncio.IncompleteReadError, ConnectionError)):
                raise ProxyRefused(1, f"The {self.label} closed the connection.") from exc
            raise
        # The UDP port has the number this connection reached, on the same address: a router
        # that forwards port X to the Host Proxy's port Y does so for UDP too. The port in the
        # answer (Y) only says that UDP is available.
        relay = writer.get_extra_info("peername")[:2]
        return reader, writer, relay, sid if any(sid) and udp_port else b"", key


def address(host, port):
    try:
        return b"\x01" + socket.inet_aton(str(ipaddress.IPv4Address(host))) + struct.pack("!H", port)
    except ValueError:
        name = host.encode("idna")
        return b"\x03" + bytes([len(name)]) + name + struct.pack("!H", port)


SOCKS_ERRORS = {1: "a general failure", 2: "its rules", 3: "an unreachable network",
                4: "an unreachable host", 5: "a refused connection", 6: "an expired connection",
                7: "an unsupported command", 8: "an unsupported address type"}


async def read_reply(reader, label, udp=False):
    ver, rep, _, atyp = await reader.readexactly(4)
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif atyp == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("ascii", "replace")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        raise ProxyRefused(1, f"The {label} sent an invalid answer.")
    port = int.from_bytes(await reader.readexactly(2), "big")
    if ver != 5:
        raise ProxyRefused(1, f"The {label} sent an invalid answer.")
    if rep:
        what = "UDP" if udp else "the connection"
        raise ProxyRefused(rep if rep <= 8 else 1,
                           f"The {label} refused {what} ({SOCKS_ERRORS.get(rep, 'error ' + str(rep))}).",
                           fault=False)
    return host, port


class UpstreamUdp(asyncio.DatagramProtocol):
    """The socket that talks to the proxy server's UDP relay for one association."""

    def __init__(self, relay, deliver):
        self.relay, self.deliver, self.transport = relay, deliver, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        # Only the relay may answer; fragments (FRAG != 0) are dropped, as SOCKS5 allows.
        if addr[:2] == self.relay[:2] and len(data) > 3 and data[:3] == b"\0\0\0":
            self.deliver(data[3:])


