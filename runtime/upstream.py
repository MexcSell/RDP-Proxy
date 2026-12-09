"""Proxy server mode: Local's traffic goes to a SOCKS5 or HTTP proxy instead of the Host.

The proxy's address, port, username and password are entered in the control panel and
saved encrypted (see split_app.py). This module speaks the client side of both protocols.
"""
import asyncio
import base64
import ipaddress
import socket
import struct

KINDS = ("socks5", "http")
TIMEOUT = 12
HEAD_LIMIT = 16384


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


class Upstream:
    """One configured proxy server. ips are its IPv4 addresses, resolved once at Start:
    All programs mode keeps exactly these addresses off the virtual adapter."""

    def __init__(self, kind, host, port, user="", password="", ips=()):
        if kind not in KINDS:
            raise ValueError("Choose SOCKS5 or HTTP.")
        self.kind, self.host, self.port = kind, host, port
        self.user, self.password = user, password
        self.ips = list(ips)

    @property
    def label(self):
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
        for ip in self.ips:
            try:
                return await asyncio.wait_for(asyncio.open_connection(ip, self.port, family=socket.AF_INET), 6)
            except (OSError, TimeoutError) as exc:
                last = exc
        raise ProxyRefused(1, f"The {self.label} could not be reached. Check the address, the port "
                              f"and Local's network.") from last

    async def connect(self, host, port):
        """A stream to host:port through the proxy, ready for the application's data."""
        host = host.rstrip(".")
        reader, writer = await self.dial()
        try:
            async with asyncio.timeout(TIMEOUT):
                if self.kind == "socks5":
                    await self.socks_login(reader, writer)
                    await send(writer, b"\x05\x01\x00" + address(host, port))
                    await read_reply(reader, self.label)
                else:
                    await self.http_connect(reader, writer, host, port)
        except BaseException as exc:
            writer.close()
            if isinstance(exc, TimeoutError):
                raise ProxyRefused(1, f"The {self.label} did not answer in time.") from exc
            if isinstance(exc, (asyncio.IncompleteReadError, ConnectionError)):
                raise ProxyRefused(1, f"The {self.label} closed the connection.") from exc
            raise
        return reader, writer

    async def socks_login(self, reader, writer):
        methods = b"\x00\x02" if self.user else b"\x00"
        await send(writer, b"\x05" + bytes([len(methods)]) + methods)
        ver, method = await reader.readexactly(2)
        if ver != 5:
            raise ProxyRefused(1, f"{self.host}:{self.port} is not a SOCKS5 proxy. Check the proxy type.")
        if method == 2:
            user, password = self.user.encode(), self.password.encode()
            await send(writer, b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
            if (await reader.readexactly(2))[1] != 0:
                raise ProxyRefused(2, f"The {self.label} rejected the username or password.")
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
        if code == b"403":
            raise ProxyRefused(2, f"The {self.label} refused the destination {authority}.", fault=False)
        raise ProxyRefused(5, f"The {self.label} could not connect to {authority} "
                              f"(HTTP {code.decode('ascii', 'replace')}).", fault=False)

    async def check(self):
        """At Start: the proxy answers and accepts the login (one test connection)."""
        _, writer = await self.connect("1.1.1.1", 443)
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
