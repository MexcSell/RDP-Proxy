import asyncio
import hashlib
import hmac
import ipaddress
import secrets
import socket
import ssl
import struct

from identity import TLS_NAME, load, make_code, parse_code, save, server_context, server_identity

MAIN_PORT = 8443
LOCAL_PORT = 1080
LOCAL_IP = "127.0.0.1"
TIMEOUT = 12
CHUNK = 32768
CAPACITY = 128
MAGIC = b"PAP1"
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


async def read_target(reader):
    ver, cmd, reserved, kind = await reader.readexactly(4)
    if ver != 5 or reserved != 0:
        raise Refused(1, "Invalid SOCKS5 request.")
    if cmd != 1:
        raise Refused(7, "Only TCP CONNECT is supported.")
    if kind == 1:
        raw = await reader.readexactly(4)
        host = socket.inet_ntop(socket.AF_INET, raw)
    elif kind == 3:
        n = (await reader.readexactly(1))[0]
        name = await reader.readexactly(n)
        try:
            host = name.decode("ascii")
        except UnicodeError as exc:
            raise Refused(8, "Invalid target hostname.") from exc
        # An absolute DNS query also avoids the main computer's local search suffixes.
        labels = host.rstrip(".").split(".")
        if (len(labels) < 2 or len(host.rstrip(".")) > 253 or
            any(not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-"
                or any(not (c.isalnum() or c == "-") for c in label) for label in labels)):
            raise Refused(8, "A full Internet hostname is required.")
        host = host.rstrip(".") + "."
        raw = bytes([n]) + name
    else:
        raise Refused(8, "This proxy uses IPv4 Internet destinations.")
    port_bytes = await reader.readexactly(2)
    port = int.from_bytes(port_bytes, "big")
    if not port:
        raise Refused(1, "Invalid port.")
    return bytes((5, 1, 0, kind)) + raw + port_bytes, host, port


def public_target(ip, source):
    addr = ipaddress.IPv4Address(ip)
    return (addr.is_global and not addr.is_multicast and not addr.is_reserved
            and not addr.is_loopback and str(addr) != source)


async def dial_destination(host, port, source):
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, family=socket.AF_INET,
                                                            type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise Refused(4, "DNS lookup failed on the main computer.") from exc
    # Connect to the exact addresses checked here. Never resolve the hostname again.
    candidates = list(dict.fromkeys(info[4][0] for info in infos if public_target(info[4][0], source)))
    if not candidates:
        raise Refused(2, "The destination is outside the public IPv4 Internet.")
    for ip in candidates:
        try:
            return await asyncio.wait_for(asyncio.open_connection(ip, port, family=socket.AF_INET,
                                         local_addr=(source, 0)), 4)
        except (OSError, TimeoutError):
            continue
    raise Refused(5, "The destination could not be reached from the main computer.")


def socks_reply(code=0):
    return bytes((5, code, 0, 1)) + EMPTY_BIND


async def relay(plain_r, plain_w, tls_r, tls_w):
    # Explicit EOF records preserve TCP half-closes across TLS in each direction.
    async def to_tls():
        while True:
            data = await plain_r.read(CHUNK)
            await send(tls_w, struct.pack("!H", len(data)) + data)
            if not data:
                return

    async def from_tls():
        while True:
            n = int.from_bytes(await tls_r.readexactly(2), "big")
            if n == 0:
                if plain_w.can_write_eof():
                    plain_w.write_eof()
                    await plain_w.drain()
                return
            if n > CHUNK:
                raise ValueError("Invalid data frame.")
            await send(plain_w, await tls_r.readexactly(n))

    tasks = [asyncio.create_task(f()) for f in (to_tls, from_tls)]
    try:
        await asyncio.gather(*tasks)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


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
        self.last = ""
        # The local SOCKS5 port is used only by this program. A new password at each
        # launch keeps other programs and other users on this PC out of the tunnel.
        self.socks_auth = (b"pap", secrets.token_urlsafe(24).encode())

    def status(self):
        return {"role": self.role, "running": self.listener is not None,
                "paired": (self.folder / "end.bin").exists(), "completed": self.count,
                "active": len(self.connections), "last": self.last,
                "main": f"{self.main_ip}:{self.main_port}" if self.main_ip else "", "local": f"{LOCAL_IP}:{self.local_port}"}

    async def start(self, role, code=""):
        async with self.gate:
            if self.listener is not None:
                if role == self.role:
                    return self.status()
                raise ValueError("Stop the current role before starting another.")
            if not self.main_ip:
                raise ValueError("Enter the main computer's IPv4 address first (Edit addresses).")
            self.last, self.count = "", 0
            try:
                if role == "main":
                    identity = server_identity(self.folder)
                    self.context = server_context(identity, self.folder)
                    self.code = make_code(identity)
                    self.token = bytes.fromhex(identity["token"])
                    addr, port, handler = self.main_ip, self.main_port, self.serve_main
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
                else:
                    raise ValueError("Choose Main computer or End computer.")
                try:
                    tls_options = ({"ssl": self.context, "ssl_handshake_timeout": TIMEOUT,
                                    "ssl_shutdown_timeout": 2} if role == "main" else {})
                    self.listener = await asyncio.start_server(
                        lambda r, w: self.accept(handler, r, w), addr, port,
                        family=socket.AF_INET, start_serving=False, **tls_options)
                except OSError as exc:
                    if role == "main":
                        raise ValueError(f"Cannot listen on {addr}:{port}. Run Main on the Windows host or VM that owns {addr}, and check that the port is free.") from exc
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

    async def remote(self, op):
        writer = None
        stage = "connecting to the main computer"
        try:
            async with asyncio.timeout(TIMEOUT):
                reader, writer = await asyncio.open_connection(
                    self.main_ip, self.main_port, ssl=self.context, server_hostname=TLS_NAME,
                    ssl_handshake_timeout=TIMEOUT, ssl_shutdown_timeout=2, family=socket.AF_INET)
                stage = "verifying the pairing code"
                cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if not hmac.compare_digest(hashlib.sha256(cert).digest(), self.fingerprint):
                    raise ValueError("The main computer's certificate does not match the pairing code.")
                await send(writer, MAGIC + self.token + op)
                if await reader.readexactly(1) != b"Y":
                    raise ValueError("Main rejected this pairing code. Copy its current code.")
                return reader, writer
        except BaseException as exc:
            abort(writer)
            if isinstance(exc, TimeoutError) or getattr(exc, "winerror", None) == 121:
                raise ValueError(f"Connection timed out while {stage} at {self.main_ip}:{self.main_port}. Check network stability and whether Main is running, then try Start again.") from exc
            if isinstance(exc, (OSError, EOFError)) and not isinstance(exc, asyncio.CancelledError):
                raise ValueError(f"Could not reach the paired main computer at {self.main_ip}:{self.main_port}. Check Start, the inbound firewall rule, and any upstream port forward.") from exc
            raise

    async def serve_main(self, reader, writer):
        dest = None
        try:
            async with asyncio.timeout(TIMEOUT):
                header = await reader.readexactly(37)
                if header[:4] != MAGIC or not hmac.compare_digest(header[4:36], self.token):
                    await send(writer, b"N")
                    return
                op = header[-1:]
                if op not in (b"P", b"T"):
                    return
                await send(writer, b"Y")
                if op == b"P":
                    return
                try:
                    _, host, port = await read_target(reader)
                    dr, dest = await dial_destination(host, port, self.main_ip)
                except Refused as exc:
                    await send(writer, bytes([exc.code]))
                    return
                await send(writer, b"\x00")
            self.count += 1
            await relay(dr, dest, reader, writer)
        finally:
            if dest:
                dest.close()
                if asyncio.current_task().cancelling():
                    abort(dest)

    async def serve_end(self, reader, writer):
        remote = None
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
                if ver != 1 or not hmac.compare_digest(user + b"\0" + password, expected):
                    await send(writer, b"\x01\x01")
                    return
                await send(writer, b"\x01\x00")
                try:
                    req, _, _ = await read_target(reader)
                    rr, remote = await self.remote(b"T")
                    await send(remote, req)
                    result = (await rr.readexactly(1))[0]
                except Refused as exc:
                    result = exc.code
                except (ValueError, OSError, EOFError) as exc:
                    self.last = str(exc)[:240]
                    result = 1
                await send(writer, socks_reply(result))
                if result != 0:
                    return
            self.count += 1
            await relay(reader, writer, rr, remote)
        finally:
            if remote:
                remote.close()
                if asyncio.current_task().cancelling():
                    abort(remote)
