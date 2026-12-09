"""Application-layer routing on the end PC. Both listeners stay on loopback."""
import asyncio
import contextlib
import ipaddress
import socket
import struct
from urllib.parse import urlsplit

import h11

from peer import same_user

HOST = "127.0.0.1"
PORT = 18768
MAX_CLIENTS = 128
PAC = """function FindProxyForURL(url, host) {
    host = host.toLowerCase().replace(/\\.$/, "");
    if (DIRECT_MATCH host === "localhost" || host === "127.0.0.1" ||
        host === "[::1]" || host === "::1") return "DIRECT";
    if (/^https?:/i.test(url)) return "PROXY ENDPOINT";
    return "DIRECT";
}
"""
HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization",
       b"proxy-connection", b"te", b"trailer", b"transfer-encoding", b"upgrade"}


def pac(endpoint, direct_ips=()):
    matches = "".join(f'host === "{ip}" || ' for ip in direct_ips)
    return PAC.replace("DIRECT_MATCH", matches).replace("ENDPOINT", endpoint).encode("ascii")


async def event(conn, reader):
    while True:
        ev = conn.next_event()
        if ev is not h11.NEED_DATA:
            return ev
        conn.receive_data(await reader.read(32768))


async def write(writer, data):
    writer.write(data)
    await writer.drain()


def clean(headers):
    excluded = set(HOP)
    for k, v in headers:
        if k == b"connection":
            excluded.update(x.strip().lower() for x in v.split(b","))
    return [(k, v) for k, v in headers if k not in excluded]


def parse_target(req):
    raw = req.target.decode("ascii")
    connect = req.method == b"CONNECT"
    if connect and any(c in raw for c in "/?#"):
        raise ValueError("Invalid CONNECT authority")
    u = urlsplit("//" + raw if connect else raw)
    if not connect and u.scheme != "http":
        raise ValueError("This endpoint accepts HTTP and HTTPS CONNECT")
    if not u.hostname or u.username is not None or u.password is not None or u.fragment:
        raise ValueError("Invalid proxy destination")
    port = u.port if u.port is not None else (443 if connect else 80)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    return u, port


async def socks_stream(host, port, socks_port, auth):
    r, w = await asyncio.open_connection(HOST, socks_port)
    try:
        await write(w, b"\x05\x01\x02")
        if await r.readexactly(2) != b"\x05\x02":
            raise OSError("Local tunnel unavailable")
        user, password = auth
        await write(w, b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        if await r.readexactly(2) != b"\x01\x00":
            raise OSError("Local tunnel refused this program")
        try:
            addr = b"\x01" + ipaddress.IPv4Address(host).packed
        except ipaddress.AddressValueError:
            name = host.encode("idna")
            if not 1 <= len(name) <= 253:
                raise ValueError("Invalid hostname")
            addr = b"\x03" + bytes([len(name)]) + name
        await write(w, b"\x05\x01\x00" + addr + struct.pack("!H", port))
        if await r.readexactly(10) != b"\x05\x00\x00\x01" + bytes(6):
            raise OSError("Main could not open the destination")
        return r, w
    except BaseException:
        w.close()
        raise


async def copy_stream(reader, writer):
    while data := await reader.read(65536):
        await write(writer, data)
    if writer.can_write_eof():
        writer.write_eof()


async def copy_http_body(source, reader, dest, writer):
    while True:
        item = await event(source, reader)
        if isinstance(item, h11.EndOfMessage):
            await write(writer, dest.send(h11.EndOfMessage()))
            return
        if not isinstance(item, h11.Data):
            raise ValueError("Incomplete HTTP body")
        await write(writer, dest.send(item))


async def forward_http(req, target, client, cr, cw, rr, rw):
    upstream = h11.Connection(h11.CLIENT)
    headers = [(k,v) for k,v in clean(req.headers) if k not in (b"host", b"expect")]
    if any(k == b"transfer-encoding" for k,v in req.headers):
        headers.append((b"transfer-encoding", b"chunked"))
    headers.extend([(b"connection", b"close"), (b"host", target.netloc.encode("ascii"))])
    path = (target.path or "/") + ("?" + target.query if target.query else "")
    await write(rw, upstream.send(h11.Request(method=req.method, target=path.encode("ascii"), headers=headers)))
    if client.they_are_waiting_for_100_continue:
        await write(cw, client.send(h11.InformationalResponse(status_code=100, headers=[])))
    async def response():
        resp = await event(upstream, rr)
        while isinstance(resp, h11.InformationalResponse):
            if resp.status_code == 101:
                raise ValueError("Use a direct connection for upgrades")
            await write(cw, client.send(h11.InformationalResponse(status_code=resp.status_code,
                                      headers=clean(resp.headers))))
            resp = await event(upstream, rr)
        if not isinstance(resp, h11.Response):
            raise OSError("Missing HTTP response")
        await write(cw, client.send(h11.Response(status_code=resp.status_code, reason=resp.reason,
                   headers=clean(resp.headers) + [(b"connection", b"close")])))
        await copy_http_body(upstream, rr, client, cw)

    body = asyncio.create_task(copy_http_body(client, cr, upstream, rw))
    reply = asyncio.create_task(response())
    try:
        done, _ = await asyncio.wait([body, reply], return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        await reply
    finally:
        for t in (body, reply):
            t.cancel()
        await asyncio.gather(body, reply, return_exceptions=True)


class WebRoutes:
    def __init__(self, socks_port=1080, port=PORT, socks_auth=None):
        self.socks_port, self.port, self.socks_auth = socks_port, port, socks_auth
        self.server = None
        self.via_main = False
        self.direct_ips = ()
        self.clients = set()

    async def listen(self):
        if self.server is None:
            try:
                self.server = await asyncio.start_server(self.accept, HOST, self.port, family=socket.AF_INET)
            except OSError as e:
                raise ValueError(f"End PC port {self.port} is busy. Close the other proxy and try Start again.") from e
            self.port = self.server.sockets[0].getsockname()[1]

    def accept(self, reader, writer):
        if len(self.clients) >= MAX_CLIENTS:
            writer.close()
            return
        task = asyncio.create_task(self.serve(reader, writer))
        self.clients.add(task)
        def finished(t):
            self.clients.discard(t)
            writer.close()
        task.add_done_callback(finished)

    async def switch(self, on):
        self.via_main = on
        tasks = list(self.clients)
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        await self.switch(False)

    async def serve(self, cr, cw):
        rw = None
        client = h11.Connection(h11.SERVER)
        try:
            if not same_user(cw):
                # Other Windows users on this PC may not use the tunnel or read the PAC script.
                await write(cw, b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            async with asyncio.timeout(12):
                req = await event(client, cr)
                if not isinstance(req, h11.Request):
                    return
                if req.method == b"GET" and req.target.startswith(b"/"):
                    host = dict(req.headers).get(b"host", b"").decode("ascii")
                    allowed = (f"{HOST}:{self.port}", f"10.0.2.2:{self.port}")
                    if host not in allowed or req.target.split(b"?",1)[0] not in (b"/windows.pac", b"/mumu.pac"):
                        await write(cw, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        return
                    data = pac(host, self.direct_ips)
                    await write(cw, b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"
                                b"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: " +
                                str(len(data)).encode() + b"\r\n\r\n" + data)
                    return
                target, port = parse_target(req)
                if any(k == b"upgrade" for k, v in req.headers):
                    raise ValueError("Upgrades use the direct route")
                host = target.hostname
                if self.via_main and host.rstrip(".").lower() not in self.direct_ips:
                    rr, rw = await socks_stream(host, port, self.socks_port, self.socks_auth)
                else:
                    rr, rw = await asyncio.open_connection(host, port)
            if req.method == b"CONNECT":
                await write(cw, client.send(h11.Response(status_code=200, reason=b"Connection Established", headers=[])))
                extra, _ = client.trailing_data
                if extra:
                    await write(rw, extra)
                async with asyncio.TaskGroup() as group:
                    group.create_task(copy_stream(cr, rw))
                    group.create_task(copy_stream(rr, cw))
            else:
                await forward_http(req, target, client, cr, cw, rr, rw)
        except Exception:
            if client.our_state is h11.SEND_RESPONSE:
                with contextlib.suppress(OSError, RuntimeError, h11.ProtocolError):
                    await write(cw, client.send(h11.Response(status_code=502, reason=b"Proxy connection failed",
                                     headers=[(b"Content-Length", b"0"), (b"Connection", b"close")])))
        finally:
            if rw:
                rw.close()
            cw.close()
