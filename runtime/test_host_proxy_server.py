"""Host proxy server: this PC as a SOCKS5 and HTTP proxy for other computers, with a login."""
import asyncio
import base64
import json
import socket
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

import proxy
from app import Panel, tray_status
from proxy import Proxy, send
from split_app import SplitProxy

USER, PASSWORD = b"alice", b"s3cret-pass"
BASIC = b"Basic " + base64.b64encode(USER + b":" + PASSWORD)


async def echo(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.close()


async def origin(reader, writer):
    """A plain HTTP site that answers with the request headers it received."""
    head = await reader.readuntil(b"\r\n\r\n")
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(head) + head)
    await writer.drain()
    writer.close()


async def closed(reader):
    """What the client gets back before the connection ends; a reset counts as nothing."""
    try:
        return await asyncio.wait_for(reader.read(), 5)
    except ConnectionResetError:
        return b""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class HostProxyServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.enterContext(unittest.mock.patch.object(proxy, "AUTH_DELAY", 0))
        self.server = Proxy(Path(self.folder.name))
        self.server.host_proxy = {"port": 0, "user": USER.decode(), "password": PASSWORD.decode()}
        await self.server.start("server")
        self.port = self.server.listener.sockets[0].getsockname()[1]
        self.echo = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.echo_port = self.echo.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        await self.server.stop()
        self.echo.close()
        await self.echo.wait_closed()
        self.folder.cleanup()

    def public(self):
        """Loopback stands in for an Internet destination."""
        return unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True)

    async def socks(self, user=USER, password=PASSWORD, methods=b"\x02", command=1, port=None):
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        self.addCleanup(w.close)
        await send(w, b"\x05" + bytes([len(methods)]) + methods)
        reply = await r.readexactly(2)
        if reply != b"\x05\x02":
            return r, w, reply
        await send(w, b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        reply = await r.readexactly(2)
        if reply != b"\x01\x00":
            return r, w, reply
        target = port if port is not None else self.echo_port
        await send(w, b"\x05" + bytes([command]) + b"\x00\x01" + bytes([127, 0, 0, 1]) + target.to_bytes(2, "big"))
        return r, w, await asyncio.wait_for(r.readexactly(10), 5)

    async def http(self, request):
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        self.addCleanup(w.close)
        await send(w, request)
        return r, w, await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)

    async def test_socks5_connect_with_the_login(self):
        with self.public():
            r, w, reply = await self.socks()
            self.assertEqual(reply[:2], b"\x05\x00")
            await send(w, b"hello")
            self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"hello")
        # As on the Host: down is what clients send, up is what this PC sends back.
        self.assertEqual((self.server.meter.down, self.server.meter.up), (5, 5))
        self.assertEqual(self.server.status()["completed"], 1)

    async def test_socks5_refuses_wrong_or_missing_logins(self):
        *_, reply = await self.socks(password=b"wrong-password")
        self.assertEqual(reply, b"\x01\x01")
        *_, reply = await self.socks(user=b"mallory")
        self.assertEqual(reply, b"\x01\x01")
        *_, reply = await self.socks(methods=b"\x00")          # no authentication offered
        self.assertEqual(reply, b"\x05\xff")

    async def test_socks5_udp_is_not_offered(self):
        with self.public():
            *_, reply = await self.socks(command=3)
        self.assertEqual(reply[1], 7)

    async def test_lan_and_this_pc_are_refused(self):
        *_, reply = await self.socks()                        # the real rule: loopback isn't public
        self.assertEqual(reply[1], 2)
        *_, head = await self.http(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                                   f"Host: 127.0.0.1\r\nProxy-Authorization: ".encode() + BASIC + b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 403"))

    async def test_http_connect_with_basic_login(self):
        with self.public():
            r, w, head = await self.http(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\nHost: x\r\n"
                                         "Proxy-Authorization: ".encode() + BASIC + b"\r\n\r\nearly")
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
            self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"early")   # sent with the request

    async def test_http_without_or_with_a_wrong_login_gets_407(self):
        for auth in (b"", b"Proxy-Authorization: Basic " + base64.b64encode(b"alice:nope") + b"\r\n",
                     b"Proxy-Authorization: Bearer abc\r\n"):
            with self.subTest(auth=auth):
                *_, head = await self.http(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\nHost: x\r\n".encode()
                                           + auth + b"\r\n")
                self.assertTrue(head.startswith(b"HTTP/1.1 407"))
                self.assertIn(b'proxy-authenticate: basic realm="proxy"', head.lower())

    async def test_plain_http_is_forwarded_without_the_login(self):
        site = await asyncio.start_server(origin, "127.0.0.1", 0)
        port = site.sockets[0].getsockname()[1]
        try:
            with self.public():
                r, w, head = await self.http(f"GET http://127.0.0.1:{port}/page HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                                             "Proxy-Authorization: ".encode() + BASIC + b"\r\n\r\n")
                self.assertTrue(head.startswith(b"HTTP/1.1 200"))
                body = await asyncio.wait_for(r.read(), 5)
            self.assertTrue(body.startswith(b"GET /page HTTP/1.1"))
            self.assertNotIn(b"proxy-authorization", body.lower())   # the login stays with this PC
        finally:
            site.close()

    async def test_short_hostnames_are_refused(self):
        *_, head = await self.http(b"CONNECT localhost:443 HTTP/1.1\r\nHost: x\r\nProxy-Authorization: " + BASIC + b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 502"))

    async def test_a_client_on_this_pc_leaves_by_normal_routing(self):
        sources = []
        real = proxy.dial_destination

        async def dial(host, port, source):
            sources.append(source)
            return await real(host, port, source)

        with self.public(), unittest.mock.patch.object(proxy, "dial_destination", dial):
            *_, reply = await self.socks()
            self.assertEqual(reply[:2], b"\x05\x00")
            *_, head = await self.http(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\nHost: x\r\n"
                                       "Proxy-Authorization: ".encode() + BASIC + b"\r\n\r\n")
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
        # Not bound to 127.0.0.1, which can't reach the Internet.
        self.assertEqual(sources, ["0.0.0.0", "0.0.0.0"])

    async def test_too_many_wrong_logins_lock_the_address_out(self):
        for _ in range(proxy.AUTH_LIMIT):
            *_, reply = await self.socks(password=b"wrong-password")
            self.assertEqual(reply, b"\x01\x01")
        # Even the right login is now dropped without an answer, for SOCKS5 and HTTP alike.
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        self.addCleanup(w.close)
        await send(w, b"\x05\x01\x02")
        self.assertEqual(await closed(r), b"")
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        self.addCleanup(w.close)
        await send(w, b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: " + BASIC + b"\r\n\r\n")
        self.assertEqual(await closed(r), b"")
        # The window passes (the stored times age; the clock itself is left alone).
        for times in self.server.auth_failures.values():
            times[:] = [t - proxy.AUTH_WINDOW for t in times]
        *_, reply = await self.socks()
        self.assertEqual(reply[1], 2)                          # logged in; loopback refused as not public

    async def test_connections_opened_in_advance_get_no_extra_guesses(self):
        async def ready(n):
            r, w = await asyncio.open_connection("127.0.0.1", self.port)
            self.addCleanup(w.close)
            await send(w, b"\x05\x01\x02")
            self.assertEqual(await r.readexactly(2), b"\x05\x02")
            return r, w

        opened = [await ready(n) for n in range(proxy.AUTH_LIMIT + 5)]

        async def guess(r, w):
            await send(w, b"\x01\x05alice\x05wrong")
            try:
                return await asyncio.wait_for(r.read(2), 5)
            except ConnectionResetError:
                return b""

        answers = [await guess(r, w) for r, w in opened]
        self.assertEqual(answers.count(b"\x01\x01"), proxy.AUTH_LIMIT)
        self.assertEqual(answers.count(b""), 5)

    async def test_garbage_gets_400(self):
        *_, head = await self.http(b"NOT A PROXY REQUEST\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 400"))


class HostProxySettingsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name)
        self.proxy = SplitProxy(self.path, native=object(), local_port=0)
        self.proxy.routes.port = 0
        self.panel = SimpleNamespace(proxy=self.proxy, preferred="server", start_task=None)

    async def asyncTearDown(self):
        await self.proxy.shutdown()
        self.folder.cleanup()

    async def api(self, path, data):
        return await Panel.action(self.panel, path, data)

    async def test_validation(self):
        bad = [("0", "u", "long-password"), ("70000", "u", "long-password"), ("18768", "u", "long-password"),
               ("1080", "", "long-password"), ("1080", "u", ""), ("1080", "a:b", "long-password"),
               ("1080", "u", "short"), ("1080", "u", "with space"), ("1080", "ü", "long-password")]
        for port, user, password in bad:
            with self.subTest(port=port, user=user, password=password), self.assertRaises(ValueError):
                SplitProxy.validate_host_proxy(port, user, password)
        self.assertEqual(SplitProxy.validate_host_proxy(" 1080 ", " u ", "long-password"),
                         {"port": 1080, "user": "u", "password": "long-password"})

    async def test_save_reload_status_and_login(self):
        with self.assertRaisesRegex(ValueError, "port and login"):
            await self.api("/api/start", {"role": "server"})
        status = await self.api("/api/host_proxy", {"port": "1080", "user": "alice", "password": "s3cret-pass"})
        self.assertEqual(status["host_proxy"], {"port": 1080, "user": "alice", "password_saved": True})
        self.assertNotIn("s3cret-pass", json.dumps(status))       # only host_login returns it
        self.assertEqual(await self.api("/api/host_login", {}),
                         {"port": 1080, "user": "alice", "password": "s3cret-pass"})
        # An empty password field keeps the saved one.
        await self.api("/api/host_proxy", {"port": "2080", "user": "bob", "password": "", "keep_password": "1"})
        reloaded = SplitProxy(self.path, native=object())
        self.assertEqual(reloaded.host_proxy, {"port": 2080, "user": "bob", "password": "s3cret-pass"})
        await reloaded.shutdown()

    async def test_start_accepts_the_login_and_reports_the_port(self):
        port = free_port()
        await self.api("/api/host_proxy", {"port": str(port), "user": "alice", "password": "s3cret-pass"})
        status = await self.api("/api/start", {"role": "server", "mode": "apps"})
        self.assertEqual((status["role"], status["running"]), ("server", True))
        self.assertEqual(self.proxy.listener.sockets[0].getsockname(), ("0.0.0.0", port))
        self.assertEqual(tray_status(self.proxy, self.panel), ("running", f"Running as Host proxy server · port {port}"))
        r, w = await asyncio.open_connection("127.0.0.1", port)
        await send(w, b"\x05\x01\x02\x01\x05alice\x0bs3cret-pass")
        self.assertEqual(await asyncio.wait_for(r.readexactly(4), 5), b"\x05\x02\x01\x00")
        w.close()
        with self.assertRaisesRegex(ValueError, "Stop the proxy"):
            await self.api("/api/host_proxy", {"port": "1080", "user": "x", "password": "long-password"})
        with self.assertRaisesRegex(ValueError, "Start Local or Proxy first"):
            await self.api("/api/socks", {})
        await self.proxy.stop()
        self.assertEqual(self.proxy.preferences["role"], "server")

    async def test_host_roles_start_with_locals_route_and_keep_it(self):
        # The panel keeps Local's Per-app SOCKS5 choice while Host or Host proxy server is shown,
        # so their Start sends mode "apps". It must start them and leave Local's route alone.
        self.proxy.remember(mode="apps")
        self.proxy.main_port = 0
        status = await self.api("/api/start", {"role": "main", "mode": "apps"})
        self.assertEqual((status["role"], status["running"]), ("main", True))
        await self.proxy.stop()
        self.assertEqual((self.proxy.preferences["role"], self.proxy.preferences["mode"]), ("main", "apps"))


if __name__ == "__main__":
    unittest.main()
