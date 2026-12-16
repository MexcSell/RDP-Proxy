"""Proxy server mode: Local's SOCKS5 server forwards to a SOCKS5 or HTTP proxy."""
import asyncio
import base64
import socket
import struct
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import tun
from proxy import Proxy
from routing import socks_stream
from traffic import TrafficPolicy
from split_app import SplitProxy
from test_tun import FakeHelper
from upstream import Upstream


CHECK = ("1.1.1.1", 443)  # what Upstream.check() connects to at Start


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
        if w.can_write_eof():
            w.write_eof()
    except (OSError, RuntimeError):
        pass


async def splice(r1, w1, r2, w2):
    await asyncio.gather(pipe(r1, w2), pipe(r2, w1))
    w1.close()
    w2.close()


class FakeSocks5:
    """A SOCKS5 proxy with username/password login, CONNECT and UDP ASSOCIATE."""

    def __init__(self, user=b"alice", password=b"secret", udp=True, relay_ip="127.0.0.1", refuse_check=False):
        self.user, self.password, self.udp = user, password, udp
        self.relay_ip, self.refuse_check = relay_ip, refuse_check
        self.targets, self.server = [], None

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def handle(self, r, w):
        try:
            _, n = await r.readexactly(2)
            methods = await r.readexactly(n)
            if 2 not in methods:
                w.write(b"\x05\xff")
                return w.close()
            w.write(b"\x05\x02")
            _, n = await r.readexactly(2)
            user = await r.readexactly(n)
            password = await r.readexactly((await r.readexactly(1))[0])
            if (user, password) != (self.user, self.password):
                w.write(b"\x01\x01")
                return w.close()
            w.write(b"\x01\x00")
            _, cmd, _, atyp = await r.readexactly(4)
            if atyp == 1:
                host = socket.inet_ntoa(await r.readexactly(4))
            else:
                host = (await r.readexactly((await r.readexactly(1))[0])).decode()
            port = int.from_bytes(await r.readexactly(2), "big")
            self.targets.append((cmd, host, port))
            if cmd == 1 and (host, port) == CHECK:
                # The Start check: no Internet needed. Code 2: "not allowed by ruleset".
                w.write(b"\x05\x02\x00\x01" + bytes(6) if self.refuse_check else b"\x05\x00\x00\x01" + bytes(6))
                return w.close()
            if cmd == 1:
                dr, dw = await asyncio.open_connection(host, port)
                w.write(b"\x05\x00\x00\x01" + bytes(6))
                await splice(r, w, dr, dw)
            elif cmd == 3 and self.udp:
                await self.associate(r, w)
            else:
                w.write(b"\x05\x07\x00\x01" + bytes(6))
                w.close()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    async def associate(self, r, w):
        loop = asyncio.get_running_loop()
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        relay.bind((self.relay_ip, 0))
        relay.setblocking(False)
        # 0.0.0.0 means "the address you reached me on" (RFC 1928).
        bind = bytes(4) if self.relay_ip == "127.0.0.1" else socket.inet_aton(self.relay_ip)
        w.write(b"\x05\x00\x00\x01" + bind + struct.pack("!H", relay.getsockname()[1]))
        client = None

        async def run():
            nonlocal client
            while True:
                data, addr = await loop.sock_recvfrom(relay, 65536)
                if addr[1] != w.get_extra_info("sockname")[1] and data[:3] == b"\0\0\0" and data[3] == 1:
                    client = addr
                    dest = (socket.inet_ntoa(data[4:8]), int.from_bytes(data[8:10], "big"))
                    relay.sendto(data[10:], dest)
                elif client is not None:
                    relay.sendto(b"\0\0\0\x01" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1]) + data, client)

        task = asyncio.create_task(run())
        try:
            while await r.read(4096):
                pass
        finally:
            task.cancel()
            relay.close()
            w.close()

    async def stop(self):
        self.server.close()


class FakeHttpProxy:
    def __init__(self, user="bob", password="pw"):
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.requests, self.server = [], None

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def handle(self, r, w):
        head = (await r.readuntil(b"\r\n\r\n")).decode()
        line, *headers = head.split("\r\n")
        self.requests.append(line)
        fields = dict(h.split(": ", 1) for h in headers if ": " in h)
        if fields.get("Proxy-Authorization") != self.auth:
            w.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return w.close()
        host, port = line.split()[1].rsplit(":", 1)
        if (host, int(port)) == CHECK:
            w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            return w.close()
        dr, dw = await asyncio.open_connection(host, int(port))
        w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await splice(r, w, dr, dw)

    async def stop(self):
        self.server.close()


async def echo_server():
    async def echo(r, w):
        w.write(await r.readexactly(5))
        await w.drain()
        w.close()
    return await asyncio.start_server(echo, "127.0.0.1", 0)


class ProxyServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.echo = await echo_server()
        self.echo_port = self.echo.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.echo.close()
        self.folder.cleanup()

    async def local(self, kind, port, user, password):
        p = Proxy(Path(self.folder.name), local_port=0)
        p.upstream = Upstream(kind, "127.0.0.1", port, user, password, ips=["127.0.0.1"])
        await p.start("proxy")
        return p, p.listener.sockets[0].getsockname()[1]

    async def round_trip(self, p, socks_port):
        r, w = await socks_stream("127.0.0.1", self.echo_port, socks_port, p.socks_auth)
        w.write(b"hello")
        await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"hello")
        w.close()

    async def test_socks5_proxy_carries_tcp_and_counts_bytes(self):
        server = FakeSocks5()
        p, socks_port = await self.local("socks5", await server.start(), "alice", "secret")
        try:
            await self.round_trip(p, socks_port)
            self.assertIn((1, "127.0.0.1", self.echo_port), server.targets)
            await asyncio.sleep(0.1)
            self.assertEqual((p.meter.up, p.meter.down), (5, 5))
        finally:
            await p.stop()
            await server.stop()

    async def test_socks5_wrong_password_stops_start(self):
        server = FakeSocks5()
        with self.assertRaisesRegex(ValueError, "rejected the username or password"):
            await self.local("socks5", await server.start(), "alice", "wrong")
        await server.stop()

    async def test_http_proxy_carries_tcp(self):
        server = FakeHttpProxy()
        p, socks_port = await self.local("http", await server.start(), "bob", "pw")
        try:
            await self.round_trip(p, socks_port)
            self.assertIn(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1", server.requests)
        finally:
            await p.stop()
            await server.stop()

    async def test_http_wrong_password_stops_start(self):
        server = FakeHttpProxy()
        with self.assertRaisesRegex(ValueError, "rejected the username or password"):
            await self.local("http", await server.start(), "bob", "nope")
        await server.stop()

    async def test_unreachable_proxy_stops_start(self):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        with self.assertRaisesRegex(ValueError, "could not be reached"):
            await self.local("socks5", port, "", "")

    @unittest.skipUnless(sys.platform == "win32", "requires Windows TCP ownership")
    async def test_per_app_login_and_program_filter(self):
        from peer import running_programs
        paths = await asyncio.to_thread(running_programs)
        self.assertIn(sys.executable.casefold(), [path.casefold() for path in paths])
        server = FakeSocks5()
        p, port = await self.local("socks5", await server.start(), "alice", "secret")
        try:
            p.policy = TrafficPolicy(program_mode="only", programs=sys.executable, udp="block")
            r, w = await socks_stream("127.0.0.1", self.echo_port, port, p.app_auth)
            w.write(b"hello")
            self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"hello")
            w.close()
            self.assertIn((1, "127.0.0.1", self.echo_port), server.targets)
            _, w, reply = await self.associate(p, port, p.app_auth)
            self.assertEqual(reply[1], 2)
            w.close()
            await p.policy.close()
            p.policy = TrafficPolicy(tcp="block")
            with self.assertRaises(OSError):
                await socks_stream("127.0.0.1", self.echo_port, port, p.app_auth)
            self.assertEqual(server.targets.count((1, "127.0.0.1", self.echo_port)), 1)
        finally:
            await p.stop()
            await server.stop()

    async def associate(self, p, socks_port, login=None):
        r, w = await asyncio.open_connection("127.0.0.1", socks_port)
        user, password = login or p.socks_auth
        w.write(b"\x05\x01\x02")
        self.assertEqual(await r.readexactly(2), b"\x05\x02")
        w.write(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        self.assertEqual(await r.readexactly(2), b"\x01\x00")
        w.write(b"\x05\x03\x00\x01" + bytes(6))
        return r, w, await asyncio.wait_for(r.readexactly(10), 5)

    async def test_socks5_proxy_carries_udp(self):
        loop = asyncio.get_running_loop()
        server = FakeSocks5()
        p, socks_port = await self.local("socks5", await server.start(), "alice", "secret")
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); echo.bind(("127.0.0.1", 0)); echo.setblocking(False)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); client.bind(("127.0.0.1", 0)); client.setblocking(False)
        try:
            p.policy = TrafficPolicy(ip_mode="only", ips="127.0.0.1")
            r, w, reply = await self.associate(p, socks_port, p.app_auth)
            self.assertEqual(reply[1], 0)
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            header = b"\0\0\0\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo.getsockname()[1])
            client.sendto(header + b"ping", relay)
            data, proxy_side = await asyncio.wait_for(loop.sock_recvfrom(echo, 2048), 5)
            self.assertEqual(data, b"ping")
            echo.sendto(b"pong", proxy_side)
            got, _ = await asyncio.wait_for(loop.sock_recvfrom(client, 2048), 5)
            self.assertEqual(got, header + b"pong")
            w.close()
        finally:
            echo.close(); client.close()
            await p.stop()
            await server.stop()

    async def test_proxy_refusing_only_the_check_destination_still_starts(self):
        server = FakeSocks5(refuse_check=True)
        p, socks_port = await self.local("socks5", await server.start(), "alice", "secret")
        try:
            await self.round_trip(p, socks_port)
        finally:
            await p.stop()
            await server.stop()

    async def test_udp_relay_elsewhere_is_refused_in_all_programs_mode(self):
        server = FakeSocks5(relay_ip="127.0.0.2")
        p, socks_port = await self.local("socks5", await server.start(), "alice", "secret")
        try:
            r, w, reply = await self.associate(p, socks_port)
            self.assertEqual(reply[1], 0)        # HTTP: any relay address is fine
            w.close()
            p.pin_upstream = True                # All programs: only upstream.ips avoid the adapter
            r, w, reply = await self.associate(p, socks_port)
            self.assertEqual(reply[1], 7)
            w.close()
        finally:
            await p.stop()
            await server.stop()

    async def test_http_proxy_refuses_udp_quietly(self):
        server = FakeHttpProxy()
        p, socks_port = await self.local("http", await server.start(), "bob", "pw")
        try:
            r, w, reply = await self.associate(p, socks_port)
            self.assertEqual(reply[1], 7)            # SOCKS5: command not supported
            self.assertEqual(p.status()["last"], "")  # not an error in the panel
            w.close()
        finally:
            await p.stop()
            await server.stop()


class ProxySettingsTest(unittest.IsolatedAsyncioTestCase):
    async def test_previous_desktop_helper_request_is_refused(self):
        import json
        import sys

        result = asyncio.get_running_loop().create_future()

        async def previous_client(reader, writer):
            try:
                hello = json.loads(await reader.readline())
                writer.write(b'{"config":{}}\n')
                await writer.drain()
                result.set_result((hello, json.loads(await reader.readline())))
            except Exception as exc:
                result.set_exception(exc)
            finally:
                writer.close()

        async with await asyncio.start_server(previous_client, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            helper = Path(__file__).with_name("tun_helper.py")
            process = await asyncio.create_subprocess_exec(sys.executable, "-I", str(helper), str(port), "test")
            async with asyncio.timeout(10):
                self.assertEqual(await process.wait(), 0)
                hello, reply = await result
                self.assertEqual(hello, {"hello": "test"})
                self.assertIn("disabled", reply["error"])

    async def test_manual_route_connects_without_adapter_or_windows_proxy_changes(self):
        upstream = FakeSocks5()
        port = await upstream.start()
        p = SplitProxy(self.path, native=object(), local_port=0)
        p.routes.port = 0
        p.proxy_settings = p.validate_proxy("socks5", "127.0.0.1", str(port), "alice", "secret", "")
        async def echo(reader, writer):
            writer.write(await reader.readexactly(4))
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        target = server.sockets[0].getsockname()[1]
        try:
            with unittest.mock.patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
                result = await p.start("proxy", mode="manual")
                self.assertEqual(result["mode"], "manual")
                reader, writer = await asyncio.open_connection("127.0.0.1", p.routes.port)
                try:
                    authority = f"127.0.0.1:{target}"
                    writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                    async with asyncio.timeout(5):
                        self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                        writer.write(b"ping")
                        self.assertEqual(await reader.readexactly(4), b"ping")
                    self.assertIn((1, "127.0.0.1", target), upstream.targets)
                finally:
                    writer.close()
                    await writer.wait_closed()
                await p.stop()
                self.assertEqual(SplitProxy(self.path, native=object()).status()["mode"], "manual")
            if sys.platform == "win32":
                await p.configure_traffic(dict(program_mode="exclude", programs=sys.executable))
                await p.start("proxy", mode="manual")
                reader, writer = await asyncio.open_connection("127.0.0.1", p.routes.port)
                writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\nping".encode())
                async with asyncio.timeout(5):
                    self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                    self.assertEqual(await reader.readexactly(4), b"ping")
                writer.close()
                await writer.wait_closed()
                self.assertEqual(upstream.targets.count((1, "127.0.0.1", target)), 1)
                await p.stop()
            await p.configure_traffic(dict(tcp="block"))
            await p.start("proxy", mode="manual")
            for running in (True, False):
                if not running:
                    await p.stop()
                reader, writer = await asyncio.open_connection("127.0.0.1", p.routes.port)
                writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                self.assertIn(b"403", await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5))
                writer.close()
                await writer.wait_closed()
        finally:
            await p.shutdown()
            server.close()
            await server.wait_closed()
            await upstream.stop()

    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name)

    async def asyncTearDown(self):
        self.folder.cleanup()

    async def test_validation_save_and_reload(self):
        p = SplitProxy(self.path, native=object())
        self.assertIsNone(p.status()["proxy_server"])
        with self.assertRaisesRegex(ValueError, "Enter the proxy server first"):
            await p.start("proxy")
        bad = [("ftp", "203.0.113.5", "1080", "", "", ""),       # type
               ("socks5", "", "1080", "", "", ""),               # address
               ("socks5", "bad host!", "1080", "", "", ""),
               ("socks5", "0.0.0.0", "1080", "", "", ""),
               ("socks5", "203.0.113.5", "0", "", "", ""),       # port
               ("socks5", "203.0.113.5", "70000", "", "", ""),
               ("socks5", "203.0.113.5", "1080", "", "pw", ""),  # password without user
               ("http", "203.0.113.5", "8080", "a:b", "pw", ""),
               ("socks5", "203.0.113.5", "1080", "u" * 256, "pw", ""),
               ("socks5", "203.0.113.5", "1080", "u", "pw", "not-an-ip")]
        for args in bad:
            with self.assertRaises(ValueError, msg=args):
                await p.configure_proxy(*args[:5], False, args[5])
        self.assertFalse(p.proxy_file.exists())
        status = await p.configure_proxy("socks5", "Proxy.Example.com.", "1080", "alice", "secret", False,
                                         "192.0.2.7, 192.0.2.7\n192.0.2.8")
        server = status["proxy_server"]
        self.assertEqual((server["kind"], server["host"], server["port"], server["user"]),
                         ("socks5", "proxy.example.com", 1080, "alice"))
        self.assertTrue(server["password_saved"])
        self.assertNotIn("secret", repr(status))                 # never sent to the panel
        self.assertEqual(server["direct_ips"], ("192.0.2.7", "192.0.2.8"))
        # Leaving the password empty keeps the saved one for the same user.
        await p.configure_proxy("socks5", "proxy.example.com", "1081", "alice", "", True, "")
        again = SplitProxy(self.path, native=object())
        self.assertEqual(again.proxy_settings["password"], "secret")
        self.assertEqual(again.proxy_settings["port"], 1081)
        # A different proxy address does not inherit it either.
        await again.configure_proxy("socks5", "other.example.com", "1081", "alice", "", True, "")
        self.assertEqual(again.proxy_settings["password"], "")
        await again.configure_proxy("socks5", "proxy.example.com", "1081", "alice", "secret", False, "")
        # A different user does not inherit the old password.
        await again.configure_proxy("socks5", "proxy.example.com", "1081", "bob", "", True, "")
        self.assertEqual(again.proxy_settings["password"], "")
        # Local's own Direct IPs are separate.
        self.assertEqual(again.status()["direct_ips"], ())
        again.listener = object()
        with self.assertRaisesRegex(ValueError, "Stop the proxy"):
            await again.configure_proxy("http", "proxy.example.com", "8080", "", "", False, "")

    async def test_panel_saves_proxy_without_returning_password(self):
        from app import Panel
        panel = Panel.__new__(Panel)
        panel.proxy, panel.preferred, panel.start_task = SplitProxy(self.path, native=object()), "proxy", None
        result = await panel.action("/api/proxy", {"kind": "http", "host": "203.0.113.5", "port": "8080",
                                                   "user": "bob", "password": "pw", "keep_password": "0",
                                                   "direct_ips": ""})
        self.assertEqual(result["proxy_server"]["host"], "203.0.113.5")
        self.assertEqual(result["preferred"], "proxy")
        status = await panel.action("/api/status", {})
        self.assertNotIn('"pw"', repr(status).replace("'", '"'))

    async def test_all_programs_through_proxy(self):
        server = FakeSocks5(udp=False)
        port = await server.start()
        helper = FakeHelper()
        p = SplitProxy(self.path, native=object(), tun=tun.TunMode(launcher=helper), local_port=0)
        p.routes.port = 0
        await p.configure("192.0.2.10", "192.0.2.20")          # Local's settings stay as they are
        await p.configure_proxy("socks5", "127.0.0.1", str(port), "alice", "secret", False, "198.51.100.9")
        exe = Path(self.folder.name) / "sing-box.exe"
        exe.write_bytes(b"stand-in")
        try:
            # The fake proxy runs on this computer, which All programs mode refuses...
            with self.assertRaisesRegex(ValueError, "runs on this computer"):
                await p.start("proxy", mode="all")
            self.assertFalse(p.status()["running"])
            self.assertEqual(p.routes.direct_ips, ("192.0.2.20",))
            # ...so for the rest of this test it pretends to be elsewhere.
            with unittest.mock.patch.object(tun, "SING_BOX", exe), \
                    unittest.mock.patch.object(tun, "SING_BOX_SHA256", tun.file_sha256(exe)), \
                    unittest.mock.patch.object(SplitProxy, "check_not_on_this_pc", lambda self: None):
                status = await p.start("proxy", mode="all", strict="off")
            self.assertTrue(p.pin_upstream)
            self.assertEqual((status["running"], status["role"], status["strict"]), (True, "proxy", False))
            inbound = helper.config["inbounds"][0]
            # The proxy server's address and the proxy's Direct IPs stay off the adapter.
            self.assertIn("127.0.0.1/32", inbound["route_exclude_address"])
            self.assertIn("198.51.100.9/32", inbound["route_exclude_address"])
            self.assertNotIn("192.0.2.10/32", inbound["route_exclude_address"])
            self.assertFalse(inbound["strict_route"])
            self.assertEqual(helper.config["dns"]["servers"][0]["type"], "https")
            self.assertIn("does not carry UDP", status["note"])
            self.assertEqual(p.routes.direct_ips, ("198.51.100.9",))
            self.assertEqual(status["direct_ips"], ("192.0.2.20",))  # the panel shows Local's list
            self.assertEqual((p.preferences["role"], p.preferences["strict"]), ("proxy", False))
            await p.stop()
            self.assertEqual(p.routes.direct_ips, ("192.0.2.20",))
            self.assertIsNone(p.upstream)
            self.assertFalse(p.pin_upstream)
            self.assertTrue(helper.stopped.wait(5))
        finally:
            await p.shutdown()
            await server.stop()

    async def test_strict_routing_choice(self):
        on = tun.build_config("198.51.100.7", (), 1080, (b"pap", b"x"))
        off = tun.build_config("198.51.100.7", (), 1080, (b"pap", b"x"), strict=False)
        self.assertTrue(on["inbounds"][0]["strict_route"])
        self.assertFalse(off["inbounds"][0]["strict_route"])
        self.assertEqual(on["dns"]["servers"][0]["type"], "tcp")
        p = SplitProxy(self.path, native=object())
        self.assertTrue(p.status()["strict"])
        with self.assertRaisesRegex(ValueError, "strict"):
            await p.start("end", mode="all", strict="maybe")


if __name__ == "__main__":
    unittest.main()

