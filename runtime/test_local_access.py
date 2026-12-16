import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from identity import load
from proxy import Proxy, send
from routing import WebRoutes, socks_stream
from split_app import SplitProxy

CLIENT = """import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(b"GET /windows.pac HTTP/1.1\\r\\nHost: 127.0.0.1:" + sys.argv[1].encode() + b"\\r\\n\\r\\n")
print(s.recv(64).split(b"\\r\\n")[0].decode())
"""


class SocksPasswordTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.proxy = Proxy(Path(self.folder.name), main_ip="192.0.2.10")

        async def no_main(op, request=b"", wait=True):
            raise ValueError("no main computer in this test")
        self.proxy.remote = no_main
        self.server = await asyncio.start_server(
            lambda r, w: self.proxy.handle(self.proxy.serve_end, r, w), "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.folder.cleanup()

    async def handshake(self, greeting, auth=None):
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            await send(w, greeting)
            reply = await r.readexactly(2)
            if auth is not None:
                user, password = auth
                await send(w, b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
                reply += await r.readexactly(2)
            return reply
        finally:
            w.close()

    async def test_unauthenticated_client_is_refused(self):
        self.assertEqual(await self.handshake(b"\x05\x01\x00"), b"\x05\xff")

    async def test_wrong_password_is_refused(self):
        user, _ = self.proxy.socks_auth
        self.assertEqual(await self.handshake(b"\x05\x01\x02", (user, b"wrong")), b"\x05\x02\x01\x01")

    async def test_password_is_per_launch(self):
        other = Proxy(Path(self.folder.name), main_ip="192.0.2.10")
        self.assertNotEqual(other.socks_auth, self.proxy.socks_auth)
        self.assertEqual(await self.handshake(b"\x05\x01\x02", other.socks_auth), b"\x05\x02\x01\x01")

    async def test_program_client_authenticates(self):
        # Authentication succeeds; the request then fails only because no Main is running.
        with self.assertRaisesRegex(OSError, "Host could not open"):
            await socks_stream("example.com", 443, self.port, self.proxy.socks_auth)


class SameUserTest(unittest.IsolatedAsyncioTestCase):
    async def test_owner_batch_has_no_stale_permissions(self):
        import peer
        with unittest.mock.patch("peer.read_tcp_table", return_value=b"batch") as read, \
             unittest.mock.patch("peer.same_user", side_effect=lambda writer, table: writer == 1 and table == b"batch"):
            batch = peer.OwnerChecks()
            self.assertEqual(await asyncio.gather(batch.check(1),batch.check(2)), [True,False])
            read.assert_called_once()
            read.side_effect = OSError("unavailable")
            self.assertFalse(await batch.check(1))
            self.assertEqual(read.call_count,2)

    def test_pid_search_requires_aligned_complete_tcp_row(self):
        import peer, struct
        target = ("127.0.0.1", 8080)
        client = ("127.0.0.1", 8081)
        row = b"\x05\0\0\0\x7f\0\0\1\x1f\x91xy\x7f\0\0\1\x1f\x90ab" + struct.pack("<I",42)
        table = struct.pack("<I",2) + bytes(24) + row
        self.assertEqual(peer.table_owner(table, client, target),42)
        self.assertIsNone(peer.table_owner(table, target, client))
        self.assertIsNone(peer.table_owner(table[:-1], client, target))
        self.assertIsNone(peer.table_owner(table[:4]+b"x"+table[4:], client, target))

    async def asyncSetUp(self):
        self.routes = WebRoutes(socks_port=1, port=0, socks_auth=(b"u", b"p"))
        await self.routes.listen()

    async def asyncTearDown(self):
        await self.routes.close()

    async def fetch_pac(self, command):
        proc = await asyncio.create_subprocess_exec(*command, "-c", CLIENT, str(self.routes.port),
                                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = await proc.communicate()
        self.assertEqual(proc.returncode, 0, err.decode())
        return out.decode().strip()

    async def test_same_user_gets_pac(self):
        self.assertEqual(await self.fetch_pac([sys.executable]), "HTTP/1.1 200 OK")

    @unittest.skipUnless(hasattr(os, "getuid") and os.getuid() == 0 and shutil.which("setpriv")
                         and os.path.exists("/proc/net/tcp"), "needs root and setpriv on Linux")
    async def test_other_user_is_refused(self):
        python = shutil.which("python3", path="/usr/bin:/bin") or sys.executable
        command = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", python, "-I"]
        self.assertEqual(await self.fetch_pac(command), "HTTP/1.1 403 Forbidden")


class EncryptedAddressesTest(unittest.TestCase):
    def test_plain_json_is_migrated_and_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "addresses.json").write_text(
                json.dumps({"main_ip": "192.0.2.10", "direct_ips": ["198.51.100.5"]}), encoding="utf-8")
            p = SplitProxy(folder, native=object())
            self.assertEqual((p.main_ip, p.routes.direct_ips), ("192.0.2.10", ("198.51.100.5",)))
            self.assertFalse((folder / "addresses.json").exists())
            self.assertEqual(load(folder / "addresses.bin")["main_ip"], "192.0.2.10")

    def test_unreadable_file_asks_for_addresses_again(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "addresses.bin").write_bytes(b"not valid")
            p = SplitProxy(folder, native=object())
            self.assertEqual(p.main_ip, "")
            self.assertIn("Enter them again", p.status()["last"])
            asyncio.run(p.configure("192.0.2.10", ""))
            self.assertEqual(p.status()["last"], "")

    def test_terminal_environment_has_no_direct_addresses(self):
        import split_app
        launched = {}

        class FakeSubprocess:
            CREATE_NEW_CONSOLE = 0x10

            @staticmethod
            def Popen(args, **kwargs):
                launched.update(kwargs)

        with tempfile.TemporaryDirectory() as folder, \
                unittest.mock.patch.object(split_app, "subprocess", FakeSubprocess), \
                unittest.mock.patch.dict(os.environ, {"SystemRoot": folder, "HTTPS_PROXY": "http://old"}):
            p = SplitProxy(Path(folder), native=object())
            asyncio.run(p.configure("192.0.2.10", "198.51.100.5"))
            p.listener, p.role = object(), "end"
            p.terminal()
        env = launched["env"]
        self.assertEqual(env["no_proxy"], "127.0.0.1,localhost,::1")
        self.assertNotIn("198.51.100.5", " ".join(env.values()))
        self.assertNotIn("HTTPS_PROXY", env)


class TunnelSpeedPathTest(unittest.IsolatedAsyncioTestCase):
    """Pipelined, optimistic tunnels between a real Host and Local on loopback."""
    async def asyncSetUp(self):
        self.folders = [tempfile.TemporaryDirectory() for _ in range(2)]
        self.host = Proxy(Path(self.folders[0].name), main_port=0)
        await self.host.start("main")
        port = self.host.listener.sockets[0].getsockname()[1]
        self.local = Proxy(Path(self.folders[1].name), main_ip="127.0.0.1", main_port=port, local_port=0)
        await self.local.start("end", self.host.code)
        self.socks_port = self.local.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        await self.local.stop()
        await self.host.stop()
        for folder in self.folders:
            folder.cleanup()

    async def open(self, host, port):
        return await socks_stream(host, port, self.socks_port, self.local.socks_auth)

    async def test_refused_destination_closes_the_connection(self):
        r, w = await self.open("10.0.0.1", 443)   # private: the Host refuses it
        self.assertEqual(await asyncio.wait_for(r.read(), 5), b"")
        w.close()

    async def test_relay_and_warm_pool(self):
        import proxy
        async def echo(r, w):
            w.write(await r.readexactly(5)); await w.drain(); w.close()
        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        dport = server.sockets[0].getsockname()[1]
        with unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            for _ in range(3):
                r, w = await self.open("127.0.0.1", dport)
                w.write(b"hello"); await w.drain()
                self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"hello")
                w.close()
            await asyncio.sleep(0.3)
            self.assertGreaterEqual(len(self.local.pool), proxy.POOL_MIN)  # warm connections ready
        # The panel's speed comes from these totals: Local sent and received 3 x 5 bytes,
        # and the Host carried the same bytes the other way.
        local, host = self.local.status(), self.host.status()
        self.assertEqual((local["up"], local["down"]), (15, 15))
        self.assertEqual((host["down"], host["up"]), (15, 15))
        self.assertIsInstance(local["clock"], float)
        server.close()

    async def test_http_uses_backend_without_local_socks(self):
        async def respond(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            body = await reader.readexactly(5)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"+body)
            await writer.drain()
            writer.close()
        web = WebRoutes(port=0)
        web.backend = self.local
        await web.listen()
        await web.switch(True)
        try:
            async with await asyncio.start_server(respond, "127.0.0.1", 0) as origin:
                target = "127.0.0.1:" + str(origin.sockets[0].getsockname()[1])
                with unittest.mock.patch("proxy.public_target", side_effect=lambda ip, src: ip == "127.0.0.1"), \
                     unittest.mock.patch("routing.socks_stream", side_effect=AssertionError("redundant SOCKS hop")):
                    reader, writer = await asyncio.open_connection("127.0.0.1", web.port)
                    try:
                        writer.write(f"POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\nContent-Length: 5\r\n\r\nhello".encode())
                        async with asyncio.timeout(4):
                            self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                            self.assertEqual(await reader.readexactly(5), b"hello")
                        self.assertGreater(self.local.meter.down,5)
                    finally:
                        writer.close()
                        await writer.wait_closed()
        finally:
            await web.close()

    async def test_connect_uses_backend_and_preserves_early_bytes(self):
        from routing import WebRoutes
        async def echo(reader, writer):
            writer.write(await reader.readexactly(5))
            await writer.drain()
            writer.close()
        web = WebRoutes(port=0)
        web.backend = self.local
        await web.listen()
        await web.switch(True)
        try:
            async with await asyncio.start_server(echo, "127.0.0.1", 0) as origin:
                target = "127.0.0.1:" + str(origin.sockets[0].getsockname()[1])
                with unittest.mock.patch("proxy.public_target", side_effect=lambda ip, src: ip == "127.0.0.1"), \
                     unittest.mock.patch("routing.socks_stream", side_effect=AssertionError("redundant SOCKS hop")):
                    reader, writer = await asyncio.open_connection("127.0.0.1", web.port)
                    try:
                        writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nhello".encode())
                        async with asyncio.timeout(4):
                            self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                            self.assertEqual(await reader.readexactly(5), b"hello")
                        self.assertEqual(self.local.meter.down,5)
                    finally:
                        writer.close()
                        await writer.wait_closed()
        finally:
            await web.close()

    async def test_rejected_token_is_reported(self):
        self.local.token = bytes(32)               # right certificate, wrong access token
        r, w = await self.open("192.0.2.1", 443)
        self.assertEqual(await asyncio.wait_for(r.read(), 5), b"")
        w.close()
        self.assertIn("rejected this pairing code", self.local.status()["last"])

    async def associate(self):
        """SOCKS5 UDP ASSOCIATE with the program's password; returns (control, relay port)."""
        r, w = await asyncio.open_connection("127.0.0.1", self.socks_port)
        user, password = self.local.socks_auth
        await send(w, b"\x05\x01\x02")
        self.assertEqual(await r.readexactly(2), b"\x05\x02")
        await send(w, b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        self.assertEqual(await r.readexactly(2), b"\x01\x00")
        await send(w, b"\x05\x03\x00\x01" + bytes(6))
        reply = await asyncio.wait_for(r.readexactly(10), 5)
        return (r, w), reply

    async def test_udp_round_trip_and_peer_filter(self):
        import proxy, socket as s
        loop = asyncio.get_running_loop()
        echo = s.socket(s.AF_INET, s.SOCK_DGRAM); echo.bind(("127.0.0.1", 0)); echo.setblocking(False)
        stranger = s.socket(s.AF_INET, s.SOCK_DGRAM); stranger.bind(("127.0.0.1", 0))
        client = s.socket(s.AF_INET, s.SOCK_DGRAM); client.bind(("127.0.0.1", 0)); client.setblocking(False)
        eport = echo.getsockname()[1]
        with unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            (cr, cw), reply = await self.associate()
            self.assertEqual(reply[1], 0)
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            header = b"\0\0\0\x01" + bytes([127, 0, 0, 1]) + eport.to_bytes(2, "big")
            client.sendto(header + b"ping", relay)
            data, host_side = await asyncio.wait_for(loop.sock_recvfrom(echo, 2048), 5)
            self.assertEqual(data, b"ping")
            # An endpoint the association never sent to can't reach the client...
            stranger.sendto(b"spoof", host_side)
            # ...but the endpoint it did send to can.
            echo.sendto(b"pong", host_side)
            got, _ = await asyncio.wait_for(loop.sock_recvfrom(client, 2048), 5)
            self.assertEqual(got, header + b"pong")
            # Each datagram crossed the tunnel as address (7 bytes) + data, once each way.
            self.assertEqual((self.local.meter.up, self.local.meter.down), (11, 11))
            self.assertEqual((self.host.meter.down, self.host.meter.up), (11, 11))
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(loop.sock_recvfrom(client, 2048), 0.5)
            cw.close()
        for sock in (echo, stranger, client):
            sock.close()

    async def test_udp_to_private_address_is_dropped(self):
        import socket as s
        loop = asyncio.get_running_loop()
        target = s.socket(s.AF_INET, s.SOCK_DGRAM); target.bind(("127.0.0.1", 0)); target.setblocking(False)
        client = s.socket(s.AF_INET, s.SOCK_DGRAM); client.bind(("127.0.0.1", 0))
        (cr, cw), reply = await self.associate()   # real public_target: loopback is not public
        relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
        client.sendto(b"\0\0\0\x01" + bytes([127, 0, 0, 1]) + target.getsockname()[1].to_bytes(2, "big") + b"x", relay)
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(loop.sock_recvfrom(target, 2048), 0.5)
        cw.close(); target.close(); client.close()

    async def udp_fixture(self):
        import socket as s
        echo = s.socket(s.AF_INET, s.SOCK_DGRAM); echo.bind(("127.0.0.1", 0)); echo.setblocking(False)
        client = s.socket(s.AF_INET, s.SOCK_DGRAM); client.bind(("127.0.0.1", 0)); client.setblocking(False)
        self.addCleanup(echo.close)
        self.addCleanup(client.close)
        header = b"\0\0\0\x01" + bytes([127, 0, 0, 1]) + echo.getsockname()[1].to_bytes(2, "big")
        return echo, client, header

    async def ping_pong(self, echo, client, header, relay):
        loop = asyncio.get_running_loop()
        client.sendto(header + b"ping", relay)
        data, host_side = await asyncio.wait_for(loop.sock_recvfrom(echo, 2048), 5)
        self.assertEqual(data, b"ping")
        echo.sendto(b"pong", host_side)
        got, _ = await asyncio.wait_for(loop.sock_recvfrom(client, 2048), 5)
        self.assertEqual(got, header + b"pong")

    async def test_udp_travels_by_udp_once_the_host_answers(self):
        import proxy
        echo, client, header = await self.udp_fixture()
        with unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            (cr, cw), reply = await self.associate()
            self.assertEqual(reply[1], 0)
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            (channel,) = self.host.channels.values()
            for _ in range(40):           # the first datagrams may use the TCP frames
                await self.ping_pong(echo, client, header, relay)
                if channel.active:
                    break
                await asyncio.sleep(0.05)
            self.assertTrue(channel.active)
            # The Host now answers by UDP too: its sealed-packet counter moves, once per reply.
            sent = channel.sealer.counter
            await self.ping_pong(echo, client, header, relay)
            self.assertEqual(channel.sealer.counter, sent + 1)
            # A datagram too big for one unfragmented packet still arrives, by the TCP frames,
            # and doesn't move the small ones off UDP.
            loop = asyncio.get_running_loop()
            client.sendto(header + b"x" * 2000, relay)
            data, host_side = await asyncio.wait_for(loop.sock_recvfrom(echo, 4096), 5)
            self.assertEqual(data, b"x" * 2000)
            echo.sendto(b"y" * 2000, host_side)
            got, _ = await asyncio.wait_for(loop.sock_recvfrom(client, 4096), 5)
            self.assertEqual(got, header + b"y" * 2000)
            self.assertEqual(channel.sealer.counter, sent + 1)
            self.assertTrue(channel.active)
            await self.ping_pong(echo, client, header, relay)
            self.assertEqual(channel.sealer.counter, sent + 2)
            self.local.meter.up -= 2007; self.local.meter.down -= 2007     # keep the 11-byte rounds below
            self.host.meter.up -= 2007; self.host.meter.down -= 2007
            # The same totals as the TCP frames would count: address (7 bytes) + data each way.
            rounds = self.local.meter.up // 11
            self.assertEqual((self.local.meter.up, self.local.meter.down), (11 * rounds, 11 * rounds))
            self.assertEqual((self.host.meter.down, self.host.meter.up), (11 * rounds, 11 * rounds))
            cw.close()
            await cw.wait_closed()
            for _ in range(50):           # Local's end of the association closes the Host's
                if not self.host.channels:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(self.host.channels, {})

    async def test_udp_to_a_hostname_is_resolved_once_on_the_host(self):
        import proxy, socket as s
        echo, client, _ = await self.udp_fixture()
        loop = asyncio.get_running_loop()
        original, lookups = loop.getaddrinfo, []

        async def getaddrinfo(host, port, *args, **kwargs):
            if host == "echo.example.":
                lookups.append(host)
                await asyncio.sleep(0.05)   # datagrams arriving meanwhile wait for the answer
                return [(s.AF_INET, s.SOCK_DGRAM, 17, "", ("127.0.0.1", 0))]
            return await original(host, port, *args, **kwargs)
        name = b"echo.example"
        header = b"\0\0\0\x03" + bytes([len(name)]) + name + echo.getsockname()[1].to_bytes(2, "big")
        with unittest.mock.patch.object(loop, "getaddrinfo", getaddrinfo), \
                unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            (cr, cw), reply = await self.associate()
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            client.sendto(header + b"one", relay)
            client.sendto(header + b"two", relay)
            got = {(await asyncio.wait_for(loop.sock_recvfrom(echo, 2048), 5))[0] for _ in range(2)}
            self.assertEqual(got, {b"one", b"two"})
            client.sendto(header + b"three", relay)
            data, _ = await asyncio.wait_for(loop.sock_recvfrom(echo, 2048), 5)
            self.assertEqual(data, b"three")
            self.assertEqual(lookups, ["echo.example."])
            cw.close()

    async def test_udp_falls_back_to_tcp_without_a_host_udp_port(self):
        import proxy
        echo, client, header = await self.udp_fixture()
        self.host.host_channel = unittest.mock.AsyncMock(return_value=(None, b""))
        with unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            (cr, cw), reply = await self.associate()
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            for _ in range(3):
                await self.ping_pong(echo, client, header, relay)
            cw.close()
        self.host.host_channel.assert_awaited()

    async def test_udp_falls_back_to_tcp_when_udp_is_blocked(self):
        import proxy
        from split_app import SplitProxy
        echo, client, header = await self.udp_fixture()
        # A firewall in between drops every UDP packet to the Host's tunnel port.
        with unittest.mock.patch.object(proxy.HostPort, "datagram_received", lambda self, data, addr: None), \
                unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            note = await SplitProxy.check_udp(self.local)
            self.assertIn(f"UDP port {self.local.main_port} on the Host did not answer", note)
            (cr, cw), reply = await self.associate()
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            for _ in range(3):
                await self.ping_pong(echo, client, header, relay)
                await asyncio.sleep(0.1)
            (channel,) = self.host.channels.values()
            self.assertFalse(channel.active)
            cw.close()

    async def test_udp_with_a_host_from_before_the_datagram_path(self):
        import proxy, time
        echo, client, header = await self.udp_fixture()
        await self.local.stop(); await self.host.stop()
        serve_main = self.host.serve_main

        async def before_datagrams(reader, writer):  # knows "U" but closes on "V"
            head = await reader.readexactly(37)
            if head[-1:] == b"V":
                return
            replay = asyncio.StreamReader()
            replay.feed_data(head)
            async def pump():
                while data := await reader.read(65536):
                    replay.feed_data(data)
                replay.feed_eof()
            task = asyncio.create_task(pump())
            try:
                await serve_main(replay, writer)
            finally:
                task.cancel()
        self.host.serve_main = before_datagrams
        await self.host.start("main")
        self.local.main_port = self.host.listener.sockets[0].getsockname()[1]
        await self.local.start("end", self.host.code)
        self.socks_port = self.local.listener.sockets[0].getsockname()[1]
        with unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True):
            (cr, cw), reply = await self.associate()
            self.assertEqual(reply[1], 0)
            relay = ("127.0.0.1", int.from_bytes(reply[8:10], "big"))
            await self.ping_pong(echo, client, header, relay)
            self.assertGreater(self.local.datagrams_after, time.monotonic())  # "U" for a while
            cw.close()

    async def test_old_host_without_udp_is_reported(self):
        async def old_serve_main(reader, writer):   # a Host from before UDP support
            await reader.readexactly(37)
        await self.local.stop(); await self.host.stop()
        self.host.serve_main = old_serve_main
        await self.host.start("main")
        port = self.host.listener.sockets[0].getsockname()[1]
        self.local.main_port = port
        old_remote = self.local.remote
        self.local.remote = lambda op, request=b"", wait=True: old_remote(op, request, wait) if op != b"P" else self.fake_probe()
        await self.local.start("end", self.host.code)
        self.socks_port = self.local.listener.sockets[0].getsockname()[1]
        (_, control), reply = await self.associate()
        control.close()
        await control.wait_closed()
        self.assertEqual(reply[1], 1)
        self.assertIn("Update the Host", self.local.status()["last"])

    async def fake_probe(self):
        r, w = await self.local.dial_host()
        return r, w


if __name__ == "__main__":
    unittest.main()


class DatagramSealTest(unittest.TestCase):
    """The datagram path's packets: authentic, once, and only from the other side."""
    def setUp(self):
        import secrets
        from proxy import Sealer
        key, sid = secrets.token_bytes(32), secrets.token_bytes(8)
        self.local, self.host = Sealer(key, sid, 0), Sealer(key, sid, 1)

    def test_round_trip_both_ways(self):
        from proxy import DATA, ACK
        self.assertEqual(self.host.open(self.local.seal(DATA, b"\x01abc")), (DATA, b"\x01abc"))
        self.assertEqual(self.local.open(self.host.seal(ACK, b"")), (ACK, b""))

    def test_tampered_replayed_reflected_and_foreign_packets_are_dropped(self):
        from proxy import DATA, Sealer
        packet = self.local.seal(DATA, b"data")
        bad = bytearray(packet); bad[-1] ^= 1
        self.assertIsNone(self.host.open(bytes(bad)))            # tampered
        self.assertIsNotNone(self.host.open(packet))
        self.assertIsNone(self.host.open(packet))                # replayed
        self.assertIsNone(self.local.open(self.local.seal(DATA, b"x")))  # reflected back to Local
        other = Sealer(bytes(32), self.local.sid, 0)
        self.assertIsNone(self.host.open(other.seal(DATA, b"x")))        # wrong key
        self.assertIsNone(self.host.open(packet[:20]))           # truncated

    def test_late_packets_inside_the_window_arrive_once(self):
        from proxy import DATA, REPLAY_WINDOW
        packets = [self.local.seal(DATA, bytes([i % 256])) for i in range(REPLAY_WINDOW + 5)]
        self.assertIsNotNone(self.host.open(packets[-1]))
        self.assertIsNotNone(self.host.open(packets[10]))       # late, but inside the window
        self.assertIsNone(self.host.open(packets[10]))
        self.assertIsNone(self.host.open(packets[0]))            # too old to tell apart from a replay
