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
        _, reply = await self.associate()
        self.assertEqual(reply[1], 1)
        self.assertIn("Update the Host", self.local.status()["last"])

    async def fake_probe(self):
        r, w = await self.local.dial_host()
        return r, w


if __name__ == "__main__":
    unittest.main()
