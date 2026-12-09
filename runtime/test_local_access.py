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

        async def no_main(op):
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
        with self.assertRaisesRegex(OSError, "Main could not open"):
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


if __name__ == "__main__":
    unittest.main()
