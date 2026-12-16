"""All programs mode, without Windows: a fake elevated helper speaks the same protocol."""
import asyncio
import hashlib
import http.server
import io
import json
import os
import socket
import tempfile
import threading
import unittest
import unittest.mock
import zipfile
from pathlib import Path

import adapters
import tun
from proxy import Proxy
from routing import require_download_route
from split_app import SplitProxy


OWN = {"id": adapters.own_instance_id(), "name": "sing-tun Tunnel", "present": False, "problem": 0}
ASTRILL = {"id": "SWD\\Wintun\\{0F0E0D0C-0B0A-0908-0706-050403020100}", "name": "Astrill Tunnel",
           "present": True, "problem": 0}
ASTRILL_DISABLED = {**ASTRILL, "problem": adapters.CM_PROB_DISABLED}
HIDDEN = {"id": "SWD\\Wintun\\{11111111-2222-3333-4444-555555555555}", "name": "Old VPN Tunnel",
          "present": False, "problem": 0}
WIFI = {"id": "PCI\\VEN_8086&DEV_2723\\4&1", "name": "Intel(R) Wi-Fi 6 AX200", "present": True, "problem": 0}
TAP_DISABLED = {"id": "ROOT\\NET\\0001", "name": "TAP-Windows Adapter V9", "present": True,
                "problem": adapters.CM_PROB_DISABLED}


class FakeHelper:
    """Stands in for tun_helper.py running elevated: no UAC prompt, no sing-box."""

    def __init__(self, behaviour="ok"):
        self.behaviour, self.config, self.stopped = behaviour, None, threading.Event()
        self.socket = None

    def __call__(self, executable, parameters):
        if self.behaviour == "declined":
            raise ValueError("Administrator approval was declined.")
        port, nonce = parameters.split()[-2:]
        threading.Thread(target=self.run, args=(int(port), nonce), daemon=True).start()

    def run(self, port, nonce):
        self.socket = socket.create_connection(("127.0.0.1", port))
        with self.socket, self.socket.makefile("rwb") as stream:
            self.exchange(stream, nonce)

    def exchange(self, stream, nonce):
        def tell(message):
            stream.write(json.dumps(message).encode() + b"\n")
            stream.flush()

        tell({"hello": nonce})
        self.config = json.loads(stream.readline())["config"]
        if self.behaviour == "refuses":
            tell({"error": adapters.refusal([ASTRILL_DISABLED])})
            return
        if self.behaviour == "fails":
            tell({"error": "sing-box stopped while starting.", "log": ["FATAL start service: open tun: access denied"]})
            return
        tell({"ok": True, "notice": adapters.removal_notice([HIDDEN], "since All programs mode started")
              if self.behaviour == "sweeps" else ""})
        if self.behaviour == "exits":
            tell({"error": "sing-box exited (code 1).", "log": ["ERROR network unreachable"]})
            return
        if stream.readline():
            tell({"stopped": True, "notice": adapters.removal_notice([ASTRILL], "while All programs mode ran")
                  if self.behaviour == "sweeps" else ""})
        self.stopped.set()


def release_zip(exe_bytes):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr(tun.RELEASE_MEMBER, exe_bytes)
        z.writestr("sing-box-1.14.8-windows-amd64/LICENSE", "license")
    return data.getvalue()


class FakeProxyServer(http.server.ThreadingHTTPServer):
    """An HTTP proxy that answers every request itself with the release archive."""

    def __init__(self, body):
        self.body, self.requests = body, []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(handler):
                self.requests.append(handler.path)
                handler.send_response(200)
                handler.send_header("Content-Length", str(len(self.body)))
                handler.end_headers()
                handler.wfile.write(self.body)

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class TunTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        exe = Path(self.folder.name) / "sing-box.exe"
        exe.write_bytes(b"stand-in for sing-box")
        self.patches = [unittest.mock.patch.object(tun, "SING_BOX", exe),
                        unittest.mock.patch.object(tun, "SING_BOX_SHA256", tun.file_sha256(exe))]
        for p in self.patches:
            p.start()

    async def asyncTearDown(self):
        for p in self.patches:
            p.stop()
        self.folder.cleanup()

    def test_config(self):
        config = tun.build_config("198.51.100.7", ("192.0.2.20",), 1080, (b"pap", b"secret"))
        inbound = config["inbounds"][0]
        self.assertEqual(inbound["type"], "tun")
        self.assertTrue(inbound["auto_route"] and inbound["strict_route"])
        # The tunnel to the Host and the Direct IPs must never enter the adapter (loops).
        self.assertIn("198.51.100.7/32", inbound["route_exclude_address"])
        self.assertIn("192.0.2.20/32", inbound["route_exclude_address"])
        host = config["outbounds"][0]
        self.assertEqual((host["type"], host["server"], host["server_port"]), ("socks", "127.0.0.1", 1080))
        self.assertEqual((host["username"], host["password"]), ("pap", "secret"))
        self.assertEqual(config["route"]["final"], "host")
        self.assertEqual(config["dns"]["servers"][0]["detour"], "host")
        self.assertEqual(config["dns"]["strategy"], "ipv4_only")
        actions = [rule.get("action") or rule.get("outbound") for rule in config["route"]["rules"]]
        self.assertLess(actions.index("sniff"), actions.index("hijack-dns"))
        self.assertIn({"protocol": "quic", "action": "reject"}, config["route"]["rules"])

    async def test_start_and_stop(self):
        helper = FakeHelper()
        mode = tun.TunMode(launcher=helper)
        await mode.start({"log": {"level": "warn"}})
        self.assertTrue(mode.running)
        self.assertEqual(helper.config, {"log": {"level": "warn"}})
        await mode.stop()
        self.assertFalse(mode.running)
        self.assertTrue(helper.stopped.wait(5))
        self.assertEqual(mode.failure, "")
        # Nothing with the configuration (and its SOCKS5 password) was written to disk.
        self.assertEqual(os.listdir(self.folder.name), ["sing-box.exe"])

    async def test_declined_prompt(self):
        mode = tun.TunMode(launcher=FakeHelper("declined"))
        with self.assertRaisesRegex(ValueError, "declined"):
            await mode.start({})
        self.assertFalse(mode.running)

    async def test_start_failure_shows_sing_box_log(self):
        mode = tun.TunMode(launcher=FakeHelper("fails"))
        with self.assertRaisesRegex(ValueError, "access denied"):
            await mode.start({})
        self.assertFalse(mode.running)

    async def test_unexpected_exit_is_reported(self):
        mode = tun.TunMode(launcher=FakeHelper("exits"))
        await mode.start({})
        await asyncio.wait_for(mode.watch, 5)
        self.assertFalse(mode.running)
        self.assertIn("network unreachable", mode.failure)

    def test_own_adapter_id_matches_sing_tun(self):
        # sing-tun: GUID = MD5("wintun" + name) read as a Windows GUID (little-endian fields).
        digest = hashlib.md5(b"wintunPairedAppProxy").digest()
        expected = "{%08X-%04X-%04X-%s-%s}" % (int.from_bytes(digest[0:4], "little"),
                                                int.from_bytes(digest[4:6], "little"),
                                                int.from_bytes(digest[6:8], "little"),
                                                digest[8:10].hex().upper(), digest[10:16].hex().upper())
        self.assertEqual(adapters.own_instance_id(), "SWD\\WINTUN\\" + expected)
        self.assertEqual(adapters.ADAPTER, tun.ADAPTER)
        self.assertTrue(adapters.is_own({**OWN, "id": OWN["id"].lower()}))

    def test_disabled_wintun_adapter_of_another_program_blocks_start(self):
        # Only other programs' Wintun adapters that are present with a problem: the sweep's
        # own condition. Hidden ones are only reported; other drivers are never touched.
        self.assertEqual(adapters.at_risk([OWN, ASTRILL, HIDDEN, WIFI, TAP_DISABLED]), [])
        self.assertEqual(adapters.at_risk([{**OWN, "present": True, "problem": 22}, ASTRILL_DISABLED]),
                         [ASTRILL_DISABLED])
        self.assertEqual(adapters.at_risk([{**ASTRILL, "problem": -1}]), [{**ASTRILL, "problem": -1}])
        text = adapters.refusal([ASTRILL_DISABLED])
        self.assertIn('"Astrill Tunnel"', text)
        self.assertIn("is disabled", text)
        self.assertIn("HTTP", text)
        self.assertIn("disabled or not working", adapters.refusal([{**ASTRILL, "problem": 10}]))

    def test_vanished_adapters_are_named(self):
        before = [OWN, ASTRILL, HIDDEN, WIFI]
        after = [{**OWN, "present": True}, ASTRILL, WIFI]
        self.assertEqual(adapters.vanished(before, after), [HIDDEN])
        self.assertEqual(adapters.vanished(before, [ASTRILL, HIDDEN, WIFI]), [])   # own adapter: not reported
        self.assertEqual(adapters.vanished(None, after), [])                     # unchecked: nothing claimed
        self.assertEqual(adapters.vanished(before, None), [])
        self.assertEqual(adapters.removal_notice([], "x"), "")
        text = adapters.removal_notice([HIDDEN], "since All programs mode started")
        self.assertIn('"Old VPN Tunnel"', text)
        self.assertIn("Wintun", text)
        self.assertNotIn("Wintun driver", adapters.removal_notice([WIFI], "x"))
        self.assertIn("and others", adapters.removal_notice([HIDDEN, WIFI, ASTRILL, OWN], "x"))

    def test_snapshot_fails_open(self):
        def broken():
            raise OSError("SetupDiGetClassDevsW failed")
        self.assertIsNone(adapters.snapshot(broken))

        def bad_argument():
            raise TypeError("wrong type")              # e.g. ctypes.ArgumentError on Windows
        self.assertIsNone(adapters.snapshot(bad_argument))
        self.assertEqual(adapters.risky(None), [])
        self.assertEqual(adapters.risky([{"id": None}]), [])  # a malformed entry doesn't block Start
        self.assertEqual(adapters.report([{"id": None}], [], "x"), "")
        self.assertEqual(adapters.risky([ASTRILL_DISABLED]), [ASTRILL_DISABLED])
        self.assertEqual(adapters.snapshot(lambda: [WIFI]), [WIFI])

    def test_tunnel_launch_requires_exclusive_wintun_and_known_inventory(self):
        self.assertIsNone(adapters.launch_refusal([OWN, WIFI, TAP_DISABLED]))
        self.assertIn('Windows could not', adapters.launch_refusal(None))
        self.assertIn('Windows could not', adapters.launch_refusal([{'id': None}]))
        self.assertIn('Astrill Tunnel', adapters.launch_refusal([OWN, ASTRILL]))
        self.assertIn('Old VPN Tunnel', adapters.launch_refusal([HIDDEN]))

    def test_download_gateway_requires_active_non_bypass_route(self):
        require_download_route(b"CONNECT", "1.1.1.1", 443, True, ())
        for args in (
            (b"CONNECT", "1.1.1.1", 443, False, ()),
            (b"CONNECT", "1.1.1.1", 443, True, ("1.1.1.1",)),
            (b"GET", "1.1.1.1", 443, True, ()),
            (b"CONNECT", "1.1.1.1", 80, True, ()),
            (b"CONNECT", "169.254.169.254", 443, True, ()),
            (b"CONNECT", "224.0.0.1", 443, True, ()),
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                require_download_route(*args)

    async def test_refused_start_names_the_adapter(self):
        mode = tun.TunMode(launcher=FakeHelper("refuses"))
        with self.assertRaisesRegex(ValueError, "Astrill Tunnel"):
            await mode.start({})
        self.assertFalse(mode.running)

    async def test_wrong_sing_box_file_is_refused(self):
        tun.SING_BOX.write_bytes(b"tampered")
        helper = FakeHelper()
        mode = tun.TunMode(launcher=helper)
        with unittest.mock.patch.object(tun, "fetch_sing_box", side_effect=OSError("offline")):
            with self.assertRaisesRegex(ValueError, "not the expected file.*offline.*copy sing-box.exe"):
                await mode.start({})
        self.assertIsNone(helper.socket)   # the helper never ran
        self.assertEqual(mode.progress, "")

    async def download(self, body, archive_hash=None):
        """Replace sing-box.exe with an LFS pointer, then let prepare() fetch the release."""
        exe = b"stand-in for sing-box"
        proxy = FakeProxyServer(body)
        tun.SING_BOX.write_bytes(b"version https://git-lfs.github.com/spec/v1\noid sha256:3d01\nsize 82584576\n")
        try:
            with unittest.mock.patch.object(tun, "RELEASE_SHA256", archive_hash or hashlib.sha256(body).hexdigest()), \
                    unittest.mock.patch.object(tun, "RELEASE_URL", "http://example.invalid/sing-box.zip"):
                await tun.TunMode(launcher=FakeHelper()).prepare(f"http://127.0.0.1:{proxy.server_port}")
        finally:
            proxy.shutdown()
            proxy.server_close()
        return proxy.requests, exe

    async def test_missing_sing_box_is_downloaded_through_the_proxy(self):
        requests, exe = await self.download(release_zip(b"stand-in for sing-box"))
        self.assertEqual(requests, ["http://example.invalid/sing-box.zip"])  # sent to the proxy
        self.assertEqual(tun.SING_BOX.read_bytes(), exe)
        self.assertEqual(os.listdir(self.folder.name), ["sing-box.exe"])     # no partial files

    async def test_download_with_wrong_archive_is_refused(self):
        body = release_zip(b"stand-in for sing-box")
        with self.assertRaisesRegex(ValueError, "downloading it failed.*archive is not the expected file"):
            await self.download(body, archive_hash="0" * 64)
        self.assertTrue(tun.SING_BOX.read_bytes().startswith(b"version https://git-lfs"))
        self.assertEqual(os.listdir(self.folder.name), ["sing-box.exe"])

    async def test_download_with_wrong_exe_is_refused(self):
        with self.assertRaisesRegex(ValueError, "sing-box.exe is not the expected file"):
            await self.download(release_zip(b"something else"))
        self.assertTrue(tun.SING_BOX.read_bytes().startswith(b"version https://git-lfs"))
        self.assertEqual(os.listdir(self.folder.name), ["sing-box.exe"])

    async def test_local_all_programs_mode(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            host = Proxy(Path(a), main_port=0)
            await host.start("main")
            port = host.listener.sockets[0].getsockname()[1]
            helper = FakeHelper()
            local = SplitProxy(Path(b), native=object(), tun=tun.TunMode(launcher=helper),
                               main_ip="127.0.0.1", main_port=port, local_port=0)
            local.routes.port = 0
            local.settings.start = lambda: self.fail("All programs mode must not switch the Windows proxy")
            fetched = []
            exe = tun.SING_BOX.read_bytes()
            tun.SING_BOX.unlink()

            def fetch(proxy_url, progress, cancel):
                fetched.append(proxy_url)
                tun.SING_BOX.write_bytes(exe)

            try:
                with unittest.mock.patch.object(tun, "fetch_sing_box", fetch):
                    status = await local.start("end", host.code, "all")
                # The download goes through Local's own HTTP proxy, so it leaves from the Host.
                self.assertEqual(fetched, [f"http://127.0.0.1:{local.routes.port}"])
                self.assertEqual((status["running"], status["mode"]), (True, "all"))
                socks_port = local.listener.sockets[0].getsockname()[1]
                self.assertEqual(helper.config["outbounds"][0]["server_port"], socks_port)
                self.assertIn("127.0.0.1/32", helper.config["inbounds"][0]["route_exclude_address"])
                self.assertEqual(local.preferences["mode"], "all")
                await local.stop()
                self.assertTrue(helper.stopped.wait(5))
            finally:
                await local.shutdown()
                await host.stop()

    async def test_local_reports_removed_adapters(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            host = Proxy(Path(a), main_port=0)
            await host.start("main")
            port = host.listener.sockets[0].getsockname()[1]
            helper = FakeHelper("sweeps")
            local = SplitProxy(Path(b), native=object(), tun=tun.TunMode(launcher=helper),
                               main_ip="127.0.0.1", main_port=port, local_port=0)
            local.routes.port = 0
            try:
                status = await local.start("end", host.code, "all")
                self.assertIn('"Old VPN Tunnel"', status["note"])
                status = await local.stop()
                self.assertTrue(helper.stopped.wait(5))
                self.assertIn('"Astrill Tunnel"', status["last"])
                self.assertIn("while All programs mode ran", status["last"])
            finally:
                await local.shutdown()
                await host.stop()

    async def test_local_stops_when_sing_box_exits(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            host = Proxy(Path(a), main_port=0)
            await host.start("main")
            port = host.listener.sockets[0].getsockname()[1]
            local = SplitProxy(Path(b), native=object(), tun=tun.TunMode(launcher=FakeHelper("exits")),
                               main_ip="127.0.0.1", main_port=port, local_port=0)
            local.routes.port = 0
            try:
                await local.start("end", host.code, "all")
                for _ in range(50):
                    if not local.status()["running"]:
                        break
                    await asyncio.sleep(0.1)
                status = local.status()
                self.assertFalse(status["running"])   # not "Running" while traffic leaks out
                self.assertIn("network unreachable", status["last"])
            finally:
                await local.shutdown()
                await host.stop()


if __name__ == "__main__":
    unittest.main()

