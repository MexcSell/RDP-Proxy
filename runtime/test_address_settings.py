import asyncio
import tempfile
import unittest
from pathlib import Path
from split_app import SplitProxy
from routing import pac

class SettingsTest(unittest.TestCase):
    def test_defaults_and_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            p = SplitProxy(Path(folder), native=object())
            # No addresses are built in: the user must enter them.
            self.assertEqual(p.status()["main_ip"], "")
            self.assertEqual(p.status()["main"], "")
            self.assertEqual(p.status()["direct_ips"], ())
            # Local can't start without a Host IP.
            with self.assertRaisesRegex(ValueError, "Enter the Host IP"):
                asyncio.run(p.start("end"))
            for bad in ("", "  ", "0.0.0.0", "224.0.0.1"):
                with self.assertRaises(ValueError):
                    asyncio.run(p.configure(bad, ""))
            with self.assertRaises(ValueError):
                asyncio.run(p.configure("192.0.2.10", "not-an-ip"))
            self.assertFalse(p.address_file.exists())
            asyncio.run(p.configure("192.0.2.10", "198.51.100.5"))
            self.assertIn(b"198.51.100.5", pac("127.0.0.1:18768", p.routes.direct_ips))
            asyncio.run(p.configure("192.0.2.10", ""))
            self.assertEqual(p.status()["direct_ips"], ())
            self.assertEqual(p.status()["main"], "192.0.2.10:8443")
            self.assertNotIn(b"198.51.100.5", pac("127.0.0.1:18768", p.routes.direct_ips))
            asyncio.run(p.configure("192.0.2.10", "192.0.2.20, 192.0.2.20"))
            self.assertEqual(p.routes.direct_ips, ("192.0.2.20",))

    def test_save_reload(self):
        with tempfile.TemporaryDirectory() as folder:
            p = SplitProxy(Path(folder), native=object())
            asyncio.run(p.configure('192.0.2.10', '192.0.2.20\n192.0.2.30'))
            restored = SplitProxy(Path(folder), native=object())
            self.assertEqual(restored.main_ip, '192.0.2.10')
            self.assertEqual(restored.routes.direct_ips, ('192.0.2.20', '192.0.2.30'))
            self.assertIn(b'192.0.2.30', pac('127.0.0.1:18768', restored.routes.direct_ips))
            with self.assertRaises(ValueError):
                asyncio.run(restored.configure('invalid', '192.0.2.30'))
            restored.listener = object()
            with self.assertRaises(ValueError):
                asyncio.run(restored.configure('192.0.2.11', ''))

    def test_host_starts_without_address_and_remembers_role(self):
        async def run(folder):
            p = SplitProxy(Path(folder), native=object(), main_port=0)
            status = await p.start("main")
            try:
                self.assertTrue(status["running"])
                self.assertEqual(p.listener.sockets[0].getsockname()[0], "0.0.0.0")
            finally:
                await p.shutdown()
            return SplitProxy(Path(folder), native=object())
        with tempfile.TemporaryDirectory() as folder:
            again = asyncio.run(run(folder))
            self.assertEqual(again.preferences["role"], "main")

    def test_mode_is_validated_and_defaults_to_browser(self):
        with tempfile.TemporaryDirectory() as folder:
            p = SplitProxy(Path(folder), native=object())
            self.assertEqual(p.status()["mode"], "browser")
            with self.assertRaisesRegex(ValueError, "HTTP or SOCKS5"):
                asyncio.run(p.start("end", mode="everything"))

    def test_legacy_route_never_starts_the_adapter(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "preferences.json").write_text('{"role":"end","mode":"all"}')
            p = SplitProxy(path, native=object())
            self.assertEqual(p.status()["mode"], "manual")
            self.assertIn("All programs", p.status()["last"])
            for role in ("end", "proxy"):
                with self.assertRaisesRegex(ValueError, "All programs"):
                    asyncio.run(p.start(role, mode="all"))
            self.assertIsNone(p.listener)

if __name__ == '__main__':
    unittest.main()


