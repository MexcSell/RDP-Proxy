"""Exercise the panel API and saved routing choice without opening sockets or changing Windows."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from app import Panel
from split_app import SplitProxy
from upstream import Upstream


class RoutingChoiceTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.preferences = self.folder / "preferences.json"
        self.tun = SimpleNamespace(
            packet_backend=True, backend_options=True, failure="", progress="", notice="", stop_notice="",
            start_packets=AsyncMock(), start_ethernet=AsyncMock(), stop=AsyncMock())
        listener = Mock(start_serving=AsyncMock(), wait_closed=AsyncMock(),
                        sockets=[Mock(getsockname=lambda: ("127.0.0.1", 18767))])
        self.listen = self.enterContext(patch("proxy.asyncio.start_server", return_value=listener))
        self.enterContext(patch("split_app.route_note", return_value=""))
        self.enterContext(patch("split_app.is_local_address", return_value=False))
        self.enterContext(patch("split_app.save"))
        self.enterContext(patch.object(Upstream, "check"))

        async def resolve(server):
            server.ips = [server.host]
            return server.ips
        self.resolve = self.enterContext(patch.object(Upstream, "resolve", autospec=True, side_effect=resolve))
        self.reload()

    def reload(self):
        p = self.proxy = SplitProxy(self.folder, native=object(), tun=self.tun)
        p.proxy_settings = p.validate_proxy("socks5", "192.0.2.1", "1080", "", "", "192.0.2.2")
        p.routes.listen = AsyncMock()
        p.routes.switch = AsyncMock()
        p.proxy_udp_note = AsyncMock(return_value="")
        p.settings.start = Mock()
        self.panel = SimpleNamespace(proxy=p, preferred="proxy", start_task=None)

    async def start(self, **options):
        # The same request as --start-proxy when no explicit backend is passed.
        return await Panel.action(self.panel, "/api/start", {"role": "proxy", "mode": "manual", **options})

    async def test_packet_default_for_new_legacy_and_invalid_preferences(self):
        for saved in ({}, {"mode": "manual"}, {"mode": "manual", "backend": "unknown"}):
            with self.subTest(saved=saved):
                self.preferences.write_text(json.dumps(saved), encoding="utf-8")
                self.reload()
                status = await Panel.action(self.panel, "/api/status", {})
                self.assertTrue(status["backend_options"])
                self.assertEqual(status["backend"], "packet")
                self.assertEqual((await self.start())["backend"], "packet")
                await self.proxy.stop()
        self.assertEqual(self.tun.start_packets.await_count, 3)
        self.tun.start_ethernet.assert_not_awaited()

    async def test_select_ethernet_restart_and_switch_back(self):
        status = await self.start(backend="ethernet")
        self.assertEqual((status["backend"], status["mode"]), ("ethernet", "all"))
        self.tun.start_ethernet.assert_awaited_once_with(
            ["192.0.2.1"], ("192.0.2.2",), 18767, self.proxy.socks_auth, True, tcp=True)
        self.tun.start_packets.assert_not_awaited()
        await self.proxy.stop()
        self.reload()
        self.assertEqual(self.proxy.status()["backend"], "ethernet")
        self.assertEqual((await self.start())["backend"], "ethernet")
        self.assertEqual(self.tun.start_ethernet.await_count, 2)
        await self.proxy.stop()
        self.assertEqual((await self.start(backend="packet"))["backend"], "packet")
        self.tun.start_packets.assert_awaited_once()
        await self.proxy.stop()
        self.reload()
        self.assertEqual(self.proxy.status()["backend"], "packet")

    async def test_auto_protocol_uses_selected_backend_and_tcp_only(self):
        await Panel.action(self.panel, "/api/proxy", {"kind": "http_auto", "host": "192.0.2.3", "port": "3128"})
        await self.proxy.configure_traffic({"tcp": "proxy", "udp": "block"})
        status = await self.start(backend="ethernet", mode="browser")
        self.assertEqual(status["proxy_server"]["kind"], "http_auto")
        self.assertTrue(self.proxy.upstream.socks_fallback)
        self.tun.start_ethernet.assert_awaited_once_with(
            ["192.0.2.3"], (), 18767, self.proxy.socks_auth, False, tcp=True)
        self.proxy.settings.start.assert_not_called()
        await self.proxy.stop()

    async def test_udp_only_is_forwarded_to_selected_backend(self):
        await self.proxy.configure_traffic({"tcp": "block", "udp": "proxy"})
        await self.start(backend="ethernet")
        self.proxy.proxy_udp_note.assert_awaited_once()
        self.tun.start_ethernet.assert_awaited_once_with(
            ["192.0.2.1"], ("192.0.2.2",), 18767, self.proxy.socks_auth, True, tcp=False)
        self.tun.start_packets.assert_not_awaited()
        await self.proxy.stop()

    async def test_browser_only_preserves_saved_choice(self):
        self.proxy.remember(backend="ethernet")
        self.proxy.proxy_settings["kind"] = "http"
        with self.assertRaisesRegex(ValueError, "All programs"):
            await self.start(mode="browser", backend="ethernet")
        self.assertEqual((await self.start(mode="browser"))["mode"], "browser")
        self.proxy.settings.start.assert_called_once()
        self.tun.start_packets.assert_not_awaited()
        self.tun.start_ethernet.assert_not_awaited()
        await self.proxy.stop()
        self.reload()
        self.assertEqual(self.proxy.status()["backend"], "ethernet")

    async def test_reject_bad_request_before_network_or_stop(self):
        for backend in ("", "unknown"):
            with self.assertRaisesRegex(ValueError, "routing"):
                await self.start(backend=backend)
        with self.assertRaisesRegex(ValueError, "All programs"):
            await self.start(role="end", backend="ethernet")
        self.tun.backend_options = False
        self.assertFalse(self.proxy.status()["backend_options"])
        with self.assertRaisesRegex(ValueError, "unavailable"):
            await self.start(backend="ethernet")
        self.resolve.assert_not_awaited()
        self.listen.assert_not_awaited()
        self.tun.stop.assert_not_awaited()
        self.assertFalse(self.preferences.exists())

    async def test_running_route_cannot_be_switched_by_duplicate_start(self):
        await self.start(backend="packet")
        with self.assertRaisesRegex(ValueError, "Stop"):
            await self.start(backend="ethernet")
        self.assertTrue(self.proxy.status()["running"])
        self.assertEqual(self.proxy.status()["backend"], "packet")
        self.tun.stop.assert_not_awaited()
        self.tun.start_ethernet.assert_not_awaited()
        await self.proxy.stop()

    async def test_failed_start_restores_previous_selection(self):
        self.proxy.remember(backend="ethernet")
        self.tun.start_packets.side_effect = ValueError("driver unavailable")
        with self.assertRaisesRegex(ValueError, "driver unavailable"):
            await self.start(backend="packet")
        self.tun.stop.assert_awaited_once()
        self.tun.start_ethernet.assert_not_awaited()
        self.assertFalse(self.proxy.status()["running"])
        self.assertEqual(self.proxy.status()["backend"], "ethernet")
        self.reload()
        self.assertEqual(self.proxy.status()["backend"], "ethernet")

    async def test_non_desktop_keeps_per_app_mode(self):
        self.proxy.tun = None
        self.assertFalse(self.proxy.status()["backend_options"])
        with self.assertRaisesRegex(ValueError, "All programs"):
            await self.start(backend="ethernet")
        self.assertEqual((await self.start())["mode"], "manual")
        await self.proxy.stop()


if __name__ == "__main__":
    unittest.main()
