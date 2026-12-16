import asyncio
import unittest
from unittest.mock import AsyncMock, Mock, patch

from upstream import Upstream, ProxyRefused


class SetupTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.u = Upstream("socks5", "proxy.invalid", 1080)
        self.first, self.second = Mock(), Mock()
        self.reader = asyncio.StreamReader()
        self.reader.feed_data(b"\x05\x00\x00\x01" + bytes(6))
        self.u.dial = AsyncMock(side_effect=[(self.reader, self.first), (self.reader, self.second)])
        for writer in (self.first, self.second):
            writer.drain = AsyncMock()
            writer.is_closing.return_value = False

    async def asyncTearDown(self):
        await self.u.close()

    async def test_timeout_then_success(self):
        self.u.socks_login = AsyncMock(side_effect=[TimeoutError(), None])
        _, w = await self.u.connect("example.com", 443)
        self.assertIs(w, self.second)
        self.first.close.assert_called_once()
        self.assertEqual(self.u.dial.await_count, 2)
        self.first.write.assert_not_called()
        self.second.write.assert_called_once()

    async def test_stalled_reply_has_one_retry_and_cleanup(self):
        self.u.socks_login = AsyncMock()
        with patch("upstream.read_reply", side_effect=TimeoutError()):
            with self.assertRaisesRegex(ProxyRefused, "SOCKS5 CONNECT after two attempts"):
                await self.u.connect("example.com", 443)
        self.assertEqual(self.u.dial.await_count, 2)
        self.first.close.assert_called_once()
        self.second.close.assert_called_once()

    async def test_authentication_failure_is_final(self):
        self.u.socks_login = AsyncMock(side_effect=ProxyRefused(2, "bad login"))
        with self.assertRaisesRegex(ProxyRefused, "bad login"):
            await self.u.connect("example.com", 443)
        self.u.dial.assert_awaited_once()
        self.first.close.assert_called_once()

    async def test_cancel_does_not_retry(self):
        self.u.socks_login = AsyncMock(side_effect=asyncio.CancelledError())
        with self.assertRaises(asyncio.CancelledError):
            await self.u.connect("example.com", 443)
        self.u.dial.assert_awaited_once()
        self.first.close.assert_called_once()

    async def test_probe_restricted_to_original_destination(self):
        self.u._store(self.reader, self.first, ("1.1.1.1", 443))
        self.assertIsNone(self.u._take("example.com", 443))
        self.assertIsNone(self.u._take("1.1.1.1", 80))
        _, writer = await self.u.connect("1.1.1.1", 443)
        self.assertIs(writer, self.first)
        self.u.dial.assert_not_called()
        self.first.write.assert_not_called()
        self.assertFalse(self.u._ready)

    async def test_prepared_login_once_and_cleanup(self):
        self.u.socks_login = AsyncMock()
        await self.u._prepare()
        _, w = await self.u.connect("example.com", 443)
        self.assertIs(w, self.first)
        self.u.socks_login.assert_awaited_once()
        await self.u._prepare()
        await self.u.close()
        self.second.close.assert_called_once()
        self.assertFalse(self.u._ready)

    async def test_http_first_same_server_socks_backup(self):
        self.u.kind = "http"
        self.u.socks_fallback = True
        self.u.http_connect = AsyncMock(side_effect=TimeoutError())
        self.u.socks_login = AsyncMock()
        _, writer = await self.u.connect("example.com",443)
        self.assertIs(writer, self.second)
        self.first.close.assert_called_once()
        self.u.socks_login.assert_awaited_once_with(self.reader, self.second)
        self.assertEqual(self.second.write.call_args.args[0], b"\x05\x01\x00\x03\x0bexample.com\x01\xbb")

    async def test_http_first_does_not_retry_denials(self):
        self.u.kind = "http"
        self.u.socks_fallback = True
        self.u.http_connect = AsyncMock(side_effect=ProxyRefused(2,"denied",fault=False))
        with self.assertRaisesRegex(ProxyRefused,"denied"):
            await self.u.connect("example.com",443)
        self.u.dial.assert_awaited_once()

    async def test_saved_auto_route(self):
        import tempfile
        from pathlib import Path
        from split_app import SplitProxy
        from desktop_tunnel import DesktopTunnel
        with tempfile.TemporaryDirectory() as root:
            p=SplitProxy(Path(root), native=object(),tun=DesktopTunnel(),local_port=0)
            await p.configure_proxy("http_auto","192.0.2.5","8540","alice","secret",False,"")
            p=SplitProxy(Path(root), native=object(),tun=DesktopTunnel(),local_port=0)
            p.routes.port=0
            self.assertEqual(p.status()["proxy_server"]["kind"],"http_auto")
            self.assertNotIn("secret", str(p.status()))
            await p.configure_traffic({"tcp":"proxy","udp":"block"})
            try:
                with patch.object(Upstream,"check"),patch.object(p.tun,"start_packets"):
                    await p.start("proxy",mode="browser")
                    self.assertTrue(p.upstream.socks_fallback)
                    self.assertEqual(p.upstream.kind,"http")
                    self.assertEqual(p.mode,"all")
            finally:
                await p.shutdown()
