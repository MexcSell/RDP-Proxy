import asyncio
import sys
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from traffic import TrafficPolicy
from split_app import SplitProxy
from windows_egress import open_upstream


class TrafficTest(unittest.IsolatedAsyncioTestCase):
    def test_detect_nested_egress_without_changing_routes(self):
        from windows_egress import route_note
        with patch("windows_egress.selected_index_for", side_effect=[None, 8]) as check:
            self.assertIn("PairedAppProxy", route_note(["192.0.2.1", "192.0.2.2"]))
            check.assert_called_with("192.0.2.2", "PairedAppProxy")
        with patch("windows_egress.selected_index_for", return_value=None):
            self.assertEqual(route_note(["192.0.2.1"]), "")
        with patch("windows_egress.selected_index_for", side_effect=OSError):
            self.assertEqual(route_note(["192.0.2.1"]), "")

    async def test_slow_first_address_does_not_delay_healthy_candidate(self):
        from proxy import dial_destination
        ips = ["1.1.1.1", "8.8.8.8"]
        answers = [(None,None,None,None,(ip,443)) for ip in ips]
        stopped = asyncio.Event()
        async def connect(ip, port, **kwargs):
            self.assertEqual(kwargs["local_addr"], ("0.0.0.0",0))
            if ip == ips[0]:
                try:
                    await asyncio.sleep(10)
                finally:
                    stopped.set()
            return ip,port
        with patch.object(asyncio.get_running_loop(), "getaddrinfo",return_value=answers), \
             patch("asyncio.open_connection",side_effect=connect):
            result = await asyncio.wait_for(dial_destination("example.org",443,"0.0.0.0"),2)
            self.assertEqual(result,(ips[1],443))
            self.assertTrue(stopped.is_set())
    @unittest.skipUnless(sys.platform == "win32", "Windows program rules")
    async def test_native_matching_matches_and_denies_unknown_owners(self):
        from peer import ProgramMatcher
        matcher = ProgramMatcher([sys.executable.upper()])
        try:
            self.assertIs(await matcher.match(os.getpid()), True)
            self.assertIsNone(await matcher.match(0))
            self.assertIs(await matcher.match(os.getpid()), True)
        finally:
            await matcher.close()
        other = ProgramMatcher([r"C:\other\application.exe"])
        try:
            self.assertIs(await other.match(os.getpid()), False)
        finally:
            await other.close()

    def test_legacy_astrill_hidden_device_is_protected(self):
        from adapters import launch_refusal
        for key, value in (("hardware_ids", "wintun"), ("service", "Wintun"), ("name", "Astrill VPN")):
            device = {"name": "", "id": r"ROOT\NET\0000", "present": False, key: value}
            self.assertIn("unavailable", launch_refusal([device]))

    def test_program_and_ip_filters(self):
        p = TrafficPolicy(program_mode="only", programs=r"C:\Tools\Client.exe",
                          ip_mode="exclude", ips="192.0.2.0/24, 1.1.1.1", udp="block")
        self.assertEqual(p.route("tcp", "8.8.8.8", r"c:\tools\CLIENT.exe"), "proxy")
        self.assertEqual(p.route("tcp", "192.0.2.5", r"C:\Tools\Client.exe"), "direct")
        self.assertEqual(p.route("tcp", "8.8.8.8", r"D:\Tools\Client.exe"), "direct")
        self.assertEqual(p.route("tcp", "8.8.8.8", None), "block")
        self.assertEqual(p.route("udp", "1.1.1.1", r"C:\Tools\Client.exe"), "block")
        self.assertEqual(p.route("tcp", "test.example", r"C:\Tools\Client.exe"), "proxy")

    def test_invalid_filter_fails_closed(self):
        for data in (dict(tcp="unknown"), dict(udp="foo"), dict(ips="::1"),
                     dict(ip_mode="only"), dict(program_mode="exclude"), dict(programs="x.exe")):
            with self.assertRaises(ValueError):
                TrafficPolicy(**data)

    async def test_verified_astrill_required(self):
        with patch("windows_egress.astrill_index_for", return_value=None), \
                patch("asyncio.open_connection") as dial:
            with self.assertRaisesRegex(OSError, "Astrill"):
                await open_upstream("1.1.1.1", 443, require_astrill=True)
            dial.assert_not_called()

    async def test_egress_monitor_closes_only_affected_transports(self):
        from windows_egress import RouteGuard
        from unittest.mock import Mock
        guard = RouteGuard()
        left, right = Mock(), Mock()
        left.is_closing.return_value = right.is_closing.return_value = False
        guard.track(left, "192.0.2.1", 7)
        guard.track(right, "192.0.2.2", 7)
        with patch("windows_egress.astrill_index_for", side_effect=lambda ip: 7 if ip.endswith(".2") else None):
            guard.check()
        left.abort.assert_called_once()
        right.abort.assert_not_called()
        right.is_closing.return_value = True
        guard.check()
        self.assertFalse(guard.active)

    async def test_periodic_sample_respects_cooldown(self):
        from upstream import Upstream, Endpoint
        ips = ["192.0.2.1","192.0.2.2","192.0.2.3"]
        server = Upstream("socks5", "test.invalid", 1080, ips=ips)
        server.stats = {ips[0]:Endpoint(latency=.001), ips[1]:Endpoint(latency=.5),
                        ips[2]:Endpoint(until=float("inf"))}
        with patch("upstream.open_upstream", return_value=(1,2)) as dial:
            for _ in range(16):
                await server.dial()
            self.assertEqual([c.args[0] for c in dial.call_args_list], [ips[0]]*15+[ips[1]])

    async def test_failing_address_cools_down_before_retry(self):
        from upstream import Upstream
        server = Upstream("socks5", "test.invalid", 1080, ips=["192.0.2.1", "192.0.2.2"])
        with patch("upstream.open_upstream", side_effect=[OSError("offline"), (1, 2), (3, 4)]) as dial:
            self.assertEqual(await server.dial(), (1, 2))
            self.assertEqual(await server.dial(), (3, 4))
            self.assertEqual([c.args[0] for c in dial.call_args_list], ["192.0.2.1", "192.0.2.2", "192.0.2.2"])
            self.assertTrue(server.health()[0]["cooldown"])

    async def test_save_and_reload(self):
        with TemporaryDirectory() as folder, patch("identity.protect", lambda data, decrypt=False: data):
            p = SplitProxy(Path(folder), native=object())
            await p.configure_traffic({"tcp":"block", "udp":"proxy", "ips":"1.1.1.1", "ip_mode":"only"})
            again = SplitProxy(Path(folder), native=object())
            self.assertEqual(again.status()["traffic"]["tcp"], "block")
            self.assertEqual(again.policy.route("udp", "1.1.1.1", None), "proxy")
            with self.assertRaises(ValueError):
                await again.configure_traffic({"udp":"bad"})
            self.assertEqual(again.policy.route("tcp", "1.1.1.1", None), "block")
