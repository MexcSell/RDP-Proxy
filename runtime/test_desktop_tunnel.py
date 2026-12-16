import ctypes
import ipaddress
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from desktop_tunnel import DesktopTunnel, PACKET, packet_filter, verify_files
from split_app import SplitProxy
from upstream import Upstream


class DesktopRouting(unittest.IsolatedAsyncioTestCase):
    async def test_transport_choices(self):
        for tcp, udp in ((True, False), (False, True), (True, True)):
            with self.subTest(tcp=tcp, udp=udp), tempfile.TemporaryDirectory() as directory:
                tunnel = DesktopTunnel()
                proxy = SplitProxy(Path(directory), native=object(), tun=tunnel, local_port=0)
                proxy.routes.port = 0
                await proxy.configure_proxy("socks5", "192.0.2.42", "1080", "", "", False, "")
                await proxy.configure_traffic({"tcp": "proxy" if tcp else "block",
                                               "udp": "proxy" if udp else "block"})
                try:
                    with patch.object(Upstream, "check") as probe, patch.object(
                            proxy, "proxy_udp_note", return_value="") as assoc, patch.object(
                            tunnel, "start_packets") as start:
                        await proxy.start("proxy", mode="manual")
                        self.assertEqual(assoc.await_count, int(udp))
                        self.assertEqual(probe.await_count, int(tcp))
                        self.assertEqual(start.await_args.args[-1], udp)
                        self.assertEqual(start.await_args.kwargs["tcp"], tcp)
                finally:
                    await proxy.shutdown()

    async def test_udp_only_does_not_fall_back(self):
        with tempfile.TemporaryDirectory() as directory:
            tunnel = DesktopTunnel()
            proxy = SplitProxy(Path(directory), native=object(), tun=tunnel, local_port=0)
            proxy.routes.port = 0
            await proxy.configure_traffic({"tcp": "block", "udp": "proxy"})
            try:
                for kind in ("http", "socks5"):
                    await proxy.configure_proxy(kind, "192.0.2.42", "1080", "", "", False, "")
                    with patch.object(proxy, "proxy_udp_note", return_value="UDP unavailable"), patch.object(
                            tunnel, "start_packets") as start:
                        with self.assertRaisesRegex(ValueError, "UDP"):
                            await proxy.start("proxy", mode="manual")
                        start.assert_not_awaited()
                        self.assertFalse(proxy.listener)
            finally:
                await proxy.shutdown()

    async def test_manual_http_and_socks_force_packet_backend_and_rollback(self):
        for kind, mode in (("http", "manual"), ("socks5", "browser")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                tunnel = DesktopTunnel()
                proxy = SplitProxy(Path(directory), native=object(), tun=tunnel, local_port=0)
                proxy.routes.port = 0
                await proxy.configure_proxy(kind, "192.0.2.42", "1080", "", "", False, "192.0.2.9")
                with patch.object(Upstream, "check"), patch.object(proxy, "proxy_udp_note", return_value=""), \
                        patch.object(tunnel, "start_packets", side_effect=ValueError("driver unavailable")) as start:
                    with self.assertRaisesRegex(ValueError, "driver unavailable"):
                        await proxy.start("proxy", mode=mode, strict="off")
                start.assert_awaited_once_with(["192.0.2.42"], ("192.0.2.9",), proxy.routes.socks_port,
                                               proxy.socks_auth, kind == "socks5", tcp=True)
                self.assertEqual(proxy.mode, "all")
                self.assertTrue(proxy.strict)
                self.assertFalse(proxy.status()["running"])
                self.assertIsNone(proxy.upstream)
                await proxy.shutdown()


@unittest.skipUnless(hasattr(ctypes, "WinDLL"), "Windows driver library")
class Filters(unittest.TestCase):
    def test_real_filter_offline(self):
        verify_files()
        dll = ctypes.WinDLL(str(PACKET / "WinDivert.dll"))
        rule = packet_filter(["192.0.2.42"], ["192.0.2.9"], 44222, [51820]).encode()
        self.assertTrue(dll.WinDivertHelperCompileFilter(rule, 0, None, 0, None, None))
        def matches(dst="1.1.1.1", src_port=50000, dst_port=443, proto=6, outbound=True):
            addr = (ctypes.c_uint32 * 20)()
            addr[2] = (1 << 17) if outbound else 0
            transport = (struct.pack("!HHIIHHHH", src_port, dst_port, 1, 0, 0x5002, 512, 0, 0)
                         if proto == 6 else struct.pack("!HHHH", src_port, dst_port, 8, 0))
            packet = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(transport), 1, 0, 64, proto, 0,
                                 socket.inet_aton("10.0.0.1"), socket.inet_aton(dst)) + transport
            return bool(dll.WinDivertHelperEvalFilter(rule, packet, len(packet), addr))
        self.assertFalse(matches(src_port=51820, proto=17))
        self.assertTrue(matches(src_port=51820, proto=6))
        for proto in (6, 17):
            self.assertTrue(matches(proto=proto))
            self.assertFalse(matches(proto=proto, outbound=False))
            for port in (3389, 44222):
                self.assertFalse(matches(proto=proto, src_port=port))
                self.assertFalse(matches(proto=proto, dst_port=port))
            for ip in ("192.0.2.42", "192.0.2.9", "192.168.1.1", "10.1.1.1", "127.0.0.1"):
                self.assertFalse(matches(ip, proto=proto))
            self.assertTrue(matches("192.168.1.1", dst_port=53, proto=proto))

    def test_ip_filter_offline(self):
        # Local Proxy's IP filter in the real WinDivert compiler, including a rule at the size cap.
        verify_files()
        dll = ctypes.WinDLL(str(PACKET / "WinDivert.dll"))

        def matches(rule, dst, dst_port=443):
            addr = (ctypes.c_uint32 * 20)()
            addr[2] = 1 << 17
            transport = struct.pack("!HHIIHHHH", 50000, dst_port, 1, 0, 0x5002, 512, 0, 0)
            packet = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(transport), 1, 0, 64, 6, 0,
                                 socket.inet_aton("10.0.0.1"), socket.inet_aton(dst)) + transport
            return bool(dll.WinDivertHelperEvalFilter(rule, packet, len(packet), addr))
        nets = (ipaddress.IPv4Network("8.8.8.0/24"), ipaddress.IPv4Network("1.1.1.1/32"))
        for mode, expected in (("only", {"8.8.8.8": True, "1.1.1.1": True, "9.9.9.9": False}),
                               ("exclude", {"8.8.8.8": False, "1.1.1.1": False, "9.9.9.9": True})):
            rule = packet_filter(["192.0.2.42"], [], 44222, [], (mode, nets)).encode()
            self.assertTrue(dll.WinDivertHelperCompileFilter(rule, 0, None, 0, None, None))
            for dst, captured in expected.items():
                with self.subTest(mode=mode, dst=dst):
                    self.assertEqual(matches(rule, dst), captured)
        self.assertTrue(matches(packet_filter(["192.0.2.42"], [], 44222, [], ("only", nets)).encode(),
                                "192.168.1.1", dst_port=53))
        # 100 ranges: 236 field tests, just under the cap Start enforces.
        many = [ipaddress.IPv4Network(f"{a}.0.0.0/16") for a in range(11, 111)]
        rule = packet_filter(["192.0.2.42"], [], 44222, [], ("only", many)).encode()
        self.assertTrue(dll.WinDivertHelperCompileFilter(rule, 0, None, 0, None, None))
        self.assertTrue(matches(rule, "50.0.1.1"))
