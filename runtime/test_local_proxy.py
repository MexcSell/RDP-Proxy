"""Local Proxy: this PC uses another PC's Host Proxy, with a login that never sends the
password and UDP by sealed datagrams, falling back to the TCP connection."""
import asyncio
import ipaddress
import re
import socket
import struct
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

import proxy
import upstream
from app import Panel, tray_status
from desktop_tunnel import packet_filter
from proxy import Proxy, Refused, send
import app
from split_app import FILTER_NOTES, IP_FILTER_ETHERNET, PROGRAM_FILTER_ALL, SplitProxy
from upstream import ProxyRefused, Upstream

USER, PASSWORD = "alice", "s3cret-pass-1234"
real_dial = proxy.dial_destination


SITE = "echo.test"   # a site by name: its address is 127.0.0.1


async def dial(host, port, source):
    """Loopback stands in for the Internet; the Start check's 1.1.1.1 is refused by rule."""
    if host == "1.1.1.1":
        raise Refused(2, "not in this test")
    return await real_dial("127.0.0.1" if host.rstrip(".") == SITE else host, port, source)


async def echo(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.close()


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


class Tap:
    """A TCP relay in front of the Host Proxy that records what the client sends."""
    def __init__(self, port):
        self.port, self.sent = port, bytearray()

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def handle(self, reader, writer):
        r, w = await asyncio.open_connection("127.0.0.1", self.port)

        async def up():
            while data := await reader.read(65536):
                self.sent += data
                await send(w, data)
            w.close()

        async def down():
            while data := await r.read(65536):
                await send(writer, data)
            writer.close()
        await asyncio.gather(up(), down(), return_exceptions=True)


class Harness(unittest.IsolatedAsyncioTestCase):
    """A Host Proxy and a Local Proxy on this PC, with loopback counted as public."""
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.enterContext(unittest.mock.patch.object(proxy, "AUTH_DELAY", 0))
        self.enterContext(unittest.mock.patch.object(proxy, "public_target", lambda ip, source: True))
        self.enterContext(unittest.mock.patch.object(proxy, "dial_destination", dial))
        self.host = Proxy(Path(self.folder.name) / "host")
        self.host.host_proxy = {"port": 0, "user": USER, "password": PASSWORD}
        await self.host.start("server")
        self.port = self.host.listener.sockets[0].getsockname()[1]
        self.echo = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.echo_port = self.echo.sockets[0].getsockname()[1]
        self.udp_echo, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            UdpEcho, local_addr=("127.0.0.1", 0), family=socket.AF_INET)
        self.udp_echo_port = self.udp_echo.get_extra_info("sockname")[1]
        self.client = None

    async def asyncTearDown(self):
        if self.client is not None:
            await self.client.stop()
            if self.client.upstream:
                await self.client.upstream.close()
        await self.host.stop()
        self.echo.close()
        self.udp_echo.close()
        self.folder.cleanup()

    def upstream(self, password=PASSWORD, port=None):
        far = Upstream("socks5", "127.0.0.1", port or self.port, USER, password)
        far.challenge = True
        return far

    async def start_client(self):
        self.client = Proxy(Path(self.folder.name) / "client", local_port=0)
        self.client.upstream = self.upstream()
        await self.client.start("client")
        return self.client.listener.sockets[0].getsockname()[1]

    async def app_socks(self, port, command, target_port):
        """An app on this PC using Local Proxy's SOCKS5 listener without a login."""
        r, w = await asyncio.open_connection("127.0.0.1", port)
        self.addCleanup(w.close)
        await send(w, b"\x05\x01\x00")
        self.assertEqual(await r.readexactly(2), b"\x05\x00")
        await send(w, bytes((5, command, 0, 1)) + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
        reply = await asyncio.wait_for(r.readexactly(10), 10)
        self.assertEqual(reply[1], 0)
        return r, w, int.from_bytes(reply[8:10], "big")


class ChallengeLoginTest(Harness):
    async def test_the_password_never_crosses_the_wire(self):
        tap = Tap(self.port)
        far = self.upstream(port=await tap.start())
        reader, writer = await far.dial()
        key = await far.socks_login(reader, writer)
        writer.close()
        tap.server.close()
        self.assertEqual(len(key), 32)
        self.assertFalse(far.legacy)
        self.assertIn(USER.encode(), tap.sent)
        self.assertNotIn(PASSWORD.encode(), tap.sent)

    async def test_a_wrong_password_is_refused_and_counted(self):
        far = self.upstream(password="wrong-password")
        reader, writer = await far.dial()
        with self.assertRaisesRegex(ProxyRefused, "rejected the user name or password") as caught:
            await far.socks_login(reader, writer)
        writer.close()
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(len(self.host.auth_failures["127.0.0.1"]), 1)   # the lockout applies

    async def test_a_server_that_does_not_know_the_password_is_detected(self):
        async def impostor(reader, writer):
            await reader.readexactly(4)
            writer.write(b"\x05\x80" + bytes(32))
            await reader.readexactly(2 + len(USER) + 64)
            writer.write(b"\x01\x00" + bytes(32))   # "accepted", without the server's proof
            await writer.drain()
            await reader.read()
        fake = await asyncio.start_server(impostor, "127.0.0.1", 0)
        far = self.upstream(port=fake.sockets[0].getsockname()[1])
        reader, writer = await far.dial()
        with self.assertRaisesRegex(ProxyRefused, "does not know this password"):
            await far.socks_login(reader, writer)
        writer.close()
        fake.close()

    async def test_after_a_challenge_login_the_plain_login_is_never_offered(self):
        far = self.upstream()
        far.challenge_only = True
        # An impostor at that address, or an older version, would ask for the plain login.
        with unittest.mock.patch.object(proxy, "CHALLENGE", 0x99):
            reader, writer = await far.dial()
            with self.assertRaisesRegex(ProxyRefused, "no longer offers the secure login"):
                await far.socks_login(reader, writer)
            writer.close()

    async def test_udp_goes_to_the_port_this_pc_dialed(self):
        # As through a router that forwards another external port to the Host Proxy's port.
        tap = Tap(self.port)
        far = self.upstream(port=await tap.start())
        reader, writer, relay, sid, key = await far.datagram_associate()
        writer.close()
        tap.server.close()
        self.assertNotEqual(far.port, self.port)
        self.assertEqual(relay, ("127.0.0.1", far.port))
        self.assertEqual((len(sid), len(key)), (8, 32))

    async def test_other_socks5_clients_still_use_the_plain_login(self):
        far = Upstream("socks5", "127.0.0.1", self.port, USER, PASSWORD)
        reader, writer = await far.dial()
        self.assertIsNone(await far.socks_login(reader, writer))
        writer.close()


class LocalProxyTrafficTest(Harness):
    async def test_tcp_from_an_app_without_a_login(self):
        port = await self.start_client()
        r, w, _ = await self.app_socks(port, 1, self.echo_port)
        await send(w, b"hello")
        self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"hello")
        self.assertEqual(self.client.status()["role"], "client")

    async def test_apps_of_another_user_still_need_the_login(self):
        port = await self.start_client()
        with unittest.mock.patch.object(proxy, "check_user", unittest.mock.AsyncMock(return_value=False)):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            self.addCleanup(w.close)
            await send(w, b"\x05\x01\x00")
            self.assertEqual(await r.readexactly(2), b"\x05\xff")

    async def udp_app(self, udp_port):
        """One app socket for the association, as SOCKS5 requires: (round trip function)."""
        loop = asyncio.get_running_loop()
        answers = asyncio.Queue()

        class App(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                answers.put_nowait(data)
        transport, _ = await loop.create_datagram_endpoint(App, local_addr=("127.0.0.1", 0), family=socket.AF_INET)
        self.addCleanup(transport.close)
        header = b"\0\0\0\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.udp_echo_port)

        async def round_trip(payload):
            transport.sendto(header + payload, ("127.0.0.1", udp_port))
            self.assertEqual(await asyncio.wait_for(answers.get(), 5), header + payload)
        return round_trip

    async def test_udp_uses_sealed_datagrams_to_the_host_proxy(self):
        port = await self.start_client()
        _, _, udp_port = await self.app_socks(port, 3, 0)
        self.assertEqual(len(self.host.channels), 1)
        channel = next(iter(self.host.channels.values()))
        round_trip = await self.udp_app(udp_port)
        for n in range(50):            # the first datagrams may use the TCP frames
            await round_trip(b"ping %d" % n)
            if channel.active:
                break
            await asyncio.sleep(0.05)
        self.assertTrue(channel.active, "datagrams never switched to UDP")

    async def test_udp_falls_back_to_the_tcp_connection_when_udp_is_blocked(self):
        with unittest.mock.patch.object(proxy.HostPort, "datagram_received", lambda self, data, addr: None):
            port = await self.start_client()
            _, _, udp_port = await self.app_socks(port, 3, 0)
            round_trip = await self.udp_app(udp_port)
            for n in range(3):
                await round_trip(b"frame %d" % n)
            self.assertFalse(any(c.active for c in self.host.channels.values()))

    async def test_an_older_host_proxy_still_carries_tcp(self):
        # An older Host Proxy knows only the plain login and refuses UDP.
        with unittest.mock.patch.object(proxy, "CHALLENGE", 0x99):
            port = await self.start_client()
            r, w, _ = await self.app_socks(port, 1, self.echo_port)
            await send(w, b"tcp")
            self.assertEqual(await asyncio.wait_for(r.readexactly(3), 5), b"tcp")
            self.assertTrue(self.client.upstream.legacy)
            with self.assertRaisesRegex(ProxyRefused, "older version without UDP"):
                await self.client.upstream.datagram_associate()


class LocalProxySettingsTest(Harness):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.path = Path(self.folder.name) / "split"
        self.path.mkdir()
        self.split = SplitProxy(self.path, native=object(), local_port=0)
        self.split.routes.port = 0
        self.panel = SimpleNamespace(proxy=self.split, preferred="client", start_task=None)

    async def asyncTearDown(self):
        await self.split.shutdown()
        await super().asyncTearDown()

    async def api(self, path, data):
        return await Panel.action(self.panel, path, data)

    async def test_validation(self):
        for host, port, user, password in [("", "1080", "u", "p"), ("10.0.0.1", "0", "u", "p"),
                                           ("10.0.0.1", "1080", "", "p"), ("10.0.0.1", "1080", "u", "")]:
            with self.subTest(host=host, port=port, user=user), self.assertRaises(ValueError):
                SplitProxy.validate_local_proxy(host, port, user, password, "")
        self.assertEqual(SplitProxy.validate_local_proxy(" 203.0.113.5 ", "2080", " bob ", "pw", "198.51.100.1"),
                         {"host": "203.0.113.5", "port": 2080, "user": "bob", "password": "pw",
                          "direct_ips": ("198.51.100.1",)})

    async def test_save_reload_and_status_keep_the_password_private(self):
        with self.assertRaisesRegex(ValueError, "Edit Host Proxy"):
            await self.api("/api/start", {"role": "client"})
        status = await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                                     "user": USER, "password": PASSWORD, "direct_ips": ""})
        self.assertEqual(status["local_proxy"], {"host": "127.0.0.1", "port": self.port, "user": USER,
                                                 "password_saved": True, "direct_ips": ()})
        self.assertNotIn(PASSWORD, str(status))
        # An empty password keeps the saved one while the address and user stay the same.
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": "2080", "user": USER,
                                            "password": "", "keep_password": "1", "direct_ips": ""})
        reloaded = SplitProxy(self.path, native=object())
        self.assertEqual(reloaded.local_proxy["password"], PASSWORD)
        await reloaded.shutdown()

    async def test_start_per_app_with_program_and_ip_filters(self):
        await self.api("/api/traffic", {"tcp": "proxy", "udp": "proxy", "egress": "auto",
                                        "program_mode": "only", "programs": "C:\\Apps\\game.exe",
                                        "ip_mode": "exclude", "ips": "192.0.2.0/24"})
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                            "user": USER, "password": PASSWORD, "direct_ips": ""})
        status = await self.api("/api/start", {"role": "client", "mode": "apps"})
        self.assertEqual((status["role"], status["running"], status["mode"]), ("client", True, "apps"))
        self.assertIn("no user name or password", status["note"])
        self.assertNotIn("older", status["note"])
        self.assertNotIn("did not answer", status["note"])   # UDP reached the Host Proxy by datagrams
        self.assertEqual(tray_status(self.split, self.panel), ("running", "Running as Local Proxy · SOCKS5 per app"))
        self.assertEqual(self.split.routes.policy.program_mode, "only")
        # The challenge login worked, so the plain login is never offered to it again.
        self.assertTrue(SplitProxy(self.path, native=object()).local_proxy["verified"])
        self.assertTrue(self.split.local_proxy["verified"])
        await self.split.stop()
        self.assertEqual((self.split.preferences["role"], self.split.preferences["mode"]), ("client", "apps"))

    async def test_http_route_and_socks5_without_a_login_apply_the_ip_filter(self):
        direct = await asyncio.start_server(echo, "127.0.0.2", 0)
        self.addCleanup(direct.close)
        direct_port = direct.sockets[0].getsockname()[1]
        await self.api("/api/traffic", {"tcp": "proxy", "udp": "proxy", "egress": "auto", "program_mode": "all",
                                        "programs": "", "ip_mode": "exclude", "ips": "127.0.0.2/32"})
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                            "user": USER, "password": PASSWORD, "direct_ips": ""})
        await self.api("/api/start", {"role": "client", "mode": "apps"})
        before = self.host.count
        # The HTTP listener, as Windows and browsers use it: no login, through the Host Proxy.
        r, w = await asyncio.open_connection("127.0.0.1", self.split.routes.port)
        self.addCleanup(w.close)
        authority = f"127.0.0.1:{self.echo_port}"
        await send(w, f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\nping".encode())
        async with asyncio.timeout(5):
            self.assertIn(b" 200 ", await r.readuntil(b"\r\n\r\n"))
            self.assertEqual(await r.readexactly(4), b"ping")
        self.assertEqual(self.host.count, before + 1)
        # SOCKS5 from an app that offers both methods: no login is asked for.
        port = self.split.listener.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        self.addCleanup(w.close)
        await send(w, b"\x05\x02\x00\x02")
        self.assertEqual(await r.readexactly(2), b"\x05\x00")
        # An excluded IP goes direct: the Host Proxy never sees it.
        await send(w, b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.2") + struct.pack("!H", direct_port) + b"pong")
        async with asyncio.timeout(5):
            self.assertEqual((await r.readexactly(10))[1], 0)
            self.assertEqual(await r.readexactly(4), b"pong")
        self.assertEqual(self.host.count, before + 1)

    async def test_start_notes_a_blocked_udp_port(self):
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                            "user": USER, "password": PASSWORD, "direct_ips": ""})
        with unittest.mock.patch.object(proxy.HostPort, "datagram_received", lambda self, data, addr: None), \
                unittest.mock.patch.object(proxy, "KEEPALIVE", 0.2):
            status = await self.api("/api/start", {"role": "client", "mode": "apps"})
        self.assertIn(f"UDP port {self.port} on the Host Proxy did not answer", status["note"])

    async def test_start_notes_an_older_host_proxy(self):
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                            "user": USER, "password": PASSWORD, "direct_ips": ""})
        with unittest.mock.patch.object(proxy, "CHALLENGE", 0x99):
            status = await self.api("/api/start", {"role": "client", "mode": "apps"})
        self.assertTrue(status["note"].startswith("The far PC runs an older Host Proxy"))
        self.assertFalse(self.split.local_proxy["verified"])

    async def socks_name(self, name, port):
        """An app asking Local Proxy's SOCKS5 listener for a site by name, as browsers do."""
        listener = self.split.listener.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", listener)
        self.addCleanup(w.close)
        await send(w, b"\x05\x01\x00")
        self.assertEqual(await r.readexactly(2), b"\x05\x00")
        await send(w, b"\x05\x01\x00\x03" + bytes((len(name),)) + name.encode() + struct.pack("!H", port) + b"ping")
        async with asyncio.timeout(5):
            code = (await r.readexactly(10))[1]
            self.assertEqual(code, 0, (self.split.last, self.host.last))
            self.assertEqual(await r.readexactly(4), b"ping")

    async def test_only_listed_ips_also_match_sites_by_name(self):
        # "Proxy only listed IPs" sent every app direct: apps ask for names, not addresses.
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                            "user": USER, "password": PASSWORD, "direct_ips": ""})
        loop = asyncio.get_running_loop()
        lookup = loop.getaddrinfo

        async def getaddrinfo(host, *args, **kwargs):
            return await lookup("127.0.0.1" if host.rstrip(".") == SITE else host, *args, **kwargs)
        self.enterContext(unittest.mock.patch.object(loop, "getaddrinfo", getaddrinfo))
        for listed, through in (("127.0.0.1/32", True), ("127.0.0.2/32", False)):
            with self.subTest(listed=listed):
                await self.api("/api/traffic", {"tcp": "proxy", "udp": "proxy", "egress": "auto", "program_mode": "all",
                                                "programs": "", "ip_mode": "only", "ips": listed})
                status = await self.api("/api/start", {"role": "client", "mode": "apps"})
                try:
                    self.assertIn(FILTER_NOTES["ip", "only"], status["note"])
                    before = self.host.count
                    await self.socks_name(SITE, self.echo_port)
                    # The HTTP route, as browsers use it, decides the same way.
                    r, w = await asyncio.open_connection("127.0.0.1", self.split.routes.port)
                    self.addCleanup(w.close)
                    authority = f"{SITE}:{self.echo_port}"
                    await send(w, f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\nping".encode())
                    async with asyncio.timeout(5):
                        self.assertIn(b" 200 ", await r.readuntil(b"\r\n\r\n"))
                        self.assertEqual(await r.readexactly(4), b"ping")
                    self.assertEqual(self.host.count, before + (2 if through else 0))
                finally:
                    await self.split.stop()
                self.assertFalse(self.split.routes.resolve_names)

    async def all_programs(self, traffic, **start):
        """Local Proxy in All programs mode, with the Windows packet router stubbed."""
        await self.split.shutdown()
        self.tun = SimpleNamespace(packet_backend=True, backend_options=True, failure="", progress="", notice="",
                                   stop_notice="", start_packets=unittest.mock.AsyncMock(),
                                   start_ethernet=unittest.mock.AsyncMock(), stop=unittest.mock.AsyncMock())
        self.split = self.panel.proxy = SplitProxy(self.path, native=object(), local_port=0, tun=self.tun)
        self.split.routes.port = 0
        # The test's Host Proxy runs on this PC, which All programs refuses for a real one.
        self.enterContext(unittest.mock.patch.object(SplitProxy, "check_not_on_this_pc"))
        await self.api("/api/local_proxy", {"host": "127.0.0.1", "port": str(self.port),
                                            "user": USER, "password": PASSWORD, "direct_ips": ""})
        await self.api("/api/traffic", {"tcp": "proxy", "udp": "proxy", "egress": "auto", "programs": "",
                                        "ips": "", **traffic})
        return await self.api("/api/start", {"role": "client", "mode": "manual", **start})

    async def test_all_programs_applies_the_ip_filter_in_the_capture_rule(self):
        status = await self.all_programs({"program_mode": "all", "ip_mode": "only", "ips": "8.8.8.0/24"})
        self.assertEqual((status["running"], status["mode"]), (True, "all"))
        self.assertEqual(self.tun.start_packets.await_args.kwargs["ip_filter"],
                         ("only", (ipaddress.IPv4Network("8.8.8.0/24"),)))
        self.assertIn(FILTER_NOTES["ip", "only"], status["note"])

    async def test_all_programs_cannot_filter_by_program(self):
        with self.assertRaisesRegex(ValueError, re.escape(PROGRAM_FILTER_ALL)):
            await self.all_programs({"program_mode": "only", "programs": "C:\\Apps\\game.exe", "ip_mode": "all"})
        self.tun.start_packets.assert_not_awaited()
        self.assertIsNone(self.split.listener)

    async def test_the_ip_filter_needs_packet_routing(self):
        # Virtual Ethernet drops frames outside the rule: unlisted addresses sent to the adapter.
        with self.assertRaisesRegex(ValueError, re.escape(IP_FILTER_ETHERNET)):
            await self.all_programs({"program_mode": "all", "ip_mode": "only", "ips": "8.8.8.0/24"}, backend="ethernet")
        self.tun.start_ethernet.assert_not_awaited()


class ExitCheckTest(unittest.IsolatedAsyncioTestCase):
    async def test_under_an_ip_filter_the_check_goes_through_the_host_proxy(self):
        # All programs normally checks like an app, through capture. With "only listed IPs" the
        # check service may not be captured, so it would show this PC's own IP.
        for ip_mode, through_socks in (("only", True), ("exclude", True), ("all", False)):
            with self.subTest(ip_mode=ip_mode):
                local = SimpleNamespace(listener=object(), role="client", mode="all", last="", upstream=None,
                                        tun=SimpleNamespace(packet_backend=True), local_port=1080,
                                        socks_auth=(b"u", b"p"), policy=SimpleNamespace(tcp="proxy", ip_mode=ip_mode))
                socks = unittest.mock.AsyncMock(side_effect=OSError("socks"))
                direct = unittest.mock.AsyncMock(side_effect=OSError("direct"))
                with unittest.mock.patch.object(app, "socks_stream", socks), \
                        unittest.mock.patch.object(app.asyncio, "open_connection", direct), \
                        self.assertRaisesRegex(ValueError, "The Host Proxy could not connect"):
                    await app.check_ip(local)
                self.assertEqual((socks.await_count, direct.await_count), (1, 0) if through_socks else (0, 1))


def captured(rule, dst, port=443, proto=6):
    """Evaluate a WinDivert rule in Python for an outbound IPv4 packet from port 50000."""
    expr = re.sub(r"\d+\.\d+\.\d+\.\d+", lambda m: str(int(ipaddress.IPv4Address(m.group()))), rule)
    expr = re.sub(r"[0-9a-f]+::", "0", expr)
    expr = re.sub(r"!(?!=)", " not ", expr)
    expr = re.sub(r"\b([a-z]+[0-9]?)\.([A-Za-z]+)", r"\1_\2", expr)
    tcp, udp = proto == 6, proto == 17
    values = dict(outbound=True, loopback=False, ip=True, ipv6=False, tcp=tcp, udp=udp,
                  ip_DstAddr=int(ipaddress.IPv4Address(dst)), ipv6_DstAddr=None,
                  tcp_SrcPort=50000 if tcp else None, tcp_DstPort=port if tcp else None,
                  udp_SrcPort=50000 if udp else None, udp_DstPort=port if udp else None,
                  tcp_Syn=tcp, tcp_Ack=False)
    return bool(eval(expr, {"__builtins__": {}}, values))


class CaptureRuleTest(unittest.TestCase):
    networks = (ipaddress.IPv4Network("8.8.8.0/24"), ipaddress.IPv4Network("1.1.1.1/32"))

    def test_without_an_ip_filter_the_rule_is_unchanged(self):
        self.assertEqual(packet_filter(["192.0.2.42"], [], 3389, (), None), packet_filter(["192.0.2.42"], [], 3389))
        self.assertEqual(packet_filter(["192.0.2.42"], [], 3389, (), ("all", ())), packet_filter(["192.0.2.42"], [], 3389))

    def test_only_listed_ips_are_captured_and_dns_still_is(self):
        rule = packet_filter(["192.0.2.42"], [], 3389, (), ("only", self.networks))
        for dst, expected in (("8.8.8.8", True), ("8.8.8.255", True), ("1.1.1.1", True), ("1.1.1.2", False),
                              ("9.9.9.9", False), ("192.0.2.42", False), ("192.168.1.10", False)):
            for proto in (6, 17):
                with self.subTest(dst=dst, proto=proto):
                    self.assertEqual(captured(rule, dst, proto=proto), expected)
        self.assertTrue(captured(rule, "192.168.1.1", port=53, proto=17))   # DNS goes through the proxy
        self.assertTrue(captured(rule, "9.9.9.9", port=53, proto=17))
        self.assertFalse(captured(rule, "8.8.8.8", port=3389))               # RDP never

    def test_excluded_ips_stay_outside_capture(self):
        rule = packet_filter(["192.0.2.42"], [], 3389, (), ("exclude", self.networks))
        for dst, expected in (("8.8.8.8", False), ("1.1.1.1", False), ("1.1.1.2", True), ("9.9.9.9", True)):
            with self.subTest(dst=dst):
                self.assertEqual(captured(rule, dst), expected)
        self.assertFalse(captured(rule, "8.8.8.8", port=53, proto=17))     # like a Direct IP

    def test_too_many_ranges_for_windivert_are_refused(self):
        many = [ipaddress.IPv4Network(f"{a}.0.0.0/16") for a in range(11, 131)]
        with self.assertRaisesRegex(ValueError, "too many entries"):
            packet_filter(["192.0.2.42"], [], 3389, (), ("only", many))
        packet_filter(["192.0.2.42"], [], 3389, (), ("only", many[:80]))


if __name__ == "__main__":
    unittest.main()
