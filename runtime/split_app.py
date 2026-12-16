import asyncio
import ipaddress
import json
import os
import subprocess

from identity import load, save
from proxy import LocalChannel, Proxy, UPSTREAM_ROLES, is_local_address, tune
from routing import HOST, PORT, WebRoutes
from upstream import KINDS, ProxyRefused, Upstream, describe, valid_host
from windows_routes import SavedRoutes
from windows_egress import route_note, udp_endpoint
from traffic import TrafficPolicy

# Every route uses the same HTTP listener. Only browser mode installs a PAC. "apps" is
# Local's per-app SOCKS5 route: the listeners only, no administrator rights, nothing
# changed system-wide. With the packet router, "manual" is All programs.
MODES = ("browser", "manual", "apps")
BACKENDS = ("packet", "ethernet")
LEGACY_ROUTE = ("The old All programs adapter was removed to protect VPN adapters. All programs now "
                "uses packet routing: run Open-Proxy.cmd as administrator and choose it again.")
# This computer: the Host, Local (through the Host), Local through a proxy server ("Proxy"),
# a proxy server that other computers use with a login ("Host Proxy", role "server"), or
# Local through another PC's Host Proxy ("Local Proxy", role "client").
ROLES = ("main", "end", "proxy", "server", "client")
OLD_HOST_PROXY = ("The far PC runs an older Host Proxy, so the login is sent unencrypted and UDP is "
                  "unavailable. Update the program there.")
# Windows hands the packet router packets, not program names, so All programs can
# filter by address only.
PROGRAM_FILTER_ALL = ("All programs chooses traffic by address, not by program. Set Program filter to All, "
                      "or use HTTP or SOCKS5 per app, where the Program filter works.")
IP_FILTER_ETHERNET = "The IP filter works with Packet routing. Choose Packet routing, or set IP filter to All."
# Local Proxy: said at Start, so traffic a filter leaves on this PC's own connection is no surprise.
FILTER_NOTES = {
    ("program", "only"): "Only the selected programs use the Host Proxy. Other programs use this PC’s own connection.",
    ("program", "exclude"): "The selected programs use this PC’s own connection.",
    ("ip", "only"): "Only the listed IPs, and sites whose address is listed, use the Host Proxy. "
                    "Other addresses use this PC’s own connection.",
    ("ip", "exclude"): "The listed IPs use this PC’s own connection.",
}


class SplitProxy(Proxy):
    def __init__(self, folder, native=None, tun=None, **kwargs):
        super().__init__(folder, **kwargs)

        self.tun = tun
        if self.tun is not None:
            self.tun.on_exit = lambda: asyncio.ensure_future(self.stop())
        self.actions = asyncio.Lock()
        self.mode = "browser"
        self.backend = "packet"
        self.strict = True
        self.routes = WebRoutes(self.local_port, socks_auth=self.socks_auth)
        self.routes.backend = self
        self.settings = SavedRoutes(folder, native)
        self.settings.restore()
        self.traffic_file = folder / "traffic.bin"
        self.policy_error = False
        if self.traffic_file.exists():
            try:
                self.policy = TrafficPolicy(**load(self.traffic_file))
            except (OSError, ValueError, TypeError, AttributeError):
                self.policy_error = True
                self.last = "The saved traffic settings could not be read. Save the filters again."
        self.routes.policy = TrafficPolicy(tcp="block") if self.policy_error else self.policy
        # Addresses are encrypted for this Windows user, like the pairing secrets.
        self.address_file = folder / "addresses.bin"
        legacy = folder / "addresses.json"
        try:
            if legacy.exists() and not self.address_file.exists():
                saved = json.loads(legacy.read_text(encoding="utf-8"))
                self.main_ip, self.routes.direct_ips = self.validate_addresses(saved["main_ip"], "\n".join(saved["direct_ips"]))
                self.save_addresses()
            elif self.address_file.exists():
                saved = load(self.address_file)
                self.main_ip, self.routes.direct_ips = self.validate_addresses(saved["main_ip"], "\n".join(saved["direct_ips"]))
        except (OSError, ValueError, KeyError, TypeError):
            self.main_ip, self.routes.direct_ips = "", ()
            self.last = "The saved addresses could not be read. Enter them again under Edit addresses."
        legacy.unlink(missing_ok=True)
        # Proxy server mode: the proxy's address, login and its own Direct IPs, encrypted
        # for this Windows user because the file holds a password.
        self.proxy_file = folder / "proxy-server.bin"
        self.proxy_settings = None
        self.local_direct = None   # Local's Direct IPs while proxy server mode runs
        self.note = ""             # shown after Start, not as an error
        try:
            if self.proxy_file.exists():
                saved = load(self.proxy_file)
                self.proxy_settings = self.validate_proxy(
                    saved["kind"], saved["host"], str(saved["port"]), saved["user"],
                    saved["password"], "\n".join(saved["direct_ips"]))
                if saved.get("socks_fallback") is True and saved["kind"] == "http":
                    self.proxy_settings["socks_fallback"] = True
        except (OSError, ValueError, KeyError, TypeError):
            self.proxy_settings = None
            self.last = "The saved proxy server could not be read. Enter it again under Edit proxy."
        # Host Proxy: the port and the login other computers use, encrypted for this
        # Windows user because the file holds a password.
        self.host_proxy_file = folder / "host-proxy.bin"
        try:
            if self.host_proxy_file.exists():
                saved = load(self.host_proxy_file)
                self.host_proxy = self.validate_host_proxy(str(saved["port"]), saved["user"], saved["password"])
        except (OSError, ValueError, KeyError, TypeError):
            self.host_proxy = None
            self.last = "The saved Host Proxy login could not be read. Enter it again under Edit port and login."
        # Local Proxy: the far PC's Host Proxy address and login, and Local Proxy's own Direct
        # IPs, encrypted for this Windows user because the file holds a password.
        self.local_proxy_file = folder / "local-proxy.bin"
        self.local_proxy = None
        try:
            if self.local_proxy_file.exists():
                saved = load(self.local_proxy_file)
                self.local_proxy = self.validate_local_proxy(
                    saved["host"], str(saved["port"]), saved["user"], saved["password"],
                    "\n".join(saved["direct_ips"]))
                # Set after the first challenge login: the plain login is not offered again.
                self.local_proxy["verified"] = saved.get("verified") is True
        except (OSError, ValueError, KeyError, TypeError):
            self.local_proxy = None
            self.last = "The saved Host Proxy address could not be read. Enter it again under Edit Host Proxy."
        # The last role and routing method are not secret, so they are kept in plain JSON.
        self.preferences_file = folder / "preferences.json"
        self.preferences = {"role": "", "mode": "browser", "strict": True, "backend": "packet"}
        try:
            saved = json.loads(self.preferences_file.read_text(encoding="utf-8"))
            if saved.get("role") in ROLES:
                self.preferences["role"] = saved["role"]
            if saved.get("mode") in MODES:
                self.preferences["mode"] = saved["mode"]
            elif saved.get("mode") == "all":
                self.preferences["mode"] = "manual"
                self.last = self.last or LEGACY_ROUTE
            if isinstance(saved.get("strict"), bool):
                self.preferences["strict"] = saved["strict"]
            if saved.get("backend") in BACKENDS:
                self.preferences["backend"] = saved["backend"]
        except (OSError, ValueError, AttributeError):
            pass

    def remember(self, **values):
        self.preferences.update(values)
        temp = self.preferences_file.with_suffix(".tmp")
        try:
            temp.write_text(json.dumps(self.preferences), encoding="utf-8")
            os.replace(temp, self.preferences_file)
        except OSError:
            pass  # Only a convenience: the panel falls back to its defaults.

    def save_addresses(self):
        save(self.address_file, {"main_ip": self.main_ip, "direct_ips": list(self.routes.direct_ips)})

    @staticmethod
    def validate_addresses(main_ip, direct_ips):
        if not main_ip.strip():
            raise ValueError("Enter the Host IP.")
        try:
            main = ipaddress.IPv4Address(main_ip.strip())
            direct = tuple(dict.fromkeys(str(ipaddress.IPv4Address(ip)) for ip in direct_ips.replace(",", " ").split()))
        except ValueError as exc:
            raise ValueError("Enter valid IPv4 addresses (one Direct IP per line).") from exc
        if main.is_unspecified or main.is_multicast or main.is_reserved:
            raise ValueError("Enter the Host's own IPv4 address, not 0.0.0.0 or a multicast address.")
        return str(main), direct

    @staticmethod
    def validate_direct(direct_ips):
        try:
            return tuple(dict.fromkeys(str(ipaddress.IPv4Address(ip)) for ip in direct_ips.replace(",", " ").split()))
        except ValueError as exc:
            raise ValueError("Enter valid IPv4 addresses (one Direct IP per line).") from exc

    @classmethod
    def validate_proxy(cls, kind, host, port, user, password, direct_ips):
        if kind not in KINDS:
            raise ValueError("Choose SOCKS5 or HTTP.")
        checked = valid_host(host)
        if not checked:
            raise ValueError("Enter the proxy server's IPv4 address or name.")
        try:
            number = int(port.strip())
        except ValueError:
            number = 0
        if not 1 <= number <= 65535:
            raise ValueError("Enter the proxy port (1 to 65535).")
        user = user.strip()
        if len(user.encode()) > 255 or len(password.encode()) > 255:
            raise ValueError("The username and password can have at most 255 bytes each.")
        if password and not user:
            raise ValueError("Enter the username that goes with the password.")
        if kind == "http" and ":" in user:
            raise ValueError("An HTTP proxy username can't contain a colon.")
        return {"kind": kind, "host": checked, "port": number, "user": user,
                "password": password if user else "", "direct_ips": cls.validate_direct(direct_ips)}

    async def configure_proxy(self, kind, host, port, user, password, keep_password, direct_ips):
        """Save the proxy server. keep_password keeps the saved password, which the panel
        never receives back."""
        async with self.actions:
            if self.listener:
                raise ValueError("Stop the proxy before changing the proxy server.")
            saved = self.proxy_settings
            if (keep_password and saved and user.strip() == saved["user"]
                    and valid_host(host) == saved["host"]):
                password = saved["password"]
            automatic = kind == "http_auto"
            settings = self.validate_proxy("http" if automatic else kind, host, port, user, password, direct_ips)
            if automatic:
                settings["socks_fallback"] = True
            save(self.proxy_file, {**settings, "direct_ips": list(settings["direct_ips"])})
            self.proxy_settings = settings
            self.last = ""
            return self.status()

    @staticmethod
    def validate_host_proxy(port, user, password):
        try:
            number = int(port.strip())
        except ValueError:
            number = 0
        if not 1 <= number <= 65535:
            raise ValueError("Enter a port from 1 to 65535.")
        if number == PORT:
            raise ValueError(f"Port {PORT} is used by this program's local helper. Choose another port.")
        user = user.strip()
        if not user or not password:
            raise ValueError("Enter a user name and password, or click Generate random login. "
                             "The proxy server always requires a login.")
        if len(user) > 255 or len(password) > 255:
            raise ValueError("The user name and password can have at most 255 characters each.")
        if any(not 33 <= ord(c) <= 126 for c in user + password):
            raise ValueError("Use letters, digits and symbols only, without spaces.")
        if ":" in user:
            raise ValueError("The user name can't contain a colon.")
        if len(password) < 8:
            raise ValueError("Use a password of at least 8 characters.")
        return {"port": number, "user": user, "password": password}

    async def configure_host_proxy(self, port, user, password, keep_password):
        """Save the Host Proxy's port and login. keep_password keeps the saved
        password when the field is left empty."""
        async with self.actions:
            if self.listener:
                raise ValueError("Stop the proxy before changing the port or login.")
            if keep_password and not password and self.host_proxy:
                password = self.host_proxy["password"]
            settings = self.validate_host_proxy(port, user, password)
            save(self.host_proxy_file, settings)
            self.host_proxy = settings
            self.last = ""
            return self.status()

    @classmethod
    def validate_local_proxy(cls, host, port, user, password, direct_ips):
        if not user.strip() or not password:
            raise ValueError("Enter the user name and password that the Host Proxy shows under Show login to share.")
        settings = cls.validate_proxy("socks5", host, port, user, password, direct_ips)
        del settings["kind"]
        return settings

    async def configure_local_proxy(self, host, port, user, password, keep_password, direct_ips):
        """Save the Host Proxy that Local Proxy uses. keep_password keeps the saved password,
        which the panel never receives back, while the address and user name stay the same."""
        async with self.actions:
            if self.listener:
                raise ValueError("Stop the proxy before changing the Host Proxy.")
            saved = self.local_proxy
            if (keep_password and not password and saved and user.strip() == saved["user"]
                    and valid_host(host) == saved["host"]):
                password = saved["password"]
            settings = self.validate_local_proxy(host, port, user, password, direct_ips)
            # Saving again, as the message about an older Host Proxy suggests, allows its plain login.
            settings["verified"] = False
            save(self.local_proxy_file, {**settings, "direct_ips": list(settings["direct_ips"])})
            self.local_proxy = settings
            self.last = ""
            return self.status()

    def remember_verified(self):
        """The saved Host Proxy did the challenge login: from now on, only that login."""
        try:
            save(self.local_proxy_file, {**self.local_proxy, "verified": True,
                                         "direct_ips": list(self.local_proxy["direct_ips"])})
            self.local_proxy["verified"] = True
        except OSError:
            pass  # Only a hardening: the plain login stays possible until the next Start.

    def host_login(self):
        if not self.host_proxy:
            raise ValueError("Save the port and login first (Edit port and login).")
        return dict(self.host_proxy)

    async def configure(self, main_ip, direct_ips):
        async with self.actions:
            if self.listener:
                raise ValueError("Stop the proxy before changing addresses.")
            main, direct = self.validate_addresses(main_ip, direct_ips)
            previous = self.main_ip, self.routes.direct_ips
            self.main_ip, self.routes.direct_ips = main, direct
            try:
                self.save_addresses()
            except BaseException:
                self.main_ip, self.routes.direct_ips = previous
                raise
            self.last = ""
            return self.status()

    async def configure_traffic(self, data):
        async with self.actions:
            if self.listener:
                raise ValueError("Stop the proxy before editing traffic filters.")
            if set(data) - self.policy.settings().keys():
                raise ValueError("Unknown traffic setting.")
            policy = TrafficPolicy(**data)
            save(self.traffic_file, policy.settings())
            self.routes.policy = self.policy = policy
            self.policy_error = False
            self.last = ""
            return self.status()

    @property
    def packet_system(self):
        return bool(getattr(self.tun, "packet_backend", False))

    @property
    def backend_options(self):
        return self.packet_system and bool(getattr(self.tun, "backend_options", False))

    def status(self):
        status = super().status()
        status["packet_system"] = self.packet_system
        status["backend_options"] = self.backend_options
        status["backend"] = self.backend if self.listener and self.mode == "all" else self.preferences["backend"]
        if self.tun is not None and self.tun.failure:
            status["last"] = self.tun.failure
        if self.tun is not None and self.tun.progress:
            status["progress"] = self.tun.progress
        server, local = self.proxy_settings, self.local_proxy
        return {**status, "main_ip": self.main_ip, "traffic": self.policy.settings(),
                "upstream_health": self.upstream.health() if self.upstream else [],
                "http_cache": {"hits": self.routes.cache.hits, "misses": self.routes.cache.misses,
                               "revalidated": self.routes.cache.revalidated},
                "direct_ips": self.local_direct if self.local_direct is not None else self.routes.direct_ips,
                "mode": self.mode if self.listener else self.preferences["mode"],
                "strict": self.strict if self.listener else self.preferences["strict"],
                "note": self.note if self.listener else "",
                # The password never goes back to the panel.
                "proxy_server": {"kind": "http_auto" if server.get("socks_fallback") else server["kind"], "host": server["host"], "port": server["port"],
                                 "user": server["user"], "password_saved": bool(server["password"]),
                                 "direct_ips": server["direct_ips"]} if server else None,
                # The Host Proxy's password is only sent by host_login, on request.
                "host_proxy": {"port": self.host_proxy["port"], "user": self.host_proxy["user"],
                               "password_saved": True} if self.host_proxy else None,
                # Local Proxy's password never goes back to the panel.
                "local_proxy": {"host": local["host"], "port": local["port"], "user": local["user"],
                                "password_saved": True, "direct_ips": local["direct_ips"]} if local else None}

    async def check_udp(self):
        """All programs mode carries UDP, which a Host older than this version refuses.
        Returns a note when UDP can't use the Host's UDP port and travels in the TCP tunnel."""
        _, writer, channel = await self.open_udp()
        try:
            if channel is not None and await channel.check(3):
                return ""
        finally:
            writer.write(b"\0\0")
            writer.close()
            if channel is not None:
                channel.transport.close()
        return (f"UDP port {self.main_port} on the Host did not answer, so games and calls use the "
                f"slower TCP tunnel. Allow UDP {self.main_port} inbound on the Host and forward it "
                f"on the Host's router, or update the Host.")

    async def local_proxy_udp_note(self):
        """Local Proxy: (note, whether UDP can use the Host Proxy). UDP works through any
        current Host Proxy; the note says when it travels the slower way, or not at all."""
        try:
            _, writer, relay, sid, key = await self.upstream.datagram_associate()
        except ProxyRefused as exc:
            if self.upstream.legacy:
                return "", False  # Start adds OLD_HOST_PROXY in every route.
            return str(exc), True
        except (OSError, EOFError) as exc:
            return f"UDP could not be checked ({exc}).", True
        channel = None
        try:
            if sid:
                try:
                    transport, channel = await udp_endpoint(lambda: LocalChannel(key, sid, relay), relay,
                                                            self.policy.egress == "astrill")
                    tune(transport)
                except OSError:
                    channel = None
                if channel is not None and await channel.check(3):
                    return "", True
        finally:
            writer.write(b"\0\0")   # end the association
            writer.close()
            if channel is not None:
                channel.transport.close()
        port = self.upstream.port
        if not sid:
            return (f"The Host Proxy could not open UDP port {port}, so games and calls use the slower "
                    f"TCP connection."), True
        return (f"UDP port {port} on the Host Proxy did not answer, so games and calls use the slower "
                f"TCP connection. Allow UDP {port} inbound on that PC and forward it on its router."), True

    async def proxy_udp_note(self):
        """Proxy server mode: say so when games and voice calls can't use UDP."""
        if self.upstream.kind != "socks5":
            return f"{describe(self.upstream.kind)} proxies carry TCP only, so UDP (games, voice calls) can't use this proxy."
        try:
            _, writer, relay = await self.upstream.udp_associate()
            writer.close()
            if self.pin_upstream and relay[0] not in self.upstream.ips:
                return "The UDP relay must use the SOCKS5 server IP for all-program routing."
            return ""
        except (ProxyRefused, OSError) as exc:
            return f"This SOCKS5 proxy does not carry UDP, so games and voice calls may not work ({exc})."[:300]

    async def start(self, role, code="", mode="", strict="", backend=None):
        mode = mode or self.preferences["mode"]
        if strict not in ("", "on", "off"):
            raise ValueError("Invalid strict routing setting.")
        if backend is not None and backend not in BACKENDS:
            raise ValueError("Choose packet routing or virtual Ethernet.")
        if mode == "all":
            if self.tun is None or self.packet_system and role not in ("proxy", "end", "client"):
                raise ValueError(LEGACY_ROUTE)
        elif mode not in MODES:
            raise ValueError("Choose HTTP or SOCKS5.")
        if mode == "apps" and role == "proxy":
            raise ValueError("Per-app SOCKS5 is a Local route. Choose Browsers or All programs.")
        strict = self.preferences["strict"] if strict == "" else strict == "on"
        async with self.actions:
            server = self.proxy_settings
            if role == "proxy" and not server:
                raise ValueError("Enter the proxy server first (Edit proxy).")
            if role == "client" and not self.local_proxy:
                raise ValueError("Enter the Host Proxy first (Edit Host Proxy).")
            # Local's second Route uses the same Windows router as Proxy server: the router
            # hands each connection to the local SOCKS5 listener, which forwards it to the Host.
            desktop_route = self.packet_system and (
                (role == "proxy" and (mode in ("manual", "all") or server["kind"] == "socks5"
                                      or server.get("socks_fallback", False)))
                or (role in ("end", "client") and mode in ("manual", "all")))
            if backend is not None and not desktop_route:
                raise ValueError("Choose All programs to select a routing method.")
            if desktop_route:
                # Startup and older panels omit the backend. Reuse the last successful choice.
                backend = backend or self.preferences["backend"]
                if backend == "ethernet" and not self.backend_options:
                    raise ValueError("Virtual Ethernet is unavailable in this version.")
                mode, strict = "all", True
            if self.listener:
                if desktop_route and (self.mode != "all" or backend != self.backend):
                    raise ValueError("Stop the proxy before switching routing methods.")
                return await super().start(role, code)
            if role in ("end", "proxy", "client") and self.policy_error:
                raise ValueError("Save traffic settings before starting.")
            if desktop_route:
                policy = self.policy
                if role == "client" and policy.program_mode != "all":
                    raise ValueError(PROGRAM_FILTER_ALL)
                # Virtual Ethernet drops frames outside the capture rule, so an IP filter there
                # would cut off unlisted addresses that Windows sends to the adapter.
                if role == "client" and policy.ip_mode != "all" and backend == "ethernet":
                    raise ValueError(IP_FILTER_ETHERNET)
                # Local Proxy's IP filter goes into the capture rule itself.
                if policy.program_mode != "all" or (policy.ip_mode != "all" and role != "client"):
                    raise ValueError("Set both traffic filters to All for all-program routing.")
                if "direct" in (policy.tcp, policy.udp) or "proxy" not in (policy.tcp, policy.udp):
                    raise ValueError("Select TCP, UDP or TCP + UDP before starting.")
                if role == "proxy" and policy.tcp == "block" and server["kind"] != "socks5":
                    raise ValueError("UDP requires a SOCKS5 server. The saved HTTP server supports TCP only.")
            if role == "proxy":

                self.upstream = Upstream(server["kind"], server["host"], server["port"],
                                         server["user"], server["password"])
                self.upstream.socks_fallback = server.get("socks_fallback", False)
                self.upstream.udp_only = mode == "all" and self.policy.tcp == "block"
                self.upstream.require_astrill = self.policy.egress == "astrill"
                self.upstream.prepare_tcp = desktop_route and self.policy.tcp == "proxy"
            elif role == "client":
                local = self.local_proxy
                self.upstream = Upstream("socks5", local["host"], local["port"], local["user"], local["password"])
                self.upstream.challenge = True
                self.upstream.challenge_only = local.get("verified", False)
                self.upstream.udp_only = mode == "all" and self.policy.tcp == "block"
                self.upstream.require_astrill = self.policy.egress == "astrill"
                # Logged-in sessions wait ready after demand, so a new connection costs one
                # round trip to the far PC instead of three.
                self.upstream.prepare_tcp = self.policy.tcp == "proxy"
            try:
                if role in UPSTREAM_ROLES:
                    await self.upstream.resolve()
                await super().start(role, code)
            except BaseException:
                if self.upstream:
                    await self.upstream.close()
                self.upstream = None
                raise
            self.mode, self.strict, self.note = mode, strict, ""
            if desktop_route:
                self.backend = backend
            if role in ("end", "proxy", "client"):
                try:
                    if role in UPSTREAM_ROLES:
                        # The proxy server and the Host Proxy have their own Direct IPs.
                        self.local_direct = self.routes.direct_ips
                        self.routes.direct_ips = (self.proxy_settings if role == "proxy" else self.local_proxy)["direct_ips"]
                    udp_ok = True
                    if role == "client" and mode in ("manual", "all", "apps") and self.policy.udp == "proxy":
                        self.note, udp_ok = await self.local_proxy_udp_note()
                        if mode in ("manual", "all") and self.policy.tcp == "block" and not udp_ok:
                            raise ValueError(self.note or OLD_HOST_PROXY)
                    self.routes.socks_port = self.listener.sockets[0].getsockname()[1]
                    self.routes.resolve_names = role == "client"
                    await self.routes.listen()
                    await self.routes.switch(True)
                    if mode == "all":
                        # Both system routing methods leave Windows proxy settings alone.
                        if role == "end":
                            if not desktop_route or self.policy.udp == "proxy":
                                self.note = await self.check_udp()
                        elif role == "client":
                            self.check_not_on_this_pc()
                            self.pin_upstream = True
                        else:
                            self.check_not_on_this_pc()
                            self.pin_upstream = True
                            if self.policy.udp == "proxy":
                                self.note = await self.proxy_udp_note()
                                if self.policy.tcp == "block" and self.note:
                                    raise ValueError(self.note)
                        if desktop_route:
                            start = self.tun.start_ethernet if backend == "ethernet" else self.tun.start_packets
                            if role == "end":
                                # The Host's own address stays outside capture: it carries the tunnel.
                                servers, udp = [self.main_ip], self.policy.udp == "proxy"
                            elif role == "client":
                                # The Host Proxy's addresses carry its TCP and UDP ports.
                                servers, udp = self.upstream.ips, self.policy.udp == "proxy" and udp_ok
                            else:
                                servers = self.upstream.ips
                                udp = self.upstream.kind == "socks5" and self.policy.udp == "proxy" and not self.note
                            extra = {}
                            if role == "client" and self.policy.ip_mode != "all":
                                extra["ip_filter"] = (self.policy.ip_mode, self.policy.networks)
                            await start(servers, self.routes.direct_ips, self.routes.socks_port,
                                        self.socks_auth, udp, tcp=self.policy.tcp == "proxy", **extra)
                        else:
                            from tun import build_config
                            servers = self.main_ip if role == "end" else self.upstream.ips
                            await self.tun.start(build_config(servers, self.routes.direct_ips,
                                                              self.routes.socks_port, self.socks_auth, strict=strict,
                                                              dns_over_https=role in UPSTREAM_ROLES),
                                                 proxy_url=f"http://{HOST}:{self.routes.port}")
                        self.note = " ".join(filter(None, (self.note, self.tun.notice)))
                    elif mode == "browser":
                        self.settings.start()
                    elif mode == "apps" and role == "client":
                        self.note = " ".join(filter(None, (self.note, (
                            f"Set each app’s SOCKS5 proxy to 127.0.0.1:{self.routes.socks_port} or its HTTP and HTTPS "
                            f"proxy to {HOST}:{self.routes.port}, with no user name or password."))))
                    elif mode == "apps":
                        self.note = (f"Set each app’s SOCKS5 proxy to 127.0.0.1:{self.routes.socks_port} with Show SOCKS5 "
                                     f"login, or its HTTP and HTTPS proxy to {HOST}:{self.routes.port}.")
                    else:
                        self.note = f"Set the app’s HTTP and HTTPS proxy to {HOST}:{self.routes.port}."
                    if role == "client":
                        self.note = " ".join(filter(None, (self.note, *self.filter_notes())))
                    endpoints = [self.main_ip] if role == "end" else self.upstream.ips
                    self.note = " ".join(filter(None, (self.note, route_note(endpoints))))
                    if role == "client" and self.upstream.legacy:
                        self.note = " ".join(filter(None, (OLD_HOST_PROXY, self.note)))
                    elif role == "client" and not self.local_proxy.get("verified") and self.upstream.verified:
                        self.remember_verified()
                except BaseException:
                    try:
                        self.settings.restore()
                    finally:
                        if self.tun is not None:
                            await self.tun.stop()
                        await self.routes.switch(False)
                        self.restore_direct()
                        await super().stop()
                        if self.upstream:
                            await self.upstream.close()
                        self.upstream = None
                    raise
            if desktop_route:
                self.remember(role=role, mode="manual", strict=strict, backend=backend)
            elif role in ("main", "server"):
                self.remember(role=role)
            else:
                self.remember(role=role, mode=mode, strict=strict)
            return self.status()

    def filter_notes(self):
        return [FILTER_NOTES[kind, mode] for kind, mode in
                (("program", self.policy.program_mode), ("ip", self.policy.ip_mode)) if mode != "all"]

    def check_not_on_this_pc(self):
        """All programs mode would send a proxy program on this PC its own traffic again."""
        if any(ipaddress.IPv4Address(ip).is_loopback or is_local_address(ip) for ip in self.upstream.ips):
            raise ValueError("The proxy server runs on this computer, so All programs mode would send "
                             "its own traffic back into it. Use HTTP, or a proxy on another computer.")

    def restore_direct(self):
        if self.local_direct is not None:
            self.routes.direct_ips, self.local_direct = self.local_direct, None
        self.note, self.pin_upstream = "", False
        self.routes.resolve_names = False

    async def stop(self):
        async with self.actions:
            try:
                self.settings.restore()
            finally:
                if self.tun is not None:
                    await self.tun.stop()
                await self.routes.switch(False)
                self.restore_direct()
            if self.tun is not None and self.tun.stop_notice:
                # An adapter disappeared while All programs mode ran: say so after Stop.
                self.last, self.tun.stop_notice = self.tun.stop_notice, ""
            status = await super().stop()
            if self.upstream:
                await self.upstream.close()
            self.upstream = None   # only now: no connection is using it any more
            return status

    async def shutdown(self):
        await self.stop()
        await self.routes.close()

    def terminal(self):
        if not self.listener or self.role not in ("end", "proxy", "client"):
            raise ValueError("Start Local, Proxy or Local Proxy first.")
        env = {k:v for k,v in os.environ.items() if not k.lower().endswith("_proxy")}
        # The local helper already sends direct-connection addresses straight out,
        # so they are left out of the environment that every child program inherits.
        env.update(http_proxy=f"http://{HOST}:{PORT}", https_proxy=f"http://{HOST}:{PORT}",
                   no_proxy="127.0.0.1,localhost,::1")
        subprocess.Popen([os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), "/D"],
                         cwd=os.path.expanduser("~"), env=env,
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
        return {}


