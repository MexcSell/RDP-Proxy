import asyncio
import ipaddress
import json
import os
import subprocess

from identity import load, save
from proxy import Proxy, is_local_address
from routing import HOST, PORT, WebRoutes
from tun import TunMode, build_config
from upstream import KINDS, ProxyRefused, Upstream, describe, valid_host
from windows_routes import SavedRoutes

# How Local routes traffic: "browser" switches the Windows proxy setting that
# Edge and Chrome use; "all" sends every program through a virtual adapter.
MODES = ("browser", "all")
# This computer: the Host, Local (through the Host), or Local through a proxy server.
ROLES = ("main", "end", "proxy")


class SplitProxy(Proxy):
    def __init__(self, folder, native=None, tun=None, **kwargs):
        super().__init__(folder, **kwargs)
        self.tun = tun or TunMode()
        # Without the adapter, traffic would silently leave on Local's own connection:
        # stop instead, and the panel shows why (tun.failure).
        self.tun.on_exit = lambda: asyncio.ensure_future(self.stop())
        self.actions = asyncio.Lock()
        self.mode = "browser"
        self.strict = True
        self.routes = WebRoutes(self.local_port, socks_auth=self.socks_auth)
        self.settings = SavedRoutes(folder, native)
        self.settings.restore()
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
        except (OSError, ValueError, KeyError, TypeError):
            self.proxy_settings = None
            self.last = "The saved proxy server could not be read. Enter it again under Edit proxy."
        # The last role and routing method are not secret, so they are kept in plain JSON.
        self.preferences_file = folder / "preferences.json"
        self.preferences = {"role": "", "mode": "browser", "strict": True}
        try:
            saved = json.loads(self.preferences_file.read_text(encoding="utf-8"))
            if saved.get("role") in ROLES:
                self.preferences["role"] = saved["role"]
            if saved.get("mode") in MODES:
                self.preferences["mode"] = saved["mode"]
            if isinstance(saved.get("strict"), bool):
                self.preferences["strict"] = saved["strict"]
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
            settings = self.validate_proxy(kind, host, port, user, password, direct_ips)
            save(self.proxy_file, {**settings, "direct_ips": list(settings["direct_ips"])})
            self.proxy_settings = settings
            self.last = ""
            return self.status()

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

    def status(self):
        status = super().status()
        if self.tun.failure:
            status["last"] = self.tun.failure
        if self.tun.progress:
            status["progress"] = self.tun.progress
        server = self.proxy_settings
        return {**status, "main_ip": self.main_ip,
                "direct_ips": self.local_direct if self.local_direct is not None else self.routes.direct_ips,
                "mode": self.mode if self.listener else self.preferences["mode"],
                "strict": self.strict if self.listener else self.preferences["strict"],
                "note": self.note if self.listener else "",
                # The password never goes back to the panel.
                "proxy_server": {"kind": server["kind"], "host": server["host"], "port": server["port"],
                                 "user": server["user"], "password_saved": bool(server["password"]),
                                 "direct_ips": server["direct_ips"]} if server else None}

    async def check_udp(self):
        """All programs mode carries UDP, which a Host older than this version refuses."""
        _, writer = await self.remote(b"U")
        writer.write(b"\0\0")
        writer.close()

    async def proxy_udp_note(self):
        """Proxy server mode: say so when games and voice calls can't use UDP."""
        if self.upstream.kind != "socks5":
            return f"{describe(self.upstream.kind)} proxies carry TCP only, so UDP (games, voice calls) can't use this proxy."
        try:
            _, writer, _ = await self.upstream.udp_associate()
            writer.close()
            return ""
        except (ProxyRefused, OSError) as exc:
            return f"This SOCKS5 proxy does not carry UDP, so games and voice calls may not work ({exc})."[:300]

    async def start(self, role, code="", mode="", strict=""):
        mode = mode or self.preferences["mode"]
        if mode not in MODES:
            raise ValueError("Choose Edge & Chrome or All programs.")
        if strict not in ("", "on", "off"):
            raise ValueError("Invalid strict routing setting.")
        strict = self.preferences["strict"] if strict == "" else strict == "on"
        async with self.actions:
            if self.listener:
                return await super().start(role, code)
            if role == "proxy":
                if not self.proxy_settings:
                    raise ValueError("Enter the proxy server first (Edit proxy).")
                server = self.proxy_settings
                self.upstream = Upstream(server["kind"], server["host"], server["port"],
                                         server["user"], server["password"])
            try:
                if role == "proxy":
                    await self.upstream.resolve()
                await super().start(role, code)
            except BaseException:
                self.upstream = None
                raise
            self.mode, self.strict, self.note = mode, strict, ""
            if role in ("end", "proxy"):
                try:
                    if role == "proxy":
                        # The proxy server has its own Direct IPs.
                        self.local_direct = self.routes.direct_ips
                        self.routes.direct_ips = self.proxy_settings["direct_ips"]
                    await self.routes.listen()
                    await self.routes.switch(True)
                    if mode == "all":
                        # Every program goes through the adapter, so the Windows proxy
                        # setting is left as it is.
                        if role == "end":
                            await self.check_udp()
                        else:
                            self.check_not_on_this_pc()
                            self.pin_upstream = True
                            self.note = await self.proxy_udp_note()
                        socks_port = self.listener.sockets[0].getsockname()[1]
                        servers = self.main_ip if role == "end" else self.upstream.ips
                        # A missing sing-box.exe is downloaded through the tunnel first.
                        await self.tun.start(build_config(servers, self.routes.direct_ips,
                                                          socks_port, self.socks_auth, strict=strict,
                                                          dns_over_https=role == "proxy"),
                                             proxy_url=f"http://{HOST}:{self.routes.port}")
                        self.note = " ".join(filter(None, (self.note, self.tun.notice)))
                    else:
                        self.settings.start()
                except BaseException:
                    try:
                        self.settings.restore()
                    finally:
                        await self.tun.stop()
                        await self.routes.switch(False)
                        self.restore_direct()
                        await super().stop()
                        self.upstream = None
                    raise
            self.remember(role=role, **({"mode": mode, "strict": strict} if role != "main" else {}))
            return self.status()

    def check_not_on_this_pc(self):
        """All programs mode would send a proxy program on this PC its own traffic again."""
        if any(ipaddress.IPv4Address(ip).is_loopback or is_local_address(ip) for ip in self.upstream.ips):
            raise ValueError("The proxy server runs on this computer, so All programs mode would send "
                             "its own traffic back into it. Use Edge & Chrome, or a proxy on another computer.")

    def restore_direct(self):
        if self.local_direct is not None:
            self.routes.direct_ips, self.local_direct = self.local_direct, None
        self.note, self.pin_upstream = "", False

    async def stop(self):
        async with self.actions:
            try:
                self.settings.restore()
            finally:
                await self.tun.stop()
                await self.routes.switch(False)
                self.restore_direct()
            if self.tun.stop_notice:
                # An adapter disappeared while All programs mode ran: say so after Stop.
                self.last, self.tun.stop_notice = self.tun.stop_notice, ""
            status = await super().stop()
            self.upstream = None   # only now: no connection is using it any more
            return status

    async def shutdown(self):
        await self.stop()
        await self.routes.close()

    def terminal(self):
        if not self.listener or self.role not in ("end", "proxy"):
            raise ValueError("Start Local or Proxy server first.")
        env = {k:v for k,v in os.environ.items() if not k.lower().endswith("_proxy")}
        # The local helper already sends direct-connection addresses straight out,
        # so they are left out of the environment that every child program inherits.
        env.update(http_proxy=f"http://{HOST}:{PORT}", https_proxy=f"http://{HOST}:{PORT}",
                   no_proxy="127.0.0.1,localhost,::1")
        subprocess.Popen([os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), "/D"],
                         cwd=os.path.expanduser("~"), env=env,
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
        return {}
