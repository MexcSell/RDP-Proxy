import asyncio
import ipaddress
import json
import os
import subprocess

from identity import load, save
from proxy import Proxy
from routing import HOST, PORT, WebRoutes
from tun import TunMode, build_config
from windows_routes import SavedRoutes

# How Local routes traffic: "browser" switches the Windows proxy setting that
# Edge and Chrome use; "all" sends every program through a virtual adapter.
MODES = ("browser", "all")


class SplitProxy(Proxy):
    def __init__(self, folder, native=None, tun=None, **kwargs):
        super().__init__(folder, **kwargs)
        self.tun = tun or TunMode()
        # Without the adapter, traffic would silently leave on Local's own connection:
        # stop instead, and the panel shows why (tun.failure).
        self.tun.on_exit = lambda: asyncio.ensure_future(self.stop())
        self.actions = asyncio.Lock()
        self.mode = "browser"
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
        # The last role and routing method are not secret, so they are kept in plain JSON.
        self.preferences_file = folder / "preferences.json"
        self.preferences = {"role": "", "mode": "browser"}
        try:
            saved = json.loads(self.preferences_file.read_text(encoding="utf-8"))
            if saved.get("role") in ("main", "end"):
                self.preferences["role"] = saved["role"]
            if saved.get("mode") in MODES:
                self.preferences["mode"] = saved["mode"]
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
        return {**status, "main_ip": self.main_ip, "direct_ips": self.routes.direct_ips,
                "mode": self.mode if self.listener else self.preferences["mode"]}

    async def check_udp(self):
        """All programs mode carries UDP, which a Host older than this version refuses."""
        _, writer = await self.remote(b"U")
        writer.write(b"\0\0")
        writer.close()

    async def start(self, role, code="", mode=""):
        mode = mode or self.preferences["mode"]
        if mode not in MODES:
            raise ValueError("Choose Edge & Chrome or All programs.")
        async with self.actions:
            if self.listener:
                return await super().start(role, code)
            await super().start(role, code)
            self.mode = mode
            if role == "end":
                try:
                    await self.routes.listen()
                    await self.routes.switch(True)
                    if mode == "all":
                        # Every program goes through the adapter, so the Windows proxy
                        # setting is left as it is.
                        await self.check_udp()
                        socks_port = self.listener.sockets[0].getsockname()[1]
                        # A missing sing-box.exe is downloaded through the tunnel first.
                        await self.tun.start(build_config(self.main_ip, self.routes.direct_ips,
                                                          socks_port, self.socks_auth),
                                             proxy_url=f"http://{HOST}:{self.routes.port}")
                    else:
                        self.settings.start()
                except BaseException:
                    try:
                        self.settings.restore()
                    finally:
                        await self.tun.stop()
                        await self.routes.switch(False)
                        await super().stop()
                    raise
            self.remember(role=role, **({"mode": mode} if role == "end" else {}))
            return self.status()

    async def stop(self):
        async with self.actions:
            try:
                self.settings.restore()
            finally:
                await self.tun.stop()
                await self.routes.switch(False)
            return await super().stop()

    async def shutdown(self):
        await self.stop()
        await self.routes.close()

    def terminal(self):
        if not self.listener or self.role != "end":
            raise ValueError("Start Local first.")
        env = {k:v for k,v in os.environ.items() if not k.lower().endswith("_proxy")}
        # The local helper already sends direct-connection addresses straight out,
        # so they are left out of the environment that every child program inherits.
        env.update(http_proxy=f"http://{HOST}:{PORT}", https_proxy=f"http://{HOST}:{PORT}",
                   no_proxy="127.0.0.1,localhost,::1")
        subprocess.Popen([os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), "/D"],
                         cwd=os.path.expanduser("~"), env=env,
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
        return {}
