import asyncio
import ipaddress
import json
import os
import subprocess

from identity import load, save
from proxy import Proxy
from routing import HOST, PORT, WebRoutes
from windows_routes import SavedRoutes


class SplitProxy(Proxy):
    def __init__(self, folder, native=None, **kwargs):
        super().__init__(folder, **kwargs)
        self.actions = asyncio.Lock()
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

    def save_addresses(self):
        save(self.address_file, {"main_ip": self.main_ip, "direct_ips": list(self.routes.direct_ips)})

    @staticmethod
    def validate_addresses(main_ip, direct_ips):
        if not main_ip.strip():
            raise ValueError("Enter the main computer's IPv4 address.")
        try:
            main = ipaddress.IPv4Address(main_ip.strip())
            direct = tuple(dict.fromkeys(str(ipaddress.IPv4Address(ip)) for ip in direct_ips.replace(",", " ").split()))
        except ValueError as exc:
            raise ValueError("Enter valid IPv4 addresses (one per line for direct connections).") from exc
        if main.is_unspecified or main.is_multicast or main.is_reserved:
            raise ValueError("Enter the main computer's own IPv4 address, not 0.0.0.0 or a multicast address.")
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
        return {**super().status(), "main_ip": self.main_ip, "direct_ips": self.routes.direct_ips}

    async def start(self, role, code=""):
        async with self.actions:
            if self.listener:
                return await super().start(role, code)
            await super().start(role, code)
            if role == "end":
                try:
                    await self.routes.listen()
                    await self.routes.switch(True)
                    self.settings.start()
                except BaseException:
                    try:
                        self.settings.restore()
                    finally:
                        await self.routes.switch(False)
                        await super().stop()
                    raise
            return self.status()

    async def stop(self):
        async with self.actions:
            self.settings.restore()
            await self.routes.switch(False)
            return await super().stop()

    async def shutdown(self):
        await self.stop()
        await self.routes.close()

    def terminal(self):
        if not self.listener or self.role != "end":
            raise ValueError("Start the end computer first.")
        env = {k:v for k,v in os.environ.items() if not k.lower().endswith("_proxy")}
        # The local helper already sends direct-connection addresses straight out,
        # so they are left out of the environment that every child program inherits.
        env.update(http_proxy=f"http://{HOST}:{PORT}", https_proxy=f"http://{HOST}:{PORT}",
                   no_proxy="127.0.0.1,localhost,::1")
        subprocess.Popen([os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"), "/D"],
                         cwd=os.path.expanduser("~"), env=env,
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
        return {}
