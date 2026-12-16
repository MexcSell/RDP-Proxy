"""Routing decisions for explicit proxy traffic, shared by HTTP and SOCKS5."""
import ipaddress
import ntpath
from peer import ProgramMatcher, client_pid


class TrafficPolicy:
    def __init__(self, tcp="proxy", udp="proxy", program_mode="all", programs="",
                 ip_mode="all", ips="", egress="auto"):
        if tcp not in ("proxy", "direct", "block") or udp not in ("proxy", "direct", "block"):
            raise ValueError("Choose Proxy, Direct or Block for each protocol.")
        if egress not in ("auto", "astrill"):
            raise ValueError("Choose Automatic or Require Astrill.")
        self.tcp, self.udp, self.egress = tcp, udp, egress
        self.program_mode, self.ip_mode = program_mode, ip_mode
        self.paths = {}
        self.matcher = None
        for value in programs.splitlines():
            path = ntpath.normpath(value.strip())
            if not value.strip():
                continue
            if not ntpath.isabs(path) or not ntpath.splitdrive(path)[0] or not path.lower().endswith(".exe"):
                raise ValueError("Each program needs a full Windows .exe path.")
            self.paths[ntpath.normcase(path)] = path
        try:
            self.networks = tuple(ipaddress.collapse_addresses(
                ipaddress.IPv4Network(item, strict=False) for item in ips.replace(",", " ").split()))
        except ValueError as exc:
            raise ValueError("Use IPv4 addresses or CIDR ranges, such as 192.0.2.0/24.") from exc
        for mode, items in ((program_mode, self.paths), (ip_mode, self.networks)):
            if mode not in ("all", "only", "exclude") or (mode != "all" and not items):
                raise ValueError("Select entries for each enabled filter.")
            if len(items) > 256:
                raise ValueError("Each filter supports up to 256 entries.")

    def settings(self):
        return dict(tcp=self.tcp, udp=self.udp, egress=self.egress, program_mode=self.program_mode,
                    programs="\n".join(self.paths.values()), ip_mode=self.ip_mode,
                    ips="\n".join(str(net) for net in self.networks))

    async def identify(self, writer):
        if self.program_mode == "all":
            return None
        pid = client_pid(writer)
        if not pid:
            return None
        if self.matcher is None:
            self.matcher = ProgramMatcher(self.paths.values())
        return await self.matcher.match(pid)

    async def close(self):
        if self.matcher:
            await self.matcher.close()
            self.matcher = None

    def program_route(self, network, path):
        action = self.tcp if network == "tcp" else self.udp
        if action != "proxy" or self.program_mode == "all":
            return action
        if path is None or path == "":
            return "block"
        selected = path if isinstance(path, bool) else ntpath.normcase(ntpath.normpath(path)) in self.paths
        return "proxy" if selected == (self.program_mode == "only") else "direct"

    def route(self, network, host, path):
        action = self.program_route(network, path)
        if action != "proxy" or self.ip_mode == "all":
            return action
        try:
            address = ipaddress.IPv4Address(host.rstrip("."))
        except ValueError:
            # Never send a name to local DNS just to evaluate a literal IP rule.
            return "proxy" if self.ip_mode == "exclude" else "direct"
        selected = any(address in net for net in self.networks)
        return "proxy" if selected == (self.ip_mode == "only") else "direct"
