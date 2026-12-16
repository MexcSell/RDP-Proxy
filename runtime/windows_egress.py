"""Use Astrill for destinations Windows already routes to its active interface."""
import asyncio
import ctypes
import socket
import sys

ASTRILL_ALIAS = "Astrill VPN"
IP_UNICAST_IF = 31


class AstrillUnavailable(OSError):
    pass


class RouteGuard:
    """One timer per event loop for this app's strict upstream sockets."""
    def __init__(self):
        self.active = {}
        self.timer = None

    def track(self, transport, ip, index):
        self.active[transport] = (ip, index)
        if not self.timer:
            self.timer = asyncio.get_running_loop().call_later(1, self.check)

    def check(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        current = {}
        for transport, (ip, index) in list(self.active.items()):
            if transport.is_closing():
                self.active.pop(transport)
                continue
            if ip not in current:
                try:
                    current[ip] = astrill_index_for(ip)
                except OSError:
                    current[ip] = None
            if current[ip] != index:
                self.active.pop(transport)
                transport.abort()
        if self.active:
            self.timer = asyncio.get_running_loop().call_later(1, self.check)


def guard_transport(transport, ip, index):
    if astrill_index_for(ip) != index:
        transport.abort()
        raise AstrillUnavailable("The Astrill route changed during connection setup.")
    loop = asyncio.get_running_loop()
    if not hasattr(loop, "_paired_route_guard"):
        loop._paired_route_guard = RouteGuard()
    loop._paired_route_guard.track(transport, ip, index)


def astrill_index_for(ip):
    return selected_index_for(ip, ASTRILL_ALIAS)


def route_note(ips):
    for ip in ips:
        try:
            if selected_index_for(ip, "PairedAppProxy") is not None:
                return ("Windows already routes an upstream address through PairedAppProxy. "
                        "This extra proxy hop can reduce speed.")
        except OSError:
            continue
    return ""


def selected_index_for(ip, alias):
    if sys.platform != "win32":
        return None
    helper = ctypes.WinDLL("iphlpapi")
    luid = ctypes.c_uint64()
    index = ctypes.c_uint32()
    if helper.ConvertInterfaceAliasToLuid(alias, ctypes.byref(luid)):
        return None
    if helper.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index)):
        return None
    # GetBestInterface takes an IPv4 address in network byte order.
    destination = ctypes.c_uint32(int.from_bytes(socket.inet_aton(ip), sys.byteorder))
    best = ctypes.c_uint32()
    if helper.GetBestInterface(destination, ctypes.byref(best)) or best.value != index.value:
        return None
    return index.value


async def open_upstream(ip, port, *, require_astrill=False, **options):
    index = astrill_index_for(ip)
    if index is None:
        if require_astrill:
            raise AstrillUnavailable("Astrill VPN is unavailable or Windows selected another interface.")
        return await asyncio.open_connection(ip, port, family=socket.AF_INET, **options)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Per-socket binding leaves Astrill's device, routes and DNS under Astrill's control.
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, index.to_bytes(4, "big"))
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, (ip, port))
        reader, writer = await asyncio.open_connection(sock=sock, **options)
        if require_astrill:
            guard_transport(writer.transport, ip, index)
        return reader, writer
    except BaseException:
        sock.close()
        raise


async def udp_endpoint(factory, relay, require_astrill):
    loop = asyncio.get_running_loop()
    index = astrill_index_for(relay[0])
    if index is None and require_astrill:
        raise AstrillUnavailable("Astrill VPN cannot reach the UDP relay.")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if index is not None:
            sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, index.to_bytes(4, "big"))
        sock.setblocking(False)
        # With a user-supplied socket the Windows Proactor needs an explicit
        # sendto address. UpstreamUdp validates every incoming source.
        sock.bind(("0.0.0.0", 0))
        transport, protocol = await loop.create_datagram_endpoint(factory, sock=sock)
        if require_astrill:
            guard_transport(transport, relay[0], index)
        return transport, protocol
    except BaseException:
        sock.close()
        raise
