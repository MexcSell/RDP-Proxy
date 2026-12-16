"""Loopback-only concurrency test for both HTTP forwarding and CONNECT."""
import asyncio
import ctypes
import json
import math
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import proxy
from routing import WebRoutes

IP = "127.0.0.1"
BODY = bytes(range(256)) * 512
REPLY = (b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: "
         + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)


def counters():
    if sys.platform != "win32":
        return {}
    result = {}
    handle = ctypes.c_void_p(-1)
    stats = (ctypes.c_uint32 * 15)()
    if ctypes.windll.iphlpapi.GetTcpStatistics(ctypes.byref(stats)) == 0:
        result["system_tcp_retransmits"] = stats[11]
    io = (ctypes.c_uint64 * 6)()
    if ctypes.windll.kernel32.GetProcessIoCounters(handle, ctypes.byref(io)):
        result.update(process_read_bytes=io[3], process_write_bytes=io[4])
    memory = (ctypes.c_size_t * 10)()
    if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(memory), ctypes.sizeof(memory)):
        result["rss_mib"] = round(memory[2] / 1048576, 1)
    return result


async def origin(reader, writer):
    try:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(REPLY)
        await writer.drain()
    finally:
        writer.close()


async def require_ok(reader):
    headers = await reader.readuntil(b"\r\n\r\n")
    if headers.split()[1] != b"200":
        raise RuntimeError(headers.splitlines()[0])


async def fetch(port, target, connect):
    start = time.perf_counter()
    async with asyncio.timeout(40):
        reader, writer = await asyncio.open_connection(IP, port)
        try:
            if connect:
                writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                await writer.drain()
                await require_ok(reader)
            path = "/data" if connect else f"http://{target}/data"
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode("ascii"))
            await writer.drain()
            await require_ok(reader)
            if await reader.readexactly(len(BODY)) != BODY:
                raise ValueError("Corrupt transfer")
            return time.perf_counter() - start
        finally:
            writer.close()


async def exercise(port, target):
    failures = 0
    for n in (1, 10, 50, 100):
        for connect in (False, True):
            before = counters()
            start = time.perf_counter()
            cpu = time.process_time()
            results = await asyncio.gather(*(fetch(port, target, connect) for _ in range(n)), return_exceptions=True)
            elapsed = time.perf_counter() - start
            used = time.process_time() - cpu
            after = counters()
            durations = sorted(t for t in results if isinstance(t, float))
            failures += n - len(durations)
            stats = {key: value - before[key] if key != "rss_mib" else value
                     for key, value in after.items() if key in before}
            print(json.dumps(dict(method="CONNECT" if connect else "HTTP", clients=n, passed=len(durations),
                       aggregate_mbps=round(len(BODY)*len(durations)*8/elapsed/1e6, 2),
                       p95_ms=round(1000*durations[math.ceil(len(durations)*.95)-1], 1) if durations else None,
                       cpu_core_pct=round(used*100/elapsed, 1), **stats,
                       errors=list({str(t)[:90] for t in results if isinstance(t, Exception)})[:3])), flush=True)
            await asyncio.sleep(.2)
    return failures


async def run():
    print(proxy.__file__, flush=True)
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b, \
            patch.object(proxy, "LISTEN_ALL", IP), patch("identity.protect", lambda data, decrypt=False: data):
        server = await asyncio.start_server(origin, IP, 0, backlog=256)
        target = f"{IP}:{server.sockets[0].getsockname()[1]}"
        host = proxy.Proxy(Path(a), main_port=0)
        local = proxy.Proxy(Path(b), main_ip=IP, local_port=0)
        web = WebRoutes(port=0, socks_auth=local.socks_auth)
        try:
            await host.start("main")
            local.main_port = host.listener.sockets[0].getsockname()[1]
            await local.start("end", host.code)
            web.socks_port = local.listener.sockets[0].getsockname()[1]
            if hasattr(web, "backend"):
                web.backend = local
            await web.listen()
            await web.switch(True)
            with patch.object(proxy, "public_target", lambda ip, addr: ip == IP):
                return await exercise(web.port, target)
        finally:
            await web.switch(False)
            await web.close()
            await local.stop()
            await host.stop()
            server.close()
            await server.wait_closed()


if __name__ == "__main__":
    sys.exit(int(bool(asyncio.run(run()))))
