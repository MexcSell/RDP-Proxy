"""Real HTTPS transfers via an isolated paired proxy. All listeners are loopback-only."""
import asyncio
import contextlib
import json
import socket
import ssl
import statistics
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import h11
import proxy
from routing import WebRoutes, event
from windows_egress import astrill_index_for

HOST = 'speed.cloudflare.com'


async def transfer(ctx, count, port):
    started = time.perf_counter()
    writer = None
    try:
        async with asyncio.timeout(120 if '--extended' in sys.argv else 45):
            if port:
                reader, writer = await asyncio.open_connection('127.0.0.1', port)
                writer.write(f'CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n'.encode())
                await writer.drain()
                reply = await reader.readuntil(b'\r\n\r\n')
                if reply.split()[1] != b'200':
                    raise ValueError('CONNECT refused')
                await writer.start_tls(ctx, server_hostname=HOST)
            else:
                reader, writer = await asyncio.open_connection(HOST, 443, family=socket.AF_INET,
                                                               ssl=ctx, server_hostname=HOST)
            conn = h11.Connection(h11.CLIENT)
            writer.write(conn.send(h11.Request(method='GET', target=f'/__down?bytes={count}',
                         headers=[('Host', HOST), ('Accept-Encoding','identity'), ('Cache-Control','no-cache'),
                                  ('Connection','close')])))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
            size = 0
            first = None
            while True:
                item = await event(conn, reader)
                if isinstance(item, h11.Response):
                    if item.status_code != 200:
                        raise ValueError(f'HTTP {item.status_code}')
                elif isinstance(item, h11.Data):
                    first = first or time.perf_counter()
                    size += len(item.data)
                    if size > count:
                        raise ValueError('Unexpected body size')
                elif isinstance(item, h11.EndOfMessage):
                    break
                elif not isinstance(item, h11.InformationalResponse):
                    raise ValueError('Early EOF')
            if size != count:
                raise ValueError(f'Expected {count}, received {size}')
            return {'mbps': round(size * 8 / (time.perf_counter() - started) / 1e6, 3),
                    'first_ms': round(1000 * (first - started), 1)}
    except Exception as exc:
        return {'error': type(exc).__name__ + ' ' + str(exc)[:90]}
    finally:
        if writer:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), 2)


async def main():
    ctx = ssl.create_default_context()
    addresses = await asyncio.get_running_loop().getaddrinfo(HOST,443,family=socket.AF_INET,type=socket.SOCK_STREAM)
    print('Astrill route:', astrill_index_for(addresses[0][4][0]), flush=True)
    results = []
    original = proxy.dial_destination

    async def external_destination(host, port, source):
        # Loopback cannot be the source of a WAN connection. Keep the public
        # target checks and let Windows select the actual outbound interface.
        if host.rstrip('.') != HOST or port != 443:
            raise ValueError('Unexpected benchmark destination')
        return await original(host, port, '0.0.0.0')

    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b, \
            patch.object(proxy, 'LISTEN_ALL', '127.0.0.1'), \
            patch.object(proxy, 'dial_destination', external_destination):
        host = proxy.Proxy(Path(a), main_port=0)
        await host.start('main')
        local = proxy.Proxy(Path(b), main_ip='127.0.0.1',
                            main_port=host.listener.sockets[0].getsockname()[1], local_port=0)
        web = WebRoutes(port=0, socks_auth=local.socks_auth)
        web.backend = local
        try:
            await local.start('end', host.code)
            web.socks_port = local.listener.sockets[0].getsockname()[1]
            await web.listen()
            await web.switch(True)
            for i in range(3):
                for port in ([web.port, None] if i % 2 == 0 else [None, web.port]):
                    size = 1000000
                    result = await transfer(ctx, size, port)
                    row = dict(mode='proxy' if port else 'baseline', size=size, **result)
                    results.append(row)
                    print(json.dumps(row), flush=True)
            for _ in range(5):
                row = dict(mode='probe', size=32768, **await transfer(ctx, 32768, web.port))
                results.append(row)
                print(json.dumps(row), flush=True)
            for mode in ('proxy', 'baseline', 'probe'):
                rows = [r for r in results if r['mode'] == mode]
                ok = [r for r in rows if 'mbps' in r]
                print(mode, len(ok), '/', len(rows), 'median Mbps and first byte ms',
                      [statistics.median(r[k] for r in ok) for k in ('mbps','first_ms')] if ok else 'n/a')
            print('Bytes from paired Host:', local.meter.down)
        finally:
            await web.close()
            await local.stop()
            await host.stop()


if __name__ == '__main__':
    asyncio.run(main())
