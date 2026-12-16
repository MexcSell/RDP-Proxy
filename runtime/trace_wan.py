"""Compare HTTPS delivery through the paired proxy and the Windows route on one CDN IP."""
import asyncio
import contextlib
import json
import socket
import ssl
import sys
import tempfile
from pathlib import Path
from time import perf_counter as now
from unittest.mock import patch

import h11
import proxy
from routing import WebRoutes,event
from windows_egress import astrill_index_for

HOST = 'speed.cloudflare.com'


class TimedReader:
    def __init__(self, reader, trace):
        self.reader, self.trace = reader, trace

    async def read(self, n):
        data = await self.reader.read(n)
        if data:
            t = now()
            self.trace['gap'] = max(self.trace.get('gap', 0), t - self.trace.get('arrival', t))
            self.trace['arrival'] = t
        return data


@contextlib.asynccontextmanager
async def paired(address, hostname, trace, approved=()):
    dial = proxy.dial_destination
    async def wan(target, port, source):
        if target.rstrip('.') not in (address, hostname, *approved) or port != 443:
            raise ValueError('Unexpected benchmark destination')
        t = now()
        reader, writer = await dial(address, 443, '0.0.0.0')
        trace['tcp'] = now()-t
        return TimedReader(reader,trace), writer

    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b, \
            patch.object(proxy,'LISTEN_ALL','127.0.0.1'), patch.object(proxy,'dial_destination',wan):
        host = proxy.Proxy(Path(a),main_port=0)
        local = proxy.Proxy(Path(b),main_ip='127.0.0.1',local_port=0)
        web = WebRoutes(port=0, socks_auth=local.socks_auth)
        try:
            await host.start('main')
            local.main_port = host.listener.sockets[0].getsockname()[1]
            await local.start('end',host.code)
            web.socks_port = local.listener.sockets[0].getsockname()[1]
            if hasattr(web, 'backend'):
                web.backend = local
            await web.listen()
            await web.switch(True)
            yield web.port
        finally:
            await web.close()
            await local.stop()
            await host.stop()


async def sample(ctx, address, port, size, trace):
    writer = None
    received = 0
    begin = now()
    trace.clear()
    row = dict(path='proxy' if port else 'baseline',size=size)
    try:
        async with asyncio.timeout(90):
            if port:
                reader, writer = await asyncio.open_connection('127.0.0.1',port)
                writer.write(f'CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n'.encode())
                await writer.drain()
                if (await reader.readuntil(b'\r\n\r\n')).split()[1]!=b'200':
                    raise ValueError('CONNECT failed')
                row['connect_ms'] = round(1000*(now()-begin),1)
            else:
                reader, writer = await asyncio.open_connection(address,443,family=socket.AF_INET)
                trace['tcp'] = now()-begin
            await writer.start_tls(ctx,server_hostname=HOST)
            row['tls_ready_ms'] = round(1000*(now()-begin),1)
            conn = h11.Connection(h11.CLIENT)
            writer.write(conn.send(h11.Request(method=b'GET',target=f'/__down?bytes={size}',
                         headers=[('Host',HOST),('Accept-Encoding','identity'),('Cache-Control','no-cache'),
                                  ('Connection','close')])))
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
            first = None
            while True:
                item = await event(conn,reader)
                if isinstance(item,h11.Response):
                    if item.status_code!=200:
                        raise ValueError(f'HTTP {item.status_code}')
                elif isinstance(item,h11.Data):
                    first = first or now()
                    received += len(item.data)
                    if received > size:
                        raise ValueError('Excess bytes')
                elif isinstance(item,h11.EndOfMessage):
                    break
                elif not isinstance(item,h11.InformationalResponse):
                    raise ValueError('Unexpected EOF')
            end = now()
            if received!=size:
                raise ValueError('Wrong length')
            row.update(first_ms=round(1000*(first-begin),1),body_ms=round(1000*(end-first),1),
                       mbps=round(size*8/(end-begin)/1e6,3))
            if port:
                row.update(last_hop_ms=round(1000*(end-trace['arrival']),2),
                           max_inbound_gap_ms=round(1000*trace['gap'],1))
    except Exception as e:
        row.update(error=type(e).__name__+' '+str(e)[:100])
    finally:
        row.update(bytes=received,tcp_ms=round(1000*trace.get('tcp',0),1),elapsed_ms=round(1000*(now()-begin),1))
        if writer:
            writer.close()
            with contextlib.suppress(OSError,TimeoutError):
                await asyncio.wait_for(writer.wait_closed(),2)
    print(json.dumps(row),flush=True)


async def main():
    if '--artifact' in sys.argv:
        name = 'files.pythonhosted.org' if '--wheel' in sys.argv else 'registry.npmjs.org'
        rows = await asyncio.get_running_loop().getaddrinfo(name,443,family=socket.AF_INET,type=socket.SOCK_STREAM)
        allowed = [row[4][0] for row in rows if proxy.public_target(row[4][0],'0.0.0.0')]
        print('Artifact address',allowed[0],'Astrill',astrill_index_for(allowed[0]),flush=True)
        async with paired(allowed[0], name, {}, allowed) as port:
            child = await asyncio.create_subprocess_exec('node.exe',str(Path(__file__).with_name('benchmark_artifact.mjs')),
                                                         str(port),allowed[0],*(flag for flag in ('--default','--repeat','--wheel') if flag in sys.argv))
            if await child.wait():
                raise RuntimeError('Artifact benchmark failed')
        return
    ips = await asyncio.get_running_loop().getaddrinfo(HOST,443,family=socket.AF_INET,type=socket.SOCK_STREAM)
    address = ips[0][4][0]
    if not proxy.public_target(address,'0.0.0.0'):
        raise ValueError('Nonpublic IP')
    ctx=ssl.create_default_context()
    trace={}
    print('Runtime',proxy.__file__,'address',address,'Astrill',astrill_index_for(address),flush=True)
    async with paired(address,HOST,trace) as port:
        for i,size in enumerate([131072,131072,1_000_000,1_000_000]):
            for route in ([port,None] if i%2==0 else [None,port]):
                await sample(ctx,address,route,size,trace)


if __name__=='__main__':
    asyncio.run(main())
