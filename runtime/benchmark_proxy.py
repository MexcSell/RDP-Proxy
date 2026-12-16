import asyncio
import hashlib
import statistics
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent))
import proxy
from proxy import Proxy
from routing import socks_stream

CHUNK = bytes(range(256)) * 1024

async def send(reader, writer):
    try:
        count = int.from_bytes(await reader.readexactly(2), 'big')
        for _ in range(count):
            writer.write(CHUNK)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()

async def test():
    server = await asyncio.start_server(send, '127.0.0.1', 0)
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        with patch('identity.protect', lambda data, decrypt=False: data):
            host = Proxy(Path(a), main_port=0)
            await host.start('main')
            local = Proxy(Path(b), main_ip='127.0.0.1', main_port=host.listener.sockets[0].getsockname()[1], local_port=0)
            await local.start('end', host.code)
        delays, rates = [], []
        try:
            dest = server.sockets[0].getsockname()[1]
            source = local.listener.sockets[0].getsockname()[1]
            with patch.object(proxy, 'public_target', lambda ip, addr: ip == '127.0.0.1'):
                for count in [1] * 30 + [256] * 5:
                    begin = time.perf_counter()
                    async with asyncio.timeout(15):
                        reader, writer = await socks_stream('127.0.0.1', dest, source, local.socks_auth)
                        writer.write(count.to_bytes(2, 'big'))
                        await writer.drain()
                        first = await reader.readexactly(1)
                        delays.append((time.perf_counter() - begin) * 1000)
                        digest = hashlib.sha256(first)
                        total = 1
                        while data := await reader.read(262144):
                            total += len(data)
                            digest.update(data)
                        writer.close()
                        await writer.wait_closed()
                    elapsed = time.perf_counter() - begin
                    assert total == count * len(CHUNK)
                    assert digest.digest() == hashlib.sha256(CHUNK * count).digest()
                    if count == 256:
                        rates.append(total / elapsed * 8 / 1e6)
            print(f'35/35 exact transfers, p50 first-byte {statistics.median(delays[:30]):.2f} ms, 64 MiB median {statistics.median(rates):.1f} Mbps (range {min(rates):.1f}-{max(rates):.1f})')
        finally:
            await local.stop()
            await host.stop()
            server.close()
            await server.wait_closed()
if __name__ == "__main__":
    asyncio.run(test())
