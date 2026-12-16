import asyncio
import unittest

from routing import WebRoutes


class HttpCacheTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.headers = []
        self.control = "public, max-age=60"
        async def respond(r, w):
            try:
                msg = await r.readuntil(b"\r\n\r\n")
                self.headers.append(msg)
                hit = b'if-none-match: "v1"' in msg.lower()
                code = '304 Not Modified' if hit else '200 OK'
                w.write((f'HTTP/1.1 {code}\r\nCache-Control: {self.control}\r\nETag: "v1"\r\n'
                         'Vary: Accept-Language\r\nContent-Length: 4\r\nConnection: close\r\n\r\n').encode())
                if not hit and not msg.startswith(b'HEAD'):
                    w.write(b'data')
                await w.drain()
            finally:
                w.close()
        self.origin = await asyncio.start_server(respond, "127.0.0.1", 0)
        self.authority = '127.0.0.1:' + str(self.origin.sockets[0].getsockname()[1])
        self.routes = WebRoutes(port=0)
        await self.routes.listen()

    async def asyncTearDown(self):
        await self.routes.close()
        self.origin.close()
        await self.origin.wait_closed()

    async def request(self, method="GET", headers=""):
        r, w = await asyncio.open_connection("127.0.0.1", self.routes.port)
        try:
            w.write((f'{method} http://{self.authority}/test HTTP/1.1\r\nHost: {self.authority}\r\n'
                     f'{headers}Connection: close\r\n\r\n').encode())
            await w.drain()
            return await asyncio.wait_for(r.read(), 3)
        finally:
            w.close()
            await w.wait_closed()

    async def test_close_cancels_an_idle_client_before_waiting_for_socket(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.routes.port)
        try:
            await asyncio.sleep(0.05)
            await asyncio.wait_for(self.routes.close(), 1)
            self.assertEqual(await reader.read(), b"")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_reuse_vary_head_and_invalidation(self):
        for _ in range(2):
            self.assertTrue((await self.request()).endswith(b"data"))
        self.assertEqual(len(self.headers), 1)
        await self.request(headers="Accept-Language: en\r\n")
        self.assertEqual(len(self.headers), 2)
        for _ in range(2):
            self.assertTrue((await self.request("HEAD")).endswith(b"\r\n\r\n"))
        self.assertEqual(len(self.headers), 3)
        await self.request("POST")
        await self.request()
        self.assertEqual(len(self.headers), 5)

    async def test_private_and_authenticated_bypass(self):
        self.control = "private, no-store"
        await self.request()
        await self.request()
        self.control = "public, max-age=60"
        await self.request()
        await self.request(headers="Cookie: private=1\r\n")
        await self.request(headers="Authorization: Bearer xyz\r\n")
        self.assertEqual(len(self.headers), 5)

    async def test_conditional_revalidation(self):
        self.control = "public, max-age=0"
        await self.request()
        reply = await self.request()
        self.assertIn(b'if-none-match: "v1"', self.headers[1].lower())
        self.assertTrue(reply.startswith(b'HTTP/1.1 200'))
        self.assertTrue(reply.endswith(b'data'))
