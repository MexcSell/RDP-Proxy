import asyncio
import unittest
from app import Panel

class FakeProxy:
    def __init__(self):
        self.entered = asyncio.Event()
        self.cleaned = False
    async def start(self, role, code, mode=""):
        self.entered.set()
        try:
            await asyncio.Future()
        finally:
            self.cleaned = True
    async def stop(self):
        return self.status()
    def status(self):
        return {"running": False}

class PanelTest(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_pending_start(self):
        proxy = FakeProxy()
        panel = Panel.__new__(Panel)
        panel.proxy, panel.preferred, panel.start_task = proxy, 'end', None
        start = asyncio.create_task(panel.action('/api/start', {'role':'end'}))
        await proxy.entered.wait()
        try:
            self.assertTrue((await panel.action('/api/status', {}))['starting'])
            await asyncio.wait_for(panel.action('/api/stop', {}), 1)
            with self.assertRaisesRegex(ValueError, 'cancelled'):
                await start
            self.assertTrue(proxy.cleaned)
            self.assertFalse((await panel.action('/api/status', {}))['starting'])
        finally:
            if not start.done():
                start.cancel()
                await asyncio.gather(start, return_exceptions=True)

if __name__ == '__main__':
    unittest.main()
