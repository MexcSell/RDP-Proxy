import asyncio
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from download_panel import DownloadPanel


class PanelJobTest(unittest.IsolatedAsyncioTestCase):
    async def test_isolated_job_lifecycle(self):
        panel = DownloadPanel()
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, LOCALAPPDATA=root):
            try:
                self.assertEqual(await panel.action({"action": "list"}), [])
                job = await panel.action({"action": "start", "url": "https://127.0.0.1/test",
                                          "priority": "high", "limit": "512"})
                for _ in range(60):
                    row = (await panel.action({"action": "list"}))[0]
                    if row["status"] == "FAILED":
                        break
                    await asyncio.sleep(.05)
                self.assertEqual(row["status"], "FAILED")
                self.assertEqual(row["bytesPerSecond"], 524288)
                self.assertNotIn("url", row)
                result = await panel.action({"action": "cancel", "id": job["id"]})
                self.assertEqual(result["status"], "CANCELLED")
                with self.assertRaises(ValueError):
                    await panel.action({"action": "cancel", "id": "../bad"})
                self.assertTrue((Path(root) / "PairedAppProxy" / "downloads" / "jobs.db").exists())
            finally:
                await panel.close()
            self.assertIsNone(panel.child)
