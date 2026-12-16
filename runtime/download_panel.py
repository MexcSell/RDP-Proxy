"""Bridge the authenticated desktop panel to its own loopback download worker."""
import asyncio
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess


class DownloadPanel:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.child = None
        self.token = None

    async def start(self):
        if self.child and self.child.returncode is None:
            return
        node = Path(os.environ["ProgramFiles"]) / "nodejs" / "node.exe"
        if not node.is_file():
            raise ValueError("Downloads need Node.js 24 in Program Files.")
        self.token = secrets.token_hex(32)
        env = {**os.environ, "PAIRED_DOWNLOAD_TOKEN": self.token}
        env.pop("NODE_OPTIONS", None)
        self.child = await asyncio.create_subprocess_exec(
            str(node), str(Path(__file__).with_name("download-api.ts")), "--panel",
            env=env, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            ready = await asyncio.wait_for(self.child.stdout.readline(), 8)
            if ready.strip() != b"Download API listening on 127.0.0.1:18769":
                raise ValueError("Downloads could not start. Check Node.js 24 and port 18769.")
        except BaseException:
            await self._close()
            raise

    def request(self, method, suffix="", body=None):
        conn = http.client.HTTPConnection("127.0.0.1", 18769, timeout=4)
        try:
            headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}
            conn.request(method, "/api/v1/downloads" + suffix,
                         json.dumps(body, ensure_ascii=False).encode() if body else None, headers)
            response = conn.getresponse()
            result = json.loads(response.read(512 * 1024))
            if not 200 <= response.status < 300:
                raise ValueError(result.get("error", "Download service error"))
            return result
        finally:
            conn.close()

    async def action(self, data):
        async with self.lock:
            command = data.get("action")
            if command == "folder":
                folder = Path(os.environ["LOCALAPPDATA"]) / "PairedAppProxy" / "downloads"
                folder.mkdir(parents=True, exist_ok=True)
                os.startfile(str(folder))
                return {}
            if command == "list":
                args = ("GET",)
            elif command == "start":
                rate = data.get("limit", "").strip() or "0"
                if not rate.isascii() or not rate.isdigit() or len(rate) > 6:
                    raise ValueError("Use whole KiB/s or leave the limit empty.")
                args = ("POST", "", {"url": data.get("url", "").strip(),
                        "sha256": data.get("sha256", "").strip() or None,
                        "priority": data.get("priority", "normal"), "bytesPerSecond": int(rate) * 1024})
            elif command in ("pause", "resume", "retry", "cancel") and re.fullmatch(
                    r"[a-f0-9-]{36}", data.get("id", "")):
                path = "/" + data["id"]
                args = ("DELETE", path) if command == "cancel" else ("POST", path + "/" + command)
            else:
                raise ValueError("Invalid download action.")
            await self.start()
            return await asyncio.to_thread(self.request, *args)

    async def close(self):
        async with self.lock:
            await self._close()

    async def _close(self):
        child, self.child = self.child, None
        self.token = None
        if child:
            child.stdin.close()
            try:
                await asyncio.wait_for(child.wait(), 4)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    child.kill()
                await child.wait()
