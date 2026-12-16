import asyncio
import concurrent.futures
import contextlib
import hmac
import http.server
import ipaddress
import json
import os
from pathlib import Path
from peer import running_programs
from download_panel import DownloadPanel
import secrets
import socket
import ssl
import sys
import threading
import time

try:
    from proxy import send
    from routing import socks_stream
    from split_app import SplitProxy
    from window import AppWindow
except ImportError as exc:
    if os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, "A bundled component could not load. " + str(exc),
                                        "Paired App Proxy", 16)
    raise

HERE = Path(__file__).resolve().parent


def detect_role(main_ip):
    """This PC is the Host when it owns the configured Host IP."""
    if not main_ip:
        return "end"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test:
        try:
            test.bind((main_ip, 0))
            return "main"
        except OSError:
            return "end"


async def check_ip(proxy):
    if not proxy.listener or proxy.role not in ("end", "proxy", "server", "client"):
        raise ValueError("Start Local, Proxy, Host Proxy or Local Proxy first.")
    if proxy.mode == "all" and proxy.policy.tcp == "block":
        raise ValueError("The HTTPS exit check needs TCP. UDP only is active.")
    host = "api.ipify.org"
    w = None
    try:
        async with asyncio.timeout(32):
            try:
                if proxy.role == "server":
                    # Host Proxy: this PC's own public IP, which others connect to.
                    import socket
                    r, w = await asyncio.open_connection(host, 443, family=socket.AF_INET)
                elif (proxy.mode == "all" and getattr(proxy.tun, "packet_backend", False)
                      and not (proxy.role == "client" and proxy.policy.ip_mode != "all")):
                    # Match a normal application, so the check also exercises packet capture.
                    # Local Proxy's IP filter may leave the check service outside capture,
                    # so its check goes through the local SOCKS5 listener instead.
                    import socket
                    r, w = await asyncio.open_connection(host, 443, family=socket.AF_INET)
                else:
                    r, w = await socks_stream(host, 443, proxy.local_port, proxy.socks_auth)
                # Local connects optimistically, so a Host-side failure shows up here.
                await w.start_tls(ssl.create_default_context(), server_hostname=host)
            except (OSError, EOFError) as exc:
                who = {"proxy": "The proxy server", "server": "This computer",
                       "client": "The Host Proxy"}.get(proxy.role, "The Host")
                raise ValueError(proxy.last or who + " could not connect to the IP-check service.") from exc
            await send(w, b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\nAccept: text/plain\r\n\r\n")
            head = (await r.readuntil(b"\r\n\r\n")).decode("ascii", "replace")
            if head.split(" ", 2)[1] != "200":
                raise ValueError("The IP-check service is unavailable.")
            headers = {k.lower(): v.strip().lower() for k, v in
                       (line.split(":", 1) for line in head.split("\r\n")[1:] if ":" in line)}
            if headers.get("transfer-encoding") == "chunked":
                data = bytearray()
                while True:
                    line = await r.readuntil(b"\r\n")
                    size = int(line.split(b";")[0].strip(), 16)
                    if size == 0:
                        break
                    if size < 0 or len(data) + size > 64:
                        raise ValueError("Unexpected IP-check response.")
                    data.extend(await r.readexactly(size))
                    if await r.readexactly(2) != b"\r\n":
                        raise ValueError("Invalid IP-check response.")
            elif "content-length" in headers:
                size = int(headers["content-length"])
                if not 1 <= size <= 64:
                    raise ValueError("Unexpected IP-check response.")
                data = await r.readexactly(size)
            else:
                data = bytearray()
                while len(data) < 65:
                    block = await r.read(65 - len(data))
                    if not block:
                        break
                    data += block
            result = {"ip": str(ipaddress.IPv4Address(bytes(data).decode().strip()))}
            if proxy.role in ("proxy", "client") and proxy.upstream:
                result["matches_server"] = result["ip"] in proxy.upstream.ips
            return result
    finally:
        if w is not None:
            w.close()


class Panel(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, proxy, loop, preferred):
        self.proxy, self.loop, self.preferred = proxy, loop, preferred
        self.start_task = None
        self.downloads = DownloadPanel()
        self.secret = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", 0), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.url = f"http://{self.authority}/#{self.secret}"

    async def cancel_start(self):
        task = self.start_task
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def action(self, path, data):
        p = self.proxy
        if path == "/api/downloads":
            if not p.listener or p.role not in ("end", "proxy", "client"):
                raise ValueError("Start Local, Proxy or Local Proxy first.")
            return await self.downloads.action(data)
        if path == "/api/programs":
            return {"programs": await asyncio.to_thread(running_programs)}
        if path == "/api/traffic":
            return await p.configure_traffic(data)
        if path == "/api/socks":
            if not p.listener or p.role not in ("end", "proxy", "client"):
                raise ValueError("Start Local, Proxy or Local Proxy first.")
            user, password = p.app_auth
            return {"user": user.decode(), "password": password.decode()}
        if path == "/api/start":
            if self.start_task is not None:
                raise ValueError("A start operation is already in progress.")
            options = {key: data[key] for key in ("strict", "backend") if key in data}
            task = asyncio.create_task(p.start(data.get("role", ""), data.get("code", "").strip(),
                                               data.get("mode", ""), **options))
            self.start_task = task
            try:
                return await task
            except asyncio.CancelledError:
                raise ValueError("Start cancelled.") from None
            finally:
                self.start_task = None
        if path == "/api/addresses":
            result = await p.configure(data.get("main_ip", ""), data.get("direct_ips", ""))
            return {**result, "preferred": self.preferred}
        if path == "/api/proxy":
            result = await p.configure_proxy(data.get("kind", ""), data.get("host", ""), data.get("port", ""),
                                             data.get("user", ""), data.get("password", ""),
                                             data.get("keep_password", "") == "1", data.get("direct_ips", ""))
            return {**result, "preferred": self.preferred}
        if path == "/api/host_proxy":
            result = await p.configure_host_proxy(data.get("port", ""), data.get("user", ""),
                                                  data.get("password", ""), data.get("keep_password", "") == "1")
            return {**result, "preferred": self.preferred}
        if path == "/api/local_proxy":
            result = await p.configure_local_proxy(data.get("host", ""), data.get("port", ""),
                                                   data.get("user", ""), data.get("password", ""),
                                                   data.get("keep_password", "") == "1", data.get("direct_ips", ""))
            return {**result, "preferred": self.preferred}
        if path == "/api/host_login":
            return p.host_login()
        if path == "/api/stop":
            await self.cancel_start()
            await self.downloads.close()
            return await p.stop()
        if path == "/api/terminal":
            return p.terminal()
        if path == "/api/check":
            return await check_ip(p)
        if path == "/api/pair":
            if not p.listener or p.role != "main":
                raise ValueError("Start Host first.")
            return {"code": p.code}
        if path == "/api/status":
            return {**p.status(), "preferred": self.preferred, "starting": self.start_task is not None}
        raise ValueError("Unknown request.")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(6)

    def reply(self, status, content, mime="application/json"):
        body = content if isinstance(content, bytes) else json.dumps(content).encode()
        self.send_response(status)
        for k, v in {"Content-Length": str(len(body)), "Content-Type": mime,
                     "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                     "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                     "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"}.items():
            self.send_header(k, v)
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(body)

    def do_GET(self):
        files = {"/": ("panel.html", "text/html; charset=utf-8"), "/panel.css": ("panel.css", "text/css"),
                 "/panel.js": ("panel.js", "text/javascript")}
        if self.headers.get("Host") != self.server.authority or self.path not in files:
            return self.reply(404, {})
        name, mime = files[self.path]
        self.reply(200, (HERE / name).read_bytes(), mime)

    def do_POST(self):
        s = self.server
        if (self.headers.get("Host") != s.authority or
            self.headers.get("Origin") != "http://" + s.authority or
            not hmac.compare_digest(self.headers.get("X-Panel-Key", "").encode(), s.secret.encode())):
            return self.reply(403, {"error": "Open the control panel from the program."})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n < 0 or n > (65536 if self.path == "/api/traffic" else 4096):
                raise ValueError("Invalid request size.")
            data = json.loads(self.rfile.read(n))
            if not isinstance(data, dict) or any(not isinstance(v, str) for v in data.values()):
                raise ValueError("Invalid request.")
            future = asyncio.run_coroutine_threadsafe(s.action(self.path, data), s.loop)
            try:
                result = future.result(timeout=600 if self.path == "/api/start" else 35)
            except concurrent.futures.TimeoutError:
                future.cancel()
                raise ValueError("The operation timed out. Check the connection to the Host.")
            self.reply(200, result)
        except (OSError, ValueError, EOFError) as exc:
            self.reply(400, {"error": str(exc) or "The network connection ended."})
        except Exception:
            self.reply(500, {"error": "The operation failed. Check access to the app's local data folder."})


def lock_instance(folder):
    f = (folder / "web-routes.lock").open("a+b")
    f.seek(0)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def show_error(text):
    if os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, str(text), "Paired App Proxy", 16)
    else:
        print(text, file=sys.stderr)


ROLES = {"main": "Host", "end": "Local", "proxy": "Proxy", "server": "Host Proxy", "client": "Local Proxy"}
ROUTES = {"all": "All programs", "browser": "HTTP", "manual": "SOCKS5", "apps": "SOCKS5 per app"}


def tray_status(proxy, panel):
    """What the notification-area icon shows: its colour and its tooltip."""
    if panel.start_task is not None:
        return "starting", "Starting…"
    if proxy.listener is None:
        return "stopped", "Proxy stopped"
    text = "Running as " + ROLES.get(proxy.role, proxy.role)
    if proxy.role == "server":
        text += f" · port {proxy.host_proxy['port']}"
    elif proxy.role != "main":
        text += " · " + ROUTES.get(proxy.mode, proxy.mode)
    return "running", text


def run():
    folder = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "PairedAppProxy" / "settings"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = lock_instance(folder)
    if lock is None:
        # Already running: the running copy brings its window to the front.
        if os.name == "nt":
            from tray import signal_running
            for _ in range(50):
                if signal_running():
                    return
                time.sleep(0.1)
        # No tray window to ask (it failed to start): its panel window or tab is still open.
        raise RuntimeError("Paired App Proxy is already running or still starting. Use its open control panel "
                           "window, or open the program again in a moment.")
    # Panel links that older versions stored for a second copy.
    (folder / "web-routes.url.bin").unlink(missing_ok=True)
    (folder / "web-routes.url.txt").unlink(missing_ok=True)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    from desktop_tunnel import DesktopTunnel
    proxy = SplitProxy(folder, tun=DesktopTunnel())
    # Preselect the role used last time; otherwise guess from the saved Host IP.
    role = proxy.preferences["role"] or detect_role(proxy.main_ip)
    panel = Panel(proxy, loop, role)
    window = AppWindow(folder.parent / "window")
    tray = None
    if os.name == "nt":
        try:
            from tray import Tray
            tray = Tray(lambda: window.show(panel.url), lambda: tray_status(proxy, panel))
        except Exception:
            tray = None  # The program still runs, without an icon.
    original = panel.action

    def stop_serving():
        panel.shutdown()
        if tray is not None:
            tray.stop()

    async def dispatch(path, data):
        if path == "/api/quit":
            await panel.cancel_start()
            await panel.downloads.close()
            await proxy.shutdown()
            threading.Thread(target=stop_serving, daemon=True).start()
            return {"closed": True}
        return await original(path, data)

    async def close_all():
        await panel.cancel_start()
        await panel.downloads.close()
        await proxy.shutdown()

    panel.action = dispatch
    thread.start()
    if role in ("end", "proxy", "client"):
        # Guest Wi-Fi can retain its local proxy setting between launches.
        # Keep it usable with end-PC egress even before the first Start.
        try:
            asyncio.run_coroutine_threadsafe(proxy.routes.listen(), loop).result(timeout=5)
        except (ValueError, OSError, TimeoutError) as exc:
            proxy.last = str(exc)
    if sys.argv[1:] == ["--start-proxy"]:
        async def start_saved():
            try:
                await panel.action("/api/start", {"role": "proxy", "mode": "manual"})
            except (ValueError, OSError, EOFError) as exc:
                proxy.last = str(exc)
        asyncio.run_coroutine_threadsafe(start_saved(), loop)
    try:
        if tray is None:
            window.show(panel.url)
            panel.serve_forever(poll_interval=0.25)
        else:
            server = threading.Thread(target=panel.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
            server.start()
            window.show(panel.url)
            tray.run()  # Until Exit program, in the panel or in the icon's menu.
            panel.shutdown()
    finally:
        if tray is not None:
            tray.close()
        panel.server_close()
        asyncio.run_coroutine_threadsafe(close_all(), loop).result(timeout=15)
        time.sleep(0.3)  # Lets the panel show "Program closed" before its window goes.
        window.close()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=2)
        lock.close()

if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        show_error(str(exc))

