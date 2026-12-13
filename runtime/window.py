"""Shows the control panel in a window of its own.

Windows has no built-in way for Python to show HTML, so the panel opens in
Edge's (or Chrome's) app mode: a plain window without tabs or an address bar,
running from its own profile folder so it never mixes with the user's
browser. Without Edge or Chrome the panel opens in the default browser.
"""
import functools
import os
from pathlib import Path
import subprocess
import time
import webbrowser

TITLE = "Start / Stop Proxy"  # The <title> of panel.html, and so the window's title.
SIZE = "720,760"  # Outer size: the panel fits every state into 700 x 700 of page area.
BROWSERS = (("msedge.exe", r"Microsoft\Edge\Application"), ("chrome.exe", r"Google\Chrome\Application"))


def find_browser():
    """Edge first (part of Windows 10 and 11), then Chrome."""
    if os.name != "nt":
        return None
    import winreg
    for exe, folder in BROWSERS:
        candidates = []
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(root, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" + "\\" + exe) as key:
                    candidates.append(winreg.QueryValue(key, None))
            except OSError:
                pass
        for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
            if os.environ.get(env):
                candidates.append(os.path.join(os.environ[env], folder, exe))
        for path in candidates:
            path = path.strip().strip('"')
            if path and os.path.isfile(path):
                return path
    return None


@functools.cache
def _user32():
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [user32.EnumWindowsProc, wintypes.LPARAM]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    return user32


class AppWindow:
    def __init__(self, profile):
        self.profile = Path(profile)
        self.browser = find_browser()
        self.process = None
        self.launched = 0.0
        self.fresh = True  # No window opened by this run yet.

    def _windows(self):
        """The open panel windows, found by their title (Edge may hand a launch to a running copy)."""
        if os.name != "nt" or not self.browser:
            return []
        import ctypes
        from ctypes import wintypes
        user32 = _user32()
        mine = self.process.pid if self.process and self.process.poll() is None else None
        found = []

        def each(hwnd, _):
            if user32.IsWindowVisible(hwnd):
                name = ctypes.create_unicode_buffer(64)
                text = ctypes.create_unicode_buffer(160)
                user32.GetClassNameW(hwnd, name, 64)
                user32.GetWindowTextW(hwnd, text, 160)
                pid = wintypes.DWORD()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if name.value == "Chrome_WidgetWin_1" and (
                        text.value == TITLE or (pid.value == mine and text.value.startswith(TITLE))):
                    found.append(hwnd)
            return True

        user32.EnumWindows(user32.EnumWindowsProc(each), 0)
        return found

    def show(self, url):
        """Bring the panel window to the front, or open it."""
        windows = self._windows()
        if windows and self.fresh:
            # Left over from a run that ended unexpectedly: it shows a dead panel link.
            self.close()
            for _ in range(30):
                time.sleep(0.1)
                if not self._windows():
                    break
            time.sleep(0.5)  # Let its browser process exit before the new launch reaches it.
            windows = []
        self.fresh = False
        if windows:
            user32 = _user32()
            if user32.IsIconic(windows[0]):
                user32.ShowWindow(windows[0], 9)  # SW_RESTORE
            user32.SetForegroundWindow(windows[0])
            return
        if self.browser:
            if self.process and self.process.poll() is None and time.monotonic() - self.launched < 15:
                return  # Still loading: its title is not set yet.
            try:
                self.profile.mkdir(mode=0o700, parents=True, exist_ok=True)
                # close_fds: the browser must not inherit the single-instance lock.
                self.process = subprocess.Popen(
                    [self.browser, "--app=" + url, "--user-data-dir=" + str(self.profile), "--window-size=" + SIZE,
                     "--no-first-run", "--no-default-browser-check", "--disable-background-mode",
                     "--disable-sync", "--disable-extensions"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
                self.launched = time.monotonic()
                return
            except OSError:
                self.browser = None
        if not webbrowser.open(url) and os.name == "nt":
            os.startfile(url)

    def close(self):
        """Close the panel window the way its close button does (ending Edge abruptly makes it
        offer to restore pages next time)."""
        windows = self._windows()
        if windows:
            user32 = _user32()
            for hwnd in windows:
                user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
