"""Notification-area (tray) icon: shows that the program runs and whether the proxy is on.

Windows only, written against the Win32 API with ctypes. Left click opens the
control panel window; the right-click menu has Open control panel and Exit
program. Everything here runs on the thread that calls Tray.run().
"""
import ctypes
from ctypes import wintypes
import math

CLASS = "PairedAppProxyTray"
TITLE = "Start / Stop Proxy"

WM_NULL, WM_DESTROY, WM_CLOSE, WM_COMMAND, WM_TIMER = 0x0000, 0x0002, 0x0010, 0x0111, 0x0113
WM_LBUTTONUP, WM_RBUTTONUP, WM_APP = 0x0202, 0x0205, 0x8000
WM_TRAY, WM_SHOW = WM_APP + 1, WM_APP + 2
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
MF_STRING, MF_SEPARATOR = 0x0000, 0x0800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x0002, 0x0080, 0x0100
OPEN, EXIT = 1, 2
COLORS = {"running": (0x1F, 0x9D, 0x55), "starting": (0xE0, 0x9A, 0x1A), "stopped": (0x7A, 0x7F, 0x87)}

LRESULT = wintypes.LPARAM
WNDPROC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(  # CFUNCTYPE: importable for tests off Windows.
    LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", wintypes.BYTE * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64),
                ("dwInfoFlags", wintypes.DWORD), ("guidItem", GUID), ("hBalloonIcon", wintypes.HICON)]


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]


class BITMAPV5HEADER(ctypes.Structure):
    _fields_ = [("bV5Size", wintypes.DWORD), ("bV5Width", wintypes.LONG), ("bV5Height", wintypes.LONG),
                ("bV5Planes", wintypes.WORD), ("bV5BitCount", wintypes.WORD), ("bV5Compression", wintypes.DWORD),
                ("bV5SizeImage", wintypes.DWORD), ("bV5XPelsPerMeter", wintypes.LONG),
                ("bV5YPelsPerMeter", wintypes.LONG), ("bV5ClrUsed", wintypes.DWORD),
                ("bV5ClrImportant", wintypes.DWORD), ("bV5RedMask", wintypes.DWORD),
                ("bV5GreenMask", wintypes.DWORD), ("bV5BlueMask", wintypes.DWORD),
                ("bV5AlphaMask", wintypes.DWORD), ("bV5CSType", wintypes.DWORD),
                ("bV5Endpoints", wintypes.LONG * 9), ("bV5GammaRed", wintypes.DWORD),
                ("bV5GammaGreen", wintypes.DWORD), ("bV5GammaBlue", wintypes.DWORD),
                ("bV5Intent", wintypes.DWORD), ("bV5ProfileData", wintypes.DWORD),
                ("bV5ProfileSize", wintypes.DWORD), ("bV5Reserved", wintypes.DWORD)]


class ICONINFO(ctypes.Structure):
    _fields_ = [("fIcon", wintypes.BOOL), ("xHotspot", wintypes.DWORD), ("yHotspot", wintypes.DWORD),
                ("hbmMask", wintypes.HBITMAP), ("hbmColor", wintypes.HBITMAP)]


def _api():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    H, U, W, L = wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
    for f, args, res in [
        (user32.DefWindowProcW, [H, U, W, L], LRESULT),
        (user32.RegisterClassW, [ctypes.POINTER(WNDCLASSW)], wintypes.ATOM),
        (user32.UnregisterClassW, [wintypes.LPCWSTR, wintypes.HINSTANCE], wintypes.BOOL),
        (user32.CreateWindowExW, [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  H, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID], H),
        (user32.DestroyWindow, [H], wintypes.BOOL),
        (user32.FindWindowW, [wintypes.LPCWSTR, wintypes.LPCWSTR], H),
        (user32.PostMessageW, [H, U, W, L], wintypes.BOOL),
        (user32.PostQuitMessage, [ctypes.c_int], None),
        (user32.GetMessageW, [ctypes.POINTER(wintypes.MSG), H, U, U], wintypes.BOOL),
        (user32.TranslateMessage, [ctypes.POINTER(wintypes.MSG)], wintypes.BOOL),
        (user32.DispatchMessageW, [ctypes.POINTER(wintypes.MSG)], LRESULT),
        (user32.RegisterWindowMessageW, [wintypes.LPCWSTR], U),
        (user32.SetTimer, [H, ctypes.c_size_t, U, wintypes.LPVOID], ctypes.c_size_t),
        (user32.KillTimer, [H, ctypes.c_size_t], wintypes.BOOL),
        (user32.CreatePopupMenu, [], wintypes.HMENU),
        (user32.AppendMenuW, [wintypes.HMENU, U, ctypes.c_size_t, wintypes.LPCWSTR], wintypes.BOOL),
        (user32.SetMenuDefaultItem, [wintypes.HMENU, U, U], wintypes.BOOL),
        (user32.TrackPopupMenu, [wintypes.HMENU, U, ctypes.c_int, ctypes.c_int, ctypes.c_int, H, wintypes.LPVOID],
         wintypes.BOOL),
        (user32.DestroyMenu, [wintypes.HMENU], wintypes.BOOL),
        (user32.GetCursorPos, [ctypes.POINTER(wintypes.POINT)], wintypes.BOOL),
        (user32.SetForegroundWindow, [H], wintypes.BOOL),
        (user32.AllowSetForegroundWindow, [wintypes.DWORD], wintypes.BOOL),
        (user32.GetSystemMetrics, [ctypes.c_int], ctypes.c_int),
        (user32.CreateIconIndirect, [ctypes.POINTER(ICONINFO)], wintypes.HICON),
        (user32.DestroyIcon, [wintypes.HICON], wintypes.BOOL),
        (shell32.Shell_NotifyIconW, [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)], wintypes.BOOL),
        (gdi32.CreateDIBSection, [wintypes.HDC, ctypes.c_void_p, U, ctypes.POINTER(ctypes.c_void_p),
                                  wintypes.HANDLE, wintypes.DWORD], wintypes.HBITMAP),
        (gdi32.CreateBitmap, [ctypes.c_int, ctypes.c_int, U, U, wintypes.LPVOID], wintypes.HBITMAP),
        (gdi32.DeleteObject, [wintypes.HGDIOBJ], wintypes.BOOL),
        (kernel32.GetModuleHandleW, [wintypes.LPCWSTR], wintypes.HMODULE),
    ]:
        f.argtypes, f.restype = args, res
    return user32, shell32, gdi32, kernel32


def signal_running():
    """From a second copy: ask the running copy to show its window. False when none runs."""
    user32, *_ = _api()
    hwnd = user32.FindWindowW(CLASS, None)
    if not hwnd:
        return False
    user32.AllowSetForegroundWindow(0xFFFFFFFF)  # ASFW_ANY: the running copy may bring its window forward.
    return bool(user32.PostMessageW(hwnd, WM_SHOW, 0, 0))


def _disc_pixels(size, rgb):
    """A coloured disc with a white rim, anti-aliased, as bottom-up BGRA rows."""
    r, g, b = rgb
    center, outer = size / 2, size / 2 - 0.5
    rim = max(1.0, size / 12)
    out = bytearray(size * size * 4)
    steps = 4
    for y in range(size):
        for x in range(size):
            cover = inner = 0
            for sy in range(steps):
                for sx in range(steps):
                    d = math.hypot(x + (sx + 0.5) / steps - center, y + (sy + 0.5) / steps - center)
                    if d <= outer:
                        cover += 1
                        if d <= outer - rim:
                            inner += 1
            if not cover:
                continue
            share = inner / cover  # Coloured part; the rest of the covered area is the white rim.
            px = (r * share + 255 * (1 - share), g * share + 255 * (1 - share), b * share + 255 * (1 - share))
            i = ((size - 1 - y) * size + x) * 4
            out[i:i + 4] = bytes((round(px[2]), round(px[1]), round(px[0]), round(255 * cover / steps ** 2)))
    return bytes(out)


class Tray:
    def __init__(self, on_open, status):
        """on_open() shows the panel window; status() returns (state, text), state a COLORS key."""
        self.on_open, self.status = on_open, status
        self.user32, self.shell32, self.gdi32, kernel32 = _api()
        self.instance = kernel32.GetModuleHandleW(None)
        self.icons = {}
        self.shown = None
        self.added = False
        self.proc = WNDPROC(self._wndproc)  # Kept referenced: Windows calls it until the window is gone.
        wc = WNDCLASSW(lpfnWndProc=self.proc, hInstance=self.instance, lpszClassName=CLASS)
        if not self.user32.RegisterClassW(ctypes.byref(wc)):
            raise ctypes.WinError(ctypes.get_last_error())
        self.taskbar_created = self.user32.RegisterWindowMessageW("TaskbarCreated")
        # A hidden top-level window (not message-only), so it hears TaskbarCreated and
        # a second copy can find it with FindWindow.
        self.hwnd = self.user32.CreateWindowExW(0, CLASS, TITLE, 0, 0, 0, 0, 0, None, None, self.instance, None)
        if not self.hwnd:
            error = ctypes.WinError(ctypes.get_last_error())
            self.user32.UnregisterClassW(CLASS, self.instance)
            raise error
        self._update()
        self.user32.SetTimer(self.hwnd, 1, 1500, None)

    def _icon(self, state):
        if state not in self.icons:
            size = self.user32.GetSystemMetrics(49) or 16  # SM_CXSMICON
            header = BITMAPV5HEADER(bV5Size=ctypes.sizeof(BITMAPV5HEADER), bV5Width=size, bV5Height=size,
                                    bV5Planes=1, bV5BitCount=32, bV5Compression=3,  # BI_BITFIELDS
                                    bV5RedMask=0x00FF0000, bV5GreenMask=0x0000FF00, bV5BlueMask=0x000000FF,
                                    bV5AlphaMask=0xFF000000)
            bits = ctypes.c_void_p()
            color = self.gdi32.CreateDIBSection(None, ctypes.byref(header), 0, ctypes.byref(bits), None, 0)
            mask = self.gdi32.CreateBitmap(size, size, 1, 1, None)
            icon = None
            if color and mask and bits.value:
                pixels = _disc_pixels(size, COLORS[state])
                ctypes.memmove(bits.value, pixels, len(pixels))
                info = ICONINFO(fIcon=True, hbmMask=mask, hbmColor=color)
                icon = self.user32.CreateIconIndirect(ctypes.byref(info))
            for bitmap in (color, mask):
                if bitmap:
                    self.gdi32.DeleteObject(bitmap)
            self.icons[state] = icon
        return self.icons[state]

    def _notify(self, action, state, text):
        data = NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self.hwnd, uID=1,
                               uFlags=NIF_MESSAGE | NIF_ICON | NIF_TIP, uCallbackMessage=WM_TRAY,
                               hIcon=self._icon(state))
        data.szTip = (TITLE + "\n" + text)[:127]
        return bool(self.shell32.Shell_NotifyIconW(action, ctypes.byref(data)))

    def _update(self, force=False):
        try:
            state, text = self.status()
        except Exception:
            state, text = "stopped", ""
        if state not in COLORS:
            state = "stopped"
        if force or not self.added:
            self.added = self._notify(NIM_ADD, state, text)
        elif (state, text) != self.shown:
            self._notify(NIM_MODIFY, state, text)
        self.shown = (state, text)

    def _menu(self):
        menu = self.user32.CreatePopupMenu()
        self.user32.AppendMenuW(menu, MF_STRING, OPEN, "Open control panel")
        self.user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        self.user32.AppendMenuW(menu, MF_STRING, EXIT, "Exit program")
        self.user32.SetMenuDefaultItem(menu, OPEN, 0)
        point = wintypes.POINT()
        self.user32.GetCursorPos(ctypes.byref(point))
        self.user32.SetForegroundWindow(self.hwnd)  # Lets the menu close when the user clicks elsewhere.
        choice = self.user32.TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                                            point.x, point.y, 0, self.hwnd, None)
        self.user32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        self.user32.DestroyMenu(menu)
        return choice

    def _open(self):
        try:
            self.on_open()
        except Exception:
            pass  # The window can be opened again from the icon.

    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_TRAY:
                event = lparam & 0xFFFF
                if event == WM_LBUTTONUP:
                    self._open()
                elif event == WM_RBUTTONUP:
                    choice = self._menu()
                    if choice == OPEN:
                        self._open()
                    elif choice == EXIT:
                        self.user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_SHOW:
                self._open()
                return 0
            if msg == WM_TIMER:
                self._update()
                return 0
            if msg == self.taskbar_created:  # Explorer restarted: the icon must be added again.
                self._update(force=True)
                return 0
            if msg == WM_CLOSE:
                self.user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                self._remove()
                self.user32.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return self.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _remove(self):
        if self.added:
            data = NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self.hwnd, uID=1)
            self.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
            self.added = False
        self.user32.KillTimer(self.hwnd, 1)

    def run(self):
        """Pump messages until Exit program (here or in the panel) or stop()."""
        msg = wintypes.MSG()
        while self.user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.user32.TranslateMessage(ctypes.byref(msg))
            self.user32.DispatchMessageW(ctypes.byref(msg))

    def stop(self):
        """From any thread: remove the icon and end run()."""
        self.user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)

    def close(self):
        """On the tray thread, after run(): free what is left."""
        self._remove()
        for icon in self.icons.values():
            if icon:
                self.user32.DestroyIcon(icon)
        self.icons.clear()
        self.user32.UnregisterClassW(CLASS, self.instance)
