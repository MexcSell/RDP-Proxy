"""Save and restore this user's WinINet LAN settings via the documented per-connection API."""
import ctypes as ct
from ctypes import wintypes as wt
import json
import os
import secrets

from routing import HOST, PORT

PREFIX = f"http://{HOST}:{PORT}/windows.pac?session="
DIRECT, SCRIPT = 1, 4
FLAGS, URL, FLAGS_UI = 1, 4, 10


class OptionValue(ct.Union):
    _fields_ = [("number", wt.DWORD), ("ptr", ct.c_void_p), ("time", wt.FILETIME)]


class Option(ct.Structure):
    _fields_ = [("key", wt.DWORD), ("value", OptionValue)]


class Options(ct.Structure):
    _fields_ = [("size", wt.DWORD), ("connection", wt.LPWSTR), ("count", wt.DWORD),
                ("failed", wt.DWORD), ("items", ct.POINTER(Option))]


class WinInet:
    def __init__(self):
        lib = ct.WinDLL("wininet", use_last_error=True)
        self.query = lib.InternetQueryOptionW
        self.query.argtypes = [wt.HANDLE, wt.DWORD, ct.c_void_p, ct.POINTER(wt.DWORD)]
        self.query.restype = wt.BOOL
        self.set = lib.InternetSetOptionW
        self.set.argtypes = [wt.HANDLE, wt.DWORD, ct.c_void_p, wt.DWORD]
        self.set.restype = wt.BOOL
        self.free = ct.WinDLL("kernel32").GlobalFree
        self.free.argtypes, self.free.restype = [ct.c_void_p], ct.c_void_p

    def get(self, key):
        item = Option(key)
        opts = Options(ct.sizeof(Options), None, 1, 0, ct.pointer(item))
        size = wt.DWORD(ct.sizeof(opts))
        if not self.query(None, 75, ct.byref(opts), ct.byref(size)):
            raise ct.WinError(ct.get_last_error())
        if key != URL:
            return item.value.number
        ptr = item.value.ptr
        if ptr:
            try:
                return ct.wstring_at(ptr)
            finally:
                self.free(ptr)
        return ""

    def read(self):
        try:
            flags = self.get(FLAGS_UI)
        except OSError:
            flags = self.get(FLAGS)
        return {"flags": flags, "pac": self.get(URL)}

    def apply(self, settings):
        items = (Option * 2)()
        items[0].key, items[0].value.number = FLAGS, settings["flags"]
        buf = ct.create_unicode_buffer(settings["pac"])
        items[1].key, items[1].value.ptr = URL, ct.cast(buf, ct.c_void_p).value
        opts = Options(ct.sizeof(Options), None, 2, 0, items)
        if not self.set(None, 75, ct.byref(opts), ct.sizeof(opts)):
            raise ct.WinError(ct.get_last_error())
        for flag in (39, 37):
            if not self.set(None, flag, None, 0):
                raise ct.WinError(ct.get_last_error())


class SavedRoutes:
    def __init__(self, folder, native=None):
        self.file = folder / "split-routes-backup.json"
        self.native = native if native is not None else WinInet()

    def start(self):
        self.restore()
        before = self.native.read()
        active = {"flags": DIRECT | SCRIPT, "pac": PREFIX + secrets.token_hex(12)}
        temp = self.file.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8") as out:
            json.dump({"before": before, "active": active}, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, self.file)
        self.native.apply(active)
        read = self.native.read()
        if read["pac"] != active["pac"] or (read["flags"] & 14) != SCRIPT:
            raise ValueError("Windows did not activate the routing script. Check your proxy policy.")

    def restore(self):
        if not self.file.exists():
            return
        value = json.loads(self.file.read_text(encoding="utf-8"))
        active, before = value["active"], value["before"]
        current = self.native.read()
        # Restore owned settings. Keep later edits the user made in Windows.
        if current["pac"] == active["pac"]:
            flags = before["flags"] if (current["flags"] & 14) == SCRIPT else current["flags"]
            self.native.apply({"flags": flags, "pac": before["pac"]})
        self.file.unlink()
