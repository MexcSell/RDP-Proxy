"""Provision one persistent Windows TAP device. Never remove or adopt a VPN's device."""
import ctypes as ct
from ctypes import wintypes as wt
import hashlib
from pathlib import Path
import subprocess
import time
import uuid

import adapters

NET = "{4d36e972-e325-11ce-bfc1-08002be10318}"
KEY = r"SOFTWARE\PairedAppProxy\Ethernet"
TAP = Path(__file__).resolve().parent / "tap"
DRIVER = {
    "OemVista.inf": "1327ab3a8c50691f04bea8e2ca356c5b604092a719e219464f8cc4b42e192de9",
    "tap0901.cat": "ee062e5ef2743ceab10c64830e4cefe52e35cc1ece85947ac4e61ddd1c0b05f7",
    "tap0901.sys": "581dcaace05d5c1ac9512457ff50565aca5d904d2c209bd3fc369ca4d4a0d2b1",
}


def verify_driver():
    for name, digest in DRIVER.items():
        if hashlib.sha256((TAP / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Invalid {name}. Restore the Virtual Ethernet driver files.")


def _stage_driver():
    verify_driver()
    folder = ct.create_unicode_buffer(1024)
    if not 0 < ct.windll.kernel32.GetSystemDirectoryW(folder, len(folder)) < len(folder):
        raise OSError("Cannot locate Windows system directory.")
    result = subprocess.run([str(Path(folder.value) / "pnputil.exe"), "/add-driver",
                             str(TAP / "OemVista.inf")], capture_output=True,
                            creationflags=subprocess.CREATE_NO_WINDOW, timeout=45)
    if result.returncode:
        detail = (result.stderr or result.stdout).decode("oem", errors="replace").strip()
        raise ValueError(f"Virtual Ethernet setup failed (pnputil {result.returncode}). {detail[:300]}")


def _value(key, name, default=""):
    import winreg
    try:
        return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return default


def _install(key):
    """Stage the signed package, then install on this instance alone via SetupAPI."""
    import winreg
    _stage_driver()
    setup = ct.WinDLL("setupapi", use_last_error=True)
    newdev = ct.WinDLL("newdev", use_last_error=True)
    guid_type = ct.c_byte * 16

    class DevInfo(ct.Structure):
        _fields_ = [("size", wt.DWORD), ("guid", guid_type), ("inst", wt.DWORD), ("reserved", ct.c_size_t)]

    def check(success):
        if not success:
            raise ct.WinError(ct.get_last_error())

    net = guid_type.from_buffer_copy(uuid.UUID(NET).bytes_le)
    dev = DevInfo(size=ct.sizeof(DevInfo))
    setup.SetupDiCreateDeviceInfoList.restype = wt.HANDLE
    handle = wt.HANDLE(setup.SetupDiCreateDeviceInfoList(ct.byref(net), None))
    check(handle and handle.value != wt.HANDLE(-1).value)
    try:
        check(setup.SetupDiCreateDeviceInfoW(handle, "Net", ct.byref(net), None, None, 1, ct.byref(dev)))
        ids = ct.create_unicode_buffer("root\\tap0901\0")
        check(setup.SetupDiSetDeviceRegistryPropertyW(handle, ct.byref(dev), 1, ids, ct.sizeof(ids)))
        check(setup.SetupDiCallClassInstaller(0x19, handle, ct.byref(dev)))  # DIF_REGISTERDEVICE
        name = ct.create_unicode_buffer(512)
        check(setup.SetupDiGetDeviceInstanceIdW(handle, ct.byref(dev), name, len(name), None))
        instance = name.value
        # Keep the registered instance even if binding or configuration fails.
        winreg.SetValueEx(key, "Instance", 0, winreg.REG_SZ, instance)
        reboot = wt.BOOL()
        check(newdev.DiInstallDevice(None, handle, ct.byref(dev), None, 0, ct.byref(reboot)))
        if reboot.value:
            raise ValueError("Windows requires a reboot before Virtual Ethernet can start.")
        return instance
    finally:
        setup.SetupDiDestroyDeviceInfoList(handle)


def _interface(instance):
    import winreg
    base = "SYSTEM\\CurrentControlSet\\"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "Enum\\" + instance) as key:
        driver = winreg.QueryValueEx(key, "Driver")[0]
        if _value(key, "Service").casefold() != "tap0901":
            raise FileNotFoundError("Waiting for the TAP driver.")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "Control\\Class\\" + driver) as key:
        guid = "{" + str(uuid.UUID(winreg.QueryValueEx(key, "NetCfgInstanceId")[0])).upper() + "}"
    api = ct.windll.iphlpapi
    luid, index = ct.c_uint64(), wt.DWORD()
    raw = (ct.c_byte * 16).from_buffer_copy(uuid.UUID(guid).bytes_le)
    if (api.ConvertInterfaceGuidToLuid(ct.byref(raw), ct.byref(luid))
            or api.ConvertInterfaceLuidToIndex(ct.byref(luid), ct.byref(index))):
        raise FileNotFoundError("Waiting for Windows to assign the interface.")
    return guid, index.value


def _lookup(key):
    """A saved device is read-only, even if disabled, renamed or incomplete."""
    instance = _value(key, "Instance")
    if not instance:
        if _value(key, "InterfaceGuid") or _value(key, "Configured"):
            raise ValueError("The saved Virtual Ethernet identity is incomplete. Choose Packet routing.")
        return None
    devices = {d["id"].upper(): d for d in adapters.list_adapters()}
    device = devices.get(instance.upper())
    if not device or not device["present"] or device["problem"]:
        raise ValueError("The saved Virtual Ethernet adapter is unavailable. Choose Packet routing.")
    if (r"root\tap0901" not in device.get("hardware_ids", "").casefold().split()
            or device.get("service", "").casefold() != "tap0901"):
        raise ValueError("The saved device is not the dedicated TAP adapter. Choose Packet routing.")
    try:
        guid, index = _interface(instance)
    except FileNotFoundError:
        raise ValueError("The saved TAP interface is unavailable. Choose Packet routing.") from None
    # Early builds stored the interface GUID in Configured.
    expected = _value(key, "InterfaceGuid") or _value(key, "Configured")
    if expected and guid.casefold() != expected.casefold():
        raise ValueError("The saved adapter identity has changed. Choose Packet routing.")
    return guid, index


def _find_or_install():
    import winreg
    try:
        existing = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        with existing:
            found = _lookup(existing)
        if found is not None:
            return found
    # Only first use on a machine without a recorded instance reaches SetupAPI.
    # Keep Windows' defaults. Do not set a name, addresses, DNS, metrics or bindings.
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, KEY, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        instance = _install(key)
        for _ in range(80):
            try:
                guid, index = _interface(instance)
                winreg.SetValueEx(key, "InterfaceGuid", 0, winreg.REG_SZ, guid)
                return guid, index
            except FileNotFoundError:
                time.sleep(0.15)
    raise ValueError("Windows has not finished binding the dedicated TAP driver.")


def ensure_device():
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.restype = wt.HANDLE
    handle = wt.HANDLE(kernel.CreateMutexW(None, False, r"Global\PairedAppProxy.TapSetup"))
    if not handle:
        raise ct.WinError(ct.get_last_error())
    try:
        if kernel.WaitForSingleObject(handle, 30000) not in (0, 128):
            raise ValueError("Another Virtual Ethernet installation is in progress.")
        try:
            return _find_or_install()
        finally:
            kernel.ReleaseMutex(handle)
    finally:
        kernel.CloseHandle(handle)
