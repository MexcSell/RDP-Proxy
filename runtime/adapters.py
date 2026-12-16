"""Protects other programs' virtual network adapters during All programs mode (Windows).

This program never deletes a network adapter. sing-box, however, carries the Wintun
driver library (wintun.dll 0.14.1), and every time sing-box creates, opens or closes its
own adapter, that library removes every Wintun adapter that is hidden (not present) or
present with a problem, such as one that is disabled, whoever it belongs to. A VPN
program that uses Wintun and disables its adapter while disconnected loses it that way.
This module keeps sing-box from starting while any foreign Wintun adapter is installed,
and lists the adapters before and after so that
any adapter that disappears anyway is named in the panel.
"""
import hashlib
import uuid

ADAPTER = "PairedAppProxy"            # must match tun.ADAPTER
WINTUN_PREFIXES = ("SWD\\WINTUN\\", "ROOT\\WINTUN\\")
CM_PROB_DISABLED = 22


def own_instance_id(name=ADAPTER):
    """The device instance ID sing-box gives its adapter: Wintun's enumerator plus the GUID
    sing-tun derives from the name (generateGUIDByDeviceName: MD5 of "wintun" + name)."""
    guid = uuid.UUID(bytes_le=hashlib.md5(b"wintun" + name.encode()).digest())
    return "SWD\\WINTUN\\{" + str(guid).upper() + "}"


def is_wintun(device):
    # Older installations also register ROOT\NET instances, including Astrill.
    fields = ("hardware_ids", "service", "name")
    identity = " ".join(str(device.get(key, "")) for key in fields).casefold()
    return (device["id"].upper().startswith(WINTUN_PREFIXES)
            or "wintun" in identity or "astrill" in identity)


def is_own(device):
    return device["id"].upper() == own_instance_id()


def label(device):
    return f'"{device["name"] or "unnamed adapter"}" ({device["id"]})'


def at_risk(devices):
    """Other programs' Wintun adapters that are present but disabled or failed: the sweep
    would remove them, so All programs mode must not start while they exist."""
    return [d for d in devices if is_wintun(d) and not is_own(d) and d["present"] and d["problem"]]


def vanished(before, after):
    """Network adapters of other programs listed in before but no longer in after."""
    if before is None or after is None:
        return []
    left = {d["id"].upper() for d in after}
    return [d for d in before if not is_own(d) and d["id"].upper() not in left]


def launch_refusal(devices):
    """Require a complete inventory and exclusive use of the Wintun driver.

    An enabled foreign adapter could become disabled between the inventory and
    Wintun's cleanup. All programs also installs routes that could compete with it.
    """
    if not devices or any(not isinstance(d.get("id"), str) or not d["id"] for d in devices):
        return "Windows could not verify the network adapter inventory. Use HTTP."
    foreign = [d for d in devices if is_wintun(d) and not is_own(d)]
    if foreign:
        names = ", ".join(label(d) for d in foreign[:3])
        return (f"All programs mode is unavailable while another Wintun adapter is installed: "
                f"{names}. Use HTTP to keep the existing VPN in control.")[:600]
    return None


def refusal(devices):
    names = ", ".join(label(d) for d in devices[:3])
    state = "disabled" if all(d["problem"] == CM_PROB_DISABLED for d in devices) else "disabled or not working"
    return (f"Another program's virtual network adapter is {state}: {names}. Starting All programs "
            "mode now would let sing-box's Wintun driver remove it, so it was not started. Enable "
            "the adapter (Device Manager > Network adapters) or connect the VPN that owns it, "
            "then Start again, or use HTTP, which never touches network adapters.")[:600]


def removal_notice(devices, when):
    """Text for the panel when adapters disappeared while sing-box ran."""
    if not devices:
        return ""
    names = ", ".join(label(d) for d in devices[:3]) + (" and others" if len(devices) > 3 else "")
    cause = (" sing-box's Wintun driver removes other programs' Wintun adapters that are hidden or disabled; "
             "reconnect or reinstall the program that owns it." if any(is_wintun(d) for d in devices) else "")
    return f"Windows no longer lists this network adapter {when}: {names}.{cause}"[:600]


def list_adapters():
    """Every network adapter Windows knows, including hidden ones, as dicts with id, name,
    present and problem (0 when none). Raises OSError if Windows can't list them."""
    import ctypes as ct
    from ctypes import wintypes as wt

    class GUID(ct.Structure):
        _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ct.c_ubyte * 8)]

    class DevInfoData(ct.Structure):
        _fields_ = [("cbSize", wt.DWORD), ("ClassGuid", GUID), ("DevInst", wt.DWORD), ("Reserved", ct.c_size_t)]

    setupapi = ct.WinDLL("setupapi", use_last_error=True)
    cfgmgr = ct.WinDLL("cfgmgr32")
    setupapi.SetupDiGetClassDevsW.restype = wt.HANDLE
    setupapi.SetupDiGetClassDevsW.argtypes = [ct.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
    setupapi.SetupDiEnumDeviceInfo.argtypes = [wt.HANDLE, wt.DWORD, ct.POINTER(DevInfoData)]
    setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [wt.HANDLE, ct.POINTER(DevInfoData), wt.LPWSTR,
                                                    wt.DWORD, ct.POINTER(wt.DWORD)]
    setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [wt.HANDLE, ct.POINTER(DevInfoData), wt.DWORD,
                                                          ct.POINTER(wt.DWORD), ct.c_void_p, wt.DWORD,
                                                          ct.POINTER(wt.DWORD)]
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wt.HANDLE]
    cfgmgr.CM_Get_DevNode_Status.argtypes = [ct.POINTER(wt.ULONG), ct.POINTER(wt.ULONG), wt.DWORD, wt.ULONG]

    # GUID_DEVCLASS_NET {4d36e972-e325-11ce-bfc1-08002be10318}
    net = GUID(0x4D36E972, 0xE325, 0x11CE, (ct.c_ubyte * 8)(0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18))
    handle = setupapi.SetupDiGetClassDevsW(ct.byref(net), None, None, 0)  # 0: hidden ones too
    if not handle or handle == wt.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    devices = []
    try:
        index = 0
        while index < 4096:  # a bound, in case enumeration keeps failing
            data = DevInfoData(cbSize=ct.sizeof(DevInfoData))
            if not setupapi.SetupDiEnumDeviceInfo(handle, index, ct.byref(data)):
                if ct.get_last_error() == 259:  # ERROR_NO_MORE_ITEMS
                    break
                raise ct.WinError(ct.get_last_error())
            index += 1
            ident = ct.create_unicode_buffer(512)
            if not setupapi.SetupDiGetDeviceInstanceIdW(handle, ct.byref(data), ident, len(ident), None):
                raise ct.WinError(ct.get_last_error())
            name = ""
            for prop in (0x0C, 0x00):  # SPDRP_FRIENDLYNAME, SPDRP_DEVICEDESC
                text = ct.create_unicode_buffer(256)
                if setupapi.SetupDiGetDeviceRegistryPropertyW(handle, ct.byref(data), prop, None, text,
                                                              ct.sizeof(text), None):
                    name = text.value
                    break
            status, problem = wt.ULONG(), wt.ULONG()
            present = cfgmgr.CM_Get_DevNode_Status(ct.byref(status), ct.byref(problem), data.DevInst, 0) == 0
            has_problem = present and bool(status.value & 0x400)  # DN_HAS_PROBLEM
            extra = {}
            for key, prop in (("hardware_ids", 1), ("service", 4)):
                buf = ct.create_unicode_buffer(4096)
                if setupapi.SetupDiGetDeviceRegistryPropertyW(handle, ct.byref(data), prop, None,
                                                              buf, ct.sizeof(buf), None):
                    extra[key] = buf[:].rstrip("\0").replace("\0", " ")
            devices.append({"id": ident.value, "name": name[:120], "present": present, **extra,
                            "problem": (problem.value or -1) if has_problem else 0})
        else:
            raise OSError("Network adapter enumeration exceeded its safety limit.")
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(handle)
    return devices


def snapshot(lister=list_adapters):
    """Return None on inventory failure. The launch check treats this as unsafe."""
    try:
        return lister()
    except Exception:
        return None


def risky(devices):
    """at_risk(), or [] if the check itself fails."""
    try:
        return at_risk(devices or [])
    except Exception:
        return []


def report(before, after, when):
    """removal_notice(vanished(...)), or "" if the check itself fails."""
    try:
        return removal_notice(vanished(before, after), when)
    except Exception:
        return ""
