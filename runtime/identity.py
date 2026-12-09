import base64
import ctypes
import datetime as dt
import hashlib
import json
import os
import secrets
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

TLS_NAME = "main.pairedproxy.invalid"


def protect(data, decrypt=False):
    """Windows protects saved credentials for the current user."""
    if os.name != "nt":
        return data  # Unix development harness uses a mode-0700 temporary directory.
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("ptr", ctypes.c_void_p)]

    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buffer))
    output = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(output)):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    try:
        return ctypes.string_at(output.ptr, output.length)
    finally:
        kernel.LocalFree(output.ptr)


def save(path, value):
    data = protect(json.dumps(value).encode())
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def load(path):
    return json.loads(protect(path.read_bytes(), decrypt=True))


def server_identity(folder):
    path = folder / "main.bin"
    if path.exists():
        return load(path)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, TLS_NAME)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(TLS_NAME)]), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(key, hashes.SHA256()))
    value = {"cert": cert.public_bytes(serialization.Encoding.PEM).decode(),
             "key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()).decode(),
             "token": secrets.token_hex(32)}
    save(path, value)
    return value


def server_context(identity, folder):
    key = serialization.load_pem_private_key(identity["key"].encode(), password=None)
    password = secrets.token_hex(32).encode()
    encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(password))
    fd, tmp = tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(identity["cert"].encode() + encrypted)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(tmp, password=password)
        return context
    finally:
        Path(tmp).unlink(missing_ok=True)


def make_code(identity):
    der = ssl.PEM_cert_to_DER_cert(identity["cert"])
    # The certificate fingerprint and independent access secret fit in one copyable line.
    data = hashlib.sha256(der).digest() + bytes.fromhex(identity["token"])
    return "PAIR1-" + base64.urlsafe_b64encode(data).decode().rstrip("=")


def parse_code(code):
    try:
        code = code.strip()
        if not code.startswith("PAIR1-") or len(code) != 92:
            raise ValueError
        raw = base64.b64decode(code[6:] + "==", altchars=b"-_", validate=True)
        if len(raw) != 64:
            raise ValueError
        return raw[:32], raw[32:]
    except (ValueError, TypeError) as exc:
        raise ValueError("Paste the complete pairing code from the main computer.") from exc
