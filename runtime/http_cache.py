"""Conservative in-memory HTTP cache for public, explicitly fresh responses."""
from collections import OrderedDict
from dataclasses import dataclass
import email.utils
import hashlib
import time

MAX_ENTRY = 1024 * 1024


@dataclass
class Entry:
    headers: list
    body: bytes
    saved: float
    age: float
    ttl: int
    etag: bytes

    def current_age(self):
        return self.age + time.monotonic() - self.saved

    def outgoing(self):
        return [(k, v) for k, v in self.headers if k != b"age"] + [
            (b"age", str(int(self.current_age())).encode()), (b"connection", b"close")]


class HttpCache:
    def __init__(self):
        self.entries = OrderedDict()
        self.generation = 0
        self.hits = self.revalidated = self.misses = 0

    def reset(self):
        self.entries.clear()
        self.generation += 1

    def begin(self, request, via_proxy):
        if request.method not in (b"GET", b"HEAD"):
            if request.method not in (b"CONNECT", b"OPTIONS", b"TRACE"):
                self.reset()
            return None, None
        if b"?" in request.target or any(
                k in (b"authorization", b"cookie", b"proxy-authorization", b"range", b"expect",
                      b"transfer-encoding", b"cache-control", b"pragma", b"content-length")
                or k.startswith(b"if-") for k, _ in request.headers):
            return None, None
        # All end-user fields participate in the key, including every Vary dimension.
        fields = hashlib.sha256(repr(list(request.headers)).encode()).digest()
        key = (self.generation, via_proxy, request.method, request.target, fields)
        entry = self.entries.get(key)
        if entry:
            self.entries.move_to_end(key)
            if entry.current_age() < entry.ttl:
                self.hits += 1
                return key, entry
            if not entry.etag:
                del self.entries[key]
                entry = None
        self.misses += 1
        return key, entry

    def store(self, key, headers, body, started):
        if not key or key[0] != self.generation:
            return
        self.entries.pop(key, None)
        if len(body) > MAX_ENTRY or any(k in (b"set-cookie", b"content-range", b"pragma", b"trailer")
                                        or k == b"vary" and b"*" in v for k, v in headers):
            return
        rules = {}
        for keyname, value in headers:
            if keyname == b"cache-control":
                for part in value.lower().split(b","):
                    field, _, arg = part.strip().partition(b"=")
                    if field in rules or field not in (b"public", b"max-age", b"s-maxage", b"must-revalidate",
                                                       b"proxy-revalidate", b"immutable", b"no-transform"):
                        return
                    rules[field] = arg
        lifetime = rules.get(b"s-maxage", rules.get(b"max-age", b""))
        if b"public" not in rules or not lifetime.isdigit() or len(lifetime) > 10:
            return
        fields = dict(headers)
        raw_age = fields.get(b"age", b"0")
        if not raw_age.isdigit() or len(raw_age) > 10:
            return
        age = int(raw_age) + time.monotonic() - started
        if b"date" in fields:
            try:
                stamp = email.utils.parsedate_to_datetime(fields[b"date"].decode("ascii")).timestamp()
                age = max(age, time.time() - stamp)
            except (ValueError, OverflowError, OSError, TypeError):
                return
        tag = fields.get(b"etag", b"")
        if not (tag.startswith(b'"') and tag.endswith(b'"')):
            tag = b""
        self.entries[key] = Entry(headers, body, time.monotonic(), age, min(int(lifetime), 300), tag)
        while len(self.entries) > 128 or sum(len(e.body) for e in self.entries.values()) > 16 * MAX_ENTRY:
            self.entries.popitem(last=False)

    def refresh(self, key, entry, response, started):
        fields = dict(response)
        if fields.get(b"etag") != entry.etag or b"set-cookie" in fields:
            self.entries.pop(key, None)
            raise ValueError("Incompatible HTTP revalidation")
        merged = [(k,v) for k,v in entry.headers if k not in fields and k not in (b"date", b"age")]
        merged.extend(response)
        self.revalidated += 1
        self.store(key, merged, entry.body, started)
        return Entry(merged, entry.body, time.monotonic(), 0, 0, entry.etag)
