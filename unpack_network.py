"""Record network API attempts made inside the offline emulator."""

import base64
from hashlib import sha256
import ipaddress
import json
import re
import struct


# Argument counts also define x86 stdcall stack cleanup.
NARGS = {
    "WinHttpOpen": 5, "WinHttpConnect": 4, "WinHttpOpenRequest": 7,
    "WinHttpAddRequestHeaders": 4, "WinHttpSendRequest": 7, "WinHttpWriteData": 4,
    "WinHttpReceiveResponse": 2, "WinHttpReadData": 4, "WinHttpCloseHandle": 1,
    "socket": 3, "WSASocketA": 6, "WSASocketW": 6, "connect": 3, "WSAConnect": 7,
    "send": 4, "sendto": 6, "WSASend": 7, "WSASendTo": 9, "closesocket": 1,
    "recv": 4, "recvfrom": 6, "WSAStartup": 2, "WSACleanup": 0, "WSAGetLastError": 0,
    "WSAConnectByNameA": 9, "WSAConnectByNameW": 9,
}
for suffix in ("A", "W"):
    for name, count in (("InternetOpen", 5), ("InternetConnect", 8), ("HttpOpenRequest", 8),
                        ("HttpAddRequestHeaders", 4), ("HttpSendRequest", 5),
                        ("HttpSendRequestEx", 5), ("HttpEndRequest", 4),
                        ("InternetOpenUrl", 6), ("URLDownloadToFile", 5)):
        NARGS[name + suffix] = count
    for name, count in (("URLDownloadToCacheFile", 6), ("URLOpenBlockingStream", 5), ("URLOpenStream", 4)):
        NARGS[name + suffix] = count
NARGS.update(InternetWriteFile=4, InternetReadFile=4, InternetCloseHandle=1)

DLL_EXPORTS = {
    "winhttp.dll": [name for name in NARGS if name.startswith("WinHttp")],
    "wininet.dll": [name for name in NARGS if name.startswith(("Internet", "Http"))],
    "urlmon.dll": [name for name in NARGS if name.startswith("URL")],
    "ws2_32.dll": [name for name in NARGS if name.startswith(("WSA", "socket", "connect", "send", "recv", "closesocket"))],
}
# The old DLL has the same functions under the same names.
DLL_EXPORTS["wsock32.dll"] = [name for name in DLL_EXPORTS["ws2_32.dll"] if not name.startswith(("WSASocket", "WSAConnect",
                                                                                                "WSASend"))]
# A name that is looked up gets an address of the range for benchmarks, which leads back to the name.
FIRST_ADDRESS = int(ipaddress.IPv4Address("198.18.0.1"))
MAX_NAMES = 4096
NUMBER = re.compile(r"0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*")


def parse_inet_addr(text):
    """The address that inet_addr makes of a text, or None. The last of up to four numbers fills what the others leave."""
    parts = re.match(r"\S*", text).group().split(".")
    if len(parts) > 4 or not all(NUMBER.fullmatch(part) for part in parts):
        return None
    *head, last = (int(part, 16 if part[1:2] in ("x", "X") else 8 if part[0] == "0" else 10) for part in parts)
    if any(value > 255 for value in head) or last >= 1 << 8 * (4 - len(head)):
        return None
    return ipaddress.IPv4Address(sum(value << 24 - 8 * index for index, value in enumerate(head)) + last)


# The functions of NARGS that contact a server. The others prepare that, or read what came back.
CONTACT = re.compile(r"(?:Win)?HttpSendRequest|InternetOpenUrl|URL|connect|WSAConnect|send|WSASend")


def reaches_out(event):
    """Whether an event is an attempt to reach its place, and not only the preparation of one."""
    name = event["api"].rpartition("!")[2]
    return event.get("service") == "ftp" or name not in NARGS or CONTACT.match(name) is not None


def news(event):
    """What the report can take from an event: a place, whether the program tried to reach it, and where a download goes."""
    place = event.get("url") or event.get("host")
    return place and (place, reaches_out(event), event.get("file"))


class NetworkCapture:
    MAX_EVENTS = 2048
    MAX_BODY = 1024 * 1024
    MAX_TOTAL = 16 * 1024 * 1024

    def __init__(self, mu, bits):
        self.mu = mu
        self.bits = bits
        self.handles = {}
        self.next_handle = 0x60000000
        self.events = []
        self.captured_bytes = 0
        self.dropped_events = 0
        self.addresses = {}  # Of the names that were looked up.
        self.hosts = {}  # And back.

    def text(self, address, wide=False, length=0xFFFFFFFF):
        unit = 2 if wide else 1
        count = min(length & 0xFFFFFFFF, 8192)
        result = bytearray()
        for i in range(count):
            try:
                chunk = bytes(self.mu.mem_read(address + i * unit, unit))
            except Exception:
                break
            if chunk == b"\0" * unit:
                break
            result.extend(chunk)
        return result.decode("utf-16le" if wide else "latin1", "replace")

    def body(self, pointer, length):
        length &= 0xFFFFFFFF
        size = min(length, self.MAX_BODY, self.MAX_TOTAL - self.captured_bytes)
        raw = b""
        error = None
        try:
            if size:
                raw = bytes(self.mu.mem_read(pointer, size))
        except Exception:
            error = "unreadable guest buffer"
        self.captured_bytes += len(raw)
        return {"requested_bytes": length, "captured_bytes": len(raw),
                "truncated": len(raw) != length, "error": error,
                "base64": base64.b64encode(raw).decode("ascii"),
                "text_utf8": raw.decode("utf-8", "replace"), "sha256": sha256(raw).hexdigest()}

    def new_handle(self, state):
        if len(self.handles) >= self.MAX_EVENTS:
            return 0
        self.next_handle += 1
        self.handles[self.next_handle] = state
        return self.next_handle

    def record(self, api, **fields):
        """An event of a function that is modeled elsewhere."""
        if len(self.events) >= self.MAX_EVENTS:
            self.dropped_events += 1
            return
        self.events.append({"sequence": len(self.events) + 1, "api": api, "mode": "offline-simulated", **fields})

    def lookup(self, api, name, local, **fields):
        """The address for a host name, or None. local is the name of this computer, whose lookup is nothing to report."""
        address = parse_inet_addr(name)
        if address is None:
            try:
                address = ipaddress.IPv6Address(name)
            except ValueError:
                pass
        if address is not None:
            return address  # A literal address needs no name server.
        key = name.casefold().rstrip(".")
        if key in ("", "localhost", local.casefold()):
            return ipaddress.IPv4Address("127.0.0.1")
        self.record(api, host=name, **fields)
        if key not in self.addresses:
            if len(self.addresses) >= MAX_NAMES:
                return None
            address = ipaddress.IPv4Address(FIRST_ADDRESS + len(self.addresses))
            self.addresses[key], self.hosts[str(address)] = address, name
        return self.addresses[key]

    def host_name(self, host):
        """The name behind an address that stands for one."""
        return self.hosts.get(host, host)

    def endpoint(self, pointer, length):
        try:
            raw = bytes(self.mu.mem_read(pointer, min(length, 28)))
            family = int.from_bytes(raw[:2], "little")
            port = int.from_bytes(raw[2:4], "big")
            if family == 2 and len(raw) >= 8:
                return {"host": self.host_name(str(ipaddress.IPv4Address(raw[4:8]))), "port": port}
            if family == 23 and len(raw) >= 28:
                address = ipaddress.IPv6Address(raw[8:24])
                return {"host": self.hosts.get(str(address.ipv4_mapped), str(address)), "port": port}
        except Exception:
            pass
        return {"host": None, "port": None, "error": "unreadable or unsupported sockaddr"}

    def handle(self, dll, fn, args, caller):
        allowed = DLL_EXPORTS.get(dll.lower(), ())
        if fn not in allowed:
            return None
        if len(self.events) >= self.MAX_EVENTS:
            self.dropped_events += 1
            return 0
        a = list(args) + [0] * 9
        wide = fn.endswith("W") or fn.startswith("WinHttp")
        state = dict(self.handles.get(a[0], {}))
        event = {"sequence": len(self.events) + 1, "api": f"{dll}!{fn}",
                 "caller_va": caller, "handle": a[0], "mode": "offline-simulated"}
        result = 1
        if fn in ("InternetOpenA", "InternetOpenW", "WinHttpOpen"):
            state = {"user_agent": self.text(a[0], wide)}
            result = self.new_handle(state)
        elif fn in ("InternetConnectA", "InternetConnectW", "WinHttpConnect"):
            state.update(host=self.host_name(self.text(a[1], wide)), port=a[2] & 0xFFFF)
            if fn.startswith("InternetConnect") and a[5] == 1:
                event["service"] = "ftp"  # Unlike HTTP, this logs in to the server right away.
            result = self.new_handle(state)
        elif fn in ("HttpOpenRequestA", "HttpOpenRequestW", "WinHttpOpenRequest"):
            secure = bool(a[6] & 0x800000)
            host = state.get("host", "")
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = state.get("port") or (443 if secure else 80)
            authority = host if port == (443 if secure else 80) else f"{host}:{port}"
            target = self.text(a[2], wide)
            target = target if target.startswith("/") else "/" + target
            state.update(method=self.text(a[1], wide) or "GET",
                         url=f"{'https' if secure else 'http'}://{authority}{target}")
            result = self.new_handle(state)
        elif fn.startswith(("InternetOpenUrl", "URL")):
            state.update(url=self.text(a[1], wide), method="GET")
            if fn.startswith("InternetOpenUrl"):
                state["headers"] = self.text(a[2], wide, a[3]) if a[2] else ""
                result = self.new_handle(state)
            else:
                # Nothing was fetched, so the program gets no file, no name of one and no stream.
                result = 0x80004005
                if fn.startswith("URLDownloadToFile"):
                    state["file"] = self.text(a[2], wide) if a[2] else ""
                elif fn.startswith("URLDownloadToCacheFile") and a[2] and a[3] & 0xFFFFFFFF:
                    self.mu.mem_write(a[2], bytes(2 if wide else 1))
                elif fn.startswith("URLOpenBlockingStream") and a[2]:
                    self.mu.mem_write(a[2], bytes(self.bits // 8))
        elif fn.startswith(("HttpAddRequestHeaders", "WinHttpAddRequestHeaders")):
            headers = self.text(a[1], wide, a[2]) if a[1] else ""
            state["headers"] = (state.get("headers", "") + "\r\n" + headers).strip()
            if a[0] in self.handles:
                self.handles[a[0]] = state
        elif fn.startswith("HttpSendRequestEx"):
            # INTERNET_BUFFERS has pointer-aligned fields on x64.
            try:
                # Size, next, header, header length, headers total, buffer, buffer length.
                layout = "<I4xQQI4xQI" if self.bits == 64 else "<IIIIIII"
                raw = bytes(self.mu.mem_read(a[1], struct.calcsize(layout)))
                fields = struct.unpack(layout, raw)
                headers, headers_length = fields[2], fields[3]
                payload, payload_length = fields[-2], fields[-1]
                event["headers"] = (state.get("headers", "") + "\r\n" +
                                    (self.text(headers, wide, headers_length) if headers else "")).strip()
                event["payload"] = self.body(payload, payload_length)
            except Exception:
                event["buffer_error"] = "unreadable INTERNET_BUFFERS structure"
        elif fn.startswith(("HttpSendRequest", "WinHttpSendRequest")):
            headers = self.text(a[1], wide, a[2]) if a[1] else ""
            event["headers"] = (state.get("headers", "") + "\r\n" + headers).strip()
            event["payload"] = self.body(a[3], a[4])
        elif fn in ("InternetWriteFile", "WinHttpWriteData", "send", "sendto"):
            if fn == "sendto" and a[4]:  # A connected socket needs no address.
                state.update(self.endpoint(a[4], a[5]))
            event["payload"] = self.body(a[1], a[2])
            if fn in ("send", "sendto"):
                result = a[2] & 0xFFFFFFFF
            elif a[3]:
                self.mu.mem_write(a[3], struct.pack("<I", a[2] & 0xFFFFFFFF))
        elif fn in ("WSASend", "WSASendTo"):
            if fn == "WSASendTo" and a[5]:
                state.update(self.endpoint(a[5], a[6]))
            buffers = []
            total = 0
            for index in range(min(a[2], 64)):
                try:
                    descriptor = bytes(self.mu.mem_read(a[1] + index * (16 if self.bits == 64 else 8), 16 if self.bits == 64 else 8))
                    length = struct.unpack_from("<I", descriptor)[0]
                    pointer = struct.unpack_from("<Q" if self.bits == 64 else "<I", descriptor, 8 if self.bits == 64 else 4)[0]
                except Exception:
                    event["buffer_error"] = "unreadable WSABUF descriptor"
                    break
                buffers.append(self.body(pointer, length))
                total += length
            event.update(payloads=buffers, buffers_truncated=a[2] > len(buffers))
            if a[3]:
                self.mu.mem_write(a[3], struct.pack("<I", total & 0xFFFFFFFF))
            result = 0
        elif fn in ("socket", "WSASocketA", "WSASocketW"):
            state = {"family": a[0], "socket_type": a[1], "protocol": a[2]}
            result = self.new_handle(state)
        elif fn.startswith("WSAConnectByName"):
            service = self.text(a[2], wide)
            state.update(host=self.host_name(self.text(a[1], wide)), port=int(service) if service.isdecimal() else service)
            if a[0] in self.handles:
                self.handles[a[0]] = state
        elif fn in ("connect", "WSAConnect"):
            state.update(self.endpoint(a[1], a[2]))
            if a[0] in self.handles:
                self.handles[a[0]] = state
            result = 0
        elif fn in ("InternetReadFile", "WinHttpReadData"):
            if a[3]:
                self.mu.mem_write(a[3], b"\0" * 4)
        elif fn in ("recv", "recvfrom", "WSAStartup", "WSACleanup", "WSAGetLastError"):
            result = 0
            if fn == "WSAStartup" and a[1]:  # Programs give up unless they get the version they asked for.
                self.mu.mem_write(a[1], struct.pack("<HH", a[0] & 0xFFFF, 0x202))
        elif fn in ("InternetCloseHandle", "WinHttpCloseHandle", "closesocket"):
            self.handles.pop(a[0], None)
            result = 0 if fn == "closesocket" else 1
        event = {**state, **event, "simulated_return": result}
        self.events.append(event)
        return result

    def write(self, destination):
        destination.mkdir(parents=True, exist_ok=True)
        return _write(destination, self.events, self.dropped_events, self.captured_bytes)


def write_merged(destination, reports):
    """One record of what several runs attempted, in their order and within the limits of a single run.

    Events that say something new come first, so that many of one run do not hide the only one of another.
    """
    events, dropped, captured, runs = [], 0, 0, 0
    for report in reports:
        first, runs = runs, runs + max((event.get("run", 1) for event in report["events"]), default=1)
        dropped += report["dropped_events"]
        events += [{**event, "run": first + event.get("run", 1)} for event in report["events"]]
    known, new, more, kept = {None}, [], [], []
    for index, event in enumerate(events):
        (more if news(event) in known else new).append(index)
        known.add(news(event))
    for index in new + more:
        event = events[index]
        size = sum(body["captured_bytes"] for body in (event.get("payload"), *event.get("payloads", ())) if body)
        if len(kept) >= NetworkCapture.MAX_EVENTS or captured + size > NetworkCapture.MAX_TOTAL:
            dropped += 1
            continue
        captured += size
        kept.append(index)
    return _write(destination, [{**events[index], "sequence": number} for number, index in enumerate(sorted(kept), 1)], dropped, captured)


def _write(destination, events, dropped, captured):
    report = {"mode": "offline-simulated", "scope": "WinHTTP, WinINet, URLMon, and Winsock APIs reached during Unicorn emulation",
              "event_count": len(events), "dropped_events": dropped, "captured_payload_bytes": captured, "events": events}
    blob = (json.dumps(report, indent=2) + "\n").encode("utf-8")
    (destination / "network.json").write_bytes(blob)
    return {"name": "network.json", "size": len(blob), "sha256": sha256(blob).hexdigest()}
