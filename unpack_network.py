"""Record network API attempts made inside the offline emulator."""

import base64
from hashlib import sha256
import ipaddress
import json
import struct


# Argument counts also define x86 stdcall stack cleanup.
NARGS = {
    "WinHttpOpen": 5, "WinHttpConnect": 4, "WinHttpOpenRequest": 7,
    "WinHttpAddRequestHeaders": 4, "WinHttpSendRequest": 7, "WinHttpWriteData": 4,
    "WinHttpReceiveResponse": 2, "WinHttpReadData": 4, "WinHttpCloseHandle": 1,
    "socket": 3, "WSASocketA": 6, "WSASocketW": 6, "connect": 3, "WSAConnect": 7,
    "send": 4, "sendto": 6, "WSASend": 7, "WSASendTo": 9, "closesocket": 1,
    "recv": 4, "recvfrom": 6, "WSAStartup": 2, "WSACleanup": 0, "WSAGetLastError": 0,
}
for suffix in ("A", "W"):
    for name, count in (("InternetOpen", 5), ("InternetConnect", 8), ("HttpOpenRequest", 8),
                        ("HttpAddRequestHeaders", 4), ("HttpSendRequest", 5),
                        ("HttpSendRequestEx", 5), ("HttpEndRequest", 4),
                        ("InternetOpenUrl", 6), ("URLDownloadToFile", 5)):
        NARGS[name + suffix] = count
NARGS.update(InternetWriteFile=4, InternetReadFile=4, InternetCloseHandle=1)

DLL_EXPORTS = {
    "winhttp.dll": [name for name in NARGS if name.startswith("WinHttp")],
    "wininet.dll": [name for name in NARGS if name.startswith(("Internet", "Http"))],
    "urlmon.dll": ["URLDownloadToFileA", "URLDownloadToFileW"],
    "ws2_32.dll": [name for name in NARGS if name.startswith(("WSA", "socket", "connect", "send", "recv", "closesocket"))],
}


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

    def endpoint(self, pointer, length):
        try:
            raw = bytes(self.mu.mem_read(pointer, min(length, 28)))
            family = int.from_bytes(raw[:2], "little")
            port = int.from_bytes(raw[2:4], "big")
            if family == 2 and len(raw) >= 8:
                return {"host": str(ipaddress.IPv4Address(raw[4:8])), "port": port}
            if family == 23 and len(raw) >= 28:
                return {"host": str(ipaddress.IPv6Address(raw[8:24])), "port": port}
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
            state.update(host=self.text(a[1], wide), port=a[2] & 0xFFFF)
            result = self.new_handle(state)
        elif fn in ("HttpOpenRequestA", "HttpOpenRequestW", "WinHttpOpenRequest"):
            secure = bool(a[6] & 0x800000)
            host = state.get("host", "")
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = state.get("port") or (443 if secure else 80)
            authority = host if port == (443 if secure else 80) else f"{host}:{port}"
            target = self.text(a[2], wide) or "/"
            state.update(method=self.text(a[1], wide) or "GET",
                         url=f"{'https' if secure else 'http'}://{authority}{target}")
            result = self.new_handle(state)
        elif fn.startswith(("InternetOpenUrl", "URLDownloadToFile")):
            state.update(url=self.text(a[1], wide), method="GET")
            if fn.startswith("InternetOpenUrl"):
                state["headers"] = self.text(a[2], wide, a[3]) if a[2] else ""
                result = self.new_handle(state)
            else:
                result = 0x80004005
        elif fn.startswith(("HttpAddRequestHeaders", "WinHttpAddRequestHeaders")):
            headers = self.text(a[1], wide, a[2]) if a[1] else ""
            state["headers"] = (state.get("headers", "") + "\r\n" + headers).strip()
            if a[0] in self.handles:
                self.handles[a[0]] = state
        elif fn.startswith("HttpSendRequestEx"):
            # INTERNET_BUFFERS has pointer-aligned fields on x64.
            try:
                raw = bytes(self.mu.mem_read(a[1], 44 if self.bits == 64 else 32))
                pointer_format = "<Q" if self.bits == 64 else "<I"
                headers = struct.unpack_from(pointer_format, raw, 16 if self.bits == 64 else 12)[0]
                headers_length = struct.unpack_from("<I", raw, 24 if self.bits == 64 else 16)[0]
                payload = struct.unpack_from(pointer_format, raw, 32 if self.bits == 64 else 24)[0]
                payload_length = struct.unpack_from("<I", raw, 40 if self.bits == 64 else 28)[0]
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
            if fn == "sendto":
                state.update(self.endpoint(a[4], a[5]))
            event["payload"] = self.body(a[1], a[2])
            if fn in ("send", "sendto"):
                result = a[2] & 0xFFFFFFFF
            elif a[3]:
                self.mu.mem_write(a[3], struct.pack("<I", a[2] & 0xFFFFFFFF))
        elif fn in ("WSASend", "WSASendTo"):
            if fn == "WSASendTo":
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
        elif fn in ("InternetCloseHandle", "WinHttpCloseHandle", "closesocket"):
            self.handles.pop(a[0], None)
            result = 0 if fn == "closesocket" else 1
        event = {**state, **event, "simulated_return": result}
        self.events.append(event)
        return result

    def write(self, destination):
        destination.mkdir(parents=True, exist_ok=True)
        report = {"mode": "offline-simulated", "scope": "WinHTTP, WinINet, URLMon, and Winsock APIs reached during Unicorn emulation",
                  "event_count": len(self.events), "dropped_events": self.dropped_events,
                  "captured_payload_bytes": self.captured_bytes, "events": self.events}
        blob = (json.dumps(report, indent=2) + "\n").encode("utf-8")
        (destination / "network.json").write_bytes(blob)
        return {"name": "network.json", "size": len(blob), "sha256": sha256(blob).hexdigest()}
