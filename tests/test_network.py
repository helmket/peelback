import os
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from unpack_network import NetworkCapture, reaches_out
# These tests run the internal CLI on the host with synthetic fixtures only.
os.environ["PEELBACK_UNSAFE_HOST_CLI"] = "1"


class Memory:
    def __init__(self):
        self.data = bytearray(0x10000)

    def mem_read(self, pointer, size):
        if pointer < 0 or pointer + size > len(self.data):
            raise ValueError("unmapped")
        return self.data[pointer:pointer + size]

    def mem_write(self, pointer, data):
        self.data[pointer:pointer + len(data)] = data


class NetworkTest(unittest.TestCase):
    def test_http_headers_and_binary_body(self):
        memory = Memory()
        capture = NetworkCapture(memory, 64)
        for pointer, text in ((0x100, "agent"), (0x200, "example.test"), (0x300, "POST"),
                              (0x400, "/upload"), (0x500, "X-Test: yes\r\n")):
            memory.mem_write(pointer, text.encode("utf-16le") + b"\0\0")
        payload = b'{"test":true}\0\xff'
        memory.mem_write(0x600, payload)
        call = lambda fn, args: capture.handle("winhttp.dll", fn, args, 0x401000)
        session = call("WinHttpOpen", [0x100, 0, 0, 0, 0])
        connection = call("WinHttpConnect", [session, 0x200, 443, 0])
        request = call("WinHttpOpenRequest", [connection, 0x300, 0x400, 0, 0, 0, 0x800000])
        call("WinHttpAddRequestHeaders", [request, 0x500, 0xFFFFFFFF, 0])
        call("WinHttpSendRequest", [request, 0, 0, 0x600, len(payload), len(payload), 0])
        event = capture.events[-1]
        self.assertEqual(event["url"], "https://example.test/upload")
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["headers"], "X-Test: yes")
        self.assertEqual(base64.b64decode(event["payload"]["base64"]), payload)
        self.assertFalse(event["payload"]["truncated"])
        call("WinHttpWriteData", [request, 0x600, len(payload), 0x700])
        self.assertEqual(struct.unpack("<I", memory.mem_read(0x700, 4))[0], len(payload))

    def test_only_ftp_connects_before_a_request_is_sent(self):
        capture = NetworkCapture(Memory(), 32)
        for service in (1, 3):
            capture.handle("wininet.dll", "InternetConnectA", [0, 0, 0, 0, 0, service, 0, 0], 0)
        self.assertEqual([reaches_out(event) for event in capture.events], [True, False])
        request = capture.new_handle({"url": "http://a.test/"})
        for name in ("WinHttpReceiveResponse", "WinHttpReadData", "WinHttpCloseHandle"):
            capture.handle("winhttp.dll", name, [request, 0, 0, 0], 0)
        capture.lookup("ws2_32.dll!gethostbyname", "b.test", "PC")
        self.assertEqual([reaches_out(event) for event in capture.events[2:]], [False, False, False, True])

    def test_socket_scatter_gather_and_limits(self):
        for bits in (32, 64):
            memory = Memory()
            capture = NetworkCapture(memory, bits)
            capture.MAX_BODY = 3
            capture.MAX_TOTAL = 5
            sock = capture.handle("ws2_32.dll", "socket", [2, 1, 6], 0)
            memory.mem_write(0x100, b"\x02\x00\x01\xbb\xc0\x00\x02\x01" + b"\0" * 8)
            capture.handle("ws2_32.dll", "connect", [sock, 0x100, 16], 0)
            memory.mem_write(0x300, b"abcdef")
            descriptor = struct.pack("<I4xQ", 4, 0x300) if bits == 64 else struct.pack("<II", 4, 0x300)
            memory.mem_write(0x200, descriptor * 2)
            capture.handle("ws2_32.dll", "WSASend", [sock, 0x200, 2, 0x400, 0, 0, 0], 0)
            event = capture.events[-1]
            self.assertEqual((event["host"], event["port"]), ("192.0.2.1", 443))
            self.assertEqual([p["captured_bytes"] for p in event["payloads"]], [3, 2])
            self.assertTrue(all(p["truncated"] for p in event["payloads"]))
            capture.MAX_EVENTS = len(capture.events)
            capture.handle("ws2_32.dll", "send", [sock, 0x300, 4, 0], 0)
            self.assertEqual(capture.dropped_events, 1)
            self.assertEqual(capture.body(0x20000, 3)["captured_bytes"], 0)

    def test_request_buffers_and_downloads(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                memory = Memory()
                capture = NetworkCapture(memory, bits)
                memory.mem_write(0x100, b"X: 1")
                memory.mem_write(0x200, b"body")
                layout = "<I4xQQI4xQI4x" if bits == 64 else "<IIIIIIII"
                values = (0, 0x100, 4, 0x200, 4) if bits == 64 else (0, 0x100, 4, 4, 0x200, 4, 4)
                memory.mem_write(0x300, struct.pack(layout, struct.calcsize(layout), *values))
                capture.handle("wininet.dll", "HttpSendRequestExA", [1, 0x300, 0, 0, 0], 0)
                event = capture.events[-1]
                self.assertEqual((event["headers"], base64.b64decode(event["payload"]["base64"])), ("X: 1", b"body"))
                memory.mem_write(0x400, b"http://host.test/a.exe\0")
                memory.mem_write(0x500, b"C:\\a.exe\0")
                self.assertEqual(capture.handle("urlmon.dll", "URLDownloadToFileA", [0, 0x400, 0x500, 0, 0], 0), 0x80004005)
                self.assertEqual((capture.events[-1]["url"], capture.events[-1]["file"]), ("http://host.test/a.exe", "C:\\a.exe"))
                memory.mem_write(0x600, b"left over")
                arguments = [0, 0x400, 0x600, 260, 0, 0]
                self.assertEqual(capture.handle("urlmon.dll", "URLDownloadToCacheFileA", arguments, 0), 0x80004005)
                self.assertEqual(memory.mem_read(0x600, 1), b"\0")

    def test_cli_preserves_requests_when_unpacking_fails(self):
        try:
            import unicorn  # noqa: F401
        except ImportError:
            self.skipTest("unicorn package not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for bits in (32, 64):
                with self.subTest(bits=bits):
                    data = bytearray(0xA00)
                    data[:2] = b"MZ"
                    struct.pack_into("<I", data, 0x3C, 0x80)
                    data[0x80:0x84] = b"PE\0\0"
                    optsize = 0xF0 if bits == 64 else 0xE0
                    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664 if bits == 64 else 0x14C,
                                     2, 0, 0, 0, optsize, 0x22)
                    struct.pack_into("<H", data, 0x98, 0x20B if bits == 64 else 0x10B)
                    struct.pack_into("<II", data, 0xA8, 0x2000, 0x1000)
                    if bits == 64:
                        struct.pack_into("<QII", data, 0xB0, 0x140000000, 0x1000, 0x200)
                        struct.pack_into("<I", data, 0x104, 16)
                        struct.pack_into("<II", data, 0x110, 0x2400, 40)
                        code = bytes.fromhex("4883ec3831c931d24531c049b90026004001000000c74424200500000048b86024004001000000ff104883c438c3")
                        thunk = "<QQ"
                    else:
                        struct.pack_into("<III", data, 0xB4, 0x400000, 0x1000, 0x200)
                        struct.pack_into("<I", data, 0xF4, 16)
                        struct.pack_into("<II", data, 0x100, 0x2400, 40)
                        code = bytes.fromhex("6a0568002640006a006a006a00ff1560244000c3")
                        thunk = "<II"
                    struct.pack_into("<II", data, 0xD0, 0x3000, 0x200)
                    struct.pack_into("<H", data, 0xDC, 3)
                    table = 0x98 + optsize
                    struct.pack_into("<8sIIIIIIHHI", data, table, b".text", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
                    struct.pack_into("<8sIIIIIIHHI", data, table + 40, b".stub", 0x800, 0x2000, 0x800, 0x200, 0, 0, 0, 0, 0x60000020)
                    data[0x200:0x200 + len(code)] = code
                    struct.pack_into("<IIIII", data, 0x600, 0x2460, 0, 0, 0x24A0, 0x2460)
                    struct.pack_into(thunk, data, 0x660, 0x24C0, 0)
                    data[0x6A0:0x6AC] = b"wininet.dll\0"
                    data[0x6C0:0x6D3] = b"\0\0HttpSendRequestA\0"
                    data[0x800:0x805] = b"\x00test"
                    source = directory / f"input{bits}.exe"
                    source.write_bytes(data)
                    output = directory / f"output{bits}"
                    result = subprocess.run([sys.executable, "-B", str(root / "unpack.py"), str(source),
                                             "--backend", "unicorn", "--backend-timeout", "2", "-o", str(output)],
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    report = json.loads((output / "report.json").read_text())
                    network = json.loads((output / report["network"]["path"]).read_text())
                    event = network["events"][0]
                    self.assertEqual(event["api"], "wininet.dll!HttpSendRequestA")
                    self.assertEqual(base64.b64decode(event["payload"]["base64"]), b"\x00test")
