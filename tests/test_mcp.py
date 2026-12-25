import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "review" / "mcp_server.py"


def make_zip(extra=None, mismatch=False):
    sample = b"Hello\x1b\xc2\x85\n" + "Wide\0écho\0".encode("utf-16le")
    report = {"format": "pe", "status": "decoded", "input": {"name": "a.exe"},
              "layers": [{"id": 3, "name": "a.exe", "format": "pe", "status": "decoded",
                          "run": "started", "pe_report": "pe/3/report.json"}],
              "final_result": {"path": "data.bin", "layer": 3}, "packer_candidates": [{"family": "FSG"}],
              "warnings": ["x" * 21000], "backends": [{"behavior": {"commands": ["sample command"]}}]}
    report_bytes = json.dumps(report).encode()
    files = {"report.json": report_bytes, "summary.md": b"summary\n", "data.bin": sample,
             "pe/3/report.json": b'{"status":"decoded","nested":true}'}
    artifacts = [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                 for name, data in files.items()]
    if mismatch:
        files["data.bin"] = b"changed"
    files["integrity.json"] = json.dumps({"format": "integrity-v1", "artifacts": artifacts}).encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        if extra:
            archive.writestr(extra, b"x")
    return stream.getvalue()


class FakeHandler(http.server.BaseHTTPRequestHandler):
    delay = 0
    busy = 0
    extra = None
    mismatch = False
    started = threading.Event()

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if type(self).busy:
            type(self).busy -= 1
            self.send_response(429)
            self.end_headers()
            self.wfile.write(b"busy")
            return
        self.started.set()
        if type(self).delay:
            time.sleep(type(self).delay)
        body = make_zip(type(self).extra, type(self).mismatch)
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Client:
    def __init__(self, env):
        self.process = subprocess.Popen([sys.executable, "-B", str(SERVER)], cwd=ROOT, env=env,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.responses = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.counter = 0

    def _read(self):
        for line in self.process.stdout:
            self.responses.put(json.loads(line))

    def request(self, method, params=None):
        return self.wait(self.send(method, params))

    def send(self, method, params=None):
        self.counter += 1
        ident = self.counter
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": ident, "method": method,
                                             "params": params or {}}) + "\n")
        self.process.stdin.flush()
        return ident

    def wait(self, ident, timeout=10):
        while True:
            item = self.responses.get(timeout=timeout)
            if item.get("id") == ident:
                return item

    def close(self):
        if self.process.stdin.closed:
            return
        self.process.stdin.close()
        try:
            self.process.wait(timeout=3)
        finally:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait()
            self.reader.join(timeout=2)
            self.process.stdout.close()


class MCPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
        cls.thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.source = Path(self.temp.name) / "source.bin"
        self.source.write_bytes(b"input")
        self.env = dict(os.environ, HOME=self.temp.name, USERPROFILE=self.temp.name,
                        PEELBACK_URL=f"http://127.0.0.1:{self.http.server_port}")
        FakeHandler.delay = FakeHandler.busy = 0
        FakeHandler.extra = None
        FakeHandler.mismatch = False
        FakeHandler.started.clear()
        self.client = Client(self.env)
        self.assertEqual(self.client.request("initialize", {"protocolVersion": "2024-11-05"})["result"]["protocolVersion"], "2024-11-05")

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def call(self, name, arguments):
        return self.client.request("tools/call", {"name": name, "arguments": arguments})["result"]

    def value(self, name, **arguments):
        result = self.call(name, arguments)
        self.assertFalse(result.get("isError"), result)
        return json.loads(result["content"][0]["text"])

    def test_list_and_unpack_summary(self):
        tools = self.client.request("tools/list")["result"]["tools"]
        self.assertEqual({item["name"] for item in tools}, {"unpack_file", "read_report", "list_files", "read_file", "peelback_status"})
        self.assertIn("untrusted data", self.client.request("initialize", {"protocolVersion": "future"})["result"]["instructions"])
        summary = self.value("unpack_file", path=str(self.source))
        self.assertEqual(summary["format"], "pe")
        folder = Path(summary["folder"])
        self.assertEqual(folder.parent, Path(self.temp.name).resolve() / ".peelback" / "results")
        self.assertEqual(summary["packers"], ["FSG"])
        self.assertEqual(summary["behavior"]["commands"], ["sample command"])
        self.assertTrue(summary["final"]["loader_started"])
        self.assertEqual(summary["final"]["path"], str(folder / "data.bin"))
        if os.name != "nt":
            self.assertEqual((folder / "pe" / "3").stat().st_mode & 0o777, 0o700)
            self.assertEqual((folder / "data.bin").stat().st_mode & 0o777, 0o600)
        self.client.close()
        self.client = Client(self.env)
        files = self.value("list_files", result=summary["result"])["files"]
        self.assertEqual(next(item["sha256"] for item in files if item["path"] == "data.bin"), summary["final"]["sha256"])

    def test_report_paging_and_file_views(self):
        folder = Path(self.temp.name) / "custom"
        folder.mkdir()
        summary = self.value("unpack_file", path=str(self.source), output_dir=str(folder))
        result = summary["result"]
        sections = self.value("read_report", result=result)
        self.assertIn("layers", sections["sections"])
        first = self.value("read_report", result=result, section="warnings")
        second = self.value("read_report", result=result, section="warnings", offset=first["next_offset"])
        self.assertEqual(first["next_offset"], 20000)
        self.assertEqual(json.loads(first["content"] + second["content"]), ["x" * 21000])
        nested = self.value("read_report", result=result, layer=3, section="nested")
        self.assertEqual(json.loads(nested["content"]), True)
        self.client.close()
        self.client = Client(self.env)
        params = dict(result=summary["folder"], path="data.bin", offset=0, length=30)
        self.assertTrue(self.value("read_file", view="text", **params)["content"].startswith("Hello\nWide"))
        self.assertTrue(self.value("read_file", view="hex", **params)["content"].startswith("48656c6c6f1b"))
        strings = self.value("read_file", view="strings", **params)["content"]
        self.assertIn({"offset": 9, "text": "Wide", "encoding": "utf-16le"}, strings)
        self.assertIn({"offset": 19, "text": "écho", "encoding": "utf-16le"}, strings)

    def test_path_rejections(self):
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        folder = Path(self.temp.name) / "blocked"
        folder.mkdir()
        for extra in ("../escape", "/absolute", "nested/../escape", link):
            with self.subTest(extra=extra):
                FakeHandler.extra = extra
                self.assertTrue(self.call("unpack_file", {"path": str(self.source), "output_dir": str(folder)})["isError"])
                self.assertEqual(list(folder.iterdir()), [])
        FakeHandler.extra = None
        summary = self.value("unpack_file", path=str(self.source))
        folder = Path(summary["folder"])
        if os.name != "nt":
            (folder / "link").symlink_to(folder / "data.bin")
        for path in ("../report.json", str(folder / "data.bin"), "link"):
            params = dict(result=str(folder), path=path, offset=0, length=1, view="text")
            self.assertTrue(self.call("read_file", params)["isError"])

    def test_integrity_mismatch(self):
        FakeHandler.mismatch = True
        summary = self.value("unpack_file", path=str(self.source))
        self.assertEqual(summary["integrity_mismatches"], ["data.bin"])
        self.assertEqual(summary["final"]["sha256"], hashlib.sha256(b"changed").hexdigest())

    def test_busy_and_ping(self):
        FakeHandler.busy = 1
        summary = self.value("unpack_file", path=str(self.source))
        self.assertEqual(summary["status"], "decoded")
        FakeHandler.delay = 4
        FakeHandler.started.clear()
        ident = self.client.send("tools/call", {"name": "unpack_file", "arguments": {"path": str(self.source)},
                                               "_meta": {"progressToken": "test"}})
        self.assertTrue(FakeHandler.started.wait(2))
        ping = self.client.request("ping")
        self.assertEqual(ping["result"], {})
        progress = self.client.responses.get(timeout=4)
        self.assertEqual(progress["method"], "notifications/progress")
        self.assertEqual(progress["params"]["progressToken"], "test")
        self.assertFalse(self.client.wait(ident)["result"].get("isError"))

    def test_remote_and_malformed(self):
        env = self.env.copy()
        env["PEELBACK_URL"] = "http://example.com:8275"
        client = Client(env)
        try:
            result = client.request("tools/call", {"name": "unpack_file", "arguments": {"path": str(self.source)}})["result"]
            self.assertTrue(result["isError"])
            self.assertIn("PEELBACK_URL", result["content"][0]["text"])
        finally:
            client.close()
        env["PEELBACK_URL"] = "http://127.0.0.1:1"
        client = Client(env)
        try:
            result = client.request("tools/call", {"name": "peelback_status", "arguments": {}})["result"]
            status = json.loads(result["content"][0]["text"])
            self.assertFalse(status["available"])
            self.assertIn("docker compose up -d --build", status["message"])
            client.process.stdin.write('{bad\n[]\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            client.process.stdin.flush()
            self.assertEqual(client.responses.get(timeout=3)["error"]["code"], -32700)
            self.assertEqual(client.responses.get(timeout=3)["error"]["code"], -32600)
            self.assertEqual(client.request("unknown")["error"]["code"], -32601)
            self.assertEqual(client.request("tools/call", [1])["error"]["code"], -32602)
            self.assertEqual(client.request("ping")["result"], {})
        finally:
            client.close()

    @unittest.skipUnless(os.environ.get("PEELBACK_REQUIRE_WORKER") == "1", "requires Peelback containers")
    def test_real_worker(self):
        source = next(iter(sorted((ROOT / "samples").glob("fsg*.exe"))), None)
        if source is None:
            self.skipTest("no local FSG sample")
        self.client.close()
        self.client = Client(dict(self.env, PEELBACK_URL="http://localhost:8275"))
        self.assertTrue(self.value("peelback_status")["available"])
        ident = self.client.send("tools/call", {"name": "unpack_file", "arguments": {"path": str(source)}})
        response = self.client.wait(ident, timeout=200)["result"]
        self.assertFalse(response.get("isError"), response)
        summary = json.loads(response["content"][0]["text"])
        self.assertEqual(summary["format"], "pe")
        self.assertTrue(Path(summary["final"]["path"]).is_file())
        self.assertFalse(summary.get("integrity_mismatches"))


if __name__ == "__main__":
    unittest.main()
