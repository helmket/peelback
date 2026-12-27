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
from unittest.mock import patch
import zipfile

from review.mcp_server import _strings, endpoint


ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "review" / "mcp_server.py"


def make_zip(extra=None, mismatch=None, final_path="data.bin", locked=None, actions=()):
    sample = b"Hello\x1b\xc2\x85\n" + "Wide\0écho\0".encode("utf-16le")
    report = {"format": "pe", "status": "decoded", "input": {"name": "a.exe", "sha256": hashlib.sha256(b"input").hexdigest()},
              "layers": [{"id": 3, "name": "a.exe", "format": "pe", "status": "decoded",
                          "run": "started", "path": "data.bin", "pe_report": "pe/3/report.json",
                          "reason": "Skipped ZIP member over output limit: bad password, header is encrypted.iso",
                          **({"locked": locked} if locked else {})}],
              "final_result": {"path": final_path, "layer": 3, "status": "partial", "not_emulated": True},
              "still_packed": True, "packer_candidates": [{"family": "FSG"}],
              "final_result_note": "A better program was not kept.",
              "warnings": ["x" * 19994 + "🙂" + "é" * 1000 + "\udce9"],
              "actions": [{"what": "Started a program", "detail": "sample command"}, {"what": "Printed text", "detail": "Hi\x1b"}, *actions]}
    report_bytes = json.dumps(report).encode()
    files = {"report.json": report_bytes, "summary.md": b"summary\n", "data.bin": sample, "rebuilt.exe": b"MZrebuilt",
             "utf8.txt": "aé🙂中Z".encode(), "le.txt": b"\xff\xfe" + "aé🙂中Z".encode("utf-16le"),
             "be.txt": b"\xfe\xff" + "aé🙂中Z".encode("utf-16be"),
             "pe/3/report.json": json.dumps({
                 "status": "decoded", "nested": True, "actions": [
                     {"what": "Started a program", "detail": detail} for detail in ("sample command", "b.exe")], "about": {"text": ["This is a 32-bit Windows desktop program."]},
                 "capabilities": [{"area": "Registry", "abilities": [{"can": "read the registry", "functions": ["RegOpenKeyA"]}]},
                                  {"area": "Program basics", "abilities": []}]}).encode()}
    artifacts = [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                 for name, data in files.items()]
    if mismatch:
        files[mismatch] += b" "
    files["integrity.json"] = json.dumps({"format": "integrity-v1", "artifacts": artifacts}).encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        if extra:
            archive.writestr(extra, b"x")
    return stream.getvalue()


def make_script_zip(kind, data, score):
    """The result for a script, alone (kind "script") or inside an archive (kind "zip")."""
    nested = kind == "zip"
    name = "t.zip" if nested else "a.py"
    top = "scripts/0001/" if nested else ""
    code = b"print('clear')\n"
    about = {"kind": "Python program", "text": ["This is a Python program.", "Stopped\x1b early."]}
    script = {"format": "python", "input": {"name": "a.py"}, "about": about, "actions": [{"what": "May delete", "detail": "x"}],
              "code_result": {"path": "readable.py", "size": len(code), "sha256": hashlib.sha256(code).hexdigest()}}
    outer = 1 if nested else 0
    layers = [{"id": 0, "parent": None, "name": name, "format": "zip" if nested else "python"}]
    if nested:
        layers.append({"id": 1, "parent": 0, "name": "a.py", "format": "python", "path": "layers/0001-a.py",
                       "pe_report": "scripts/0001/report.json"})
    layers.append({"id": outer + 1, "parent": outer, "name": "code.py", "format": "python", "path": "layers/code.py",
                   "origin": "code that the program\x1b makes"})
    report = {**({"format": "zip"} if nested else script), "input": {"name": name, "sha256": hashlib.sha256(data).hexdigest()},
              "status": "decoded", "layers": layers, **({"score": score} if score is not None else {})}
    files = {"report.json": json.dumps(report).encode(), top + "readable.py": code, "layers/code.py": b"pass\n"}
    if nested:
        files.update({"layers/0001-a.py": b"a\n", "scripts/0001/report.json": json.dumps(script).encode()})
    artifacts = [{"path": path, "size": len(item), "sha256": hashlib.sha256(item).hexdigest()} for path, item in files.items()]
    files["integrity.json"] = json.dumps({"format": "integrity-v1", "artifacts": artifacts}).encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for path, item in files.items():
            archive.writestr(path, item)
    return stream.getvalue()


class FakeHandler(http.server.BaseHTTPRequestHandler):
    delay = 0
    busy = 0
    extra = None
    mismatch = None
    rejection = None
    final_path = "data.bin"
    locked = None
    actions = ()
    script = None
    score = None
    uploads = []
    started = threading.Event()

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).uploads.append((self.headers["X-Peelback-File"], data))
        if type(self).rejection:
            status, body = type(self).rejection
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Retry-After", "9999")
            self.end_headers()
            self.wfile.write(body)
            return
        if type(self).busy:
            type(self).busy -= 1
            self.send_response(429)
            self.end_headers()
            self.wfile.write(b"busy")
            return
        self.started.set()
        if type(self).delay:
            time.sleep(type(self).delay)
        if type(self).script:
            body = make_script_zip(type(self).script, data, type(self).score)
        else:
            body = make_zip(type(self).extra, type(self).mismatch, type(self).final_path, type(self).locked, type(self).actions)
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
        FakeHandler.mismatch = FakeHandler.rejection = None
        FakeHandler.final_path = "data.bin"
        FakeHandler.locked = None
        FakeHandler.actions = ()
        FakeHandler.script = FakeHandler.score = None
        FakeHandler.uploads = []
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
        self.assertEqual({item["name"] for item in tools}, {"unpack_file", "unpack_code", "read_report", "list_files", "read_file", "peelback_status"})
        self.assertIn("untrusted data", self.client.request("initialize", {"protocolVersion": "future"})["result"]["instructions"])
        summary = self.value("unpack_file", path=str(self.source))
        self.assertEqual(summary["format"], "pe")
        folder = Path(summary["folder"])
        self.assertEqual(folder.parent, Path(self.temp.name).resolve() / ".peelback" / "results")
        self.assertEqual(summary["packers"], ["FSG"])
        self.assertEqual(summary["behavior"], {"Started a program": ["sample command", "b.exe"], "Printed text": ["Hi"]})
        self.assertEqual(summary["about_file"], "a.exe")
        self.assertEqual((summary["about"], summary["can"]), (["This is a 32-bit Windows desktop program."], ["read the registry"]))
        self.assertEqual(summary["final_result_note"], "A better program was not kept.")
        self.assertTrue(summary["final"]["loader_started"])
        self.assertTrue(summary["still_packed"])
        self.assertEqual((summary["final"]["status"], summary["final"]["not_emulated"]), ("partial", True))
        self.assertEqual(summary["final"]["path"], str(folder / "data.bin"))
        if os.name != "nt":
            self.assertEqual((folder / "pe" / "3").stat().st_mode & 0o777, 0o700)
            self.assertEqual((folder / "data.bin").stat().st_mode & 0o777, 0o600)
        self.client.close()
        self.client = Client(self.env)
        files = self.value("list_files", result=summary["result"])["files"]
        self.assertEqual(next(item["sha256"] for item in files if item["path"] == "data.bin"), summary["final"]["sha256"])

    def test_pasted_code_is_uploaded_like_a_file(self):
        FakeHandler.script = "script"
        for arguments, name in (({}, "pasted.txt"), ({"language": "auto"}, "pasted.txt"), ({"language": "python"}, "pasted.py"),
                                ({"language": "javascript"}, "pasted.js"), ({"language": "batch"}, "pasted.bat"),
                                ({"language": "powershell"}, "pasted.ps1"), ({"language": "vbscript"}, "pasted.vbs"),
                                ({"language": "shell"}, "pasted.sh")):
            summary = self.value("unpack_code", code="print('é')\n", **arguments)
            self.assertEqual(FakeHandler.uploads[-1], (name, "print('é')\n".encode()))
            self.assertEqual(summary["format"], "python")
        folder = Path(self.temp.name) / "pasted"
        self.assertEqual(self.value("unpack_code", code="x", output_dir=str(folder))["folder"], str(folder.resolve()))
        sent = len(FakeHandler.uploads)
        for arguments, message in (({}, "required arguments: code"), ({"code": ""}, "code has to be text that is not empty"),
                                   ({"code": " \n"}, "not empty"), ({"code": 3}, "code has to be text"),
                                   ({"code": "x", "language": "ruby"}, "one of auto, python, javascript, batch, powershell, vbscript, shell"),
                                   ({"code": "x", "language": 1}, "language has to be one of"),
                                   ({"code": "x", "password": "a"}, "argument names"),
                                   ({"code": "é" * (2 * 1024 * 1024) + "x"}, "4 MiB"), ({"code": "\udce9"}, "valid Unicode")):
            result = self.call("unpack_code", arguments)
            self.assertTrue(result["isError"], message)
            self.assertIn(message, result["content"][0]["text"])
        self.assertEqual(len(FakeHandler.uploads), sent)

    def test_scripts_alone_and_in_archives(self):
        for kind, layer, top in (("script", 0, ""), ("zip", 1, "scripts/0001/")):
            with self.subTest(kind=kind):
                FakeHandler.script = kind
                summary = self.value("unpack_file", path=str(self.source))
                self.assertEqual(summary["behavior"], {"May delete": ["x"]})
                script, = summary["scripts"]
                self.assertEqual((script["layer"], script["name"], script["format"]), (layer, "a.py", "python"))
                self.assertEqual(script["hidden_code"], [{"layer": layer + 1, "path": "layers/code.py", "what": "code that the program makes"}])
                notes = ["This is a Python program.", "Stopped early."]
                # The notes of the script itself are at the top already when it is the input.
                self.assertEqual(script.get("about", summary.get("about")), notes)
                self.assertEqual("about" in script, kind == "zip")
                self.assertEqual(script["code_result"]["path"], top + "readable.py")
                page = self.value("read_file", result=summary["result"], path=script["code_result"]["path"])
                self.assertEqual(page["content"], "print('clear')\n")
                self.assertNotIn("score", summary)

    def test_score_is_given_only_when_well_formed(self):
        FakeHandler.script = "script"
        reason = {"points": 40, "what": "Starts\x1b a program", "detail": "d" * 600}
        score = {"value": 40, "level": "some", "text": "Worth a look.", "reasons": [reason], "limit": "Still packed."}
        FakeHandler.score = score
        summary = self.value("unpack_file", path=str(self.source))
        self.assertEqual(list(summary)[:4], ["untrusted_data", "result", "folder", "score"])
        self.assertEqual(summary["score"], {**score, "reasons": [{"points": 40, "what": "Starts a program", "detail": "d" * 500 + "..."}]})
        FakeHandler.score = {"value": 0, "level": "low", "text": "Nothing found.", "reasons": []}
        self.assertEqual(self.value("unpack_file", path=str(self.source))["score"], FakeHandler.score)
        FakeHandler.score = {"value": 0, "level": "unknown", "text": "Peelback was stopped before the end.", "reasons": [], "limit": "A time limit."}
        self.assertEqual(self.value("unpack_file", path=str(self.source))["score"], FakeHandler.score)
        for change in ({"value": 101}, {"value": True}, {"level": "none"}, {"text": None}, {"reasons": {}}, {"limit": 3},
                       {"reasons": [{**reason, "points": "40"}]}):
            with self.subTest(change=change):
                FakeHandler.score = {**score, **change}
                self.assertNotIn("score", self.value("unpack_file", path=str(self.source)))

    def test_the_result_must_be_about_the_file_that_was_sent(self):
        self.source.write_bytes(b"another input")
        result = self.call("unpack_file", {"path": str(self.source)})
        self.assertTrue(result["isError"])
        self.assertIn("does not match the selected file", result["content"][0]["text"])
        self.assertEqual(list((Path(self.temp.name) / ".peelback" / "results").iterdir()), [])
        from review.mcp_server import _upload_name
        for name, sent in (("a.exe", "a.exe"), ("é" * 120 + ".exe", "é" * 118 + ".exe"), ("a:b?.exe", "a_b_.exe"), ("nul.txt", "_nul.txt"),
                           ("a. ", "a"), ("\udce9.exe", "?.exe".replace("?", "_"))):
            self.assertEqual(_upload_name(name), sent)

    def test_long_commands_stay_apart_and_show_that_they_were_cut(self):
        commands = ["x" * 1000 + end for end in "ab"]
        FakeHandler.actions = [{"what": "Started a program", "detail": command} for command in commands]
        started = self.value("unpack_file", path=str(self.source))["behavior"]["Started a program"]
        self.assertEqual(started[1:3], ["x" * 1000 + "..."] * 2)

    def test_locked_contents_say_what_to_do_and_full_paths_are_read(self):
        self.assertNotIn("password_needed", self.value("unpack_file", path=str(self.source)))
        FakeHandler.locked = "password"
        summary = self.value("unpack_file", path=str(self.source))
        self.assertIn("Ask the user for the password", summary["password_needed"])
        again = self.value("unpack_file", path=str(self.source), password="wrong")
        self.assertIn("did not open", again["password_needed"])
        full = self.call("read_file", {"result": summary["result"], "path": summary["final"]["path"]})
        self.assertIn("relative to the result folder: data.bin", full["content"][0]["text"])
        FakeHandler.locked = "unsupported"
        self.assertIn("a password does not help", self.value("unpack_file", path=str(self.source))["not_opened"])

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
        self.assertTrue(first["content"].endswith("🙂"))
        self.assertEqual(json.loads(first["content"] + second["content"]), ["x" * 19994 + "🙂" + "é" * 1000 + "\udce9"])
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
        missing = self.call("read_file", {"result": summary["result"], "path": "nowhere.txt"})
        self.assertIn("list_files", missing["content"][0]["text"])
        (Path(summary["folder"]) / "many.bin").write_bytes(b"text\0" * 200)
        page = self.value("read_file", result=summary["folder"], path="many.bin", view="strings")
        rest = self.value("read_file", result=summary["folder"], path="many.bin", view="strings", offset=page["next_offset"])
        self.assertEqual(len(page["content"]) + len(rest["content"]), 200)
        (Path(summary["folder"]) / "edge.bin").write_bytes(b"\0" * 4090 + b"http://example.invalid/a\0next")
        page = self.value("read_file", result=summary["folder"], path="edge.bin", view="strings")
        rest = self.value("read_file", result=summary["folder"], path="edge.bin", view="strings", offset=page["next_offset"])
        self.assertEqual([hit["text"] for hit in page["content"] + rest["content"]], ["http://example.invalid/a", "next"])

    def test_each_string_is_one_hit(self):
        cases = [(b"", "utf-16le", ["Hello"]), (b"", "utf-16be", ["Hello"]), (b"\0\0", "utf-16le", ["Hello", "World"]),
                 (b"\x0b", "utf-16le", ["Hello"]), (b"", "utf-16le", ["Café ouvert"]), (b"\xfe\xff", "utf-16be", ["Hello"]),
                 (b"\xfe\xff", "utf-16be", ["中文測試"]), (b"\x01\xfe\xff", "utf-16be", ["Café ouvert"]),
                 (b"\x01\x02\x03", "utf-16le", [r"C:\Temp\é.exe"]), (b"ABCD\0", "utf-16le", ["Žluťoučký"]),
                 (b"", "utf-16le", ["中文測試"]), (b"", "utf-16be", ["Hello🙂世界"])]
        for prefix, encoding, words in cases:
            with self.subTest(prefix=prefix, encoding=encoding, words=words):
                data = prefix + "".join(word + "\0" for word in words).encode(encoding)
                expected = [(data.index(word.encode(encoding)), word, encoding) for word in words]
                if prefix == b"ABCD\0":
                    expected.insert(0, (0, "ABCD", "ascii"))
                self.assertEqual([(hit["offset"], hit["text"], hit["encoding"]) for hit in _strings(data, 0)], expected)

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
        for path in ("data.bin", "report.json", "pe/3/report.json"):
            with self.subTest(path=path):
                FakeHandler.mismatch = path
                summary = self.value("unpack_file", path=str(self.source))
                self.assertEqual(summary["integrity_mismatches"], [path])
                self.assertTrue({"final", "layers", "behavior", "packers", "report_sections"}.isdisjoint(summary))
                self.assertIn("integrity", summary["integrity_warning"])
                for layer in ({}, {"layer": 3}):
                    report = self.call("read_report", {"result": summary["result"], **layer})
                    self.assertTrue(report["isError"])
                    self.assertIn(path, report["content"][0]["text"])
                listing = self.value("list_files", result=summary["result"])
                self.assertEqual(listing["integrity_mismatches"], [path])
                self.assertEqual(next(item["integrity"] for item in listing["files"] if item["path"] == path), "failed")
                for name in ("data.bin", path):
                    page = self.value("read_file", result=summary["result"], path=name, length=4)
                    self.assertEqual(page.get("integrity_mismatches"), [path] if name == path else None)
        FakeHandler.mismatch = None
        FakeHandler.final_path = "rebuilt.exe"
        summary = self.value("unpack_file", path=str(self.source))
        self.assertFalse(summary["final"]["loader_started"])
        self.assertEqual(summary["layers"][0]["run"], "started")

    def test_http_failure_includes_bounded_worker_reason(self):
        for status, reason in ((413, "Select a nonempty file up to 128 MiB."), (415, "Select a file to unpack."),
                               (422, "The result exceeded the 128 MiB limit."), (429, "Try again in a minute."),
                               (503, "The isolated worker is not running."), (504, "The isolated worker timed out.")):
            FakeHandler.rejection = status, reason.encode() + b"\x1b " + b"x" * 600 + b" OMIT THIS"
            response = self.call("unpack_file", {"path": str(self.source)})
            self.assertTrue(response["isError"])
            message = response["content"][0]["text"]
            self.assertIn(f"HTTP {status}", message)
            self.assertIn(reason, message)
            self.assertNotIn("\x1b", message)
            self.assertNotIn("OMIT THIS", message)

    def test_text_pages_follow_unicode_boundaries(self):
        summary = self.value("unpack_file", path=str(self.source))
        for path, boundary in (("utf8.txt", 3), ("le.txt", 6), ("be.txt", 6)):
            with self.subTest(path=path):
                params = {"result": summary["result"], "path": path, "length": 1}
                offset, content = 0, ""
                while offset is not None:
                    page = self.value("read_file", **params, offset=offset)
                    self.assertEqual(page["offset"], offset)
                    content += page["content"]
                    offset = page.get("next_offset")
                    self.assertTrue(offset is None or offset > page["offset"])
                self.assertEqual(content, "aé🙂中Z")
                page = self.value("read_file", **params, offset=boundary + 2)
                self.assertEqual((page["offset"], page["content"], page["next_offset"]), (boundary, "🙂", boundary + 4))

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
        for url in ("http://[::1]:8275", "https://localhost:8275", "http://localhost:0", "http://localhost.example.com"):
            with self.subTest(url=url), patch.dict(os.environ, PEELBACK_URL=url), self.assertRaises(ValueError):
                endpoint(1)  # The web container answers on 127.0.0.1 only.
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
