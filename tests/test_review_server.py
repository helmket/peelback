"""Exercise the web interface and the job queue between the web and worker containers."""

import base64
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import http.client
import io
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

from review import mcp_server, serve, worker
from tests.test_cli import pe_fixture
from tests.test_executables import bundle
from unpack_integrity import assess_report

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "--project-directory", str(ROOT)]
PORT = int(os.environ.get("PEELBACK_PORT", "8275"))


def make_queue(root):
    for folder in ("inbox", "claimed", "done", "cancel"):
        (root / folder).mkdir(parents=True)
    return root


class Server:
    def __init__(self, jobs):
        self.patch = patch.object(serve, "JOBS", jobs)
        self.patch.start()
        self.server = serve.ReviewServer(("127.0.0.1", 0), serve.PeelbackHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.patch.stop()

    def request(self, data=None, path="/api/unpack", timeout=60, **headers):
        host = f"127.0.0.1:{self.server.server_port}"
        client = http.client.HTTPConnection(host, timeout=timeout)
        request = {"Origin": "http://" + host, "Content-Type": "application/octet-stream",
                   "X-Peelback-File": "app.exe", **headers}
        try:
            client.request("GET" if data is None else "POST", path, body=data, headers=request)
            response = client.getresponse()
            return response.status, response.headers, response.read()
        finally:
            client.close()


@unittest.skipIf(os.name == "nt", "both ends of the queue only run in Linux containers")
class QueueTests(unittest.TestCase):
    """The web side and the worker side of the queue, run on the host with a temporary folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jobs = make_queue(Path(self.tmp.name) / "jobs")
        self.scratch = Path(self.tmp.name) / "scratch"
        self.scratch.mkdir()
        self.server = Server(self.jobs)

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    def start_worker(self):
        # Run the real worker loop, minus the container self-check, against the temp queue.
        result = {}

        def run():
            with patch.dict(os.environ, {"PEELBACK_SCRATCH": str(self.scratch)}):
                result["code"] = worker.run_once(self.jobs, poll=0.05)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, result

    def assert_queue_empties(self):
        # The service deletes the files of a job right after it has sent the reply.
        end = time.monotonic() + 5
        while (left := list(self.jobs.rglob("*.*"))) and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(left, [])

    def test_local_interface(self):
        status, headers, page = self.server.request(path="/")
        self.assertEqual(status, 200)
        self.assertIn(b'data-unpack="/api/unpack"', page)
        self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.server.request(path="/serve.py")[0], 404)
        client = http.client.HTTPConnection("127.0.0.1", self.server.server.server_port)
        client.request("PUT", "/")
        response = client.getresponse()
        self.assertEqual((response.status, response.headers["X-Content-Type-Options"]), (501, "nosniff"))
        client.close()

    def test_rejected_requests_never_reach_the_queue(self):
        for headers, code in [
            ({"Origin": "https://example.invalid"}, 403),
            ({"Host": "other.example"}, 403),
            ({"Content-Type": "text/plain"}, 415),
            ({"X-Peelback-File": "..%2Ftest.exe"}, 400),
            ({"X-Peelback-File": "C%3A%5Ctest.exe"}, 400),
            ({"X-Peelback-Password": "a%00b"}, 400),
            ({"Content-Length": str(serve.LIMIT + 1)}, 413),
        ]:
            with self.subTest(headers=headers):
                self.assertEqual(self.server.request(b"data", **headers)[0], code)
        self.assertEqual(list(self.jobs.rglob("*.*")), [])

    def test_jobs_that_nobody_finishes_are_withdrawn(self):
        for limit, code, message in (("CLAIM_TIMEOUT", 503, b"docker compose up"), ("TIMEOUT", 504, b"timed out")):
            with self.subTest(limit), patch.object(serve, limit, 0.3):
                status, _, body = self.server.request(b"file")
                self.assertEqual(status, code)
                self.assertIn(message, body)
                self.assert_queue_empties()

    def test_bytes_after_the_upload_do_not_busy_the_server(self):
        host = f"127.0.0.1:{self.server.server.server_port}"
        with patch.object(serve, "CLAIM_TIMEOUT", 1), \
                socket.create_connection(("127.0.0.1", self.server.server.server_port), timeout=30) as client:
            client.sendall((f"POST /api/unpack HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                            "Content-Type: application/octet-stream\r\nX-Peelback-File: a.exe\r\n"
                            "Content-Length: 1\r\n\r\nx").encode())
            used = time.process_time()
            client.sendall(b"extra")
            self.assertIn(b"503", client.recv(100))
            self.assertLess(time.process_time() - used, 0.5)

    def test_pe_round_trip_through_worker(self):
        thread, result = self.start_worker()
        status, headers, data = self.server.request(bytes(pe_fixture()))
        thread.join(30)
        self.assertEqual(status, 200, data[:200])
        self.assertEqual(result["code"], 0)
        self.assertEqual(headers["Content-Type"], "application/zip")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            report = json.loads(archive.read("report.json"))
            self.assertEqual(report["format"], "pe")
            self.assertEqual(report["backend_mode"], "unpack-only")
            self.assertIn("integrity.json", archive.namelist())
            # What only helps to repeat or debug a run stays out of the download.
            for name in archive.namelist():
                self.assertNotRegex(name, r"session\.json|scripts\.zip|backend\.log|annotations/|unpacked\.meta")
        self.assert_queue_empties()
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_an_oversized_result_still_returns_a_report(self):
        def described(name, data):
            return {"path": name, "size": len(data), "sha256": sha256(data).hexdigest()}

        big = b"x" * 65_536
        nested = {"warnings": ["inner"], "analysis_image": described("image.bin", big)}
        original = {"format": "pe", "input": {"name": "test.exe"}, "status": "payload-extracted",
                    "final_result": {"layer": 1, **described("small.exe", b"program")},
                    "layers": [{"id": 0, "parent": None, "name": "test.exe", "format": "pe", "status": "unpacked", "size": 5},
                               {"id": 1, "parent": 0, "name": "small.exe", "run": "started", "path": "small.exe",
                                "format": "pe", "status": "inspected", "size": 7, "pe_report": "pe/0001/report.json",
                                "pe_report_sha256": sha256(json.dumps(nested).encode()).hexdigest()},
                               {"id": 2, "parent": 0, "name": "big.bin", "format": "unknown", "status": "inspected",
                                **described("big.bin", big)}]}

        def fake_cli(command, **kwargs):
            output = Path(command[-1])
            (output / "pe/0001").mkdir(parents=True)
            for name, data in (("big.bin", big), ("small.exe", b"program"), ("pe/0001/image.bin", big),
                               ("summary.md", b"# Summary\n")):
                (output / name).write_bytes(data)
            (output / "pe/0001/report.json").write_text(json.dumps(nested))
            (output / "report.json").write_text(json.dumps(original))
            return type("Finished", (), {"poll": lambda self: 0, "returncode": 0})()

        for limits in ({"LIMIT": 16_384}, {"MAX_FILES": 4}):
            with self.subTest(limits=limits), patch.multiple(worker, **limits), patch.object(worker.subprocess, "Popen", fake_cli):
                thread, _ = self.start_worker()
                status, _, data = self.server.request(b"input")
                thread.join(30)
            self.assertEqual(status, 200, data[:200])
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                report = json.loads(archive.read("report.json"))
                self.assertIn("output limit", report["warnings"][0])
                self.assertTrue(report["transport_limited"])
                self.assertEqual((report["status"], report["final_result"]), (original["status"], original["final_result"]))
                inner = sha256(archive.read("pe/0001/report.json")).hexdigest()
                self.assertNotEqual(inner, original["layers"][1]["pe_report_sha256"])
                self.assertEqual(report["layers"][:2], [original["layers"][0], {**original["layers"][1], "pe_report_sha256": inner}])
                self.assertEqual(report["layers"][2], {**original["layers"][2], "retained": False})
                self.assertFalse(json.loads(archive.read("pe/0001/report.json"))["analysis_image"]["retained"])
                self.assertEqual(archive.read("small.exe"), b"program")
                if "LIMIT" in limits:
                    summary = archive.read("summary.md").decode()
                    for words in ("exceeded the output limit", "small.exe: inner"):
                        self.assertIn(words, summary)
                    self.assertRegex(summary, r"not saved.*`big\.bin`")
                index = json.loads(archive.read("integrity.json"))["artifacts"]
                self.assertEqual({item["path"]: item["sha256"] for item in index},
                                 {name: sha256(archive.read(name)).hexdigest() for name in archive.namelist()
                                  if name != "integrity.json"})

    def test_a_final_program_that_fits_is_sent(self):
        cases = ((700_000, 200_000, ["w" * 100] * 1500), (999_000, 690, []))
        for primary, secondary, warnings in cases:
            with self.subTest(primary=primary), tempfile.TemporaryDirectory() as folder:
                output = Path(folder)
                (output / "final.exe").write_bytes(bytes(primary))
                (output / "other.bin").write_bytes(bytes(secondary))
                (output / "report.json").write_text(json.dumps({
                    "format": "pe", "final_result": {"path": "final.exe"}, "warnings": warnings}))
                with self.limited_archive(output, 1_000_000) as bundle:
                    self.assertEqual(sorted(bundle.namelist()), ["final.exe", "integrity.json", "report.json"])
                    self.assertLessEqual(sum(item.file_size for item in bundle.infolist()), 1_000_000)

    def limited_archive(self, output, limit):
        files = {path.relative_to(output).as_posix(): path.stat().st_size for path in output.rglob("*") if path.is_file()}
        target = io.BytesIO()
        with patch.object(worker, "LIMIT", limit), zipfile.ZipFile(target, "w") as bundle:
            worker.limited_result(bundle, output, files, "a.exe")
        return zipfile.ZipFile(target)

    def test_limited_summaries_and_reports_use_only_retained_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            nested = output / "pe/0001"
            nested.mkdir(parents=True)
            for root in (output, nested):
                payload = bytes(5000)
                record = {"path": "rebuilt.exe", "sha256": sha256(payload).hexdigest(), "size": len(payload)}
                (root / record["path"]).write_bytes(payload)
                report = {"format": "pe", "rebuilt_pe": record, "warnings": [],
                          "recovered_sections": [{**record, "file_offset": 0, "section": ".text"}]}
                if root == output:
                    (root / "network.json").write_bytes(payload)
                    report["network"] = {**record, "path": "network.json", "event_count": 1,
                                         "captured_payload_bytes": 0, "dropped_events": 0}
                    report["layers"] = [{"id": 1, "parent": None, "name": "inner.exe", "format": "pe", "size": 1,
                                         "status": "partial", "pe_report": "pe/0001/report.json"}]
                else:
                    report["reconstruction_quality"] = {"imports": {"complete": True}}
                assess_report(root.resolve(), report)
                (root / "report.json").write_text(json.dumps(report))
                (root / "summary.md").write_text("Stale summary")
            with self.limited_archive(output, 4500) as bundle:
                for path, score in (("", 0), ("pe/0001/", 1)):
                    report = json.loads(bundle.read(path + "report.json"))
                    quality = report["reconstruction_quality"]
                    self.assertFalse(report["rebuilt_pe"]["retained"])
                    self.assertTrue(report["rebuild_omitted"])
                    self.assertFalse(report["recovered_sections"][0]["retained"])
                    self.assertFalse(quality["criteria"]["rebuilt_file_matches"])
                    self.assertFalse(quality["criteria"]["all_sections_match"])
                    self.assertEqual(quality["score"], score)
                    self.assertEqual(report["integrity"]["matched"], 0)
                    summary = bundle.read(path + "summary.md").decode()
                    self.assertIn(f"{score} / 5", summary)
                    self.assertIn("`rebuilt.exe`, not saved", summary)
                summary = bundle.read("summary.md").decode()
                self.assertIn("Request log not saved.", summary)
                self.assertNotIn("[Request log]", summary)

    def test_an_inner_report_that_does_not_fit_is_not_replaced_by_the_outer_one(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as target:
            output, target = Path(folder), Path(target)
            about = {"about": {"text": ["Outer program."]}, "capabilities": [{"area": "Files", "count": 1, "abilities": [{"can": "read files"}]}]}
            inner = {"format": "pe", "input": {"name": "inner.dll"}, "about": {"text": ["Inner."]}, "warnings": ["w" * 5000]}
            report = {"format": "pe", "input": {"name": "outer.exe", "size": 1}, "status": "payload-extracted", "warnings": [], **about,
                      "final_result": {"layer": 1, "path": "inner.dll", "sha256": sha256(b"program").hexdigest(), "size": 7},
                      "layers": [{"id": 0, "parent": None, "name": "outer.exe", "format": "pe", "status": "unpacked", "size": 1},
                                 {"id": 1, "parent": 0, "name": "inner.dll", "format": "pe", "status": "inspected", "size": 7,
                                  "pe_report": "pe/0001/report.json"}]}
            (output / "pe/0001").mkdir(parents=True)
            (output / "inner.dll").write_bytes(b"program")
            (output / "summary.md").write_text("Stale")
            (output / "pe/0001/report.json").write_text(json.dumps(inner))
            unreported = {**report, "layers": [report["layers"][0], {**report["layers"][1], "status": "extracted"}]}
            del unreported["layers"][1]["pe_report"]
            for limit, omitted, contents in ((5000, True, report), (100_000, False, report), (100_001, None, unreported)):
                (output / "report.json").write_text(json.dumps(contents))
                with self.subTest(limit=limit), self.limited_archive(output, limit) as bundle:
                    result = target / str(limit)
                    bundle.extractall(result)
                    layer = json.loads((result / "report.json").read_text())["layers"][1]
                    self.assertEqual((layer.get("pe_report_omitted"), "pe_report" in layer), (omitted or None, omitted is False))
                    text = (result / "summary.md").read_text()
                    files = mcp_server._files(result)
                    said = mcp_server._summary(result, result, files, mcp_server._integrity(result, files))
                    self.assertEqual((said.get("about"), said.get("about_file"), said.get("can")),
                                     (None, None, None) if omitted is not False else (["Inner."], "inner.dll", None))
                    for part in ("Outer program.", "read files"):
                        self.assertNotIn(part, text)
                    self.assertEqual("Reports on some programs inside did not fit" in text, bool(omitted))
                    self.assertEqual("Reports on some programs inside did not fit" in " ".join(said["reservations"]), bool(omitted))

    def test_fallback_bundle_retains_input_identity_and_passes_mcp_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            source = {"name": "a.exe", "size": 5, "sha256": sha256(b"input").hexdigest()}
            (output / "report.json").write_text(json.dumps({
                "format": "pe", "input": {**source, "path": "local/input"}, "warnings": ["w" * 600]}))
            with self.limited_archive(output, 500) as bundle:
                self.assertEqual(sorted(bundle.namelist()), ["integrity.json", "report.json"])
                self.assertLessEqual(sum(item.file_size for item in bundle.infolist()), 500)
                (output / "report.json").write_bytes(bundle.read("report.json"))
                (output / "integrity.json").write_bytes(bundle.read("integrity.json"))
            report = json.loads((output / "report.json").read_text())
            self.assertEqual(report["input"], source)
            self.assertTrue(report["transport_limited"])
            self.assertEqual(mcp_server._integrity(output, mcp_server._files(output)), [])

    def test_a_path_is_marked_from_the_folder_it_starts_from(self):
        report = {"backends": [{"backend": "unicorn", "dumped_payloads": [{"path": "dumped/a.bin"}],
                                "artifacts": [{"name": "unpacked.bin"},
                                              {"name": "results", "path": "backends/unicorn/results.bin"}]}],
                  "wrappers": {"asar": {"items": [{"path": "main.js"}]}, "overlay": {"path": "overlay/overlay.bin"}}}
        worker.mark_left_out(report, "pe/0001/", {"pe/0001/backends/unicorn/dumped/a.bin",
                                                  "pe/0001/backends/unicorn/unpacked.bin",
                                                  "pe/0001/backends/unicorn/results.bin",
                                                  "pe/0001/wrappers/asar/main.js", "pe/0001/overlay/overlay.bin"})
        record = report["backends"][0]
        for item in (record["dumped_payloads"][0], *record["artifacts"], report["wrappers"]["asar"]["items"][0],
                     report["wrappers"]["overlay"]):
            self.assertIs(item["retained"], False, item)

    def test_missing_code_exports_a_verified_map_without_claiming_recovery(self):
        thread, _ = self.start_worker()
        source = pe_fixture()
        struct.pack_into("<H", source, 0x86, 2)
        struct.pack_into("<I", source, 0xD0, 0x3000)
        struct.pack_into("<8sIIIIIIHHI", source, 0x1B0, b".empty", 0x1000, 0x2000, 0,
                         0, 0, 0, 0, 0, 0x40000020)
        status, _, data = self.server.request(source)
        thread.join(30)
        self.assertEqual(status, 200, data[:200])
        with zipfile.ZipFile(io.BytesIO(data)) as result:
            report = json.loads(result.read("report.json"))
            self.assertEqual(report["status"], "partial")
            self.assertNotIn("rebuilt_pe", report)
            record = report["section_map"]
            image = result.read(record["path"])
            self.assertEqual(len(image), 0x3000)
            self.assertEqual(image[0x1000:0x1200], source[0x200:0x400])
            self.assertEqual(record["sha256"], sha256(image).hexdigest())

    def test_the_archive_password_reaches_the_worker(self):
        locked = base64.b64decode(  # a.txt with "hello a", encrypted with "secret".
            b"UEsDBBQAAQAAALQjml2TaIS8EwAAAAcAAAAFAAAAYS50eHRR3zRMHGNwWJegOAO/LdIgC5FFUEsBAj8DFAABAAAAtCOaXZNohLwT"
            b"AAAABwAAAAUAJAAAAAAAAAAggKSBAAAAAGEudHh0CgAgAAAAAAABABgAPhO+AiSV3QEAAAAAAAAAAAAAAAAAAAAAUEsFBgAAAAAB"
            b"AAEAVwAAADYAAAAAAA==")
        for password, status in (("secret", "decoded"), ("", "partial"), ("secret%0A", "partial"),
                                 ("%E2%82%AC" * 85, "partial")):  # As long as allowed.
            thread, _ = self.start_worker()
            code, _, data = self.server.request(locked, **{"X-Peelback-File": "%C3%A9" * 118 + ".zip",
                                                           "X-Peelback-Password": password})
            thread.join(30)
            self.assertEqual(code, 200, data)
            with self.subTest(password=password), zipfile.ZipFile(io.BytesIO(data)) as archive:
                self.assertEqual(json.loads(archive.read("report.json"))["status"], status)
                self.assertFalse(any(b"secret" in archive.read(name) for name in archive.namelist()))

    def test_bundle_and_damaged_input(self):
        thread, _ = self.start_worker()
        status, _, data = self.server.request(bundle())
        thread.join(30)
        self.assertEqual(status, 200, data[:200])
        with zipfile.ZipFile(io.BytesIO(data)) as result:
            report = json.loads(result.read("report.json"))
            self.assertEqual(result.read(report["extraction"]["path"]), b"hello")
        thread, _ = self.start_worker()
        status, _, data = self.server.request(b"MZinvalid")
        thread.join(30)
        self.assertEqual(status, 200, data[:200])
        with zipfile.ZipFile(io.BytesIO(data)) as result:
            report = json.loads(result.read("report.json"))
            self.assertEqual((report["status"], report["error"]), ("invalid", "Missing DOS header"))

    def test_two_workers_never_claim_the_same_job(self):
        names = [f"{index:032x}" for index in range(200)]
        for name in (*names, "not-a-job-id"):
            (self.jobs / "inbox" / f"{name}.job").write_bytes(b"x.bin\nabc")
        together = threading.Barrier(2)

        def work(_):
            together.wait()
            return [job[0] for job in iter(lambda: worker.claim(self.jobs), None)]
        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(work, range(2))
        self.assertEqual(sorted(first + second), names)

    def test_cancelled_job_stops_the_worker(self):
        job_id = "b" * 32
        claimed = self.jobs / "claimed" / f"{job_id}.job"
        claimed.write_bytes(b"x.exe\n" + bytes(pe_fixture()))
        (self.jobs / "cancel" / job_id).touch()
        with patch.object(worker, "JOB_TIMEOUT", 30):
            code, archive = worker.analyze(self.jobs, job_id, claimed, self.scratch)
        self.assertEqual(code, worker.CANCELLED)
        self.assertIsNone(archive)

    def test_cancelling_while_the_worker_finishes_leaves_nothing_behind(self):
        for moment in ("analyze", "finish"):
            job_id = "c" * 32
            (self.jobs / "inbox" / f"{job_id}.job").write_bytes(b"x.txt\nhello")
            work = getattr(worker, moment)

            def then_cancel(*args):
                result = work(*args)
                serve.cleanup(job_id, self.jobs)
                return result
            with self.subTest(moment), patch.object(worker, moment, then_cancel), \
                    patch.dict(os.environ, {"PEELBACK_SCRATCH": str(self.scratch)}):
                self.assertEqual(worker.run_once(self.jobs), 0)
                self.assertEqual([path for path in self.jobs.rglob("*") if path.is_file()], [])


def compose_running():
    if not shutil.which("docker"):
        return False
    try:
        out = subprocess.run([*COMPOSE, "ps", "--status", "running", "--services"],
                             capture_output=True, text=True, timeout=20, check=True).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return False
    return {"web", "worker"} <= set(out)


class ContainerTests(unittest.TestCase):
    """Run against a live `docker compose up` deployment."""

    @classmethod
    def setUpClass(cls):
        if not compose_running():
            if os.getenv("PEELBACK_REQUIRE_WORKER") == "1":
                raise AssertionError("Start Peelback with docker compose up -d --build")
            raise unittest.SkipTest("Start Peelback with docker compose up -d --build to run container tests")

    def request(self, data, **headers):
        client = http.client.HTTPConnection("localhost", PORT, timeout=180)
        request = {"Origin": f"http://localhost:{PORT}", "Content-Type": "application/octet-stream",
                   "X-Peelback-File": "app.exe", **headers}
        try:
            client.request("POST", "/api/unpack", body=data, headers=request)
            response = client.getresponse()
            return response.status, response.read()
        finally:
            client.close()

    def test_unpack_through_containers(self):
        for _ in range(3):
            status, data = self.request(bytes(pe_fixture()))
            if status != 429:
                break
            time.sleep(2)
        self.assertEqual(status, 200, data[:200])
        with zipfile.ZipFile(io.BytesIO(data)) as result:
            self.assertEqual(json.loads(result.read("report.json"))["format"], "pe")

    def test_decompile_final_assembly_through_containers(self):
        tool = "/usr/local/lib/ilspy/ilspycmd.dll"
        probe = subprocess.run([*COMPOSE, "exec", "-T", "worker", "test", "-f", tool], timeout=20)
        if probe.returncode == 1:
            self.skipTest("ilspycmd is left out of this image")
        self.assertEqual(probe.returncode, 0)
        assembly = subprocess.check_output([*COMPOSE, "exec", "-T", "worker", "cat", tool], timeout=20)
        upload = io.BytesIO()
        with zipfile.ZipFile(upload, "w") as bundle:
            bundle.writestr("tools/ilspycmd.dll", assembly)
        status, data = self.request(upload.getvalue(), **{"X-Peelback-File": "managed.zip"})
        self.assertEqual(status, 200, data[:200])
        with zipfile.ZipFile(io.BytesIO(data)) as result:
            report = json.loads(result.read("report.json"))
            backend, = report["backends"]
            self.assertEqual((backend["backend"], backend["status"]), ("ilspy", "completed"), backend)
            self.assertEqual(backend["input_sha256"], sha256(assembly).hexdigest())
            artifact, = backend["artifacts"]
            source = result.read(artifact["path"])
            self.assertIn(b"namespace ICSharpCode.ILSpyCmd", source)
            index = json.loads(result.read("integrity.json"))
            self.assertIn({"path": artifact["path"], "size": len(source), "sha256": sha256(source).hexdigest()},
                          index["artifacts"])
            self.assertIn(artifact["path"].encode(), result.read("summary.md"))

    def test_effective_worker_restrictions(self):
        probe = """
import os, pathlib, socket, sys
sys.path.insert(0, '/opt/peelback/review')
import worker
assert worker.isolated()
assert not pathlib.Path('/var/run/docker.sock').exists()
assert not pathlib.Path('/Users').exists()
assert os.statvfs('/tmp').f_files <= 4096
assert not pathlib.Path('/proc/net/route').read_text().splitlines()[1:]
with socket.socket() as sock:
    sock.settimeout(0.5)
    assert sock.connect_ex(('192.0.2.1', 80)) != 0
if pathlib.Path('/sys/fs/cgroup/memory.max').is_file():
    assert int(pathlib.Path('/sys/fs/cgroup/memory.max').read_text()) <= 1536 * 1024**2
    assert int(pathlib.Path('/sys/fs/cgroup/pids.max').read_text()) <= 32
print('ok')
"""
        result = subprocess.run([*COMPOSE, "run", "--rm", "--no-deps", "-T", "--entrypoint",
                                 "/usr/local/bin/python", "worker", "-B", "-c", probe],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
