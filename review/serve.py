"""Local Peelback UI and single-file unpacking endpoint."""

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import os
from pathlib import Path
import re
import select
import shutil
import secrets
import socket
import threading
import time
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/engine.js": ("engine.js", "text/javascript"),
    "/preview.svg": ("preview.svg", "image/svg+xml"),
}
RESERVED_NAME = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", re.I)  # Windows devices.
LIMIT = 128 * 1024 * 1024
TIMEOUT = 150
CLAIM_TIMEOUT = 15
STALE = 600  # Seconds after which no worker can still be using a file in the queue.
JOBS = Path(os.environ.get("PEELBACK_JOBS", "/jobs"))
SLOT = threading.BoundedSemaphore(1)
STARTS = deque()
UNAVAILABLE = "The isolated worker is not running. Start Peelback with: docker compose up -d"


class UnpackError(Exception):
    pass


class Unavailable(Exception):
    pass


def clear_queue(jobs=None):
    jobs = jobs or JOBS
    for folder in ("inbox", "claimed", "done", "cancel"):
        for path in (jobs / folder).glob("*"):
            path.unlink(missing_ok=True)


def sweep(jobs):
    """Remove what a worker left behind when it was killed in the middle of a job."""
    for folder in ("claimed", "done", "cancel"):
        for path in (jobs / folder).glob("*"):
            try:
                if path.stat().st_mtime < time.time() - STALE:
                    path.unlink()
            except FileNotFoundError:
                pass  # A worker removed it first.


def submit(job_id, name, read, length, jobs=None, password=""):
    """Write the upload into the shared queue, then publish it with an atomic rename."""
    jobs = jobs or JOBS
    sweep(jobs)
    partial = jobs / "inbox" / f"{job_id}.part"
    deadline = time.monotonic() + 60
    with partial.open("xb") as stream:
        stream.write(f"{name}\t{password}\n".encode("utf-8"))
        while length:
            if time.monotonic() >= deadline:
                raise TimeoutError("upload")
            block = read(min(length, 1024 * 1024))
            if not block:
                raise ConnectionAbortedError
            stream.write(block)
            length -= len(block)
    os.replace(partial, jobs / "inbox" / f"{job_id}.job")


def wait(job_id, connection, jobs=None):
    """Wait for a worker container to finish. Returns the result ZIP path, never its contents."""
    jobs = jobs or JOBS
    started = time.monotonic()
    queued = jobs / "inbox" / f"{job_id}.job"
    archive = jobs / "done" / f"{job_id}.zip"
    failure = jobs / "done" / f"{job_id}.err"
    while not (archive.exists() or failure.exists()):
        elapsed = time.monotonic() - started
        if queued.exists() and elapsed >= CLAIM_TIMEOUT:
            raise Unavailable(UNAVAILABLE)
        if elapsed >= TIMEOUT:
            raise TimeoutError
        if select.select([connection], [], [], 0.1)[0]:
            if not connection.recv(1, socket.MSG_PEEK):
                raise ConnectionAbortedError
            time.sleep(0.1)  # Bytes beyond the upload keep the socket readable. Do not spin on them.
    if failure.exists():
        code = failure.read_text().strip()
        raise UnpackError({"124": "The isolated worker timed out.",
                           "21": "The result exceeded the 128 MiB or 1000 file limit."}.get(
            code, "The isolated worker could not produce a report."))
    # Bound even a broken or compromised worker. Allow space for ZIP headers.
    if archive.stat().st_size > LIMIT + 1024 * 1024:
        raise UnpackError("The worker exceeded the result size limit.")
    return archive


def cleanup(job_id, jobs=None):
    """Withdraw a job and delete its files. The order matters, since a worker can finish at any moment."""
    jobs = jobs or JOBS
    for suffix in ("part", "job"):
        (jobs / "inbox" / f"{job_id}.{suffix}").unlink(missing_ok=True)
    claimed, marker = jobs / "claimed" / f"{job_id}.job", jobs / "cancel" / job_id
    if claimed.exists():
        marker.touch()
        if claimed.exists():
            return  # The worker still owns the job. It finds the marker after giving up its claim, and cleans up.
    for path in (jobs / "done" / f"{job_id}.zip", jobs / "done" / f"{job_id}.err", marker):
        path.unlink(missing_ok=True)


class ReviewServer(ThreadingHTTPServer):
    """Bound connections even before request headers arrive."""

    def __init__(self, *args, **kwargs):
        self.connections = threading.BoundedSemaphore(16)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


class PeelbackHandler(BaseHTTPRequestHandler):
    timeout = 30

    def headers_for(self, status, mime, length):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.end_headers()

    def end_headers(self):
        # Also covers the errors that the standard library answers by itself.
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
                         "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        super().end_headers()

    def reply(self, status, message, mime="text/plain"):
        body = message.encode("utf-8")
        self.headers_for(status, mime + "; charset=utf-8", len(body))
        if self.command != "HEAD":
            self.wfile.write(body)

    def local_host(self):
        port = self.server.server_port
        return len(self.headers.get_all("Host", [])) == 1 and self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}")

    def do_GET(self):
        if not self.local_host():
            return self.reply(403, "Use the local Peelback address.")
        asset = ASSETS.get(self.path.partition("?")[0])
        if not asset:
            return self.reply(404, "<!doctype html><html lang=en><title>Peelback | Page not found</title>"
                              "<h1>Page not found</h1><a href='/'>Return to Peelback</a></html>", "text/html")
        name, mime = asset
        body = (ROOT / name).read_text(encoding="utf-8")
        if name == "index.html":
            body = body.replace('<html lang="en">', '<html lang="en" data-unpack="/api/unpack">')
        self.reply(200, body, mime)

    do_HEAD = do_GET

    def do_POST(self):
        if self.path != "/api/unpack":
            return self.reply(404, "Unknown Peelback endpoint.")
        if (not self.local_host() or self.headers.get_all("Origin") != ["http://" + self.headers["Host"]]
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
            return self.reply(403, "Open Peelback on localhost to unpack files.")
        if (self.headers.get_all("Content-Type") != ["application/octet-stream"]
                or len(self.headers.get_all("X-Peelback-File", [])) != 1):
            return self.reply(415, "Select a file to unpack.")
        sizes = self.headers.get_all("Content-Length", [])
        if len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,12}", sizes[0]) or "Transfer-Encoding" in self.headers:
            return self.reply(400, "Expected a single file with a known size.")
        length = int(sizes[0])
        if not 0 < length <= LIMIT:
            return self.reply(413, "Select a nonempty file up to 128 MiB.")
        name = unquote(self.headers["X-Peelback-File"])
        if (not name or len(name.encode()) > 240 or re.search(r'[\\/:*?"<>|\x00-\x1f]', name)
                or name.endswith((" ", ".")) or RESERVED_NAME.match(name)):
            return self.reply(400, "Rename the file using a shorter, portable filename.")
        password = self.headers.get("X-Peelback-Password", "")
        if not re.fullmatch(r"(?:[\w.!~*'()-]|%(?!00)[0-9A-Fa-f]{2}){0,256}", password, re.A):
            return self.reply(400, "Use a shorter archive password.")
        if not SLOT.acquire(timeout=0.25):
            return self.reply(429, "Another unpack is running. Try again when it finishes.")
        try:
            now = time.monotonic()
            while STARTS and STARTS[0] <= now - 60:
                STARTS.popleft()
            if len(STARTS) >= 20:
                return self.reply(429, "Too many requests. Try again in a minute.")
            STARTS.append(now)
            self.unpack(name, length, password)
        except ConnectionError:
            return
        except Unavailable as exc:
            self.reply(503, str(exc))
        except TimeoutError:
            self.reply(504, "The isolated worker timed out.")
        except UnpackError as exc:
            self.reply(422, str(exc))
        except OSError:
            self.reply(500, "Could not process the file. Check local disk space and permissions.")
        finally:
            SLOT.release()

    def unpack(self, name, length, password):
        job_id = secrets.token_hex(16)
        try:
            try:
                submit(job_id, name, self.rfile.read1, length, password=password)
            except TimeoutError:
                return self.reply(408, "The upload timed out.")
            archive = wait(job_id, self.connection)
            with archive.open("rb") as stream:
                self.headers_for(200, "application/zip", os.fstat(stream.fileno()).st_size)
                shutil.copyfileobj(stream, self.wfile, 1024 * 1024)
        finally:
            cleanup(job_id)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8275, help=argparse.SUPPRESS)
    port = parser.parse_args().port
    clear_queue()
    # Inside the container. Compose publishes this port on host loopback only.
    with ReviewServer(("0.0.0.0", port), PeelbackHandler) as server:
        print(f"Peelback is ready at http://localhost:{port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
