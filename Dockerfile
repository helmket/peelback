FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
WORKDIR /opt/peelback
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends libarchive13 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: -r requirements.txt
ARG TARGETARCH
RUN python - "$TARGETARCH" <<'PY'
import hashlib, io, pathlib, sys, tarfile, urllib.request
arch = sys.argv[1]
expected = {
    'amd64': 'a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad',
    'arm64': 'e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8',
}[arch]
package = f'upx-5.3.1-{arch}_linux'
with urllib.request.urlopen(f'https://github.com/upx/upx/releases/download/v5.3.1/{package}.tar.xz', timeout=60) as response:
    data = response.read()
if hashlib.sha256(data).hexdigest() != expected:
    raise SystemExit('UPX checksum mismatch')
with tarfile.open(fileobj=io.BytesIO(data)) as archive:
    target = pathlib.Path('/usr/local/bin/upx')
    target.write_bytes(archive.extractfile(f'{package}/upx').read())
    target.chmod(0o755)
PY
# The job queue is the only writable path shared between the web and worker containers.
RUN install -d -o 65532 -g 65532 -m 0700 /jobs /jobs/inbox /jobs/claimed /jobs/done /jobs/cancel
COPY . .
USER 65532:65532
RUN python -B -s unpack.py --check-deps && upx --version
EXPOSE 8275
CMD ["/usr/local/bin/python", "-I", "-B", "/opt/peelback/review/serve.py"]
