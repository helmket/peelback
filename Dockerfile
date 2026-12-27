ARG BASE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

FROM ${BASE} AS ilspy
ARG TARGETARCH
ARG WITH_ILSPY=1
RUN <<'SH'
set -eu
mkdir -p /out/usr/local/bin /out/usr/share/licenses
if [ "$WITH_ILSPY" = 1 ]; then python - "$TARGETARCH" <<'PY'
import hashlib, io, pathlib, sys, tarfile, time, urllib.request, zipfile

def fetch(url, expected):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            break
        except OSError:  # A busy server answers a little later.
            if attempt == 3:
                raise
            time.sleep(5)
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f'Checksum mismatch: {url}')
    return data

root = pathlib.Path('/out/usr/local/lib')
(root / 'dotnet').mkdir(parents=True)
arch, digest = {
    'amd64': ('x64', 'eeeccf584ed7f114294eb8feec068f995573c9c2fe058294b5f46df46bbbd10c'),
    'arm64': ('arm64', 'd98ae679679dd04627d2089e4782fdd19649cdf35114530dc841a943c7c80ef9'),
}[sys.argv[1]]
runtime = f'https://dotnetcli.blob.core.windows.net/dotnet/Runtime/8.0.34/dotnet-runtime-8.0.34-linux-{arch}.tar.gz'
with tarfile.open(fileobj=io.BytesIO(fetch(runtime, digest))) as archive:
    archive.extractall(root / 'dotnet', filter='data')
package = 'https://api.nuget.org/v3-flatcontainer/ilspycmd/9.1.0.7988/ilspycmd.9.1.0.7988.nupkg'
with zipfile.ZipFile(io.BytesIO(fetch(package, '2b5058f5ccc164c33b7aabf1a5eb0cf3d3a6af6c145aaf58efd3ed891443af7c'))) as archive:
    tool = root / 'ilspy'
    tool.mkdir()
    for name in archive.namelist():
        path = pathlib.PurePosixPath(name)
        if path.parent.as_posix() == 'tools/net8.0/any' and path.suffix in {'.dll', '.json'}:
            (tool / path.name).write_bytes(archive.read(name))
licenses = pathlib.Path('/out/usr/share/licenses')
(licenses / 'ilspy').mkdir()
(licenses / 'ilspy/LICENSE').write_bytes(fetch('https://raw.githubusercontent.com/icsharpcode/ILSpy/v9.1/LICENSE',
    '5527fe802347740da8ec2b510cffa4d22939c7f0773ae342a85a2e2b64e4a34b'))
(licenses / 'dotnet').mkdir()
for name in ('LICENSE.txt', 'ThirdPartyNotices.txt'):
    (root / 'dotnet' / name).rename(licenses / 'dotnet' / name)
entry = pathlib.Path('/out/usr/local/bin/ilspycmd')
entry.write_text('#!/bin/sh\nexec /usr/local/lib/dotnet/dotnet /usr/local/lib/ilspy/ilspycmd.dll "$@"\n')
entry.chmod(0o755)
PY
fi
SH

# The JavaScript engine that unpack_javascript.py starts. jsrun.c is Peelback's own, the engine is QuickJS-ng.
FROM ${BASE} AS jsrun
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
COPY tools/jsrun/build.py tools/jsrun/jsrun.c /src/
RUN python /src/build.py /build \
    && install -D -s /build/jsrun /out/opt/peelback/tools/jsrun/jsrun \
    && install -D -m 0644 /build/LICENSE /out/usr/share/licenses/quickjs-ng/LICENSE

# Mergen and the sogen emulator need LLVM 18, which Debian bookworm does not carry.
FROM ${BASE} AS llvm
RUN python - <<'PY'
import hashlib, pathlib, urllib.request
with urllib.request.urlopen('https://apt.llvm.org/llvm-snapshot.gpg.key', timeout=60) as response:
    key = response.read()
if hashlib.sha256(key).hexdigest() != '8b2a587ffd672c4687e7581dad4b2f6c1bb2ad6b480cd9771ba2ff48e0b8c75d':
    raise SystemExit('LLVM key checksum mismatch')
pathlib.Path('/usr/share/keyrings/llvm.asc').write_bytes(key)
pathlib.Path('/etc/apt/sources.list.d/llvm.list').write_text(
    'deb [signed-by=/usr/share/keyrings/llvm.asc] https://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-18 main\n')
PY

FROM llvm AS mergen
ARG TARGETARCH
ARG WITH_MERGEN=1
ARG MERGEN_COMMIT=199805706ac00e156cc7e2a53ccc647c380f1786
RUN <<'SH'
set -eu
[ "$WITH_MERGEN" = 1 ] || exit 0
apt-get update
apt-get install -y --no-install-recommends ca-certificates cmake g++ git make llvm-18-dev clang-18 zlib1g-dev libzstd-dev
SH
RUN <<'SH'
set -eu
mkdir -p /out/opt/peelback/tools /out/usr/share/licenses
[ "$WITH_MERGEN" = 1 ] || exit 0
git init -q /src
git -C /src fetch -q --depth 1 https://github.com/NaC-L/Mergen.git "$MERGEN_COMMIT"
git -C /src checkout -q FETCH_HEAD
# An include that nothing uses and that only compiles on x86. THIRD_PARTY.md names this change.
sed -i '/#include <immintrin.h>/d' /src/lifter/semantics/Semantics.ipp
# Link the LLVM parts into the program instead of shipping the shared library of all of LLVM.
sed -i -e 's/if(LLVM_LINK_LLVM_DYLIB)/if(FALSE)/' \
    -e 's/${LLVM_AVAILABLE_LIBS})/LLVMPasses LLVMIRReader LLVMBitWriter LLVMipo)/' /src/cmake/FindLLVM-Wrapper.cmake
cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release -DBUILD_WITH_ZYDIS=ON -DCMKR_SKIP_GENERATION=ON \
    -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
    -DCMAKE_CXX_FLAGS_RELEASE='-O1 -DNDEBUG' -DCMAKE_EXE_LINKER_FLAGS=-Wl,--as-needed
cmake --build /build --target lifter --parallel 3
install -D -s /build/lifter /out/opt/peelback/tools/mergen/lifter
licenses=/out/usr/share/licenses/mergen
install -D -m 0644 /src/LICENSE $licenses/LICENSE
for name in linux-pe zydis magic_enum; do
    install -D -m 0644 /build/_deps/$name-src/LICENSE* $licenses/$name
done
install -m 0644 /build/_deps/zydis-src/dependencies/zycore/LICENSE $licenses/zycore
install -m 0644 /usr/share/doc/llvm-18-dev/copyright $licenses/llvm
SH

# sogen is the emulator that vmpunpack drives, from the fork that carries the unpack hooks.
FROM llvm AS vmpunpack
ARG WITH_VMPUNPACK=1
ARG SOGEN_COMMIT=d3b0a45491a5583ec5705002d9abd6453816425f
RUN <<'SH'
set -eu
[ "$WITH_VMPUNPACK" = 1 ] || exit 0
apt-get update
apt-get install -y --no-install-recommends ca-certificates clang-18 g++ git make ninja-build pkg-config zstd
pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: cmake==3.31.6
SH
RUN <<'SH'
set -eu
[ "$WITH_VMPUNPACK" = 1 ] || exit 0
git init -q /src
cd /src
git remote add origin https://github.com/milk-analyzer/sogen.git
git fetch -q --depth 1 origin "$SOGEN_COMMIT"
git checkout -q FETCH_HEAD
for name in unicorn reflect flatbuffers base64 minidump_cpp Vulkan-Headers CLI11 capstone zstd googletest; do
    git submodule update -q --init --depth 1 "deps/$name"
done
SH
RUN <<'SH'
set -eu
mkdir -p /out/opt/peelback/tools /out/usr/share/licenses
[ "$WITH_VMPUNPACK" = 1 ] || exit 0
cd /src
# The worker has no screen or sound, so SDL is neither needed nor built. THIRD_PARTY.md names this change too.
sed -i '/The SDL3 submodule (deps\/SDL) is required/d' src/windows-emulator/CMakeLists.txt
sed -i 's/^#error "No host UI backend.*/        return std::make_unique<null_ui_backend>();/' \
    src/windows-emulator/ui_backends/default_ui_backend.cpp
# clang 18 does not know this CPU feature name. It sits in the KVM backend, which the worker cannot use.
sed -i 's/__builtin_cpu_supports("clflushopt")/false/' src/backends/kvm-emulator/kvm_x86_64_emulator.cpp
# The dump goes into the working folder of the run, not into a fixed C:\dumps. THIRD_PARTY.md names this change.
sed -i 's/C:\\\\dumps\\\\//g' src/windows-emulator/windows_emulator.cpp
grep -q '"unpacked.meta"' src/windows-emulator/windows_emulator.cpp
cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
    -DSOGEN_ENABLE_SDL3=OFF -DSOGEN_USE_SYSTEM_SDL3=OFF -DSOGEN_ENABLE_RUST_CODE=OFF -DSOGEN_ENABLE_LTO=OFF -DSOGEN_ENABLE_AVX2=OFF
cmake --build /build --target analyzer unicorn-emulator --parallel 3
mkdir -p /out/opt/peelback/tools/sogen
cp /build/artifacts/analyzer /build/artifacts/*.so /out/opt/peelback/tools/sogen/
strip /out/opt/peelback/tools/sogen/*
# The downloaded root has no api-set.bin. The emulator carries the same table, but as zlib data it cannot read.
python - <<'PY'
import pathlib, re, zlib
header = pathlib.Path('src/windows-emulator/apiset/default_apiset.hpp').read_text()
array = header.split('apiset_w11[] = {')[1].split('}')[0]
pathlib.Path('/tmp/api-set').write_bytes(zlib.decompress(bytes(int(b, 16) for b in re.findall('0x[0-9A-Fa-f]{2}', array))))
PY
zstd -q -19 /tmp/api-set -o /out/opt/peelback/tools/sogen/api-set.bin
for file in $(find LICENSE deps -maxdepth 2 -type f \( -iname 'license*' -o -iname 'copying*' \)); do
    install -D -m 0644 "$file" "/out/usr/share/licenses/sogen/$file"
done
SH

# NoVmp runs the protector's handlers as native x86-64 code, so only the amd64 image has it.
# GCC lays out a structure of linux-pe wrongly, hence clang. The build takes about half an hour on an emulated CPU.
FROM llvm AS novmp
ARG TARGETARCH
ARG WITH_NOVMP=1
ARG NOVMP_COMMIT=6c23c9a335f70e8d5ed6299668fd802f2314c896
RUN <<'SH'
set -eu
[ "$WITH_NOVMP" = 1 ] && [ "$TARGETARCH" = amd64 ] || exit 0
apt-get update
apt-get install -y --no-install-recommends ca-certificates clang-18 cmake g++ git make
git init -q /src
git -C /src fetch -q --depth 1 https://github.com/can1357/NoVmp.git "$NOVMP_COMMIT"
git -C /src checkout -q FETCH_HEAD
git -C /src submodule update -q --init --recursive
SH
RUN <<'SH'
set -eu
mkdir -p /out/opt/peelback/tools /out/usr/share/licenses
[ "$WITH_NOVMP" = 1 ] && [ "$TARGETARCH" = amd64 ] || exit 0
# The worker's system call filter lets NoVmp start no threads, so VTIL transforms one block after another.
# Its serial loop upstream returns after the first block, hence the edit.
sed -i 's/return worker( \*it );/worker( *it );/' /src/VTIL-Core/VTIL-Common/util/transform_parallel.hpp
grep -q '^[[:space:]]*worker( \*it );' /src/VTIL-Core/VTIL-Common/util/transform_parallel.hpp
# The sources predate the toolchain and miss this include.
cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
    -DCMAKE_CXX_FLAGS='-include utility -DVTIL_USE_PARALLEL_TRANSFORM=false' -DCMAKE_EXE_LINKER_FLAGS=-static -DLLVM_TARGETS_TO_BUILD='AArch64;X86'
cmake --build /build --target NoVmp --parallel 3
binary=$(find /build -type f -name NoVmp -perm -111 -print -quit)
install -D "$binary" /out/opt/peelback/tools/novmp/NoVmp
strip /out/opt/peelback/tools/novmp/NoVmp
# NoVmp itself and every library linked into it.
cd /
for file in $(find src build/_deps -type f \( -iname 'license*' -o -iname 'copying*' \)); do
    install -D -m 0644 "$file" "/out/usr/share/licenses/novmp/$file"
done
SH

FROM ${BASE}
WORKDIR /opt/peelback
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends libarchive13 libseccomp2 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: -r requirements.txt
ARG TARGETARCH
RUN python - "$TARGETARCH" <<'PY'
import hashlib, io, pathlib, sys, tarfile, time, urllib.request
arch = sys.argv[1]
expected = {
    'amd64': 'a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad',
    'arm64': 'e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8',
}[arch]
package = f'upx-5.3.1-{arch}_linux'
url = f'https://github.com/upx/upx/releases/download/v5.3.1/{package}.tar.xz'
for attempt in range(4):
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
        break
    except OSError:  # A busy server answers a little later.
        if attempt == 3:
            raise
        time.sleep(5)
if hashlib.sha256(data).hexdigest() != expected:
    raise SystemExit('UPX checksum mismatch')
with tarfile.open(fileobj=io.BytesIO(data)) as archive:
    target = pathlib.Path('/usr/local/bin/upx')
    target.write_bytes(archive.extractfile(f'{package}/upx').read())
    target.chmod(0o755)
    license = pathlib.Path('/usr/share/licenses/peelback/upx')
    license.mkdir(parents=True, exist_ok=True)
    license.joinpath('LICENSE').write_bytes(archive.extractfile(f'{package}/LICENSE').read())
    license.joinpath('COPYING').write_bytes(archive.extractfile(f'{package}/COPYING').read())
PY
COPY --from=ilspy /out/ /
COPY --from=jsrun /out/ /
COPY --from=mergen /out/ /
COPY --from=novmp /out/ /
COPY --from=vmpunpack /out/ /
# The job queue is the only writable path shared between the web and worker containers.
RUN install -d -o 65532 -g 65532 -m 0700 /jobs /jobs/inbox /jobs/claimed /jobs/done /jobs/cancel
# The volume with the downloaded Windows files takes its owner from this folder.
RUN install -d -o 65532 -g 65532 -m 0755 /opt/peelback/vmpunpack-root
COPY . .
USER 65532:65532
# A tool that lacks a library must fail the build, not the first job.
RUN python -B -s unpack.py --check-deps && upx --version && ! find tools -type f -perm -111 -exec ldd {} + | grep 'not found'
EXPOSE 8275
CMD ["/usr/local/bin/python", "-I", "-B", "/opt/peelback/review/serve.py"]
