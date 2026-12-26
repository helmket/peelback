"""Bounded extractors for PyInstaller MEI archives, Electron ASAR bundles, and PE overlays."""

from hashlib import sha256
import math
from pathlib import Path
import re
import struct
import time
import zlib

from unpack_formats import (ARCHIVE_FORMATS, CONTAINER_GUIDANCE, FormatError, Notes, asar_files, detect_format,
                            find_archive, is_asar, pyinstaller_cookie, short_name)


MAX_WRAPPER_FILES = 512
MAX_WRAPPER_BYTES = 128 * 1024 * 1024
MAX_MEMBER_PATH = 200
MAX_PASSED_OVER = 512 * 1024 * 1024
MIN_PASSED_OVER = 4096
DEVICE_NAMES = {"CON", "PRN", "AUX", "NUL", *(f"{port}{number}" for port in ("COM", "LPT") for number in range(1, 10))}


def safe_member_name(name, limit, fallback):
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name.rstrip(". "))
    if len(name) > limit:
        suffix = Path(name).suffix
        if len(suffix) >= limit:
            suffix = ""
        name = name[:limit - len(suffix)].rstrip(". ") + suffix
    return name or fallback


def _safe_relpath(raw_name):
    parts = [p for p in re.split(r"[\\/]+", raw_name) if p and p not in (".", "..")]
    safe = [safe_member_name(p, 80, "item") for p in parts]
    safe = [f"_{p}" if p.split(".")[0].upper() in DEVICE_NAMES else p for p in safe]
    return Path(*safe) if safe else Path("item.bin")


class MemberBudget:
    """Keep a bounded set of siblings, giving PE candidates first claim on space."""

    def __init__(self, room, count, passed_over=0):
        self.room, self.count, self.passed_over = room, count, passed_over
        self.kept = []
        self.limit = None

    def add(self, blob, item, program=None):
        """Return the limit that cost a member, if any."""
        size = len(blob)
        program = blob[:2] == b"MZ" if program is None else program
        limit = "file" if len(self.kept) >= self.count else "output byte" if size > self.room else None
        if limit and program:
            room = self.room + sum(len(other) for is_program, other, _ in self.kept if not is_program) - size
            slots = self.count - sum(is_program for is_program, _, _ in self.kept) - 1
            if room >= 0 and slots >= 0:
                kept = []
                for entry in self.kept:
                    is_program, other, _ = entry
                    if is_program:
                        kept.append(entry)
                    elif slots and len(other) <= room:
                        kept.append(entry)
                        room -= len(other)
                        slots -= 1
                    else:
                        self.passed_over += max(len(other), MIN_PASSED_OVER)
                self.kept, self.room = kept, room + size
        if size <= self.room and len(self.kept) < self.count:
            self.kept.append((program, blob, item))
            self.room -= size
        else:
            self.passed_over += max(size, MIN_PASSED_OVER)
        self.limit = self.limit or limit
        return limit


class Members:
    """Saves what a wrapper contains. A member that cannot be saved costs a warning and never the report."""

    def __init__(self, label, folder, warnings, limit, files, deadline=math.inf):
        self.label, self.folder, self.deadline = label, folder, deadline
        self.budget = MemberBudget(limit, files)
        self.items, self.total, self.used, self.limited, self.lost = [], 0, set(), False, False
        self.notes = Notes(label, warnings)
        self.warn = self.notes.append

    def _place(self, name, suffix):
        """A path that no other member uses. Different names can become the same one, or name a folder of another."""
        path = _safe_relpath(name)
        base = path.name
        path = path.with_name(base + suffix)
        number = len(self.items)
        while True:
            key, folders = str(path).lower(), set()
            # The length comes first: listing the folders of a path takes quadratic time when a name has thousands.
            if len(key) <= MAX_MEMBER_PATH:
                folders = {str(parent).lower() + "/" for parent in path.parents if parent.name}
                if not {key, key + "/", *(folder[:-1] for folder in folders)} & self.used:
                    self.used |= {key, *folders}
                    return path
            path, number = Path(f"{number:04d}-{base}{suffix}"), number + 1

    def add(self, name, blob, declared=None, ended=True, **details):
        limit = self.budget.add(blob, (short_name(name), declared, ended, details))
        if limit:
            self.leave_out(f"{self.label} {limit} limit reached. Some members were not extracted.")

    def _save(self, name, blob, declared, ended, details):
        incomplete = not ended or declared is not None and len(blob) != declared
        path = self._place(name, ".incomplete" if incomplete else "")
        try:
            (self.folder / path).parent.mkdir(parents=True, exist_ok=True)
            (self.folder / path).write_bytes(blob)
        except OSError as exc:
            self.skip(f"{self.label} member could not be saved: {exc.strerror}")
            return
        self.total += len(blob)
        if incomplete:
            self.skip(f"{self.label} member is incomplete, {len(blob)} bytes were read and {declared} are declared: {name}")
            details["incomplete"] = True
        self.items.append({"name": name, **details, "path": path.as_posix(), "size": len(blob),
                           "sha256": sha256(blob).hexdigest()})

    def skip(self, text):
        """Note a member that the archive holds and the output does not."""
        self.lost = True
        self.warn(text)

    def leave_out(self, text):
        self.limited = True
        self.warn(text)

    def late(self):
        """Whether the time is up. Members that are damaged or passed over cost time, but no output."""
        if time.monotonic() <= self.deadline:
            return False
        self.leave_out(f"Reading the {self.label} archive took too long. Later members were not read.")
        return True

    def report(self, kind, outside, **details):
        for _, blob, (name, declared, ended, metadata) in self.budget.kept:
            self._save(name, blob, declared, ended, metadata)
        if outside:
            self.skip(f"{self.label} members that lie outside the archive were not extracted: {outside}")
        self.notes.close()
        return {"format": kind, **details, **({"limit_reached": True} if self.limited else {}),
                **({"members_lost": True} if self.lost else {}),
                "extracted_count": len(self.items), "total_bytes": self.total, "items": self.items}


def extract_asar(data, out_dir, warnings=None, limit=MAX_WRAPPER_BYTES, files=MAX_WRAPPER_FILES, deadline=math.inf):
    """Extract an Electron ASAR archive into out_dir with strict bounds."""
    if not is_asar(data):
        raise FormatError("Not a valid ASAR archive")
    members = Members("ASAR", out_dir, warnings, limit, files, deadline)
    outside = 0
    view = memoryview(data)
    for name, start, size in asar_files(data, external=members.skip, late=members.late):
        if members.budget.passed_over > MAX_PASSED_OVER:
            break
        if start is None:
            outside += 1
        elif size > limit:
            members.leave_out(f"Skipped ASAR member over output limit: {name}")
        else:
            members.add(name, view[start:start + size], size)
    return members.report("asar", outside)


def extract_pyinstaller(data, out_dir, warnings=None, limit=MAX_WRAPPER_BYTES, files=MAX_WRAPPER_FILES, deadline=math.inf):
    """Locate and extract a PyInstaller MEI CArchive from a PE or overlay."""
    cookie = pyinstaller_cookie(data)
    if cookie is None:
        return None
    archive_start, toc_off, toc_end, cookie_len, pyver = cookie
    pylib = data[toc_end + 24:toc_end + cookie_len].split(b"\0", 1)[0].decode("utf-8", "replace")

    members = Members("PyInstaller", out_dir, warnings, limit, files, deadline)
    cur, outside = archive_start + toc_off, 0
    legacy_key = has_pyz = has_pylib = False
    while cur < toc_end and not members.late():
        if cur + 18 > toc_end:
            members.skip("PyInstaller table of contents ends before the last entry header.")
            break
        entry_len, dpos, dlen, ulen, cflag, tcode = struct.unpack_from(">IIIIBB", data, cur)
        if entry_len < 18 or cur + entry_len > toc_end or cflag not in (0, 1):
            members.skip("PyInstaller table of contents contains an invalid entry.")
            break
        raw_name = data[cur + 18:cur + entry_len].split(b"\x00", 1)[0].decode("utf-8", "replace")
        cur += entry_len
        if dpos + dlen > toc_off:
            outside += 1
            continue
        legacy_key |= tcode in (ord("m"), ord("M")) and raw_name in ("pyimod00_crypto_key", "pyimod00_crypto_key.pyc")
        has_pyz |= tcode == ord("z")
        if pylib and tcode in (ord("b"), ord("n")):
            has_pylib |= raw_name.replace("\\", "/").rsplit("/", 1)[-1].casefold() == pylib.casefold()
        if tcode == ord("o") or members.budget.passed_over > MAX_PASSED_OVER:
            continue
        if tcode == ord("d"):
            members.skip(f"PyInstaller dependency {raw_name} is stored outside this CArchive.")
            continue
        if ulen > limit or not cflag and dlen > limit:
            members.leave_out(f"Skipped PyInstaller member over output limit: {raw_name}")
            continue
        raw_blob = memoryview(data)[archive_start + dpos:archive_start + dpos + dlen]
        ended = True
        if cflag:
            try:
                dec = zlib.decompressobj()
                blob = dec.decompress(raw_blob, limit + 1)
            except zlib.error:
                members.skip(f"Skipped corrupt PyInstaller entry {raw_name}")
                continue
            ended = dec.eof and not dec.unused_data
        else:
            blob = raw_blob
        members.add(raw_name, blob, ulen, ended, type=chr(tcode) if 32 <= tcode < 127 else f"{tcode:#x}",
                    compressed=bool(cflag))
    if legacy_key and has_pyz:
        members.warn("PyInstaller PYZ is encrypted. Use a compatible PyInstaller PYZ extractor with the key.")
    return members.report("pyinstaller", outside, python_version=pyver, pylib=pylib, archive_offset=archive_start,
                          archive_size=toc_end + cookie_len - archive_start,
                          **({"python_library_in_archive": has_pylib} if pylib and (has_pylib or cur >= toc_end) else {}),
                          **({"legacy_pyz_key": True} if legacy_key else {}),
                          **({"pyz_status": "encrypted" if legacy_key else "nested archive"} if has_pyz else {}))


def inspect_pe_overlay(data, pe, stage, warnings, room=MAX_WRAPPER_BYTES, files=MAX_WRAPPER_FILES, deadline=math.inf):
    """Run the PyInstaller and ASAR extractors when matched, then save the PE overlay itself.

    room and files are how much may be written. The extracted files come first, since the overlay is part of the input.
    """
    wrappers = {}
    offset, overlay = pe.appended(data)
    for kind, label, extract, source in (("asar", "ASAR", extract_asar, overlay if is_asar(overlay) else b""),
                                         ("pyinstaller", "PyInstaller", extract_pyinstaller, data)):
        used = sum(item["total_bytes"] for item in wrappers.values())
        count = sum(item["extracted_count"] for item in wrappers.values())
        try:
            found = extract(source, stage / "wrappers" / kind, warnings, min(room, MAX_WRAPPER_BYTES) - used,
                            min(files, MAX_WRAPPER_FILES) - count, deadline) if source else None
        except FormatError as exc:
            warnings.append(f"{label} extraction failed: {exc}")
        else:
            if found:
                wrappers[kind] = found
    if overlay:
        # A PyInstaller archive starts with a compressed member and would pass for a zlib stream.
        kind, begin = next(iter(wrappers), None), 0
        if kind is None:
            begin = find_archive(overlay)
            kind = detect_format(overlay[begin:])
        reason = CONTAINER_GUIDANCE.get(kind)
        if reason:
            warnings.append(reason)
        wrappers["overlay"] = {
            "offset": offset,
            **({"archive_offset": begin} if begin else {}),
            "size": len(overlay),
            "sha256": sha256(overlay).hexdigest(),
            "detected_format": kind,
            **({"reason": reason} if reason else {}),
        }
        used = sum(item["total_bytes"] for item in wrappers.values() if "total_bytes" in item)
        # The contents of an archive are worth more than another copy of it, and they are usually larger.
        needed = len(overlay) * (4 if kind in ARCHIVE_FORMATS and not reason else 1)
        if files > sum(item.get("extracted_count", 0) for item in wrappers.values()) and used + needed <= room:
            (stage / "overlay").mkdir(parents=True, exist_ok=True)
            (stage / "overlay" / "overlay.bin").write_bytes(overlay)
            wrappers["overlay"].update(path="overlay/overlay.bin", extracted_count=1)
        else:
            warnings.append("The data appended to the file was not saved separately because of the output limit.")
    return wrappers
