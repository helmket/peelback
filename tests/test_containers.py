import base64
import bz2
import gzip
import io
import json
import lzma
import os
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

from unpack_formats import (MAX_NAME, MEI_MAGIC, FormatError, Notes, archive_members, auto_base64, auto_hex, decode_stream,
                            detect_format, find_archive, find_libarchive, lock_of, passwords_to_try, SAMPLE_PASSWORDS)
from unpack_start import Start
from unpack_triage import packer_evidence
from unpack_wrappers import extract_asar, extract_pyinstaller


class ContainerTests(unittest.TestCase):
    def test_legacy_tar_without_magic(self):
        header = bytearray(tarfile.TarInfo("hello").tobuf())
        header[257:] = bytes(255)
        header[148:156] = b" " * 8
        header[148:156] = b"%06o\0 " % sum(header)
        self.assertEqual(detect_format(bytes(header)), "tar")
        self.assertEqual(detect_format(tarfile.TarInfo("MZtools.txt").tobuf()), "tar")

    def test_lzma_streams_without_a_container(self):
        for data in (b"MZ" * 40, b""):
            packed = lzma.compress(data, format=lzma.FORMAT_ALONE)
            self.assertEqual((detect_format(packed), decode_stream(packed, "lzma-alone", 80)), ("lzma-alone", data))
        self.assertEqual(detect_format(b"]\0\0 some text that is no stream"), "unknown")

    def test_unfinished_seven_zip_header_is_not_an_empty_archive(self):
        magic = b"7z\xbc\xaf\x27\x1c\0\4"
        start = struct.pack("<QQI", 5, 20, 0)
        for blob in (magic + bytes(24), magic + struct.pack("<I", zlib.crc32(start)) + start + b"hello"):
            with self.assertRaisesRegex(FormatError, "7-Zip"):
                list(archive_members(blob, "7z", 1024, None, []))

    def test_incompatible_libarchive(self):
        with patch("unpack_formats.c.CDLL", return_value=object()), self.assertRaisesRegex(FormatError, "libarchive"):
            list(archive_members(b"!<arch>\n", "ar", 1024, None, [], Path("other")))

    def test_managed_resource_images_preserve_original_bytes(self):
        from tests.test_recovery import DotNetTests, PROGRAM
        from unpack import PE
        from unpack_dotnet import inspect_dotnet

        resources = {"plain": PROGRAM, "gzip": gzip.compress(PROGRAM), "deflate": zlib.compress(PROGRAM)[2:-4],
                     "base64": base64.b64encode(PROGRAM), "reverse": PROGRAM[::-1]}
        image = DotNetTests.assembly(self, resources)
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder)
            report = inspect_dotnet(image, PE.parse(image), stage=stage)
            recovered = report["embedded_images"] + report["inflated"]
            self.assertEqual({item["resource"]: (stage / item["path"]).read_bytes() for item in recovered},
                             dict.fromkeys(resources, PROGRAM))

    def test_concatenated_limits_and_padding(self):
        payload = os.urandom(80000) + bytes(1100000)
        for kind, pack in (("xz", lzma.compress), ("bzip2", bz2.compress)):
            with self.subTest(kind=kind):
                stream = pack(payload) + (bytes(4) if kind == "xz" else b"") + pack(b"end")
                self.assertEqual(decode_stream(stream, kind, len(payload) + 3), payload + b"end")
                for invalid, limit in [(stream, len(payload)), (stream[:-3], len(payload) + 3),
                                       (stream + b"\0", len(payload) + 3)]:
                    with self.assertRaises(FormatError):
                        decode_stream(invalid, kind, limit)

    def test_sfx_and_invalid_zip_entry(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("bad", b"one")
            archive.writestr("ok", b"two")
        data = bytearray(stream.getvalue())
        data[33] |= 6  # Reserved DEFLATE block type in first member.
        blob = b"MZ" + bytes(512) + data
        self.assertEqual(detect_format(blob), "zip")
        settings = b"Ignore this decoy PK\x03\x04 in SFX settings."
        self.assertEqual(find_archive(settings + data + bytes(7)), len(settings))
        warnings = []
        self.assertEqual(list(archive_members(blob, "zip", 1024, None, warnings)), [("ok", b"two")])
        self.assertIn("bad", warnings[0])
        odd = stream.getvalue().replace(b"bad", b"\0ad")
        self.assertEqual(list(archive_members(odd, "zip", 1024, None, [])), [("_ad", b"one"), ("ok", b"two")])
        cut = stream.getvalue()[:-2] + b"\x08\0short"
        warnings = []
        self.assertEqual(len(list(archive_members(cut, "zip", 1024, None, warnings))), 2)
        self.assertIn("comment is truncated", warnings[0])
        self.assertEqual(detect_format(b"MZ" + b"PK\x05\x06" + bytes(40)), "pe")
        # A directory so large that it would start before the file.
        damaged = stream.getvalue()[:-10] + b"\xff\xff\xff\x7f" + stream.getvalue()[-6:]
        with self.assertRaises(FormatError):
            list(archive_members(damaged, "zip", 1024, None, []))

    def test_zip_archive_comment_can_contain_the_end_signature(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("test.txt", b"hello")
            archive.comment = b"See the notes about PK\x05\x06"
        data = b"MZ stub" + stream.getvalue()
        self.assertEqual(detect_format(data), "zip")
        self.assertEqual(list(archive_members(data, "zip", 5, None, [])), [("test.txt", b"hello")])
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("test.txt", b"hello")
            archive.comment = b"x" * 65535
        self.assertEqual(list(archive_members(stream.getvalue() + bytes(7), "zip", 5, None, [])),
                         [("test.txt", b"hello")])

    def test_every_zip_archive_in_a_file_is_read(self):
        def archive_of(comment=b"", **files):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                for name, data in files.items():
                    archive.writestr(name, data)
                archive.comment = comment
            return stream.getvalue()

        def with_zip64(data):
            end = data.index(b"PK\x05\x06")
            count, size, offset = struct.unpack_from("<HII", data, end + 10)
            return (data[:end] + b"PK\x06\x06" + struct.pack("<Q2H2I4Q", 44, 45, 45, 0, 0, count, count, size, offset) +
                    b"PK\x06\x07" + struct.pack("<IQI", 0, end, 1) +
                    b"PK\x05\x06" + struct.pack("<4H2IH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0))

        one, two, empty = archive_of(a=b"1"), archive_of(b=b"2"), archive_of()
        nested = archive_of(inner=one)
        both = io.BytesIO(one)
        with zipfile.ZipFile(both, "a") as archive:
            archive.writestr("b", b"2")
        fake = b"PK\x05\x06" + struct.pack("<4H2IH", 0, 0, 1, 1, 46, 7, 0)
        for data, names, notes in (
                (one + two, "ba", "more than one"), (one + b"junk" + two + empty, "ba", "more than one"),
                (archive_of(two, a=b"1"), "ba", "more than one"), (archive_of(empty, a=b"1"), "a", "more than one"),
                (with_zip64(one) + two, "ba", "more than one"), (one + with_zip64(two), "ba", "more than one"),
                (with_zip64(one), "a", ""), (archive_of(z=b"0", i=one, y=bytes(200))[:-250], "a", "may be cut off"), (one + fake, "a", "Damaged ZIP directory"), (both.getvalue(), "ab", ""), (nested, ["inner"], ""), (empty, "", ""),
                (one * 40, "a" * 33, "more ZIP end records than")):
            with self.subTest(names=names, notes=notes):
                warnings = []
                found = [name for name, _ in archive_members(data, "zip", 1 << 20, None, warnings)]
                self.assertEqual([name.rpartition("/")[2] for name in found], list(names))
                self.assertEqual(len(set(found)), len(found))
                self.assertIn(notes, " ".join(warnings))
                self.assertEqual(bool(warnings), bool(notes))
        # Info-ZIP writes times into the local header that the directory does not repeat.
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            info = zipfile.ZipInfo("é.zip")
            info.extra = b"UT\x40\0" + bytes(64)
            archive.writestr(info, one)
            info.extra = b""  # Only the directory is written after this.
        warnings = []
        self.assertEqual(list(archive_members(stream.getvalue(), "zip", 1 << 20, None, warnings)), [("é.zip", one)])
        self.assertEqual(warnings, [])
        # Behind the settings of a self-extractor, the first archive is where the reading starts.
        for data, start in ((one, 6), (one + two, 6), (two + one + empty, 6), (with_zip64(one) + two, 6), (one + fake, 6), (empty, 0)):
            self.assertEqual(find_archive(b"Config" + data), start)
        with self.assertRaisesRegex(FormatError, "Damaged ZIP directory"):
            list(archive_members(one[:-22] + fake, "zip", 1 << 20, None, []))

    def test_zip_dos_directory_and_split_archive(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            folder = zipfile.ZipInfo("dir")
            folder.create_system, folder.external_attr = 0, 0x10
            archive.writestr(folder, b"")
            archive.writestr("dir/file", b"")
            hidden = zipfile.ZipInfo("hidden")  # A program can be marked as a folder to be overlooked.
            hidden.create_system, hidden.external_attr = 0, 0x10
            archive.writestr(hidden, b"MZ")
        data = stream.getvalue()
        for blob, lost in ((data, []), (data[:-18] + b"\x01\0" + data[-16:], ["zip"])):
            missing, warnings = [], []
            self.assertEqual(list(archive_members(blob, "zip", 9, None, warnings, None, missing)), [("dir/file", b""), ("hidden", b"MZ")])
            self.assertEqual((missing, len(warnings)), (lost, len(lost)))

    def test_missing_and_empty_gzip(self):
        self.assertEqual(decode_stream(gzip.compress(b""), "gzip", 0), b"")
        with self.assertRaisesRegex(FormatError, "gzip header"):
            decode_stream(b"", "gzip", 0)

    def test_multiple_candidates_and_weak_label(self):
        self.assertEqual(detect_format(b"MZhelp for UPX!"), "pe")
        pe = SimpleNamespace(sections=[SimpleNamespace(name=n) for n in (".MPRESS1", ".MPRESS2", ".aspack")])
        labels = {x["family"]: x["confidence"] for x in packer_evidence(b"", pe)}
        self.assertEqual(labels, {"MPRESS": "corroborated", "ASPack": "tentative"})

    def test_archive_signatures(self):
        for magic, kind in [(b"070701", "cpio"), (b"xar!", "xar"), (b"MSCF" + bytes(4), "cab"),
                            (b"!<arch>\n", "ar")]:
            self.assertEqual(detect_format(magic), kind)

    def test_encrypted_zip_opens_with_a_given_or_a_usual_sample_password(self):
        classic = base64.b64decode(  # The password of both is "infected".
            b"UEsDBBQAAQAAALQjml2TaIS8EwAAAAcAAAAFAAAAYS50eHThGKPi4tltdJPiJxkgtSg6ApaUUEsBAj8DFAABAAAAtCOaXZNohLwT"
            b"AAAABwAAAAUAJAAAAAAAAAAggKSBAAAAAGEudHh0CgAgAAAAAAABABgAPhO+AiSV3QEAAAAAAAAAAAAAAAAAAAAAUEsFBgAAAAAB"
            b"AAEAVwAAADYAAAAAAA==")
        aes = base64.b64decode(
            b"UEsDBDMAAQBjALQjml0AAAAAIwAAAAcAAAAFAAsAYS50eHQBmQcAAgBBRQMAAFGfC9PqVU2xi92oIyYIjZOvPtdomFRPzYBkWtPs"
            b"hOLGXS4UUEsBAj8DMwABAGMAtCOaXQAAAAAjAAAABwAAAAUALwAAAAAAAAAggKSBAAAAAGEudHh0CgAgAAAAAAABABgAPhO+AiSV"
            b"3QEAAAAAAAAAAAAAAAAAAAAAAZkHAAIAQUUDAABQSwUGAAAAAAEAAQBiAAAAUQAAAAAA")
        with patch("unpack_formats.find_libarchive", return_value=None):
            locks = set()
            self.assertEqual(list(archive_members(aes, "zip", 1024, b"infected", [], locks=locks)), [])
            self.assertEqual(locks, {"unsupported"})
        # The password asked for is often that of an outer archive, so the usual ones are still tried.
        for blob in (classic, aes)[:1 if find_libarchive(None) is None else 2]:
            for password, usual, expected in ((None, True, [("a.txt", b"hello a")]), (b"other", True, [("a.txt", b"hello a")]),
                                              (b"other", False, []), (b"infected", False, [("a.txt", b"hello a")])):
                with self.subTest(size=len(blob), password=password, usual=usual), \
                        patch("unpack_formats.SAMPLE_PASSWORDS", SAMPLE_PASSWORDS if usual else ()):
                    warnings, lost, locks = [], [], set()
                    self.assertEqual(list(archive_members(blob, "zip", 1024, password, warnings, None, lost, locks)), expected)
                    self.assertEqual((len(warnings), lost, locks), (0, [], set()) if expected else (1, ["zip"], {"password"}))

        if find_libarchive(None) is not None:
            # Members with the same name, or with one that the system spells differently, are still members of their own.
            at = aes.index(b"PK\x01\x02")
            local, central = aes[:at], aes[at:aes.index(b"PK\x05\x06")]
            offset = central.index(b"a.txt") - 4
            twice = central + central[:offset] + struct.pack("<I", at) + central[offset + 4:]
            twice += struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 2, 2, len(twice), 2 * at, 0)
            for name in ("a.txt", "\u00e9.tx"):
                blob = (local * 2 + twice).replace(b"a.txt", name.encode())
                if name != "a.txt":  # The flag for UTF-8 names.
                    blob = blob.replace(b"PK\x03\x04\x33\0\1\0", b"PK\x03\x04\x33\0\1\x08")
                    blob = blob.replace(b"\x33\0\1\0c\0", b"\x33\0\1\x08c\0")
                warnings = []
                self.assertEqual(list(archive_members(blob, "zip", 1024, None, warnings)), [(name, b"hello a")] * 2)
                self.assertEqual(warnings, [])
            # What one member lacks does not cost the other.
            for start in (2 * at - 40, 10 ** 9):  # Its contents or its header lie outside the archive.
                warnings, lost = [], []
                broken = blob.replace(struct.pack("<I", at), struct.pack("<I", start))
                self.assertEqual(list(archive_members(broken, "zip", 1024, None, warnings, None, lost)), [(name, b"hello a")])
                self.assertEqual((len(warnings), lost), (1, ["zip"]))

        self.assertEqual(passwords_to_try("\u00e9".encode()), (b"\xc3\xa9", b"\x82", b"\xe9", *SAMPLE_PASSWORDS))
        # A wrong password that passes the one-byte check of the format gives garbage.
        chance = next(word for word in (b"%d" % n for n in range(4096)) if zipfile._ZipDecrypter(word)(classic[35:47])[11] == 0xbc)
        warnings = []
        with patch("unpack_formats.SAMPLE_PASSWORDS", ()):
            self.assertEqual(list(archive_members(classic, "zip", 1024, chance, warnings)), [])
        self.assertIn("bad password", warnings[0])

    def test_only_encryption_makes_a_member_locked(self):
        def members(blob, limit=1024):
            warnings, locks = [], set()
            self.assertEqual(list(archive_members(blob, "zip", limit, None, warnings, locks=locks)), [])
            self.assertEqual(len(warnings), 1)
            return warnings[0], locks

        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("bad password, header is encrypted.iso", b"hello")
        plain = stream.getvalue()
        central = plain.index(b"PK\x01\x02")
        self.assertEqual(members(plain, 2)[1], set())
        for flags, method, locks in ((0, 97, set()), (1, 97, set()), (0x41, 0, {"unsupported"}), (1, 0, {"password"})):
            blob = bytearray(plain)
            for place in (6, central + 8):
                struct.pack_into("<HH", blob, place, flags, method)
            with self.subTest(flags=flags, method=method):
                self.assertEqual(members(bytes(blob))[1], locks)
        for message, lock in (("Incorrect passphrase", "password"), ("Passphrase required for this entry", "password"),
                              ("The archive header is encrypted, but currently not supported", "unsupported"),
                              ("Reading encrypted data is not currently supported", "unsupported"),
                              ("RAR encryption support unavailable.", "unsupported"),
                              ("Crypto codec not supported yet (ID: 0x6F10701)", "unsupported"), ("Truncated ZIP file data", None)):
            self.assertEqual(lock_of(message), lock)

    @unittest.skipUnless(find_libarchive(None), "libarchive unavailable")
    def test_ar_member(self):
        header = f"{'hello/':16}{0:<12}{0:<6}{0:<6}{'100644':8}{4:<10}\x60\n".encode()
        data = b"!<arch>\n" + header + b"test"
        self.assertEqual(list(archive_members(data, "ar", 100, None, [])), [("hello", b"test")])

    @unittest.skipUnless(find_libarchive(None), "libarchive unavailable")
    def test_cpio_keeps_data_stored_on_the_last_hardlink_header(self):
        data = bytearray()
        for inode, name, links, contents in ((1, b"first\0", 2, b""), (1, b"second\0", 2, b"kept"),
                                             (0, b"TRAILER!!!\0", 1, b"")):
            fields = (inode, 0o100644, 0, 0, links, 0, len(contents), 0, 0, 0, 0, len(name), 0)
            data += b"070701" + b"".join(b"%08x" % field for field in fields) + name
            data += bytes(-len(data) % 4) + contents
            data += bytes(-len(data) % 4)
        self.assertIn(("second", b"kept"), list(archive_members(bytes(data), "cpio", 4, None, [])))

    @unittest.skipUnless(find_libarchive(None), "libarchive unavailable")
    def test_concatenated_cabinets(self):
        def cabinet(name, data):
            file = struct.pack("<IIHHHH", len(data), 0, 0, 0, 0, 0) + name + b"\0"
            block_at = 36 + 8 + len(file)
            block = struct.pack("<IHH", 0, len(data), len(data)) + data
            header = struct.pack("<4s5IBB5H", b"MSCF", 0, block_at + len(block), 0, 44, 0, 3, 1, 1, 1, 0, 0, 0)
            return header + struct.pack("<IHH", block_at, 1, 0) + file + block

        data = cabinet(b"one.txt", b"one") + cabinet(b"two.txt", b"two")
        members = [("one.txt", b"one"), ("two.txt", b"two")]
        self.assertEqual(list(archive_members(data, "cab", 1024, None, [])), members)
        signature = b"\x30\x82" + struct.pack(">H", 300) + bytes(range(1, 151)) * 2 + bytes(4)
        self.assertEqual(list(archive_members(data + signature, "cab", 1024, None, [])), members)
        self.assertEqual(find_archive(b"Settings" + data), 8)
        self.assertEqual(find_archive(b"Settings" + data[:60]), 0)

    @unittest.skipUnless(find_libarchive(None), "libarchive unavailable")
    def test_xar_members_come_without_padding(self):
        files, heap = "", b""
        for number, (name, data) in enumerate((("a", b"1"), ("b", b"2"), ("c", b"3" * 50))):
            files += (f"<file id='{number}'><data><length>{len(data)}</length><offset>{len(heap)}</offset><size>{len(data)}</size>"
                      f"<encoding style='application/octet-stream'/></data><type>file</type><name>{name}</name></file>")
            heap += data
        contents = f"<xar><toc>{files}</toc></xar>".encode()
        packed = zlib.compress(contents)
        data = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(packed), len(contents), 0) + packed + heap
        self.assertEqual(list(archive_members(data, "xar", 100, None, [])), [("a", b"1"), ("b", b"2"), ("c", b"3" * 50)])

    def test_data_behind_an_archive_is_a_member(self):
        packed, tape = io.BytesIO(), io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("a", b"1")
        with tarfile.open(fileobj=tape, mode="w") as archive:
            info = tarfile.TarInfo("a")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"1"))
        program, listed = b"MZ" + bytes(100) + b"end", [("a", b"1")]
        cpio = b"".join(b"070701" + b"".join(b"%08x" % field for field in (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0)) +
                        name + bytes(-(110 + len(name)) % 4) + data + bytes(-len(data) % 4)
                        for name, mode, data in ((b"a\0", 0o100644, b"1"), (b"TRAILER!!!\0", 0, b"")))
        for kind, data in (("zip", packed.getvalue()), ("tar", tape.getvalue()), ("cpio", cpio)):
            if kind == "cpio" and not find_libarchive(None):
                continue
            with self.subTest(kind=kind):
                found = lambda data, **options: list(archive_members(data, kind, 1 << 20, None, [], **options))
                self.assertEqual(found(data + bytes(1000)), listed)
                self.assertEqual(found(data + bytes(8) + program), [*listed, ("data-behind-the-archive.bin", program)])
                self.assertEqual(found(data + program, beyond=False), listed)
                lost, much = [], program * 1000  # More than Python searches for the end of a ZIP.
                self.assertEqual(found(data + much, lost=lost), [*listed, ("data-behind-the-archive.bin", much)])
                self.assertEqual(found(data + bytes(100_000), lost=lost, beyond=False), listed)
                self.assertEqual(lost, [])
        empty = b"PK\5\6" + bytes(18)
        self.assertEqual(list(archive_members(empty + much, "zip", 1 << 20, None, [])), [("data-behind-the-archive.bin", much)])
        for chance in (bytes(range(1, 19)), bytes(40)):
            self.assertEqual(list(archive_members(packed.getvalue() + much + b"PK\5\6" + chance + program, "zip", 1 << 20, None, notes := [])),
                             [*listed, ("data-behind-the-archive.bin", much + b"PK\5\6" + chance + program)])
            self.assertEqual(len(notes), 1)
        for comment in (b"PK\5\6", b"PK\5\6" + bytes(range(1, 19))):
            data = empty[:-2] + struct.pack("<H", len(comment)) + comment + much + b"PK\5\6" + much
            self.assertEqual(list(archive_members(data, "zip", 1 << 20, None, [])),
                             [("data-behind-the-archive.bin", much + b"PK\5\6" + much)])
        one, two = packed.getvalue(), io.BytesIO()
        with zipfile.ZipFile(two, "w") as archive:
            archive.writestr("b", b"2")
        behind = [("data-behind-the-archive.bin", program)]
        for data, expected in (
                (one + program + empty[:8] + b"\1\0\1\0" + empty[12:], [("earlier-zip-1/a", b"1"), *behind]),  # Its one entry has no directory.
                (one + program + empty, [("earlier-zip-1/a", b"1"), *behind]),
                (one + program + two.getvalue(), [("b", b"2"), ("earlier-zip-1/a", b"1"), *behind]),
                (one + program + two.getvalue() + program, [("b", b"2"), ("earlier-zip-1/a", b"1"), *behind, *behind]),
                (one + empty + program, listed + behind),
                (one + program + two.getvalue() + empty[:12] + b"\1" * 8 + bytes(2),  # A last directory that is damaged.
                 [("b", b"2"), ("earlier-zip-1/a", b"1"), *behind]),
                (one[:-2] + struct.pack("<H", len(program)) + program, listed + behind),
                (one[:-2] + struct.pack("<H", 28) + b"An ordinary comment in a ZIP", listed)):
            self.assertEqual(list(archive_members(data, "zip", 1 << 20, None, [])), expected)
        joined = b"settings" + packed.getvalue() + program
        self.assertEqual((find_archive(joined), find_archive(bytes(1 << 17) + joined), detect_format(b"\x7fELF" + joined)), (8, 0, "elf"))

    def test_members_that_only_cost_time_end_at_the_deadline(self):
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("good", b"1")
            archive.writestr("bad", b"some text")
            archive.writestr("later", b"2")
        now = [0]
        with patch("unpack_formats.time.monotonic", lambda: now[0]):
            for data in (packed.getvalue().replace(b"some text", b"SOME TEXT"), packed.getvalue()):
                now[0], members = 0, archive_members(data, "zip", 100, None, [], deadline=1)
                self.assertEqual(next(members), ("good", b"1"))
                now[0] = 2
                with patch.object(zipfile.ZipFile, "open") as opened, self.assertRaisesRegex(FormatError, "took too long"):
                    next(members)
                opened.assert_not_called()

    def test_what_yields_no_member_ends_at_the_deadline_too(self):
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("good", b"1")
        now = [0]
        with patch("unpack_formats.time.monotonic", lambda: now[0]):
            members = archive_members(packed.getvalue() + b"trailing data" * 9, "zip", 100, None, [], deadline=1)
            self.assertEqual(next(members), ("good", b"1"))
            now[0] = 2
            self.assertRaisesRegex(FormatError, "took too long", next, members)
            from tests.test_cli import asar
            blob = asar({"files": {"folder": {"files": {}}, "link": {"link": "folder"}}}, b"")
            self.assertRaisesRegex(FormatError, "took too long", list, archive_members(blob, "asar", 100, None, [], deadline=1))
        with tempfile.TemporaryDirectory() as folder:
            self.assertTrue(extract_asar(blob, Path(folder), warnings := [], deadline=0)["limit_reached"])
        self.assertIn("took too long", warnings[0])

    def test_zstandard_streams(self):
        one, two = bytes.fromhex("28b52ffd045829000068656c6c6fa36d9f88"), bytes.fromhex("28b52ffd045821000020796f756df6e117")
        try:
            self.assertEqual(decode_stream(one + two, "zstd", 9), b"hello you")
        except FormatError as exc:
            if "support" not in str(exc):  # The libarchive of macOS has no decoder for it.
                raise
            self.skipTest(str(exc))
        for data, limit in ((one, 4), (one[:-5], 100)):
            with self.assertRaises(FormatError):
                decode_stream(data, "zstd", limit)

    def test_incomplete_and_outside_members_are_named(self):
        data = bytes(range(256)) * 64
        stream = zlib.compress(data)[:100]
        toc = b""
        for name, offset in ((b"cut", 0), (b"gone", 10 ** 6)):
            toc += struct.pack(">iIIIbb", 19 + len(name), offset, len(stream), len(data), 1, ord("x")) + name + b"\0"
        cookie = struct.pack(">iiii", len(stream + toc) + 88, len(stream), len(toc), 311) + bytes(64)
        header = json.dumps({"files": {"cut": {"offset": "0", "size": 9}, "gone": {"offset": "99", "size": 1}}}).encode()
        asar = struct.pack("<4I", 4, len(header) + 8, len(header) + 4, len(header)) + header + b"four"
        for extract, blob in ((extract_pyinstaller, stream + toc + MEI_MAGIC + cookie), (extract_asar, asar)):
            with self.subTest(extract=extract.__name__), tempfile.TemporaryDirectory() as folder:
                warnings = []
                item, = extract(blob, Path(folder), warnings)["items"]
                self.assertEqual((item["name"], item["path"], item["incomplete"]), ("cut", "cut.incomplete", True))
                self.assertRegex(warnings[0], "incomplete.*: cut$")
                self.assertRegex(warnings[1], "outside the archive.*: 1$")

    def test_incomplete_members_mark_wrappers_partial(self):
        from tests.test_cli import asar, pyinstaller
        truncated_asar = asar({"files": {"cut": {"offset": "0", "size": 9}}}, b"part")
        dependency = pyinstaller([(b"other:module", b"")]).replace(b"\x01sother:module", b"\x01dother:module")
        for extract, data in ((extract_asar, truncated_asar), (extract_pyinstaller, dependency)):
            with self.subTest(extract=extract.__name__), tempfile.TemporaryDirectory() as folder:
                self.assertTrue(extract(data, Path(folder), [])["members_lost"])

    def test_reading_a_wrapper_ends_at_the_deadline(self):
        from tests.test_cli import asar, pyinstaller
        for extract, data in ((extract_asar, asar({"files": {name: {"offset": "0", "size": 4} for name in "ab"}}, b"part")),
                              (extract_pyinstaller, pyinstaller([(b"a", b"part"), (b"b", b"part")]))):
            with self.subTest(extract=extract.__name__), tempfile.TemporaryDirectory() as folder:
                self.assertEqual(extract(data, Path(folder), [])["extracted_count"], 2)
            with self.subTest(extract=extract.__name__), tempfile.TemporaryDirectory() as folder:
                report = extract(data, Path(folder), warnings := [], deadline=0)
                self.assertTrue(report["limit_reached"])
                self.assertLess(report["extracted_count"], 2)
                self.assertEqual(len(warnings), 1)
                self.assertNotIn("python_library_in_archive", report)  # The rest of the table was not read.

    def test_pyinstaller_cookie_uses_archive_layout(self):
        script = b"print('hello')\n"
        name = b"main.py\0"
        toc = struct.pack(">4IBB", 18 + len(name), 0, len(script), len(script), 0, ord("s")) + name
        for cookie_len in (24, 88):
            fields = struct.pack(">4I", len(script + toc) + cookie_len, len(script), len(toc), 27)
            library = b"python27.dll".ljust(64, b"\0") if cookie_len == 88 else b""
            archive = script + toc + MEI_MAGIC + fields + library
            signed_tail = bytes(80) + MEI_MAGIC  # The tail can contain another copy of the magic.
            with self.subTest(cookie_len=cookie_len), tempfile.TemporaryDirectory() as folder:
                report = extract_pyinstaller(b"MZ" + archive + signed_tail, Path(folder))
                self.assertEqual(report["archive_offset"], 2)
                self.assertEqual(report["archive_size"], len(archive))
                self.assertEqual((Path(folder) / "main.py").read_bytes(), script)

    def test_legacy_encrypted_pyz_is_reported_even_at_output_limit(self):
        contents = b""
        toc = b""
        for name, kind, member in ((b"pyimod00_crypto_key\0", b"m", b"compiled bootstrap"),
                                   (b"PYZ-00.pyz\0", b"z", b"PYZ\0legacy archive")):
            toc += struct.pack(">4IBc", len(name) + 18, len(contents), len(member), len(member), 0, kind) + name
            contents += member
        cookie = MEI_MAGIC + struct.pack(">4I", len(contents + toc) + 88, len(contents), len(toc), 39) + bytes(64)
        with tempfile.TemporaryDirectory() as folder:
            warnings = []
            report = extract_pyinstaller(contents + toc + cookie, Path(folder), warnings, files=0)
            self.assertEqual(report["pyz_status"], "encrypted")
            self.assertTrue(any("PYZ is encrypted" in warning for warning in warnings))

    def test_identified_installers_report_extraction_tools(self):
        msi = bytearray(1024)
        msi[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
        struct.pack_into("<HHH", msi, 26, 3, 0xFFFE, 9)
        msi[512 + 66] = 5
        msi[512 + 80:512 + 96] = bytes.fromhex("84100c0000000000c000000000000046")
        nsis = b"\0" * 4 + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack("<II", 60, 45)
        for blob, kind, tool in (
                (nsis, "nsis", "7-Zip"),
                (b"zlb\x1a\0Inno Setup Setup Data (6.3.0)", "inno-setup", "innoextract"),
                (bytes(msi), "msi", "msiextract")):
            with self.subTest(kind=kind):
                self.assertEqual(detect_format(blob), kind)
                with self.assertRaisesRegex(FormatError, tool):
                    list(archive_members(blob, kind, 1024, None, []))
        msi[512 + 80] = 0  # A generic compound file is not necessarily an installer.
        self.assertEqual(detect_format(bytes(msi)), "unknown")

    def test_asar_reports_members_in_adjacent_directory(self):
        header = b'{"files":{"a":{"unpacked":true,"files":{"native.node":{"size":9}}}}}'
        asar = struct.pack("<4I", 4, len(header) + 8, len(header) + 4, len(header)) + header
        warnings, lost = [], []
        self.assertEqual(list(archive_members(asar, "asar", 1024, None, warnings, lost=lost)), [])
        self.assertRegex(warnings[0], r"\.asar\.unpacked")
        self.assertEqual(lost, ["asar"])

    def test_invalid_asar_member_does_not_hide_a_sibling(self):
        from tests.test_cli import asar
        blob = asar({"files": {"bad": None, "ok": {"offset": "0", "size": 2}}}, b"ok")
        warnings = []
        self.assertEqual(list(archive_members(blob, "asar", 1024, None, warnings)), [("ok", b"ok")])
        self.assertIn("invalid metadata: bad", warnings[0])

    def test_a_long_folder_name_does_not_fill_the_report(self):
        """It counts for every file in the folder, so 300 KB of input could become a report of 130 MB."""
        from tests.test_cli import asar
        files = {f"{number}.txt": {"offset": "0", "size": 1} for number in range(3)}
        blob = asar({"files": {"d" * 200_000: {"files": {"e" * 200_000: {"files": files}}}}}, b"x")
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name in files:
                member = tarfile.TarInfo("d" * 200_000 + "/" + name)
                member.size = 1
                archive.addfile(member, io.BytesIO(b"x"))
        with tempfile.TemporaryDirectory() as folder:
            items = extract_asar(blob, Path(folder), [])["items"]
        for names in ([name for name, _ in archive_members(blob, "asar", 10, None, [])], [item["name"] for item in items],
                      [name for name, _ in archive_members(packed.getvalue(), "tar", 10, None, [])]):
            self.assertEqual([(name.rsplit("/", 1)[1], len(name)) for name in names], [(name, MAX_NAME) for name in files])
            self.assertEqual({Start.archive_path(name) for name in names}, {""})  # Two files could share the cut name.


class TextAndNoteTests(unittest.TestCase):
    def test_encoded_text_over_four_megabytes_is_decoded(self):
        program = b"\x1f\x8b\x08\0" + bytes(4 * 1024 * 1024)
        self.assertEqual(auto_base64(base64.encodebytes(program), len(program)), program)
        self.assertEqual(auto_hex(program.hex().encode(), len(program)), program)
        self.assertIsNone(auto_base64(base64.encodebytes(program), 1024))

    def test_warnings_of_a_crafted_archive_are_capped(self):
        warnings = []
        notes = Notes("ZIP", warnings)
        for number in range(1000):
            notes.append(f"Skipped {number}")
        notes.close()
        self.assertEqual(len(warnings), 33)
        self.assertIn("968 more", warnings[-1])
