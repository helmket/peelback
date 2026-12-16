import bz2
import io
import lzma
import os
import unittest
import zipfile
from types import SimpleNamespace

from unpack_formats import FormatError, archive_members, decode_stream, detect_format, find_libarchive
from unpack_triage import packer_evidence


class ContainerTests(unittest.TestCase):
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
        warnings = []
        self.assertEqual(list(archive_members(blob, "zip", 1024, None, warnings)), [("ok", b"two")])
        self.assertIn("bad", warnings[0])
        self.assertEqual(detect_format(b"MZ" + b"PK\x05\x06" + bytes(40)), "pe")

    def test_multiple_candidates_and_weak_label(self):
        self.assertEqual(detect_format(b"MZhelp for UPX!"), "pe")
        pe = SimpleNamespace(sections=[SimpleNamespace(name=n) for n in (".MPRESS1", ".MPRESS2", ".aspack")])
        labels = {x["family"]: x["confidence"] for x in packer_evidence(b"", pe)}
        self.assertEqual(labels, {"MPRESS": "corroborated", "ASPack": "tentative"})

    def test_archive_signatures(self):
        for magic, kind in [(b"070701", "cpio"), (b"xar!", "xar"), (b"MSCF" + bytes(4), "cab"),
                            (b"!<arch>\n", "ar")]:
            self.assertEqual(detect_format(magic), kind)

    @unittest.skipUnless(find_libarchive(None), "libarchive unavailable")
    def test_ar_member(self):
        header = f"{'hello/':16}{0:<12}{0:<6}{0:<6}{'100644':8}{4:<10}\x60\n".encode()
        data = b"!<arch>\n" + header + b"test"
        self.assertEqual(list(archive_members(data, "ar", 100, None, [])), [("hello", b"test")])
