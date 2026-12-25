import io
import os
import struct
import unittest
import zipfile
import zlib
from types import SimpleNamespace
from unittest import mock

from unpack import Region
from unpack_triage import clean_urls, encoded_managed_resource, extract_iocs, fingerprint_pe, loader_signs, packer_evidence


class UrlCleanupTests(unittest.TestCase):
    def test_run_on_strings_are_split_and_trimmed(self):
        self.assertEqual(clean_urls("https://a.example.com/fileshttps://b.example.com/x"),
                         ["https://a.example.com/files", "https://b.example.com/x"])
        self.assertEqual(clean_urls("https://panel.example.ggMulti-instance"), ["https://panel.example.gg"])
        self.assertEqual(clean_urls("https://www.example.comexample-loginExample"), ["https://www.example.com"])

    def test_dictionary_fragments_are_dropped(self):
        for fragment in ("http://.css", "http://according", "http://www.years", "http://www-//W3C//DTD",
                         "http://www.style=", "http://UA-Compatible"):
            self.assertEqual(clean_urls(fragment), [], fragment)

    def test_ordinary_hosts_are_kept(self):
        for url in ("https://example.com/api", "http://10.0.0.5:8080/x", "https://localhost/v1"):
            self.assertEqual(clean_urls(url), [url])

    def test_object_identifiers_are_not_addresses(self):
        blob = b"\0".join([b"1.3.101.112", b"2.16.840.1", b"8.8.4.4", b""])
        iocs = extract_iocs([Region(".rdata", 0x1000, blob, "file", 0)])
        self.assertEqual(iocs["ipv4"], ["8.8.4.4"])


class AppendedDataTests(unittest.TestCase):
    def test_an_archive_behind_settings_is_not_unknown_data(self):
        settings, noise = b";!@Install@!UTF-8!\n" * 4, os.urandom(8192)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("photo.dat", noise)
        start = struct.pack("<QQI", len(noise), 0, 0)
        seven_zip = b"7z\xbc\xaf\x27\x1c\0\4" + struct.pack("<I", zlib.crc32(start)) + start + noise
        cases = [(settings + stream.getvalue(), False), (settings + seven_zip, False), (noise, True),
                 (noise + stream.getvalue(), True), (settings + seven_zip + noise, True), (seven_zip + noise, True)]
        for overlay, unknown in cases:
            pe = SimpleNamespace(cli_rva=0, sections=[], appended=lambda data, part=overlay: (0, part))
            with mock.patch("unpack_triage.resource_items", return_value=[]):
                self.assertEqual(bool(loader_signs(b"", pe, {})), unknown, overlay[:32])

    def test_ordinary_strings_do_not_name_a_packer_or_compiler(self):
        text = b"UPX! VMProtectBegin PECompact2 Oreans Technologies Enigma Protector egui"
        pe = SimpleNamespace(cli_rva=0, sections=[SimpleNamespace(name=".rdata")], missing_sections=(),
                             appended=lambda data: (len(data), b""))
        self.assertEqual(packer_evidence(text, pe), [])
        self.assertEqual(fingerprint_pe(text, pe, [Region(".rdata", 0, text, "file", 0)], []), [])

    def test_codepage_table_requires_matching_index_and_table(self):
        name = "example".encode("utf-16le").ljust(32, b"\0")
        index = struct.pack("<4HI32sHHI", 3, 2, 0, 0, 1, name, 932, 2, 84)
        mapping = bytes(range(256)) * 80
        table = bytes(32) + index + name + mapping
        self.assertFalse(encoded_managed_resource(table))
        self.assertTrue(encoded_managed_resource(bytes(32) + index + bytes(32) + mapping))


if __name__ == "__main__":
    unittest.main()
