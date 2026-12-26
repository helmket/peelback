import gzip
import hashlib
import io
import os
import struct
import unittest
import zipfile
import zlib
from types import SimpleNamespace
from unittest import mock

from tests.test_recovery import CODE, DATA, build_pe
from unpack import PE, Region, gzip_resources, pe_candidates, qml_candidates
from unpack_carve import load_image, pe_at
from unpack_decode import MAX_SCAN, Budget, find_encoded
from unpack_triage import (P256_POINTS, _without_curve_tables, clean_urls, compute_imphash, encoded_managed_resource,
                           exports_to_run, extract_iocs, fingerprint_pe,
                           loader_signs, packer_evidence, parse_pe_imports, parse_pe_resources, parse_tls_callbacks, rich_tool)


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

    def test_addresses_that_tell_nothing_hide_no_other(self):
        noise = b"".join(b"http://www.w3.org/%d\0" % (number % 7000) for number in range(30000))
        region = Region(".rdata", 0x1000, noise + b"http://panel.example.gg/gate.php\0", "file", 0)
        self.assertEqual(extract_iocs([region])["urls"], ["http://panel.example.gg/gate.php"])
        budget = Budget(seconds=-1)
        found = extract_iocs([region], budget=budget)
        self.assertEqual((found["urls"], found["incomplete"]), ([], ["urls"]))

    def test_a_list_that_is_cut_says_so(self):
        for count, incomplete in ((128, None), (129, ["registry", "urls"])):
            text = b"".join(b"http://cdn%d.example.net/a\0HKCU\\Software\\Key%d\0" % (number, number) for number in range(count))
            found = extract_iocs([Region(".rdata", 0x1000, text * 2, "file", 0)])
            self.assertEqual((len(found["urls"]), len(found["registry"]), found.get("incomplete")), (128, 128, incomplete))

    def test_codeview_pdb_path_starts_after_the_age(self):
        blob = b"RSDS" + bytes(16) + struct.pack("<I", 1) + b"C:\\build\\program.PDB\0"
        self.assertEqual(extract_iocs([Region(".rdata", 0x1000, blob, "file", 0)])["pdbs"], [r"C:\build\program.PDB"])


class AppendedDataTests(unittest.TestCase):
    def test_unrecognized_curve_table_markers_do_not_copy_the_section(self):
        blob = P256_POINTS * 4096
        self.assertIs(_without_curve_tables(blob), blob)

    def test_an_archive_behind_settings_is_not_unknown_data(self):
        settings, noise = b";!@Install@!UTF-8!\n" * 4, os.urandom(8192)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("photo.dat", noise)
        start = struct.pack("<QQI", len(noise), 0, 0)
        seven_zip = b"7z\xbc\xaf\x27\x1c\0\4" + struct.pack("<I", zlib.crc32(start)) + start + noise
        signature = struct.pack("<IHH", len(noise) + 10, 0x200, 2) + b"\x30\x82" + noise
        cases = [(settings + stream.getvalue(), False), (settings + seven_zip, False), (noise, True),
                 (bytes(8) + signature + bytes(24), False), (signature + noise, True),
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


def import_section(descriptors):
    """A 32-bit import directory at RVA 0x1000. An int stands for an ordinal."""
    blob, at = bytearray(0x800), 20 * (len(descriptors) + 1)
    for index, (dll, functions) in enumerate(descriptors):
        name, at = at, at + len(dll) + 1
        blob[name:at] = dll.encode() + b"\0"
        values = []
        for function in functions:
            if isinstance(function, int):
                values.append(0x80000000 | function)
                continue
            values.append(0x1000 + at)
            blob[at + 2:at + 2 + len(function)] = function.encode()
            at += len(function) + 3
        struct.pack_into(f"<{len(values) + 1}I", blob, at, *values, 0)
        struct.pack_into("<5I", blob, 20 * index, 0x1000 + at, 0, 0, 0x1000 + name, 0x1000 + at)
        at += 4 * len(values) + 4
    return bytes(blob)


class StaticPartsTests(unittest.TestCase):
    def test_arm64_tls_uses_pe32_plus_addresses(self):
        base = 0x140000000
        tls = struct.pack("<24xQ8xQQ", base + 0x1028, base + 0x1100, 0)
        data = bytearray(build_pe([(b".text", 0x1000, tls, CODE)], wide=True, base=base, directories={9: (0x1000, 40)}))
        struct.pack_into("<H", data, 0x44, 0xAA64)
        self.assertEqual(parse_tls_callbacks(data, PE.parse(data)), [0x1100])
        struct.pack_into("<I", data, 0x58 + 112 + 9 * 8 + 4, 0)  # Windows calls them whatever size the directory has.
        self.assertEqual(parse_tls_callbacks(data, PE.parse(data)), [0x1100])

    def test_carving_ignores_an_undeclared_certificate_directory(self):
        source = bytearray(build_pe([(b".text", 0x1000, b"\xc3", CODE)], directories={4: (0x600, 0x20)}))
        struct.pack_into("<I", source, 0x58 + 92, 4)
        self.assertEqual(pe_at(source + bytes(0x20)), (source, len(source), "file"))

    def test_carving_checks_the_resource_table_after_an_unreadable_import_table(self):
        section = bytearray(0x200)
        struct.pack_into("<H", section, 0x80 + 14, 1)
        source = bytearray(build_pe([(b".rsrc", 0x1000, section, DATA)],
                                   directories={1: (0x1000, 40), 2: (0x1080, 32)}))
        struct.pack_into("<I", source, 0x58 + 224 + 20, 0x2000)
        image = bytes(source[:0x400]).ljust(0x1000, b"\0") + section + bytes(0xE00)
        self.assertEqual(pe_at(image)[2], "loaded image")

    def test_imphash_follows_pefile_for_ordinals_and_repeated_descriptors(self):
        data = build_pe([(b".rdata", 0x1000, import_section([
            ("WS2_32.dll", [115, 4]), ("kernel32.dll", ["Sleep", "Sleep"]), ("kernel32.dll", ["Sleep"]),
            ("comctl32.dll", [17])]), DATA)], directories={1: (0x1000, 100)})
        imports = parse_pe_imports(data, PE.parse(data))
        self.assertEqual(imports["kernel32.dll"], ["Sleep"])
        expected = "ws2_32.wsastartup,ws2_32.connect," + "kernel32.sleep," * 3 + "comctl32.ord17"
        self.assertEqual(compute_imphash(imports), hashlib.md5(expected.encode()).hexdigest())
        self.assertIsNone(compute_imphash({"library.dll": ["Ordinal#Helper"]}))

    def test_bound_addresses_do_not_turn_into_import_names_or_ordinals(self):
        blob = bytearray(0x100)
        struct.pack_into("<5I", blob, 0, 0, 1, 0, 0x1050, 0x1060)
        blob[0x50:0x59] = b"test.dll\0"
        struct.pack_into("<QQQ", blob, 0x60, 0x7FFF00001090, 0xFFFF800000000004, 0)
        blob[0x92:0x98] = b"Sleep\0"
        data = build_pe([(b".rdata", 0x1000, blob, DATA)], wide=True, directories={1: (0x1000, 40)})
        self.assertEqual(parse_pe_imports(data, PE.parse(data)), {"test.dll": []})

    def test_the_limit_for_imports_counts_entries_without_a_name(self):
        # 1,024 descriptors that share 8,192 entries without a name.
        table = 1024 * struct.pack("<5I", 0x7000, 0, 0, 0x6000, 0x7000)
        blob = table.ljust(0x5000, b"\0") + b"a.dll".ljust(0x1000, b"\0") + struct.pack("<I", 0x700000) * 0x2000
        data = build_pe([(b".rdata", 0x1000, blob, DATA)], directories={1: (0x1000, len(table))})
        with mock.patch.object(PE, "file_offset", autospec=True, side_effect=PE.file_offset) as lookup:
            self.assertEqual(parse_pe_imports(data, PE.parse(data)), {"a.dll": []})
        self.assertLess(lookup.call_count, 0x10100)

    def test_rich_tools_are_told_apart_by_build(self):
        self.assertEqual([rich_tool(0x105, build) for build in (24215, 27051, 30148, 33145)],
                         ["VS2015-C++", "VS2017-C++", "VS2019-C++", "VS2022-C++"])
        self.assertEqual((rich_tool(0x83, 30729), rich_tool(0x9D, 40219)), ("VS2008-C", "VS2010-Linker"))

    def test_exports_without_a_name_run(self):
        table = struct.pack("<8xHHIIIIIII", 0, 0, 0, 5, 2, 0, 0x2040, 0, 0)
        exports = table.ljust(0x40, b"\0") + struct.pack("<II", 0x1000, 0x1004)
        data = bytearray(build_pe([(b".text", 0x1000, b"\xc3" * 16, CODE), (b".edata", 0x2000, exports, DATA)],
                                  directories={0: (0x2000, 0x80)}))
        struct.pack_into("<H", data, 0x56, 0x2102)
        self.assertEqual(exports_to_run(bytes(data), PE.parse(data)), ([("#5", 0x1000), ("#6", 0x1004)], 2))

    def test_a_resource_tree_of_shared_directories_is_cut_and_reported(self):
        def directory(count, target):
            return struct.pack("<12xHH", 0, count) + b"".join(struct.pack("<II", 10 + i, target) for i in range(count))
        levels = [0, 16 + 8 * 256, 2 * (16 + 8 * 256), 3 * (16 + 8 * 256)]
        tree = b"".join(directory(256, 0x80000000 | levels[i + 1] if i < 2 else levels[3]) for i in range(3))
        tree += struct.pack("<IIII", 0x1000 + levels[3] + 16, 0x100, 0, 0) + os.urandom(0x100)
        data = build_pe([(b".rsrc", 0x1000, tree, DATA)], directories={2: (0x1000, len(tree))})
        found = parse_pe_resources(data, PE.parse(data))
        self.assertEqual(len(found["rcdata"]), 32)
        self.assertEqual([item["language"] for item in found["rcdata"][:2]], [10, 11])
        self.assertTrue(any("entries of the resource tree" in note for note in found["left_out"]), found["left_out"])

    def test_manifest_permissions_come_from_the_execution_level(self):
        for space in (b"", b' xmlns="urn:schemas-microsoft-com:asm.v2"', b' xmlns="urn:schemas-microsoft-com:asm.v3"'):
            blob = (b'<assembly><!-- <requestedExecutionLevel level="requireAdministrator"/> -->'
                    b'<requestedExecutionLevel' + space + b' level="asInvoker" uiAccess="false"/></assembly>')
            with mock.patch("unpack_triage.resource_items", return_value=[(24, 1, 1033, blob)]):
                manifest = parse_pe_resources(b"", None)["manifest"]
            self.assertEqual((manifest["uac_level"], manifest["ui_access"]), ("asInvoker", "false"))

    def test_a_folded_header_inside_a_section_is_found(self):
        small = bytearray(0x400)
        small[:2], small[4:8] = b"MZ", b"PE\0\0"
        struct.pack_into("<HHIIIHH", small, 8, 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
        struct.pack_into("<H", small, 0x1C, 0x10B)
        struct.pack_into("<II", small, 0x3C, 4, 4)  # e_lfanew, which is the section alignment too, then the file alignment.
        struct.pack_into("<II", small, 0x1C + 56, 0x2000, 0x200)
        struct.pack_into("<8sIIIIIIHHI", small, 0xFC, b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, CODE)
        region = Region(".data", 0x1000, bytes(64) + bytes(small), "file", 0)
        self.assertEqual([item["region_offset"] for _, _, item in pe_candidates([region], [0], Budget())], [64])

    def test_the_time_between_two_results_is_not_search_time(self):
        budget = Budget(seconds=5)
        with mock.patch("unpack_decode.time.monotonic", side_effect=iter(range(0, 1000, 1)).__next__):
            found = budget.timed(iter([1, 2]))
            self.assertEqual(next(found), 1)
            self.assertTrue(budget.spend())
            self.assertEqual((next(found), budget.seconds), (2, 3))

    def test_qml_is_found_until_the_budget_is_used_up(self):
        text = b"import QtQuick\nItem { }\n"
        packed = zlib.compress(text)
        region = Region(".rdata", 0x1000, struct.pack(">I", len(text)) + text + struct.pack(">II", len(packed) + 4, len(text)) +
                        packed, "file", 0)
        self.assertEqual([(kind, plain) for _, _, kind, plain in qml_candidates([region], Budget())],
                         [("qt-plain", text), ("qt-zlib", text)])
        budget = Budget(len(text) + 1)
        self.assertEqual(len(list(budget.timed(qml_candidates([region], budget)))), 1)
        self.assertTrue(budget.exhausted)

    def test_a_key_is_found_past_the_first_search_window(self):
        program = build_pe([(b".text", 0x1000, b"\xc3" * 16, CODE)])
        hidden = bytes(value ^ b"key!"[i % 4] for i, value in enumerate(program))
        data = bytes(MAX_SCAN - 0x20) + hidden
        self.assertEqual([offset for offset, *_ in find_encoded(data, budget=Budget(seconds=120))], [MAX_SCAN - 0x20])

    def test_compressed_resources_share_one_limit(self):
        member = gzip.compress(bytes(0x100000))
        image = bytearray(0x2000)
        resources = (struct.pack("<I", len(member)) + member) * 4
        image[0x1000:0x1000 + len(resources)] = resources
        struct.pack_into("<II", image, 0x100 + 24, 0x1000, len(resources))
        pe = SimpleNamespace(cli_rva=0x100, file_offset=lambda rva, length=1: rva)
        with mock.patch("unpack.MAX_INFLATED", 0x200000):
            sizes = [blob and len(blob) for _, _, blob in gzip_resources(bytes(image), pe, 0x400000, [0])]
        self.assertEqual(sizes, [0x100000, 0x100000, None])
        spent = [0]
        with mock.patch("unpack.MAX_INFLATED", 0x180000):
            sizes = [blob and len(blob) for _, _, blob in gzip_resources(bytes(image), pe, 0x400000, spent)]
        self.assertEqual((sizes, spent[0] <= 0x180001), ([0x100000, None, None], True))

    def test_an_image_that_ends_before_its_directories_is_no_crash(self):
        tiny = bytearray(0x400)
        tiny[:2], tiny[0x40:0x44] = b"MZ", b"PE\0\0"
        struct.pack_into("<I", tiny, 0x3C, 0x40)
        struct.pack_into("<HHIIIHH", tiny, 0x44, 0x14C, 1, 0, 0, 0, 0, 2)
        struct.pack_into("<H", tiny, 0x58, 0x10B)
        struct.pack_into("<II", tiny, 0x58 + 56, 0x90, 0x40)
        self.assertEqual(len(load_image(bytes(tiny), 0x20000)), 0x90)
        self.assertEqual(pe_at(bytes(tiny), image_base=0x10000, mapped=True)[2], "loaded image")


if __name__ == "__main__":
    unittest.main()
