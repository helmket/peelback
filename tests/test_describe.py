import struct
import tempfile
import unittest
from pathlib import Path

from unpack import PE
from unpack_describe import about, actions, capabilities, contents, plain_name
from unpack_triage import export_re_scripts, render_summary_markdown

from tests.test_recovery import CODE, DATA, build_pe


class DescribeTests(unittest.TestCase):
    def test_functions_are_sorted_by_purpose(self):
        found = capabilities({
            "KERNEL32.dll": ["CreateFileW", "DeleteFileA", "GetCurrentProcess", "HeapAlloc"], "ADVAPI32.dll": ["RegSetValueExA"],
            "WS2_32.dll": ["Ordinal#4", "Ordinal#115"], "ntdll.dll": ["NtWriteVirtualMemory"], "msvcrt.dll": ["fopen", "system"], "own.dll": ["Ordinal#7"]})
        self.assertEqual(found[-1]["area"], "Program basics")
        areas = {area["area"]: area for area in found}
        self.assertEqual({name: [item["can"] for item in area["abilities"]] for name, area in areas.items() if area["abilities"]}, {
            "Files and folders": ["open or create files", "delete files"], "Registry": ["change the registry"],
            "Network": ["connect to other computers"],
            "Other programs and services": ["write into other programs or run code inside them"]})
        self.assertEqual(areas["Files and folders"]["functions"], ["CreateFileW", "DeleteFileA"])
        self.assertEqual(sum(area["count"] for area in found), 11)
        found = capabilities({"one.dll": ["Ordinal#7", "Ordinal#8"], "two.dll": ["Ordinal#7"]})
        self.assertEqual(sum(area["count"] for area in found), 3)
        self.assertEqual(capabilities({}), [])

    def test_an_ability_can_need_several_functions(self):
        def can(*names):
            return [item["can"] for area in capabilities({"kernel32.dll": list(names)}) for item in area["abilities"]]

        self.assertEqual((can("ReadFile"), can("WriteFileEx"), can("NtCreateFile")), (["read files"], ["write files"], ["open or create files"]))
        self.assertEqual(can("TerminateProcess"), [])  # Every program that Visual C++ builds has it.
        self.assertEqual(can("TerminateProcess", "OpenProcess"), ["end other programs"])
        self.assertEqual(can("IsDebuggerPresent"), [])
        self.assertEqual(can("VirtualAllocEx"), [])

    def test_dll_export_summary_does_not_use_the_named_count_as_the_total(self):
        report = {"format": "pe", "backends": [{"backend": "unicorn", "status": "completed", "exports_run": 1}],
                  "exports": {"exports": [{"name": "Run", "ordinal": 1, "rva": 0x1000}], "total_functions": 7}}
        summary = render_summary_markdown(report)
        self.assertIn("Peelback called 1 exported function.", summary)
        report["backends"][0]["exports_total"] = 7
        self.assertIn("Peelback called 1 of the 7 functions this library exports.", render_summary_markdown(report))

    def test_settled_run_need_not_have_released_a_payload(self):
        report = {"format": "pe", "backends": [{"backend": "unicorn", "status": "completed", "ended": "settled"}]}
        self.assertIn("released a payload or seemed to reach its original code", render_summary_markdown(report))

    def test_certificate_dates_belong_to_the_named_signer(self):
        report = {"format": "pe", "authenticode": {"signer_cn": "Publisher", "certificates": [
            {"cn": "Issuer", "not_before": "2020", "not_after": "2040"},
            {"cn": "Publisher", "not_before": "2025", "not_after": "2026"}]}}
        self.assertIn("`Publisher` (2025 through 2026)", render_summary_markdown(report))

    def test_annotations_do_not_name_an_unobserved_entry_as_recovered(self):
        report = {"image": {"image_base": 0x400000, "entry_rva": 0x1000},
                  "analysis_image": {"origin": "unicorn", "entry_rva": 0x1000}, "rebuild_incomplete": True}
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder)
            for item in export_re_scripts(stage, report):
                script = (stage / item["path"]).read_text()
                self.assertIn("OEP_VA = 0x0", script)
                self.assertIn("Input Entry Point (RVA 0x1000)", script)

    def test_custom_resource_types_are_not_called_rcdata(self):
        report = {"format": "pe", "resources": {"rcdata": [{"id": "7", "type": "CUSTOM", "format": "zip", "size": 64}]}}
        self.assertIn("Custom resource blobs (1)", render_summary_markdown(report))

    def test_names_lose_only_what_marks_a_variant(self):
        self.assertEqual([plain_name(name) for name in ("CreateFileW", "NtCreateFile", "ZwClose", "RegOpenKeyExA", "GetDC", "NtlmHash")],
                         ["createfile", "createfile", "close", "regopenkeyex", "getdc", "ntlmhash"])

    def test_contents_go_by_flags_and_entropy(self):
        def section(name, size, entropy, executable):
            return {"section": name, "raw_size": size, "entropy": entropy, "executable": executable}

        stats = [section(".text", 10, 6.1, True), section("UPX1", 20, 7.9, True), section(".rsrc", 5, 4, False),
                 section(".data", 3, 1, False), section(".rdata", 4, 5, False), section(".bss", 0, 0, False)]
        self.assertEqual(contents(stats, 9), [
            {"kind": "Program code", "size": 10}, {"kind": "Compressed or encrypted", "size": 20}, {"kind": "Data", "size": 7},
            {"kind": "Icons, texts and other resources", "size": 5}, {"kind": "Appended after the program", "size": 9}])

    def test_a_program_is_introduced_without_guessing(self):
        for wide in (False, True):
            data = bytearray(build_pe([(b".text", 0x1000, b"\xc3", CODE), (b".data", 0x2000, b"x", DATA)], wide))
            nt = struct.unpack_from("<I", data, 0x3C)[0]
            for stamp, built in ((0, None), (1_700_000_000, "2023-11-14"), (0xFFFFFFFF, None)):
                struct.pack_into("<I", data, nt + 8, stamp)
                found = about(data, PE.parse(bytes(data)))
                self.assertEqual((found["bits"], found.get("built")), (64 if wide else 32, built))
                self.assertEqual(len(found["text"]), 1)
            struct.pack_into("<H", data, nt + 22, struct.unpack_from("<H", data, nt + 22)[0] | 0x2000)
            self.assertIn("does not start by itself", about(data, PE.parse(bytes(data)))["text"][0])
            named = about(data, PE.parse(bytes(data)), "Example Ltd", True)["text"]
            self.assertEqual(named[1:], ["Its signature names Example Ltd. Peelback does not check whether the signature is valid.",
                                         "It asks for administrator rights when it starts."])

    def test_only_managed_code_that_asks_for_it_is_called_32_bit(self):
        for wide, flags, bits in ((False, 1, None), (False, 3, 32), (False, 0x20003, 32), (False, 0, 32), (True, 1, 64)):
            header = struct.pack("<IHHIII", 72, 2, 5, 0, 0, flags).ljust(72, b"\0")
            data = build_pe([(b".text", 0x1000, header, CODE)], wide, directories={14: (0x1000, 72)})
            found = about(data, PE.parse(data))
            self.assertEqual((found.get("bits"), found["text"][0].count("-bit .NET")), (bits, int(bool(bits))), hex(flags))

    def test_actions_name_what_the_emulator_saw(self):
        report = {"backends": [{"backend": "vmpunpack"}, {
            "restarts": ["a.exe -x"],
            "anti_checks": ["IsDebuggerPresent", "RegOpenKey(HKLM\\HARDWARE\\ACPI\\DSDT\\VBOX__)", "INT 2D", "EnumWindows"],
            "behavior": {
                "commands": ["cmd /c x", "cmd /c x"], "starts_not_followed": ["s.Run a"],
                "processes": [{"name": "explorer.exe", "memory_written": True, "code_started": True},
                              {"name": "child.exe", "memory_written": False}, {"name": "c.exe", "memory_written": True}],
                "files_written": [{"path": "C:\\a", "size": 1200}],
                "registry_written": [{"key": "HKCU\\Run", "name": "x", "value": "a.exe"}],
                "changes": [{"what": "Stopped a Windows service", "detail": "WinDefend"}],
                "script_actions": [{"kind": "download-url", "value": "https://example.test/a", "doubtful": False},
                                   {"kind": "windows-tool", "value": "vssadmin delete shadows", "doubtful": True}],
                "reboot_file_moves": [{"source": "C:\\a", "target": None}, {"source": "C:\\b", "target": "C:\\c"}],
                "printed": ["one", "two"]}}],
            "network": {"destinations": ["example.test:80"]}}
        self.assertEqual([(item["what"], item["detail"]) for item in actions(report)], [
            ("Started a program", "cmd /c x"), ("Tried to start something that Peelback could not follow", "s.Run a"),
            ("Ran again as", "a.exe -x"), ("Ran code inside another program", "explorer.exe"), ("Wrote into another program", "c.exe"),
            ("Wrote a file", "C:\\a (1,200 bytes)"), ("Changed the registry", "HKCU\\Run\\x = a.exe"),
            ("Stopped a Windows service", "WinDefend"),
            ("A script downloads from", "https://example.test/a"), ("A script or command line may run a Windows tool", "vssadmin delete shadows"),
            ("Set Windows to delete a file at the next start", "C:\\a"), ("Set Windows to move a file at the next start", "C:\\b to C:\\c"),
            ("Made checks that can reveal a debugger", "IsDebuggerPresent, INT 2D"),
            ("Made checks that can reveal a virtual machine", "RegOpenKey(HKLM\\HARDWARE\\ACPI\\DSDT\\VBOX__)"),
            ("Made other checks that can reveal analysis", "EnumWindows"), ("Printed text", "one\ntwo"),
            ("Tried to reach", "example.test:80")])
        self.assertEqual(actions({}), [])

    def test_an_address_that_is_not_one_is_still_reported(self):
        places = ["evil.test:80", "https://[::1", "http://a\u2100b/", "http://evil.test:port/", "://", "http://EVIL.test:80/x"]
        self.assertEqual(actions({"network": {"destinations": places}}),
                         [{"what": "Tried to reach", "detail": place} for place in places])

    def test_downloads_and_lists_that_were_cut_are_named(self):
        report = {"format": "pe", "input": {"name": "a.exe"}, "backends": [{"backend": "unicorn", "status": "complete", "behavior": {
            "commands": ["vssadmin x"], "starts_not_followed": ["vssadmin x"],
            "files_written": [{"path": "C:\\t", "size": 2, "deleted": True}], "left_out": ["the first 64 files written"]}}],
            "network": {"destinations": ["Evil.test", "http://evil.test:8080/x", "http://get.test/b"],
                        "downloads": [{"url": "http://get.test/b", "file": "C:\\b.exe"}], "path": "network.json",
                        "event_count": 3, "captured_payload_bytes": 0, "dropped_events": 0}}
        report["actions"] = actions(report)
        self.assertEqual([(item["what"], item["detail"]) for item in report["actions"]], [
            ("Started a program that Peelback could not follow", "vssadmin x"),
            ("Wrote a file", "C:\\t (2 bytes), and deleted it again"),
            ("This list is not complete", "Peelback lists only the first 64 files written"),
            ("Tried to download a file", "http://get.test/b to C:\\b.exe"), ("Tried to reach", "http://evil.test:8080/x")])
        many = [{"what": "Wrote a file", "detail": str(number)} for number in range(103)]
        report["actions"], report["layers"] = many, [{"id": 1, "parent": 0, "name": "b.exe", "format": "pe", "status": "complete",
                                                      "size": 1, "pe_report": "b"}]
        summary = render_summary_markdown(report, lambda path: {"input": {"name": "b.exe"}, "actions": many, "warnings": []})
        self.assertEqual(summary.count("Wrote a file: `7`"), 1)
        self.assertIn("`a.exe`, `b.exe`:", summary)
        self.assertIn("3 more are listed in its report.json.", summary)

    def test_every_ability_belongs_to_an_area_with_functions(self):
        for names, area, can in ((("GetOpenFileNameW", "GetSaveFileNameA"), "Windows, mouse and keyboard", "ask for a file to open or save"),
                                 (("URLDownloadToFileW",), "Network", "download files")):
            with self.subTest(names=names):
                found = capabilities({"USER32.dll": list(names)})
                self.assertEqual([(item["area"], item["count"], [ability["can"] for ability in item["abilities"]]) for item in found],
                                 [(area, len(names), [can])])


if __name__ == "__main__":
    unittest.main()
