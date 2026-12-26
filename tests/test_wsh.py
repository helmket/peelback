"""What VBScript, JScript and the files that hold them start and write, read without running them."""

import base64
from io import BytesIO
import signal
import time
import unittest
import zipfile

from tests.test_batch import followed
from tests.test_cli import pe_fixture
from unpack_script import World, command_contexts, script_contexts
from unpack_wsh_syntax import ENCODED, ENCODED_ORDER, decode_script

SHELL = 'CreateObject("WScript.Shell")'
JSHELL = 'new ActiveXObject("WScript.Shell")'


def scan(path, data, files=(), command=""):
    """The commands of a script, with ? on the uncertain ones, the files it leaves and whether it was cut."""
    disk = {name.casefold(): content for name, content in dict(files).items()}
    disk[path.casefold()] = data

    def write(name, content):
        disk[name.casefold()] = content
        return True

    world = World(lambda text: text.replace("%TEMP%", "C:\\T").replace("%APPDATA%", "C:\\A"),
                  lambda name: name.strip('"').casefold() in disk, read=lambda name: disk.get(name.strip('"').casefold()),
                  write=write, directory=lambda name: "." not in name.rsplit("\\", 1)[-1])
    steps = (script_contexts(path, data, world, command, "C:\\T") if path else command_contexts(command, world, "C:\\T"))
    found = [("?" if doubtful else "") + line for line, doubtful, _ in steps]
    del disk[path.casefold()]
    return found, disk, world.cut


def starts(kind, source, **options):
    return scan(f"C:\\T\\go.{kind}", source.encode() if isinstance(source, str) else source, **options)[0]


def encoded(plain):
    """The inverse of the Script Encoder's decoding, for scripts of this test."""
    escapes = {"\n": "@&", "\r": "@#", ">": "@*", "<": "@!", "@": "@$"}
    out, index = [], -1
    for char in plain:
        index += ord(char) < 128
        if char in escapes:
            out.append(escapes[char])
            continue
        if char == "\t" or 31 < ord(char) < 128:
            table = ENCODED[int(ENCODED_ORDER[index % 64])]
            char = next(chr(code) for code in [9, *range(32, 128)]
                        if table[0 if code == 9 else code - 31] == ord(char) and chr(code) not in "<>@")
        out.append(char)
    return "#@~^AAAAAA==" + "".join(out) + "AAAAAA==^#~@"


class WindowsScriptHostTests(unittest.TestCase):
    def test_vbscript_decodes_what_it_starts(self):
        codes = ",".join(str(ord(char) + 7) for char in "cmd /c a.exe")
        cases = {
            f"Function D(a, k)\n For i = 0 To UBound(a)\n  D = D & Chr(a(i) - k)\n Next\nEnd Function\n"
            f"{SHELL}.Run D(Array({codes}), 7), 0": ["cmd /c a.exe"],
            'h = "646B61"\nFor i = 1 To Len(h) Step 2\n s = s & Chr(CLng("&H" & Mid(h, i, 2)) Xor 5)\nNext\n'
            f'Set w = {SHELL}\nExecute "w.Run """ & s & """, 0"': ["and"],
            'Class K\n Private m\n Public Property Let V(x)\n  m = x\n End Property\n Public Sub Go()\n'
            f'  {SHELL}.Run m\n End Sub\nEnd Class\nSet o = New K\no.V = Join(Split("c-l-s", "-"), "") & ".exe"\no.Go':
                ["cls.exe"],
            f'Sub Put(ByRef p)\n p = StrReverse("exe.r")\nEnd Sub\nPut name\nn = 0\nDo While n < 3\n n = n + 1\nLoop\n'
            f'Select Case n\n Case 3: {SHELL}.Run name\n Case Else: {SHELL}.Run "no.exe"\nEnd Select': ["r.exe"],
            f'With {SHELL}\n .Run .ExpandEnvironmentStrings("%TEMP%") & "\\" & _\n  LCase("B.EXE"), 0, True\nEnd With':
                ["C:\\T\\b.exe"],
            f'If x = 1 Then p = "a.exe" Else p = "b.exe"\nSet w = {SHELL}\nw.Run p\nw.Run "c.exe"':
                ["?$unknown w.Run p", "c.exe"],
            f'{SHELL}.Run "v" & 123456789 * 987654321 & "-" & (5&3) & "-" & (0.1 + 0.2) & "-" & TypeName(7)':
                ["v1.21932631112635E+17-53-0.3-Integer"],
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(starts("vbs", source), expected)

    def test_jscript_decodes_what_it_starts(self):
        cases = {
            "var a = ['WScript.Shell', 'Run', 'x.exe', 'pad'];\n(function (b, n) { while (--n) { b.push(b.shift()) } })(a, 3);\n"
            "var f = function (i) { return a[i - 0x1] };\nWScript.CreateObject(f(3))[f(4)](f(1));": ["x.exe"],
            f"var s = {JSHELL}; var p = \"q1.q2eqxqe\".replace(/q\\d?/g, ''); s.Run(p)\n"
            "s.Run(unescape('%61%2e') + String.fromCharCode.apply(null, [101, 120, 101]))": [".exe", "a.exe"],
            f"function make(k) {{ return function (t) {{ return k + t }} }}\nvar s = {JSHELL}, g = new Function('v', 'return v');\n"
            "eval(\"s.Run(g(make('clo')('.exe')))\")": ["clo.exe"],
            f"var s = {JSHELL}; /*@cc_on s.Run('cc.exe'); @*/\n"
            f"try {{ throw 1 }} catch (e) {{ s.Run(parseInt('1f', 16) + '.exe') }}":
                ["cc.exe", "31.exe"],
            f"var s = {JSHELL}; var o = '', h = '41414141';\nfor (var k = 0; k < 12; k++) h += h;\n"
            "for (var i = 0; i < h.length; i += 2) o += String.fromCharCode(parseInt(h.substr(i, 2), 16));\n"
            "s.Run('big' + o.length + '.exe')": ["big16384.exe"],
            f"var s = {JSHELL}, u;\ns.Run([typeof null, u === null, null + '', 123456789 * 987654321,\n"
            "  String.fromCharCode(67.9), encodeURI('h://x/a b')].join(' '))":
                ["object false null 121932631112635260 C h://x/a%20b"],
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(starts("js", source), expected)

    def test_a_dropped_payload_is_decoded_and_written(self):
        payload = b"MZ" + bytes(range(256))
        text = base64.b64encode(payload).decode()
        source = ('Set x = CreateObject("Msxml2.DOMDocument.3.0").createElement("t")\nx.DataType = "bin.base64"\n'
                  f'x.Text = "{text[:64]}" & _\n "{text[64:]}"\nSet st = CreateObject("ADODB.Stream")\n'
                  'With st\n .Type = 1\n .Open\n .Write x.nodeTypedValue\n .SaveToFile "C:\\T\\p.exe", 2\nEnd With\n'
                  'Set f = CreateObject("Scripting.FileSystemObject")\nSet t = f.CreateTextFile("C:\\T\\n.txt", True)\n'
                  f't.WriteLine "note"\n{SHELL}.Run "C:\\T\\p.exe"')
        found, disk, _ = scan("C:\\T\\go.vbs", source.encode())
        self.assertEqual(found, ["C:\\T\\p.exe"])
        self.assertEqual((disk["c:\\t\\p.exe"], disk["c:\\t\\n.txt"]), (payload, b"note\r\n"))

        archive = BytesIO()
        with zipfile.ZipFile(archive, "w") as made:
            made.writestr("d/tool.exe", payload)
        source = ('Set a = CreateObject("Shell.Application")\n'
                  'a.NameSpace("C:\\T\\out").CopyHere a.NameSpace("C:\\T\\p.zip").Items, 16')
        _, disk, _ = scan("C:\\T\\go.vbs", source.encode(), files={"C:\\T\\p.zip": archive.getvalue()})
        self.assertEqual(disk["c:\\t\\out\\d\\tool.exe"], payload)

    def test_containers_and_encoded_forms(self):
        run = f'{SHELL}.Run "%s"'
        jrun = f'{JSHELL}.Run("%s");'
        wsf = ('<package><!-- <job><script language="VBScript">' + run % "no.exe" + "</script></job> -->\n"
               '<job id="a"><object id="w" progid="WScript.Shell"/><resource id="r">res.exe</resource>\n'
               '<script language="VBScript"><![CDATA[\nw.Run "vb.exe"\nw.Run getResource("r")\n]]></script>\n'
               '<script language="JScript" src="lib.js"/></job>\n'
               '<job id="b"><script language="VBScript">' + run % "other.exe" + "</script></job></package>")
        hta = ('<html><head><HTA:APPLICATION ID="h"><script language="VBScript">\n<!--\nSub Window_OnLoad\n ' +
               run % "load.exe" + "\n self.close\nEnd Sub\n" + run % "first.exe" + "\n-->\n</script>\n"
               '<script language="JScript">' + jrun % "' + document.getElementById('d').innerHTML + '" + "</script></head>\n"
               '<body onload="vbscript:' + (run % "body.exe").replace('"', "&quot;") + '">'
               '<div id="d">data.exe</div></body></html>').replace('("\' + ', "(").replace(' + \'");', ");")
        sct = ('<?XML version="1.0"?><scriptlet><registration progid="x"><script language="JScript"><![CDATA[' +
               jrun % "reg.exe" + ']]></script></registration><script language="JScript">function Exec() {' +
               jrun % "method.exe" + "}</script></scriptlet>")
        lib = {"C:\\T\\lib.js": (jrun % "lib.exe").encode()}
        self.assertEqual(scan("C:\\T\\go.wsf", wsf.encode(), files=lib)[0], ["vb.exe", "res.exe", "lib.exe", "?other.exe"])
        self.assertEqual(starts("hta", hta), ["first.exe", "data.exe", "body.exe", "load.exe"])
        self.assertEqual(starts("sct", sct), ["reg.exe", "?method.exe"])
        self.assertEqual(starts("hta", b"MZ\x90\0\xff\xfe<script language=vbscript>" + (run % "poly.exe").encode() + b"</script>"),
                         ["poly.exe"])
        # The example of Didier Stevens' decoder.
        self.assertEqual(decode_script(bytes.fromhex(
            "23407E5E4467414141413D3D5C6B6F244B362C4A437F565E474A7141514141413D3D5E237E40").decode()), 'MsgBox "Hello"')
        self.assertEqual(starts("vbe", encoded(run % "v.exe <@>" + "\r\n")), ["v.exe <@>"])
        self.assertEqual(starts("jse", encoded(jrun % "j.exe")), ["j.exe"])
        self.assertEqual(starts("vbs", (run % "wide.exe").encode("utf-16")), ["wide.exe"])
        self.assertEqual(starts("js", b"\xef\xbb\xbf" + (jrun % "bom.exe").encode()), ["bom.exe"])

    def test_script_code_on_a_command_line(self):
        jrun = "new ActiveXObject('WScript.Shell').Run('a.exe')"
        lines = ('mshta vbscript:CreateObject("Wscript.Shell").Run("a.exe",0)(window.close)',
                 'mshta vbscript:Execute("CreateObject(""WScript.Shell"").Run ""a.exe"", 0:close")',
                 f'mshta "javascript:{jrun};close();"', f'mshta "about:<script>{jrun}</script>"',
                 'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";new%20ActiveXObject("WScript.Shell").Run("a.exe")',
                 "regsvr32 /s /n /u /i:x.sct scrobj.dll", "wscript //B //e:jscript data.txt a", "mshta C:\\T\\calc.png")
        files = {"C:\\T\\x.sct": f"<scriptlet><registration><script>{jrun}</script></registration></scriptlet>".encode(),
                 "C:\\T\\data.txt": b'WScript.CreateObject("WScript.Shell").Run(WScript.Arguments(0) + ".exe")',
                 "C:\\T\\calc.png": f"\x89PNG\0<hta:application><script>{jrun}</script>".encode("latin-1")}
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(scan("", b"", files=files, command=line)[0][1:], ["a.exe"])

    def test_com_objects_that_start_programs(self):
        source = ('Set w = GetObject("winmgmts:\\\\.\\root\\cimv2")\nSet c = w.Get("Win32_ProcessStartup").SpawnInstance_\n'
                  'GetObject("winmgmts:root\\cimv2:Win32_Process").Create "one.exe", Null, c, id\n'
                  'w.Get("Win32_Process").Create "two.exe"\n'
                  'w.Get("Win32_ScheduledJob").Create "job.exe", "********143000.000000-420", True, , , True, id\n'
                  'Set s = CreateObject("Schedule.Service")\ns.Connect\nSet d = s.NewTask(0)\n'
                  'Set a = d.Actions.Create(0)\na.Path = "C:\\T\\task.exe"\na.Arguments = "-k"\n'
                  's.GetFolder("\\").RegisterTaskDefinition "Upd", d, 6, , , 3\n'
                  'CreateObject("new:13709620-C279-11CE-A49E-444553540000").ShellExecute "three.exe", "/q"\n'
                  'GetObject("new:9BA05972-F6A8-11CF-A442-00A0C90A8F39").Item().Document.Application.ShellExecute "four.exe"')
        self.assertEqual(starts("vbs", source),
                         ["one.exe", "two.exe", 'schtasks /create /tn wmi-job /f /sc once /tr job.exe',
                          'schtasks /create /tn Upd /f /sc once /tr "C:\\T\\task.exe -k"', '"three.exe" /q', '"four.exe"'])

    def test_requested_addresses_are_kept(self):
        world = World()
        source = ('var u = "https://exam" + "ple.invalid/a";\nvar x = new ActiveXObject("MSXML2.XMLHTTP.6.0");\n'
                  'x.open("GET", u, false);\nx.send();\nif (x.status == 200) {\n x.open("POST", "https://example.invalid/b"); }')
        list(script_contexts("C:\\T\\go.js", source.encode(), world, "", "C:\\T"))
        self.assertEqual(world.observations, [("download-url", "https://example.invalid/a", False),
                                              ("download-url", "https://example.invalid/b", True)])

    def test_loops_and_recursion_stay_bounded_and_keep_what_follows(self):
        worm = (f'Set w = {SHELL}\nDo While True\n w.Run "tick.exe"\n WScript.Sleep 5000\nLoop\nw.Run "never.exe"')
        self.assertEqual(starts("vbs", worm), ["tick.exe"] * 4 + ["?never.exe"])
        waits = (f'Set f = CreateObject("Scripting.FileSystemObject")\nWhile Not f.FileExists("x.txt")\n WScript.Sleep 9\nWend\n'
                 f'For i = 1 To 1000000000\nNext\n{SHELL}.Run "after.exe"')
        self.assertEqual(starts("vbs", waits), ["after.exe"])
        source = f"var s = {JSHELL}; var a = 'x'; while (a.length) {{ a += a }} s.Run('grown.exe')"
        self.assertEqual(starts("js", source), ["grown.exe"])
        for source, expected in (
                (f"var s = {JSHELL}; while (true) {{ n++ }}\n", []),
                (f"var s = {JSHELL}; function d(n) {{ return d(n + 1) }} d(0); s.Run('deep.exe')", ["deep.exe"]),
                (f"var s = {JSHELL}; var a = []; for (;;) a.push('" + "x" * 200 + "' + a.length)", [])):
            with self.subTest(source=source[-60:]):
                found, _, cut = scan("C:\\T\\go.js", source.encode())
                self.assertEqual((found, cut), (expected, True))

    def test_a_statement_with_a_value_it_does_not_expect_changes_only_itself(self):
        for kind, run, sources in (
                ("vbs", f'\n{SHELL}.Run "a.exe"', (
                    'ReDim a(99999999999, -1)', 'For i = 1 To "&hZZ"\nNext', 'If "&hZZ" Then x = 1', 'Dim a(3)\na("1e999") = 1',
                    'x = getResource(Array(1))', 'x = Mid("abc", 0)', 'WScript.Sleep "x"',
                    'Set d = CreateObject("Scripting.Dictionary")\nd.Add Array(1), 2\nd(Array(1)) = d(Array(1))',
                    'Set x = CreateObject("Msxml2.DOMDocument").createElement("a")\nx.dataType = Rnd\ny = x.nodeTypedValue')),
                ("js", f'\n{JSHELL}.Run("a.exe")', (
                    'var x = "0xZZ"; x++', 'var a = []; a["1e999"] = 1', 'switch ("0xZZ") { case 1: break }',
                    'var x = new RegExp("(", "zz"); x.exec("a")', 'var f = function() { return 1 }', 'var x = "abc".substr(1 / 0, "x")'))):
            for source in sources:
                with self.subTest(source=source):
                    self.assertEqual(starts(kind, source + run), ["a.exe"])

    def test_unfinished_code_and_pages_are_read_in_one_pass(self):
        many = 40_000
        started = time.monotonic()
        for kind, source in (
                ("hta", "<a " + "id=a " * many), ("hta", "<script " * many), ("hta", "<a " * many), ("hta", "<!--" * many),
                ("wsf", "<job " * many), ("wsf", "<job>" + "<resource id=a>" * many), ("wsf", "<![CDATA[<!--" * many),
                ("jse", "#@~^AAAAAA==" * many), ("js", "/*@cc_on @*/" + "@else " * many), ("js", "x = " + "/[" * many),
                ("js", "x = " + "function () {" * many), ("vbs", "x = " + "(" * many)):
            with self.subTest(kind=kind, source=source[:30]):
                starts(kind, source)
        self.assertLess(time.monotonic() - started, 30)
        page = f'<a "><b <hta:application id=me><script "><script>{JSHELL}.Run("a.exe")</script>'
        self.assertEqual(starts("hta", page), ["a.exe"])

    def test_a_dictionary_with_an_unknown_key_may_hold_every_key(self):
        source = (f'Set d = CreateObject("Scripting.Dictionary")\nd.Add "a", 1\nIf d.Exists("b") Then {SHELL}.Run "never.exe"\n'
                  f'If d.Exists("a") Then {SHELL}.Run "a.exe"\nd.Add Rnd, 2\nIf d.Exists("b") Then {SHELL}.Run "b.exe"')
        self.assertEqual(starts("vbs", source), ["a.exe", "?b.exe"])


class FollowedScriptHostTests(unittest.TestCase):
    def test_a_shortcut_that_a_script_saves_into_startup_is_a_start(self):
        launches, _, _ = followed(r"wscript C:\Work\go.vbs", {"a.exe": bytes(pe_fixture()), "go.vbs":
                                  f'Set w = {SHELL}\nSet l = w.CreateShortcut(w.SpecialFolders("Startup") & "\\x.lnk")\n'
                                  'l.TargetPath = "C:\\Work\\a.exe"\nl.Arguments = "-m"\nl.Save'})
        self.assertEqual(launches, {("scheduled", r'"C:\Work\a.exe" -m', False)})

    @unittest.skipUnless(hasattr(signal, "setitimer"), "needs a system with timers")
    def test_an_expression_that_would_match_for_ever_is_given_up(self):
        started = time.monotonic()
        source = ('var s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", n = 0;'
                  'for (var i = 0; i < 50; i++) n += s.replace(/((a)|(aa)|(a.))+$/, "").length;'
                  f'{JSHELL}.Run("a.exe");')
        self.assertEqual(starts("js", source), ["a.exe"])
        self.assertLess(time.monotonic() - started, 10)


if __name__ == "__main__":
    unittest.main()
