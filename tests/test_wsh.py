"""What VBScript, JScript and the files that hold them start and write, read without running them."""

import base64
from io import BytesIO
import signal
import time
import tracemalloc
import unittest
from unittest import mock
import zipfile

from tests.test_batch import followed, started
from tests.test_cli import pe_fixture
from unpack_describe import actions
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
    if world.faults:
        raise world.faults[0]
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
            f'{SHELL}.Run CStr(UBound(Split("a,b", ",", 0))) & ".exe"': ["-1.exe"],
            f'{SHELL}.Run Join(Filter(Array("A","B"), "a", True, vbTextCompare), "") & ".exe"': ["A.exe"],
            f'{SHELL}.Run CStr(LenB("abc")) & ".exe"': ["6.exe"],
            f'Do Until 1\n {SHELL}.Run "wrong.exe"\n Exit Do\nLoop\n{SHELL}.Run "right.exe"': ["right.exe"],
            f'For i = 10 To 2\nNext\n{SHELL}.Run CStr(i) & ".exe"': ["10.exe"],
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
            f"var s = {JSHELL}; function p() {{ try {{ throw 'a.exe' }} catch(e) {{ return e }} "
            "finally { s.Run('cleanup.exe') } } s.Run(p());": ["cleanup.exe", "a.exe"],
            f"var s = {JSHELL}, e = 'a.exe'; try {{ throw 'b.exe' }} catch(e) {{ s.Run(e) }} s.Run(e);":
                ["b.exe", "a.exe"],
            f"var s = {JSHELL}; function Tool(name) {{ this.name = name }} "
            "Tool.prototype.path = function() { return this.name + '.exe' }; s.Run(new Tool('a').path());": ["a.exe"],
            f"var s = {JSHELL}; function p() {{ var name = 'a'; "
            '''eval("function path(){return name+'.exe'}"); return path() } s.Run(p());''': ["a.exe"],
            f'var s = {JSHELL}, text = "xaudit"; '
            's.Run(String.fromCharCode(text.charCodeAt(1.75)) + text.substring(2.75));': ["audit"],
            f"""var s = {JSHELL}; function label() {{ return 'global'; }}
var make = new Function("function label() {{ return 'local'; }} return function() {{ return label(); }};");
s.Run(make()() + '/' + label());""": ["local/global"],
            f'var s = {JSHELL}, obj = {{ Mode: "Audit", mode: "audit" }}; s.Run(obj.Mode + "/" + obj["mode"]);':
                ["Audit/audit"],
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
        for kind in ("hta", "sct"):
            with self.subTest(kind=kind):
                self.assertEqual(starts(kind, "<!-- <script>" + jrun % "no.exe" + "</script> -->" +
                                        "<script>" + jrun % "yes.exe" + "</script>"), ["yes.exe"])
        self.assertEqual(starts("hta", '<script type="text/plain">' + jrun % "no.exe" + "</script>"), [])
        self.assertEqual(starts("hta", '<script language="VBS">' + run % "yes.exe" + "</script>"), ["yes.exe"])
        self.assertEqual(starts("hta", f"<script>window.onload = function() {{ {JSHELL}.Run(path) }};</script>"
                                "<script>var path = 'a.exe';</script>"), ["a.exe"])
        self.assertEqual(starts("hta", f"<script>var s = {JSHELL}; setTimeout(function() {{ s.Run(path) }}, 0); "
                                "var path = 'a.exe';</script>"), ["a.exe"])
        self.assertEqual(starts("hta", f"<script>var s = {JSHELL}; var ticket = setTimeout(function() {{ s.Run('later.exe') }}, 0); "
                                "if (Math.random()) clearTimeout(ticket);</script>"), ["?later.exe"])
        self.assertEqual(starts("hta", f'''<script>window.setTimeout('Set s = {SHELL}: s.Run "a.exe"', 0, 'VBScript');</script>'''),
                         ["a.exe"])
        self.assertEqual(starts("wsf", '<job><object id="s" clsid="{72C24DD5-D70A-438B-8A42-98424B88AFB8}"/>'
                                '<script language="VBScript">s.Run s.ExpandEnvironmentStrings("%TEMP%\\a.exe")</script></job>'),
                         [r"C:\T\a.exe"])
        self.assertEqual(starts("wsf", '<job><script><![CDATA[var endTag = "</script>"; ' + jrun % "a.exe" +
                                "]]></script></job>"), ["a.exe"])
        self.assertEqual(starts("hta", f"<script>function label() {{ return 'old.exe'; }} {JSHELL}.Run(label());</script>"
                                f"<script>function label() {{ return 'new.exe'; }} {JSHELL}.Run(label());</script>"),
                         ["old.exe", "new.exe"])

    def test_script_errors_and_arguments(self):
        for source, command, expected in (
                ('On Error Resume Next\nErr.Raise 9, "setup", "failed"\ns.Run Err.Description & ".exe"\n'
                 'Err.Clear\nIf Err.Number <> 0 Or Err.Description <> "" Then s.Run "wrong.exe"', "", ["failed.exe"]),
                ('If WScript.Arguments.Named.Exists("tool") Then s.Run WScript.Arguments.Named.Item("tool")',
                 "go.vbs /tool:a.exe", ["a.exe"]),
                ('s.Run WScript.Arguments.Unnamed.Item(0)', "go.vbs /quiet a.exe", ["a.exe"])):
            with self.subTest(source=source):
                self.assertEqual(starts("vbs", f"Set s = {SHELL}\n" + source, command=command), expected)

    def test_text_streams_and_adodb_positions(self):
        fso = 'Set f = CreateObject("Scripting.FileSystemObject")\n'
        ado = 'Set a = CreateObject("ADODB.Stream")\na.Open\n'
        path = r"C:\T\x.txt"
        for source, files, expected in (
                (fso + 'Set t = f.OpenTextFile("x.txt")\np = t.ReadAll\nIf t.AtEndOfStream Then s.Run p',
                 {path: b"a.exe"}, ["a.exe"]),
                (fso + 'Set t = f.OpenTextFile("x.txt")\np = t.Read(5)\nIf t.AtEndOfLine Then s.Run p',
                 {path: b"a.exe\r\nb.exe"}, ["a.exe"]),
                (fso + 'Set t = f.GetFile("x.txt").OpenAsTextStream(1, -1)\ns.Run t.ReadAll',
                 {path: "a.exe".encode("utf-16le")}, ["a.exe"]),
                (ado + 'a.WriteText "a.exe"\na.SaveToFile "x.txt", 2\ns.Run a.ReadText', {}, ["a.exe"]),
                (ado + 'a.WriteText "a.exe", 1\na.WriteText "b.exe", 1\na.Position = 0\n'
                 's.Run a.ReadText(-2)\ns.Run a.ReadText(-2)', {}, ["a.exe", "b.exe"]),
                (ado + ado.replace("Set a", "Set b").replace("\na.Open", "\nb.Open") +
                 'a.WriteText "a.exeextra"\na.Position = 0\nb.WriteText "shortb.exe"\nb.Position = 0\n'
                 'a.CopyTo b, 5\nb.Position = 0\ns.Run b.ReadText\ns.Run a.ReadText', {}, ["a.exeb.exe", "extra"])):
            with self.subTest(source=source):
                self.assertEqual(starts("vbs", f"Set s = {SHELL}\n" + source, files=files), expected)
        source = (f'Set s = {SHELL}\nOn Error Resume Next\n' + fso + 'Set t = f.CreateTextFile("x.txt", False)\n'
                  'If Err.Number = 58 Then s.Run "fallback.exe"\nt.Write "new"')
        self.assertEqual(scan(r"C:\T\go.vbs", source.encode(), files={path: b"old"})[:2],
                         (["fallback.exe"], {path.casefold(): b"old"}))
        source = fso + ('Set log = f.CreateTextFile("relative.txt", True)\nlog.Write "old folder"\n'
                        f'Set s = {SHELL}\ns.CurrentDirectory = "C:\\T\\other"\nlog.Close')
        self.assertEqual(scan(r"C:\T\go.vbs", source.encode())[1], {r"c:\t\relative.txt": b"old folder"})
        source = fso + ('Set log = f.CreateTextFile("relative.txt", True)\nIf Rnd Then log.Write "possibly"\n'
                        f'log.Close\n{SHELL}.Run "after.exe"')
        self.assertEqual(scan(r"C:\T\go.vbs", source.encode()), (["after.exe"], {}, False))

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
        source = (r'Set p = GetObject("winmgmts:root\cimv2:Win32_Process")' + "\n"
                  r'p.Create "a.exe", "C:\Tools"')
        self.assertEqual(list(script_contexts(r"C:\T\go.vbs", source.encode(), World(), cwd=r"C:\T")),
                         [("a.exe", False, r"C:\Tools")])
        self.assertEqual(starts("vbs", r'Set p = GetObject("winmgmts:root\default:StdRegProv")' + "\n"
                                r'p.SetStringValue &H80000001, "Software\Example", "Mode", "a"'),
                         [r"reg add HKCU\Software\Example /v Mode /t REG_SZ /d a"])
        self.assertEqual(starts("vbs", f"Set s = {SHELL}\n"
                                'Set e = s.Environment("Process")\ne.Item("MODE") = "a"\ns.Run e("MODE") & ".exe"'), ["a.exe"])
        self.assertEqual(starts("vbs", f"Set s = {SHELL}\n"
                                r's.RegWrite "HKCU\Software\Example\Mode", "a", "REG_SZ"' + "\n"
                                r's.Run s.RegRead("hkey_current_user\software\example\mode") & ".exe"'),
                         [r"reg add HKCU\Software\Example /v Mode /t REG_SZ /d a", "a.exe"])

    def test_requested_addresses_are_kept(self):
        world = World()
        source = ('var u = "https://exam" + "ple.invalid/a";\nvar x = new ActiveXObject("MSXML2.XMLHTTP.6.0");\n'
                  'x.open("GET", u, false);\nx.send();\nif (x.status == 200) {\n x.open("POST", "https://example.invalid/b"); x.send(1) }\n'
                  'if (x.status == 201) { x.open("GET", "https://example.invalid/c") } else { x.open("GET", "https://example.invalid/d") }\n'
                  'x.send();\nx.open("GET", "https://example.invalid/never"); x.abort(); x.send();')
        list(script_contexts("C:\\T\\go.js", source.encode(), world, "", "C:\\T"))
        self.assertEqual(world.observations, [("download-url", "https://example.invalid/a", False),
                                              ("request-url", "https://example.invalid/b", True),
                                              ("download-url", "https://example.invalid/c", True),
                                              ("download-url", "https://example.invalid/d", True)])
        for kind, source, expected in (
                ("vbs", 'Set x = CreateObject("WinHttp.WinHttpRequest.5.1")\n'
                 'For Each url In Array("https://example.invalid/a", "https://example.invalid/b")\n'
                 ' x.Open "HEAD", url, False\n x.Send\n If x.Status = 200 Then Exit For\nNext\n'
                 f'{SHELL}.Run "after.exe"', [("after.exe", False, r"C:\T")]),
                ("vbs", 'Set x = CreateObject("WinHttp.WinHttpRequest.5.1")\n'
                 'urls = Array("https://example.invalid/a", "https://example.invalid/b")\n'
                 'For i = 0 To 1\n x.Open "HEAD", urls(i), False\n x.Send\n If x.Status = 200 Then Exit For\nNext', []),
                ("js", 'var x = new ActiveXObject("MSXML2.XMLHTTP");'
                 'var urls = ["https://example.invalid/a", "https://example.invalid/b"];'
                 'for (var i = 0; i < urls.length; i++) { x.open("HEAD", urls[i], false); x.send(); if (x.status === 200) break; }'
                 f'{JSHELL}.Run("after.exe");', [("after.exe", False, r"C:\T")])):
            with self.subTest(source=source):
                world = World()
                self.assertEqual(list(script_contexts(f"C:\\T\\go.{kind}", source.encode(), world, cwd=r"C:\T")), expected)
                self.assertEqual(world.observations, [("request-url", "https://example.invalid/a", False),
                                                      ("request-url", "https://example.invalid/b", True)])
                self.assertFalse(world.cut)

    def test_drive_mapping_is_a_request(self):
        world = World()
        source = (r'Set n = CreateObject("WScript.Network")' + "\n"
                  r'n.MapNetworkDrive "T:", "\\files.example.invalid\dept", False, "example-user", "placeholder"')
        self.assertEqual(list(script_contexts(r"C:\T\go.vbs", source.encode(), world, cwd=r"C:\T")), [])
        self.assertEqual(world.observations, [("network-drive", r"T: \\files.example.invalid\dept", False)])
        action = dict(zip(("kind", "value", "doubtful"), world.observations[0]))
        self.assertEqual(actions({"backends": [{"behavior": {"script_actions": [action]}}]}),
                         [{"what": "A script requests a network drive mapping", "detail": r"T: \\files.example.invalid\dept"}])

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
                    'Set x = CreateObject("Msxml2.DOMDocument").createElement("a")\nx.dataType = Rnd\ny = x.nodeTypedValue',
                    'x = Round(1.5, -999999999)', 'Dim a(2)\nx = UBound(a, 999999999)')),
                ("js", f'\n{JSHELL}.Run("a.exe")', (
                    'var x = "0xZZ"; x++', 'var a = []; a["1e999"] = 1', 'switch ("0xZZ") { case 1: break }',
                    'var x = new RegExp("(", "zz"); x.exec("a")', 'var x = parseInt("1", -36)', 'var x = parseInt("1", 99)',
                    'var f = function() { return 1 }', 'var x = "abc".substr(1 / 0, "x")'))):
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
                ("js", "x = " + "function () {" * many), ("vbs", "x = " + "(" * many), ("vbs", "x = " + "[" * many),
                ("vbs", "x = " + "/[" * many)):
            with self.subTest(kind=kind, source=source[:30]):
                starts(kind, source)
        self.assertLess(time.monotonic() - started, 30)
        page = f'<a "><b <hta:application id=me><script "><script>{JSHELL}.Run("a.exe")</script>'
        self.assertEqual(starts("hta", page), ["a.exe"])

    def test_lists_that_hold_themselves_many_times_do_not_become_text(self):
        source = "a = 'x'; " + "".join(f"a = [{','.join(['a'] * 30)}]; " for _ in range(8))
        tracemalloc.start()
        try:
            for use in ("b = '' + a", "b = a.join('')", "b = [a].toString()"):
                with self.subTest(use=use):
                    self.assertEqual(starts("js", f"{source}{use}; {JSHELL}.Run('a.exe')"), ["a.exe"])
            self.assertLess(tracemalloc.get_traced_memory()[1], 200 << 20)
        finally:
            tracemalloc.stop()

    def test_a_damaged_archive_is_not_unpacked(self):
        archive = BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
            handle.writestr("b.txt", "text " * 100)
        data = bytearray(archive.getvalue())
        data[35:45] = b"\xff" * 10
        source = ('Set s = CreateObject("Shell.Application")\ns.NameSpace("C:\\T").CopyHere s.NameSpace("C:\\T\\a.zip").Items\n'
                  f'{SHELL}.Run "a.exe"').replace("\\\\", "\\")
        found, disk, _ = scan("C:\\T\\go.vbs", source.encode(), {"C:\\T\\a.zip": bytes(data)})
        self.assertEqual((found, sorted(disk)), (["a.exe"], ["c:\\t\\a.zip"]))

    def test_a_fault_of_the_reader_ends_only_its_script(self):
        world = World()
        with mock.patch("unpack_wsh.Runner.run", side_effect=IndexError):
            self.assertEqual(list(script_contexts("C:\\T\\go.js", b"x", world)), [])
        self.assertEqual((world.cut, world.files_known, len(world.faults)), (True, False, 1))

    def test_the_host_runs_the_jobs_and_the_engine_of_its_command_line(self):
        job = '<job id="%s"><resource id="r">%s.exe</resource><script language="VBScript">%s.Run getResource("r")</script></job>'
        files = {"C:\\T\\x.wsf": ("<package>" + "".join(job % (name, name, SHELL) for name in ("One", "Two")) + "</package>").encode(),
                 "C:\\T\\x.vbs": f'{SHELL}.Run "vb.exe"'.encode(), "C:\\T\\x.js": f'{SHELL}.Run "vb.exe"'.encode(),
                 "C:\\T\\y.vbs": f"var s = {JSHELL}; s.Run(WScript.Arguments(0));".encode()}
        for name, options, expected in (
                ("x.wsf", "", ["One.exe", "?Two.exe"]), ("x.wsf", "//Job:Two", ["Two.exe"]), ("x.wsf", "//job:none", []),
                ("x.wsf", "//job:two //job:one", ["Two.exe", "One.exe"]), ("x.vbs", "//B", ["vb.exe"]),
                ("x.vbs", "//E:JScript", [f'?$unknown {SHELL}.Run "vb.exe"']), ("x.js", "//E:VBScript", ["vb.exe"]), ("y.vbs", "//nologo //E:jscript a.exe //b", ["a.exe"])):
            with self.subTest(name=name, options=options):
                path = f"C:\\T\\{name}"
                found, _, cut = scan(path, files[path], files=files, command=f'"{path}" {options}')
                self.assertEqual((found, cut), (expected, False))
        self.assertTrue(scan("C:\\T\\x.vbs", files["C:\\T\\x.vbs"], command='"C:\\T\\x.vbs" //E:Python')[2])

    def test_a_dictionary_with_an_unknown_key_may_hold_every_key(self):
        source = (f'Set d = CreateObject("Scripting.Dictionary")\nd.Add "a", 1\nIf d.Exists("b") Then {SHELL}.Run "never.exe"\n'
                  f'If d.Exists("a") Then {SHELL}.Run "a.exe"\nd.Add Rnd, 2\nIf d.Exists("b") Then {SHELL}.Run "b.exe"')
        self.assertEqual(starts("vbs", source), ["a.exe", "?b.exe"])
        prefix = 'Set d = CreateObject("Scripting.Dictionary")\n'
        for code, expected in (
                ('d.CompareMode = vbTextCompare\nd.Add "DEFAULT", "a.exe"\n' + f'{SHELL}.Run d.Item("default")', ["a.exe"]),
                ('d.Add "default", "old.exe"\nd.Item("default") = "new.exe"\n' + f'{SHELL}.Run d.Item("default")', ["new.exe"])):
            with self.subTest(code=code):
                self.assertEqual(starts("vbs", prefix + code), expected)


class FollowedScriptHostTests(unittest.TestCase):
    def test_programs_are_found_through_the_path_that_a_script_leaves(self):
        program = bytes(pe_fixture())
        helper, other = r"C:\Tools\helper.exe", r"C:\More\other.exe"
        files = {helper: program, other: program, "here.exe": program, r"C:\Tools\here.exe": program,
                 r"C:\More\tool.bat": "helper.exe /t", "set.bat": "set PATH=%PATH%;C:\\More\nother /s\ntool\n",
                 "go.ps1": "$env:Path += ';C:\\More'; other.exe /p",
                 "go.vbs": f'Set w = {SHELL}\nw.Environment("Process")("PATH") = "C:\\More"\nw.Run "other.exe /v"\n'
                           'w.Environment("User")("PATH") = "C:\\Tools"\nw.Run "helper.exe /v"'}
        tool = ("started", r'"C:\More\tool.bat"', False)
        for command, expected in (
                ("cmd /c helper.exe /a", {("started", rf'"{helper}" /a', False)}), ("cmd /c helper", {("started", rf'"{helper}"', False)}),
                ("cmd /c start helper /b", {("started", rf'"{helper}" /b', False)}), ("cmd /c other.exe", set()),
                ("cmd /c here.exe", {("started", r'"C:\Work\here.exe"', False)}), ("cmd /c calc.exe", set()),
                ("cmd /c set PATH=C:\\More&other.exe /c", {("started", rf'"{other}" /c', False)}),
                ("cmd /c set PATH=C:\\More&cmd /c other.exe /d", {("started", rf'"{other}" /d', False)}),
                ("cmd /c set PATH=C:\\More&helper.exe", set()),
                ("set.bat", {("started", rf'"{other}" /s', False), tool, ("started", rf'"{helper}" /t', False)}),
                ("powershell [Environment]::SetEnvironmentVariable('PATH','C:\\More'); cmd /c other /e",
                 {("started", rf'"{other}" /e', False)}),
                ("powershell Set-Item env:PATH C:\\More; cmd /c other /i", {("started", rf'"{other}" /i', False)}),
                ("powershell Set-Item -Path Env:PATH C:\\More; cmd /c other /j", {("started", rf'"{other}" /j', False)}),
                ("powershell Set-Item Env:PATH C:\\More -WhatIf; cmd /c helper /k", {("started", rf'"{helper}" /k', False)}),
                ("powershell -File go.ps1", {("started", rf'"{other}" /p', False)}),
                ("wscript go.vbs", {("started", rf'"{other}" /v', False)})):
            with self.subTest(command=command):
                launches, _, _ = followed(command, files)
                self.assertEqual({way for way in launches if "set.bat" not in way[1]}, expected)

    def test_host_options_before_the_file_choose_what_runs(self):
        program = bytes(pe_fixture())
        wsf = ("<package>" + "".join(f'<job id="{name}"><script language="VBScript">{SHELL}.Run "{name}.exe"</script></job>'
                                     for name in ("one", "two")) + "</package>")
        for command, expected in (("cscript //nologo //Job:two go.wsf", started(r'"C:\Work\two.exe"')),
                                  ("cscript go.wsf", started(r'"C:\Work\one.exe"') | {(None, r'"C:\Work\two.exe"', True)}),
                                  ("wscript //E:JScript go.vbs", {(None, r'"C:\Work\one.exe"', True)}), ("wscript go.vbs", started(r'"C:\Work\one.exe"'))):
            with self.subTest(command=command):
                launches, _, _ = followed(command, {"one.exe": program, "two.exe": program, "go.wsf": wsf,
                                                    "go.vbs": f'{SHELL}.Run "one.exe"'})
                self.assertEqual({way for way in launches if ".exe" in way[1]}, expected)

        jobs = "".join(f'<job id="{name}"><script language="VBScript">Set e = {SHELL}.Environment("Process")\n'
                       f'{SHELL}.Run e("MODE") & ".exe"\ne("MODE") = "{name}"</script></job>' for name in ("one", "two", "three"))
        launches, _, _ = followed("cmd /c set MODE=here&cscript go.wsf", {
            **{f"{name}.exe": program for name in ("here", "one", "two")}, "go.wsf": f"<package>{jobs}</package>"})
        self.assertEqual({way for way in launches if ".exe" in way[1]}, started(r'"C:\Work\here.exe"') | {(None, r'"C:\Work\here.exe"', True)})

    def test_a_shell_goes_by_the_order_of_pathext(self):
        program = bytes(pe_fixture())
        files = {"tool.com": program, "tool.exe": program, "tool.cmd": "helper.exe", "helper.exe": program, "only.bat": "helper.exe",
                 r"C:\Tools\only.com": program}
        for command, expected in (
                ("cmd /c tool", "tool.com"), ("cmd /c tool.exe", "tool.exe"), ("cmd /c .\\tool", "tool.com"),
                ("cmd /c set PATHEXT=.CMD;.EXE&tool", "helper.exe"), ("cmd /c only", "helper.exe"),
                ("powershell .\\tool", "tool.com"), ("powershell $env:PATHEXT='.EXE;.COM'; & .\\tool", "tool.exe")):
            with self.subTest(command=command):
                launches, _, _ = followed(command, files)
                self.assertEqual({way for way in launches if way[1].endswith(('.exe"', '.com"'))}, started(rf'"C:\Work\{expected}"'))

    def test_the_environment_that_a_script_grows_stays_within_bounds(self):
        source = (f'Set w = {SHELL}\nw.Environment("Process")("A") = String(4000000, "x")\n'
                  'w.Run w.ExpandEnvironmentStrings(String(20000, "%A%")), 0\nw.Run "a.exe"')
        begun = time.monotonic()
        launches, _, _ = followed("wscript go.vbs", {"go.vbs": source.replace('String(20000, "%A%")', 'Replace(String(20000, "z"), "z", "%A%")'),
                                                     "a.exe": bytes(pe_fixture())})
        self.assertIn(("started", r'"C:\Work\a.exe"', False), launches)
        self.assertLess(time.monotonic() - begun, 3)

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
