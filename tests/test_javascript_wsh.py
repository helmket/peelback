"""Scripts for Windows Script Host. Every input is written here and only names example.org and files of its own."""

import base64
import unittest

from test_wsh_file import encoded
import unpack_javascript
import unpack_source

ENGINE = unpack_javascript.tool()


def read(text, name="sample.js", seconds=15):
    return unpack_source.read(text if isinstance(text, bytes) else text.encode(), "javascript", name, seconds)


def done(found, may=False):
    return [(item["action"], item["detail"]) for item in found.actions if item["may"] is may]


def jjencode(source):
    """The form that the JJEncode page gives with the name $: Function, "return" and the text in escapes."""
    head = ('$=~[];$={___:++$,$$$$:(![]+"")[$],__$:++$,$_$_:(![]+"")[$],_$_:++$,$_$$:({}+"")[$],$$_$:($[$]+"")[$],_$$:++$,'
            '$$$_:(!""+"")[$],$__:++$,$_$:++$,$$__:({}+"")[$],$$_:++$,$$$:++$,$___:++$,$__$:++$};$.$_=($.$_=$+"")[$.$_$]+($._$=$.$_[$.__$])'
            '+($.$$=($.$+"")[$.__$])+((!$)+"")[$._$$]+($.__=$.$_[$.$$_])+($.$=(!""+"")[$.__$])+($._=(!""+"")[$._$_])+$.$_[$.$_$]+$.__+$._$'
            '+$.$;$.$$=$.$+(!""+"")[$._$$]+$.__+$._+$.$+$.$$;$.$=($.___)[$.$_][$.$_];')
    digits = ("$.___", "$.__$", "$._$_", "$._$$", "$.$__", "$.$_$", "$.$$_", "$.$$$", "$.$___", "$.$__$")
    body = "+".join('"\\\\"+' + "+".join(digits[int(digit)] for digit in f"{ord(char):o}") for char in source)
    return head + '$.$($.$($.$$+"\\""+' + body + '+"\\"")())();'


def aaencode(source):
    """The form that the aaencode page gives: a face for each digit of each character in octal."""
    head = ("ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻   //*´∇｀*/ ['_']; o=(ﾟｰﾟ)  =_=3; c=(ﾟΘﾟ) =(ﾟｰﾟ)-(ﾟｰﾟ); (ﾟДﾟ) =(ﾟΘﾟ)= (o^_^o)/ (o^_^o);"
            "(ﾟДﾟ)={ﾟΘﾟ: '_' ,ﾟωﾟﾉ : ((ﾟωﾟﾉ==3) +'_') [ﾟΘﾟ] ,ﾟｰﾟﾉ :(ﾟωﾟﾉ+ '_')[o^_^o -(ﾟΘﾟ)] ,ﾟДﾟﾉ:((ﾟｰﾟ==3) +'_')[ﾟｰﾟ] };"
            " (ﾟДﾟ) [ﾟΘﾟ] =((ﾟωﾟﾉ==3) +'_') [c^_^o];(ﾟДﾟ) ['c'] = ((ﾟДﾟ)+'_') [ (ﾟｰﾟ)+(ﾟｰﾟ)-(ﾟΘﾟ) ];(ﾟДﾟ) ['o'] = ((ﾟДﾟ)+'_') [ﾟΘﾟ];"
            "(ﾟoﾟ)=(ﾟДﾟ) ['c']+(ﾟДﾟ) ['o']+(ﾟωﾟﾉ +'_')[ﾟΘﾟ]+ ((ﾟωﾟﾉ==3) +'_') [ﾟｰﾟ] + ((ﾟДﾟ) +'_') [(ﾟｰﾟ)+(ﾟｰﾟ)]+ ((ﾟｰﾟ==3) +'_') [ﾟΘﾟ]"
            "+((ﾟｰﾟ==3) +'_') [(ﾟｰﾟ) - (ﾟΘﾟ)]+(ﾟДﾟ) ['c']+((ﾟДﾟ)+'_') [(ﾟｰﾟ)+(ﾟｰﾟ)]+ (ﾟДﾟ) ['o']+((ﾟｰﾟ==3) +'_') [ﾟΘﾟ];"
            "(ﾟДﾟ) ['_'] =(o^_^o) [ﾟoﾟ] [ﾟoﾟ];(ﾟεﾟ)=((ﾟｰﾟ==3) +'_') [ﾟΘﾟ]+ (ﾟДﾟ) .ﾟДﾟﾉ+((ﾟДﾟ)+'_') [(ﾟｰﾟ) + (ﾟｰﾟ)]"
            "+((ﾟｰﾟ==3) +'_') [o^_^o -ﾟΘﾟ]+((ﾟｰﾟ==3) +'_') [ﾟΘﾟ]+ (ﾟωﾟﾉ +'_') [ﾟΘﾟ]; (ﾟｰﾟ)+=(ﾟΘﾟ); (ﾟДﾟ)[ﾟεﾟ]='\\\\';"
            " (ﾟДﾟ).ﾟΘﾟﾉ=(ﾟДﾟ+ ﾟｰﾟ)[o^_^o -(ﾟΘﾟ)];(oﾟｰﾟo)=(ﾟωﾟﾉ +'_')[c^_^o];(ﾟДﾟ) [ﾟoﾟ]='\\\"';")
    digits = ("(c^_^o)", "(ﾟΘﾟ)", "((o^_^o) - (ﾟΘﾟ))", "(o^_^o)", "(ﾟｰﾟ)", "((ﾟｰﾟ) + (ﾟΘﾟ))", "((o^_^o) +(o^_^o))", "((ﾟｰﾟ) + (o^_^o))")
    body = "".join("(ﾟДﾟ)[ﾟεﾟ]+" + "+".join(digits[int(digit)] for digit in f"{ord(char):o}") + "+ " for char in source)
    return head + "(ﾟДﾟ) ['_'] ( (ﾟДﾟ) ['_'] (ﾟεﾟ+(ﾟДﾟ)[ﾟoﾟ]+ " + body + "(ﾟДﾟ)[ﾟoﾟ]) (ﾟΘﾟ)) ('_');"


@unittest.skipUnless(ENGINE, "needs tools/jsrun/jsrun")
class ScriptHost(unittest.TestCase):
    def test_a_script_reads_itself_and_unpacks_an_archive(self):
        hidden = "MSCF and the rest"
        numbers = ",".join(str(ord(char) ^ 7) for char in hidden)
        script = """/*:DATA:
%s
:DATA:*/
var fso = new ActiveXObject("Scripting.FileSystemObject");
var read = new ActiveXObject("ADODB.Stream"); read.Type = 2; read.Charset = "iso-8859-1"; read.Open();
read.LoadFromFile(WScript.ScriptFullName); var all = read.ReadText(); read.Close();
var part = all.split(":DATA:")[1].replace(/\\s/g, "").split(","), made = "";
for (var i = 0; i < part.length; i++) made += String.fromCharCode(part[i] ^ 7);
var temp = fso.GetSpecialFolder(2) + "\\\\demo";
read.Open(); read.WriteText(made); read.SaveToFile(temp + ".cab", 2); read.Close();
var app = new ActiveXObject("Shell.Application");
app.NameSpace(temp).CopyHere(app.NameSpace(temp + ".cab").Items(), 16);
new ActiveXObject("WScript.Shell").Run('"' + temp + '\\\\a.exe"', 0, false);
""" % numbers
        found = read(script, "demo.js")
        path = "C:\\Users\\User\\AppData\\Local\\Temp\\demo"
        self.assertEqual(done(found), [("write", path + ".cab"), ("copy", f"files in {path}.cab to {path}"), ("run", f'"{path}\\a.exe"')])
        self.assertIn(hidden.encode(), [layer["data"] for layer in found.layers])

    def test_a_process_is_started_through_wmi_and_the_written_script_is_followed(self):
        found = read("""var fso = new ActiveXObject("Scripting.FileSystemObject"), shell = new ActiveXObject("WScript.Shell");
var path = shell.ExpandEnvironmentStrings("%TEMP%") + "\\\\a.ps1";
var file = fso.CreateTextFile(path, true); file.Write("Write-Output 'hello'");
var service = new ActiveXObject("WbemScripting.SWbemLocator").ConnectServer(".", "root\\\\cimv2");
var kind = service.Get("Win32_Process"), given = kind.Methods_.Item("Create").InParameters.SpawnInstance_();
var look = service.Get("Win32_ProcessStartup").SpawnInstance_(); look.ShowWindow = 0;
given.ProcessStartupInformation = look; given.CommandLine = "powershell -File " + path;
if (kind.ExecMethod_("Create", given).ReturnValue === 0) { WScript.Sleep(1000); }
""")
        path = "C:\\Users\\User\\AppData\\Local\\Temp\\a.ps1"
        self.assertEqual(done(found), [("write", path), ("run", "powershell -File " + path)])
        self.assertIn(path.casefold(), found.started)  # So the next reader takes the file as what starts.
        self.assertIn(b"Write-Output 'hello'", [layer["data"] for layer in found.layers])
        for name in ("winmgmts:root\\\\cimv2:Win32_Process", "winmgmts:{impersonationLevel=impersonate}!\\\\\\\\.\\\\root\\\\cimv2:Win32_Process"):
            with self.subTest(name=name):
                self.assertEqual(done(read(f'GetObject("{name}").Create("calc.exe", null, null, 0);')), [("run", "calc.exe")])

    def test_a_scheduled_task_and_an_entry_to_start_again(self):
        found = read("""var shell = WScript.CreateObject("WScript.Shell"), env = shell.Environment("PROCESS");
var copy = env.Item("APPDATA") + "\\\\again.js";
new ActiveXObject("Scripting.FileSystemObject").CopyFile(WScript.ScriptFullName, copy);
var service = new ActiveXObject("Schedule.Service"); service.Connect();
var root = service.GetFolder("\\\\");
try { root.GetTask("demo"); } catch (error) {
  var task = service.NewTask(0); task.Settings.IdleSettings.StopOnIdleEnd = false; task.Triggers.Create(9);
  var action = task.Actions.Create(0); action.Path = "wscript.exe"; action.Arguments = copy;
  root.RegisterTaskDefinition("demo", task, 6, null, null, 3);
}
var link = shell.CreateShortcut(shell.SpecialFolders("Startup") + "\\\\a.lnk"); link.TargetPath = copy; link.Save();
""", "demo.js")
        copy = "C:\\Users\\User\\AppData\\Roaming\\again.js"
        startup = "C:\\Users\\User\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.lnk"
        self.assertEqual(done(found), [("copy", f"C:\\Users\\User\\Desktop\\demo.js to {copy}"),
                                       ("persist", f"scheduled task demo runs wscript.exe {copy}"), ("persist", f"{startup} starts {copy} ")])

    def test_dictionary_patterns_and_base64_through_xml(self):
        command = base64.b64encode(b"cmd /c echo hello").decode()
        found = read(f"""var words = new ActiveXObject("Scripting.Dictionary"); words.Add("a", "{command[:8]}"); words.Add("b", "{command[8:]}");
var pattern = new ActiveXObject("VBScript.RegExp"); pattern.Pattern = "\\\\s+"; pattern.Global = true;
var text = pattern.Replace(new VBArray(words.Items()).toArray().join("  "), "");
var node = new ActiveXObject("MSXML2.DOMDocument.6.0").createElement("x"); node.dataType = "bin.base64"; node.text = text;
var stream = new ActiveXObject("ADODB.Stream"); stream.Type = 1; stream.Open(); stream.Write(node.nodeTypedValue);
stream.Position = 0; stream.Type = 2; stream.Charset = "utf-8";
GetObject("new:72C24DD5-D70A-438B-8A42-98424B88AFB8").Run(stream.ReadText(-1));
""")
        self.assertEqual(done(found), [("run", "cmd /c echo hello")])

    def test_conditional_compilation_encoding_and_utf16(self):
        script = "/*@cc_on @if (@_jscript) WScript.CreateObject('WScript.Shell').Run('calc.exe'); @else @*/ x(); /*@end @*/"
        self.assertEqual(done(read(script)), [("run", "calc.exe")])
        plain = 'WScript.CreateObject("WScript.Shell").Run("calc.exe");'
        self.assertEqual(done(read(encoded(plain), "sample.jse")), [("run", "calc.exe")])
        for data in (plain.encode("utf-16"), plain.encode("utf-16-le")):
            with self.subTest(start=data[:2]):
                self.assertEqual(done(read(data)), [("run", "calc.exe")])

    def test_waits_and_checks_do_not_end_the_reading(self):
        found = read("""var shell = new ActiveXObject("WScript.Shell"), from = new Date();
WScript.Sleep(60000); if (new Date() - from < 50000) WScript.Quit();
while (new Date() - from < 120000) {}
var all = GetObject("winmgmts:").ExecQuery("SELECT * FROM Win32_ComputerSystem");
for (var e = new Enumerator(all); !e.atEnd(); e.moveNext()) if (/virtual/i.test(e.item().Model)) WScript.Quit();
shell.Run("calc.exe");
""")
        self.assertIn(("run", "calc.exe"), done(found))

    def test_a_script_that_starts_itself_with_arguments(self):
        found = read("""var shell = new ActiveXObject("Shell.Application");
if (WScript.Arguments.length == 0) {
  shell.ShellExecute("wscript.exe", '"' + WScript.ScriptFullName + '" go', "", "runas", 1);
  WScript.Quit();
}
new ActiveXObject("WScript.Shell").Run("calc.exe " + WScript.Arguments(0));
""", "demo.js")
        self.assertIn(("run", "calc.exe go"), done(found))

    def test_jjencode_and_aaencode(self):
        source = 'WScript.CreateObject("WScript.Shell").Run("calc.exe");'
        for encode in (jjencode, aaencode):
            with self.subTest(encode=encode.__name__):
                found = read(encode(source))
                self.assertEqual(done(found), [("run", "calc.exe")])
                self.assertIn('WScript.CreateObject("WScript.Shell").Run("calc.exe")', found.readable[1].decode().replace("'", '"'))


if __name__ == "__main__":
    unittest.main()
