"""Offline Java analysis with small compiled fixtures. No JDK is needed to run these tests."""

import base64
import gzip
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
import zlib
from types import SimpleNamespace

from tests.test_cli import pe_fixture
from unpack import identify
from unpack_source import read


ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "META-INF/MANIFEST.MF"
DEMO_MANIFEST = b"Manifest-Version: 1.0\r\nMain-Class: De\r\n mo\r\n\r\n"
FIXTURES = {
    # Threaded shell handover, encrypted settings, virtual download and native resource.
    "FieldDemo.class": (
        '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'
    ),
    # Bootstrap replaces characters and returns a ConstantCallSite with the decoded string.
    "Boot.class": (
        'eJzNUl1PE0EUPRew+0GFWijiF1BA3Kq4ChofanxgffChBBOMieFp2k5gYTuz6Q4E+s7/UR+AYOIP8EcR77YiYld5dZPd2blzzp1zz73fz06/'
        'AXiJF4ShFa2NBSIUtsWe8COhNv21+rZscHTwUnTdtEO1aeEaoXwRDdWe3pF+oFVihDKBiKL10EgLFmGqD7YqzZZuvhWqGcnEgkOwGz+ZhDde'
        '7YIQRCJJqrU/RVUrtX8mreYxjLwLF9cJuVehCs1rwqx3BavyIY9RFFzYuEGw2jKOREMSJrwg+P3Gngd8yRjGXeRQuuzQQWJky8JNwqDe5YpK'
        'PWqo/XfMM8yWosXsW7jtYBJ3CGMZAAv3WEOcBiLFSbx+Aaneacy4mEKZ4NS5iYlpi5hweEWpyXxN653duNqf9G/E9wexzIBndOK8+1ziHOZd'
        'DOD+aA4L3ImmbOgmGzruZdrpoVLkkXzIA9kSoUqN38iqms+Dbp7/r+Rf0kbqnU5P2oyR+8bGEg/JyrncXv4EZTZnCOkzAAePsQjCE95N8p54'
        'zX/B3VM8Ao4w+7mLc+DjKZ894/8yz17KLn2F/bGYWyx0CvoIEycYOUbxUxdOeM5fm9cH/C7/ANEyHPQ='
    ),
    "Resource.class": (
        'eJx1VOtS01AQ/g4tJE0j0CAUVFRQtOUWL6ggyP2q5SIXncoPJzRHCISk06SM+Fb6I52x4gP4UI57WkqLlMwkm7OXb3e/3eTP35+/AYxgR0EX'
        'eiU8kPBQQp+MRwrieKwghISChvIjGUE/BiQMyhhSEMWwAh1PZDwVvs8kPJcwoiCGFzJeCvlKxqiEMWF9LWFcwQTeMDRNWI7lTzKEEskPDOE5'
        '1+Qkjg3LYehI7KYOjRNDtw1nX9/yc5azPy7clIWvGZ71LdfxJEyquI07DPGSq+Xq84ZvrDjZvE8R3Dhm6C5Z8r5l69+srL70aWXjkl3e5J6b'
        'z2Uoc1TPuMfZHPc8bqqYwrQAn1ExizkJ8yoWsMjQ+n9RDI0724tDo8J5ScKyihW8ZWjWbWtP913X9oYPjZyKd0hV6nS4r+9spuZsw/NSrmHy'
        'HINaaxFYq0TQsmWa3FGxhnU62UbeyRwwtFRLKEGo2MD7S5Wt7x3yjC9hU8UWthnaqqYL9ki7z/1K9zNehZBkog7vqQq/NdyNM3Qm6hrEmCL0'
        'Zi7mbfuUCErszgpdLXenns8pW8jN+wztFzAblK+KH6fA+lvQVieAQcqKk029tdfrguKiNT0z9F7f6/kkqAitsokVVak9m+ZWYp+h73qU6pAI'
        'KEa553nGNnLcXOX+gWsyTNeJ3b0SW4uW419sGq5eRhBDuM5GK2M5J+4RNTpWm6a8HZfSnKuSV1XoQZj+COJqABNfGz276RQjyUg29hfAvpcc'
        'IriLe+QmzEdookDgc6vyS04V0ZAuIpTWwlpjgKYCpALkgQCRH1CKiKYHNLWAGwGayaElQOtqEbF0+AxaOjS4VUCbdjNA+9qQ1hE6QzxAJyPZ'
        'FeDWx3Li+3SHqZoe4B8PAz12'
    ),
    'Demo.class': (
        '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'
    ),
    'Hidden.class': (
        'eJxlUE1Lw0AUnM1HN41R29TWWvXgRVIvvXireFAEDwWFgBI8xWRptoRNSVLxb3mxoOgP8EeJLxEs6sK+x868mZ3dj8+XdwDH2LfRRIujzeFa'
        '6FjYsqGhW5UexzZHn6FxIpUsTxl0b3jDYJxnsSA0DRcqShjsi8dIzEuZqYJjx4GNNYb+LHwIR2mopqPrPItEUZwtZBqLnKG1ovwyl2pKliJK'
        'MrJMZBwLVVkMHOxij6DLGvqlurqfiahk6KygnwgMPe9u8veGcZXbLMowJ1nXG07+pRvjABZ9RbU0sOoRVB06takz6ubREuypHmhinWitpg/R'
        'qLHBK7TAfIMe6K7hB4Zr+ks0nsFvvzUbtA0y2gS+AH/ATaI='
    ),
    'Flow.class': (
        'eJyNVdtTG1UY/50k5Gw2Cw3hUirQpjqWcBOvbS0XS2trU6FgQZDW27I5JAvJbtxsSFJbrZfqTF/6J/jIg0/UmRRkvIx9cMY/yQfrdzaQAM1U'
        'M7Pnu19+37nkr39+/hXA6/heRR/GOSZU+DAeRhxvhXAekyou4CLH2wouSfZyiMzvKLiiIKHgqkou76qYwrSCa5LOKJjleE9FG8YVXFfRg7kw'
        '5vE+x4KKLpl5ER9IzRLHDWm+KTUfcnyk4oSM+VjST4LnUf1J6VO56BzLHAZD04pZEkkGlmAIjpmW6U4w+OP9CwyBi3ZSEMnqpsXQGb85taqv'
        '6yMZ3UqNzLmOaaVGpVvznKsba9N6bl5fzgiOJOUliAzqpZIhcq5pW3kOSuR3ChaNhGOFI+XVTzMoY0bGq6phEENU7XLGLmo4jSEOU8Mq1jgy'
        'GrKgFnrr9Scd001nhWsatSIMHYZeSKXdWNJcN5MitlyO3RKOLYNp6ccAg7Zm2UUrli+arkHFtaJjW6maGEiKLHnm8BmHoyEPl0AII23HVkwn'
        '72ooYJ0h7GnywrAtmlur11PBNTMjV/R8msZAsyxpKKJEQDWUcYuhre406Th6ecrMuzQDDZ/jtoY7+GIvj4ctYbkiJaiBL3FXWr9iOHp48hcK'
        'ZiYpHIbQup4piJiZj2n4Gt/I5VsN9/AdQ6QeNLO8KgxCE62rrhcsS24YdddgY/d69nT7RtxcR+JBbanLEtSBsPm0YxerJfa1MlfOuyJLp8Eu'
        'kHtHtbRpj8xSXZeqCz1bq35QzcBzUspQH4F4Qp69jnjjMxlOCXfWsXPCccsMpxp5NcLcemA8rpml1lVKVRM64vvjdtUUGBAlQZep7z8KUUuG'
        'yOcpgHvbNrMi71Viv8vu5pOLPycHdHZ/yuo2jj6t6X9aRQn0ZPLQiPbcb5CVcB0azbOSKTT4Bdmz9zokZN5EQ8egnssJeTOG/9fUdw8yBfbE'
        'rz7LrLh2VcXQHm+wezhJb2kfGL215CyvO713AeLpWaF1mKRWooxo08AjsE3vQQzhJYxQoDT/QDRANLsD39Ij+KcGtxEguONKT2biIZp6Kwhu'
        'QJsmNqpUEHoI9UeZo5c+5uUCotIYJuMGwpLViI02b6HlTxzZwpFopILWRUoi+ajkNym0Bd04Dk7cy5SiC/wJiT6OVzheBeN4TWlXeZtC/ytV'
        'RG/Qd7qG6hcEKRa4u4M2art9ajDaEeFb6NzGUT8Wd9BF2mPTQ1XVcz4sDixd+4OcttHtw+/oqaD3XiReHvJv43hNoZ8JUP87OEHBsejJCp7v'
        'DNxvxwvGg0j8TgUvVnCKoA0/3oB6Ljj8+Fjwt01vjAWUqJcSbnu0iqgbvickBjjOcJzleJPjnMQ1+je1rmCsBiXqzREIRkI/Qa3uEP4FABXH'
        'cg=='
    ),
    'Concat.class': (
        'eJy1VNtSE0EQPRNCNlkWgUBAxEvAIAER8H4J3oggYBAkCA8+DZsRFjY7qeyEgj/xN/QBkQc/wPKbLHt3AwQTU764VbNzO6e7T0/P/Ph1/B3A'
        'Q6zrCKFFQ9hAKyIMnTt8j0/a3NmaXN7cEaZiiExbjqWeMbSkRwkeRUyDbqANBkPXGXy14iirKBj0LaFOJ4n0aK4Ok2lF8HXp6ESXhriBbvQw'
        'XDiD5qSzxRBVMq/KljdMpBdrTQXLmThZ6TXQh4sMfUW+K7LSMbnasNQ2jVzFHeUyjKQX6qkNrHnqLhkYwGWGsNgXpkdtzlwpS1O4LgXCcNXA'
        'NSQpUeWKw9D7p3SHb9oi04YhXNeQ8rCU8Hg9JIYbGNGQNjCKsXNHkj9wlSiSA1mhg0kE5i1JQViOouAEL2aiGKdE2ry4WeDJkrchCjomMKlh'
        'ysBt3GHobsBj0Hyw7XipbqB5XcM9KoYgv5SerCzQ+YaL3PK1fmhEoWKY3TdFSVl0FhqenLj2Uac7DO1BuCnPWGqKJM9IqVxV5qUlobZlwY2C'
        '6q9DmNsyafoBJFmSdSLSEcFLHXcxYyDjz17pmMWchtdeTcwzpM78Wc6e3BXV4AIZc9xUsnzA8KlWcRUYuJ7nTsEWbion5W6llKlX+Tfi2kFJ'
        'NIDX5im4YefKqWoiy207bymRIUmLOt4gp2HJwFssMwzVoXN+9sgt/3giqK1YO/v5/+X9+2bgsjm3WUoYjAXHEeWszV1XUFmtMgz/kzwNa3RJ'
        'm0OpxAMwBqmuQv4z1UJ3m15H+t/3Hi3qGfWtY1/BPvuAGB7QWxrytycQJgIwFJk+gjbQg/YjdBwjARyif+MYV4Cl8W8YZAi4j6iFyeDjTt2r'
        '4aqTRNV17AuG4zcPcSsAhzBN/zj1WQI+xQK5eo4X1FZoXae1d8jjPfp/A+X/mLo='
    ),
    'Loop.class': (
        'eJw79W/XPgYGBhMGXi4GZgYudgZudgYeRgY2m8y8zBI7RgZmDc0wRgYW5/yUVCCVm5iZx8ggphHtk5VYlqifk5iXrh9cUpSZl24NUsYbXJKY'
        'nO2bWBCSmJSTysPAwsAK1OSTn1/AyCCA0OGflJWaXMKgyMAEtBIEmBgYQWqBJBuQJwikGYE0q9Z2BsaNYAWcDOwMHFBpCSAGSTMvB0sxAiWB'
        'HLAQAOT8IR0='
    ),
    'sealed.dat': (
        'eJwBgAF//tVtY6XBFyZUDd9eo7fIDqslWTcmzmGAiP9LtpJq8HgUqEgaRFCESVS4f11/a8WwT8qcB3TvLn47Qc2IFMMcwVjhe/xaMMcugebO'
        'fwA/0+slhGhm2jP/yUObxr2Wl4qgF5ocvsTdWAG7wUeeXw9RWDTZcLFV8Xxw1AIwB5xEGZY0u3bJrhkQlRbK7cc7ou2qToYAYFpGyOR1Q8kh'
        'wVSAW2trPeehKLg24mIxpZe0A24lxz/ClfQSfERPTEH6fPD9Z0mnt+Gged9QMdgIOC3tsnqm3GRlgAZiCAu2wuE3Q/sSy2Z8OE9ObBvsHbfj'
        'PQ6cN7powN6zu2LF5EJorBcwY/y/C7tmwvHsJbkPywI4zV5p+uK8qbJ+K3gF0OKvtgsJoGAXeZ2JGJuokhhEsEzvTRso4iaUHZOMVnCYVRy/'
        '6+9kgBDNJpHnJ6/UD5pXInLIlM5D2UQ+pCQyBW7VjEd0m6m8cN16Q5hWFlLDz00RFCIB5yLLXnjxoQiVVDP/m6R7rmf6uiI='
    ),
}


def fixture(name):
    return zlib.decompress(base64.b64decode(FIXTURES[name]))


def jar(*entries):
    archive = io.BytesIO()
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Duplicate name:")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as writer:
            for name, data in entries:
                writer.writestr(name, data)
    return archive.getvalue()


def sample(*extra):
    return jar((MANIFEST, DEMO_MANIFEST), ("Demo.class/", fixture("Demo.class")), ("sealed.dat", fixture("sealed.dat")),
               ("plugin.yml", "name: Demo\nmain: Demo\n"), *extra)


def actions(found, may=False):
    return [(item["action"], item["detail"]) for item in found.actions if item["may"] is may]


def cli(*args, folder):
    result = subprocess.run([sys.executable, "-B", str(ROOT / "unpack.py"), *map(str, args)], cwd=ROOT,
                            env={**os.environ, "PEELBACK_UNSAFE_HOST_CLI": "1", "TMPDIR": str(folder)},
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)
    return result.stdout


class Java(unittest.TestCase):
    def test_main_decodes_strings_and_class_and_records_effects(self):
        found = read(sample(), "java", "sample.jar", seconds=5)
        self.assertTrue(found.done)
        self.assertIsNone(found.ended)
        self.assertIn("Main class: Demo.", found.notes)
        self.assertIn("Bukkit plugin: Demo.", found.notes)
        self.assertIn("Class versions: Java 8.", found.notes)
        self.assertIn(("run", "echo hello world"), actions(found))
        self.assertIn(("write", "output.txt"), actions(found))
        self.assertIn(("run", "echo hidden"), actions(found))
        self.assertIn(("run", "echo reflected"), actions(found))
        self.assertIn(("run", "echo unused"), actions(found, may=True))
        self.assertEqual(found.printed, ["plugin enabled"])
        layers = {item["name"]: item for item in found.layers}
        self.assertEqual(layers["Hidden.class"]["data"], fixture("Hidden.class"))
        self.assertEqual(layers["Hidden.class"]["format"], "java-class")
        self.assertEqual(layers["sealed.dat"]["data"], fixture("sealed.dat"))
        self.assertEqual(layers["output.txt"]["path"], "output.txt")
        self.assertEqual(layers["output.txt"]["data"], b"hello world")
        self.assertIn("java.lang.Runtime.exec", found.used)
        self.assertIn("Other programs and services", [item["area"] for item in found.report("java")["capabilities"]])
        self.assertIn(b'// Text: "hello world"', found.readable[1])
        self.assertIn(b"class Hidden", found.readable[1])

    def test_unknown_branch_switch_exceptions_and_interface(self):
        found = read(fixture("Flow.class"), "java-class", "Flow.class", seconds=5)
        self.assertIsNone(found.ended)
        self.assertEqual(found.printed, ["value is 7", "caught divide by zero", "known switch"])
        self.assertEqual(set(actions(found, may=True)), {("run", "echo first"), ("run", "echo second")})

    def test_invokedynamic_concat_and_lambda(self):
        found = read(fixture("Concat.class"), "java-class", "Concat.class", seconds=5)
        self.assertIsNone(found.ended)
        self.assertIn(("run", "echo concat 3 17"), actions(found))
        self.assertIn("lambda printed", found.printed)
        self.assertIn("Class versions: Java 11.", found.notes)

    def test_custom_string_bootstrap(self):
        found = read(fixture("Boot.class"), "java-class", "Boot.class", seconds=5)
        self.assertEqual(found.printed, ["bootstrap text"])
        self.assertIn(b'// Text: "bootstrap text"', found.readable[1])

    def test_gzip_and_url_class_loader_read_jar_members(self):
        nested = jar(("Hidden.class", fixture("Hidden.class")))
        data = jar(("Resource.class", fixture("Resource.class")), ("compressed", gzip.compress(b"plain text")),
                   ("lib/tools.jar", nested))
        found = read(data, "java", "sample.jar", seconds=5)
        self.assertIsNone(found.ended)
        self.assertIn("plain text", found.printed)
        self.assertIn(("run", "echo hidden"), actions(found))
        self.assertIn(("tools.jar", "java"), [(item["name"], item["format"]) for item in found.layers])

    def test_field_models_recover_configuration_and_handover(self):
        from unpack_java import JavaError, gcm
        key, nonce = bytes(16), bytes(12)
        vector = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
        self.assertEqual(gcm(key, nonce, 16, vector, b"", False, time.monotonic() + 2), bytes(16))
        with self.assertRaises(JavaError):
            gcm(key, nonce, 16, vector[:-1] + bytes([vector[-1] ^ 1]), b"", False, time.monotonic() + 2)
        settings = gcm(key, nonce, 16, b"host=example.org\nport=8042\n", b"", True, time.monotonic() + 2)
        native = b"\x7fELF" + bytes(60)
        blob = jar(("FieldDemo.class", fixture("FieldDemo.class")), ("settings.enc", settings), ("dummy-native", native))
        found = read(blob, "java", "fixture.jar", seconds=5)
        behavior = actions(found)
        self.assertIn(("connect", "example.org:8042"), behavior)
        self.assertIn(("download", "https://example.org/payload"), behavior)
        self.assertIn(("unknown-code", "https://example.org/payload (saved to fixture.payload)"), behavior)
        self.assertIn(("native", "fixture.so"), behavior)
        layers = found.layers
        self.assertTrue(any(item["format"] == "shell" and b"java handover" in item["data"] for item in layers))
        self.assertTrue(any(item["format"] == "elf" and item["path"] == "fixture.so" for item in layers))

    def test_jar_zip_quirks_and_damaged_class(self):
        blob = bytearray(jar(("Broken.class", b"invalid"), ("Demo.class/", b"old"), ("Demo.class/", fixture("Demo.class")),
                             (MANIFEST, DEMO_MANIFEST)))
        at = 0
        while (at := blob.find(b"PK\x01\x02", at)) != -1:
            struct.pack_into("<I", blob, at + 16, 0)
            at += 46
        data = b"prefix" + blob
        self.assertEqual(identify(data, SimpleNamespace(recursive=True), "data.bin"), "java")
        found = read(data, "java", "data.bin", seconds=5)
        self.assertIn(("run", "echo hello world"), actions(found))
        self.assertTrue(any("1 duplicate" in note for note in found.notes))
        self.assertTrue(any("1 damaged" in note for note in found.notes))

    def test_zip_with_classes_needs_a_jar_name_or_manifest(self):
        opts = SimpleNamespace(recursive=True)
        zip_data = jar(("Loop.class", fixture("Loop.class")))
        self.assertEqual(identify(zip_data, opts, "ordinary.zip"), "zip")
        self.assertEqual(identify(zip_data, opts, "library.jar"), "java")
        self.assertEqual(identify(jar((MANIFEST, DEMO_MANIFEST)), opts, "no-classes.jar"), "zip")
        self.assertEqual(identify(fixture("Loop.class"), opts, "arbitrary.bin"), "java-class")

    def test_signatures_des_and_endless_code(self):
        from unpack_java import des
        key = bytes.fromhex("133457799bbcdff1")
        ciphertext = bytes.fromhex("85e813540f0ab405")
        self.assertEqual(des(key, "ECB", None, ciphertext, False, time.monotonic() + 1), bytes.fromhex("0123456789abcdef"))
        started = time.monotonic()
        found = read(fixture("Loop.class"), "java-class", "Loop.class", seconds=3)
        self.assertLess(time.monotonic() - started, 3)
        self.assertTrue(found.done)
        self.assertTrue(any("limit" in note for note in found.notes))

    def test_nested_jar_reaches_cli_and_verify(self):
        inside = jar(("Concat.class", fixture("Concat.class")))
        java = sample(("BOOT-INF/lib/code.jar", inside), ("assets/logo.png", b"\x89PNG\r\n\x1a\n"), ("broken.class", b"bad"))
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            source, out = folder / "outer.zip", folder / "result"
            source.write_bytes(jar(("nested/demo.jar", java)))
            cli(source, "--recursive", "--unpack-only", "-o", out, folder=folder)
            report = json.loads((out / "report.json").read_text())
            layers = report["layers"]
            kinds = {item["name"].rsplit("/", 1)[-1]: item["format"] for item in layers}
            self.assertEqual(kinds["demo.jar"], "java")
            self.assertEqual(kinds["code.jar"], "java")
            self.assertEqual(kinds["Hidden.class"], "java-class")
            self.assertNotIn("logo.png", kinds)
            entry = next(item for item in layers if item["name"] == "code.jar")
            nested = json.loads((out / entry["pe_report"]).read_text())
            self.assertIn("echo concat 3 17", [item["detail"] for item in nested["behavior"]])
            original = next(item for item in layers if item["name"].endswith("demo.jar"))
            findings = json.loads((out / original["pe_report"]).read_text())
            recovered = out / original["pe_report"]
            self.assertIn("hello world", recovered.with_name(findings["code_result"]["path"]).read_text())
            self.assertFalse((folder / "output.txt").exists())
            cli("--verify", out, folder=folder)

    def test_pe_with_appended_jar(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            source, out = folder / "wrapper.exe", folder / "result"
            source.write_bytes(pe_fixture() + sample())
            cli(source, "--recursive", "--unpack-only", "-o", out, folder=folder)
            layers = json.loads((out / "report.json").read_text())["layers"]
            self.assertEqual(layers[0]["format"], "pe")
            self.assertTrue(any(item["format"] == "java" for item in layers))
            cli("--verify", out, folder=folder)


if __name__ == "__main__":
    unittest.main()
