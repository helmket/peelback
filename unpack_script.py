"""What a batch, PowerShell, VBScript or JScript file or a command line starts, read without running it."""

import ast
import base64
from itertools import islice
import ntpath
import operator
import re
from xml.etree import ElementTree

from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, MAX_SHELLS, POWERSHELL_RUNS, PS_START, PS_TOKEN
from unpack_start import RUNNERS, SHELLS, _ps_quote, _ps_start, _ps_value, _stem, shell_path, split_command_line

MAX_SCRIPT = 256 * 1024
MAX_SCRIPT_LINES = 5000
MAX_WORK = 4 * 1024 * 1024  # Characters that one launch may read from scripts and build from their variables.
MAX_SCRIPT_STARTS = 8  # On one line.
MAX_TOKENS = 2048  # Of one expression.
MAX_NESTING = 16
MAX_SCOPES = 32  # SETLOCAL inside SETLOCAL, as in cmd.exe.
# What may stand in front of a command in cmd.exe.
CMD_RUNS = re.compile(r'(?:"[^"]*?\bcmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)((?:\s*/(?![ckr])[a-z](?::\w+)?)*)\s*/[ckr]\s*', re.I)
PS_OPTION = re.compile(r"^-(?:(?:nop\w*|noe\w*|noni\w*|nol\w*|sta|mta)\s+|"
                       r'(?:ep|ex|exec\w*|w(?:indowstyle)?|inputf\w*|outputf\w*)\s+(?:"[^"]*"|\S+)\s+)', re.I)
SCRIPT_STARTS = re.compile(r"\.(run|exec|shellexecute|create)\b", re.I)  # Methods of WScript.Shell, Shell.Application and WMI.
# A string of each language. One that nothing closes goes on to the end of its line or text, so that no quote is read twice.
SCRIPT_STRINGS = {".ps1": r"""'(?:''|[^'])*'?|"(?:`.|""|[^"`])*"?""", ".vbs": r'"(?:""|[^"\n])*"?',
                  ".js": r"""'(?:\\.|[^'\\\n])*'?|"(?:\\.|[^"\\\n])*"?""", ".bat": r'"[^"\n]*"?'}
SCRIPT_LEX = {
    ".ps1": re.compile(r"""(@"[ \t]*\r?\n(?:.*?\n)?(?:"@(?=\s|;|$)|\Z)"""
                       r"""|@'[ \t]*\r?\n(?:.*?\n)?(?:'@(?=\s|;|$)|\Z)|<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*)"""
                       r"""|""" + SCRIPT_STRINGS[".ps1"] + "|`.", re.S),
    ".vbs": re.compile(SCRIPT_STRINGS[".vbs"] + r"""|('[^\n]*|(?<![^\s:])Rem(?=\s|:|$)[^\n]*)""", re.I),
    ".js": re.compile(SCRIPT_STRINGS[".js"] + r"""|(//[^\n]*|/\*.*?(?:\*/|\Z))""", re.S),
}
BATCH_COMMENT = re.compile(r"\s*@?\s*(?:::|rem(?:\s|$))", re.I)
BATCH_DUP = r"[<>]&[0-9]+"
# cmd.exe reads %names% before it splits a line, and !names! when the command runs. One pass from left to right.
BATCH_PERCENT = re.compile(r"%(?:(?P<percent>%)|(?P<star>\*)|(?P<modifier>~[a-z]*)?(?P<digit>[0-9])"
                           r"|(?P<name>[^%:\n]+)(?::(?P<change>[^%\n]*))?%)", re.I)
BATCH_DYNAMIC = {"cd", "cmdcmdline", "cmdextversion", "date", "errorlevel", "highestnumanodenumber", "random", "time"}
BATCH_DELAYED = re.compile(r"!(?P<name>[^!:\n]+)(?::(?P<change>[^!\n]*))?!")
BATCH_CARET = re.compile(r'("[^"\n]*"?)|\^(.?)')
BATCH_REDIRECT = re.compile(r'"[^"\n]*"|\^.|(?:[0-9])?(?:(?:' + BATCH_DUP + r')|([<>])\1?\s*("[^"]*"|[^\s<>&|]+))')
PS_VARIABLE = re.compile(r"\$(?:\{(env:\w+)\}|(env:\w+|\w+))", re.I)
PS_FILE = re.compile(r"^-(?:f|fi|fil|file)\s+", re.I)
# A method that starts a program: of WScript.Shell, Shell.Application, WMI and .NET.
PS_METHOD = re.compile(r"(?:\.(run|exec|shellexecute|create|start)|::(start))\s*(?=\()", re.I)
# Another command that starts a program, given a value that was not written out.
PS_UNKNOWN_TARGET = re.compile(r"(?:(?:invoke-item|ii)\s+(?:-(?:path|literalpath)\s+)?"
                               r"|new-scheduledtaskaction\b.*\s-exe\w*\s+)[$@(]", re.I)
# The tokens of an expression.
EXPRESSION = {
    ".ps1": re.compile(SCRIPT_STRINGS[".ps1"] + r"""|\$\{[\w:]+\}|\$[\w:]+|::|-[A-Za-z]+|\d+|[A-Za-z_][\w-]*|\S"""),
    ".vbs": re.compile(SCRIPT_STRINGS[".vbs"] + r'|\d+|[A-Za-z_]\w*|\S'),
    ".js": re.compile(SCRIPT_STRINGS[".js"] + r"""|\d+|[A-Za-z_$][\w$]*|\S"""),
}


def _statements(text, kind):
    """Split command lists without splitting quotes or grouped statements."""
    batch = kind == ".bat"
    quotes = SCRIPT_STRINGS[kind] + {".bat": r"|\^.", ".ps1": "|`.", ".js": ""}[kind]
    tokens = re.compile(quotes + ("|" + BATCH_DUP if batch else "") + r"|(&&|\|\||[&|;\n(){}])", re.S)
    opens, closes = ("(", ")") if batch else ("({", ")}")
    nesting, before, start = 0, "", 0
    for match in tokens.finditer(text):
        token = match[1]
        if not token:
            continue
        if token in opens:
            nesting += 1
        elif token in closes:
            nesting = max(0, nesting - 1)
            # A block ends its statement without a separator.
            if (token == "}" and not nesting and re.match(r"\s*(?:if|else|for|foreach|while|switch|try|function)\b", text[start:match.start()], re.I)
                    and not re.match(r"\s*(?:else|elseif|catch|finally)\b", text[match.end():match.end() + 200], re.I)):
                yield before, text[start:match.end()].strip()
                before, start = "\n", match.end()
        elif not nesting and (token != ";" or not batch):
            part = text[start:match.start()].strip()
            if token == "\n" and not batch and (
                    part[:2].casefold() == "if" and part.endswith(")") and
                    (kind == ".js" or text[match.end():match.end() + 200].lstrip().startswith("{"))
                    or part.endswith("}") and re.match(r"\s*else(?:if)?\b", text[match.end():match.end() + 200], re.I)):
                continue
            if part or token != "\n":
                yield before, part
                before = token
            start = match.end()
    yield before, text[start:].strip()


def _group(text, left, right, kind=".ps1"):
    """The inside of the group that a text begins with, and what follows it. Nested groups stay whole."""
    masked = (_script_code(text, kind, mask_strings=True) if kind != ".bat"
              else re.sub(r'"[^"]*"|\^.', lambda m: " " * len(m[0]), text))
    depth = 0
    for match in re.finditer(re.escape(left) + "|" + re.escape(right), masked):
        depth += 1 if match[0] == left else -1
        if not depth:
            return text[1:match.start()], text[match.end():]
    return "", ""


def _branches(text, left, right, kind=".ps1"):
    """The group that a condition guards and its optional else arm."""
    if not text.startswith(left):
        return text, ""
    inside, rest = _group(text, left, right, ".bat" if left == "(" else kind)
    tail = re.match(r"\s*else\b\s*(.+)|\s*else(if\b.+)", rest, re.I | re.S)
    return inside, (tail[1] or tail[2]).strip() if tail else ""


class World:
    """What scripts and command lines find around them. Each answer may be None for not known."""

    def __init__(self, expand=str, exists=lambda _: None, glob=lambda _: None, directory=lambda _: None):
        self.expand, self.exists, self.glob, self.directory = expand, exists, glob, directory
        self.work = MAX_WORK  # What all scripts of one launch have left together.
        self.cut = False  # Whether a script was too long to read completely.

    def spend(self, size):
        """Whether there is room for this many more characters of work."""
        self.work -= size
        self.cut = self.cut or self.work < 0
        return self.work >= 0


class _Unknown(Exception):
    """An expression that the model cannot work out."""


def _text(value):
    if isinstance(value, (str, int)):
        return str(value)
    raise _Unknown


def _joined(values, separator=""):
    values = [_text(value) for value in values]
    if sum(map(len, values)) + len(separator) * len(values) > MAX_COMMAND_LINE:
        raise _Unknown
    return separator.join(values)


def _path(parts):
    _joined(parts, "\\")
    return ntpath.join(*map(_text, parts))


def _replaced(value, old, new, flags=0, count=0):
    """value with old replaced by new, or None when the result would be longer than a command line."""
    old = re.escape(old)
    if len(value) + (len(re.findall(old, value, flags)) if old else len(value)) * len(new) > MAX_COMMAND_LINE:
        return None
    return re.sub(old, lambda _: new, value, count, flags) if old else value


class _Value:
    """One expression of a script, read as the text, number or list that it stands for. None is an object the model does
    not know, and _Unknown says that the whole cannot be told. Length, nesting and work are bounded."""

    def __init__(self, text, kind, shell):
        self.text, self.kind, self.shell = text[:MAX_COMMAND_LINE], kind, shell
        self.tokens = list(islice(EXPRESSION[kind].finditer(self.text), MAX_TOKENS))
        self.at = self.depth = 0
        self.work = 4 * MAX_TOKENS

    def made(self, value):
        """Every value that is read or built comes through here, which bounds its length and the memory of all together."""
        size = len(value) if isinstance(value, (str, bytes, list)) else 1
        if size > MAX_COMMAND_LINE or not self.shell.world.spend(size):
            raise _Unknown
        return value

    def peek(self):
        return self.tokens[self.at][0] if self.at < len(self.tokens) else ""

    def take(self, expected=None):
        token = self.peek()
        if not token or expected and token.casefold() != expected:
            raise _Unknown
        self.at += 1
        return token

    def accept(self, expected):
        found = self.peek().casefold() == expected
        self.at += found
        return found

    def expression(self):
        value = self.concatenation()
        while self.kind == ".ps1" and self.peek().casefold() in ("-join", "-replace"):
            if self.take().casefold() == "-join":
                value = _joined(value if isinstance(value, list) else [value], _text(self.concatenation()))
                continue
            old = _text(self.term())
            new = _text(self.term()) if self.accept(",") else ""
            if not re.fullmatch(r"[\w #@!~,;:=%&'-]*", old):  # A regular expression.
                raise _Unknown
            value = _replaced(_text(value), old, new, re.I)
        return self.made(value)

    def concatenation(self):
        value = self.formatted()
        while self.peek() == "+" or self.kind == ".vbs" and self.peek() == "&":
            sign, other = self.take(), self.formatted()
            if isinstance(value, list):
                value = (value + (other if isinstance(other, list) else [other]))[:MAX_TOKENS]
            elif sign == "+" and isinstance(value, int) and isinstance(other, int) and abs(value + other) < 1 << 32:
                value += other
            else:
                value = _joined((value, other))
            self.made(value)
        return value

    def formatted(self):
        value = self.term()
        if self.kind == ".ps1" and self.accept("-f"):
            items = [self.term()]
            while self.accept(","):
                items.append(self.term())
            parts = re.split(r"\{(\d{1,3})\}", _text(value))
            value = _joined([items[int(part)] if index % 2 else part for index, part in enumerate(parts)])
        return value

    def term(self):
        self.depth += 1
        self.work -= 1
        if self.depth > MAX_NESTING or self.work < 0:
            raise _Unknown
        value, chain = self.primary()
        while True:
            self.made(value)
            if self.accept("."):
                name = self.take()
                value = (self.method(value, chain, name.casefold(), self.listed("(", ")")) if self.peek() == "("
                         else self.member(value, chain, name))
                chain = f"{chain}.{name}"
            elif self.peek() == "[" and isinstance(value, (str, list)):
                index = self.listed("[", "]")
                value = value[index[0]] if len(index) == 1 else _joined([value[i] for i in index])
            else:
                self.depth -= 1
                return value

    def listed(self, opening, closing):
        self.take(opening)
        values = []
        while not self.accept(closing):
            if values:
                self.take(",")
            values.append(self.expression())
        return values

    def primary(self):
        """The value that a term begins with, and the name it goes by."""
        token = self.take()
        word = token.casefold()
        if token[0] in "'\"":
            return self.literal(token), ""
        if token.isdigit():
            return int(token[:10]), ""
        if token == "(" or token == "@" and self.kind == ".ps1":
            self.at -= token == "("
            values = self.listed("(", ")")
            return (values[0] if len(values) == 1 and token == "(" else values), ""
        if token == "[":
            if self.kind == ".ps1":
                return self.static(), ""
            self.at -= 1
            return self.listed("[", "]"), ""
        if self.kind == ".ps1":
            if word == "-join":
                value = self.term()
                return _joined(value if isinstance(value, list) else [value]), ""
            if word == "join-path":
                return self.join_path(), ""
            if token[0] == "$":
                return self.variable(token), ""
            raise _Unknown
        if word == "new":
            self.take()
            if self.peek() == "(":
                self.listed("(", ")")
            return None, ""
        if self.peek() == "(":
            return self.function(word, self.listed("(", ")")), token
        name = word if self.kind == ".vbs" else token
        return self.shell.names.get(name), name

    def literal(self, token):
        if len(token) < 2 or token[-1] != token[0]:
            raise _Unknown
        body = token[1:-1]
        if self.kind == ".vbs":
            return body.replace('""', '"')
        if self.kind == ".js":
            return re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))",
                          lambda m: m[3] if m[3] else chr(int(m[1] or m[2], 16)), body)
        if token[0] == "'":
            return body.replace("''", "'")
        parts = re.split(r'(`.|""|\$\([^()]*\)|\$\{[\w:]+\}|\$(?:env:)?\w+)', body, flags=re.I)
        for index in range(1, len(parts), 2):
            part = parts[index]
            if part[0] == "$":
                reader = _Value(part[2:-1] if part.startswith("$(") else part, self.kind, self.shell)
                reader.depth, reader.work = self.depth + 1, self.work // 2
                parts[index] = _text(reader.expression())
                self.work = reader.work
            else:
                parts[index] = part[1]
        return _joined(parts)

    def variable(self, token):
        name = token[1:].strip("{}")
        if name.casefold().startswith("env:"):
            own = self.shell.names.get("$" + name.casefold())  # The script may have set it.
            return own if isinstance(own, str) else self.environment(name[4:])
        name = name.casefold()
        if name == "psscriptroot" and self.shell.path:
            return ntpath.dirname(self.shell.path)
        value = "" if name == "null" else self.shell.names.get("$" + name)
        if value is None:
            raise _Unknown
        return value

    def environment(self, name):
        value = self.shell.expand(f"%{name}%")
        if value == f"%{name}%":
            raise _Unknown
        return value

    def join_path(self):
        """Join-Path takes words as a command does, up to the end of the group."""
        rest = self.text[self.tokens[self.at - 1].end():]
        inside, _ = _group("(" + rest, "(", ")")
        rest = inside or rest
        end = self.tokens[self.at - 1].end() + len(rest)
        while self.at < len(self.tokens) and self.tokens[self.at].start() < end:
            self.at += 1
        words = [_ps_value(word) for word in PS_TOKEN.findall(self.shell.ps_expand(rest))
                 if word.casefold() not in ("-path", "-childpath")]
        if len(words) < 2 or any("$" in word or word.startswith("(") for word in words):
            raise _Unknown
        return _path(words)

    def static(self):
        """[Type]::Member, or a cast such as [char]97."""
        names = []
        while (token := self.take()) != "]" and len(names) < 12:
            names.append(token.casefold())
        kind = "".join(names).removeprefix("system.")
        if kind in ("char", "string") and self.peek() != "::":
            return chr(int(self.term())) if kind == "char" else _text(self.term())
        self.take("::")
        member = self.take().casefold()
        arguments = self.listed("(", ")") if self.peek() == "(" else None
        if kind == "text.encoding" and member in ("utf8", "unicode", "ascii", "default"):
            return ("encoding", {"unicode": "utf-16le"}.get(member, "utf-8"))
        if arguments is None:
            raise _Unknown
        if kind == "io.path" and member == "combine" and arguments:
            return _path(arguments)
        if kind == "io.path" and member == "gettemppath":
            return self.environment("TEMP") + "\\"
        if kind == "environment" and member == "getenvironmentvariable":
            return self.environment(_text(arguments[0]))
        if kind == "convert" and member == "frombase64string":
            return base64.b64decode(_text(arguments[0]), validate=True)
        if kind == "string" and member == "join":
            items = arguments[1] if len(arguments) == 2 and isinstance(arguments[1], list) else arguments[1:]
            return _joined(items, _text(arguments[0]))
        raise _Unknown

    def member(self, value, chain, name):
        word = name.casefold()
        if word == "scriptfullname" and chain.casefold() == "wscript":
            return self.shell.path
        if word == "currentdirectory" and self.shell.cwd:
            return self.shell.cwd
        if word == "path" and isinstance(value, str):
            return value
        return self.shell.names.get(f"{chain}.{name}".casefold() if self.kind == ".vbs" else f"{chain}.{name}")

    def method(self, value, chain, name, arguments):
        if name == "expandenvironmentstrings":
            return re.sub(r"%[\w()]+%", lambda m: self.shell.expand(m[0]), _text(arguments[0]))[:MAX_COMMAND_LINE]
        if name == "getspecialfolder" and arguments == [2]:
            return self.shell.expand("%TEMP%")
        if name == "getparentfoldername":
            return ntpath.dirname(_text(arguments[0]))
        if name == "buildpath":
            return _path(arguments[:2])
        if name == "fromcharcode" and chain.casefold() == "string":
            return _joined([chr(code) for code in arguments])
        if name == "getstring" and isinstance(value, tuple) and isinstance(arguments[0], (bytes, list)):
            return bytes(arguments[0]).decode(value[1])[:MAX_COMMAND_LINE]
        if isinstance(value, list) and name in ("join", "reverse"):
            return value[::-1] if name == "reverse" else _joined(value, _text(arguments[0]) if arguments else ",")
        if isinstance(value, str):
            if name == "replace":
                old, new = map(_text, arguments)
                return _replaced(value, old, new, count=1 if self.kind == ".js" else 0)
            if name == "split":
                separator = _text(arguments[0])
                return (value.split(separator) if separator else list(value))[:MAX_TOKENS]
            if name in ("tolower", "tolowercase", "toupper", "touppercase"):
                return value.upper() if "upper" in name else value.lower()
            if name in ("tostring", "trim"):
                return value.strip() if name == "trim" else value
        raise _Unknown

    def function(self, name, arguments):
        """The built-in functions of VBScript. Another call gives an object the model does not know."""
        if self.kind != ".vbs":
            return None
        if name in ("chr", "chrw", "chrb"):
            return chr(int(arguments[0]))
        if name == "array":
            return arguments
        if name == "join":
            return _joined(arguments[0], _text(arguments[1]) if len(arguments) > 1 else " ")
        if name in ("strreverse", "lcase", "ucase", "trim", "cstr", "split", "replace"):
            value = _text(arguments[0])
            if name == "split":
                return value.split(_text(arguments[1]) if len(arguments) > 1 else " ")[:MAX_TOKENS]
            if name == "replace":
                return _replaced(value, _text(arguments[1]), _text(arguments[2]))
            return {"strreverse": value[::-1], "lcase": value.lower(), "ucase": value.upper(), "trim": value.strip()}.get(name, value)
        return None


def _value(text, kind, shell):
    """What an expression stands for, or None when that cannot be told."""
    if not text.strip():
        return ""
    try:
        reader = _Value(text.strip(), kind, shell)
        value = reader.expression()
        return value if reader.at == len(reader.tokens) else None
    except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
        return None


def _commas(text, kind):
    """The parts of a list that top-level commas separate. The end of the statement or of an outer group ends it."""
    depth, start = 0, 0
    for match in re.finditer(r"[()\[\]{},;:]" if kind == ".vbs" else r"[()\[\]{},;]", _script_code(text, kind, mask_strings=True)):
        if match[0] in "([{":
            depth += 1
        elif match[0] in ")]}" and depth:
            depth -= 1
        elif not depth and match[0] != ",":
            yield text[start:match.start()]
            return
        elif not depth:
            yield text[start:match.start()]
            start = match.end()
    yield text[start:]


def _call_values(text, kind, shell):
    """The values that a method or procedure is given, with or without parentheses of its own."""
    text = text.strip()[:MAX_COMMAND_LINE]
    if text.startswith("("):
        inside, rest = _group(text, "(", ")", kind)
        if not rest.lstrip().startswith(("&", "+", ".", ",")):
            text = inside
    return [_value(part, kind, shell) for part in islice(_commas(text, kind), MAX_SCRIPT_STARTS)]


def _method_command(method, values):
    """The command line that a start method runs, given its first value is known."""
    command = values[0]
    if method in ("shellexecute", "start"):
        command = '"' + command.strip('"') + '"'
        if len(values) > 1 and values[1]:
            command += " " + (" ".join(map(str, values[1])) if isinstance(values[1], list) else str(values[1]))
    return command


def _unknown_start(command):
    """A start whose program cannot be told. It goes on with $ in front, so that it is reported as not followed."""
    program = split_command_line(command)[0]
    return command if re.match(r"\$\w|@\w", program) else "$unknown " + command


def _arithmetic(text, names):
    """The whole number that SET /A computes from numbers and known variables, or None."""
    signs = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
             ast.Div: lambda a, b: int(a / b), ast.Mod: lambda a, b: a - b * int(a / b)}

    def number(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name):
            return int(names.get(node.id.casefold(), ""))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -number(node.operand)
        if isinstance(node, ast.BinOp) and type(node.op) in signs:
            value = signs[type(node.op)](number(node.left), number(node.right))
            return (value + 2**31) % 2**32 - 2**31
        raise ValueError

    try:
        return number(ast.parse(text.strip(), mode="eval").body) if len(text) <= 100 else None
    except (SyntaxError, ValueError, ZeroDivisionError, OverflowError):
        return None


def _path_part(value, modifier, cwd):
    """%~dp0 and its relatives, of a parameter or of the variable of FOR. None for what the model does not know."""
    path, letters = value.strip('"'), modifier[1:].casefold()
    if not letters:
        return path
    if set(letters) - set("fdpnxs"):
        return None
    path = path and (shell_path(path, cwd) or path)
    if "f" in letters:
        return path
    drive, rest = ntpath.splitdrive(path)
    folder, name = ntpath.split(rest)
    stem, extension = ntpath.splitext(name)
    return ((drive if "d" in letters else "") + (folder.rstrip("\\") + "\\" if "p" in letters and folder else "")
            + (stem if "n" in letters else "") + (extension if "x" in letters else ""))


def _changed(value, change):
    """%NAME:~start,length% and %NAME:old=new%."""
    if change is None:
        return value
    if cut := re.fullmatch(r"~\s*(-?\d{1,5})(?:\s*,\s*(-?\d{1,5}))?", change):
        start = int(cut[1])
        value = value[max(0, len(value) + start) if start < 0 else start:]
        return value if cut[2] is None else value[:int(cut[2])]
    old, separator, new = change.partition("=")
    if not separator or not old:
        return None
    if old.startswith("*"):
        found = value.casefold().find(old[1:].casefold())
        return value if found < 0 else (new + value[found + len(old) - 1:])[:MAX_COMMAND_LINE]
    return _replaced(value, old, new, re.I)


class _Shell:
    """Bounded interpretation of local shell control flow. An unmodeled result is unknown."""

    def __init__(self, world, path="", arguments=(), cwd="", delayed=False):
        self.world, self.expand = world, world.expand
        self.path, self.arguments = path, arguments
        # Location and its stack, variables and their scopes, file facts, last status and cmd options.
        self.cwd, self.locations = cwd, []
        self.names, self.names_known = {}, True
        self.owners = set()  # Names whose fields are among the names.
        self.wmi = False  # Whether the script names the WMI class whose Create method starts programs.
        self.scopes, self.scope_base, self.delayed = [], 0, delayed
        self.files, self.files_known = {}, True
        self.status, self.ok = 0, True  # ERRORLEVEL, and what && and || go by.
        self.functions = {}
        self.steps = MAX_SCRIPT_LINES
        self.level = 0  # How many shells this one runs inside.

    def step(self, text):
        """Count one more statement. False when the script has had its share."""
        self.steps -= 1
        return self.steps >= 0 and self.world.spend(len(text) + 16)

    def result(self, success, doubtful=False):
        """Note how a built-in ended. One that the model cannot judge is taken to succeed for &&, as it ordinarily does,
        so that what follows is not hidden. ERRORLEVEL and || stay open then."""
        self.status = None if doubtful or success is None else int(not success)
        self.ok = None if doubtful else "assumed" if success is None else success

    def exists(self, path, directory=False):
        path = shell_path(path, self.cwd) if path is not None else None
        if path is None:
            return None
        key = path.casefold(), directory
        if key in self.files:
            return self.files[key]
        return (self.world.directory if directory else self.world.exists)(path) if self.files_known else None

    def glob(self, path):
        absolute = shell_path(path, self.cwd)
        if absolute is None or not self.files_known or self.files:
            return None
        matches = self.world.glob(absolute)
        if not ntpath.dirname(path.strip('"')) and matches is not None:
            return tuple(ntpath.basename(item.strip('"')) for item in matches)
        return matches

    def location(self, path, doubtful, push=False, pop=False):
        target = self.locations[-1] if pop and self.locations else shell_path(path, self.cwd)
        known = (bool(self.locations) if pop else
                 True if target is not None and target == self.cwd else self.exists(target, directory=True))
        self.result(known, doubtful)
        if known is False:
            return
        if pop:
            self.locations.pop()
        elif push:
            self.locations.append(None if doubtful or known is None else self.cwd)
        self.cwd = target if known and not doubtful else None

    def scope(self, names, delayed):
        self.names, self.delayed = names, delayed

    def condition(self, expression, kind):
        """Return a known branch, or None when the model lacks its inputs."""
        expression, negated = expression.strip(), False
        while True:
            outer = re.fullmatch(r"(?:(-not\b|not\b|!)\s*(.+)|\((.*)\))", expression, re.I | re.S)
            if not outer:
                break
            negated ^= bool(outer[1])
            expression = (outer[2] or outer[3] or "").strip()
        if expression.casefold() in (("$true", "$false") if kind == ".ps1" else ("true", "false")):
            return expression.casefold().endswith("true") != negated
        if kind == ".ps1":
            test = re.fullmatch(r"""(?:Test-Path\s+(?:-LiteralPath\s+|-Path\s+)?|\[(?:System\.)?IO\.File\]::Exists\(\s*)"""
                                r"""("[^"]*"|'[^']*'|[^\s()]+)\s*\)?""", expression, re.I)
        else:
            test = re.fullmatch(r"\w+\.FileExists\s*\(\s*([^()]+)\s*\)", expression, re.I)
        if not test:
            return None
        path = test[1].strip('"\'') if kind == ".ps1" else _value(test[1], kind, self)
        known = self.exists(path) if isinstance(path, str) else None
        return None if known is None else known != negated

    def _batch_expand(self, text, pattern=BATCH_PERCENT):
        """Replace %names% or !names! in one pass. What is not known stays as written."""
        text = text[:MAX_COMMAND_LINE]
        parts, size, done, position = [], 0, 0, 0
        while size <= MAX_COMMAND_LINE and (match := pattern.search(text, position)):
            value = self._batch_reference(match)
            if value is None:
                position = match.end() if self.path else match.start() + 1
                continue
            parts += text[done:match.start()], value
            size += match.start() - done + len(value)
            done = position = match.end()
        expanded = ("".join(parts) + text[done:])[:MAX_COMMAND_LINE]
        return expanded if self.world.spend(len(expanded)) else text

    def _batch_reference(self, match):
        found = match.groupdict()
        if found.get("name") is None:  # %%, %* and %1: a batch file has them, a command line leaves them.
            if not self.path:
                return None
            if found["percent"]:
                return "%"
            if found["star"]:
                return " ".join(f'"{arg}"' if " " in arg else arg for arg in self.arguments)[:MAX_COMMAND_LINE]
            number, modifier = int(found["digit"]), found["modifier"]
            value = self.path if not number else (self.arguments[number - 1:number] or [""])[0]
            if modifier:
                return _path_part(value, modifier, self.cwd)
            return f'"{value}"' if " " in value else value
        name = found["name"].casefold()
        reference = f"%{name}%"
        if name in self.names:
            value = self.names[name]
        elif name == "errorlevel" and self.status is not None:
            value = str(self.status)
        elif name == "cd" and self.cwd not in ("", None):
            value = self.cwd
        else:
            value = self.expand(f"%{found['name']}%")
        if value.casefold() == reference:
            if name in self.names or name in BATCH_DYNAMIC or not self.path or not self.names_known:
                return None
            return found["change"] or ""  # Never set. A batch file reads that as nothing, a command line as it stands.
        return _changed(value, found["change"])

    def _delayed(self, text):
        """!NAME! takes its value when the command runs, also inside a group."""
        return self._batch_expand(text, BATCH_DELAYED) if self.delayed else text

    def batch(self, code):
        """Follow labels and the common built-ins that govern execution."""
        code = re.sub(r"\^\r?\n", "", code)
        code = "\n".join("" if BATCH_COMMENT.match(line) else line for line in code.splitlines()[:MAX_SCRIPT_LINES])
        parts = list(islice(_statements(code, ".bat"), MAX_SCRIPT_LINES))
        labels = {part[1:].casefold(): index for index, (_, part) in enumerate(parts)
                  if re.fullmatch(r":[^\s:]+", part)}
        yield from self._batch_frame(parts, labels, False, 0)

    def _batch_frame(self, parts, labels, doubtful, depth, position=0):
        previous, self.scope_base = self.scope_base, len(self.scopes)
        try:
            yield from self._batch_list(parts, labels, doubtful, depth, position)
        finally:
            while len(self.scopes) > self.scope_base:
                self.scope(*self.scopes.pop())
            self.scope_base = previous

    def _batch_list(self, parts, labels, doubtful, depth, position=0, root=None):
        if depth > MAX_SHELLS * 2:
            return
        jumps, before_jump, meet = set(), doubtful, None
        expanded, end = {}, 0
        while position < len(parts) and self.step(parts[position][1]):
            if meet is not None and position >= meet:
                doubtful, meet = before_jump, None
            before, part = parts[position]
            if root is None:
                if position >= end:
                    end = position + 1
                    while end < len(parts) and parts[end][0] in ("&", "&&", "||", "|"):
                        end += 1
                    expanded = {index: self._batch_expand(parts[index][1]) for index in range(position, end)}
                part = expanded.get(position, part)
            position += 1
            part = part.lstrip("@ ")
            if not part or part.startswith(":") or BATCH_COMMENT.match(part):
                continue
            gated = before in ("&&", "||")
            if gated and self.ok in (True, False) and self.ok != (before == "&&"):
                continue
            guard = doubtful or gated and (self.ok is None or self.ok == "assumed" and before == "||")
            flow = yield from self._batch_statement(part, guard, depth, parts if root is None else root, labels)
            if flow:
                if guard or flow.startswith("?"):
                    label = flow.lstrip("?")
                    jumps.add(label)
                    target = labels.get(label, len(parts)) if root is None else len(parts)
                    if target >= position:  # A loop that waits for something goes on below it.
                        doubtful, meet = True, max(target, meet or 0)
                elif root is not None:
                    return flow
                elif flow == ":eof":
                    return
                elif flow not in labels:
                    return
                else:
                    position = labels[flow] + 1
                    end = 0
        return "?" + (jumps.pop() if len(jumps) == 1 else "") if jumps else None

    def _batch_statement(self, line, doubtful, depth, parts, labels):
        if depth > MAX_SHELLS * 2 or not self.world.spend(len(line)):
            return
        if line.startswith("("):
            block, _ = _branches(line, "(", ")")
            group = list(islice(_statements(block, ".bat"), MAX_SCRIPT_LINES))
            return (yield from self._batch_list(group, labels, doubtful, depth + 1, root=parts))
        if not line:
            return
        if not re.match(r"(?:if|for)\b", line, re.I):
            line = self._delayed(line)
        word, *args = line.split(None, 1)
        verb, rest = word.casefold(), args[0] if args else ""
        if verb == "if":
            head = re.match(r"(?:(/i)\s+)?(?:(not)\s+)?", rest, re.I)
            test = rest[head.end():]
            unary = re.fullmatch(r'(exist|defined|errorlevel)\s+("[^"]*"|\S+)\s+(.+)', test, re.I | re.S)
            compare = re.fullmatch(r'("[^"]*"|[^\s=]*)\s*==\s*("[^"]*"|\S+)\s+(.+)', test, re.S)
            known, tail = None, ""
            if unary:
                key, value, tail = unary.groups()
                key, value = key.casefold(), self._delayed(value.strip('"'))
                if key == "exist":
                    known = self.exists(value)
                elif key == "defined":
                    key, reference = value.casefold(), f"%{value}%"
                    value = self.names.get(key, self.expand(reference))
                    known = None if key in self.names and value == reference else bool(value and value != reference)
                elif self.status is not None and re.fullmatch(r"-?[0-9]{1,10}", value):
                    known = self.status >= int(value)
            elif compare:
                first, second, tail = compare.groups()
                first, second = self._delayed(first), self._delayed(second)
                if not re.search("[%!]", first + second):
                    known = first.casefold() == second.casefold() if head[1] else first == second
            else:
                other = re.match(r'\S+\s+(?:equ|neq|lss|leq|gtr|geq)\s+\S+\s+(.+)', test, re.I | re.S)
                if other:
                    tail = other[1]
            if known is not None and head[2]:
                known = not known
            yes, no = _branches(tail, "(", ")")
            possible_flow = None
            for result, block in ((True, yes), (False, no)):
                if block and (known is None or known == result):
                    group = list(islice(_statements(block, ".bat"), MAX_SCRIPT_LINES))
                    flow = yield from self._batch_list(group, labels, doubtful or known is None, depth + 1, root=parts)
                    if flow:
                        possible_flow = flow if known is not None else (
                            "?" + flow.lstrip("?") if possible_flow in (None, "?" + flow.lstrip("?")) else "?")
            return possible_flow
        if verb == "for":
            loop = re.fullmatch(r"(.*?)\s+%{1,2}([a-z])\s+in\s+\((.*?)\)\s+do\s+(.+)", " " + rest, re.I | re.S)
            if loop:
                options, variable, values, body = loop.groups()
                elements = list(islice((match[0] for match in re.finditer(r'"[^"]*"|[^\s,;]+', values)), MAX_MENTIONS))
                simple = not options.strip() and "%" not in values
                if simple and any("*" in value or "?" in value for value in elements):
                    found = [self.glob(value) if "*" in value or "?" in value else (value,) for value in elements]
                    simple = all(matches is not None for matches in found)
                    if simple:
                        elements = [match for matches in found for match in matches]
                for value in islice(elements if simple else ("",), MAX_MENTIONS):
                    if not self.step(body):
                        break
                    command = body if not simple else re.sub(
                        rf"%{{1,2}}(~[a-zA-Z]*)?{variable}(?!\w)",
                        lambda m: value if not m[1] else _path_part(value, m[1], self.cwd) or m[0], body)
                    flow = yield from self._batch_statement(command, doubtful or not simple, depth + 1, parts, labels)
                    if flow:
                        return flow if simple else "?" + flow.lstrip("?")
            return
        if verb == "goto":
            label = rest.casefold().lstrip(":")
            return ":eof" if label == "eof" else label
        if verb == "exit":
            value = rest[2:].strip() if rest.casefold().startswith("/b") else rest
            if value:
                self.status = int(value) if not doubtful and re.fullmatch(r"-?[0-9]{1,10}", value) else None
                self.ok = None if self.status is None else not self.status
            return ":eof"
        if verb == "call" and rest.startswith(":"):
            label, *arguments = split_command_line(rest)
            if label[1:].casefold() in labels:
                previous, self.arguments = self.arguments, arguments
                try:
                    yield from self._batch_frame(parts, labels, doubtful, depth + 1, labels[label[1:].casefold()] + 1)
                finally:
                    self.arguments = previous
            return
        if verb == "call":  # CALL reads the %names% of its command once more.
            self.names_known = self.names_known and ".exe" in rest.casefold()  # Another batch file may set some.
            return (yield from self._batch_statement(self._batch_expand(rest), doubtful, depth + 1, parts, labels))

        def redirect(match):
            if match[1] == ">" and match[2].strip('"').casefold() not in ("nul", "con", "prn", "aux"):
                target = shell_path(match[2], self.cwd)
                if target is not None:
                    created = not doubtful and self.exists(ntpath.dirname(target), directory=True)
                    self.files[target.casefold(), False] = created or None
                else:
                    self.files.clear()
                    self.files_known = False
            return match[0] if match[0][0] in '"^' else ""

        line = BATCH_CARET.sub(lambda m: m[1] or m[2] or "", BATCH_REDIRECT.sub(redirect, line)).strip()
        if not line:
            return
        word, *args = line.split(None, 1)
        verb, rest = word.casefold(), args[0] if args else ""
        if re.match(r"set(?![\w.])", verb):
            self._batch_set(line[3:].strip(), doubtful)
            return
        if verb in ("setlocal", "endlocal"):
            if verb == "setlocal":
                if len(self.scopes) - self.scope_base >= MAX_SCOPES:
                    return
                self.scopes.append((self.names.copy(), self.delayed))
                for option in rest.casefold().split():
                    if option in ("enabledelayedexpansion", "disabledelayedexpansion"):
                        self.delayed = None if doubtful else option.startswith("enable")
                if rest:
                    self.result(True, doubtful)
            elif len(self.scopes) > self.scope_base:
                names, delayed = self.scopes.pop()
                if doubtful:
                    names = {name: value if self.names.get(name) == value else f"%{name}%"
                             for name, value in (self.names | names).items()}
                    delayed = delayed if delayed == self.delayed else None
                self.scope(names, delayed)
            return
        if verb in ("cd", "chdir", "pushd", "popd"):
            path = re.sub(r"^/d\s+", "", rest, flags=re.I)
            drive = ntpath.splitdrive(path.strip('"'))[0]
            if verb in ("cd", "chdir") and (not path or drive and not rest.casefold().startswith("/d ")
                                           and self.cwd and drive.casefold() != self.cwd[:2].casefold()):
                self.result(self.exists(path, directory=True) if path and len(path) > 2 else True, doubtful)
            else:
                self.location(path, doubtful, push=verb == "pushd", pop=verb == "popd")
            return
        if re.fullmatch(r"[a-z]:", verb) and not rest:
            if not self.cwd or self.cwd[:2].casefold() != verb:
                self.cwd = None  # Another drive's remembered directory is outside this model.
            self.result(None if self.cwd is None else True, doubtful)
            return
        if verb in ("echo", "echo.", "title", "cls", "color", "pause"):
            self.ok = None if doubtful else True
            return
        if verb in ("ver", "timeout", "chcp") or verb == "ping" and re.search(r"\s(?:127\.0\.0\.1|localhost)\b", line, re.I):
            self.result(True, doubtful)
            return
        if verb in ("attrib", "copy", "del", "erase", "md", "mkdir", "move", "rd", "ren", "rename", "rmdir", "type", "xcopy"):
            self._batch_files(verb, rest, doubtful)
            return
        self.status = self.ok = None
        yield line, doubtful or self.delayed is None and "!" in line, self.cwd

    def _batch_set(self, rest, doubtful):
        flag = re.match(r"/([ap])\s*", rest, re.I)
        body = rest[flag.end():] if flag else rest
        if quoted := re.fullmatch(r'"(.*)"[^"]*', body):
            body = quoted[1]
        flag = flag[1].casefold() if flag else ""
        assignment = re.fullmatch(r"([^=]+?)([-+*/]?)=(.*)" if flag == "a" else r"([^=]+)()=(.*)", body, re.S)
        if not assignment:
            return
        name, sign, value = assignment[1].strip().casefold(), assignment[2], assignment[3]
        if flag == "a":
            number = _arithmetic(f"{name}{sign}({value})" if sign else value, self.names)
            value = None if number is None else str(number)
        elif flag == "p":
            value = None
        self.names[name] = f"%{name}%" if doubtful or value is None else value
        if not doubtful:
            self.ok = True

    def _batch_files(self, verb, rest, doubtful):
        # Use the built-in's success status for && and || when its file operands are known.
        args = [arg for arg in split_command_line("cmd " + rest)[1:] if not arg.startswith("/")
                and not (verb == "attrib" and re.fullmatch(r"[+-][a-z]", arg, re.I))]
        paths = [shell_path(arg, self.cwd) for arg in args]
        success, changes = None, {}
        if paths and all(path and not re.search(r"[*?+]", path) for path in paths):
            src = paths[0]
            directory = verb in ("md", "mkdir", "rd", "rmdir")
            if verb in ("md", "mkdir"):
                known = [self.exists(path, directory=True) for path in paths]
                success = None if None in known else not any(known) and not any(self.exists(path) for path in paths)
                changes = {(path.casefold(), True): True for path in paths}
            elif verb in ("del", "erase"):
                success = True  # DEL reports success also when it finds nothing.
                changes = {(path.casefold(), False): False for path in paths}
            elif verb in ("type", "attrib", "rd", "rmdir"):
                known = [self.exists(path, directory=directory) for path in paths]
                success = None if None in known else all(known)
                if directory:
                    changes = {(path.casefold(), True): False for path in paths}
            elif len(paths) == 2 and verb != "xcopy":
                target = ntpath.join(ntpath.dirname(src), args[1]) if verb in ("ren", "rename") else paths[1]
                if self.exists(target, directory=True) is True:
                    target = ntpath.join(target, ntpath.basename(src))
                source = self.exists(src)
                parent = self.exists(ntpath.dirname(target), directory=True)
                occupied = self.exists(target) if verb in ("ren", "rename") else False  # COPY and MOVE overwrite.
                success = False if source is False or parent is False or occupied is True else (
                    True if source and parent and occupied is False and src.casefold() != target.casefold() else None)
                changes[target.casefold(), False] = True
                if verb != "copy":
                    changes[src.casefold(), False] = False
        if success is not False:
            self.files.update((key, None if doubtful or success is None else value) for key, value in changes.items())
            if not changes and verb not in ("attrib", "type"):
                self.files.clear()
                self.files_known = False
        self.result(success, doubtful)

    def ps_expand(self, text):
        def variable(match):
            name = (match[1] or match[2]).casefold()
            if name.startswith("env:") and not isinstance(self.names.get("$" + name), str):
                reference = "%" + name[4:] + "%"
                value = self.expand(reference)
                return value if value != reference else match[0]
            if name == "psscriptroot" and self.path:
                return ntpath.dirname(self.path)
            value = self.names.get("$" + name)
            known = isinstance(value, (str, int)) and self.world.spend(len(str(value)))
            return str(value) if known else match[0]

        def token(match):
            raw = match[0]
            if raw.startswith(("'", "\x60")):
                return raw
            inner = raw[1:-1] if raw.startswith('"') else raw
            value = PS_VARIABLE.sub(variable, inner)
            return _ps_quote(value) if value != inner else raw

        return re.sub(r"""'(?:''|[^'])*'|"(?:\x60.|[^"\x60])*"|\x60.|\$(?:\{env:\w+\}|[\w:]+)[\\/\w.-]*""",
                      token, text)[:MAX_COMMAND_LINE]

    def ps_assigned(self, expression, depth=0):
        """What an assignment stores: a text, a number, a list or a table. None when a command gives it or it is unknown."""
        expression = expression.strip()
        if depth > MAX_NESTING:
            return None
        if expression.startswith("@{"):
            inside, _ = _group(expression[1:], "{", "}")
            entries = (re.fullmatch(r"(\w+)\s*=\s*(.*)", part, re.S)
                       for _, part in islice(_statements(inside, ".ps1"), MAX_MENTIONS))
            return {entry[1]: self.ps_assigned(entry[2], depth + 1) for entry in entries if entry}
        if span := re.fullmatch(r"(-?\d{1,9})\s*\.\.\s*(-?\d{1,9})", expression):
            first, last = int(span[1]), int(span[2])
            step = 1 if last >= first else -1
            return list(range(first, last + step, step)[:MAX_MENTIONS])
        value = _value(expression, ".ps1", self) if expression else None
        if value is None and len(parts := list(islice(_commas(expression, ".ps1"), MAX_MENTIONS))) > 1:
            values = [_value(part, ".ps1", self) for part in parts]
            return None if None in values else values
        return value

    def ps_literals(self, part):
        """The statement with each value that can be told written in its place."""
        part = part[:MAX_COMMAND_LINE]
        reader = _Value(part, ".ps1", self)
        pieces, done = [], 0
        while reader.at < len(reader.tokens):
            start, match = reader.at, reader.tokens[reader.at]
            token, before, written = match[0], part[max(0, match.start() - 1):match.start()], None
            if token == "@" and (name := re.compile(r"\w+").match(part, match.end())):
                table = self.names.get("$" + name[0].casefold())
                if isinstance(table, dict):
                    written = " ".join(f"-{key} " + _ps_quote(" ".join(map(str, value)) if isinstance(value, list)
                                                             else "$unknown" if value is None else str(value))
                                       for key, value in table.items())
                    end, reader.at = name.end(), start + 2
            elif (token[0] in "'\"$[" or token == "(" and not re.match(r"[\w)\]]", before) or token.casefold() == "-join") and (
                    not re.match(r"[\w\\]", before)):
                reader.depth = 0
                try:
                    value = reader.expression()
                    end = reader.tokens[reader.at - 1].end()
                    plain = reader.at == start + 1 and token[0] in "'\"" and "$(" not in token and "`" not in token
                    if isinstance(value, (str, int)) and not plain and part[end:end + 1] in ("", " ", "\t", "\n", "\r", ")", ",", ";"):
                        written = _ps_quote(str(value))
                except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
                    pass
            if written is None:
                reader.at = start + 1
                continue
            pieces += part[done:match.start()], written
            done = end
        return self.ps_expand("".join(pieces) + part[done:])

    def ps_call(self, part, guard):
        """The start that a method call makes, as (command, doubtful, folder). None when the statement calls none."""
        masked = _script_code(part, ".ps1", mask_strings=True)
        call = PS_METHOD.search(masked)
        if not call:
            return None
        method, owner = (call[1] or call[2]).casefold(), masked[:call.start()].rstrip()
        inside, _ = _group(part[call.end():], "(", ")")
        if call[2] and not owner.casefold().endswith("process]"):
            return None
        info = None  # A ProcessStartInfo object whose fields were set before.
        if method == "start":
            name = inside.strip() if call[2] else (re.search(r"\$[\w.]+$", owner) or [""])[0]
            keys = (f"{name}.startinfo.filename", f"{name}.filename") if name.startswith("$") else ()
            info = next((key.casefold()[:-9] for key in keys if key.casefold() in self.names), None)
            if info is None and not call[2]:
                return None
        if info is None:
            values = _call_values(part[call.end():], ".ps1", self)
        else:
            values = [self.names.get(info + ".filename"), self.names.get(info + ".arguments", "")]
        if values[:1] in ([], [""]):
            return None
        if not isinstance(values[0], str):
            return _unknown_start(part), True, self.cwd
        command = re.sub(r"%[\w()]+%", lambda m: self.expand(m[0]), _method_command(method, values))
        folder, guard = self.cwd, guard or method == "create" and not self.wmi
        if method == "shellexecute" and len(values) > 2 and values[2] != "":
            folder = shell_path(values[2], folder) if isinstance(values[2], str) else None
        return command, guard, folder

    def ps_run(self, command, doubtful, folder):
        """A program that PowerShell starts, also through the shells that it starts it in."""
        for part, unsure, child in command_contexts(command, self.world, folder or "", self.level + 1):
            yield part, doubtful or unsure, child

    def powershell(self, code, doubtful=False, depth=0):
        """Follow conditions, blocks and functions. Returns how the code may have ended early."""
        if depth > MAX_SHELLS * 2 or not self.world.spend(len(code)):
            return
        self.wmi = self.wmi or "win32_process" in code.casefold()
        leaving, previous = None, ""
        code = re.sub(r"\x60\r?\n", " ", code)
        for before, part in islice(_statements(code, ".ps1"), MAX_SCRIPT_LINES):
            if part.startswith("}"):
                part = part.lstrip("} ")
            if not self.step(part):
                break
            # A backtick in front of a letter of a bare word changes nothing.
            part = re.sub(r"""('(?:''|[^'])*'|"(?:\x60.|[^"\x60])*")|\x60(.?)""", lambda m: m[1] or m[2], part)
            if not part:
                continue
            guard = doubtful or before in ("&&", "||")
            assignment = re.fullmatch(r"(\$[\w:]+(?:\.\w+){0,2})\s*(\+?)=(?!=)\s*(.*)", part, re.S)
            if assignment:
                key, value = assignment[1].casefold(), self.ps_assigned(assignment[3])
                if assignment[2]:
                    old = self.names.get(key)
                    value = (old + value if isinstance(old, str) and isinstance(value, str)
                             and len(old) + len(value) <= MAX_COMMAND_LINE else None)
                if key in self.owners:  # A new object under this name has none of the old fields.
                    for name in [name for name in self.names if name.startswith(key + ".")]:
                        del self.names[name]
                self.owners.update(key[:dot.start()] for dot in re.finditer(r"\.", key))
                self.names[key] = None if guard else value
                if value is not None:
                    continue
                part = assignment[3]  # What is assigned is what a command returns: the command runs.
                if not part:
                    continue
            condition = re.fullmatch(r"if\s*\((.*?)\)\s*(\{.+)", part, re.I | re.S)
            if condition:
                known = self.condition(self.ps_expand(condition[1]), ".ps1")
                yes, no = _branches(condition[2], "{", "}")
                ended = (yield from self.powershell(yes, guard or known is None, depth + 1)) if known is not False else None
                if known is not True and no:
                    body, _ = _branches(no, "{", "}")
                    otherwise = yield from self.powershell(body, guard or known is None, depth + 1)
                    ended = ended or otherwise
                if ended in ("exit", "return"):
                    return ended
                leaving = leaving or ended
                doubtful = doubtful or bool(ended)
                continue
            word = re.match(r"[\w-]+", part)
            word = word[0].casefold() if word else ""
            if word in ("exit", "return"):
                return "maybe " + word if guard else word
            if re.match(r"(?i)^(?:remove|new|move|copy|set|add|rename)-(?:item|content)\b|^out-file\b", part):
                self.files.clear()
                self.files_known = False
            if word in ("set-location", "sl", "cd", "chdir", "push-location", "pushd", "pop-location", "popd"):
                path = re.sub(r"^\S+\s*(?:-(?:path|literalpath)\s+)?", "", part, flags=re.I)
                value = self.ps_assigned(path)
                if not isinstance(value, str):
                    bare = self.ps_expand(path)
                    value = _ps_value(bare) if PS_TOKEN.fullmatch(bare) else "$unknown"
                self.location(value, guard, push=word in ("push-location", "pushd"), pop=word in ("pop-location", "popd"))
                continue
            # Any other block may run: a loop, an arm of switch or what a command such as ForEach-Object is given.
            block = re.search(r"(?<![$@])\{", _script_code(part, ".ps1", mask_strings=True))
            if block and word != "catch" or word in ("function", "filter", "class", "foreach", "for", "while", "switch"):
                if not block:
                    continue
                body, _ = _group(part[block.start():], "{", "}")
                name = re.match(r"(?:function|filter)\s+([\w-]+)", part, re.I)
                if name:
                    self.functions[name[1].casefold()] = [body, False]
                    continue
                head = part[:block.start()].strip()
                certain = word in ("try", "do", "finally", "start-job", "start-threadjob") or head in ("", "&", ".")
                rounds = [None]
                if loop := re.fullmatch(r"foreach\s*\(\s*(\$\w+)\s+in\s+(.+)\)", head, re.I | re.S):
                    items = self.ps_assigned(loop[2])
                    items = [items] if isinstance(items, (str, int)) else items
                    certain = isinstance(items, list) and bool(items)
                    rounds = items if certain else [None]
                    if not re.search(re.escape(loop[1]) + r"\b", body, re.I):
                        rounds = rounds[:1]  # Every round does the same.
                for item in islice(rounds, MAX_MENTIONS):
                    if loop:
                        self.names[loop[1].casefold()] = item
                    ended = yield from self.powershell(body, guard or not certain, depth + 1)
                    if ended in ("exit", "return"):
                        return ended
                    leaving = leaving or ended
                    doubtful = doubtful or bool(ended)
                continue
            if word in self.functions:
                self.functions[word][1] = True
                ended = yield from self.powershell(self.functions[word][0], guard, depth + 1)
                if ended == "exit":
                    return ended
                if ended == "maybe exit":
                    leaving, doubtful = ended, True
                continue
            part = self.ps_literals(part)
            piped, previous = previous if before == "|" else "", part
            call = self.ps_call(part, guard)
            if call:
                command, unsure, folder = call
                yield from self.ps_run(command, unsure, folder)
                continue
            called = before == "&" or part.startswith("&") or part.startswith(". ")
            part = part.removeprefix("&").removeprefix(". ").lstrip()
            if evaluated := re.match(r"(?:iex|invoke-expression)(?![\w-])\s*(?:-command\s+)?(.*)", part, re.I | re.S):
                text = _value(evaluated[1] or piped, ".ps1", self) if evaluated[1] or piped else None
                if isinstance(text, str) and depth < MAX_SHELLS * 2:
                    yield from self.powershell(text, guard, depth + 1)
                else:
                    yield _unknown_start(part), True, self.cwd
                continue
            if not part:
                continue
            if called:
                if part.startswith("'") and (token := PS_TOKEN.match(part)):
                    part = '"' + _ps_value(token[0]) + '"' + part[token.end():]
            elif part[0] in "'\"$[@(-!" or part[0].isdigit():
                continue  # A value, which runs nothing.
            program = split_command_line(part)[0]
            if not program:
                continue
            if PS_START.match(part):
                target, folder = _ps_start(part)
                if target and re.match(r"[$@(]", split_command_line(target)[0]):
                    yield _unknown_start(target), True, self.cwd
                    continue
            elif re.match(r"[$@(]", program) or PS_UNKNOWN_TARGET.match(part):
                yield _unknown_start(part), True, self.cwd
                continue
            if (called or re.match(r"(?i)\.{0,2}[\\/]|[a-z]:", program)
                    or program.casefold().endswith((".exe", ".com", ".bat", ".cmd"))
                    or _stem(program) in (RUNNERS | SHELLS | {"reg"}) - {"call", "sc"}):
                yield from self.ps_run(part, guard, self.cwd)
            else:
                yield "powershell " + part, guard, self.cwd
        if not depth:
            for body, called in list(self.functions.values()):
                if not called:
                    yield from self.powershell(body, True, 1)
        return leaving


def command_steps(command, *world):
    """Yield commands and whether their execution is uncertain."""
    return ((part, doubtful) for part, doubtful, _ in command_contexts(command, World(*world)))


def command_contexts(command, world, cwd="", depth=0):
    """Yield commands, uncertainty and the directory at each invocation."""
    command = command.strip()[:MAX_COMMAND_LINE]
    if not command:
        return
    if depth >= MAX_SHELLS:
        yield _unknown_start(command), True, cwd
        return
    shell = CMD_RUNS.match(command)
    if shell:
        rest = command[shell.end():].strip()
        plain = rest.count('"') == 2 and not re.search(r"[&<>()@^|]", rest) and "/s" not in shell[1].lower()
        if rest.startswith('"') and not plain:
            before, _, after = rest[1:].rpartition('"')
            rest = before + after
        delayed = shell[1].casefold().rfind("/v:on") > shell[1].casefold().rfind("/v:off")
        for part, doubtful, folder in _Shell(world, cwd=cwd, delayed=delayed).batch(rest):
            for inner, uncertain, child_dir in command_contexts(part, world, folder, depth + 1):
                yield inner, doubtful or uncertain, child_dir
        return
    shell = POWERSHELL_RUNS.match(command)
    if shell:
        code = command[shell.end():].strip()
        for _ in range(MAX_MENTIONS):
            option = PS_OPTION.match(code)
            if not option:
                break
            code = code[option.end():]
        reader = _Shell(world, cwd=cwd)
        reader.level = depth
        if encoded := re.match(r"-(?:e|ec|en[a-z]*)\s+(\S+)", code, re.I):
            try:
                code = base64.b64decode(encoded[1].strip("\"'"), validate=True).decode("utf-16le")
            except ValueError:
                yield _unknown_start(command), True, cwd
                return
            yield from reader.powershell(_script_code(code, ".ps1"))
            return
        code = re.sub(r"^-(?:c|co|com|comm|comma|comman|command)\s+", "", code, flags=re.I)
        if file_option := PS_FILE.match(code):
            target = split_command_line(code[file_option.end():])[0]
            if target.casefold().endswith(".ps1"):
                yield "powershell " + code, False, cwd
            elif "$" in target or "%" in target:
                yield "powershell " + code, True, cwd
        else:
            if len(code) >= 2 and code[0] == code[-1] == '"':
                code = code[1:-1]
            yield from reader.powershell(_script_code(code, ".ps1"))
        return
    if re.match(r'(?:"[^"]*?|[^"\s]*?)\bschtasks(?:\.exe)?"?\s', command, re.I):
        # SCHTASKS reads quotes inside the quotes of /tr as quotes around the program.
        command = re.sub(r"""(/tr\s+")(?:'([^'"]*)'|\\"([^"\\]*(?:\\(?!")[^"\\]*)*)\\")""",
                         lambda m: m[1] + (m[2] or m[3] or ""), command, flags=re.I)
    yield command, False, cwd


def command_parts(command, exists=lambda _: None):
    """The shell commands whose execution can be established."""
    return tuple(part for part, doubtful in command_steps(command, str, exists) if not doubtful)


def _script_string(data):
    raw = bytes(data[:MAX_SCRIPT])
    text = raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")
    return re.sub(r"\s{9,}", lambda gap: "\n" if "\n" in gap[0] else " ", text)  # Long gaps only take time.


def _script_code(text, kind, mask_strings=False):
    """Blank comments and optionally literals without moving positions or line breaks."""
    def mask(match):
        return re.sub(r"[^\r\n]", " ", match[0]) if mask_strings or match.lastindex else match[0]
    return SCRIPT_LEX[kind].sub(mask, text)


def _js_statements(text, world, doubtful=False, depth=0, functions=None):
    """Yield statements in the order they run. A function runs where it is called."""
    if depth > MAX_SHELLS or not world.spend(len(text)):
        return
    parts, top = [], functions is None
    functions = {} if top else functions
    for before, part in islice(_statements(text, ".js"), MAX_SCRIPT_LINES):
        while True:
            declared = re.match(r"function\s+(\w+)\s*\([^()]*\)\s*(?=\{)", part) or re.match(
                r"(?:(?:var|let|const)\s+)?(\w+)\s*=\s*function\b[^{]*(?=\{)", part)
            if not declared:
                break
            body, part = _group(part[declared.end():], "{", "}", ".js")
            functions[declared[1]] = [body, False]
            part = part.strip()
        if part:
            parts.append((before, part))
    for before, part in parts:
        guard = doubtful or before in ("&&", "||")
        condition = re.fullmatch(r"if\s*\((.*?)\)\s*(.+)", part, re.S)
        block = re.match(r"(else|for|while|switch|try|do)\b[^{]*(?=\{)|[(!+~-]*function\b[^{]*(?=\{)", part)
        loop = None if block else re.match(r"(?:for|while)\s*(?=\()", part)
        if loop:
            yield from _js_statements(_group(part[loop.end():], "(", ")", ".js")[1].strip(), world, True, depth + 1, functions)
        elif condition:
            test = condition[1].strip()
            yes, no = _branches(condition[2], "{", "}", ".js")
            if test != "false":
                yield from _js_statements(yes, world, guard or test != "true", depth + 1, functions)
            if test != "true" and no:
                body, _ = _branches(no, "{", "}", ".js")
                yield from _js_statements(body, world, guard or test != "false", depth + 1, functions)
        elif block:
            body, _ = _group(part[block.end():], "{", "}", ".js")
            yield from _js_statements(body, world, guard or block[1] not in (None, "try", "do"), depth + 1, functions)
        else:
            for name in re.findall(r"(?<![\w.$])(\w+)\s*\(", _script_code(part, ".js", mask_strings=True)):
                if name in functions and not functions[name][1]:
                    functions[name][1] = not guard
                    yield from _js_statements(functions[name][0], world, guard, depth + 1, functions)
            yield part, guard
    if top:
        for body, called in list(functions.values()):
            if not called:
                yield from _js_statements(body, world, True, 1, functions)


def _vbs_statements(text, world):
    """Yield lines in the order they run. A procedure runs where it is called."""
    main, procedures, inside = [], {}, None
    for line in islice((part.strip() for line in text.splitlines() for part in _vbs_parts(line)), MAX_SCRIPT_LINES):
        begin = re.match(r"(?:(?:public|private)\s+)?(?:default\s+)?(?:sub|function)\s+(\w+)", line, re.I)
        if begin:
            inside = procedures[begin[1].casefold()] = [[], False]
        elif re.fullmatch(r"end\s+(?:sub|function)", line, re.I):
            inside = None
        elif line:
            (main if inside is None else inside[0]).append(line)

    def follow(lines, depth):
        for line in lines:
            if not world.spend(len(line) + 16):
                return
            called = re.match(r"(?:call\s+)?(\w+)(?!\s*=)(?=[\s(]|$)|\w+\s*=\s*(\w+)\s*(?=\(|$)", line, re.I)
            name = (called[1] or called[2]).casefold() if called else ""
            if name in procedures and depth < MAX_SHELLS:
                procedures[name][1] = True
                yield from follow(procedures[name][0], depth + 1)
            else:
                yield line, False

    yield from follow(main, 0)
    for lines, called in procedures.values():
        if not called:
            yield from ((line, True) for line in lines)


def _vbs_parts(line):
    """The statements that colons separate on one line. What follows Then stays with its condition."""
    start, code = 0, _script_code(line, ".vbs", mask_strings=True)
    if re.match(r"\s*if\b.*\bthen\s+\S", code, re.I):
        code = ""
    for match in re.finditer(":", code):
        yield line[start:match.start()]
        start = match.end()
    yield line[start:]


def task_commands(data):
    """Read executable actions from a bounded Task Scheduler XML definition."""
    if len(data) > MAX_SCRIPT:
        return ()
    text = _script_string(data)
    if "<!DOCTYPE" in text or "\0" in text:
        return ()
    try:
        task = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError):
        return ()
    commands = []
    for action in islice(task.iterfind("./{*}Actions/{*}Exec"), MAX_SCRIPT_STARTS):
        path = action.findtext("{*}Command", "").strip().strip('"')
        args = action.findtext("{*}Arguments", "").strip()
        if path:
            commands.append(f'"{path}" {args}'.rstrip())
    return tuple(commands)


def script_steps(path, data, expand, command="", *files):
    """Yield a script's commands with their control-flow certainty."""
    return ((part, doubtful) for part, doubtful, _ in script_contexts(path, data, World(expand, *files), command))


def script_contexts(path, data, world, command="", cwd=""):
    kind = ntpath.splitext(path)[1].lower()
    if kind not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        return
    arguments = split_command_line(command)[1:]
    text = _script_string(data)
    world.cut = world.cut or len(data) > MAX_SCRIPT or text.count("\n") >= MAX_SCRIPT_LINES
    shell = _Shell(world, path, arguments, cwd)
    if kind in (".bat", ".cmd"):
        yield from shell.batch(text)
        return
    if kind == ".vbs":
        text = re.sub(r"[ \t]_[ \t]*\r?\n[ \t]*", " ", text)  # A statement that goes on on the next line.
    text = _script_code(text, kind)
    if kind == ".ps1":
        params = re.match(r"\s*param\s*\(([^()]*)\)\s*;?", text, re.I)
        if params:
            for name, value in zip(re.findall(r"\$\w+", params[1]), arguments):
                shell.names[name.casefold()] = value
            text = text[params.end():]
        yield from shell.powershell(text)
        return
    yield from _script_lines(text, kind, shell)


def _script_lines(text, kind, shell, unsure=False, depth=0):
    """Follow the statements of VBScript or JScript. Returns True when they end the script, "maybe" when they may."""
    if kind == ".js":  # object['Run'] is object.Run.
        text = re.sub(r"""(?<=[\w)\]])\[\s*(["'])([A-Za-z_]\w*)\1\s*\]""", r".\2", text)
    blocks, ended = [], False
    shell.wmi = shell.wmi or "win32_process" in text.casefold()
    statements = (_js_statements if kind == ".js" else _vbs_statements)(text, shell.world)
    for line, doubtful in islice(statements, MAX_SCRIPT_LINES):
        doubtful = doubtful or unsure
        if not shell.step(line):
            break
        if kind == ".vbs":
            line = line.strip()
            if re.match(r"(?:end\s+(?:if|select)|next|loop|wend)\b", line, re.I) and blocks:
                blocks.pop()
                continue
            if re.match(r"(?:select\s+case|for|do|while)\b", line, re.I):
                blocks.append((None, None))
                continue
            if re.match(r"case\b", line, re.I):
                continue
            otherwise = re.fullmatch(r"else(?:if\s+(.+?)\s+then)?", line, re.I)
            if otherwise and blocks:
                _, taken = blocks[-1]
                active = False if taken is True else (None if taken is None else
                         shell.condition(otherwise[1], kind) if otherwise[1] else True)
                blocks[-1] = active, taken if active is False else active
                continue
            branch = re.fullmatch(r"if\s+(.+?)\s+then(?:\s+(.*))?", line, re.I)
            if branch:
                active = shell.condition(branch[1], kind)
                if not branch[2]:
                    blocks.append((active, active))
                    continue
                line = branch[2]
                tail = re.search(r"\s+else\s+", _script_code(line, kind, mask_strings=True), re.I)
                if tail and active is not None:
                    line = line[:tail.start()] if active else line[tail.end():]
                    active = True
            else:
                active = True
            guards = [current for current, _ in blocks]
            if active is False or False in guards:
                continue
            doubtful = doubtful or active is None or None in guards
        doubtful = doubtful or ended
        _assign(line[:MAX_COMMAND_LINE], kind, shell, doubtful)
        if line:
            code = _script_code(line, kind, mask_strings=True)
            quit_call = re.search(r"\bwscript\.quit\b", code, re.I)
            evaluated = re.search(r"(?<![\w.])(?:execute(?:global)?|eval)\b", code, re.I)
            if evaluated:
                source = _call_values(line[evaluated.end():], kind, shell)[0]
                if not isinstance(source, str) or depth >= MAX_SHELLS:
                    yield "$unknown " + line, True, shell.cwd
                else:
                    end = yield from _script_lines(_script_code(source, kind), kind, shell, doubtful, depth + 1)
                    if end is True and not doubtful:
                        return True
                    ended = ended or bool(end)
                continue
            for match in islice(SCRIPT_STARTS.finditer(code), MAX_SCRIPT_STARTS):
                if quit_call and quit_call.start() < match.start():
                    break
                method = match[1].lower()
                values = _call_values(line[match.end():], kind, shell)
                if not isinstance(values[0], str):
                    yield line, True, shell.cwd
                    continue
                folder = shell.cwd
                if method == "shellexecute" and len(values) > 2 and values[2] != "":
                    folder = shell_path(values[2] if isinstance(values[2], str) else "$unknown", folder)
                started = _method_command(method, [values[0], *(value if isinstance(value, str) else "" for value in values[1:2])])
                started = re.sub(r"%[\w()]+%", lambda m: shell.expand(m[0]), shell.expand(started.strip()))
                yield started, doubtful or method == "create" and not shell.wmi or bool(re.search(r"%[\w()]+%", started)), folder
            if quit_call:
                if not doubtful:
                    return True
                ended = True
    return "maybe" if ended else False


def _assign(line, kind, shell, doubtful):
    """Note the variables that a statement of VBScript or JScript sets."""
    declared = re.match(r"\s*(?:var|let|const|dim|set)\s+", line, re.I)
    parts = islice(_commas(line[declared.end() if declared else 0:], kind), MAX_MENTIONS if declared else 1)
    for part in parts:
        assignment = re.match(r"\s*([\w.]+)\s*([+&]?)=(?!=)(.*)", part, re.S)
        if not assignment:
            continue
        key = assignment[1].casefold() if kind == ".vbs" else assignment[1]
        value = _value(assignment[3], kind, shell)
        if assignment[2]:
            old = shell.names.get(key)
            value = (old + value if isinstance(old, str) and isinstance(value, str)
                     and len(old) + len(value) <= MAX_COMMAND_LINE else None)
        if key.casefold().endswith(".currentdirectory"):
            shell.location(value if isinstance(value, str) else "$unknown", doubtful)
        elif doubtful or value is None:
            shell.names.pop(key, None)
        else:
            shell.names[key] = value


def script_commands(path, data, expand, command=""):
    """The commands a supported script reaches."""
    return (part for part, doubtful in script_steps(path, data, expand, command) if not doubtful)
