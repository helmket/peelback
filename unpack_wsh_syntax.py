"""VBScript and JScript read into statements, and the files that hold them: HTA, WSF, SCT and the encoded forms.

A statement is (kind, source line, ...), an expression (kind, ...). Both languages share the forms, so one reader runs both.
"""

from html import unescape
import re

MAX_SOURCE = 4 << 20  # Characters of one script file. Droppers carry whole programs as text.
MAX_NODES = 600_000  # Tokens of one script.
MAX_PARSE_DEPTH = 40
MAX_EXPRESSION = 1024  # Characters of a regular expression literal.

# The tables of the Script Encoder, from Didier Stevens' public-domain decode-vbe: what each of three alphabets gives for
# the tab and for the characters 32 to 127, and which alphabet each character position uses.
ENCODED = tuple(bytes.fromhex(table) for table in (
    "572e477a56426a2f26494134325b7672433839704568714f09624423754a7e4a5e40774a615d224b6f4e3b4c50672a7d74542b2d2c306e6b66"
    "352521644d52633f7b7829287359337f6d55537c3a5f65465831696c5a48275c3d24793760512036",
    "6e2d755260715e495c627d2936207c7a7f6b63332b68516676316454434c3a4c7e4c452c2a7427374479592f6f26726a397b3f387767534734"
    "785d30235a5b6c485570692e4c21244e5009567335614b583b57226d4d2528464a32413d5f4f4265",
    "7b323021295b38333d583a3565395c5673664e456b6259785e7d4a6d714160415340422748727531374d5222546a47642d207f2e4c5d7e6c6f"
    "797443267625242b28234134092a443f773b55696163506751494f46687c36706e7a2f5f4b5a2c57"))
ENCODED_ORDER = "0120121221210212021200122102122100212120200120210212001220012021"
ENCODED_START = re.compile(r"#@~\^[A-Za-z0-9+/]{6}==")
ENCODED_END = re.compile(r"[A-Za-z0-9+/]{6}==\^#~@")


def between(text, opening, closing, change):
    """The text with change(inner text) in place of everything from an opening to the next closing. An opening without a
    closing ends the search, so that many of them take no longer than one."""
    out, at = [], 0
    while (found := opening.search(text, at)) and (end := closing.search(text, found.end())):
        out += text[at:found.start()], change(text[found.end():end.start()])
        at = end.end()
    return "".join(out) + text[at:] if out else text


def decode_script(text):
    """Undo the Script Encoder of .vbe, .jse and *.Encode blocks."""
    def block(body):
        body = body.replace("@&", "\n").replace("@#", "\r").replace("@*", ">").replace("@!", "<").replace("@$", "@")
        out, index = [], -1
        for char in body:
            code = ord(char)
            index += code < 128
            if (code == 9 or 31 < code < 128) and char not in "<>@":
                char = chr(ENCODED[int(ENCODED_ORDER[index % 64])][0 if code == 9 else code - 31])
            out.append(char)
        return "".join(out)
    return between(text, ENCODED_START, ENCODED_END, block)


# Containers. HTML and XML are found by their tags, so that junk or another file type around them changes nothing.
TAG_PART = re.compile(r"""\s*(?:(/?>)|([\w:.-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?|([^\s"'>]))""")
ELEMENT = re.compile(r"<(?!script\b)([a-z][\w:-]*)(?=[\s/>])", re.I)
CDATA, CDATA_END = re.compile(r"<!\[CDATA\["), re.compile(r"\]\]>")


def open_tags(text, opening, strict=False, skip_comments=False):
    """The tags whose begin the expression finds, as (match, its attributes, whether it closes itself, where it ends).

    A caller that has read on sends where to go on. Tags that never end are left out, and only so many of them are tried.
    """
    if skip_comments:
        opening = re.compile(opening.pattern + r"|(?P<comment><!--)", opening.flags)
    at = broken = 0
    while broken < MAX_SOURCE and (found := opening.search(text, at)):
        if skip_comments and found["comment"]:
            end = text.find("-->", found.end())
            if end < 0:
                return
            at = end + 3
            continue
        at, given = found.end(), {}
        while (part := TAG_PART.match(text, at)) and not (part[1] or strict and part[6]):
            at = part.end()
            value = next((value for value in part.group(3, 4, 5) if value is not None), None)
            if value is not None:
                given[part[2].casefold()] = unescape(value)
        if part and part[1]:
            at = (yield found, given, part[1] == "/>", part.end()) or part.end()
        else:
            broken += at - found.start()
            at = found.end()


def elements(text, name, to_the_end=True, skip_comments=False, xml=False):
    """The elements of that name, as (its begin, its attributes, what it holds, its end)."""
    closing = re.compile(rf"</{name}\s*>" + (r"|(?P<cdata><!\[CDATA\[)" if xml else ""), re.I)
    tags, position = open_tags(text, re.compile(rf"<{name}\b", re.I), skip_comments=skip_comments), None
    while True:
        try:
            found, given, empty, start = tags.send(position)
        except StopIteration:
            return
        inner = position = start
        if not empty:
            close = closing.search(text, start)
            while xml and close and close["cdata"]:
                end = CDATA_END.search(text, close.end())
                close = closing.search(text, end.end()) if end else None
            if not close and not to_the_end:
                return
            inner, position = (close.start(), close.end()) if close else (len(text), len(text))
        yield found.start(), given, text[start:inner], position


def language(name, default):
    name = name.partition(";")[0].strip().casefold()
    match = re.fullmatch(r"(?:(?:text|application)/(?:x-)?)?(?:(vbs|vbscript)|js|jscript|javascript|livescript|ecmascript)"
                         r"(?:[\d.]+|\.encode)?", name)
    return ("vbs" if match[1] else "js") if match else default


def _body(text, xml):
    """What a script element holds, without CDATA, comment marks and, in XML, entities."""
    if CDATA.search(text):
        return between(text, CDATA, CDATA_END, str)
    text = unescape(text) if xml else text
    return re.sub(r"\A\s*<!--[^\n]*|^\s*(?://\s*)?-->\s*\Z", "", text)


def page_parts(text, xml=False, first="js"):
    """The scripts of a page, in order, as (language, code, source attribute, whether it runs by itself)."""
    parts, default, outside, last = [], None, [], 0
    for start, given, body, end in elements(text, "script", skip_comments=True, xml=xml):
        outside.append(text[last:start])
        last = end
        declared = given.get("type") or given.get("language")
        kind = language(declared, None) if declared else default or first
        if kind is None:
            continue
        default = default or kind
        runs = given.get("event", "onload").casefold().startswith("onload")
        parts.append((kind, _body(body, xml), given.get("src"), runs))
    outside.append(text[last:])
    for found, given, _, _ in open_tags(" ".join(outside), ELEMENT, strict=True, skip_comments=True):
        for name, value in given.items():
            prefix = re.match(r"\s*(vbscript|javascript)\s*:", value, re.I)
            if name.startswith("on") or prefix and name in ("href", "src", "action"):
                kind = language(prefix[1] if prefix else given.get("language", ""), default or first)
                runs = name == "onload" or name == "src" and found[1].casefold() in ("img", "iframe")
                parts.append((kind, value[prefix.end() if prefix else 0:], None, runs))
    return parts


def without_comments(text):
    """XML without its comments. What looks like one inside CDATA is script text."""
    out, at, last, ends = [], 0, 0, {"<!--": "-->", "<![CDATA[": "]]>"}
    while ends and (found := re.compile("|".join(map(re.escape, ends))).search(text, at)):
        end = text.find(ends[found[0]], found.end())
        if end < 0:
            del ends[found[0]]
            at = found.end()
            continue
        at = end + 3
        if found[0] == "<!--":
            out += text[last:found.start()], " "
            last = at
    return "".join(out) + text[last:]


def wsf_jobs(text):
    """Each job of a Windows Script File as (its id, scripts, resources by id, objects by id)."""
    text = without_comments(text)
    for head, block in [(given, body) for _, given, body, _ in elements(text, "job", xml=True)] or [({}, text)]:
        resources = {given.get("id", ""): _body(value, True).strip() for _, given, value, _ in
                     elements(block, "resource", to_the_end=False, xml=True)}
        objects = {given["id"]: given.get("progid") or ("new:" + given["clsid"] if "clsid" in given else "")
                   for _, given, _, _ in open_tags(block, re.compile(r"<object\b", re.I)) if "id" in given}
        yield head.get("id", ""), page_parts(block, xml=True), resources, objects


# Tokens. Each is (kind, text, start, end, whether a new line came before it).
VBS_TOKEN = re.compile(r"""(?P<space>[ \t\r\f\v\x00]+|_[ \t]*\r?\n)|(?P<comment>'[^\n]*|(?<![\w.])rem(?=[ \t\r\n:]|$)[^\n]*)
    |(?P<string>"(?:""|[^"\n])*"?)|(?P<number>(?<![\w)\]"])(?:&h[0-9a-f]+(?![a-z_])&?|&o?[0-7]+(?![\w])&?)|
        \d+(?:\.\d+)?(?:e[+-]?\d+)?|\.\d+)
    |(?P<name>[a-z_]\w*|\[[^\]\n]{0,255}\])|(?P<date>\#[^\#\n]*\#)|(?P<end>\n|:)|(?P<op><>|<=|>=|=<|=>|.)""", re.I | re.X)
JS_TOKEN = re.compile(r"""(?P<space>[ \t\r\f\v\x00\xa0\ufeff]+)|(?P<end>\n)|(?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))
    |(?P<string>"(?:\\.|\\\r?\n|[^"\\\n])*"?|'(?:\\.|\\\r?\n|[^'\\\n])*'?)
    |(?P<number>0[xX][0-9a-fA-F]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)|(?P<name>(?:[^\W\d]|\$)(?:\w|\$)*)
    |(?P<op>>>>=|===|!==|>>>|<<=|>>=|&&|\|\||\+\+|--|[-+*/%&|^!=<>]=|<<|>>|=>|.)""", re.S | re.X)
REGEX_LITERAL = re.compile(r"/((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+)/([a-z]*)")
# After these a slash divides. After anything else it begins a regular expression.
DIVIDES = re.compile(r"[\w$)\]}\"']\Z")
REGEX_AFTER = {"return", "typeof", "case", "in", "new", "delete", "void", "throw", "else", "do"}


class Tokens:
    def __init__(self, text, vbs):
        self.text, self.items, self.at = text, [], 0
        pattern = VBS_TOKEN if vbs else JS_TOKEN
        position, newline, previous = 0, True, ""
        while position < len(text) and len(self.items) < MAX_NODES:
            match = pattern.match(text, position)
            kind, value = match.lastgroup, match[0]
            if not vbs and value[0] == "/" and kind == "op" and (previous in REGEX_AFTER or not DIVIDES.search(previous)):
                if found := REGEX_LITERAL.match(text, position, position + MAX_EXPRESSION):
                    match, kind, value = found, "regex", found[0]
            position = match.end()
            if kind in ("space", "comment"):
                newline |= "\n" in value and not vbs
                continue
            if kind == "end" and not vbs:
                newline = True
                continue
            self.items.append((kind, value, match.start(), position, newline))
            newline, previous = False, value
        self.cut = position < len(text)
        self.items.append(("eof", "", len(text), len(text), True))

    def peek(self, ahead=0):
        return self.items[min(self.at + ahead, len(self.items) - 1)]

    def next(self):
        token = self.peek()
        self.at = min(self.at + 1, len(self.items))
        return token

    def word(self, ahead=0):
        return self.peek(ahead)[1].casefold()

    def accept(self, *values):
        if self.peek()[1] in values:
            return self.next()[1]
        return ""


class _Null:
    """JScript's null. None stands for undefined there, and for Empty, Null and Nothing in VBScript."""

    def __bool__(self):
        return False


NULL = _Null()


class _Bad(Exception):
    """A statement that this reader cannot take apart."""


class Parser:
    def __init__(self, text, vbs):
        self.vbs, self.tokens = vbs, Tokens(text, vbs)
        self.depth = 0
        self.functions, self.classes = {}, {}
        self.declared = set()  # Names the script gives a value somewhere. One it reads earlier is empty, not unknown.
        self.failed = False

    def program(self):
        statements = []
        while self.tokens.peek()[0] != "eof":
            if self.tokens.peek()[1] == ("end" if self.vbs else "}"):
                self.skip_bad(statements, self.tokens.at)  # Nothing opened what this closes.
                continue
            statements.extend(self.block(("end",) if self.vbs else ("}",)))
        return statements

    def source(self, start):
        """The text from a token up to the one before the next, for reports."""
        first = self.tokens.items[min(start, len(self.tokens.items) - 1)][2]
        last = self.tokens.items[max(start, self.tokens.at - 1)][3]
        return self.tokens.text[first:min(last, first + 2048)].strip()

    def skip_bad(self, statements, start):
        self.failed = True
        tokens, depth = self.tokens, 0
        tokens.at = max(tokens.at, start + 1)
        while tokens.peek()[0] != "eof":
            value, newline = tokens.peek()[1], tokens.peek()[4]
            if self.vbs:
                if value == "\n":
                    break
            elif depth <= 0 and (newline or value in (";", "}")):
                tokens.accept(";")
                break
            depth += (value in ("(", "[", "{")) - (value in (")", "]", "}"))
            tokens.next()
        statements.append(("bad", self.source(start)))

    def block(self, ends):
        """Statements up to one of the words that close a block."""
        statements, tokens = [], self.tokens
        while tokens.peek()[0] != "eof":
            if self.vbs and tokens.peek()[0] == "end":
                tokens.next()
                continue
            word = tokens.word()
            if word in ends and (not self.vbs or tokens.peek()[0] == "name"):
                break
            start = tokens.at
            try:
                self.depth += 1
                if self.depth > MAX_PARSE_DEPTH:
                    raise _Bad
                statement = self.vbs_statement() if self.vbs else self.js_statement()
                if statement:
                    statements.append(statement)
            except (_Bad, RecursionError):
                self.skip_bad(statements, start)
            finally:
                self.depth -= 1
            if tokens.at == start:
                self.skip_bad(statements, start)
        return statements

    def expect(self, *words):
        token = self.tokens.next()
        if token[1].casefold() not in words:
            raise _Bad
        return token

    def name(self):
        kind, value = self.tokens.next()[:2]
        if kind != "name":
            raise _Bad
        if self.vbs:
            return value.strip("[]").casefold()
        return value

    # VBScript

    def vbs_end(self):
        kind = self.tokens.peek()[0]
        return kind in ("end", "eof") or self.tokens.word() == "else"

    def closing(self, word):
        """End If, End Sub and the like."""
        if self.tokens.word() == "end" and self.tokens.word(1) == word:
            self.tokens.at += 2

    def vbs_statement(self):
        tokens, start = self.tokens, self.tokens.at
        word = tokens.word() if tokens.peek()[0] == "name" else ""
        follows = tokens.peek(1)[1]
        if follows in ("=", ".", "(") and word not in ("if", "while", "for", "do", "select", "case", "call", "set", "let"):
            word = ""
        if word in ("public", "private", "default"):
            tokens.next()
            if tokens.word() in ("sub", "function", "property", "const", "default"):
                return self.vbs_statement()
            return self.vbs_dim(start)
        if word == "dim":
            tokens.next()
            return self.vbs_dim(start)
        if word == "redim":
            tokens.next()
            if tokens.word() == "preserve":
                tokens.next()
                keep = True
            else:
                keep = False
            items = []
            while True:
                name, sizes = self.name(), self.vbs_arguments()
                self.declared.add(name)
                items.append((name, sizes))
                if not tokens.accept(","):
                    return ("redim", self.source(start), items, keep)
        if word == "const":
            tokens.next()
            items = []
            while True:
                name = self.name()
                self.expect("=")
                self.declared.add(name)
                items.append(("expr", self.source(start), ("assign", ("name", name), "=", self.expression())))
                if not tokens.accept(","):
                    return ("block", self.source(start), items)
        if word in ("set", "let"):
            tokens.next()
            return self.vbs_simple(start)
        if word == "if":
            tokens.next()
            return self.vbs_if(start)
        if word == "while":
            tokens.next()
            test = self.expression()
            body = self.block(("wend",))
            tokens.accept("wend", "Wend", "WEND")
            return ("loop", self.source(start), None, test, None, body, True)
        if word == "do":
            return self.vbs_do(start)
        if word == "for":
            return self.vbs_for(start)
        if word == "select":
            return self.vbs_select(start)
        if word == "exit":
            tokens.next()
            kind = tokens.next()[1].casefold()
            return ("signal", self.source(start), "break" if kind in ("do", "for") else "return", None)
        if word in ("sub", "function", "property"):
            return self.vbs_procedure(start, word)
        if word == "class":
            tokens.next()
            name = self.name()
            outer, self.functions = self.functions, {}
            body = self.block(("end",))
            self.closing("class")
            methods, self.functions = self.functions, outer
            fields = [entry for statement in body if statement[0] == "dim" for entry, _ in statement[2]]
            self.classes[name] = methods, fields
            return None
        if word == "with":
            tokens.next()
            subject = self.expression()
            body = self.block(("end",))
            self.closing("with")
            return ("with", self.source(start), subject, body)
        if word == "on":
            tokens.next()
            self.expect("error")
            if tokens.word() == "resume":
                tokens.at += 2
                return ("onerror", self.source(start), True)
            self.expect("goto")
            tokens.next()
            return ("onerror", self.source(start), False)
        if word in ("option", "randomize", "stop", "erase"):
            while not self.vbs_end():
                tokens.next()
            return None
        if word == "call":
            tokens.next()
            target = self.postfix()
            if target[0] != "call":
                target = ("call", target, [])
            return ("expr", self.source(start), target)
        if word in ("execute", "executeglobal"):
            tokens.next()
            code = self.expression()
            return ("expr", self.source(start), ("call", ("name", word), [code]))
        return self.vbs_simple(start)

    def vbs_dim(self, start):
        items, tokens = [], self.tokens
        while True:
            name = self.name()
            sizes = self.vbs_arguments() if tokens.peek()[1] == "(" else None
            self.declared.add(name)
            items.append((name, sizes))
            if not tokens.accept(","):
                return ("dim", self.source(start), items)

    def vbs_arguments(self):
        """A parenthesized list, where an argument may be left out."""
        tokens = self.tokens
        self.expect("(")
        arguments = []
        while not tokens.accept(")"):
            if tokens.peek()[1] == ",":
                arguments.append(("missing",))
            else:
                arguments.append(self.expression())
            if not tokens.accept(",") and tokens.peek()[1] != ")":
                raise _Bad
        return arguments

    def vbs_simple(self, start):
        """An assignment, or a call with or without parentheses."""
        tokens = self.tokens
        chain_start = tokens.at
        target = self.postfix()
        if tokens.accept("="):
            value = self.expression()
            self.declare(target)
            return ("expr", self.source(start), ("assign", target, "=", value))
        if self.vbs_end():
            return ("expr", self.source(start), target if target[0] == "call" else ("call", target, []))
        if target[0] == "call" and len(target[2]) == 1 and tokens.peek()[1] != ",":
            # s.Run ("cmd") & "x": the parentheses belonged to the first argument.
            tokens.at = chain_start
            target = self.postfix(stop_call=True)
        elif target[0] == "call" and len(target[2]) == 1:
            arguments = [target[2][0]]
            while tokens.accept(","):
                arguments.append(("missing",) if tokens.peek()[1] == "," or self.vbs_end() else self.expression())
            return ("expr", self.source(start), ("call", target[1], arguments))
        arguments = []
        while not self.vbs_end():
            arguments.append(("missing",) if tokens.peek()[1] == "," else self.expression())
            if not tokens.accept(","):
                break
        if not self.vbs_end():
            raise _Bad
        return ("expr", self.source(start), ("call", target, arguments))

    def declare(self, target):
        while target[0] == "call":
            target = target[1]
        if target[0] == "name":
            self.declared.add(target[1])

    def vbs_if(self, start):
        tokens = self.tokens
        test = self.expression()
        self.expect("then")
        source = self.source(start)
        if tokens.peek()[1] == "\n" or tokens.peek()[0] == "eof":
            body = self.block(("else", "elseif", "end"))
            head, chain = None, []
            chain.append((test, body))
            other = []
            while True:
                word = tokens.word()
                if word == "elseif":
                    tokens.next()
                    test = self.expression()
                    self.expect("then")
                    chain.append((test, self.block(("else", "elseif", "end"))))
                elif word == "else":
                    tokens.next()
                    other = self.block(("end",))
                else:
                    break
            self.closing("if")
            for test, body in reversed(chain):
                head = ("if", source, test, body, other)
                other = [head]
            return head
        yes = self.vbs_line()
        no = []
        if tokens.word() == "else":
            tokens.next()
            no = self.vbs_line()
        self.closing("if")
        return ("if", source, test, yes, no)

    def vbs_line(self):
        """The statements of a one-line If, up to Else or the end of the line."""
        tokens, statements = self.tokens, []
        while tokens.peek()[0] != "eof" and tokens.peek()[1] != "\n" and tokens.word() not in ("else", "end"):
            if tokens.accept(":"):
                continue
            before = tokens.at
            if statement := self.vbs_statement():
                statements.append(statement)
            if tokens.at == before:
                raise _Bad
        return statements

    def vbs_do(self, start):
        tokens = self.tokens
        tokens.next()
        first = last = None
        if tokens.word() in ("while", "until"):
            until = tokens.next()[1].casefold() == "until"
            test = self.expression()
            first = ("unary", "until", test) if until else test
        body = self.block(("loop",))
        self.expect("loop")
        if tokens.word() in ("while", "until"):
            until = tokens.next()[1].casefold() == "until"
            test = self.expression()
            last = ("unary", "until", test) if until else test
        return ("loop", self.source(start), None, first, None, body, True, last)

    def vbs_for(self, start):
        tokens = self.tokens
        tokens.next()
        if tokens.word() == "each":
            tokens.next()
            name = self.name()
            self.expect("in")
            collection = self.expression()
            self.declared.add(name)
            body = self.block(("next",))
            self.expect("next")
            return ("each", self.source(start), ("name", name), collection, body, False)
        name = self.name()
        self.expect("=")
        first = self.expression()
        self.expect("to")
        last = self.expression()
        step = ("lit", 1)
        if tokens.word() == "step":
            tokens.next()
            step = self.expression()
        self.declared.add(name)
        source = self.source(start)
        body = self.block(("next",))
        self.expect("next")
        if tokens.peek()[0] == "name" and tokens.word() == name:
            tokens.next()
        return ("count", source, name, first, last, step, body)

    def vbs_select(self, start):
        tokens = self.tokens
        tokens.next()
        self.expect("case")
        subject = self.expression()
        source = self.source(start)
        cases = []
        self.block(("case", "end"))
        while tokens.word() == "case":
            tokens.next()
            values = None
            if tokens.word() == "else":
                tokens.next()
            else:
                values = [self.expression()]
                while tokens.accept(","):
                    values.append(self.expression())
            cases.append((values, self.block(("case", "end"))))
        self.closing("select")
        return ("switch", source, subject, cases, False)

    def vbs_procedure(self, start, word):
        tokens = self.tokens
        tokens.next()
        prefix = ""
        if word == "property":
            prefix = tokens.next()[1].casefold()
            prefix = "" if prefix == "get" else "let:"
        name = prefix + self.name()
        parameters = []
        if tokens.accept("("):
            while not tokens.accept(")"):
                mode = tokens.word() if tokens.word() in ("byval", "byref") else ""
                if mode:
                    tokens.next()
                parameters.append((self.name(), mode != "byval"))
                if tokens.accept("("):
                    self.expect(")")
                tokens.accept(",")
        self.declared.add(name)
        self.declared.update(parameter for parameter, _ in parameters)
        body = self.block(("end",))
        self.closing(word)
        self.functions[name] = (parameters, body)
        return None

    # JScript

    def js_statement(self):
        tokens, start = self.tokens, self.tokens.at
        kind, value = tokens.peek()[:2]
        if value == "{" and kind == "op":
            tokens.next()
            body = self.block(("}",))
            tokens.accept("}")
            return ("block", self.source(start), body)
        if value == ";":
            tokens.next()
            return None
        word = value if kind == "name" else ""
        if word in ("var", "let", "const"):
            tokens.next()
            statement = self.js_var(start)
            self.js_terminate()
            return statement
        if word == "function" and tokens.peek(1)[0] == "name":
            tokens.next()
            name = self.name()
            self.functions[name] = self.js_function()
            self.declared.add(name)
            return ("function", self.source(start), name, self.functions[name])
        if word == "if":
            tokens.next()
            test = self.js_group()
            source = self.source(start)
            yes = self.js_body()
            no = []
            if tokens.peek()[1] == "else":
                tokens.next()
                no = self.js_body()
            return ("if", source, test, yes, no)
        if word == "while":
            tokens.next()
            test = self.js_group()
            source = self.source(start)
            return ("loop", source, None, test, None, self.js_body(), False)
        if word == "do":
            tokens.next()
            body = self.js_body()
            self.expect("while")
            test = self.js_group()
            tokens.accept(";")
            return ("loop", self.source(start), None, None, None, body, False, test)
        if word == "for":
            return self.js_for(start)
        if word == "with":
            tokens.next()
            self.js_group()
            return ("block", self.source(start), self.js_body())
        if word == "switch":
            tokens.next()
            subject = self.js_group()
            source = self.source(start)
            self.expect("{")
            cases = []
            while tokens.peek()[1] in ("case", "default"):
                values = None
                if tokens.next()[1] == "case":
                    values = [self.expression()]
                self.expect(":")
                cases.append((values, self.block(("case", "default", "}"))))
            self.expect("}")
            return ("switch", source, subject, cases, True)
        if word == "try":
            tokens.next()
            body = self.js_body()
            name, handler, final = None, None, []
            if tokens.peek()[1] == "catch":
                tokens.next()
                if tokens.accept("("):
                    name = self.name()
                    while not tokens.accept(")") and tokens.peek()[0] != "eof":
                        tokens.next()
                handler = self.js_body()
            if tokens.peek()[1] == "finally":
                tokens.next()
                final = self.js_body()
            return ("try", self.source(start), body, name, handler, final)
        if word in ("return", "break", "continue", "throw"):
            tokens.next()
            result = None
            following = tokens.peek()
            if following[1] not in (";", "}") and not following[4]:
                if word in ("return", "throw"):
                    result = self.expression()
                else:
                    tokens.next()
            self.js_terminate()
            return ("signal", self.source(start), word, result)
        if kind == "name" and tokens.peek(1)[1] == ":":
            tokens.at += 2
            return self.js_statement()
        expression = self.expression()
        self.js_terminate()
        return ("expr", self.source(start), expression)

    def js_terminate(self):
        kind, value, _, _, newline = self.tokens.peek()
        if value == ";":
            self.tokens.next()
        elif not (newline or value == "}" or kind == "eof"):
            raise _Bad

    def js_var(self, start):
        items, tokens = [], self.tokens
        while True:
            name = self.name()
            self.declared.add(name)
            value = None
            if tokens.accept("="):
                value = self.assignment()
            elif tokens.peek()[1] == "in":
                return ("var", self.source(start), [(name, None)])
            items.append((name, value))
            if not tokens.accept(","):
                return ("var", self.source(start), items)

    def js_group(self):
        self.expect("(")
        value = self.expression()
        self.expect(")")
        return value

    def js_body(self):
        self.depth += 1
        try:
            if self.depth > MAX_PARSE_DEPTH:
                raise _Bad
            statement = self.js_statement()
        finally:
            self.depth -= 1
        if statement is None:
            return []
        return statement[2] if statement[0] == "block" else [statement]

    def js_for(self, start):
        tokens = self.tokens
        tokens.next()
        self.expect("(")
        first = None
        if tokens.peek()[1] in ("var", "let"):
            tokens.next()
            first = self.js_var(tokens.at)
        elif tokens.peek()[1] != ";":
            first = ("expr", "", self.expression(no_in=True))
        if tokens.peek()[1] == "in":
            tokens.next()
            if first is None:
                raise _Bad
            target = ("name", first[2][0][0]) if first[0] == "var" else first[2]
            collection = self.expression()
            self.expect(")")
            source = self.source(start)
            return ("each", source, target, collection, self.js_body(), True)
        self.expect(";")
        test = None if tokens.peek()[1] == ";" else self.expression()
        self.expect(";")
        step = None if tokens.peek()[1] == ")" else ("expr", "", self.expression())
        self.expect(")")
        source = self.source(start)
        return ("loop", source, first, test, step, self.js_body(), False)

    def js_function(self):
        tokens = self.tokens
        self.expect("(")
        parameters = []
        while not tokens.accept(")"):
            name = self.name()
            self.declared.add(name)
            parameters.append((name, False))
            tokens.accept(",")
        self.expect("{")
        outer, self.functions = self.functions, {}
        body = self.block(("}",))
        inner, self.functions = self.functions, outer
        self.expect("}")
        hoisted = [("function", "", name, function) for name, function in inner.items()]
        return (parameters, hoisted + [statement for statement in body if statement[0] != "function"])

    # Expressions

    VBS_LEVELS = (("imp",), ("eqv",), ("xor",), ("or",), ("and",), ("not",), ("=", "<>", "<", ">", "<=", ">=", "=<", "=>", "is"),
                  ("&",), ("+", "-"), ("mod",), ("\\",), ("*", "/"), ("sign",), ("^",))
    JS_LEVELS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!=", "===", "!=="),
                 ("<", ">", "<=", ">=", "instanceof", "in"), ("<<", ">>", ">>>"), ("+", "-"), ("*", "/", "%"))

    def expression(self, no_in=False):
        self.depth += 1
        try:
            if self.depth > MAX_PARSE_DEPTH:
                raise _Bad
            if self.vbs:
                return self.binary(0)
            value = self.assignment(no_in)
            while self.tokens.accept(","):
                value = ("seq", value, self.assignment(no_in))
            return value
        finally:
            self.depth -= 1

    def assignment(self, no_in=False):
        value = self.ternary(no_in)
        operator = self.tokens.peek()[1]
        if operator == "=" or len(operator) > 1 and operator[-1] == "=" and operator not in ("==", "===", "!=", "!==",
                                                                                              "<=", ">="):
            self.tokens.next()
            if value[0] == "name":
                self.declared.add(value[1])
            self.depth += 1
            try:
                if self.depth > MAX_PARSE_DEPTH:
                    raise _Bad
                return ("assign", value, operator, self.assignment(no_in))
            finally:
                self.depth -= 1
        return value

    def ternary(self, no_in):
        value = self.binary(0, no_in)
        if self.tokens.accept("?"):
            yes = self.assignment()
            self.expect(":")
            return ("cond", value, yes, self.assignment(no_in))
        return value

    def binary(self, level, no_in=False):
        """A run of operators of one precedence stays one node, so that a long one needs no deep recursion."""
        levels = self.VBS_LEVELS if self.vbs else self.JS_LEVELS
        if level == len(levels):
            return self.postfix() if self.vbs else self.unary()
        operators = levels[level]
        tokens = self.tokens
        if operators == ("not",):
            if tokens.word() != "not":
                return self.binary(level + 1)
            tokens.next()
            self.depth += 1
            if self.depth > MAX_PARSE_DEPTH:
                raise _Bad
            value = ("unary", "not", self.binary(level))
            self.depth -= 1
            return value
        if operators == ("sign",):
            if tokens.peek()[1] not in ("-", "+"):
                return self.binary(level + 1)
            sign = tokens.next()[1]
            self.depth += 1
            if self.depth > MAX_PARSE_DEPTH:
                raise _Bad
            value = self.binary(level)
            self.depth -= 1
            return ("unary", sign, value)
        first = self.binary(level + 1, no_in)
        rest = []
        while True:
            operator = tokens.word() if self.vbs else tokens.peek()[1]
            if operator not in operators or no_in and operator == "in":
                break
            tokens.next()
            rest.append((operator, self.binary(level + 1, no_in)))
        return ("chain", first, rest) if rest else first

    def unary(self):
        tokens = self.tokens
        value = tokens.peek()[1]
        if value in ("!", "~", "-", "+", "typeof", "void", "delete", "++", "--"):
            tokens.next()
            self.depth += 1
            try:
                if self.depth > MAX_PARSE_DEPTH:
                    raise _Bad
                operand = self.unary()
            finally:
                self.depth -= 1
            if value in ("++", "--"):
                return ("update", value, True, operand)
            return ("unary", value, operand)
        operand = self.postfix()
        value, newline = tokens.peek()[1], tokens.peek()[4]
        if value in ("++", "--") and not newline:
            tokens.next()
            return ("update", value, False, operand)
        return operand

    def postfix(self, stop_call=False):
        """A value with its members, indexes and calls. In VBScript one pair of parentheses is a call or an index."""
        tokens = self.tokens
        value = self.primary()
        while True:
            kind, text, _, _, newline = tokens.peek()
            if text == "." and kind == "op" and not (self.vbs and tokens.peek()[2] != tokens.items[tokens.at - 1][3]):
                tokens.next()
                name = tokens.next()
                if name[0] != "name":
                    raise _Bad
                value = ("member", value, name[1].casefold() if self.vbs else name[1])
            elif text == "(" and not (stop_call and value[0] == "member"):
                if self.vbs:
                    value = ("call", value, self.vbs_arguments())
                else:
                    value = ("call", value, self.js_arguments())
            elif text == "[" and not self.vbs:
                tokens.next()
                index = self.expression()
                self.expect("]")
                value = ("member", value, index[1]) if index[0] == "lit" and isinstance(index[1], str) else (
                    "index", value, index)
            else:
                return value

    def js_arguments(self):
        tokens = self.tokens
        self.expect("(")
        arguments = []
        while not tokens.accept(")"):
            arguments.append(self.assignment())
            if not tokens.accept(",") and tokens.peek()[1] != ")":
                raise _Bad
        return arguments

    def primary(self):
        tokens = self.tokens
        kind, value = tokens.next()[:2]
        if kind == "string":
            return ("lit", self.string(value))
        if kind == "number":
            return ("lit", self.number(value))
        if kind == "name":
            word = value.casefold() if self.vbs else value
            if word in ("true", "false"):
                return ("lit", word == "true")
            if word == "null" and not self.vbs:
                return ("lit", NULL)
            if word in ("nothing", "null", "empty", "undefined"):
                return ("lit", None)
            if word == "new":
                if self.vbs:
                    return ("new", ("name", self.name()), [])
                callee = self.primary()
                while tokens.peek()[1] in (".", "["):
                    if tokens.next()[1] == ".":
                        callee = ("member", callee, self.name())
                    else:
                        callee = ("index", callee, self.expression())
                        self.expect("]")
                return ("new", callee, self.js_arguments() if tokens.peek()[1] == "(" else [])
            if word == "function" and not self.vbs:
                name = self.name() if tokens.peek()[0] == "name" else None
                function = self.js_function()
                return ("lambda", name, function)
            return ("name", word.strip("[]") if self.vbs else word)
        if kind == "regex":
            pattern, _, flags = value[1:].rpartition("/")
            return ("regex", pattern, flags)
        if kind == "date":
            return ("unknown",)
        if value == "(":
            inner = self.expression()
            self.expect(")")
            return inner
        if self.vbs and value == ".":
            return ("member", ("with",), self.name())
        if not self.vbs and value == "[":
            items = []
            while not tokens.accept("]"):
                if tokens.accept(","):
                    items.append(("lit", None))
                    continue
                items.append(self.assignment())
                if not tokens.accept(",") and tokens.peek()[1] != "]":
                    raise _Bad
            return ("array", items)
        if not self.vbs and value == "{":
            pairs = []
            while not tokens.accept("}"):
                key = tokens.next()
                if key[0] not in ("name", "string", "number"):
                    raise _Bad
                self.expect(":")
                pairs.append((self.string(key[1]) if key[0] == "string" else key[1], self.assignment()))
                tokens.accept(",")
            return ("object", pairs)
        raise _Bad

    def number(self, text):
        low = text.casefold().rstrip("&") if self.vbs else text.casefold()
        if low.startswith("&h"):
            value = int(low[2:][-16:] or "0", 16)
            if 0x8000 <= value <= 0xffff and not text.endswith("&"):
                return value - 0x10000
            return value - (value >= 1 << 31 and 1 << 32)
        if low.startswith("&"):
            return int(low.lstrip("&o")[-21:] or "0", 8)
        if low.startswith("0x"):
            return int(low[-16:] if len(low) > 18 else low, 16)
        if "." in low or "e" in low or len(low) > 15:
            return float(low)
        if not self.vbs and len(low) > 1 and low[0] == "0" and set(low) <= set("01234567"):
            return int(low, 8)
        return int(low)

    def string(self, text):
        quote = text[0]
        body = text[1:-1] if len(text) > 1 and text[-1] == quote else text[1:]
        if self.vbs:
            return body.replace('""', '"')
        return js_unescape(body) if "\\" in body else body


JS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def js_unescape(body):
    def one(match):
        code = match[1] or match[2]
        if code:
            return chr(int(code, 16))
        if match[3]:
            return chr(int(match[3], 8))
        return JS_ESCAPES.get(match[4], match[4]) if match[4] else ""
    return re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-7]{2,3})|\r?\n|(.))", one, body, flags=re.S)


def conditional_compilation(text):
    """JScript in WSH runs what /*@cc_on @*/ comments hold."""
    if "@cc_on" not in text and "/*@" not in text:
        return text
    text = re.sub(r"/\*(?=@(?:if|elif|else|end|set)\b)|/\*@(?:cc_on\b)?|@\*/|//@cc_on\b|@cc_on\b", " ", text)
    # @if (@_jscript) is true here; its @else branch is not.
    text = re.sub(r"@if\s*\(\s*@_(?:jscript(?:_version\s*>=?\s*[\d.]+)?|win32|win64|x86)\s*\)", " ", text)
    text = between(text, re.compile(r"@else\b"), re.compile(r"@end\b"), lambda _: " ")
    return re.sub(r"@end\b", " ", text)


def parse(code, kind):
    """(statements, parser) of one piece of script."""
    vbs = kind == "vbs"
    if not vbs:
        code = conditional_compilation(code)
    parser = Parser(code[:MAX_SOURCE], vbs)
    return parser.program(), parser
