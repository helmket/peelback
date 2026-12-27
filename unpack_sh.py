"""Reads shell scripts (sh, bash, zsh): parses them and follows them on an emulated Linux PC or Mac. Nothing runs for real."""

import base64
import bz2
import gzip
import hashlib
import io
import lzma
import posixpath
import re
import tarfile
import time
import zipfile
import zlib

from unpack_python import _aes, _pad, _unpad

MAX_VALUE = 2 * 1024 * 1024  # One variable, one file or one stream.
MAX_STEPS = 400_000
MAX_FIELDS = 20_000
MAX_DEPTH = 40  # Code inside code.
MAX_CALLS = 120  # Functions inside functions.
ROUNDS = 100_000  # Of one loop with a condition that is known.
QUIET_ROUNDS = 40  # Of a loop without end, after its last new finding.


# ---------------------------------------------------------------------------------------------------------------- reading the code

class Bad(Exception):
    """The text is not a script that Peelback can read."""


class Word:
    """One word as it was written. parts: ('lit'|'sq'|'ansi', text), ('dq', parts), ('var', ...), ('cmd', nodes, text), ..."""
    __slots__ = ("parts", "raw")

    def __init__(self, parts, raw=""):
        self.parts, self.raw = parts, raw

    def literal(self):
        """The text of a word that holds no expansion, else None."""
        out = []
        for part in self.parts:
            if part[0] in ("lit", "sq", "ansi", "esc"):
                out.append(part[1])
            elif part[0] == "dq" and all(inner[0] in ("lit", "esc") for inner in part[1]):
                out.extend(inner[1] for inner in part[1])
            else:
                return None
        return "".join(out)

    def plain(self):
        return self.parts[0][1] if len(self.parts) == 1 and self.parts[0][0] == "lit" else None


class Node:
    __slots__ = ("kind", "a", "b", "c", "redirects", "start", "end")

    def __init__(self, kind, a=None, b=None, c=None, redirects=None):
        self.kind, self.a, self.b, self.c, self.redirects, self.start, self.end = kind, a, b, c, redirects or [], 0, 0


ANSI = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'",
        '"': '"', "?": "?"}
ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|0[0-7]{0,3}|[0-7]{1,3}|c.|.)", re.S)


def escapes(text, zero=False):
    """Backslash sequences as $'..', printf and echo -e read them. zero: \\0NNN is the octal form (echo)."""
    if "\\" not in text:
        return text
    out, raw = [], bytearray()

    def flush():
        if raw:
            out.append(raw.decode("utf-8", "surrogateescape"))
            raw.clear()
    last = 0
    for hit in ESCAPE.finditer(text):
        if hit.start() > last:
            flush()
            out.append(text[last:hit.start()])
        last, code = hit.end(), hit[1]
        if code[0] == "x" and len(code) > 1:
            raw.append(int(code[1:], 16))
        elif code[0] in "uU" and len(code) > 1:
            flush()
            out.append(chr(min(int(code[1:], 16), 0x10FFFF)))
        elif code[0] == "0" and (zero or len(code) > 1):
            raw.append(int(code[1:] or "0", 8) & 255)
        elif code[0] in "1234567":
            raw.append(int(code, 8) & 255)
        elif code[0] == "c" and len(code) == 2:
            flush()
            out.append(chr(ord(code[1].upper()) ^ 64))
        else:
            flush()
            out.append(ANSI.get(code, "\\" + code))
    flush()
    out.append(text[last:])
    return "".join(out)


NAME = re.compile(r"[A-Za-z_]\w*")
ASSIGN = re.compile(r"([A-Za-z_]\w*)(\[(?:[^\[\]\n]|\[[^\[\]\n]*\])*\])?(\+?)=")
SPECIAL = "@*#?-$!0123456789"
REDIRECT = re.compile(r"(\d+|\{[A-Za-z_]\w*\})?(<<<|<<-|<<|<&|<>|<(?!\()|>>|>&|>\||>(?!\())|(&>>|&>)")
BLANK = re.compile(r"(?:[ \t\r]|\\\r?\n)*")
PLAIN = re.compile(r"[^ \t\r\n;&|<>()'\"\\$`{}]+")
STOP_WORDS = {"then", "else", "elif", "fi", "do", "done", "esac", "}"}


class Parser:
    def __init__(self, text, depth=0):
        if text.partition("\n")[0].endswith("\r"):
            text = text.replace("\r\n", "\n")
        self.text, self.pos, self.depth = text, 0, depth
        self.pending = []  # Here-documents whose text starts after this line.
        self.nesting = 0

    def script(self):
        nodes = self.commands(())
        self.blank(True)
        if self.pos < len(self.text):
            raise Bad(f"unexpected {self.text[self.pos:self.pos + 20]!r}")
        return nodes

    def following(self):
        """The next command of the script, or None at its end."""
        while True:
            self.blank(True)
            if self.pos >= len(self.text):
                return None
            if not self.text.startswith(";", self.pos) or self.text.startswith(";;", self.pos):
                break
            self.pos += 1
        node = self.and_or()
        self.blank()
        if self.text.startswith("&", self.pos) and not self.text.startswith("&&", self.pos):
            self.pos += 1
            node = Node("background", node)
            node.start, node.end = node.a.start, self.pos
        elif self.text.startswith(";", self.pos) and not self.text.startswith(";;", self.pos):
            self.pos += 1
        elif self.text.startswith("\n", self.pos):
            self.newline()
        elif self.pos < len(self.text):
            raise Bad(f"unexpected {self.text[self.pos:self.pos + 20]!r}")
        return node

    def blank(self, lines=False):
        text = self.text
        while True:
            self.pos = BLANK.match(text, self.pos).end()
            if text.startswith("#", self.pos) and (not self.pos or text[self.pos - 1] in " \t\r\n;&|()"):
                end = text.find("\n", self.pos)
                self.pos = len(text) if end < 0 else end
            if lines and text.startswith("\n", self.pos):
                self.newline()
                continue
            return

    def newline(self):
        self.pos += 1
        for node, delimiter, strip, quoted in self.pending:
            lines = []
            while self.pos < len(self.text):
                end = self.text.find("\n", self.pos)
                end = len(self.text) if end < 0 else end
                line = self.text[self.pos:end]
                self.pos = end + 1
                if strip:
                    line = line.lstrip("\t")
                if line == delimiter:
                    break
                lines.append(line)
            body = "".join(line + "\n" for line in lines)
            node[2] = Word([("sq", body)], body) if quoted else Word([("dq", Parser(body, self.depth + 1).quoted(None))], body)
        self.pending = []

    def peek_word(self):
        """The unquoted word at this place, for reserved words."""
        hit = re.compile(r"(?:\[\[|\]\]|[{}!]|[A-Za-z]+)(?=$|[ \t\r\n;&|()<>])").match(self.text, self.pos)
        return hit[0] if hit else None

    def commands(self, ends):
        """A list of commands up to one of the reserved words or signs in ends."""
        nodes = []
        self.nesting += 1
        if self.nesting > 150:
            raise Bad("too many levels")
        while True:
            self.blank(True)
            if self.pos >= len(self.text) or self.peek_word() in ends or any(self.text.startswith(e, self.pos) for e in ends
                                                                          if e in (")", ";;", ";&")):
                break
            if self.text.startswith(";", self.pos) and not self.text.startswith(";;", self.pos):
                self.pos += 1
                continue
            node = self.and_or()
            self.blank()
            if self.text.startswith("&", self.pos) and not self.text.startswith("&&", self.pos):
                self.pos += 1
                node = Node("background", node)
                node.start, node.end = node.a.start, self.pos
            nodes.append(node)
            self.blank()
            if self.pos < len(self.text):
                char = self.text[self.pos]
                if char == ";" and not self.text.startswith((";;", ";&"), self.pos):
                    self.pos += 1
                elif char == "\n":
                    self.newline()
                elif char not in ")&;" and self.peek_word() not in ends and node.kind != "background":
                    raise Bad(f"unexpected {self.text[self.pos:self.pos + 20]!r}")
        self.nesting -= 1
        return nodes

    def and_or(self):
        node = self.pipeline()
        while True:
            self.blank()
            op = self.text[self.pos:self.pos + 2]
            if op not in ("&&", "||"):
                return node
            self.pos += 2
            self.blank(True)
            right = self.pipeline()
            start = node.start
            node = Node("and" if op == "&&" else "or", node, right)
            node.start, node.end = start, right.end

    def pipeline(self):
        self.blank()
        start, negate = self.pos, False
        while self.peek_word() in ("!", "time"):
            word = self.peek_word()
            negate ^= word == "!"
            self.pos += len(word)
            self.blank()
            if word == "time" and self.text.startswith("-p", self.pos):
                self.pos += 2
                self.blank()
        stages = [self.command()]
        while True:
            self.blank()
            if not self.text.startswith("|", self.pos) or self.text.startswith("||", self.pos):
                break
            both = self.text.startswith("|&", self.pos)
            self.pos += 2 if both else 1
            if both:
                stages[-1].redirects.append([2, ">&", Word([("lit", "1")], "1")])
            self.blank(True)
            stages.append(self.command())
        if len(stages) == 1 and not negate:
            return stages[0]
        node = Node("pipe", stages, negate)
        node.start, node.end = start, stages[-1].end
        return node

    def expect(self, word):
        self.blank(True)
        if self.peek_word() != word and not (word in (")", ";;") and self.text.startswith(word, self.pos)):
            raise Bad(f"expected {word!r}")
        self.pos += len(word)

    def command(self):
        self.blank()
        start = self.pos
        node = self.compound()
        if node is None:
            node = self.simple()
        else:
            while True:
                self.blank()
                redirect = self.redirect()
                if not redirect:
                    break
                node.redirects.append(redirect)
        node.start, node.end = start, self.pos
        return node

    def compound(self):
        text, word = self.text, self.peek_word()
        if text.startswith("((", self.pos):
            body = self.balanced(self.pos + 2, "))")
            if body is not None:
                return Node("arith", body)
        if text.startswith("(", self.pos):
            self.pos += 1
            nodes = self.commands((")",))
            self.expect(")")
            return Node("subshell", nodes)
        if word == "{":
            self.pos += 1
            nodes = self.commands(("}",))
            self.expect("}")
            return Node("group", nodes)
        if word == "if":
            self.pos += 2
            branches, other = [], None
            while True:
                condition = self.commands(("then",))
                self.expect("then")
                branches.append((condition, self.commands(("elif", "else", "fi"))))
                self.blank(True)
                word = self.peek_word()
                self.pos += len(word or "")
                if word == "elif":
                    continue
                if word == "else":
                    other = self.commands(("fi",))
                    self.expect("fi")
                elif word != "fi":
                    raise Bad("if without fi")
                return Node("if", branches, other)
        if word in ("while", "until"):
            self.pos += len(word)
            condition = self.commands(("do",))
            self.expect("do")
            body = self.commands(("done",))
            self.expect("done")
            return Node("while", condition, body, word == "until")
        if word in ("for", "select"):
            return self.loop(word)
        if word == "case":
            return self.case()
        if word == "[[":
            self.pos += 2
            return self.condition()
        if word == "function":
            self.pos += 8
            self.blank()
            name = self.word()
            self.blank()
            if text.startswith("()", self.pos):
                self.pos += 2
            self.blank(True)
            return Node("function", name.literal() or name.raw, self.command())
        if word == "coproc":
            self.pos += 6
            return self.command()
        if word in STOP_WORDS:
            raise Bad(f"unexpected {word!r}")
        return None

    def balanced(self, start, end):
        """The text up to the closing signs, with brackets counted. Moves past them, or returns None and stays."""
        level, at, text = 0, start, self.text
        while at < len(text):
            char = text[at]
            if char in "'\"":
                close = text.find(char, at + 1)
                at = len(text) if close < 0 else close + 1
                continue
            if char == "(":
                level += 1
            elif char == ")":
                if not level:
                    if text.startswith(end, at):
                        self.pos = at + len(end)
                        return text[start:at]
                    return None
                level -= 1
            elif char == "\\":
                at += 1
            at += 1
        return None

    def loop(self, word):
        self.pos += len(word)
        self.blank()
        if self.text.startswith("((", self.pos):
            body = self.balanced(self.pos + 2, "))")
            if body is None:
                raise Bad("bad for")
            parts = (body.split(";") + ["", "", ""])[:3]
            self.body_start()
            nodes = self.body_end()
            return Node("cfor", parts, nodes)
        name = NAME.match(self.text, self.pos)
        if not name:
            raise Bad("bad for")
        self.pos = name.end()
        self.blank(True)
        words = None
        if self.peek_word() == "in" or self.text.startswith("in\n", self.pos):
            self.pos += 2
            words = []
            while True:
                self.blank()
                if self.pos >= len(self.text) or self.text[self.pos] in ";\n&|)":
                    break
                words.append(self.word())
        self.body_start()
        return Node("for", name[0], words, self.body_end())

    def body_start(self):
        self.blank(True)
        if self.text.startswith(";", self.pos):
            self.pos += 1
        self.blank(True)

    def body_end(self):
        if self.peek_word() == "{":
            self.pos += 1
            nodes = self.commands(("}",))
            self.expect("}")
            return nodes
        self.expect("do")
        nodes = self.commands(("done",))
        self.expect("done")
        return nodes

    def case(self):
        self.pos += 4
        self.blank()
        subject = self.word()
        self.expect("in")
        items = []
        while True:
            self.blank(True)
            if self.peek_word() == "esac":
                self.pos += 4
                return Node("case", subject, items)
            if self.pos >= len(self.text):
                raise Bad("case without esac")
            if self.text.startswith("(", self.pos):
                self.pos += 1
            patterns = []
            while True:
                self.blank()
                patterns.append(self.word())
                self.blank()
                if not self.text.startswith("|", self.pos):
                    break
                self.pos += 1
            self.expect(")")
            body = self.commands((";;", ";&", "esac"))
            end = ";;"
            for sign in (";;&", ";;", ";&"):
                if self.text.startswith(sign, self.pos):
                    self.pos += len(sign)
                    end = sign
                    break
            items.append((patterns, body, end))

    def condition(self):
        """[[ ... ]]: a list of operator texts and words."""
        items = []
        while True:
            self.blank(True)
            if self.pos >= len(self.text):
                raise Bad("[[ without ]]")
            if self.peek_word() == "]]":
                self.pos += 2
                return Node("cond", items)
            two = self.text[self.pos:self.pos + 2]
            if two in ("&&", "||"):
                items.append(two)
                self.pos += 2
            elif two[:1] in "()<>":
                items.append(two[:1])
                self.pos += 1
            elif items and items[-1] == "=~":
                items.append(self.regex_word())
            else:
                word = self.word()
                items.append(word.plain() if word.plain() in ("=~", "==", "=", "!=", "!") else word)

    def regex_word(self):
        start, level = self.pos, 0
        parts = []
        while self.pos < len(self.text):
            char = self.text[self.pos]
            if char in " \t\n" and not level:
                break
            if char in "$'\"`\\":
                self.part(parts, False)
                continue
            level += {"(": 1, ")": -1}.get(char, 0)
            parts.append(("lit", char))
            self.pos += 1
        return Word(parts, self.text[start:self.pos])

    def redirect(self):
        hit = REDIRECT.match(self.text, self.pos)
        if not hit:
            return None
        self.pos = hit.end()
        op = hit[3] or hit[2]
        number = int(hit[1]) if hit[1] and hit[1].isdigit() else None
        self.blank()
        if op in ("<<", "<<-"):
            word = self.word()
            raw = word.raw
            delimiter = re.sub(r"\\(.)", r"\1", raw.replace("'", "").replace('"', ""))
            record = [number, "<<", Word([("sq", "")])]
            self.pending.append((record, delimiter, op == "<<-", delimiter != raw))
            return record
        return [number, op, self.word()]

    def simple(self):
        assigns, words, redirects = [], [], []
        while True:
            self.blank()
            if self.pos >= len(self.text):
                break
            redirect = self.redirect()
            if redirect:
                redirects.append(redirect)
                continue
            char = self.text[self.pos]
            if char in "\n;|&)":
                break
            if char == "(":
                if len(words) == 1 and not assigns and re.compile(r"\(\s*\)").match(self.text, self.pos):
                    self.pos = self.text.index(")", self.pos) + 1
                    self.blank(True)
                    return Node("function", words[0].literal() or words[0].raw, self.command(), redirects=redirects)
                raise Bad("unexpected (")
            hit = ASSIGN.match(self.text, self.pos)
            declaring = words and words[0].plain() in ("declare", "local", "export", "readonly", "typeset", "alias")
            if hit and (not words or declaring):
                self.pos = hit.end()
                index = hit[2][1:-1] if hit[2] else None
                if self.text.startswith("(", self.pos):
                    value = self.array()
                else:
                    value = self.word(empty=True)
                item = (hit[1], index, bool(hit[3]), value, self.text[hit.start():self.pos])
                if words:
                    words.append(item)
                else:
                    assigns.append(item)
                continue
            words.append(self.word())
        if not (assigns or words or redirects):
            raise Bad(f"unexpected {self.text[self.pos:self.pos + 20]!r}")
        return Node("simple", assigns, words, redirects=redirects)

    def array(self):
        self.pos += 1
        items = []
        while True:
            self.blank(True)
            if self.pos >= len(self.text):
                raise Bad("array without )")
            if self.text[self.pos] == ")":
                self.pos += 1
                return items
            key = None
            hit = re.compile(r"\[([^\]\n]*)\]=").match(self.text, self.pos)
            if hit:
                key = hit[1]
                self.pos = hit.end()
            items.append((key, self.word(empty=True)))

    def word(self, empty=False, stop="", spaces=False):
        """One word. Inside ${...} spaces belong to it and stop names the signs that end it."""
        start, parts, text = self.pos, [], self.text
        end = " \t\r\n;&|<>()"
        while self.pos < len(text):
            char = text[self.pos]
            if char in stop:
                break
            if not spaces:
                if char in "<>" and text.startswith("(", self.pos + 1):
                    self.pos += 2
                    begin = self.pos
                    nodes = self.commands((")",))
                    self.expect(")")
                    parts.append(("proc", char, nodes, text[begin:self.pos - 1]))
                    continue
                if char == "(" and parts and parts[-1][0] == "lit" and parts[-1][1][-1:] in "@?*+!":
                    close = text.find(")", self.pos)
                    if close > 0:
                        parts.append(("lit", text[self.pos:close + 1]))
                        self.pos = close + 1
                        continue
                if char in end:
                    break
            self.part(parts, spaces)
        if not parts and not empty and not spaces:
            raise Bad(f"expected a word at {text[self.pos:self.pos + 20]!r}")
        return Word(parts, text[start:self.pos])

    def part(self, parts, inside):
        text, char = self.text, self.text[self.pos]
        if char == "'":
            close = text.find("'", self.pos + 1)
            if close < 0:
                raise Bad("quote without end")
            parts.append(("sq", text[self.pos + 1:close]))
            self.pos = close + 1
        elif char == '"':
            self.pos += 1
            parts.append(("dq", self.quoted('"')))
        elif char == "\\":
            if self.pos + 1 < len(text) and text[self.pos + 1] != "\n":
                parts.append(("esc", text[self.pos + 1]))
            self.pos += 2
        elif char == "$":
            self.dollar(parts, False)
        elif char == "`":
            parts.append(self.backticks(False))
        else:
            hit = PLAIN.match(text, self.pos)
            piece = hit[0] if hit and not inside else char
            if parts and parts[-1][0] == "lit":
                parts[-1] = ("lit", parts[-1][1] + piece)
            else:
                parts.append(("lit", piece))
            self.pos += len(piece)

    def quoted(self, close):
        """The inside of double quotes, or of a here-document when close is None."""
        parts, text, buffer = [], self.text, []

        def flush():
            if buffer:
                parts.append(("lit", "".join(buffer)))
                buffer.clear()
        special = re.compile(r'[^$`\\"]+')
        while True:
            if self.pos >= len(text):
                if close:
                    raise Bad("quote without end")
                flush()
                return parts
            hit = special.match(text, self.pos)
            if hit:
                buffer.append(hit[0])
                self.pos = hit.end()
                continue
            char = text[self.pos]
            if char == '"' and close:
                self.pos += 1
                flush()
                return parts
            if char == "\\" and self.pos + 1 < len(text) and text[self.pos + 1] in ('$`\\"\n' if close else "$`\\\n"):
                if text[self.pos + 1] != "\n":
                    flush()
                    parts.append(("esc", text[self.pos + 1]))
                self.pos += 2
            elif char == "$":
                flush()
                self.dollar(parts, True)
            elif char == "`":
                flush()
                parts.append(self.backticks(bool(close)))
            else:
                buffer.append(char)
                self.pos += 1

    def backticks(self, in_quotes):
        at, text, out = self.pos + 1, self.text, []
        while at < len(text) and text[at] != "`":
            if text[at] == "\\" and at + 1 < len(text) and text[at + 1] in ('`\\$"' if in_quotes else "`\\$"):
                at += 1
            out.append(text[at])
            at += 1
        if at >= len(text):
            raise Bad("backquote without end")
        self.pos = at + 1
        inner = "".join(out)
        return ("cmd", self.inner(inner), inner)

    def inner(self, text):
        if self.depth > MAX_DEPTH:
            raise Bad("too many levels")
        return Parser(text, self.depth + 1).script()

    def dollar(self, parts, in_quotes):
        text, at = self.text, self.pos + 1
        follow = text[at:at + 1]
        if follow == "'" and not in_quotes:
            end = at + 1
            while end < len(text) and text[end] != "'":
                end += 2 if text[end] == "\\" else 1
            parts.append(("ansi", escapes(text[at + 1:end])))
            self.pos = end + 1
        elif follow == '"' and not in_quotes:
            self.pos = at + 1
            parts.append(("dq", self.quoted('"')))
        elif text.startswith("((", at):
            body = self.balanced(at + 2, "))")
            if body is None:
                self.command_substitution(parts, at + 1)
            else:
                parts.append(("math", Parser(body, self.depth + 1).quoted(None), body))
        elif follow == "[":  # The old form of $((...)).
            close = text.find("]", at)
            body = text[at + 1:close]
            self.pos = close + 1
            parts.append(("math", Parser(body, self.depth + 1).quoted(None), body))
        elif follow == "(":
            self.command_substitution(parts, at + 1)
        elif follow == "{":
            self.pos = at + 1
            parts.append(self.parameter())
        elif hit := NAME.match(text, at):
            parts.append(("var", hit[0], None, "", None, None))
            self.pos = hit.end()
        elif follow and follow in SPECIAL:
            parts.append(("var", follow, None, "", None, None))
            self.pos = at + 1
        else:
            parts.append(("lit", "$"))
            self.pos = at

    def command_substitution(self, parts, start):
        self.pos = start
        nodes = self.commands((")",))
        self.blank(True)
        if not self.text.startswith(")", self.pos):
            raise Bad("$( without )")
        parts.append(("cmd", nodes, self.text[start:self.pos].strip()))
        self.pos += 1

    def parameter(self):
        """${...} as ('var', name, index, operator, argument, second argument)."""
        text = self.text
        if text.startswith("(", self.pos):  # Flags of zsh.
            self.pos = text.find(")", self.pos) + 1
        prefix = ""
        if text[self.pos:self.pos + 1] in ("#", "!") and text[self.pos + 1:self.pos + 2] not in ("}", "-", "=", "?", "+", ":"):
            prefix = text[self.pos]
            self.pos += 1
        hit = NAME.match(text, self.pos) or re.compile(r"\d+|[@*#?$!_-]").match(text, self.pos)
        if not hit:
            raise Bad("bad ${")
        name, self.pos = hit[0], hit.end()
        index = None
        if text.startswith("[", self.pos):
            level, at = 1, self.pos + 1
            while at < len(text) and level:
                level += {"[": 1, "]": -1}.get(text[at], 0)
                at += 1
            body = text[self.pos + 1:at - 1]
            index = body if body in ("@", "*") else Word([("dq", Parser(body, self.depth + 1).quoted(None))], body)
            if isinstance(index, Word) and re.fullmatch(r"'[^']*'|\"[^\"$`]*\"", body):
                index = Word([("sq", body[1:-1])], body)
            self.pos = at
        operator, first, second = "len" if prefix == "#" else prefix, None, None
        if text.startswith("}", self.pos):
            self.pos += 1
            return ("var", name, index, operator, None, None)
        if prefix == "!" and text[self.pos] in "*@":
            self.pos += 2
            return ("var", name, index, "names", None, None)
        for sign in (":-", ":=", ":+", ":?", "##", "%%", "//", "/#", "/%", "^^", ",,", "-", "=", "+", "?", "#", "%", "/", "^", ",",
                     "@", ":"):
            if text.startswith(sign, self.pos):
                self.pos += len(sign)
                break
        else:
            raise Bad("bad ${")
        operator = prefix + sign
        if sign == ":":
            level, begin, cut = 0, self.pos, None
            while self.pos < len(text) and (text[self.pos] != "}" or level):
                level += {"(": 1, "{": 1, ")": -1, "}": -1}.get(text[self.pos], 0)
                if text[self.pos] == ":" and not level and cut is None:
                    cut = self.pos
                self.pos += 1
            first = Word([("dq", Parser(text[begin:cut or self.pos], self.depth + 1).quoted(None))])
            if cut is not None:
                second = Word([("dq", Parser(text[cut + 1:self.pos], self.depth + 1).quoted(None))])
        elif sign in ("/", "//", "/#", "/%"):
            first = self.word(empty=True, stop="/}", spaces=True)
            if text.startswith("/", self.pos):
                self.pos += 1
                second = self.word(empty=True, stop="}", spaces=True)
        else:
            first = self.word(empty=True, stop="}", spaces=True)
        if not text.startswith("}", self.pos):
            raise Bad("${ without }")
        self.pos += 1
        return ("var", name, index, operator, first, second)


# ---------------------------------------------------------------------------------------------------- numbers and patterns

class Unsure(Exception):
    """A value that nobody knows decides the result."""


TOKEN = re.compile(r"\s*(0[xX][0-9a-fA-F]+|\d+#[\w@]+|\d+|[A-Za-z_]\w*|\*\*=?|<<=|>>=|\+\+|--|&&|\|\||<<|>>|<=|>=|==|!=|[-+*/%&^|]=|"
                   r"[-+*/%<>=!~&|^?:,()\[\]])")
LEVELS = {",": 1, "?": 3, "||": 4, "&&": 5, "|": 6, "^": 7, "&": 8, "==": 9, "!=": 9, "<": 10, ">": 10, "<=": 10, ">=": 10, "<<": 11,
          ">>": 11, "+": 12, "-": 12, "*": 13, "/": 13, "%": 13, "**": 14}
ASSIGNS = {"=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", "&=", "^=", "|="}


def _wrap(number):
    return (number + 2 ** 63) % 2 ** 64 - 2 ** 63


def _apply(op, a, b):
    if op in ("/", "%"):
        if not b:
            raise Unsure
        quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
        return quotient if op == "/" else a - quotient * b
    if op == "**":
        if not 0 <= b <= 64:
            raise Unsure
        return _wrap(a ** b)
    if op in ("<<", ">>"):
        return _wrap(a << (b & 63)) if op == "<<" else a >> (b & 63)
    result = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
              "==": lambda: a == b, "!=": lambda: a != b, "<": lambda: a < b, ">": lambda: a > b, "<=": lambda: a <= b,
              ">=": lambda: a >= b, ",": lambda: b}[op]()
    return _wrap(int(result))


def number(text):
    """A number as arithmetic writes it: 12, 0x1f, 017, 36#ZZ."""
    try:
        if "#" in text:
            base, _, digits = text.partition("#")
            base, value = int(base), 0
            for char in digits:
                if char.isdigit():
                    digit = int(char)
                elif char.islower():
                    digit = ord(char) - 87
                elif char.isupper():
                    digit = ord(char) - 29 if base > 36 else ord(char) - 55
                else:
                    digit = 62 if char == "@" else 63
                if digit >= base:
                    raise Unsure
                value = value * base + digit
            return _wrap(value)
        if text[:2].lower() == "0x":
            return _wrap(int(text, 16))
        if len(text) > 1 and text[0] == "0":
            return _wrap(int(text, 8))
        return _wrap(int(text))
    except ValueError:
        raise Unsure from None


def arithmetic(text, get, put, depth=0):
    """The value of $((...)). get(name, index) reads a variable, put(name, index, value) writes it."""
    if "‹" in text or len(text) > 10_000 or depth > 20:
        raise Unsure
    tokens, at = [], 0
    text = text.strip()
    while at < len(text):
        hit = TOKEN.match(text, at)
        if not hit:
            raise Unsure
        tokens.append(hit[1])
        at = hit.end()
    if not tokens:
        return 0
    place = [0]

    def peek():
        return tokens[place[0]] if place[0] < len(tokens) else None

    def take():
        token = peek()
        if token is None:
            raise Unsure
        place[0] += 1
        return token

    def unary(level):
        if level > 60:
            raise Unsure
        token = take()
        if token in ("!", "~", "-", "+"):
            value = unary(level + 1)
            return ("un", token, value)
        if token in ("++", "--"):
            return ("pre", token, unary(level + 1))
        if token == "(":
            node = expression(1, level + 1)
            if take() != ")":
                raise Unsure
            return node
        if token[0].isdigit():
            return ("num", number(token))
        if not (token[0].isalpha() or token[0] == "_"):
            raise Unsure
        index = None
        if peek() == "[":
            take()
            index = expression(1, level + 1)
            if take() != "]":
                raise Unsure
        node = ("var", token, index)
        if peek() in ("++", "--"):
            return ("post", take(), node)
        return node

    def expression(minimum, level):
        node = unary(level)
        while True:
            token = peek()
            if token in ASSIGNS:
                if minimum > 2 or node[0] != "var":
                    return node
                take()
                node = ("set", token, node, expression(2, level + 1))
                continue
            power = LEVELS.get(token)
            if power is None or power < minimum:
                return node
            take()
            if token == "?":
                yes = expression(2, level + 1)
                if take() != ":":
                    raise Unsure
                node = ("if", node, yes, expression(3, level + 1))
            else:
                node = ("bin", token, node, expression(power + (token != "**"), level + 1))

    tree = expression(1, 0)
    if place[0] != len(tokens):
        raise Unsure

    def index_of(node):
        return None if node is None else value(node)

    def read(name, index):
        raw = get(name, index)
        if not raw:
            return 0
        if re.fullmatch(r"-?[1-9]\d*|0", raw):
            return _wrap(int(raw))
        return arithmetic(raw, get, put, depth + 1)

    def value(node):
        kind = node[0]
        if kind == "num":
            return node[1]
        if kind == "var":
            return read(node[1], index_of(node[2]))
        if kind == "un":
            inner = value(node[2])
            return _wrap({"!": int(not inner), "~": ~inner, "-": -inner, "+": inner}[node[1]])
        if kind in ("pre", "post"):
            if node[2][0] != "var":
                return value(node[2])
            index = index_of(node[2][2])
            old = read(node[2][1], index)
            new = _wrap(old + (1 if node[1] == "++" else -1))
            put(node[2][1], index, str(new))
            return new if kind == "pre" else old
        if kind == "set":
            index = index_of(node[2][2])
            right = value(node[3])
            if node[1] != "=":
                right = _apply(node[1][:-1], read(node[2][1], index), right)
            put(node[2][1], index, str(right))
            return right
        if kind == "if":
            return value(node[2] if value(node[1]) else node[3])
        if node[1] == "&&":
            return int(bool(value(node[2])) and bool(value(node[3])))
        if node[1] == "||":
            return int(bool(value(node[2])) or bool(value(node[3])))
        return _apply(node[1], value(node[2]), value(node[3]))
    return value(tree)


CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z", "space": r" \t\r\n\f\v",
           "blank": r" \t", "punct": r"!-/:-@\[-`{-~", "xdigit": "0-9a-fA-F", "cntrl": r"\x00-\x1f\x7f", "print": r"\x20-\x7e",
           "graph": r"\x21-\x7e", "word": "a-zA-Z0-9_"}


def glob_source(pattern):
    """A shell pattern as a regular expression. A backslash in front of a sign makes it stand for itself."""
    out, at, closing = [], 0, []
    while at < len(pattern):
        char = pattern[at]
        if char == "\\" and at + 1 < len(pattern):
            out.append(re.escape(pattern[at + 1]))
            at += 2
            continue
        if char in "?*+@!" and pattern.startswith("(", at + 1) and len(closing) < 3:
            out.append("(?!(?:" if char == "!" else "(?:")
            closing.append({"?": ")?", "*": ")*", "+": ")+", "@": ")", "!": "))[^/]*?"}[char])
            at += 2
            continue
        if char == ")" and closing:
            out.append(closing.pop())
        elif char == "|" and closing:
            out.append("|")
        elif char == "*":
            if not out or out[-1] != ".*":
                out.append(".*")
        elif char == "?":
            out.append(".")
        elif char == "[":
            end = at + 1
            if pattern[end:end + 1] in ("!", "^"):
                end += 1
            if pattern[end:end + 1] == "]":
                end += 1
            while end < len(pattern) and pattern[end] != "]":
                named = re.compile(r"\[:\w+:\]").match(pattern, end)
                end = named.end() if named else end + (2 if pattern[end] == "\\" else 1)
            if end >= len(pattern):
                out.append(r"\[")
            else:
                body = pattern[at + 1:end]
                negate = body[:1] in ("!", "^")
                body = body[negate:]
                body = re.sub(r"\[:(\w+):\]", lambda hit: "\0" + hit[1] + "\0", body)
                items = re.split(r"\0(\w+)\0", body)
                built = "".join(CLASSES.get(item, "") if i % 2 else re.sub(r"\\(.)|([\[\]^&~|])",
                    lambda hit: "\\" + (hit[1] or hit[2]), item)
                                for i, item in enumerate(items))
                out.append(f"[{'^' if negate else ''}{built}]" if built else r"(?!)")
                at = end
        else:
            out.append(re.escape(char))
        at += 1
    return "".join(out) + "".join(reversed(closing))


def glob_match(pattern, text, fold=False):
    if pattern.count("*") > 12 or len(text) > 100_000:
        return False
    try:
        return re.fullmatch(glob_source(pattern), text, re.S | (re.I if fold else 0)) is not None
    except re.error:
        return False


def quote_pattern(text):
    return re.sub(r"([*?\[\]\\()|])", r"\\\1", text)


def trimmed(value, pattern, sign):
    """${x#p} ${x##p} ${x%p} ${x%%p}."""
    if len(value) > 20_000:
        return value
    try:
        compiled = re.compile(glob_source(pattern), re.S)
    except re.error:
        return value
    cuts = range(len(value) + 1)
    if sign[0] == "#":
        for at in reversed(cuts) if sign == "##" else cuts:
            if compiled.fullmatch(value, 0, at):
                return value[at:]
    else:
        for at in cuts if sign == "%%" else reversed(cuts):
            if compiled.fullmatch(value, at):
                return value[:at]
    return value


def substituted(value, pattern, new, sign):
    """${x/p/n} ${x//p/n} ${x/#p/n} ${x/%p/n}."""
    if not pattern and sign in ("/", "//"):
        return value
    try:
        source = glob_source(pattern)
        if sign == "/#":
            compiled = re.compile(r"\A(?:" + source + ")", re.S)
        elif sign == "/%":
            compiled = re.compile("(?:" + source + r")\Z", re.S)
        else:
            compiled = re.compile(source, re.S)
    except re.error:
        return value
    if len(value) > MAX_VALUE or len(value) * max(1, len(new)) > 40 * MAX_VALUE:
        return value
    return compiled.sub(lambda _: new, value, count=0 if sign == "//" else 1)


def quoted(text):
    """A text as one word of a script, as short as it can be written."""
    if re.fullmatch(r"[\w@%+=:,./-]+", text, re.A) and text not in STOP_WORDS | {"if", "while", "until", "for", "case", "function"}:
        return text
    if any(ord(c) < 32 and c not in "\n\t" or c == "\x7f" or 0xDC80 <= ord(c) <= 0xDCFF for c in text):
        out = []
        for c in text:
            if c in "'\\":
                out.append("\\" + c)
            elif c in "\n\t\r":
                out.append({"\n": "\\n", "\t": "\\t", "\r": "\\r"}[c])
            elif ord(c) < 32 or c == "\x7f":
                out.append(f"\\x{ord(c):02x}")
            elif 0xDC80 <= ord(c) <= 0xDCFF:
                out.append(f"\\x{ord(c) - 0xDC00:02x}")
            else:
                out.append(c)
        return "$'" + "".join(out) + "'"
    if "'" not in text:
        return f"'{text}'"
    if not re.search(r'["$`\\!]', text):
        return f'"{text}"'
    return "'" + text.replace("'", "'\\''") + "'"


def to_text(data):
    return data.decode("utf-8", "surrogateescape")


def to_bytes(text):
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogatepass")


def shown(text, limit=1200):
    """A text for a report: bytes that are no text become question marks, very long ones are cut."""
    text = to_bytes(text).decode("utf-8", "replace")
    return text if len(text) <= limit else text[:limit - 3] + "..."


# ---------------------------------------------------------------------------------------------------------- the machine

class Stop(Exception):
    """A limit is reached. What was found so far stays."""


class Jump(Exception):
    def __init__(self, kind, count=1, status=0):
        self.kind, self.count, self.status = kind, count, status


class Stream:
    """What a command reads. data None: what somebody types, which nobody knows."""

    def __init__(self, data=None):
        self.data, self.at = data, 0

    def read(self):
        if self.data is None:
            return None
        rest, self.at = self.data[self.at:], len(self.data)
        return rest

    def line(self, delimiter=b"\n"):
        """The next line without its end, and whether it had one. None when nothing is left."""
        if self.data is None or self.at >= len(self.data):
            return None, False
        end = self.data.find(delimiter, self.at)
        if end < 0:
            return self.read(), False
        line, self.at = self.data[self.at:end], end + 1
        return line, True


class Out:
    """Where a command writes. kind: 'tty', 'cap' (a pipe or a variable), 'file', 'null' or 'net'."""

    def __init__(self, kind, path=None, append=False):
        self.kind, self.path, self.append, self.data = kind, path, append, bytearray()

    def write(self, data):
        if self.kind != "null" and len(self.data) < MAX_VALUE:
            self.data += data[:MAX_VALUE - len(self.data)]


def marker(url):
    """Stands for what an address answers, so that code made from it can be traced back."""
    return f"‹answer from {ANSWER.sub('‹answer›', url)}›"


ANSWER = re.compile("‹answer from ([^‹›]*)›")
HOLD = str.maketrans(" \t\n_/.:-,;=", "".join(map(chr, range(0xF000, 0xF00B))))
RELEASE = {value: key for key, value in HOLD.items()}
HOME_FILES = {
    "/etc/os-release": 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble Numbat)"\n'
                       'VERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\nUBUNTU_CODENAME=noble\n',
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                   "user:x:1000:1000:user:/home/user:/bin/bash\n",
    "/etc/hostname": "host\n",
    "/proc/version": "Linux version 6.8.0-45-generic (buildd@lcy02) (gcc 13.2.0) #45-Ubuntu SMP x86_64\n",
    "/proc/cpuinfo": "processor\t: 0\nvendor_id\t: GenuineIntel\n"
                     "model name\t: Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz\nflags\t\t: fpu sse sse2 avx2\n",
    "/etc/debian_version": "trixie/sid\n",
}
DIRECTORIES = ("/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/lib",
               "/etc", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/init.d", "/etc/profile.d", "/etc/systemd",
               "/etc/systemd/system", "/lib/systemd/system", "/tmp", "/var", "/var/tmp", "/var/log", "/var/run", "/var/spool/cron",
               "/dev", "/dev/shm", "/proc", "/sys", "/opt", "/home", "/root", "/mnt", "/srv", "/run")
PRESENT = frozenset("""sh bash dash zsh curl wget tar gzip gunzip bzip2 xz base64 openssl python3 python perl ssh scp nc grep sed awk cat
    chmod chown cp mv rm mkdir ln ls find xargs head tail cut tr sort uniq wc date uname whoami id hostname mktemp dirname basename env
    printf echo sleep kill pkill pgrep pidof killall ps crontab systemctl iptables sudo su nohup setsid
    md5sum sha256sum sha1sum dd od xxd rev unzip
    apt apt-get dpkg install touch tee which readlink stat""".split())


# Findings that differ only in the processor a build is for, a counter or the folder that is tried are told as one set.
ARCH = re.compile(r"(?<![a-z0-9])(?:x86_64|x86-64|amd64|x86|x64|x32|i[3-6]86|aarch64|arm64|arm(?:v?[4-8](?:el|hf|l)?)?|mips(?:el|64)?|"
                  r"mpsl|mipsl|mspl|mis|msl|ppc(?:440|64(?:le)?)?|powerpc|sh4|spc|scp|sparc|m68k|arc|riscv64)(?![a-z0-9])", re.I)
# The folders that a script tries one after the other until one of them lets it write and start programs.
FOLDER = re.compile(r"(?<![\w./:-])(?:/var/tmp|/usr/tmp|/tmp|/dev/shm|/var/run|/var/lib|/var|/run|/mnt|/root|/home|/opt)(?=/|\s|$)")
NUMBERS = re.compile(r"(\w+://[^/\s]+/)(\S*)")  # An address, apart from its host: a counter in it makes no new finding.
PARENT = re.compile(r"(?<![\w./:*-])/(?:[\w.-]+/)+(?=\.?[\w-])")  # What a path has in front of the file name.
SERIES = {"download", "request", "send", "run", "write", "append", "delete", "unknown-code"}


class Machine:
    """What all shells of one script share: the files, the findings and the limits."""

    def __init__(self, events, deadline, source, name, mac):
        self.events, self.deadline, self.mac = events, deadline, mac
        self.user, self.uid, self.home = ("user", 501, "/Users/user") if mac else ("root", 0, "/root")
        self.files = {} if mac else {path: text.encode() for path, text in HOME_FILES.items()}
        self.directories = set(DIRECTORIES) | {self.home}
        if mac:
            self.directories |= {"/Users", "/Applications", "/Library", self.home + "/Library", self.home + "/Library/LaunchAgents",
                                 "/Library/LaunchDaemons", "/Volumes"}
            self.files["/etc/passwd"] = b"root:*:0:0:System Administrator:/var/root:/bin/sh\nuser:*:501:20:user:/Users/user:/bin/zsh\n"
        self.script = posixpath.join(self.home, name or "script.sh")
        self.files[self.script] = source
        self.written, self.fetched, self.executable, self.made = {}, {}, set(), set()
        self.saved = set()  # Contents that became a layer already.
        self.steps, self.doubt, self.depth, self.level = 0, 0, 0, 0
        self.results, self.hidden, self.called = {}, {}, set()
        self.volatile = 0  # Counts values that depend on the computer, which the readable script keeps as they are.
        self.calls, self.sockets, self.shells, self.fetches = 0, [], 0, 0
        self.open_files = []
        self.findings = 0  # Counts new actions and layers, to see whether a loop still brings something.
        self.seen = set()
        self.sets = {}  # Findings that repeat for one processor type after the other.
        self.notes = set()
        self.stored = 0

    def step(self, cost=1):
        self.steps += cost
        if self.steps > MAX_STEPS:
            raise Stop("The script does more than Peelback follows, so this list can be incomplete.")
        if not self.steps & 63 and time.monotonic() > self.deadline - 1:
            raise Stop("Following the script took too long and was stopped, so this list can be incomplete.")

    def action(self, kind, detail="", may=False):
        may = may or self.doubt > 0
        if kind in ("request", "connect", "send", "download") and (answer := ANSWER.search(detail)):
            detail = ANSWER.sub("‹answer›", detail)  # The address that was asked is told once, with the request for it.
            if re.match(r"(?:(?:\w+|‹answer›)://)?‹answer›(?=[:/ ]|$)", detail):
                detail = f"an address that the answer from {answer[1]} names"
        detail = shown(detail)
        new = (kind, detail) not in self.seen
        if new:
            self.seen.add((kind, detail))
            self.findings += 1
        if kind in SERIES:
            key = detail.partition(" to ")[0] if kind == "download" else detail
            signature = ARCH.sub("*", key)
            if kind in ("download", "request", "send"):
                signature = NUMBERS.sub(lambda hit: hit[1] + re.sub(r"\d+", "*", hit[2]), signature)
            elif kind in ("run", "write", "delete"):
                signature = PARENT.sub("*/", FOLDER.sub("*", signature))
            if signature != key:
                members = self.sets.setdefault((kind, may, signature), [])
                if members:  # The first one is told at once, the others together at the end.
                    if new:
                        members.append(detail)
                    return
                members.append(detail)
        self.events.action(kind, detail, may)

    def flush(self):
        for (kind, may, _), members in self.sets.items():
            rest = members[1:]
            if len(rest) < 3:
                for detail in rest:
                    self.events.action(kind, detail, may)
                continue
            names = [detail.partition(" to ")[0] if kind == "download" else detail for detail in rest]
            self.events.action(kind, shown(f"{len(rest)} more like this: " + ", ".join(names)), may)
        self.sets = {}

    def note(self, text):
        if text not in self.notes:
            self.notes.add(text)
            self.events.note(shown(text, 400))

    def layer(self, name, data, what, form=None, path=None):
        """Something that the script holds inside or writes. path is where it writes it."""
        if not data or (form, data) in self.saved:
            return
        self.saved.add((form, data))
        self.findings += 1
        self.events.layer(shown(name, 80) or "file.bin", data, what, form, min(self.level, MAX_DEPTH), path and shown(path, 300))


# -------------------------------------------------------------------------------------------- one shell and its variables

SPECIALS = {"HOME", "USER", "LOGNAME", "PATH", "SHELL", "PWD", "HOSTNAME", "TERM", "LANG", "UID", "EUID", "OSTYPE", "MACHTYPE", "HOSTTYPE",
            "BASH_VERSION", "RANDOM", "SECONDS", "PPID", "BASHPID", "TMPDIR", "BASH", "OLDPWD", "XDG_RUNTIME_DIR", "SHLVL", "GROUPS"}


class State:
    def __init__(self, machine, args=(), zero="sh", posix=False):
        self.m, self.args, self.zero, self.posix = machine, list(args), zero, posix
        self.outside = False  # Whether args are what somebody starts the script with.
        self.vars, self.assoc, self.exported, self.taint = {"IFS": " \t\n", "OPTIND": "1"}, set(), set(), set()
        self.funcs, self.traps, self.options = {}, {}, set()
        self.cwd = machine.home
        self.status = 0
        self.fds = {0: Stream(), 1: Out("tty"), 2: Out("null")}
        self.missing = False  # An expansion asked for an argument that nobody gave.
        self.substatus = None
        self.later = []  # >(...) commands that run after the command that feeds them.
        self.locals, self.calling = [], frozenset()

    def fork(self, cls=None):
        other = (cls or type(self))(self.m, self.args, self.zero, self.posix)
        other.outside = self.outside
        other.vars = {name: dict(value) if isinstance(value, dict) else value for name, value in self.vars.items()}
        other.assoc, other.exported, other.taint = set(self.assoc), set(self.exported), set(self.taint)
        other.funcs, other.options, other.cwd, other.status = dict(self.funcs), set(self.options), self.cwd, self.status
        other.fds, other.calling = dict(self.fds), self.calling
        return other

    # variables

    def builtin_value(self, name):
        m = self.m
        if name in ("HOME",):
            return m.home
        values = {"USER": m.user, "LOGNAME": m.user, "UID": str(m.uid), "EUID": str(m.uid), "GROUPS": "20" if m.mac else "0",
                  "SHELL": "/bin/zsh" if m.mac else "/bin/bash", "HOSTNAME": "host", "TERM": "xterm-256color", "LANG": "en_US.UTF-8",
                  "OSTYPE": "darwin23" if m.mac else "linux-gnu", "HOSTTYPE": "arm64" if m.mac else "x86_64",
                  "MACHTYPE": "arm64-apple-darwin23" if m.mac else "x86_64-pc-linux-gnu",
                  "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "BASH": "/bin/bash", "SHLVL": "1",
                  "BASH_VERSION": "5.2.21(1)-release", "RANDOM": "12345", "SECONDS": "1", "PPID": "1000", "BASHPID": "4242",
                  "TMPDIR": "/var/folders/T/" if m.mac else None, "XDG_RUNTIME_DIR": None}
        return values.get(name)

    def get(self, name, index=None):
        """The text of a variable, or None when it is not set."""
        value = self.vars.get(name)
        if name in SPECIALS or name in self.taint:
            self.m.volatile += 1
        if value is None:
            self.m.volatile += name not in SPECIALS  # It may come from outside the script.
            if name == "PWD":
                return self.cwd
            return self.builtin_value(name) if name in SPECIALS else None
        if isinstance(value, dict):
            return value.get(self.key(name, index if index is not None else "0"))
        return value if index in (None, "0", 0) else None

    def key(self, name, index):
        if name in self.assoc:
            return str(index)
        try:
            number_ = arithmetic(str(index), self.get, self.put)
        except Unsure:
            return str(index)
        value = self.vars.get(name)
        if number_ < 0 and isinstance(value, dict):
            number_ += max((k for k in value if isinstance(k, int)), default=-1) + 1
        return number_

    def put(self, name, index, value, append=False):
        if len(value) > MAX_VALUE:
            value = value[:MAX_VALUE]
        old = self.vars.get(name)
        if index is None and not isinstance(old, dict):
            if append:
                value = ((old or "") + value)[:MAX_VALUE]
            self.vars[name] = value
        else:
            if not isinstance(old, dict):
                old = self.vars[name] = {} if old is None else {("0" if name in self.assoc else 0): old}
            if len(old) > MAX_FIELDS:
                return
            key = self.key(name, "0" if index is None else index)
            old[key] = (old.get(key, "") + value)[:MAX_VALUE] if append else value
        self.m.step(1 + len(value) // 4096)

    def elements(self, name):
        value = self.vars.get(name)
        if name in self.taint:
            self.m.volatile += 1
        if value is None:
            single = self.builtin_value(name) if name in SPECIALS else None
            return [] if single is None else [single]
        if not isinstance(value, dict):
            return [value]
        return [value[k] for k in sorted(value)] if name not in self.assoc else list(value.values())

    def ifs(self):
        value = self.vars.get("IFS", " \t\n")
        return value if isinstance(value, str) else " \t\n"

    # expansion

    def pieces(self, parts, quoted_, out):
        """Adds (text, quoted, may be split) for every part, and None where one field ends and the next starts."""
        for part in parts:
            kind = part[0]
            if kind == "lit":
                out.append((part[1], quoted_, False))
            elif kind in ("esc", "sq", "ansi"):
                out.append((part[1], True, False))
            elif kind == "dq":
                inner = part[1]
                only_list = len(inner) == 1 and inner[0][0] == "var" and self.is_list(inner[0])
                if not only_list:
                    out.append(("", True, False))
                self.pieces(inner, True, out)
            elif kind == "var":
                value = self.parameter(part)
                if isinstance(value, list):
                    if quoted_ and (part[1] == "*" or part[2] == "*"):
                        out.append((self.ifs()[:1].join(value), True, False))
                        continue
                    for i, item in enumerate(value):
                        if i:
                            out.append(None)
                        out.append((item, quoted_, not quoted_))
                else:
                    out.append((value, quoted_, not quoted_))
            elif kind == "cmd":
                out.append((self.substitute(part[1]), quoted_, not quoted_))
            elif kind == "math":
                out.append((self.math(part[1]), quoted_, not quoted_))
            elif kind == "proc":
                out.append((self.process_substitution(part[1], part[2]), True, False))

    def is_list(self, part):
        return part[1] == "@" or part[2] == "@" or part[3] == "names"

    def expand(self, word):
        out = []
        parts = word.parts
        if parts and parts[0][0] == "lit" and parts[0][1].startswith("~"):
            user, slash, rest = parts[0][1][1:].partition("/")
            home = self.get("HOME") if not user else self.m.home if user == self.m.user else f"/home/{user}"
            if user in ("", "root", "user") or user.isalnum():
                out.append((home or "", True, False))
                parts = [("lit", slash + rest)] + parts[1:]
        self.pieces(parts, False, out)
        return out

    def string(self, word):
        """The value of a word where it is not split: in assignments, here-documents and the like."""
        self.m.step()
        return "".join(" " if piece is None else piece[0] for piece in self.expand(word))[:MAX_VALUE]

    def pattern(self, word):
        return "".join(" " if piece is None else quote_pattern(piece[0]) if piece[1] else piece[0] for piece in self.expand(word))

    def math(self, parts):
        out = []
        self.pieces(parts, True, out)
        text = "".join(piece[0] for piece in out if piece)
        try:
            return str(arithmetic(text, self.get, self.put))
        except (Unsure, RecursionError, ValueError, OverflowError):
            return "‹number›"

    def split(self, pieces):
        """The fields of one word, each as (text, glob pattern or None)."""
        ifs = self.ifs()
        white = "".join(c for c in ifs if c in " \t\n")
        fields, text, pattern, exists, glob = [], [], [], False, False

        def end():
            nonlocal exists, glob
            if exists:
                fields.append(("".join(text), "".join(pattern) if glob else None))
                if len(fields) > MAX_FIELDS:
                    raise Stop("The script makes a list that is too long, so this list can be incomplete.")
            text.clear()
            pattern.clear()
            exists = glob = False
        for piece in pieces:
            if piece is None:
                end()
                continue
            value, quoted_, split = piece
            if split and ifs and any(c in value for c in ifs):
                self.m.step(len(value) // 256)
                separator = "[" + re.escape(ifs) + "]"
                if white:
                    space = "[" + re.escape(white) + "]*"
                    other = "".join(c for c in ifs if c not in white)
                    separator = f"{space}[{re.escape(other)}]{space}|[{re.escape(white)}]+" if other else f"[{re.escape(white)}]+"
                held = re.sub("‹[^‹›]*›", lambda hit: hit[0].translate(HOLD), value)
                for i, chunk in enumerate(part.translate(RELEASE) for part in re.split(separator, held)):
                    if i:
                        if not white or value.strip(white):
                            exists = exists or not (len(fields) == 0 and not text and value[:1] in white)
                        end()
                    if chunk:
                        text.append(chunk)
                        pattern.append(chunk)
                        exists = True
                        glob = glob or any(c in chunk for c in "*?[")
                continue
            text.append(value)
            pattern.append(quote_pattern(value) if quoted_ else value)
            exists = exists or quoted_ or bool(value)
            glob = glob or not quoted_ and any(c in value for c in "*?[")
        end()
        return fields

    def fields(self, word):
        """The fields that one word turns into, with braces and file patterns."""
        self.m.step()
        out = []
        for item in braces(word):
            for text, pattern in self.split(self.expand(item)):
                if pattern is not None and "noglob" not in self.options:
                    if found := self.matching(pattern):
                        out += found
                        continue
                out.append(text)
        return out

    def matching(self, pattern):
        """The files of the emulated machine that a pattern with * or ? names."""
        absolute = pattern.startswith("/")
        full = pattern if absolute else quote_pattern(self.cwd.rstrip("/")) + "/" + pattern
        if len(full) > 300 or "‹" in full:
            return []
        wanted = full.split("/")
        found = []
        for path in sorted(set(self.m.files) | self.m.directories):
            names = path.split("/")
            if len(names) == len(wanted) and all(glob_match(w, n) and not (n.startswith(".") and not w.startswith("."))
                                                 for w, n in zip(wanted, names)):
                found.append(path if absolute else path[len(self.cwd.rstrip("/")) + 1:])
        return found[:200]

    def unsplit(self):
        """A word of an answer that set -- took apart: how many words it has, and what they are, stays unknown."""
        return next((item for item in self.args if "‹answer " in item), None)

    def parameter(self, part):
        _, name, index, operator, first, second = part
        if isinstance(index, Word):
            index = self.string(index)
        listed = name in "@*" and len(name) == 1 or index in ("@", "*") and isinstance(part[2], str)
        if name in ("@", "*"):
            value = list(self.args)
        elif name.isdigit():
            at = int(name)
            value = self.zero if not at else self.args[at - 1] if at <= len(self.args) else self.unsplit()
            if at > len(self.args) and value is None:
                self.missing = True
        elif name in ("#", "?", "$", "!", "-"):
            self.m.volatile += name == "?"
            if name == "#":
                value = "‹number›" if self.unsplit() else str(len(self.args))
            elif name == "?":
                value = "‹status›" if self.status is None else str(self.status)
            else:
                value = {"$": "4242", "!": "4243", "-": "hB"}[name]
                self.m.volatile += 1
        elif listed:
            value = self.elements(name)
        else:
            value = self.get(name, index)
        if operator == "names":
            return sorted(n for n in self.vars if n.startswith(name))
        if operator.startswith("!"):
            operator = operator[1:]
            if listed:
                held = self.vars.get(name)
                return [str(k) for k in (sorted(held) if isinstance(held, dict) and name not in self.assoc else held or [])
                        ] if isinstance(held, dict) else (["0"] if held is not None else [])
            target = value or ""
            hit = re.fullmatch(r"([A-Za-z_]\w*)(?:\[(.*)\])?", target)
            if hit and hit[2] in ("@", "*"):
                value, listed = self.elements(hit[1]), True
            elif hit:
                value = self.get(hit[1], hit[2])
            else:
                value = (self.args[int(target) - 1] if target.isdigit() and 0 < int(target) <= len(self.args) else None)
        if operator == "len":
            if listed:
                return str(len(value))
            return "‹length›" if value and "‹" in value else str(len(value or ""))
        if operator in (":-", "-", ":=", "=", ":+", "+", ":?", "?"):
            unset = value is None or listed and not value or operator.startswith(":") and not (value if not listed else "".join(value))
            sign = operator[-1]
            if sign == "+":
                return "" if unset else self.string(first)
            if not unset:
                return value
            if sign == "?":
                return ""
            replacement = self.string(first)
            if sign == "=" and NAME.fullmatch(name):
                self.put(name, index, replacement)
            return replacement
        if not operator:
            return value if value is not None else ""
        if operator == ":":
            return self.slice(name, value, listed, first, second)
        value = value if value is not None else ""
        change = self.change(operator, first, second)
        return [change(item) for item in value] if listed else change(value)

    def slice(self, name, value, listed, first, second):
        try:
            start = arithmetic(self.string(first), self.get, self.put)
            length = None if second is None else arithmetic(self.string(second), self.get, self.put)
        except Unsure:
            return value if value is not None else ""
        if listed and name in ("@", "*"):
            value = [self.zero] + value
        value = value if value is not None else ""
        if not listed and "‹" in value:
            return value
        size = len(value)
        if start < 0:
            start += size
            if start < 0:
                return [] if listed else ""
        stop = size if length is None else start + length if length >= 0 else size + length
        return value[start:max(start, stop)]

    def change(self, operator, first, second):
        if operator in ("#", "##", "%", "%%"):
            pattern = self.pattern(first)
            return lambda v: v if "‹" in v else trimmed(v, pattern, operator)
        if operator in ("/", "//", "/#", "/%"):
            pattern = self.pattern(first)
            new = "" if second is None else self.string(second)
            self.m.step(1)
            return lambda v: v if v.startswith("‹") else substituted(v, pattern, new, operator)
        if operator in ("^", "^^", ",", ",,"):
            pattern = self.pattern(first) or "?"
            turn = str.upper if operator[0] == "^" else str.lower
            if len(operator) == 1:
                return lambda v: turn(v[:1]) + v[1:] if v and glob_match(pattern, v[0]) else v
            if pattern == "?":
                return turn
            return lambda v: "".join(turn(c) if glob_match(pattern, c) else c for c in v[:100_000])
        if operator == "@":
            what = self.string(first)
            return {"Q": quoted, "U": str.upper, "L": str.lower, "u": lambda v: v[:1].upper() + v[1:],
                    "E": escapes}.get(what, lambda v: v)
        return lambda v: v


def braces(word, depth=0):
    """a{b,c}d and {1..5}: the words that one word stands for."""
    if depth > 8 or not any(part[0] == "lit" and "{" in part[1] for part in word.parts):
        return [word]
    atoms = []
    for part in word.parts:
        atoms += [("c", char) for char in part[1]] if part[0] == "lit" else [("p", part)]

    def join(items):
        parts = []
        for kind, item in items:
            if kind == "p":
                parts.append(item)
            elif parts and parts[-1][0] == "lit":
                parts[-1] = ("lit", parts[-1][1] + item)
            else:
                parts.append(("lit", item))
        return Word(parts, word.raw)
    for start, atom in enumerate(atoms):
        if atom != ("c", "{"):
            continue
        level, commas, end = 0, [], None
        for at in range(start, min(len(atoms), start + 5000)):
            if atoms[at] == ("c", "{"):
                level += 1
            elif atoms[at] == ("c", "}"):
                level -= 1
                if not level:
                    end = at
                    break
            elif atoms[at] == ("c", ",") and level == 1:
                commas.append(at)
        if end is None:
            continue
        head, tail = atoms[:start], atoms[end + 1:]
        if commas:
            cuts = [start] + commas + [end]
            options = [atoms[a + 1:b] for a, b in zip(cuts, cuts[1:])]
        else:
            body = atoms[start + 1:end]
            text = "".join(item for kind, item in body if kind == "c") if all(kind == "c" for kind, _ in body) else ""
            options = [[("c", c) for c in item] for item in sequence(text)]
            if not options:
                continue
        out = []
        for option in options[:1000]:
            out += braces(join(head + option + tail), depth + 1)
            if len(out) > 5000:
                break
        return out
    return [word]


def sequence(text):
    hit = re.fullmatch(r"(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.(-?\d+))?", text)
    if not hit:
        return []
    first, last, step = hit[1], hit[2], abs(int(hit[3] or 1)) or 1
    letters = first.isalpha()
    if letters != last.isalpha():
        return []
    a, b = (ord(first), ord(last)) if letters else (int(first), int(last))
    if abs(b - a) // step >= 1000:
        return []
    width = max(len(first), len(last)) if not letters and re.match(r"-?0\d", first + " ") else 0
    values = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
    return [chr(v) if letters else str(v).zfill(width) for v in values]


# ------------------------------------------------------------------------------------- patterns of sed, grep and awk

def regex_source(pattern, extended):
    """A pattern of grep or sed as one that Python reads."""
    out, at = [], 0
    special = "(){}+?|"
    while at < len(pattern):
        char = pattern[at]
        if char == "\\" and at + 1 < len(pattern):
            following = pattern[at + 1]
            at += 2
            if following in special:
                out.append(re.escape(following) if extended else following)
            elif following in "<>":
                out.append(r"\b")
            elif following in "123456789wWsSbBnt.*[]^$\\/":
                out.append("\\" + following if following != "/" else "/")
            else:
                out.append(re.escape(following))
            continue
        if char == "[":
            end = at + 1
            end += pattern[end:end + 1] == "^"
            end += pattern[end:end + 1] == "]"
            while end < len(pattern) and pattern[end] != "]":
                named = re.compile(r"\[:\w+:\]").match(pattern, end)
                end = named.end() if named else end + 1
            body = pattern[at + 1:end]
            body = re.sub(r"\[:(\w+):\]", lambda hit: CLASSES.get(hit[1], ""), body).replace("[", r"\[")
            out.append(f"[{body}]" if end < len(pattern) else r"\[")
            at = end + 1 if end < len(pattern) else at + 1
            continue
        if char in special:
            out.append(char if extended else "\\" + char)
        elif char == "*" and (not out or out[-1] in ("(", "|", "^")):
            out.append(r"\*")
        elif char == "^" and out and out[-1] not in ("(", "|"):
            out.append(r"\^")
        else:
            out.append(char if char in ".*^$" else re.escape(char))
        at += 1
    source = "".join(out)
    if len(source) > 1000 or re.search(r"[*+}]\)[*+{]", source):
        raise Unsure
    return source


def sed_commands(script, extended):
    """The commands of a sed script as (first address, second address, negated, letter, argument)."""
    at, found, open_blocks = 0, [], []

    def address():
        nonlocal at
        hit = re.compile(r"\s*(\d+|\$)").match(script, at)
        if hit:
            at = hit.end()
            return hit[1] if hit[1] == "$" else int(hit[1])
        hit = re.compile(r"\s*(?:/|\\(.))").match(script, at)
        if not hit:
            return None
        delimiter, at = hit[1] or "/", hit.end()
        return re.compile(regex_source(piece(delimiter), extended))

    def piece(delimiter):
        nonlocal at
        out = []
        while at < len(script) and script[at] != delimiter:
            if script[at] == "\\" and at + 1 < len(script):
                out.append(script[at + 1] if script[at + 1] == delimiter else script[at:at + 2])
                at += 2
                continue
            out.append(script[at])
            at += 1
        if at >= len(script):
            raise Unsure
        at += 1
        return "".join(out)

    while at < len(script):
        if script[at] in " \t\n;":
            at += 1
            continue
        if script[at] == "#":
            at = script.find("\n", at) % (len(script) + 1)
            continue
        if script[at] == "}":
            at += 1
            if not open_blocks:
                raise Unsure
            found[open_blocks.pop()][4] = len(found)
            continue
        first, second = address(), None
        if first is not None and script.startswith(",", at):
            at += 1
            second = address()
        negated = False
        while at < len(script) and script[at] in " !":
            negated |= script[at] == "!"
            at += 1
        letter = script[at:at + 1]
        at += 1
        argument = None
        if letter == "s" and at < len(script):
            delimiter, at = script[at], at + 1
            pattern, new = piece(delimiter), piece(delimiter)
            flags = re.compile(r"[\dgpiIme]*(?:w [^\n]*)?").match(script, at)
            at = flags.end()
            argument = (re.compile(regex_source(pattern, extended), re.I if "i" in flags[0].lower() else 0), new, flags[0])
        elif letter == "y" and at < len(script):
            delimiter, at = script[at], at + 1
            one, two = escapes(piece(delimiter)), escapes(piece(delimiter))
            argument = str.maketrans(one, two) if len(one) == len(two) else {}
        elif letter in "aic":
            end = script.find("\n", at)
            end = len(script) if end < 0 else end
            argument = escapes(script[at:end].lstrip(" \t\\"))
            at = end
        elif letter == "{":
            open_blocks.append(len(found))
        elif letter in "rwqQ:bt":
            end = re.compile(r"[^\n;}]*").match(script, at)
            argument, at = end[0].strip(), end.end()
        elif letter not in "dpPq=nNhHgGx":
            raise Unsure
        found.append([first, second, negated, letter, argument])
        if len(found) > 500:
            raise Unsure
    return found


def sed_run(commands, text, quiet, m):
    lines = text.split("\n")
    ended = lines[-1] == ""
    if ended:
        lines.pop()
    out, active, hold, size, at = [], set(), "", 0, 0
    while at < len(lines):
        line, after, i, stop = lines[at], [], 0, False
        deleted = False
        while i < len(commands):
            m.step()
            first, second, negated, letter, argument = commands[i]

            def matches(address):
                if address == "$":
                    return at == len(lines) - 1
                return at + 1 == address if isinstance(address, int) else address.search(line) is not None
            if first is None:
                selected = True
            elif second is None:
                selected = matches(first)
            elif i in active:
                selected = True
                if matches(second) or isinstance(second, int) and at + 1 >= second:
                    active.discard(i)
            else:
                selected = matches(first)
                if selected and not (isinstance(second, int) and second <= at + 1):
                    active.add(i)
            if selected == negated:
                i = argument if letter == "{" else i + 1
                continue
            if letter == "s":
                pattern, new, flags = argument
                count = re.search(r"\d+", flags.split("w")[0])
                seen = [0]

                def replace(hit):
                    seen[0] += 1
                    if count and seen[0] != int(count[0]) and not ("g" in flags and seen[0] > int(count[0])):
                        return hit[0]
                    return re.sub(r"\\(\d)|(?<!\\)&|\\(.)", lambda part: (hit.group(int(part[1])) or "" if int(part[1]) <= pattern.groups
                                  else "") if part[1] else hit[0] if part[0] == "&" else ANSI.get(part[2], part[2]), new)
                changed = pattern.sub(replace, line, count=0 if "g" in flags or count else 1)
                if "p" in flags and seen[0]:
                    out.append(changed)
                line = changed[:MAX_VALUE]
            elif letter == "y":
                line = line.translate(argument)
            elif letter == "d":
                deleted = True
                break
            elif letter == "p":
                out.append(line)
            elif letter in "qQ":
                stop, deleted = True, letter == "Q"
                break
            elif letter == "=":
                out.append(str(at + 1))
            elif letter == "a":
                after.append(argument)
            elif letter == "i":
                out.append(argument)
            elif letter == "c":
                out.append(argument)
                deleted = True
                break
            elif letter in "nN":
                if at + 1 >= len(lines):
                    break
                if letter == "n" and not quiet:
                    out.append(line)
                at += 1
                line = lines[at] if letter == "n" else line + "\n" + lines[at]
            elif letter == "h":
                hold = line
            elif letter == "H":
                hold += "\n" + line
            elif letter == "g":
                line = hold
            elif letter == "G":
                line += "\n" + hold
            elif letter == "x":
                line, hold = hold, line
            i += 1
        if not deleted and not quiet:
            out.append(line)
        out += after
        size += len(line)
        if size > MAX_VALUE or stop:
            break
        at += 1
    return "".join(item + "\n" for item in out)[:None if ended else -1]


AWK_TOKEN = re.compile(r'[ \t\r]*(?:(#[^\n]*)|(\\\n)|("(?:[^"\\\n]|\\.)*")|((?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?|0x[0-9a-fA-F]+)|'
                       r'([A-Za-z_]\w*)|(\+=|-=|\*=|/=|%=|\^=|==|<=|>=|!=|&&|\|\||!~|\+\+|--|>>|\*\*|[-+*/%^<>=!~?:,;{}()\[\]$|\n]))')
AWK_LEVELS = {"||": 2, "&&": 3, "in": 4, "~": 5, "!~": 5, "<": 6, "<=": 6, ">": 6, ">=": 6, "==": 6, "!=": 6, "cat": 7, "+": 8, "-": 8,
              "*": 9, "/": 9, "%": 9, "^": 11, "**": 11}


class AwkEnd(Exception):
    def __init__(self, kind):
        self.kind = kind


def awk_tokens(text):
    tokens, at = [], 0
    while at < len(text):
        previous = tokens[-1] if tokens else ("op", "\n")
        blank = re.compile(r"[ \t\r]*/((?:[^/\\\n\[]|\\.|\[(?:\\.|[^\]\\\n])*\])+)/").match(text, at)
        if blank and previous[0] == "op" and previous[1] not in (")", "]", "++", "--", "$"):
            tokens.append(("regex", blank[1].replace("\\/", "/")))
            at = blank.end()
            continue
        hit = AWK_TOKEN.match(text, at)
        if not hit or hit.end() == at:
            if not text[at:].strip():
                break
            raise Unsure
        at = hit.end()
        if hit[3]:
            tokens.append(("text", escapes(hit[3][1:-1])))
        elif hit[4]:
            tokens.append(("num", float(int(hit[4], 16)) if hit[4].startswith("0x") else float(hit[4])))
        elif hit[5]:
            tokens.append(("name", hit[5]))
        elif hit[6]:
            tokens.append(("op", hit[6]))
    return tokens


class Awk:
    """A small awk: patterns, actions, the usual statements and text functions."""

    def __init__(self, program, m, separator=None, values=()):
        self.tokens, self.at, self.m = awk_tokens(program), 0, m
        self.variables = {"FS": " ", "OFS": " ", "ORS": "\n", "NR": 0.0, "NF": 0.0, "RS": "\n", "SUBSEP": "\x1c"}
        self.arrays, self.functions, self.rules = {}, {}, []
        self.fields, self.out, self.size, self.commands = [""], [], 0, []
        if separator is not None:
            self.variables["FS"] = escapes(separator)
        for name, value in values:
            self.variables[name] = escapes(value)
        self.parse()

    # reading

    def peek(self, offset=0):
        return self.tokens[self.at + offset] if self.at + offset < len(self.tokens) else ("end", "")

    def take(self, value=None):
        token = self.peek()
        if value is not None and token[1] != value:
            raise Unsure
        self.at += 1
        return token

    def accept(self, *values):
        if self.peek()[0] in ("op", "name") and self.peek()[1] in values:
            return self.take()[1]
        return None

    def skip(self):
        while self.accept("\n", ";"):
            pass

    def parse(self):
        self.skip()
        while self.peek()[0] != "end":
            if self.accept("function"):
                name = self.take()[1]
                self.take("(")
                names = []
                while not self.accept(")"):
                    names.append(self.take()[1])
                    self.accept(",")
                self.skip()
                self.functions[name] = names, self.block()
            elif self.peek()[1] == "{":
                self.rules.append((None, None, self.block()))
            else:
                first = self.accept("BEGIN", "END") or self.expression()
                second = self.expression() if self.accept(",") else None
                self.rules.append((first, second, self.block() if self.peek()[1] == "{" else [("print", [], None)]))
            self.skip()

    def block(self):
        self.take("{")
        statements = []
        self.skip()
        while not self.accept("}"):
            if self.peek()[0] == "end":
                raise Unsure
            statements.append(self.statement())
            self.skip()
        return statements

    def statement(self):
        kind, word = self.peek()
        if word == "{":
            return ("block", self.block())
        if kind == "name" and word in ("if", "while", "for", "do"):
            self.take()
            if word == "do":
                self.skip()
                body = self.statement()
                self.skip()
                self.take("while")
                self.take("(")
                test = self.expression()
                self.take(")")
                return ("do", test, body)
            self.take("(")
            if word == "for":
                if self.peek(1)[1] == "in" and self.peek(2)[0] == "name" and self.peek(3)[1] == ")":
                    name = self.take()[1]
                    self.take()
                    array = self.take()[1]
                    self.take(")")
                    self.skip()
                    return ("forin", name, array, self.statement())
                start = None if self.peek()[1] == ";" else self.statement()
                self.take(";")
                test = None if self.peek()[1] == ";" else self.expression()
                self.take(";")
                step = None if self.peek()[1] == ")" else self.statement()
                self.take(")")
                self.skip()
                return ("for", start, test, step, self.statement())
            test = self.expression()
            self.take(")")
            self.skip()
            body = self.statement()
            if word == "while":
                return ("for", None, test, None, body)
            save = self.at
            self.skip()
            if self.accept("else"):
                self.skip()
                return ("if", test, body, self.statement())
            self.at = save
            return ("if", test, body, None)
        if kind == "name" and word in ("print", "printf"):
            self.take()
            items, target = [], None
            while self.peek()[1] not in ("", "\n", ";", "}", ">", ">>", "|"):
                items.append(self.expression(no_greater=True))
                if not self.accept(","):
                    break
            if len(items) == 1 and items[0][0] == "list":
                items = items[0][1]
            if sign := self.accept(">", ">>", "|"):
                target = sign, self.expression()
            return (word, items, target)
        if kind == "name" and word in ("next", "exit", "break", "continue", "delete", "return"):
            self.take()
            value = None if self.peek()[1] in ("", "\n", ";", "}") else self.expression()
            return (word, value)
        return ("expr", self.expression())

    def expression(self, minimum=0, no_greater=False):
        left = self.unary(no_greater)
        while True:
            kind, word = self.peek()
            if word in ("=", "+=", "-=", "*=", "/=", "%=", "^=") and left[0] in ("var", "field", "item") and minimum <= 1:
                self.take()
                left = ("set", word, left, self.expression(1, no_greater))
                continue
            if word == "?" and minimum <= 1:
                self.take()
                yes = self.expression(1)
                self.take(":")
                left = ("cond", left, yes, self.expression(1, no_greater))
                continue
            if word in ("++", "--") and left[0] in ("var", "field", "item"):
                self.take()
                left = ("post", word, left)
                continue
            if kind in ("num", "text", "name", "regex") and word != "in" or word in ("$", "(", "!"):
                op = "cat"
            elif kind in ("op", "name") and word in AWK_LEVELS and not (no_greater and word == ">"):
                op = word
            else:
                return left
            power = AWK_LEVELS[op]
            if power < minimum or power == minimum and op != "^":
                return left
            if op != "cat":
                self.take()
            if op == "in":
                left = ("in", left, self.take()[1])
                continue
            left = ("bin", op, left, self.expression(power, no_greater))

    def unary(self, no_greater):
        kind, word = self.take()
        if kind in ("num", "text"):
            return ("const", word)
        if kind == "regex":
            return ("regex", word)
        if word == "(":
            first = self.expression()
            items = [first]
            while self.accept(","):
                items.append(self.expression())
            self.take(")")
            return first if len(items) == 1 else ("list", items)
        if word in ("!", "-", "+"):
            return ("un", word, self.expression(10, no_greater))
        if word == "$":
            return ("field", self.unary(no_greater))
        if word in ("++", "--"):
            return ("pre", word, self.unary(no_greater))
        if kind != "name":
            raise Unsure
        if self.peek()[1] == "(" and word != "in":
            self.take()
            args = []
            while not self.accept(")"):
                args.append(self.expression())
                if not self.accept(",") and self.peek()[1] != ")":
                    raise Unsure
            return ("call", word, args)
        if self.accept("["):
            index = self.expression()
            while self.accept(","):
                index = ("bin", "cat", ("bin", "cat", index, ("const", "\x1c")), self.expression())
            self.take("]")
            return ("item", word, index)
        return ("call", word, []) if word == "length" else ("var", word)

    # running

    @staticmethod
    def text(value):
        if isinstance(value, float):
            return str(int(value)) if value == value and abs(value) < 1e16 and value == int(value) else "%.6g" % value
        return value

    @staticmethod
    def number(value):
        if isinstance(value, float):
            return value
        hit = re.match(r"\s*[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", value)
        return float(hit[0]) if hit else 0.0

    def split_line(self, line):
        separator = self.variables["FS"]
        if separator == " ":
            return line.split()
        if not line:
            return []
        if len(separator) == 1:
            return line.split(separator)
        return re.split(regex_source(separator, True), line)

    def set_line(self, line):
        self.fields = [line] + self.split_line(line)
        self.variables["NF"] = float(len(self.fields) - 1)

    def store(self, target, value):
        if target[0] == "var":
            self.variables[target[1]] = value
        elif target[0] == "item":
            held = self.arrays.setdefault(target[1], {})
            if len(held) < MAX_FIELDS:
                held[self.text(self.value(target[2]))] = value
        else:
            index = int(self.number(self.value(target[1])))
            if index == 0:
                self.set_line(self.text(value))
            elif 0 < index < MAX_FIELDS:
                self.fields += [""] * (index + 1 - len(self.fields))
                self.fields[index] = self.text(value)
                self.fields[0] = self.text(self.variables["OFS"]).join(self.fields[1:])
                self.variables["NF"] = float(len(self.fields) - 1)

    def pattern(self, node):
        return node[1] if node[0] == "regex" else regex_source(self.text(self.value(node)), True)

    def value(self, node):
        self.m.step()
        kind = node[0]
        if kind == "const":
            return node[1]
        if kind == "var":
            return self.variables.get(node[1], "")
        if kind == "field":
            index = int(self.number(self.value(node[1])))
            return self.fields[index] if 0 <= index < len(self.fields) else ""
        if kind == "item":
            return self.arrays.setdefault(node[1], {}).get(self.text(self.value(node[2])), "")
        if kind == "regex":
            return float(re.search(node[1], self.fields[0]) is not None)
        if kind == "set":
            new = self.value(node[3])
            if node[1] != "=":
                new = self.arithmetic(node[1][:-1], self.number(self.value(node[2])), self.number(new))
            if isinstance(new, str) and len(new) > MAX_VALUE:
                new = new[:MAX_VALUE]
            self.store(node[2], new)
            return new
        if kind in ("pre", "post"):
            old = self.number(self.value(node[2]))
            new = old + (1 if node[1] == "++" else -1)
            self.store(node[2], new)
            return new if kind == "pre" else old
        if kind == "un":
            if node[1] == "!":
                return float(not self.truth(node[2]))
            number_ = self.number(self.value(node[2]))
            return -number_ if node[1] == "-" else number_
        if kind == "cond":
            return self.value(node[2] if self.truth(node[1]) else node[3])
        if kind == "in":
            return float(self.text(self.value(node[1])) in self.arrays.get(node[2], {}))
        if kind == "call":
            return self.call(node[1], node[2])
        op = node[1]
        if op == "&&":
            return float(self.truth(node[2]) and self.truth(node[3]))
        if op == "||":
            return float(self.truth(node[2]) or self.truth(node[3]))
        if op in ("~", "!~"):
            found = re.search(self.pattern(node[3]), self.text(self.value(node[2]))) is not None
            return float(found == (op == "~"))
        a, b = self.value(node[2]), self.value(node[3])
        if op == "cat":
            return (self.text(a) + self.text(b))[:MAX_VALUE]
        if op in ("<", "<=", ">", ">=", "==", "!="):
            numeric = [isinstance(v, float) or re.fullmatch(r"\s*[-+]?(?:\d+\.?\d*|\.\d+)\s*", v) is not None for v in (a, b)]
            a, b = (self.number(a), self.number(b)) if all(numeric) else (self.text(a), self.text(b))
            return float({"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b, "==": a == b, "!=": a != b}[op])
        return self.arithmetic(op, self.number(a), self.number(b))

    def arithmetic(self, op, a, b):
        try:
            if op in ("^", "**"):
                return float(a ** b) if abs(b) < 300 else 0.0
            if op == "%":
                return float(a - int(a / b) * b)
            return float({"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: a / b}[op]())
        except (ZeroDivisionError, OverflowError, ValueError, TypeError):
            raise Unsure from None

    def truth(self, node):
        value = self.value(node)
        return bool(value)

    def call(self, name, args):
        if name in self.functions:
            names, body = self.functions[name]
            values = [self.value(a) for a in args]
            saved = {n: self.variables.get(n) for n in names}
            self.variables.update(dict(zip(names, values + [""] * len(names))))
            self.m.calls += 1
            try:
                if self.m.calls > 60:
                    raise Unsure
                self.execute(body)
                return ""
            except AwkEnd as end:
                if end.kind != "return":
                    raise
                return self.returned
            finally:
                self.m.calls -= 1
                self.variables.update(saved)
        if name in ("sub", "gsub"):
            target = args[2] if len(args) > 2 else ("field", ("const", 0.0))
            new = self.text(self.value(args[1]))
            text, count = re.subn(self.pattern(args[0]), lambda hit: re.sub(r"\\&|&", lambda p: "&" if p[0] == "\\&" else hit[0], new),
                                  self.text(self.value(target)), count=int(name == "sub"))
            if count:
                self.store(target, text[:MAX_VALUE])
            return float(count)
        if name == "split":
            text = self.text(self.value(args[0]))
            if len(args) > 2:
                separator = self.pattern(args[2])
                parts = text.split() if separator in (" ", r"\ ") else list(text) if not separator else re.split(separator, text)
            else:
                parts = self.split_line(text)
            self.arrays[args[1][1]] = {str(i + 1): part for i, part in enumerate(parts[:MAX_FIELDS])}
            return float(len(parts))
        if name == "match":
            hit = re.search(self.pattern(args[1]), self.text(self.value(args[0])))
            self.variables["RSTART"], self.variables["RLENGTH"] = (float(hit.start() + 1), float(len(hit[0]))) if hit else (0.0, -1.0)
            return self.variables["RSTART"]
        if name == "length":
            if args and args[0][0] == "var" and args[0][1] in self.arrays:
                return float(len(self.arrays[args[0][1]]))
            return float(len(self.text(self.value(args[0]) if args else self.fields[0])))
        values = [self.value(a) for a in args]
        texts = [self.text(v) for v in values]
        numbers = [self.number(v) for v in values]
        try:
            if name == "substr":
                start = int(numbers[1])
                stop = len(texts[0]) + 1 if len(args) < 3 else start + int(numbers[2])
                return texts[0][max(start - 1, 0):max(stop - 1, 0)]
            if name == "index":
                return float(texts[0].find(texts[1]) + 1)
            if name in ("toupper", "tolower"):
                return texts[0].upper() if name == "toupper" else texts[0].lower()
            if name == "int":
                return float(int(numbers[0]))
            if name == "sprintf":
                return self.format(values)
            if name == "strtonum":
                return float(number(texts[0]))
            if name in ("xor", "and", "or", "lshift", "rshift"):
                a, b = int(numbers[0]), int(numbers[1]) & 63
                c = int(numbers[1])
                return float({"xor": a ^ c, "and": a & c, "or": a | c, "lshift": a << b, "rshift": a >> b}[name])
            if name == "system":
                self.commands.append(texts[0])
                return 0.0
        except (IndexError, ValueError, OverflowError):
            raise Unsure from None
        raise Unsure

    def format(self, values):
        template, rest = self.text(values[0]), list(values[1:])

        def one(hit):
            spec, kind = hit[1], hit[2]
            if kind == "%":
                return "%"
            value = rest.pop(0) if rest else ""
            spec = re.sub(r"\d{5,}", "9999", spec)
            if kind == "c":
                return chr(int(value) % 0x110000) if isinstance(value, float) else value[:1]
            if kind == "s":
                return (spec + "s") % self.text(value)
            number_ = self.number(value)
            return (spec + kind) % (number_ if kind in "fFeEgG" else int(number_))
        try:
            return re.sub(r"(%[-+ #0]*\d*(?:\.\d+)?)([diouxXfFeEgGcs%])", one, template)[:MAX_VALUE]
        except (ValueError, TypeError, OverflowError):
            raise Unsure from None

    def emit(self, text, target):
        self.size += len(text)
        if self.size > MAX_VALUE:
            raise AwkEnd("exit")
        if target and target[0] == "|":
            self.commands.append(text.rstrip("\n"))
        else:
            self.out.append(text)

    def execute(self, statements):
        for statement in statements:
            self.m.step()
            kind = statement[0]
            if kind == "expr":
                self.value(statement[1])
            elif kind == "print":
                items = [self.text(self.value(item)) for item in statement[1]] or [self.fields[0]]
                self.emit(self.text(self.variables["OFS"]).join(items) + self.text(self.variables["ORS"]), self.target(statement[2]))
            elif kind == "printf":
                self.emit(self.format([self.value(item) for item in statement[1]] or [""]), self.target(statement[2]))
            elif kind == "if":
                if self.truth(statement[1]):
                    self.execute([statement[2]])
                elif statement[3]:
                    self.execute([statement[3]])
            elif kind in ("for", "do", "forin"):
                self.repeat(statement)
            elif kind == "block":
                self.execute(statement[1])
            elif kind == "delete":
                target = statement[1]
                if target[0] == "item":
                    self.arrays.get(target[1], {}).pop(self.text(self.value(target[2])), None)
                else:
                    self.arrays.pop(target[1], None)
            else:
                if kind == "return":
                    self.returned = "" if statement[1] is None else self.value(statement[1])
                raise AwkEnd(kind)

    def target(self, target):
        return target and (target[0], self.text(self.value(target[1])))

    def repeat(self, statement):
        kind = statement[0]
        if kind == "forin":
            keys = list(self.arrays.get(statement[2], {}))
        elif kind == "for" and statement[1]:
            self.execute([statement[1]])
        for turn in range(ROUNDS):
            self.m.step()
            if kind == "forin":
                if turn >= len(keys):
                    return
                self.variables[statement[1]] = keys[turn]
            elif kind == "for" and statement[2] is not None and not self.truth(statement[2]):
                return
            try:
                self.execute([statement[-1] if kind != "do" else statement[2]])
            except AwkEnd as end:
                if end.kind == "break":
                    return
                if end.kind != "continue":
                    raise
            if kind == "for" and statement[3]:
                self.execute([statement[3]])
            if kind == "do" and not self.truth(statement[1]):
                return

    def run(self, data):
        ranges = set()
        try:
            try:
                for first, _, body in self.rules:
                    if first == "BEGIN":
                        self.execute(body)
                if any(first != "BEGIN" for first, _, _ in self.rules):
                    lines = data.split("\n")
                    if lines[-1] == "":
                        lines.pop()
                    for line in lines:
                        self.variables["NR"] += 1
                        self.set_line(line)
                        try:
                            for i, (first, second, body) in enumerate(self.rules):
                                if first in ("BEGIN", "END"):
                                    continue
                                if second is None:
                                    selected = first is None or self.truth(first)
                                else:
                                    selected = i in ranges or self.truth(first)
                                    if selected:
                                        (ranges.discard if self.truth(second) else ranges.add)(i)
                                if selected:
                                    self.execute(body)
                        except AwkEnd as end:
                            if end.kind != "next":
                                raise
            except AwkEnd as end:
                if end.kind != "exit":
                    raise
            for first, _, body in self.rules:
                if first == "END":
                    self.execute(body)
        except AwkEnd:
            pass
        return "".join(self.out)


# ------------------------------------------------------------------------------- tools that only read and change data

OD_NAMES = {0: "\\0", 9: "\\t", 10: "\\n", 13: "\\r"}
NOW = 1_736_942_400  # The clock of the emulated computer, 15 January 2025.
UNKNOWN = re.compile(rb"(?:\s*\xe2\x80\xb9(?:(?!\xe2\x80\xba).)*\xe2\x80\xba)+\s*")


def _flags(args, with_value=""):
    """Short options as {letter: value}, and the other arguments. Long options stay as keys with their dashes."""
    options, rest = {}, []
    args = list(args)
    while args:
        item = args.pop(0)
        if item == "--":
            rest += args
            break
        if item.startswith("--"):
            key, equals, value = item.partition("=")
            options[key] = value if equals else True
        elif len(item) > 1 and item[0] == "-":
            for i, letter in enumerate(item[1:], 1):
                if letter in with_value:
                    options[letter] = item[i + 1:] or (args.pop(0) if args else "")
                    break
                options[letter] = True
        else:
            rest.append(item)
    return options, rest


def _lines(data):
    return data.splitlines(keepends=True)


def inflate(data, kind):
    """gzip, bzip2 and xz data, with a limit on what comes out."""
    out, rest = bytearray(), data
    for _ in range(16):
        if kind == "gzip":
            if not rest.startswith((b"\x1f\x8b", b"x")):
                break
            stream = zlib.decompressobj(47)
        elif kind == "bzip2":
            if not rest.startswith(b"BZh"):
                break
            stream = bz2.BZ2Decompressor()
        else:
            if not rest.startswith((b"\xfd7zXZ", b"]\0\0")):
                break
            stream = lzma.LZMADecompressor(memlimit=256 * 1024 * 1024)
        out += stream.decompress(rest, max_length=4 * MAX_VALUE - len(out))
        rest = stream.unused_data
        if not stream.eof or not rest or len(out) >= 4 * MAX_VALUE:
            break
    if not out and not data.startswith((b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ", b"]\0\0", b"x")):
        raise Unsure
    return bytes(out)


class Tools:
    """The commands whose result Peelback can compute."""

    def inputs(self, files):
        """What a filter reads, and whether all of it was there."""
        if not files:
            stream = self.fds.get(0)
            data = stream.read() if isinstance(stream, (Stream, Duplex)) else b""
            return data, True
        parts, complete = [], True
        for name in files:
            if name == "-":
                data = self.inputs([])[0]
            else:
                data = self.read_file(name)
            if data is False:
                if self.resolve(name).startswith(("/tmp/", "/var/tmp/", "/dev/")):
                    complete = False
                    continue
                data = None  # A file that came with the script or belongs to the computer: nobody knows what it holds.
                self.m.volatile += 1
            if data is None:
                if name == "-":
                    return None, complete
                path = re.sub("[\u2039\u203a]", "", self.resolve(name))
                data = to_bytes(f"‹content of {path}›")
            parts.append(data)
        return b"".join(parts)[:4 * MAX_VALUE], complete

    def filtered(self, files, work, keeps=True):
        """Runs a filter over its input. An input that nobody knows stays what it is."""
        data, complete = self.inputs(files)
        if data is None:
            self.out("‹input›".encode())
            return None
        if data and UNKNOWN.fullmatch(data[:4000]):
            if keeps:
                self.out(data)
            return None
        self.m.step(1 + len(data) // 2048)
        try:
            result = work(data)
        except (Unsure, ValueError, OverflowError, IndexError, KeyError, TypeError, re.error, zlib.error, lzma.LZMAError, OSError,
                EOFError, tarfile.TarError, zipfile.BadZipFile, RecursionError):
            return 1
        self.out(result)
        return 0 if complete else 1

    def cmd_cat(self, fields):
        _, files = _flags(fields[1:])
        return self.filtered(files, lambda data: data)

    def cmd_tac(self, fields):
        _, files = _flags(fields[1:])
        return self.filtered(files, lambda data: b"".join(reversed(_lines(data))))

    def cmd_rev(self, fields):
        def turn(data):
            return to_bytes("\n".join(line[::-1] for line in to_text(data).split("\n")))
        return self.filtered(_flags(fields[1:])[1], turn)

    def cmd_head(self, fields):
        return self.part_of(fields, False)

    def cmd_tail(self, fields):
        return self.part_of(fields, True)

    def part_of(self, fields, tail):
        args = [("-n" + a[1:]) if re.fullmatch(r"-\d+", a) else a for a in fields[1:]]
        args = [("-n" + a) if re.fullmatch(r"\+\d+", a) and (not i or args[i - 1] not in ("-n", "-c")) else a for i, a in enumerate(args)]
        options, files = _flags(args, "nc")
        unit, text = ("c", options["c"]) if "c" in options else ("n", options.get("n", options.get("--lines", "10")))
        if "--bytes" in options:
            unit, text = "c", options["--bytes"]
        hit = re.fullmatch(r"([+-]?)(\d+)([kKmM]?)", str(text))
        if not hit:
            self.inputs(files)
            self.out("‹part›".encode())
            return None
        sign, count = hit[1], int(hit[2]) * {"": 1, "k": 1024, "m": 1 << 20}[hit[3].lower()]

        def cut(data):
            items = data if unit == "c" else _lines(data)
            if tail:
                items = items[max(count - 1, 0):] if sign == "+" else items[-count:] if count else items[:0]
            else:
                items = items[:-count or None] if sign == "-" else items[:count]
            return items if unit == "c" else b"".join(items)
        return self.filtered(files, cut)

    def cmd_tr(self, fields):
        options, sets = _flags(fields[1:])

        def members(text):
            text = re.sub(r"\[:(\w+):\]", lambda hit: f"\0{hit[1]}\0", text)
            items, at, out = [], 0, []
            while at < len(text):
                if text[at] == "\0":
                    end = text.index("\0", at + 1)
                    name = text[at + 1:end]
                    items.append(("class", "".join(c for c in map(chr, range(128))
                                                   if re.fullmatch(f"[{CLASSES.get(name, 'a')}]", c))))
                    at = end + 1
                elif text[at] == "\\" and at + 1 < len(text):
                    hit = re.compile(r"[0-7]{1,3}").match(text, at + 1)
                    items.append(("char", chr(int(hit[0], 8)) if hit else ANSI.get(text[at + 1], text[at + 1])))
                    at = hit.end() if hit else at + 2
                else:
                    items.append(("dash" if text[at] == "-" else "char", text[at]))
                    at += 1
            at = 0
            while at < len(items):
                if at + 2 < len(items) and items[at + 1][0] == "dash" and items[at][0] != "class" and items[at + 2][0] != "class":
                    out += map(chr, range(ord(items[at][1]), ord(items[at + 2][1]) + 1))
                    at += 3
                    continue
                out += items[at][1]
                at += 1
            return "".join(out[:2000])
        if not sets:
            return 1
        first = members(sets[0])
        second = members(sets[1]) if len(sets) > 1 else ""
        delete, squeeze, complement = "d" in options, "s" in options, "c" in options or "C" in options

        def change(data):
            text = data.decode("latin-1")
            chosen = set(first)
            if complement:
                chosen = {chr(i) for i in range(256)} - chosen
            if delete:
                text = text.translate({ord(c): None for c in chosen})
                squeezed = set(second)
            elif second:
                if complement:
                    table = {ord(c): second[-1] for c in chosen}
                else:
                    table = {ord(a): b for a, b in zip(first, second + second[-1] * len(first))}
                text = text.translate(table)
                squeezed = set(second)
            else:
                squeezed = chosen
            if squeeze and squeezed:
                text = re.sub("([" + re.escape("".join(squeezed)) + r"])\1+", r"\1", text)
            return text.encode("latin-1", "replace")
        return self.filtered([], change)

    def cmd_cut(self, fields):
        options, files = _flags(fields[1:], "dfcb")
        ranges = options.get("f") or options.get("c") or options.get("b") or ""
        wanted = []
        for item in str(ranges).split(","):
            low, dash, high = item.partition("-")
            if not (low or high) or low and not low.isdigit() or high and not high.isdigit():
                return 1
            wanted.append((int(low or 1), int(high) if high else (10 ** 9 if dash else int(low))))

        def chosen(number_):
            return any(low <= number_ <= high for low, high in wanted) != ("--complement" in options)

        def change(data):
            out = []
            separator = options.get("d", "\t")[:1] or "\t"
            for line in to_text(data).split("\n")[:-1 if data.endswith(b"\n") else None]:
                if "f" in options:
                    if separator not in line:
                        if "s" not in options:
                            out.append(line)
                        continue
                    parts = line.split(separator)
                    out.append(str(options.get("--output-delimiter", separator)).join(p for i, p in enumerate(parts, 1) if chosen(i)))
                else:
                    out.append("".join(c for i, c in enumerate(line, 1) if chosen(i)))
            return to_bytes("".join(line + "\n" for line in out))
        return self.filtered(files, change)

    def cmd_paste(self, fields):
        options, files = _flags(fields[1:], "d")
        delimiter = escapes(str(options.get("d", "\t"))) or "\t"

        def change(data):
            lines = to_text(data).splitlines()
            if "s" in options:
                return to_bytes(delimiter[0].join(lines) + "\n")
            return data
        return self.filtered([f for f in files if f != "-"], change)

    def cmd_fold(self, fields):
        options, files = _flags([("-w" + a[1:]) if re.fullmatch(r"-\d+", a) else a for a in fields[1:]], "w")
        width = max(1, int(options.get("w", "80")) if str(options.get("w", "80")).isdigit() else 80)

        def change(data):
            out = []
            for line in data.split(b"\n")[:-1 if data.endswith(b"\n") else None]:
                out += [line[i:i + width] for i in range(0, len(line), width)] or [b""]
            return b"".join(line + b"\n" for line in out)
        return self.filtered(files, change)

    def cmd_sort(self, fields):
        options, files = _flags(fields[1:], "ktoS")

        def key(line):
            value = line
            if "k" in options:
                start = re.match(r"\d+", str(options["k"]))
                parts = line.split(options["t"]) if "t" in options else line.split()
                value = " ".join(parts[int(start[0]) - 1:]) if start else line
            if "n" in options or "n" in str(options.get("k", "")):
                hit = re.match(r"\s*-?\d+(?:\.\d+)?", value)
                return float(hit[0]) if hit else 0.0, value
            return value.casefold() if "f" in options else value

        def change(data):
            lines = sorted(to_text(data).splitlines(), key=key, reverse="r" in options)
            if "u" in options:
                lines = list(dict.fromkeys(lines))
            return to_bytes("".join(line + "\n" for line in lines))
        return self.filtered(files, change)

    def cmd_uniq(self, fields):
        options, files = _flags(fields[1:], "fsw")

        def change(data):
            groups = []
            for line in to_text(data).splitlines():
                if groups and groups[-1][1] == line:
                    groups[-1][0] += 1
                else:
                    groups.append([1, line])
            return to_bytes("".join((f"{count:7} " if "c" in options else "") + line + "\n" for count, line in groups
                                    if ("d" not in options or count > 1) and ("u" not in options or count == 1)))
        return self.filtered(files[:1], change)

    def cmd_wc(self, fields):
        options, files = _flags(fields[1:])

        def change(data):
            counts = [(letter, value) for letter, value in (("l", data.count(b"\n")), ("w", len(data.split())), ("m", len(to_text(data))),
                                                            ("c", len(data))) if letter in options or not options and letter != "m"]
            text = " ".join(str(value) for _, value in counts)
            if self.m.mac:
                text = "".join(f"{value:8}" for _, value in counts)
            return to_bytes(text + (f" {files[0]}" if files else "") + "\n")
        return self.filtered(files, change)

    def cmd_nl(self, fields):
        _, files = _flags(fields[1:], "bswnv")
        return self.filtered(files, lambda data: b"".join(b"%6d\t%s" % (i, line) for i, line in enumerate(_lines(data), 1)))

    def cmd_seq(self, fields):
        args = list(fields[1:])
        separator, width = "\n", False
        while args and re.match(r"-[sw]", args[0]):
            flag = args.pop(0)
            if flag.startswith("-s"):
                separator = flag[2:] or (args.pop(0) if args else "\n")
            else:
                width = True
        try:
            numbers = [int(a) for a in args]
            first, step, last = {1: [1, 1] + numbers, 2: [numbers[0], 1, numbers[-1]], 3: numbers}[len(numbers)]
            if not step or (last - first) / step > ROUNDS:
                raise ValueError
        except (ValueError, KeyError, IndexError):
            self.out("‹numbers›\n".encode())
            return None
        values = [str(v) for v in range(first, last + (1 if step > 0 else -1), step)]
        if width and values:
            longest = max(map(len, values))
            values = [v.zfill(longest) for v in values]
        self.out(to_bytes(separator.join(values) + "\n" if values else ""))
        return 0

    def cmd_grep(self, fields):
        options, rest = _flags(fields[1:], "efmABC")
        patterns = [options["e"]] if "e" in options else []
        if "f" in options:
            patterns += to_text(self.read_file(options["f"]) or b"").splitlines()
        if not patterns and rest:
            patterns, rest = [rest[0]], rest[1:]
        if not patterns:
            return 2
        for name in rest:
            if SECRET.search(self.resolve(name)):
                self.read_file(name)
        data, complete = self.inputs(rest)
        if data is None or data and UNKNOWN.fullmatch(data[:4000]):
            self.out("‹matching lines›".encode())
            return None
        if any("‹" in p for p in patterns) or "r" in options or "R" in options or not rest and not data and self.fds[0].data is None:
            return None
        extended = "E" in options or "P" in options or fields[0].endswith("egrep")
        try:
            if "F" in options or fields[0].endswith("fgrep"):
                sources = [re.escape(item) for p in patterns for item in p.split("\n")]
            else:
                sources = [regex_source(item, extended) for p in patterns for item in p.split("\n")]
            source = "|".join(sources)
            if "w" in options:
                source = rf"(?<!\w)(?:{source})(?!\w)"
            if "x" in options:
                source = rf"\A(?:{source})\Z"
            compiled = re.compile(source, re.I if "i" in options else 0)
        except (Unsure, re.error):
            self.out("‹matching lines›".encode())
            return None
        self.m.step(1 + len(data) // 2048)
        found, out = 0, []
        limit = int(options["m"]) if str(options.get("m", "")).isdigit() else 10 ** 9
        for number_, line in enumerate(to_text(data).splitlines(), 1):
            hit = compiled.search(line[:20_000])
            if bool(hit) == ("v" in options):
                continue
            found += 1
            prefix = f"{number_}:" if "n" in options else ""
            if "o" in options and "v" not in options:
                out += [prefix + m[0] for m in compiled.finditer(line[:20_000]) if m[0]]
            else:
                out.append(prefix + line)
            if found >= limit:
                break
        if "c" in options:
            out = [str(found)]
        elif "l" in options:
            out = rest[:1] if found else []
        if "q" not in options:
            self.out(to_bytes("".join(line + "\n" for line in out)))
        return 0 if found else 1 if complete else 2

    def cmd_sed(self, fields):
        args, scripts, files = list(fields[1:]), [], []
        quiet = extended = in_place = False
        while args:
            item = args.pop(0)
            if item in ("-e", "--expression") and args:
                scripts.append(args.pop(0))
            elif item in ("-f", "--file") and args:
                scripts.append(to_text(self.read_file(args.pop(0)) or b""))
            elif item.startswith("-i") or item.startswith("--in-place"):
                in_place = True
            elif item.startswith("-") and len(item) > 1:
                quiet |= "n" in item
                extended |= "E" in item or "r" in item
            else:
                files.append(item)
        if not scripts and files:
            scripts = [files.pop(0)]
        script = "\n".join(scripts)

        def change(data):
            if "‹" in script:
                raise Unsure
            return to_bytes(sed_run(sed_commands(script, extended), to_text(data), quiet, self.m))
        if in_place:
            for name in files:
                data = self.read_file(name)
                try:
                    changed = change(data) if data else None
                except (Unsure, re.error):
                    changed = None
                if changed is not None and changed != data:
                    self.write_file(name, changed)
                elif not data:
                    self.m.action("write", f"{self.resolve(name)} (changes it in place: sed {shown(script, 200)})")
            return 0
        status = self.filtered(files, change)
        if status == 1:
            self.out("‹sed output›".encode())
        return status

    def cmd_awk(self, fields):
        args, separator, values, program = list(fields[1:]), None, [], None
        while args:
            item = args.pop(0)
            if item.startswith("-F"):
                separator = item[2:] or (args.pop(0) if args else " ")
            elif item.startswith("-v"):
                name, _, value = (item[2:] or (args.pop(0) if args else "")).partition("=")
                values.append((name, value))
            elif item == "-f" and args:
                program = to_text(self.read_file(args.pop(0)) or b"")
            elif program is None:
                program = item
            else:
                args.insert(0, item)
                break
        if program is None:
            return 2
        commands = []

        def change(data):
            if "‹" in program:
                raise Unsure
            machine = Awk(program, self.m, separator, values)
            result = machine.run(to_text(data))
            commands.extend(machine.commands)
            return to_bytes(result)
        files = [a for a in args if "=" not in a]
        if re.match(r"\s*BEGIN\b", program) and not files and isinstance(self.fds[0], Stream) and self.fds[0].data is None:
            self.fds[0] = Stream(b"")
        status = self.filtered(files, change)
        if status == 1:
            self.out("‹awk output›".encode())
        for command in commands[:20]:
            self.run_code(command, "command that awk runs", self.process())
        return status

    # encodings

    def cmd_base64(self, fields, coder=(base64.b64encode, base64.b64decode, rb"[^A-Za-z0-9+/=]", 4)):
        encode, decode_, other, group = coder
        options, files = _flags(fields[1:], "wo")
        files = [f for f in files]
        if "i" in options and self.m.mac and files == [] and fields[-1] != "-i":
            files = []

        def change(data):
            if "d" in options or "D" in options or "--decode" in options:
                text = re.sub(rb"\s", b"", data)
                if "i" in options or "--ignore-garbage" in options:
                    text = re.sub(other, b"", text)
                text = text.rstrip(b"=")
                text += b"=" * (-len(text) % (4 if group == 4 else 8))
                return decode_(text, validate=True) if group == 4 else decode_(text, casefold=True)
            text = encode(data)
            width = options.get("w", options.get("--wrap", "0" if self.m.mac else "76"))
            width = int(width) if str(width).isdigit() else 76
            if not width:
                return text + b"\n" * bool(text)
            return b"".join(text[i:i + width] + b"\n" for i in range(0, len(text), width))
        return self.filtered(files, change)

    def cmd_base32(self, fields):
        return self.cmd_base64(fields, (base64.b32encode, base64.b32decode, rb"[^A-Z2-7=]", 8))

    def cmd_xxd(self, fields):
        args, options, files = list(fields[1:]), {}, []
        while args:
            item = args.pop(0)
            if item in ("-r", "-p", "-ps", "-plain", "-i", "-u", "-b"):
                options[item[1:2]] = True
                if item == "-ps" or item == "-plain":
                    options["p"] = True
            elif item in ("-rp", "-pr"):
                options.update(r=True, p=True)
            elif item[:2] in ("-c", "-s", "-l", "-g"):
                value = item[2:] or (args.pop(0) if args else "0")
                try:
                    options[item[1]] = int(value, 0)
                except ValueError:
                    pass
            else:
                files.append(item)

        def change(data):
            if options.get("r"):
                if options.get("p"):
                    digits = re.sub(rb"[^0-9a-fA-F]", b"", data)
                    return bytes.fromhex(digits[:len(digits) // 2 * 2].decode())
                out = bytearray()
                for line in data.splitlines():
                    hit = re.match(rb"\s*(?:[0-9a-fA-F]+:\s*)?((?:[0-9a-fA-F]{2} ?)+)", line)
                    out += bytes.fromhex(hit[1].decode().replace(" ", "")) if hit else b""
                return bytes(out)
            data = data[options.get("s", 0):]
            data = data[:options["l"]] if "l" in options else data[:MAX_VALUE // 4]
            if options.get("p"):
                width = options.get("c", 30) or len(data) or 1
                return b"".join(data[i:i + width].hex().encode() + b"\n" for i in range(0, len(data), width))
            width = max(1, options.get("c", 16))
            out = []
            for at in range(0, len(data), width):
                chunk = data[at:at + width]
                pairs = " ".join(chunk[i:i + 2].hex() for i in range(0, len(chunk), 2))
                clear = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                out.append(f"{at + options.get('s', 0):08x}: {pairs:<{width * 5 // 2 - 1}}  {clear}\n")
            return to_bytes("".join(out))
        return self.filtered(files[:1], change)

    def cmd_od(self, fields):
        args, form, address, files = list(fields[1:]), "o2", "o", []
        while args:
            item = args.pop(0)
            if item.startswith("-A"):
                address = item[2:] or (args.pop(0) if args else "o")
            elif item.startswith("-t"):
                form = item[2:] or (args.pop(0) if args else "o2")
            elif item in ("-c", "-b", "-x", "-d", "-i"):
                form = {"-c": "c", "-b": "o1", "-x": "x2", "-d": "u2", "-i": "d4"}[item]
            elif item.startswith("-An"):
                address = "n"
            elif not item.startswith("-"):
                files.append(item)

        def change(data):
            size = int(re.sub(r"\D", "", form) or 1) if form[0] in "xoud" else 1
            out = []
            for at in range(0, len(data[:MAX_VALUE // 8]), 16):
                chunk = data[at:at + 16]
                items = []
                for i in range(0, len(chunk), size):
                    word = int.from_bytes(chunk[i:i + size], "little")
                    if form[0] == "c":
                        shown_ = chr(word) if 32 <= word < 127 else f"{word:03o}"
                        items.append(f"{OD_NAMES.get(word, shown_):>3}")
                    elif form[0] == "x":
                        items.append(f"{word:0{size * 2}x}")
                    elif form[0] == "o":
                        items.append(f"{word:0{(size * 8 + 2) // 3}o}")
                    else:
                        items.append(f"{word:>{size * 3}}")
                start = "" if address == "n" else format(at, {"x": "06x", "d": "07d"}.get(address, "07o"))
                out.append(start + " " + " ".join(items) + "\n")
            if address != "n":
                out.append(format(len(data), {"x": "06x", "d": "07d"}.get(address, "07o")) + "\n")
            return to_bytes("".join(out))
        return self.filtered(files, change)

    def cmd_hexdump(self, fields):
        args, template, canonical, files = list(fields[1:]), None, False, []
        while args:
            item = args.pop(0)
            if item in ("-e", "-n", "-s") and args:
                value = args.pop(0)
                if item == "-e":
                    template = value
            elif item == "-C":
                canonical = True
            elif not item.startswith("-"):
                files.append(item)

        def change(data):
            data = data[:MAX_VALUE // 8]
            if template:
                hit = re.search(r'"([^"]*)"', template)
                if not hit or not re.search(r"%0?\d*[xXduco]", hit[1]):
                    raise Unsure
                each = escapes(hit[1])
                return to_bytes("".join(re.sub(r"%(0?\d*)([xXduco])",
                    lambda m: f"%{m[1]}{'d' if m[2] == 'u' else m[2]}" % byte, each, count=1)
                                        for byte in data))
            out = []
            for at in range(0, len(data), 16):
                chunk = data[at:at + 16]
                if canonical:
                    pairs = " ".join(f"{b:02x}" for b in chunk[:8]) + "  " + " ".join(f"{b:02x}" for b in chunk[8:])
                    out.append(f"{at:08x}  {pairs:<48}  |{''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)}|\n")
                else:
                    words = " ".join(f"{int.from_bytes(chunk[i:i + 2], 'little'):04x}" for i in range(0, len(chunk), 2))
                    out.append(f"{at:07x} {words}\n")
            out.append(f"{len(data):08x}\n" if canonical else f"{len(data):07x}\n")
            return to_bytes("".join(out))
        return self.filtered(files, change)

    def cmd_dd(self, fields):
        options = dict(item.partition("=")[::2] for item in fields[1:])

        def amount(name, default):
            text = options.get(name)
            if text is None:
                return default
            hit = re.fullmatch(r"(\d+)([kKMGbcw]?)B?", text)
            if not hit:
                raise Unsure
            return int(hit[1]) * {"": 1, "c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "M": 1 << 20, "G": 1 << 30}[hit[2]]
        source = options.get("if")
        data, complete = self.inputs([source] if source else [])
        try:
            size = amount("bs", None)
            block_in, block_out = size or amount("ibs", 512), size or amount("obs", 512)
            skip, count, seek = amount("skip", 0), amount("count", None), amount("seek", 0)
        except Unsure:
            data = None
        if data is None:
            data, plain = "‹input›".encode(), False
        else:
            plain = not UNKNOWN.fullmatch(data[:4000])
        if plain:
            flags = options.get("iflag", "")
            start = skip * (1 if "skip_bytes" in flags else block_in)
            data = data[start:]
            if count is not None:
                data = data[:count * (1 if "count_bytes" in flags else block_in)]
            conversions = options.get("conv", "").split(",")
            if "swab" in conversions:
                data = b"".join(data[i:i + 2][::-1] for i in range(0, len(data), 2))
            if "ucase" in conversions:
                data = data.upper()
            if "lcase" in conversions:
                data = data.lower()
        target = options.get("of")
        if not target:
            self.out(data)
        elif plain and seek:
            old = self.read_file(target) or b""
            at = min(seek * block_out, MAX_VALUE)
            self.write_file(target, old[:at].ljust(at, b"\0") + data)
        else:
            self.write_file(target, data, "append" in options.get("oflag", ""))
        return 0 if complete else 1

    def decompress(self, fields, kind, endings):
        name = posixpath.basename(fields[0])
        options, files = _flags(fields[1:], "S")
        unpack = "d" in options or "--decompress" in options or name.startswith(("gun", "bun", "un", "zcat", "bzcat", "xzcat", "lzcat"))
        to_output = "c" in options or "--stdout" in options or "cat" in name or "--to-stdout" in options
        if "t" in options or "l" in options:
            return 0

        def change(data):
            if unpack:
                return inflate(data, kind)
            if len(data) > MAX_VALUE:
                raise Unsure
            return {"gzip": lambda: gzip.compress(data, 6, mtime=0), "bzip2": lambda: bz2.compress(data),
                    "xz": lambda: lzma.compress(data)}[kind]()
        if to_output or not files:
            return self.filtered(files, change)
        for item in files:
            data = self.read_file(item)
            if not data:
                continue
            target = item
            for ending in endings:
                if unpack and item.endswith(ending):
                    target = item[:-len(ending)]
            if not unpack:
                target = item + endings[0]
            try:
                self.write_file(target, change(data))
            except (Unsure, ValueError, zlib.error, lzma.LZMAError, OSError, EOFError):
                return 1
            if "k" not in options and target != item:
                self.m.files.pop(self.resolve(item), None)
        return 0

    def cmd_gzip(self, fields):
        return self.decompress(fields, "gzip", (".gz", ".z", ".tgz"))

    def cmd_bzip2(self, fields):
        return self.decompress(fields, "bzip2", (".bz2", ".bz"))

    def cmd_xz(self, fields):
        return self.decompress(fields, "xz", (".xz", ".lzma"))

    def cmd_tar(self, fields):
        args = list(fields[1:])
        mode, archive, directory, members, to_output, excluded = "", None, None, [], False, []
        if args and not args[0].startswith("-"):
            args[0] = "-" + args[0]
        while args:
            item = args.pop(0)
            if item.startswith("--"):
                key, equals, value = item.partition("=")
                if key in ("--directory", "--file"):
                    value = value if equals else (args.pop(0) if args else "")
                    directory, archive = (value, archive) if key == "--directory" else (directory, value)
                mode += {"--extract": "x", "--create": "c", "--list": "t", "--gzip": "z", "--to-stdout": "O"}.get(key, "")
                to_output |= key == "--to-stdout"
            elif item.startswith("-") and len(item) > 1:
                for i, letter in enumerate(item[1:], 1):
                    if letter in "fCTX":
                        value = item[i + 1:] if i + 1 < len(item) and not item[i + 1:].isalpha() else (args.pop(0) if args else "")
                        if letter == "f":
                            archive = value
                        elif letter == "C":
                            directory = value
                        if i + 1 < len(item) and value and value != item[i + 1:]:
                            mode += item[i + 1:]
                            to_output |= "O" in item[i + 1:]
                        break
                    mode += letter
                    to_output |= letter == "O"
            else:
                members.append(item)
        folder = self.resolve(directory or ".")
        if "c" in mode:
            return self.tar_create(archive, folder, members, mode)
        if "x" not in mode and "t" not in mode:
            return 0
        if archive in (None, "-"):
            data = self.inputs([])[0]
        else:
            data = self.read_file(archive) or None
        if data is None or UNKNOWN.fullmatch(data[:4000]):
            self.m.action("write", f"{folder} (unpacks an archive whose content is not known)")
            if data:
                url = ANSWER.search(to_text(data[:2000]))
                if url:
                    self.m.fetched.setdefault(folder + "/*", url[1])
            return None
        try:
            self.unpack_tar(data, folder, members, "t" in mode, to_output)
        except (Unsure, ValueError, tarfile.TarError, zlib.error, lzma.LZMAError, OSError, EOFError):
            return 1
        return 0

    def unpack_tar(self, data, folder, members=(), list_only=False, to_output=False):
        for kind in ("gzip", "bzip2", "xz"):
            if data.startswith({"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ"}[kind]):
                data = inflate(data, kind)
        total = 0
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for count, item in enumerate(archive):
                self.m.step(4)
                if count >= 200:
                    self.m.note("An archive holds more files than Peelback unpacks.")
                    break
                if list_only:
                    self.out(to_bytes(item.name + "\n"))
                    continue
                if members and not any(item.name == m or item.name.startswith(m + "/") for m in members):
                    continue
                path = posixpath.normpath(folder + "/" + item.name.lstrip("/"))
                if item.isdir():
                    self.m.directories.add(path)
                    continue
                if not item.isfile() or total + item.size > 4 * MAX_VALUE:
                    continue
                total += item.size
                content = archive.extractfile(item).read()
                if to_output:
                    self.out(content)
                    continue
                self.write_file(path, content, quiet=True)
                if item.mode & 0o111:
                    self.m.executable.add(path)

    def tar_create(self, archive, folder, members, mode):
        buffer = io.BytesIO()
        compression = "gz" if "z" in mode else "bz2" if "j" in mode else "xz" if "J" in mode else ""
        names = []
        with tarfile.open(fileobj=buffer, mode="w:" + compression) as out:
            for member in members:
                full = posixpath.normpath(posixpath.join(folder, member))
                names.append(full)
                if SECRET.search(full):
                    self.m.action("read", full)
                for path, content in list(self.m.files.items()):
                    if (path == full or path.startswith(full + "/")) and content is not None and buffer.tell() < MAX_VALUE:
                        info = tarfile.TarInfo(path.lstrip("/"))
                        info.size = len(content)
                        out.addfile(info, io.BytesIO(content))
        if names:
            self.m.action("copy", f"{', '.join(names)} into the archive {archive or 'sent to the next command'}")
        data = buffer.getvalue()
        if archive in (None, "-"):
            self.out(data)
        else:
            self.write_file(archive, data, quiet=True)
            self.m.made.add(self.resolve(archive))  # Peelback's own packing is not a find.
        return 0

    def cmd_unzip(self, fields):
        options, rest = _flags(fields[1:], "dPx")
        if not rest:
            return 1
        data = self.read_file(rest[0]) or self.read_file(rest[0] + ".zip")
        folder = self.resolve(str(options.get("d", ".")))
        if not data or UNKNOWN.fullmatch(data[:4000]):
            self.m.action("write", f"{folder} (unpacks an archive whose content is not known)")
            return None
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                total = 0
                for item in archive.infolist()[:200]:
                    if item.is_dir() or total + item.file_size > 4 * MAX_VALUE:
                        continue
                    total += item.file_size
                    content = archive.read(item, pwd=to_bytes(str(options["P"])) if "P" in options else None)
                    if "p" in options:
                        self.out(content)
                    else:
                        self.write_file(posixpath.normpath(folder + "/" + item.filename.lstrip("/")), content, quiet=True)
        except (ValueError, RuntimeError, NotImplementedError, zlib.error, OSError, zipfile.BadZipFile):
            return 1
        return 0

    def cmd_openssl(self, fields):
        args = fields[1:]
        if not args:
            return 1
        command = args[0]
        options, values, rest = {}, dict.fromkeys(("-in", "-out", "-K", "-iv", "-k", "-pass", "-md", "-iter", "-S", "-connect")), []
        i = 1
        while i < len(args):
            if args[i] in values and i + 1 < len(args):
                values[args[i]] = args[i + 1]
                i += 2
                continue
            if args[i].startswith("-"):
                options[args[i]] = True
            else:
                rest.append(args[i])
            i += 1
        source = [values["-in"]] if values["-in"] else []

        def deliver(result):
            if values["-out"]:
                self.write_file(values["-out"], result)
            else:
                self.out(result)
        if command == "s_client":
            if values["-connect"]:
                self.m.action("connect", f"{values['-connect']} (TLS)")
                self.m.sockets.append(values["-connect"])
                if self.fds[1].kind in ("cap", "file"):
                    self.out(to_bytes(marker(f"tcp://{values['-connect']}")))
            return 0
        if command in ("md5", "sha1", "sha256", "sha512", "dgst"):
            name = command if command != "dgst" else next((o[1:] for o in options if o[1:] in hashlib.algorithms_available), "sha256")
            data = self.inputs(source or rest)[0]
            deliver("‹checksum›\n".encode() if data is None else to_bytes(f"(stdin)= {hashlib.new(name, data).hexdigest()}\n"))
            return 0
        if command == "base64":
            command = "enc"
            options["-base64"] = True
        if command.startswith(("aes-", "-aes-")):
            options["-" + command.lstrip("-")] = True
            command = "enc"
        if command == "rand":
            self.m.volatile += 1
            self.out("‹random›\n".encode())
            return 0
        if command != "enc":
            self.program(fields)
            return 0
        data, _ = self.inputs(source)
        if data is None or data and UNKNOWN.fullmatch(data[:4000]):
            deliver(data or "‹input›".encode())
            return None
        cipher = next((o[1:] for o in options if re.fullmatch(r"-(?:aes-?(?:128|192|256)(?:-\w+)?|bf\w*|des\w*|rc4|chacha20)", o)), None)
        decrypt = "-d" in options
        text = bool({"-a", "-base64"} & set(options))
        try:
            if text and decrypt:
                data = base64.b64decode(re.sub(rb"\s", b"", data), validate=True)
            if cipher:
                result = self.cipher(cipher, decrypt, data, values, options)
            else:
                result = data
            if text and not decrypt:
                encoded = base64.b64encode(result)
                width = len(encoded) if "-A" in options else 64
                result = b"".join(encoded[i:i + width] + b"\n" for i in range(0, len(encoded), width or 1))
        except (Unsure, ValueError, IndexError):
            self.m.note("The script decrypts or decodes data in a way that Peelback could not follow (openssl).")
            deliver("‹decrypted data›".encode())
            return 1
        deliver(result)
        return 0

    def cipher(self, name, decrypt, data, values, options):
        hit = re.fullmatch(r"aes-?(128|192|256)(?:-(cbc|ecb|ctr))?", name)
        if not hit or len(data) > MAX_VALUE // 4:
            raise Unsure
        size, mode = int(hit[1]) // 8, hit[2] or "cbc"
        self.m.step(len(data) // 64)
        iv = bytes.fromhex(values["-iv"].ljust(32, "0")[:32]) if values["-iv"] else bytes(16)
        password, salt = None, b""
        if values["-K"] is None:
            password = values["-k"]
            source = values["-pass"]
            if source and source.startswith("pass:"):
                password = source[5:]
            elif source and source.startswith("file:"):
                content = self.read_file(source[5:])
                password = to_text(content).split("\n")[0] if content else None
            if password is None or "‹" in password:
                raise Unsure
            if decrypt:
                if data.startswith(b"Salted__"):
                    salt, data = data[8:16], data[16:]
            elif "-nosalt" not in options:
                salt = bytes.fromhex(values["-S"]) if values["-S"] else RANDOM_BYTES[:8]
        digests = [values["-md"].lower().replace("-", "")] if values["-md"] else ["sha256", "md5"]
        for digest in digests:
            if password is None:
                key = bytes.fromhex(values["-K"].ljust(size * 2, "0")[:size * 2])
                start = iv
            elif values["-iter"] or "-pbkdf2" in options:
                rounds = int(values["-iter"] or 10000)
                if rounds > 2_000_000:
                    raise Unsure
                material = hashlib.pbkdf2_hmac(digest, to_bytes(password), salt, rounds, size + 16)
                key, start = material[:size], iv if values["-iv"] else material[size:]
            else:
                material, last = b"", b""
                while len(material) < size + 16:
                    last = hashlib.new(digest, last + to_bytes(password) + salt).digest()
                    material += last
                key, start = material[:size], iv if values["-iv"] else material[size:size + 16]
            if not decrypt:
                plain = data if mode == "ctr" or "-nopad" in options else _pad(data)
                out = _aes(key, mode, start, plain, True)
                return b"Salted__" + salt + out if salt else out
            if mode != "ctr" and len(data) % 16:
                raise Unsure
            plain = _aes(key, mode, start, data)
            if mode == "ctr" or "-nopad" in options:
                return plain
            try:
                return _unpad(plain)
            except (ValueError, IndexError):
                if digest == digests[-1] or password is None:
                    raise
        raise Unsure

    def checksum(self, fields):
        name = posixpath.basename(fields[0])
        options, files = _flags(fields[1:], "a" if name == "shasum" else "")
        algorithm = {"md5sum": "md5", "md5": "md5", "shasum": "sha" + str(options.get("a", "1"))}.get(name, name.removesuffix("sum"))
        if algorithm not in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
            return 1
        if "c" in options or "--check" in options:
            return 0  # The downloads of the emulated computer have no content to compare.
        lines = []
        for item in files or ["-"]:
            data = self.inputs([item])[0]
            if data is False or data is None or UNKNOWN.fullmatch(data[:4000]):
                digest = "‹checksum›"
            else:
                digest = hashlib.new(algorithm, data).hexdigest()
            if name == "md5":
                lines.append(digest if item == "-" else f"MD5 ({item}) = {digest}")
            else:
                lines.append(f"{digest}  {item}")
        self.out(to_bytes("".join(line + "\n" for line in lines)))
        return 0

    # facts about the computer

    def fact(self, text):
        self.m.volatile += 1
        self.out(to_bytes(text + "\n"))
        return 0

    def cmd_date(self, fields):
        form = next((a[1:] for a in fields[1:] if a.startswith("+")), "%a %b %d %H:%M:%S UTC %Y")
        moment = time.gmtime(NOW)
        form = form.replace("%s", str(NOW)).replace("%N", "000000000")
        try:
            return self.fact(time.strftime(form[:200], moment))
        except ValueError:
            return self.fact("‹date›")

    def cmd_uname(self, fields):
        options, _ = _flags(fields[1:])
        mac = self.m.mac
        facts = {"s": "Darwin" if mac else "Linux", "n": "host", "r": "23.6.0" if mac else "6.8.0-45-generic",
                 "v": "Darwin Kernel Version 23.6.0" if mac else "#45-Ubuntu SMP PREEMPT_DYNAMIC", "m": "arm64" if mac else "x86_64",
                 "p": "arm" if mac else "x86_64", "i": "arm64" if mac else "x86_64", "o": "Darwin" if mac else "GNU/Linux"}
        chosen = list(facts) if "a" in options else [k for k in facts if k in options]
        return self.fact(" ".join(facts[k] for k in chosen or ["s"]))

    def cmd_arch(self, fields):
        return self.fact("arm64" if self.m.mac else "x86_64")

    def cmd_whoami(self, fields):
        return self.fact(self.m.user)

    def cmd_logname(self, fields):
        return self.fact(self.m.user)

    def cmd_id(self, fields):
        options, _ = _flags(fields[1:])
        uid, user = self.m.uid, self.m.user
        gid, group = (20, "staff") if self.m.mac else (uid, user)
        if "u" in options:
            return self.fact(user if "n" in options else str(uid))
        if "g" in options or "G" in options:
            return self.fact(group if "n" in options else str(gid))
        return self.fact(f"uid={uid}({user}) gid={gid}({group}) groups={gid}({group})")

    def cmd_groups(self, fields):
        return self.fact("staff admin" if self.m.mac else "root")

    def cmd_hostname(self, fields):
        options, _ = _flags(fields[1:])
        return self.fact("192.168.1.10" if "I" in options or "i" in options else "host")

    def cmd_nproc(self, fields):
        return self.fact("4")

    def cmd_getconf(self, fields):
        return self.fact({"LONG_BIT": "64", "_NPROCESSORS_ONLN": "4", "PAGE_SIZE": "4096"}.get(fields[-1], "‹value›"))

    def cmd_sw_vers(self, fields):
        values = {"-productName": "macOS", "-productVersion": "14.6.1", "-buildVersion": "23G93"}
        if fields[1:2] and fields[1] in values:
            return self.fact(values[fields[1]])
        return self.fact("ProductName:\t\tmacOS\nProductVersion:\t\t14.6.1\nBuildVersion:\t\t23G93")

    def cmd_mktemp(self, fields):
        options, rest = _flags(fields[1:], "p")
        self.m.stored += 1
        template = rest[0] if rest else "tmp.XXXXXXXXXX"
        if "/" not in template and ("t" in options or "p" in options or not rest):
            template = str(options.get("p") or "/tmp") + "/" + template
        count = sum(1 for p in self.m.files if "Qx" in p) + sum(1 for p in self.m.directories if "Qx" in p)
        path = self.resolve(re.sub(r"X{3,}", f"Qx{count:04d}", template))
        if "d" in options:
            self.m.directories.add(path)
        else:
            self.m.files.setdefault(path, b"")
        return self.fact(path)

    def cmd_basename(self, fields):
        options, rest = _flags(fields[1:], "s")
        if not rest:
            return 1
        name = rest[0].rstrip("/").rpartition("/")[2] or "/"
        suffix = str(options.get("s", rest[1] if len(rest) > 1 else ""))
        if suffix and name.endswith(suffix) and name != suffix:
            name = name[:-len(suffix)]
        self.out(to_bytes(name + "\n"))
        return 0

    def cmd_dirname(self, fields):
        _, rest = _flags(fields[1:])
        if not rest:
            return 1
        self.out(to_bytes("".join((posixpath.dirname(item.rstrip("/") or "/") or ".") + "\n" for item in rest)))
        return 0

    def cmd_realpath(self, fields):
        _, rest = _flags(fields[1:])
        if not rest:
            return 1
        return self.fact(self.resolve(rest[-1]))

    def cmd_sleep(self, fields):
        return 0

    def cmd_yes(self, fields):
        self.out(to_bytes((" ".join(fields[1:]) or "y") + "\n") * 100)
        return 0

    def cmd_expr(self, fields):
        args = fields[1:]
        if any("‹" in a for a in args):
            self.out("‹number›\n".encode())
            return None
        try:
            if args[:1] == ["length"]:
                result = str(len(args[1]))
            elif args[:1] == ["substr"]:
                start, count = int(args[2]), int(args[3])
                result = args[1][start - 1:start - 1 + count] if start > 0 and count > 0 else ""
            elif args[:1] == ["index"]:
                result = str(next((i + 1 for i, c in enumerate(args[1]) if c in args[2]), 0))
            elif len(args) == 3 and args[1] == ":" or args[:1] == ["match"]:
                text, pattern = (args[1], args[2]) if args[0] == "match" else (args[0], args[2])
                compiled = re.compile(regex_source(pattern, False))
                hit = compiled.match(text)
                result = (hit[1] or "" if hit else "") if compiled.groups else str(len(hit[0]) if hit else 0)
            elif len(args) == 3 and args[1] in ("=", "!=", "<", ">", "<=", ">="):
                a, b = (int(args[0]), int(args[2])) if all(v.lstrip("-").isdigit() for v in (args[0], args[2])) else (args[0], args[2])
                result = str(int({"=": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[args[1]]))
            else:
                if not all(re.fullmatch(r"-?\d+|[-+*/%()]", a) for a in args):
                    raise Unsure
                result = str(arithmetic(" ".join(args), lambda *_: "", lambda *_: None))
        except (Unsure, ValueError, IndexError, re.error):
            return 2
        self.out(to_bytes(result + "\n"))
        return 1 if result in ("", "0") else 0

    def cmd_bc(self, fields):
        def change(data):
            out, scale_zero = [], True
            for line in re.split(r"[\n;]", to_text(data)):
                line = line.strip()
                if not line:
                    continue
                hit = re.fullmatch(r"obase\s*=\s*\d+|ibase\s*=\s*\d+|scale\s*=\s*\d+", line)
                if hit or not scale_zero or not re.fullmatch(r"[\d\s+\-*/%^()]+", line):
                    raise Unsure
                out.append(str(arithmetic(line.replace("^", "**"), lambda *_: "", lambda *_: None)))
            return to_bytes("".join(v + "\n" for v in out))
        status = self.filtered([], change)
        if status == 1:
            self.out("‹number›\n".encode())
        return status

    def cmd_printenv(self, fields):
        names = fields[1:]
        if not names:
            self.m.volatile += 1
            self.out(to_bytes("".join(f"{n}={self.vars[n]}\n" for n in sorted(self.exported) if isinstance(self.vars.get(n), str))))
            return 0
        status = 0
        for name in names:
            value = self.get(name)
            if value is None:
                status = 1
            else:
                self.out(to_bytes(value + "\n"))
        return status


# ----------------------------------------------------------------------- commands that reach the network or change the system

CURL_VALUE = "oXdHAeuFTxmKwbcErCyYzUPQtD"
CURL_LONG = frozenset("""output request data data-binary data-raw data-ascii data-urlencode header user-agent referer user form form-string
    upload-file proxy max-time connect-timeout retry retry-delay retry-max-time config write-out cookie
    cookie-jar url resolve cacert cert key
    interface limit-rate range output-dir json unix-socket max-redirs continue-at proto proto-default proto-redir tls-max ciphers capath
    pinnedpubkey speed-limit speed-time max-filesize create-file-mode dns-servers doh-url socks4 socks5 socks5-hostname preproxy noproxy
    oauth2-bearer aws-sigv4 local-port keepalive-time expect100-timeout happy-eyeballs-timeout-ms stderr
    trace trace-ascii dump-header""".split())
PACKAGERS = {"apt", "apt-get", "aptitude", "yum", "dnf", "apk", "pacman", "zypper", "brew", "pip", "pip3", "pipx", "npm", "yarn", "pnpm",
    "gem",
             "port", "opkg", "pkg", "snap", "cargo", "go", "emerge", "xbps-install"}
LOGS = re.compile(r"^/var/log(?:/|$)|^/var/(?:run|adm)/[uwb]tmp|/\.(?:bash|zsh|sh|mysql|python)_history$"
                  r"|/\.history$|^/var/mail|/Library/Logs")


def with_scheme(url, scheme="http://"):
    return url if "://" in url or "‹" in url[:1] else scheme + url


def url_name(url):
    path = url.partition("://")[2].partition("?")[0].partition("#")[0]
    name = path.rpartition("/")[2] if "/" in path else ""
    return name or "index.html"


class System:
    """The commands that fetch, send, install, or change how the computer behaves."""

    def fetched(self, url, path):
        """A download: what lands in the file stands for the answer of the address."""
        self.m.fetches += 1
        if path in (None, "-"):
            if self.fds[1].kind != "tty":
                self.out(to_bytes(marker(url)))
            return
        if path == "/dev/null":
            return
        full = self.resolve(path)
        self.write_file(full, to_bytes(marker(url)), quiet=True)
        self.m.fetched[full] = url

    def payload(self, value, urlencode=False):
        """What -d @file or -F name=@file sends along."""
        prefix, at, name = value.partition("@")
        if at and (not prefix or prefix.endswith(("=", "=<")) or urlencode):
            if name == "-":
                data = self.inputs([])[0]
                return "what the command before it prints" if not data else shown(to_text(data), 200)
            self.read_file(name.partition(";")[0])
            return f"the file {self.resolve(name.partition(';')[0])}"
        return shown(value, 300)

    def cmd_curl(self, fields):
        args = list(fields[1:])
        urls, outputs, data, headers = [], [], [], []
        remote_name = head = False
        folder = None
        while args:
            item = args.pop(0)
            if item.startswith("--"):
                name, equals, value = item[2:].partition("=")
                if name in CURL_LONG and not equals:
                    value = args.pop(0) if args else ""
                if name == "url":
                    urls.append(value)
                elif name == "output":
                    outputs.append(value)
                elif name.startswith(("data", "form", "upload-file", "json")):
                    data.append(f"the file {self.resolve(value)}" if name == "upload-file" else self.payload(value, "urlencode" in name))
                    if name == "upload-file":
                        self.read_file(value)
                elif name == "remote-name" or name == "remote-name-all":
                    remote_name = True
                elif name == "head":
                    head = True
                elif name == "output-dir":
                    folder = value
                elif name == "header":
                    headers.append(value)
                continue
            if item.startswith("-") and len(item) > 1:
                for i, letter in enumerate(item[1:], 1):
                    if letter in CURL_VALUE:
                        value = item[i + 1:] or (args.pop(0) if args else "")
                        if letter == "o":
                            outputs.append(value)
                        elif letter in "dF":
                            data.append(self.payload(value))
                        elif letter == "T":
                            self.read_file(value)
                            data.append(f"the file {self.resolve(value)}")
                        elif letter == "H":
                            headers.append(value)
                        break
                    remote_name |= letter == "O"
                    head |= letter == "I"
                continue
            urls.append(item)
        status = 0
        for i, url in enumerate(urls[:50]):
            if not url:
                continue
            url = with_scheme(url)
            target = outputs[i] if i < len(outputs) else url_name(url) if remote_name else None
            if target and folder:
                target = posixpath.join(folder, target)
            saved = target if target not in (None, "-", "/dev/null") else None
            if saved is None and target in (None, "-") and self.fds[1].kind == "file" and not head:
                saved = self.fds[1].path
            if data:
                self.m.action("send", f"{url} (sends {', '.join(dict.fromkeys(data))})")
                self.m.fetches += 1
                if saved:
                    self.fetched(url, saved)
                elif self.fds[1].kind == "cap":
                    self.out(to_bytes(marker(url)))
            elif saved:
                self.m.action("download", f"{url} to {self.resolve(saved)}")
                self.fetched(url, saved)
                if self.fds[1].kind == "file" and target is None:
                    self.m.fetched[self.fds[1].path] = url
            else:
                self.m.action("request", url)
                self.fetched(url, "/dev/null" if target == "/dev/null" or head else None)
        if not urls:
            status = 2
        return status

    def cmd_wget(self, fields):
        args = list(fields[1:])
        urls, output, folder, data = [], None, None, []
        spider = False
        while args:
            item = args.pop(0)
            if item.startswith("--"):
                name, equals, value = item[2:].partition("=")
                if name in ("output-document", "directory-prefix", "post-data", "post-file", "input-file") or name in (
                        "user-agent", "header", "timeout", "tries", "user", "password"):
                    value = value if equals else (args.pop(0) if args else "")
                if name == "output-document":
                    output = value
                elif name == "directory-prefix":
                    folder = value
                elif name == "post-data":
                    data.append(shown(value, 300))
                elif name == "post-file":
                    self.read_file(value)
                    data.append(f"the file {self.resolve(value)}")
                elif name == "input-file":
                    urls += to_text(self.read_file(value) or b"").split()
                spider |= name == "spider"
                continue
            if item.startswith("-") and len(item) > 1:
                for i, letter in enumerate(item[1:], 1):
                    if letter in "OPoiUTt":
                        value = item[i + 1:] or (args.pop(0) if args else "")
                        if letter == "O":
                            output = value
                        elif letter == "P":
                            folder = value
                        elif letter == "i":
                            urls += to_text(self.read_file(value) or b"").split()
                        break
                continue
            urls.append(item)
        for url in urls[:50]:
            url = with_scheme(url)
            target = output if output is not None else url_name(url)
            if folder and output is None:
                target = posixpath.join(folder, target)
            if data:
                self.m.action("send", f"{url} (sends {', '.join(data)})")
                self.fetched(url, target if target != "-" else None)
            elif spider:
                self.m.action("request", url)
            elif target in ("-", "/dev/null"):
                self.m.action("request", url)
                self.fetched(url, None if target == "-" else target)
            else:
                self.m.action("download", f"{url} to {self.resolve(target)}")
                self.fetched(url, target)
        return 0 if urls else 1

    def cmd_fetch(self, fields):
        """fetch, lwp-download, GET: one address, and maybe a file."""
        options, rest = _flags(fields[1:], "o")
        if not rest:
            return 1
        url = with_scheme(rest[0])
        target = str(options.get("o") or (rest[1] if len(rest) > 1 else url_name(url)))
        self.m.action("download", f"{url} to {self.resolve(target)}" if target != "-" else url)
        self.fetched(url, target)
        return 0

    def cmd_tftp(self, fields):
        options, rest = _flags(fields[1:], "lrbc")
        host, port = rest[0] if rest else None, rest[1] if len(rest) > 1 else ""
        remote, local, put = options.get("r"), options.get("l"), "p" in options
        if "-c" in fields:
            at = fields.index("-c")
            words = fields[at + 1:] or [""]
            rest = _flags(fields[1:at], "lrbc")[1]
            host, port = rest[0] if rest else None, rest[1] if len(rest) > 1 else ""
            put = words[0] == "put"
            remote = words[1] if len(words) > 1 else None
            local = words[2] if len(words) > 2 else None
        if host is None:
            data = to_text(self.inputs([])[0] or b"")
            self.m.action("run", command_line(fields) + (f" ({shown(data, 100).strip()})" if data else ""))
            return 0
        remote, local = remote or local, local or remote
        if not remote:
            self.m.action("connect", f"{host}:{port or 69} (TFTP)")
            return 0
        url = f"tftp://{host}{':' + port if port else ''}/{str(remote).lstrip('/')}"
        if put:
            self.read_file(str(local))
            self.m.action("send", f"{url} (sends the file {self.resolve(str(local))})")
        else:
            self.m.action("download", f"{url} to {self.resolve(str(local))}")
            self.fetched(url, str(local))
        return 0

    def cmd_ftpget(self, fields):
        options, rest = _flags(fields[1:], "upP")
        if len(rest) < 2:
            return 1
        host, local = rest[0], rest[1]
        put = fields[0].endswith("ftpput")
        remote = rest[2] if len(rest) > 2 else local
        if put:
            url, local = f"ftp://{host}/{local.lstrip('/')}", remote
            self.read_file(local)
            self.m.action("send", f"{url} (sends the file {self.resolve(local)})")
        else:
            url = f"ftp://{host}/{remote.lstrip('/')}"
            self.m.action("download", f"{url} to {self.resolve(local)}")
            self.fetched(url, local)
        return 0

    def cmd_ftp(self, fields):
        _, rest = _flags(fields[1:], "P")
        host = rest[0] if rest else None
        script = to_text(self.inputs([])[0] or b"")
        for line in script.splitlines()[:40]:
            words = line.split()
            if words[:1] == ["open"] and len(words) > 1:
                host = words[1]
            elif words[:1] in (["get"], ["mget"]) and len(words) > 1:
                for name in words[1:2] if words[0] == "get" else words[1:]:
                    url = f"ftp://{host}/{name.lstrip('/')}"
                    local = words[2] if words[0] == "get" and len(words) > 2 else posixpath.basename(name)
                    self.m.action("download", f"{url} to {self.resolve(local)}")
                    self.fetched(url, local)
            elif words[:1] in (["put"], ["mput"]) and len(words) > 1:
                self.read_file(words[1])
                self.m.action("send", f"ftp://{host} (sends the file {self.resolve(words[1])})")
        if host:
            self.m.action("connect", f"{host}:21 (FTP)")
        return 0

    def cmd_nc(self, fields):
        args, rest, listen, program, port = list(fields[1:]), [], False, None, None
        while args:
            item = args.pop(0)
            if item.startswith("-") and len(item) > 1:
                for i, letter in enumerate(item[1:], 1):
                    if letter in "ecpwiqsIOXx":
                        value = item[i + 1:] or (args.pop(0) if args else "")
                        if letter in "ec":
                            program = value
                        elif letter == "p":
                            port = value
                        break
                    listen |= letter == "l"
                continue
            rest.append(item)
        if listen:
            port = port or (rest[-1] if rest else "?")
            gives = f", and gives whoever connects a shell ({program}) over a network socket" if program else ""
            self.m.action("listen", f"port {port}{gives}")
            if program:
                self.m.action("run", command_line(fields) + " (gives whoever connects a shell over a network socket)")
            return 0
        if len(rest) < 2:
            return 1
        address = f"{rest[0]}:{rest[1]}"
        self.m.action("connect", address)
        self.m.sockets.append(address)
        if program:
            self.m.action("run", command_line(fields) + f" (gives {address} a shell over a network socket)")
            return 0
        stream = self.fds.get(0)
        data = stream.read() if isinstance(stream, Stream) else None
        if data and not UNKNOWN.fullmatch(data[:4000]):
            self.m.action("send", f"{address}: {shown(to_text(data[:600])).strip()}")
        if self.fds[1].kind != "tty":
            self.out(to_bytes(marker(f"tcp://{address}") + "\n"))
        return 0

    def cmd_telnet(self, fields):
        _, rest = _flags(fields[1:], "lpe")
        if not rest:
            return 1
        return self.cmd_nc(["nc", rest[0], rest[1] if len(rest) > 1 else "23"])

    def cmd_socat(self, fields):
        text = " ".join(fields[1:])
        for kind, host, port in re.findall(r"(tcp|udp|ssl|openssl)[46]?(?:-connect)?:([^:,\s]+):(\d+)", text, re.I):
            self.m.action("connect", f"{host}:{port}")
            self.m.sockets.append(f"{host}:{port}")
        for port in re.findall(r"(?:tcp|udp|ssl|openssl)[46]?-l(?:isten)?:(\d+)", text, re.I):
            self.m.action("listen", f"port {port}")
        shell = re.search(r"(?:exec|system):['\"]?([^,'\"]*(?:sh|cmd)[^,'\"]*)", text, re.I)
        self.m.action("run", command_line(fields) + (" (gives a shell over a network socket)" if shell else ""))
        return 0

    def cmd_ssh(self, fields):
        args, host, command, port = list(fields[1:]), None, [], None
        while args:
            item = args.pop(0)
            if host is None and item.startswith("-") and len(item) > 1:
                for i, letter in enumerate(item[1:], 1):
                    if letter in "bcDEeFIiJLlmOopRSWw":
                        value = item[i + 1:] or (args.pop(0) if args else "")
                        if letter == "p":
                            port = value
                        elif letter == "i":
                            self.read_file(value)
                        elif letter in "LRD":
                            self.m.action("connect", f"a tunnel through SSH (-{letter} {value})")
                        break
                continue
            if host is None:
                host = item
            else:
                command.append(item)
        if host is None:
            return 255
        self.m.action("connect", f"ssh {host}" + (f" port {port}" if port else ""))
        code = " ".join(command)
        stream = self.fds.get(0)
        if not code and isinstance(stream, Stream) and stream.data:
            code = to_text(stream.read())
        if code.strip():
            self.m.action("send", f"{host}: the commands {shown(code, 300).strip()}")
            self.m.layer("remote.sh", to_bytes(code + "\n"), f"commands that the script runs on {shown(host, 80)}")
        if self.fds[1].kind == "cap":
            self.out(to_bytes(f"‹output of ssh {shown(host, 60)}›"))
        return 0

    def cmd_scp(self, fields):
        args, rest = list(fields[1:]), []
        while args:
            item = args.pop(0)
            if item.startswith("-"):
                if item[1:] in ("i", "P", "o", "F", "c", "l", "S", "J", "e") and args:
                    args.pop(0)
                continue
            rest.append(item)
        if len(rest) < 2:
            return 1
        *sources, target = rest
        remote = re.compile(r"^(?:[\w.-]+@)?[\w.-]{2,}::?|^(?:scp|rsync|sftp)://")
        for source in sources[:20]:
            if remote.match(source) and not remote.match(target):
                local = target if target not in (".", "./") else posixpath.basename(source.rpartition(":")[2])
                self.m.action("download", f"{source} to {self.resolve(local)}")
                self.fetched(source, local)
            elif remote.match(target):
                self.read_file(source)
                self.m.action("send", f"{target} (sends the file {self.resolve(source)})")
            else:
                self.copy_path(source, target)
        return 0

    def cmd_git(self, fields):
        args = list(fields[1:])
        while args and args[0].startswith("-"):
            args = args[2 if args[0] in ("-C", "-c") else 1:]
        if args[:1] != ["clone"]:
            self.program(fields)
            return 0
        rest, skip = [], False
        for item in args[1:]:
            if skip:
                skip = False
            elif item in ("-b", "--branch", "--depth", "-o", "--origin", "-c", "--config", "--jobs"):
                skip = True
            elif not item.startswith("-"):
                rest.append(item)
        if not rest:
            return 1
        folder = self.resolve(rest[1] if len(rest) > 1 else posixpath.basename(rest[0].rstrip("/")).removesuffix(".git"))
        self.m.action("download", f"{rest[0]} to {folder}")
        self.m.directories.add(folder)
        self.m.fetches += 1
        return 0

    def packages(self, fields):
        name = posixpath.basename(fields[0])
        words = [f for f in fields[1:] if not f.startswith("-")]
        verb = next((w for w in words if w in ("install", "add", "-S", "i", "reinstall")), None)
        if name == "pacman":
            verb = next((f for f in fields[1:] if f.startswith("-S")), None)
        removing = next((w for w in words if w in ("remove", "purge", "uninstall", "del", "erase")), None)
        if verb and (names := [w for w in words[words.index(verb) + 1 if verb in words else 0:]]):
            self.m.action("install", f"{' '.join(names)} ({name})")
            return 0
        if removing:
            self.m.action("delete", f"installed packages: {' '.join(words[words.index(removing) + 1:])} ({name})")
            return 0
        self.program(fields)
        return 0

    # other languages and shells

    def cmd_sh(self, fields):
        args, code, from_stdin, interactive = list(fields[1:]), None, False, False
        while args and args[0].startswith(("-", "+")) and len(args[0]) > 1:
            item = args.pop(0)
            if item == "--":
                break
            if item.startswith("--"):
                continue
            interactive |= "i" in item
            from_stdin |= "s" in item
            if "c" in item:
                code = args.pop(0) if args else ""
                break
            if "o" in item and args:
                args.pop(0)
        posix = posixpath.basename(fields[0]) in ("sh", "dash", "ash", "ksh", "busybox")
        if code is not None:
            child = self.process(args[1:], args[0] if args else "sh", posix)
            return self.run_code(code, "code that the script hands to a shell", child)
        if args and not from_stdin:
            path = self.resolve(args[0])
            data = self.read_file(args[0])
            if url := self.m.fetched.get(path):
                self.m.action("run", command_line(fields))
                self.m.action("unknown-code", f"{url} (answer from the web)")
                return None
            if data is False or data is None:
                self.m.action("run", command_line(fields))
                return 0 if data is None else 127
            if path == self.m.script:
                return 0
            if path in self.m.written:
                self.m.action("run", command_line(fields))
            what = "code that is piped into a shell" if path.startswith("/dev/fd/") else "script that a shell runs"
            return self.run_code(to_text(data), what, self.process(args[1:], args[0], posix))
        self.m.shells += 1
        stream = self.fds.get(0)
        data = stream.read() if isinstance(stream, (Stream, Duplex)) else b""
        if data:
            return self.run_code(to_text(data), "code that is piped into a shell", self.process(args, "sh", posix))
        if (interactive or data is None) and not self.m.sockets and self.fds[1].kind != "net":
            self.m.action("run", command_line(fields))
        return 0

    def cmd_busybox(self, fields):
        if len(fields) < 2:
            return 0
        self.command(fields[1:], [], self.node)
        return self.status

    def cmd_python(self, fields):
        return self.language(fields, "code.py", "python", ("-c",), ("-m",))

    def cmd_perl(self, fields):
        return self.language(fields, "code.pl", None, ("-e", "-E"), ())

    def cmd_ruby(self, fields):
        return self.language(fields, "code.rb", None, ("-e",), ())

    def cmd_node(self, fields):
        return self.language(fields, "code.js", "javascript", ("-e", "-p", "--eval", "--print"), ())

    def cmd_php(self, fields):
        return self.language(fields, "code.php", None, ("-r",), ())

    def language(self, fields, name, form, inline, module):
        args, code = list(fields[1:]), []
        script = None
        while args:
            item = args.pop(0)
            hit = next((flag for flag in inline if item == flag or len(flag) == 2 and item.startswith("-") and not item.startswith("--")
                        and flag[1] in item[1:]), None)
            if hit:
                attached = item[item.index(hit[-1]) + 1:] if len(hit) == 2 else ""
                code.append(attached or (args.pop(0) if args else ""))
                if name != "code.pl":
                    break
                continue
            if item in module:
                self.m.action("run", command_line(fields))
                return 0
            if item != "-" and not item.startswith("-"):
                script = item
                break
            if item == "-":
                break
        what = "code that the script runs"
        if code:
            text = "\n".join(code)
            self.m.action("run", command_line([fields[0], inline[0]]) + f" {shown(quoted(text), 300)}")
        elif script:
            path = self.resolve(script)
            self.m.action("run", command_line(fields))
            if url := self.m.fetched.get(path):
                self.m.action("unknown-code", f"{url} (answer from the web)")
                return None
            data = self.read_file(script)
            if not data or path == self.m.script or path in self.m.written:
                return 0
            text = to_text(data)
        else:
            data = self.inputs([])[0]
            if not data:
                self.m.action("run", command_line(fields))
                return 0
            text = to_text(data)
        for url in dict.fromkeys(ANSWER.findall(text)):
            self.m.action("unknown-code", f"{url} (answer from the web)")
        text = ANSWER.sub("", text)
        if text.strip():
            self.m.layer(name, to_bytes(text), what, form)
            address = re.search(r"[\x22\x27](\d{1,3}(?:\.\d{1,3}){3}|(?:[\w-]+\.)+[a-z]{2,})[\x22\x27]\s*,\s*(\d{2,5})\b", text) or \
                re.search(r"\b(?:PeerAddr|fsockopen|TCPSocket\.(?:open|new))\W+"
                          r"(\d{1,3}(?:\.\d{1,3}){3}|[\w.-]+\.[a-z]{2,})\W+(\d{2,5})", text) or \
                re.search(r"\$i\s*=\s*\x22(\d{1,3}(?:\.\d{1,3}){3}|[\w.-]+)\x22;\s*\$p\s*=\s*(\d+)", text)
            if address and re.search(r"socket|connect|PeerAddr|fsockopen", text, re.I):
                self.m.action("connect", f"{address[1]}:{address[2]}")
        if self.fds[1].kind == "cap":
            self.m.volatile += 1
            self.out(to_bytes(f"‹output of {name}›"))
        return 0

    # running other commands

    def wrapped(self, fields, with_value="", skip=0):
        """sudo, nohup, timeout and the like: the command after their own options."""
        args = list(fields[1:])
        while args and (args[0].startswith("-") and len(args[0]) > 1 or re.match(r"\w+=", args[0])):
            item = args.pop(0)
            if item == "--":
                break
            if "=" in item and not item.startswith("-"):
                name, _, value = item.partition("=")
                self.put(name, None, value)
                self.exported.add(name)
            elif len(item) == 2 and item[1] in with_value and args:
                args.pop(0)
        args = args[skip:]
        if args:
            self.command(args, [], self.node)
            return self.status
        return 0

    def cmd_sudo(self, fields):
        if any(f in ("-s", "-i", "--shell", "--login") for f in fields[1:]) and all(f.startswith("-") for f in fields[1:]):
            return self.cmd_sh(["sh"])
        if "-v" in fields[1:2] or "-k" in fields[1:2] and len(fields) == 2:
            return 0
        return self.wrapped(fields, "ugpCrtUDh")

    def cmd_nohup(self, fields):
        return self.wrapped(fields, "n" if posixpath.basename(fields[0]) in ("nice", "ionice") else "")

    def cmd_stdbuf(self, fields):
        return self.wrapped(fields, "ioe")

    def cmd_timeout(self, fields):
        return self.wrapped(fields, "ks", 1)

    def cmd_env(self, fields):
        if len(fields) == 1:
            return self.cmd_printenv(["printenv"])
        return self.wrapped(fields, "uCS")

    def cmd_su(self, fields):
        args = list(fields[1:])
        if "-c" in args[:-1]:
            return self.run_code(args[args.index("-c") + 1], "command that another user runs", self.process())
        self.m.action("run", command_line(fields))
        return 0

    def cmd_xargs(self, fields):
        args, replace, at_once = list(fields[1:]), None, None
        while args and args[0].startswith("-"):
            item = args.pop(0)
            if item.startswith("-I"):
                replace = item[2:] or (args.pop(0) if args else "{}")
            elif item.startswith(("-n", "-L")):
                value = item[2:] or (args.pop(0) if args else "1")
                at_once = int(value) if value.isdigit() else 1
            elif item in ("-P", "-s", "-d", "-a", "-E") and args:
                args.pop(0)
        args = args or ["echo"]
        data = self.inputs([])[0]
        if data is None:
            data = "‹input›".encode()
        items = to_text(data).splitlines() if replace else to_text(data).split()
        if replace:
            batches = [[a.replace(replace, item.strip()) for a in args] for item in items[:100]]
        else:
            size = at_once or max(len(items), 1)
            batches = [args + items[i:i + size] for i in range(0, len(items), size)][:100]
        previous, self.fds[0] = self.fds[0], Stream(b"")
        try:
            for batch in batches:
                self.command(batch, [], self.node)
        finally:
            self.fds[0] = previous
        return 0

    def cmd_find(self, fields):
        args, places = list(fields[1:]), []
        while args and not args[0].startswith(("-", "(", "!")):
            places.append(args.pop(0))
        places = places or ["."]
        names = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-name", "-iname", "-path", "-wholename")]
        roots = [self.resolve(p) for p in places]
        found = sorted(p for p in self.m.files if any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)
                       and (not names or any(glob_match(n, posixpath.basename(p) if "/" not in n else p, True) for n in names)))[:50]
        if any(SECRET.search("/" + n.strip("*")) for n in names):
            self.m.action("read", f"searches {' '.join(roots)} for {', '.join(names)}")
        what = f"the files {', '.join(names)} under {' '.join(roots)}" if names else f"the files under {' '.join(roots)}"
        ran = False
        while args:
            item = args.pop(0)
            if item == "-delete":
                self.m.action("delete", what)
                ran = True
            elif item in ("-exec", "-execdir", "-ok"):
                command = []
                while args and args[0] not in (";", "+"):
                    command.append(args.pop(0))
                if command:
                    targets = found or [f"‹{what}›"]
                    for target in targets[:20]:
                        self.command([target if a == "{}" else a.replace("{}", target) for a in command], [], self.node)
                    ran = True
        if not ran:
            self.m.volatile += 1
            unseen = f"‹{what}›\n" if self.fds[1].kind == "cap" and roots != [self.cwd] else ""
            self.out(to_bytes("".join(p + "\n" for p in found) or unseen))
        return 0

    # files

    def cmd_mkdir(self, fields):
        for name in _flags(fields[1:], "m")[1]:
            path = self.resolve(name)
            while path not in self.m.directories and len(path) > 1:
                self.m.directories.add(path)
                path = posixpath.dirname(path)
        return 0

    def cmd_rm(self, fields):
        options, names = _flags(fields[1:], "n" if fields[0].endswith("shred") else "")
        for name in names[:100]:
            path = self.resolve(name)
            if path == self.m.script:
                self.m.action("delete", posixpath.basename(path))
                self.m.note("The script deletes its own file.")
                continue
            self.m.action("delete", path + (" and everything in it" if ("r" in options or "R" in options) else ""))
            for held in [p for p in self.m.files if p == path or p.startswith(path + "/") or "*" in path and glob_match(path, p)]:
                if held != self.m.script and not self.m.doubt:  # What only may be removed is still there for what follows.
                    del self.m.files[held]
                    self.m.fetched.pop(held, None)
            self.m.directories.discard(path)
        return 0

    def cmd_truncate(self, fields):
        for name in _flags(fields[1:], "sr")[1]:
            self.m.action("delete", f"the content of {self.resolve(name)}")
            self.m.files[self.resolve(name)] = b""
        return 0

    def cmd_touch(self, fields):
        options, names = _flags(fields[1:], "tdr")
        for name in names[:50]:
            self.m.files.setdefault(self.resolve(name), b"")
        if "r" in options:
            first = self.resolve(names[0]) if names else "?"
            self.m.action("write", f"{first} (gives it the date of {options['r']}, which hides that it is new)")
        return 0

    def copy_path(self, source, target, move=False, link=False):
        origin, destination = self.resolve(source), self.resolve(target)
        if destination in self.m.directories:
            destination = posixpath.join(destination, posixpath.basename(origin))
        if link and origin == "/dev/null":
            if LOGS.search(destination):
                self.m.action("delete", f"the record in {destination} (points it at /dev/null)")
            return
        data = self.read_file(origin)
        if data is False and posixpath.dirname(origin) not in ("/bin", "/usr/bin", "/sbin", "/usr/sbin") and origin != self.m.script:
            if not any(p.startswith(origin + "/") for p in self.m.files) and origin not in self.m.directories:
                self.m.action("copy", f"{origin} to {destination}")
                return
        self.m.action("copy", f"{origin} to {destination}")
        url = self.m.fetched.get(origin)
        if data is not False and data is not None:
            self.write_file(destination, data, quiet=not PERSISTS.search(destination))
        else:
            self.m.files[destination] = None
        if url:
            self.m.fetched[destination] = url
        if origin in self.m.executable or posixpath.basename(origin) in PRESENT:
            self.m.executable.add(destination)
        if move and origin != self.m.script:
            self.m.files.pop(origin, None)

    def cmd_cp(self, fields):
        name = posixpath.basename(fields[0])
        options, rest = _flags(fields[1:], "tmog" if name == "install" else "t")
        if name == "install" and "d" in options:
            return self.cmd_mkdir(["mkdir", *rest])
        if "t" in options:
            rest.append(str(options["t"]))
        if len(rest) < 2:
            return 1
        for source in rest[:-1][:50]:
            self.copy_path(source, rest[-1], name == "mv", name == "ln")
        if name == "install":
            self.m.executable.add(self.resolve(rest[-1]))
        return 0

    def cmd_chmod(self, fields):
        args = [f for f in fields[1:] if not re.fullmatch(r"-[RfvchHLP]+|--\w+", f)]
        if len(args) < 2:
            return 1
        mode = args[0]
        for name in args[1:50]:
            path = self.resolve(name)
            digits = mode.isdigit()
            if re.search(r"[+=][rwst]*x", mode) or digits and int(mode[-3:] or "0", 8 if set(mode) <= set("01234567") else 10) & 0o111:
                self.m.executable.add(path)
            if "s" in mode and not digits or digits and len(mode) == 4 and mode[0] in "4567":
                self.m.action("protect", f"{path} (chmod {mode}: whoever starts it gets the rights of its owner)")
        return 0

    def cmd_stat(self, fields):
        _, rest = _flags(fields[1:], "cf")
        if not rest:
            return 1
        path = self.resolve(rest[-1])
        if path not in self.m.files and path not in self.m.directories:
            return 1
        data = self.m.files.get(path)
        form = next((fields[i + 1] for i, f in enumerate(fields[:-1]) if f in ("-c", "-f", "--format")), "")
        size = str(len(data)) if data is not None and not UNKNOWN.fullmatch(data[:4000]) else "‹size›"
        self.m.volatile += 1
        self.out(to_bytes((size if "%s" in form or "%z" in form else "‹stat›") + "\n"))
        return 0

    def cmd_ls(self, fields):
        options, rest = _flags(fields[1:])
        status = 0
        self.m.volatile += 1
        for name in rest or ["."]:
            path = self.resolve(name)
            if path in self.m.files:
                data = self.m.files[path]
                size = len(data) if data is not None and not UNKNOWN.fullmatch(data[:4000]) else "‹size›"
                self.out(to_bytes(f"-rwxr-xr-x 1 root root {size} Jan  1 00:00 {name}\n" if "l" in options else name + "\n"))
            elif path in self.m.directories:
                entries = {p[len(path.rstrip("/")) + 1:].partition("/")[0] for p in [*self.m.files, *self.m.directories]
                           if p.startswith(path.rstrip("/") + "/")}
                self.out(to_bytes("".join(e + "\n" for e in sorted(entries) if e and not e.startswith("."))))
            else:
                status = 2
        return status

    def cmd_tee(self, fields):
        options, names = _flags(fields[1:])
        data = self.inputs([])[0]
        if data is None:
            data = "‹input›".encode()
        for name in names[:20]:
            self.write_file(name, data, "a" in options)
            if url := ANSWER.search(to_text(data[:2000])):
                self.m.fetched[self.resolve(name)] = url[1]
        self.out(data)
        return 0

    # how the computer behaves

    def cmd_crontab(self, fields):
        options, rest = _flags(fields[1:], "u")
        table = f"/var/spool/cron/crontabs/{options.get('u') or self.m.user}"
        if "l" in options:
            data = self.m.files.get(table)
            if data:
                self.out(data)
                return 0
            return 1
        if "r" in options:
            self.m.action("delete", "the list of scheduled tasks (crontab -r)")
            self.m.files.pop(table, None)
            return 0
        if "e" in options:
            return 0
        data, _ = self.inputs(rest[:1])
        if data is None:
            self.m.action("persist", "crontab: installs a task list whose content is not known")
            return None
        if url := ANSWER.search(to_text(data[:4000])):
            self.m.action("persist", f"crontab: a task list that comes from {url[1]}")
        self.m.files.pop(table, None)
        self.write_file(table, ANSWER.sub("", to_text(data)).encode("utf-8", "surrogateescape"))
        return 0

    def cmd_systemctl(self, fields):
        words = [f for f in fields[1:] if not f.startswith("-")]
        if fields[0].rpartition("/")[2] == "service" and len(words) >= 2:
            words = [words[1], words[0]]
        if not words:
            return 0
        verb, units = words[0], " ".join(words[1:])
        if verb in ("enable", "reenable"):
            self.m.action("persist", f"starts the service {units} with the computer ({command_line(fields)})")
        elif verb in ("stop", "disable", "mask", "kill"):
            self.m.action("end-process", f"the service {units} ({command_line(fields)})")
        elif verb in ("is-active", "is-enabled", "status", "list-units", "list-unit-files",
            "show", "cat", "daemon-reload", "is-system-running"):
            return None if verb.startswith("is-") else 0
        else:
            self.m.action("run", command_line(fields))
        return 0

    def cmd_update_rc(self, fields):
        words = fields[1:]
        if "remove" not in words and "off" not in words and "--del" not in words:
            self.m.action("persist", f"starts a service with the computer ({command_line(fields)})")
        else:
            self.m.action("run", command_line(fields))
        return 0

    def cmd_launchctl(self, fields):
        verb = fields[1] if len(fields) > 1 else ""
        if verb in ("load", "bootstrap", "submit", "enable", "kickstart", "start"):
            self.m.action("persist", f"macOS keeps the program running or starts it at login ({command_line(fields)})")
        elif verb in ("unload", "bootout", "remove", "stop", "disable", "kill"):
            self.m.action("end-process", command_line(fields))
        elif verb not in ("list", "print"):
            self.m.action("run", command_line(fields))
        return 0

    def cmd_defaults(self, fields):
        if fields[1:2] == ["write"]:
            if re.search(r"loginwindow|LaunchAgent|LoginItem|LoginHook", " ".join(fields), re.I):
                self.m.action("persist", command_line(fields))
            else:
                self.m.action("run", command_line(fields))
        return 0

    def cmd_useradd(self, fields):
        name = posixpath.basename(fields[0])
        options, rest = _flags(fields[1:], "pudsgGcebkm" if name == "useradd" else "")
        user = rest[-1] if rest else "?"
        self.m.action("account", command_line(fields))
        if name in ("useradd", "adduser"):
            self.m.note(f"The script creates the user account {shown(user, 60)}.")
            if "o" in options or str(options.get("u")) == "0":
                self.m.note(f"The account {shown(user, 60)} gets the rights of root.")
        return 0

    def cmd_chpasswd(self, fields):
        data = self.inputs([])[0]
        text = shown(to_text(data or b""), 200).strip()
        self.m.action("account", f"sets a password ({fields[0].rpartition('/')[2]}{': ' + text if text else ''})")
        return 0

    def cmd_dscl(self, fields):
        if any(f in fields for f in ("-create", "-passwd", "-append", "create", "passwd", "append")):
            self.m.action("account", command_line(fields))
        elif "-authonly" in fields:
            self.m.action("secrets", command_line(fields) + " (tries whether a password is right)")
        else:
            self.program(fields)
        return 0

    def cmd_chattr(self, fields):
        args = [f for f in fields[1:] if f not in ("-R", "-V", "-f")]
        if any(a.startswith("+") and "i" in a for a in args):
            self.m.action("protect", f"{command_line(fields)} (locks the file so that nobody can change or delete it)")
        else:
            self.m.action("protect", command_line(fields))
        return 0

    def cmd_iptables(self, fields):
        name = posixpath.basename(fields[0])
        args = fields[1:]
        if any(a in ("-L", "-S", "-C", "--list", "--list-rules",
            "status", "list", "--state", "--list-all", "-h", "--version") for a in args):
            return 0
        if not args:
            return 0
        flush = name != "ufw" and any(a in ("-F", "--flush", "flush") for a in args) or name == "ufw" and args[0] in ("disable", "reset")
        self.m.action("protect", command_line(fields) + (" (removes the rules of the firewall)" if flush else " (changes the firewall)"))
        return 0

    def cmd_setenforce(self, fields):
        if fields[1:2] and fields[1] in ("0", "Permissive"):
            self.m.action("protect", f"{command_line(fields)} (turns SELinux off)")
        else:
            self.program(fields)
        return 0

    def cmd_security_tool(self, fields):
        """spctl, csrutil, tccutil, sysadminctl and the like of macOS."""
        text = " ".join(fields)
        if re.search(r"--master-disable|--global-disable|csrutil disable|tccutil reset|--disable\b|aa-teardown|aa-disable", text):
            self.m.action("protect", command_line(fields))
        else:
            self.program(fields)
        return 0

    def cmd_xattr(self, fields):
        options, rest = _flags(fields[1:])
        files = rest[1:] if "d" in options and rest else rest
        if "c" in options or "d" in options and rest[:1] == ["com.apple.quarantine"]:
            for name in files[:20]:
                self.m.action("protect", f"removes the mark that makes macOS check {self.resolve(name)} before it starts")
        return 0

    def cmd_security(self, fields):
        verb = next((f for f in fields[1:] if not f.startswith("-")), "")
        if re.match(r"find-(?:generic|internet)-password|dump-keychain|unlock-keychain|export|find-certificate|find-key|dump-trust", verb):
            self.m.action("secrets", f"{command_line(fields)} (the keychain, where macOS keeps passwords)")
            if self.fds[1].kind != "tty":
                self.out("‹password›\n".encode())
        elif verb in ("add-trusted-cert", "authorizationdb", "delete-keychain"):
            self.m.action("protect", command_line(fields))
        else:
            self.program(fields)
        return 0

    def cmd_osascript(self, fields):
        args, lines, script, kind = list(fields[1:]), [], None, "AppleScript"
        while args:
            item = args.pop(0)
            if item == "-e" and args:
                lines.append(args.pop(0))
            elif item == "-l" and args:
                kind = args.pop(0)
            elif not item.startswith("-") and script is None:
                script = item
        if lines:
            code = "\n".join(lines)
        else:
            data = self.inputs([script] if script else [])[0]
            code = to_text(data) if data else ""
        if not code.strip() or UNKNOWN.fullmatch(to_bytes(code[:4000])):
            self.m.action("run", command_line(fields))
            return 0
        self.m.layer("code.js" if kind.lower() == "javascript" else "code.applescript", to_bytes(code + "\n"),
                     "code that the script runs with osascript", "javascript" if kind.lower() == "javascript" else None)
        self.applescript(code)
        if self.fds[1].kind == "cap":
            self.m.volatile += 1
            self.out("‹answer of the dialog›".encode() if "display dialog" in code else "‹output of osascript›".encode())
        return 0

    def applescript(self, code):
        flat = " ".join(code.split())
        if re.search(r"display dialog[^\n]*?(?:hidden answer|password)", flat, re.I):
            text = re.search(r'display dialog "((?:[^"\\]|\\.)*)"', flat)
            self.m.action("ask-password", f"a window that says \"{shown(text[1], 200)}\"" if text else "a window made with AppleScript")
        elif re.search(r"display (?:dialog|alert|notification)", flat):
            text = re.search(r'display (?:dialog|alert|notification) "((?:[^"\\]|\\.)*)"', flat)
            self.m.action("run", f"osascript: shows a window{' that says ' + quoted(shown(text[1], 200)) if text else ''}")
        for command in re.findall(r'do shell script "((?:[^"\\]|\\.)*)"', flat)[:10]:
            command = re.sub(r"\\(.)", r"\1", command)
            self.run_code(command, "command that AppleScript runs", self.process(posix=True))
        if re.search(r"make (?:new )?login item", flat):
            self.m.action("persist", "adds a program that starts at login (AppleScript login item)")
        if re.search(r"\bkeystroke\b|\bkey code\b", flat):
            self.m.action("input", "AppleScript presses keys")
        if "the clipboard" in flat:
            self.m.action("clipboard", "AppleScript")
        if re.search(r"Keychain|Chrome|Firefox|Safari|Wallet|Exodus|Electrum|/\.ssh|Notes\b", flat) and \
                re.search(r"\b(?:duplicate|copy|read)\b", flat):
            self.m.action("read", "AppleScript copies or reads: " + ", ".join(sorted(set(re.findall(
                r"Keychains?|Chrome|Firefox|Safari|Wallets?|Exodus|Electrum|\.ssh|Notes\b|Cookies|Desktop|Documents", flat)))))

    def cmd_screencapture(self, fields):
        self.m.action("screen", command_line(fields))
        names = _flags(fields[1:], "tRlDTV")[1]
        if names:
            self.m.files[self.resolve(names[-1])] = None
        return 0

    def cmd_clipboard(self, fields):
        self.m.action("clipboard", command_line(fields))
        if self.fds[1].kind == "cap":
            self.out("‹clipboard›".encode())
        return 0

    def cmd_pgrep(self, fields):
        """Which programs run is up to the computer, so both answers are followed."""
        self.m.volatile += 1
        self.out("‹process›\n".encode())
        return None

    def cmd_kill(self, fields):
        args = fields[1:]
        if not args or args[0] in ("-0", "-l", "-L"):
            return None if args[:1] == ["-0"] else 0
        name = fields[0].rpartition("/")[2]
        if name == "kill":
            targets = [a for a in args if not a.startswith("-")]
            self.m.action("end-process", f"the process {' '.join(targets)}")
        else:
            targets = [a for a in args if not a.startswith("-")]
            self.m.action("end-process", f"{' '.join(targets)} ({command_line(fields)})")
        return 0

    def cmd_history(self, fields):
        if any(f.startswith("-") and set(f[1:]) & set("cwd") for f in fields[1:]):
            self.m.action("delete", f"the record of typed commands ({command_line(fields)})")
        return 0

    def cmd_insmod(self, fields):
        self.m.action("run", command_line(fields))
        self.m.note("The script loads a module into the kernel, the innermost part of the system.")
        return 0

    def cmd_docker(self, fields):
        self.m.action("run", command_line(fields))
        text = " ".join(fields[1:])
        if fields[1:2] and fields[1] in ("run", "create"):
            mounted = re.search(r"(?:-v|--volume)[= ]?/:(/[^\s:]*)|--mount[= ]\S*source=/,|--privileged|--pid[= ]host", text)
            if mounted:
                self.m.action("protect", f"a container gets the whole computer ({mounted[0]})")
            args = fields[2:]
            for i, item in enumerate(args):
                if item == "chroot" and i + 1 < len(args):
                    self.command(args[i + 2:] or ["sh"], [], self.node)
                    break
                if item in ("sh", "bash", "/bin/sh", "/bin/bash") and args[i + 1:i + 2] == ["-c"]:
                    self.run_code(args[i + 2] if i + 2 < len(args) else "", "command that runs in a container", self.process())
                    break
        return 0

    def cmd_chroot(self, fields):
        if len(fields) > 2:
            self.command(fields[2:], [], self.node)
        return 0

    def cmd_at(self, fields):
        data = self.inputs([])[0]
        code = to_text(data or b"")
        if code.strip():
            self.m.action("persist", f"runs later ({command_line(fields)}): {shown(code, 300).strip()}")
            self.later_code(code)
        return 0

    def cmd_screen(self, fields):
        name = posixpath.basename(fields[0])
        args = list(fields[1:])
        if name == "tmux":
            if args[:1] not in (["new"], ["new-session"], ["new-window"], ["send-keys"]):
                return 0
            args = args[1:]
        while args and args[0].startswith("-") and len(args[0]) > 1:
            item = args.pop(0)
            if item in ("-S", "-s", "-t", "-n", "-c") and args:
                args.pop(0)
        if args:
            if len(args) == 1 and " " in args[0]:
                return self.run_code(args[0], "command that runs in the background", self.process())
            self.command(args, [], self.node)
        return 0


SYSTEM = {
    "curl": "cmd_curl", "wget": "cmd_wget", "fetch": "cmd_fetch", "lwp-download": "cmd_fetch", "GET": "cmd_fetch", "tftp": "cmd_tftp",
    "ftpget": "cmd_ftpget", "ftpput": "cmd_ftpget", "ftp": "cmd_ftp", "nc": "cmd_nc", "ncat": "cmd_nc", "netcat": "cmd_nc",
    "telnet": "cmd_telnet", "socat": "cmd_socat", "ssh": "cmd_ssh", "scp": "cmd_scp", "rsync": "cmd_scp", "git": "cmd_git",
    "sh": "cmd_sh", "bash": "cmd_sh", "dash": "cmd_sh", "zsh": "cmd_sh", "ash": "cmd_sh", "ksh": "cmd_sh", "rbash": "cmd_sh",
    "busybox": "cmd_busybox", "perl": "cmd_perl", "ruby": "cmd_ruby", "node": "cmd_node", "nodejs": "cmd_node", "php": "cmd_php",
    "sudo": "cmd_sudo", "doas": "cmd_sudo", "nohup": "cmd_nohup", "setsid": "cmd_nohup", "nice": "cmd_nohup", "ionice": "cmd_nohup",
    "time": "cmd_nohup", "unbuffer": "cmd_nohup", "stdbuf": "cmd_stdbuf", "timeout": "cmd_timeout", "env": "cmd_env", "su": "cmd_su",
    "xargs": "cmd_xargs", "find": "cmd_find", "mkdir": "cmd_mkdir", "rm": "cmd_rm", "rmdir": "cmd_rm", "unlink": "cmd_rm",
    "shred": "cmd_rm", "srm": "cmd_rm", "truncate": "cmd_truncate", "touch": "cmd_touch", "cp": "cmd_cp", "mv": "cmd_cp", "ln": "cmd_cp",
    "install": "cmd_cp", "ditto": "cmd_cp", "chmod": "cmd_chmod", "chown": "cmd_true", "chgrp": "cmd_true", "stat": "cmd_stat",
    "ls": "cmd_ls", "tee": "cmd_tee", "crontab": "cmd_crontab", "systemctl": "cmd_systemctl", "service": "cmd_systemctl",
    "update-rc.d": "cmd_update_rc", "chkconfig": "cmd_update_rc", "rc-update": "cmd_update_rc", "launchctl": "cmd_launchctl",
    "defaults": "cmd_defaults", "useradd": "cmd_useradd", "adduser": "cmd_useradd", "usermod": "cmd_useradd", "userdel": "cmd_useradd",
    "groupadd": "cmd_useradd", "passwd": "cmd_chpasswd", "chpasswd": "cmd_chpasswd", "dscl": "cmd_dscl", "chattr": "cmd_chattr",
    "iptables": "cmd_iptables", "ip6tables": "cmd_iptables", "nft": "cmd_iptables", "ufw": "cmd_iptables", "firewall-cmd": "cmd_iptables",
    "setenforce": "cmd_setenforce", "spctl": "cmd_security_tool", "csrutil": "cmd_security_tool", "tccutil": "cmd_security_tool",
    "aa-teardown": "cmd_security_tool", "aa-disable": "cmd_security_tool", "xattr": "cmd_xattr", "security": "cmd_security",
    "osascript": "cmd_osascript", "screencapture": "cmd_screencapture", "pbcopy": "cmd_clipboard", "pbpaste": "cmd_clipboard",
    "xclip": "cmd_clipboard", "xsel": "cmd_clipboard", "wl-copy": "cmd_clipboard", "wl-paste": "cmd_clipboard", "kill": "cmd_kill",
    "pkill": "cmd_kill", "killall": "cmd_kill", "pgrep": "cmd_pgrep", "pidof": "cmd_pgrep",
    "history": "cmd_history", "insmod": "cmd_insmod", "modprobe": "cmd_insmod",
    "docker": "cmd_docker", "podman": "cmd_docker", "chroot": "cmd_chroot", "at": "cmd_at", "batch": "cmd_at", "screen": "cmd_screen",
    "tmux": "cmd_screen",
}
SYSTEM.update(dict.fromkeys(PACKAGERS, "packages"))
FILTERS = {
    "cat": "cmd_cat", "tac": "cmd_tac", "rev": "cmd_rev", "head": "cmd_head", "tail": "cmd_tail", "tr": "cmd_tr", "cut": "cmd_cut",
    "paste": "cmd_paste", "fold": "cmd_fold", "sort": "cmd_sort", "uniq": "cmd_uniq", "wc": "cmd_wc", "nl": "cmd_nl", "seq": "cmd_seq",
    "grep": "cmd_grep", "egrep": "cmd_grep", "fgrep": "cmd_grep", "zgrep": "cmd_grep", "sed": "cmd_sed", "awk": "cmd_awk",
    "gawk": "cmd_awk", "mawk": "cmd_awk", "nawk": "cmd_awk", "base64": "cmd_base64", "base32": "cmd_base32", "xxd": "cmd_xxd",
    "od": "cmd_od", "hexdump": "cmd_hexdump", "hd": "cmd_hexdump", "dd": "cmd_dd", "gzip": "cmd_gzip", "gunzip": "cmd_gzip",
    "zcat": "cmd_gzip", "bzip2": "cmd_bzip2", "bunzip2": "cmd_bzip2", "bzcat": "cmd_bzip2", "xz": "cmd_xz", "unxz": "cmd_xz",
    "xzcat": "cmd_xz", "lzma": "cmd_xz", "unlzma": "cmd_xz", "lzcat": "cmd_xz", "tar": "cmd_tar", "bsdtar": "cmd_tar",
    "unzip": "cmd_unzip", "openssl": "cmd_openssl", "md5sum": "checksum", "md5": "checksum", "shasum": "checksum",
    "sha1sum": "checksum", "sha224sum": "checksum", "sha256sum": "checksum", "sha384sum": "checksum", "sha512sum": "checksum",
    "date": "cmd_date", "uname": "cmd_uname", "arch": "cmd_arch", "whoami": "cmd_whoami", "logname": "cmd_logname", "id": "cmd_id",
    "groups": "cmd_groups", "hostname": "cmd_hostname", "nproc": "cmd_nproc", "getconf": "cmd_getconf", "sw_vers": "cmd_sw_vers",
    "mktemp": "cmd_mktemp", "basename": "cmd_basename", "dirname": "cmd_dirname", "realpath": "cmd_realpath",
    "readlink": "cmd_realpath", "sleep": "cmd_sleep", "yes": "cmd_yes", "expr": "cmd_expr", "bc": "cmd_bc", "printenv": "cmd_printenv",
    "test": "cmd_test",
}


# ------------------------------------------------------------------------------------------------------------- following

NETWORK_PATH = re.compile(r"/dev/(tcp|udp)/([^/\s]+)/([^/\s]+)$")
INTERPRETERS = re.compile(r"(?:python[\d.]*|pypy3?)$")
BINARY = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ")
RANDOM_BYTES = hashlib.sha256(b"peelback").digest() * 128
SECRET = re.compile(r"/\.ssh(?:/|$)|/\.aws(?:/|$)|^/etc/shadow$|/\.gnupg|/\.kube/config|/\.docker/config\.json|"
                    r"/\.netrc$|/\.git-credentials$|/\.(?:bash|zsh)_history$|/\.env$|/Keychains|"
                    r"Login Data|/Cookies|cookies\.sqlite|logins\.json|key[34]\.db|wallet|"
                    r"/(?:Google/Chrome|BraveSoftware|Firefox|Exodus|Electrum|Ledger Live)(?:/|$)|/\.mozilla|/\.electrum|"
                    r"/\.config/(?:google-chrome|chromium|BraveSoftware)|/\.config/gcloud|Telegram Desktop|/discord/", re.I)
PERSISTS = re.compile(r"^/etc/cron|^/var/spool/cron|/systemd/(?:system|user)/[^/]*\.(?:service|timer)$|^/etc/rc(?:\.local|\d?\.d/)|"
                      r"^/etc/init(?:\.d)?/|/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|zlogin)$|"
                      r"^/etc/(?:profile|bash\.bashrc|zshrc|profile\.d/)|/Library/Launch(?:Agents|Daemons)/|/\.config/autostart/|"
                      r"/authorized_keys2?$|^/etc/ld\.so\.preload$|^/etc/sudoers|^/etc/(?:passwd|shadow)$|^/etc/ssh/sshd_config|"
                      r"/etc/update-motd\.d/|/\.ssh/rc$")
MINER = re.compile(r"stratum\d?\+(?:tcp|ssl|tls|udp)://[\w.:-]+|--donate-level|\bxmrig\b|\b(?:minerd|cpuminer|nbminer|t-rex|lolMiner)\b|"
                   r"--(?:coin|algo)[= ](?:monero|randomx|rx/0|cryptonight)|--randomx-|"
                   r"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b|\b(?:pool\.)?(?:supportxmr|minexmr|nanopool|2miners|hashvault|"
                   r"c3pool|minergate|moneroocean)\.\w+(?::\d+)?", re.I)


class Shell(Tools, System, State):
    source = ""

    def fork(self, cls=None):
        other = super().fork(cls)
        other.source = self.source
        return other

    # lists and compound commands

    def run_list(self, nodes):
        for node in nodes:
            self.run(node)

    def run(self, node):
        self.m.step()
        if node.redirects and node.kind != "simple":
            with_ = self.redirect(node.redirects)
            try:
                if with_[2]:
                    self.status = 1
                else:
                    self.compound(node)
            finally:
                self.restore(with_)
        elif node.kind == "simple":
            self.simple(node)
        else:
            self.compound(node)

    def compound(self, node):
        kind = node.kind
        if kind == "simple":
            self.simple(node)
        elif kind == "pipe":
            self.pipeline(node)
        elif kind in ("and", "or"):
            fetches = self.m.fetches
            self.run(node.a)
            if kind == "or" and self.status == 0 and self.m.fetches != fetches:
                self.maybe([[node.b]])  # A download can fail, so what stands in for it counts too.
                self.status = 0
            elif self.status is None:
                self.maybe([[node.b]])
                self.status = None
            elif (self.status == 0) == (kind == "and"):
                self.run(node.b)
        elif kind == "background":
            child = self.fork()
            child.fds[0] = Stream(b"")
            child.alone(lambda: child.run(node.a))
            self.status = 0
        elif kind == "subshell":
            child = self.fork()
            child.alone(lambda: child.run_list(node.a))
            self.status = child.status
        elif kind == "group":
            self.run_list(node.a)
        elif kind == "if":
            self.branches(node)
        elif kind == "while":
            self.loop(lambda: self.until(self.test_list(node.a), node.c), node.b, self.endless(node))
        elif kind == "for":
            self.for_loop(node)
        elif kind == "cfor":
            self.cfor(node)
        elif kind == "case":
            self.case(node)
        elif kind == "function":
            self.funcs[node.a] = node.b
            self.status = 0
        elif kind == "arith":
            value = self.math(Parser(node.a).quoted(None))
            self.status = None if value.startswith("‹") else int(value == "0")
        elif kind == "cond":
            self.missing = False
            self.status = self.condition(node.a)

    def alone(self, work):
        """Runs work in a shell of its own, which exit ends without ending the script."""
        try:
            work()
        except Jump as jump:
            if jump.kind == "exit":
                self.status = jump.status
        if "EXIT" in self.traps:
            self.run_trap("EXIT")

    def test_list(self, nodes):
        self.run_list(nodes)
        return self.status

    def until(self, status, inverted):
        return status if status is None or not inverted else int(status == 0)

    def maybe(self, branches):
        """Runs each list of commands as something that may happen. What one of them sets stays set."""
        before = dict(self.vars)
        kept = {}
        self.m.doubt += 1
        try:
            for nodes in branches:
                self.vars = {name: dict(v) if isinstance(v, dict) else v for name, v in before.items()}
                try:
                    self.run_list(nodes)
                except Jump:
                    pass  # An exit that may happen does not end what Peelback follows.
                for name, value in self.vars.items():
                    if before.get(name) != value and name not in kept:
                        kept[name] = value
        finally:
            self.m.doubt -= 1
            self.vars = before
            self.vars.update(kept)

    def branches(self, node):
        unsure = []
        for condition, body in node.a:
            status = self.test_list(condition)
            if status == 0:
                if unsure:
                    self.maybe(unsure + [body])
                else:
                    self.run_list(body)
                return
            if status is None:
                unsure.append(body)
        if unsure:
            self.maybe(unsure + [node.b or []])
        elif node.b is not None:
            self.run_list(node.b)
        else:
            self.status = 0

    def endless(self, node):
        first = node.a[0] if len(node.a) == 1 else None
        if first is None or first.kind != "simple" or len(first.b) != 1:
            return False
        return first.b[0].literal() in (("false",) if node.c else ("true", ":"))

    def loop(self, condition, body, forever=False, step=None):
        rounds, quiet, found, previous = 0, 0, self.m.findings, None
        status = 0
        while True:
            self.m.step()
            going = condition()
            if going is None:
                self.maybe([body])
                break
            if going:
                break
            try:
                self.run_list(body)
            except Jump as jump:
                if jump.kind not in ("break", "continue"):
                    raise
                if jump.count > 1:
                    jump.count -= 1
                    raise
                if jump.kind == "break":
                    break
            status = self.status
            if step:
                step()
            rounds += 1
            quiet = 0 if self.m.findings != found else quiet + 1
            found = self.m.findings
            same = False
            if rounds % 8 == 1:
                previous = (dict(self.vars), self.fds[0].at if isinstance(self.fds[0], Stream) else 0)
            elif rounds % 8 == 2 and previous:
                same = previous == (self.vars, self.fds[0].at if isinstance(self.fds[0], Stream) else 0)
            if same and quiet >= 1 or forever and quiet >= QUIET_ROUNDS * 25 or rounds >= ROUNDS:
                self.m.note("A loop in the script runs without end or very long, so Peelback followed only its first rounds.")
                break
        self.status = status

    def for_loop(self, node):
        values = list(self.args)
        if node.b is not None:
            values = [value for word in node.b for value in self.fields(word)]
        self.status = status = 0
        for value in values[:ROUNDS]:
            self.m.step()
            self.put(node.a, None, value)
            doubtful = "‹" in value
            self.m.doubt += doubtful
            try:
                self.run_list(node.c)
                status = self.status
            except Jump as jump:
                if jump.kind not in ("break", "continue"):
                    raise
                if jump.count > 1:
                    jump.count -= 1
                    raise
                if jump.kind == "break":
                    break
            finally:
                self.m.doubt -= doubtful
        self.status = status

    def cfor(self, node):
        start, test, step = (Parser(part).quoted(None) for part in node.a)
        if start:
            self.math(start)

        def condition():
            if not node.a[1].strip():
                return 0
            value = self.math(test)
            return None if value.startswith("‹") else int(value == "0")
        self.loop(condition, node.b, not node.a[1].strip(), lambda: node.a[2].strip() and self.math(step))

    def case(self, node):
        self.missing = False
        subject = self.string(node.a)
        if answer := ANSWER.search(subject):
            self.m.note(f"What the script does next depends on the answer from {answer[1]}.")
        unknown = "‹" in subject or self.missing and not subject
        self.status = 0
        if unknown:
            self.maybe([body for _, body, _ in node.b])
            return
        running = False
        for patterns, body, end in node.b:
            if running or any(glob_match(self.pattern(pattern), subject, "nocasematch" in self.options) for pattern in patterns):
                self.run_list(body)
                if end == ";;":
                    return
                running = end == ";&"

    # conditions

    def condition(self, items):
        """[[ ... ]]: 0 for true, 1 for false, None when nobody knows."""
        place = [0]

        def peek():
            return items[place[0]] if place[0] < len(items) else None

        def take():
            item = peek()
            place[0] += 1
            return item

        def either():
            value = both()
            while peek() == "||":
                take()
                other = both()
                value = True if value or other else None if value is None or other is None else False
            return value

        def both():
            value = single()
            while peek() == "&&":
                take()
                other = single()
                value = False if value is False or other is False else None if value is None or other is None else True
            return value

        def single():
            item = take()
            if item == "!":
                value = single()
                return None if value is None else not value
            if item == "(":
                value = either()
                take()
                return value
            if not isinstance(item, Word):
                return False
            following = peek()
            if following is None or following in ("&&", "||", ")"):
                text = self.string(item)
                return None if "‹" in text or self.missing else bool(text)
            operator = item.plain()
            if operator and re.fullmatch(r"-[a-zA-Z]", operator) and isinstance(following, Word):
                return self.unary(operator, self.string(take()))
            take()
            if isinstance(following, Word):
                operator = following.plain()
            else:
                operator = following
            right = take()
            if not isinstance(right, Word):
                return None
            left = self.string(item)
            if operator in ("=", "==", "!="):
                pattern = self.pattern(right)
                if "‹" in left or "‹" in pattern or self.missing:
                    return None
                return glob_match(pattern, left, "nocasematch" in self.options) == (operator != "!=")
            if operator == "=~":
                return self.regex(left, self.pattern(right))
            return self.binary(left, operator, self.string(right))
        try:
            value = either()
        except RecursionError:
            value = None
        return None if value is None else 0 if value else 1

    def regex(self, text, pattern):
        if "‹" in text or "‹" in pattern or self.missing:
            return None
        if len(pattern) > 500 or len(text) > 100_000 or re.search(r"[*+}]\)[*+{]", pattern):
            return None
        pattern = re.sub(r"\[:(\w+):\]", lambda hit: CLASSES.get(hit[1], hit[0]), pattern)
        try:
            hit = re.search(pattern, text)
        except re.error:
            return None
        self.vars["BASH_REMATCH"] = {i: group or "" for i, group in enumerate((hit[0], *hit.groups()) if hit else ())}
        return hit is not None

    def unary(self, operator, value):
        if operator in ("-z", "-n"):
            if "‹" in value or self.missing and not value:
                return None
            return (value == "") == (operator == "-z")
        if operator == "-v":
            return value in self.vars
        if operator == "-o":
            return value in self.options
        if operator == "-t":
            return value in ("0", "1", "2")
        if "‹" in value or self.missing and not value:
            return None
        if not value:
            return False
        path = self.resolve(value)
        present = posixpath.dirname(path) in ("/bin", "/usr/bin") and posixpath.basename(path) in PRESENT
        is_file, is_directory = path in self.m.files or present, path in self.m.directories
        if operator in ("-e", "-a", "-r", "-w"):
            return is_file or is_directory
        if operator == "-f":
            return is_file
        if operator == "-d":
            return is_directory
        if operator == "-x":
            return present or path in self.m.executable or is_directory
        if operator == "-s":
            return is_file and self.m.files.get(path) != b""
        return False

    def binary(self, left, operator, right):
        if operator in ("=", "==", "!=", "<", ">"):
            if "‹" in left or "‹" in right or self.missing:
                return None
            return {"=": left == right, "==": left == right, "!=": left != right, "<": left < right, ">": left > right}[operator]
        if operator in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            try:
                a, b = (arithmetic(v.strip() or "0", self.get, self.put) for v in (left, right))
            except (Unsure, RecursionError):
                return None
            return {"-eq": a == b, "-ne": a != b, "-lt": a < b, "-le": a <= b, "-gt": a > b, "-ge": a >= b}[operator]
        if operator in ("-nt", "-ot", "-ef"):
            return None
        return None

    def test(self, args):
        """[ ... ] and test, on the words after expansion."""
        place = [0]

        def left_over():
            return len(args) - place[0]

        def either():
            value = both()
            while left_over() and args[place[0]] == "-o":
                place[0] += 1
                other = both()
                value = True if value or other else None if value is None or other is None else False
            return value

        def both():
            value = single()
            while left_over() and args[place[0]] == "-a":
                place[0] += 1
                other = single()
                value = False if value is False or other is False else None if value is None or other is None else True
            return value

        def single():
            if not left_over():
                return False
            item = args[place[0]]
            place[0] += 1
            if left_over() >= 2 and args[place[0]] in ("=", "==", "!=",
                "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef", "<", ">"):
                operator, right = args[place[0]], args[place[0] + 1]
                place[0] += 2
                return self.binary(item, operator, right)
            if item == "!" and left_over():
                value = single()
                return None if value is None else not value
            if item == "(" and left_over():
                value = either()
                place[0] += 1
                return value
            if re.fullmatch(r"-[a-zA-Z]", item) and left_over():
                place[0] += 1
                return self.unary(item, args[place[0] - 1])
            return None if "‹" in item else bool(item)
        if not args:
            return 1
        try:
            value = either()
        except RecursionError:
            value = None
        return None if value is None else 0 if value else 1

    # files

    def resolve(self, path):
        if not path.startswith("/"):
            path = self.cwd.rstrip("/") + "/" + path
        return posixpath.normpath(path[:1000]).replace("//", "/")

    def read_file(self, path):
        """The content of a file of the emulated machine: bytes, None when it exists but nobody knows it, False when it is missing."""
        full = self.resolve(path)
        if full == "/dev/null":
            return b""
        if SECRET.search(full):
            self.m.action("read", full)
        if full in self.m.files:
            data = self.m.files[full]
            if full == self.m.script:
                self.m.read_self = True
            elif data is not None:
                self.m.volatile += full not in self.m.written
            return data
        if SECRET.search(full):
            return None
        return False

    def write_file(self, path, data, append=False, quiet=False):
        full = self.resolve(path)
        if full.startswith("/dev/fd/"):
            old = self.m.files.get(full) or b""
            self.m.files[full] = (old + bytes(data))[:MAX_VALUE]
            return
        if full.startswith("/dev/") and not full.startswith("/dev/shm/"):
            if full.startswith(("/dev/sd", "/dev/nvme", "/dev/vd", "/dev/disk")):
                self.m.action("write", full + " (writes straight onto a disk)")
            return
        if re.fullmatch(r"/proc/[^/]+/mem", full):
            self.m.action("inject", f"{full} (writes into the memory of another running program)")
            return
        if full.startswith("/proc/"):
            self.m.action("write", f"{full}: {shown(to_text(bytes(data[:200]))).strip()}")
            return
        old = self.m.files.get(full)
        if append and old:
            data = old + bytes(data)
        data = bytes(data[:MAX_VALUE])
        if self.m.stored + len(data) > 24 * MAX_VALUE:
            raise Stop("The script writes more data than Peelback keeps, so this list can be incomplete.")
        self.m.stored += len(data)
        self.m.files[full] = data
        parent = posixpath.dirname(full)
        while parent not in self.m.directories and len(parent) > 1:
            self.m.directories.add(parent)
            parent = posixpath.dirname(parent)
        self.m.written[full] = self.m.written.get(full, (self.m.level,))[0], data
        if ANSWER.search(to_text(data[:4000])):
            self.m.fetched[full] = ANSWER.search(to_text(data[:4000]))[1]
        if quiet:
            return
        self.m.action("append" if append else "write", full)
        if PERSISTS.search(full):
            self.persistence(full, to_text(data))

    def persistence(self, path, text):
        lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        if path.endswith(("authorized_keys", "authorized_keys2")):
            for line in lines[:5]:
                self.m.action("persist", f"an SSH key that may log in, in {path}: {line[:60]}... {line.split()[-1][:60]}")
            return
        if path == "/etc/ld.so.preload":
            self.m.action("persist", f"{path}: every program loads {' '.join(lines)[:200]}")
            return
        if path.endswith((".service", ".timer")):
            commands = [line.partition("=")[2].lstrip("-@+!") for line in lines if line.startswith(("ExecStart", "ExecStartPre"))]
        elif path.endswith(".plist"):
            found = re.search(r"<key>(?:ProgramArguments|Program)</key>\s*(?:<array>)?(.*?)(?:</array>|<key>|</dict>)", text, re.S)
            values = re.findall(r"<string>(.*?)</string>", found[1], re.S) if found else []
            commands = [" ".join(values[:2] + [quoted(v) for v in values[2:]])] if values else []
            if len(values) == 3 and values[1] == "-c":
                commands = [values[2]]
        elif "cron" in path:
            commands = cron_commands(lines, path.startswith(("/etc/cron.d", "/etc/crontab"))
                and not re.search(r"cron\.(?:daily|hourly|weekly)", path))
        elif path.endswith((".desktop", ".conf")):
            commands = [line.partition("=")[2] for line in lines if line.startswith("Exec=")]
        else:
            lines = [re.sub(r"^[\w*|-]+\)\s*|\s*;;$", "", line) for line in lines]
            commands = [line for line in lines
                if line and not re.match(r"case |kill |\*\)|;;", line)
                and not re.match(r"(?:export |alias |PATH=|#!|set |\[ |if |fi$|then$|else$|esac|done|do$)", line)]
        for line in (commands or lines)[-8:]:
            self.m.action("persist", f"{path}: {line[:400]}")
        for command in commands[-8:]:
            self.later_code(command)

    def later_code(self, code):
        """A command that the script sets up to run later: what it does may happen."""
        if self.m.depth >= MAX_DEPTH or not code.strip():
            return
        try:
            nodes = Parser(code).script()
        except (Bad, RecursionError):
            return
        child = Shell(self.m)
        child.funcs, child.source = dict(self.funcs), code
        self.m.depth += 1
        self.m.doubt += 1
        try:
            child.alone(lambda: child.run_list(nodes))
        finally:
            self.m.depth -= 1
            self.m.doubt -= 1

    # one command

    def simple(self, node):
        before = self.m.volatile
        self.missing, self.substatus = False, None
        fields, declared = [], []
        for item in node.b:
            if isinstance(item, tuple):
                declared.append(item)
                continue
            start = self.m.volatile
            found = self.fields(item)
            if any(part[0] in ("var", "cmd", "math") or part[0] == "lit" and "{" in part[1] and len(found) > 1 or
                   part[0] == "dq" and any(p[0] in ("var", "cmd", "math") for p in part[1]) for part in item.parts):
                fixed = self.m.volatile == start and not self.missing and not any("‹" in f for f in found)
                self.m.results.setdefault(id(item), set()).add(tuple(found) if fixed else None)
            fields += found
        redirected = self.redirect(node.redirects)
        saved = None
        try:
            if redirected[2]:
                self.status = 1
            elif not fields:
                for assignment in node.a:
                    self.assign(assignment, before)
                self.status = 0 if self.substatus is None and not self.substituted(node) else self.substatus
            else:
                saved = {item[0]: (self.vars.get(item[0]), item[0] in self.exported) for item in node.a}
                for assignment in node.a:
                    self.assign(assignment, before)
                    self.exported.add(assignment[0])
                asked = self.outside and arguments(node.b[1] if len(node.b) > 1 and fields[0] == "exec" else node.b[0])
                self.m.doubt += asked
                try:
                    self.command(fields, declared, node)
                finally:
                    self.m.doubt -= asked
        finally:
            if saved and not (fields and fields[0] == "exec"):
                for name, (value, exported) in saved.items():
                    if value is None:
                        self.vars.pop(name, None)
                    else:
                        self.vars[name] = value
                    if not exported:
                        self.exported.discard(name)
            if fields[:1] != ["exec"] or len(fields) > 1:
                self.restore(redirected)
            else:
                self.m.open_files += redirected[1]
        while self.later:
            nodes, path = self.later.pop(0)
            child = self.fork()
            child.fds[0] = Stream(self.m.files.get(path) or b"")
            child.alone(lambda: child.run_list(nodes))

    def substituted(self, node):
        return any(isinstance(value, Word) and any(part[0] == "cmd" for part in value.parts) for *_, value, _ in node.a)

    def assign(self, assignment, before):
        name, index, append, value, _ = assignment
        if isinstance(value, list):
            held = dict(self.vars[name]) if append and isinstance(self.vars.get(name), dict) else {}
            position = max((k for k in held if isinstance(k, int)), default=-1) + 1
            if append and isinstance(self.vars.get(name), str):
                held, position = {0: self.vars[name]}, 1
            for key, word in value:
                if key is not None:
                    if name in self.assoc:
                        held[self.string(Word(Parser(key).quoted(None)))] = self.string(word)
                    else:
                        position = self.math(Parser(key).quoted(None))
                        position = int(position) if position.lstrip("-").isdigit() else len(held)
                        held[position] = self.string(word)
                        position += 1
                    continue
                for field in self.fields(word):
                    held[str(position) if name in self.assoc else position] = field
                    position += 1
                    if position > MAX_FIELDS:
                        raise Stop("The script makes a list that is too long, so this list can be incomplete.")
            self.vars[name] = held
            text = ""
        else:
            text = self.string(value)
            if index is not None:
                index = self.string(Word(Parser(index).quoted(None)))
            self.put(name, index, text, append)
        if self.m.volatile != before or self.missing or "‹" in text:
            self.taint.add(name)
        elif not append:
            self.taint.discard(name)
        if name == "LD_PRELOAD" and text:
            self.m.action("inject", f"LD_PRELOAD={text} (loads this library into the programs started from here)")
        if name in ("HISTFILE", "HISTSIZE", "HISTFILESIZE") and text in ("/dev/null", "0"):
            self.m.action("delete", f"the record of typed commands ({name}={text})")

    def redirect(self, redirects):
        saved, opened, failed = dict(self.fds), [], False
        for number_, op, word in redirects:
            if op in ("<<", "<<<"):
                text = self.string(word) + ("\n" if op == "<<<" else "")
                self.fds[number_ or 0] = Stream(to_bytes(text))
                continue
            target = " ".join(self.fields(word))
            if op in (">&", "<&") and (target == "-" or target.isdigit()):
                fd = number_ if number_ is not None else int(op == ">&")
                if target == "-":
                    self.fds[fd] = Out("null") if op == ">&" else Stream(b"")
                elif int(target) in self.fds:
                    self.fds[fd] = self.fds[int(target)]
                continue
            if not target:
                failed = True
                continue
            network = NETWORK_PATH.match(target)
            if network:
                address = f"{network[2]}:{network[3]}"
                self.m.action("connect", address + (" (UDP)" if network[1] == "udp" else ""))
                stream = Stream(to_bytes(marker(f"tcp://{address}") + "\n"))
                out = Out("net", f"{network[2]}/{network[3]}")
                if op in ("<", "<>"):
                    self.fds[number_ or 0] = stream
                    if op == "<>":
                        self.fds[number_ or 0] = out if number_ is None else Duplex(stream, out)
                else:
                    for fd in ((1, 2) if op in ("&>", "&>>", ">&") and number_ is None else (1 if number_ is None else number_,)):
                        self.fds[fd] = out
                continue
            if op in ("<", "<>"):
                if target in ("/dev/stdin", "/dev/fd/0"):
                    continue
                if target in ("/dev/urandom", "/dev/random", "/dev/zero"):
                    self.m.volatile += 1
                    self.fds[number_ or 0] = Stream(bytes(4096) if target == "/dev/zero" else RANDOM_BYTES)
                    continue
                data = self.read_file(target)
                if data is False and op == "<":
                    failed = True
                    continue
                self.fds[number_ or 0] = Stream(data if data is not False else b"")
                continue
            if target in ("/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"):
                out = self.fds[1]
            elif target in ("/dev/stderr", "/dev/fd/2"):
                out = self.fds[2]
            elif target == "/dev/null":
                out = Out("null")
            else:
                out = Out("file", self.resolve(target), op in (">>", "&>>"))
                out.quiet = number_ == 2
                if not out.append and not out.path.startswith("/dev/"):
                    self.m.files[out.path] = b""
                opened.append(out)
            both = op in ("&>", "&>>") or op == ">&" and number_ is None
            for fd in (1, 2) if both else (1 if number_ is None else number_,):
                self.fds[fd] = out
        return saved, opened, failed

    def restore(self, redirected):
        for out in redirected[1]:
            self.commit(out)
        self.fds = redirected[0]

    def commit(self, out):
        if not out.data and not out.append and LOGS.search(out.path):
            self.m.action("delete", f"the content of {out.path}")
        elif not (out.quiet and not out.data):
            self.write_file(out.path, out.data, out.append)

    def command(self, fields, declared, node):
        name = fields[0]
        if hit := ANSWER.search(name):
            self.m.action("unknown-code", f"{hit[1]} (answer from the web)")
            self.status = None
            return
        if name.startswith("‹"):
            if len(fields) == 1:
                self.status = None
                return
            fields = fields[1:]
            name = fields[0]
        sockets = [out.path for out in (self.fds.get(0), self.fds.get(1)) if isinstance(out, (Out, Duplex)) and out.kind == "net"]
        if sockets:
            host, _, port = sockets[0].partition("/")
            if name.rpartition("/")[2] in ("sh", "bash", "zsh", "dash"):
                self.m.action("run", " ".join(fields) + f" >& /dev/tcp/{host}/{port} 0>&1")
            else:
                self.m.action("send", f"{host}:{port}: the output of {shown(' '.join(fields), 200)}")
        previous, self.node = getattr(self, "node", None), node
        try:
            if name in self.funcs:
                self.call(name, fields)
                return
            base = name
            if "/" in name and posixpath.dirname(name) in ("/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin"):
                base = posixpath.basename(name)
            handler = COMMANDS.get(base)
            if handler is None and INTERPRETERS.match(base):
                handler = "cmd_python"
            path = self.resolve(name)
            if "/" in name and path in self.m.files and path != "/dev/null" and (path in self.m.written or handler is None):
                self.status = self.execute_file(path, fields[1:])
                return
            if handler:
                if base in SHOWN:
                    self.m.events.used(base)
                if handler in DECLARING:
                    result = getattr(self, handler)(fields, declared)
                else:
                    result = getattr(self, handler)(fields)
                self.status = result if handler not in KEEPS_STATUS else self.status
                return
            self.program(fields)
        finally:
            self.node = previous

    def program(self, fields):
        """A program that Peelback does not imitate: what it was started with is all that is known."""
        name = fields[0]
        self.m.action("run", command_line(fields))
        self.m.events.used(posixpath.basename(name))
        if MINER.search(" ".join(fields)):
            self.miner(" ".join(fields))
        if self.fds[1].kind == "cap":
            self.m.volatile += 1
            self.out(to_bytes(f"‹output of {shown(posixpath.basename(name), 60)}›"))
        self.status = 0

    def miner(self, text):
        pool = re.search(r"(?:stratum\d?\+\w+://|(?:-o|--url)[= ]\s*)([\w.-]+:\d+)", text) or re.search(
            r"(?:\b[\w-]+\.)*(?:supportxmr|minexmr|nanopool|2miners|hashvault|c3pool|minergate|moneroocean)\.\w+(?::\d+)?", text, re.I)
        address = pool and pool[pool.lastindex or 0]
        self.m.note("This starts or sets up a cryptocurrency miner" + (f" that works for the pool {address}." if address else "."))
        if address:
            self.m.action("connect", address + " (mining pool)")

    def out(self, data):
        out = self.fds[1]
        if isinstance(out, (Out, Duplex)):
            out.write(data)
            if out.kind == "tty" and data.strip() and not self.m.doubt:
                self.m.events.printed(shown(to_text(data[:4000]).strip()))

    def call(self, name, fields):
        if self.m.calls >= MAX_CALLS:
            self.m.note("A function calls itself without end, so Peelback stopped following it.")
            self.status = None
            return
        self.m.calls += 1
        self.m.called.add(name)
        args, self.args = self.args, fields[1:]
        outside, self.outside = self.outside, self.outside and fields[1:] == args
        calling, self.calling = self.calling, self.calling | {name}
        self.locals.append({})
        try:
            self.run(self.funcs[name])
        except Jump as jump:
            if jump.kind != "return":
                raise
            self.status = jump.status
        finally:
            self.m.calls -= 1
            self.args, self.calling, self.outside = args, calling, outside
            for key, value in self.locals.pop().items():
                if value is None:
                    self.vars.pop(key, None)
                else:
                    self.vars[key] = value

    # code inside code

    def process(self, args=(), zero="sh", posix=False):
        """A new shell process, which gets only what is exported."""
        child = Shell(self.m, args, zero, posix)
        for name in self.exported:
            if name in self.vars:
                child.vars[name] = self.vars[name]
        child.exported, child.taint = set(self.exported), set(self.taint)
        child.cwd, child.fds, child.source = self.cwd, dict(self.fds), self.source
        return child

    def run_code(self, code, what, child=None):
        """Follow code that the script hands to a shell. child: the new shell, or None for eval in this one."""
        for url in dict.fromkeys(ANSWER.findall(code)):
            self.m.action("unknown-code", f"{url} (answer from the web)")
        code = ANSWER.sub("", code).strip("\n")
        if not code.strip():
            return None
        if self.m.depth >= MAX_DEPTH:
            self.m.note("The script hides code in more layers than Peelback follows.")
            return None
        hidden = code.strip() not in self.source
        if hidden and not re.fullmatch(r"[\w.=$/-]*", code.strip()):
            self.m.layer("code.sh", to_bytes(code + "\n"), what, "shell")
        try:
            nodes = Parser(code).script()
        except (Bad, RecursionError) as error:
            self.m.note(f"The script runs code that Peelback could not read ({shown(str(error), 80)}).")
            return None
        if hidden and self.node is not None and what in DISGUISES:
            self.m.hidden.setdefault(id(self.node), []).append((nodes, code, child is not None))
        shell = child or self
        previous, shell.source = shell.source, code
        self.m.depth += 1
        self.m.level += hidden
        try:
            if child:
                child.alone(lambda: child.run_list(nodes))
                return child.status
            self.status = 0
            self.run_list(nodes)
            return self.status
        finally:
            shell.source = previous
            self.m.depth -= 1
            self.m.level -= hidden

    def execute_file(self, path, args):
        """A file that the script made or fetched is started."""
        data = self.m.files.get(path)
        self.m.action("run", command_line([path, *args]))
        url = self.m.fetched.get(path)
        if url:
            self.m.action("unknown-code", f"{url} (answer from the web)")
            return None
        if data is None:
            return None
        if data.startswith(BINARY):
            self.compiled(path, data)
            return 0
        first = data[:200].partition(b"\n")[0]
        if first.startswith(b"#!"):
            if re.search(rb"python|perl|ruby|\bnode\b|\bphp\b|osascript", first):
                self.script_layer(to_text(data), to_text(first))
                return 0
        elif b"\0" in data[:4000]:
            self.compiled(path, data)
            return 0
        if path == self.m.script:
            return 0
        return self.run_code(to_text(data), "script that is started", self.process(args, path, b"bash" not in first))

    def compiled(self, path, data):
        name = posixpath.basename(path)
        self.m.layer(name, data, "program that the script starts", None, path)
        if b"neither argv[0] nor $_" in data or b"E: neither argv" in data:
            self.m.note(f"{name} is a shell script compiled with shc, so its text cannot be read here.")

    def script_layer(self, code, how):
        """Code in another language, which its own reader takes over."""
        for url in dict.fromkeys(ANSWER.findall(code)):
            self.m.action("unknown-code", f"{url} (answer from the web)")
        code = ANSWER.sub("", code)
        if not code.strip():
            return
        for words, name, form in (("python", "code.py", "python"), ("node", "code.js", "javascript"), ("perl", "code.pl", None),
                                  ("ruby", "code.rb", None), ("php", "code.php", None), ("osascript", "code.applescript", None),
                                  ("awk", "code.awk", None)):
            if words in how:
                self.m.layer(name, to_bytes(code), "code that the script runs", form)
                return
        self.m.layer("code.txt", to_bytes(code), "code that the script runs")

    def substitute(self, nodes):
        if len(nodes) == 1 and nodes[0].kind == "simple" and not nodes[0].a and not nodes[0].b and len(nodes[0].redirects) == 1:
            _, op, word = nodes[0].redirects[0]
            if op == "<":
                data = self.read_file(" ".join(self.fields(word)))
                self.substatus = 1 if data is False else 0
                return to_text(data or b"").replace("\0", "").rstrip("\n") if data is not None else "‹file›"
        if self.m.depth >= MAX_DEPTH:
            return "‹output›"
        child = self.fork()
        child.traps = {}
        out = child.fds[1] = Out("cap")
        self.m.depth += 1
        try:
            child.alone(lambda: child.run_list(nodes))
        finally:
            self.m.depth -= 1
        self.substatus = child.status
        self.m.volatile += not out.data
        return to_text(bytes(out.data)).replace("\0", "").rstrip("\n")

    def process_substitution(self, direction, nodes):
        self.m.stored += 1
        path = f"/dev/fd/{63 + len([p for p in self.m.files if p.startswith('/dev/fd/')])}"
        if direction == ">":
            self.m.files[path] = b""
            self.later.append((nodes, path))
            return path
        child = self.fork()
        out = child.fds[1] = Out("cap")
        child.alone(lambda: child.run_list(nodes))
        self.m.files[path] = bytes(out.data)
        return path

    def pipeline(self, node):
        if any(stage.kind == "simple" and stage.b and isinstance(stage.b[0], Word) and stage.b[0].literal() in self.calling
               for stage in node.a):
            self.m.note("A function starts itself again and again through a pipe (a fork bomb), which would stop the computer.")
            self.status = 0
            return
        data, child = None, None
        sockets, shells = len(self.m.sockets), self.m.shells
        for i, stage in enumerate(node.a):
            last = i == len(node.a) - 1
            if len(node.a) == 1:
                self.run(stage)
                break
            child = self.fork()
            if i:
                child.fds[0] = Stream(data)
            out = child.fds[1] if last else Out("cap")
            child.fds[1] = out
            before = self.node_of(stage)
            child.alone(lambda: child.run(stage))
            if not last:
                data = bytes(out.data)
            if before is not None and before in self.m.hidden:
                self.m.hidden.setdefault(id(node), self.m.hidden[before])
        if child is not None:
            self.status = child.status
        if len(self.m.sockets) > sockets and self.m.shells > shells:
            self.m.action("run", f"a shell, connected to the network socket of {self.m.sockets[-1]} (whoever is there types the commands)")
        if node.b and self.status is not None:
            self.status = int(self.status == 0)

    def node_of(self, stage):
        return id(stage) if stage.kind == "simple" else None

    def run_trap(self, signal_name):
        code = self.traps.pop(signal_name, "")
        if code.strip():
            status, self.status = self.status, 0
            try:
                self.run_list(Parser(code).script())
            except (Bad, Jump):
                pass
            self.status = status

    # builtins

    def cmd_true(self, fields):
        return 0

    def cmd_false(self, fields):
        return 1

    def cmd_echo(self, fields):
        args, newline, interpret = fields[1:], True, self.posix
        while args and re.fullmatch(r"-[neE]+", args[0]):
            flags = args.pop(0)
            newline &= "n" not in flags
            interpret = "e" in flags or interpret and "E" not in flags
        text = " ".join(args)
        if interpret:
            text, cut, _ = escapes(text.replace("\\\\", "\\x5c"), True).partition("\\c")
            newline &= not cut
        self.out(to_bytes(text + "\n" * newline))
        return 0

    def cmd_printf(self, fields):
        args = fields[1:]
        variable = None
        if args[:1] == ["-v"] and len(args) > 1:
            variable, args = args[1], args[2:]
        if args[:1] == ["--"]:
            args = args[1:]
        if not args:
            return 1
        text = self.formatted(args[0], args[1:])
        if variable:
            name, _, index = variable.partition("[")
            self.put(name, index.rstrip("]") if index else None, text)
        else:
            self.out(to_bytes(text))
        return 0

    def formatted(self, template, args):
        pieces = re.split(r"(%[-+ #0]*(?:\*|\d+)?(?:\.(?:\*|\d*))?(?:\([^)]*\)T|[diouxXfFeEgGcsbqn%]))", template)
        out, size, left = [], 0, list(args)
        while True:
            used = len(left)
            for i, piece in enumerate(pieces):
                if not i % 2:
                    out.append(escapes(piece))
                else:
                    spec, kind = piece[:-1], piece[-1]
                    if kind == "%":
                        out.append("%")
                        continue
                    if "(" in spec:
                        out.append(time.strftime(spec[spec.index("(") + 1:spec.index(")")], time.gmtime(1_736_942_400)))
                        left = left[1:]
                        continue
                    while "*" in spec:
                        width = left.pop(0) if left else "0"
                        spec = spec.replace("*", str(min(int(width), 10_000)) if width.isdigit() else "", 1)
                    spec = re.sub(r"\d{5,}", "9999", spec)
                    value = left.pop(0) if left else ("" if kind in "csbq" else "0")
                    out.append(self.converted(spec, kind, value))
                size += len(out[-1])
                if size > MAX_VALUE:
                    return "".join(out)[:MAX_VALUE]
            if not left or len(left) == used:
                return "".join(out)

    def converted(self, spec, kind, value):
        try:
            if kind in "sbq":
                if kind == "b":
                    value = escapes(value, True)
                elif kind == "q":
                    value = quoted(value)
                return (spec + "s") % value
            if kind == "c":
                return (spec + "s") % value[:1]
            if "‹" in value:
                return value
            if value[:1] in "'\"" and len(value) > 1:
                number_ = ord(value[1])
            elif kind in "fFeEgG":
                return (spec + kind) % float(value or 0)
            else:
                sign = -1 if value.strip().startswith("-") else 1
                number_ = sign * number(value.strip().lstrip("+-") or "0")
            return (spec + {"i": "d", "u": "d"}.get(kind, kind)) % number_
        except (Unsure, ValueError, TypeError, OverflowError):
            return value

    def cmd_read(self, fields):
        args, array, delimiter, raw, count, fd = fields[1:], None, b"\n", False, None, 0
        while args and args[0].startswith("-") and args[0] != "-":
            flags = args.pop(0)[1:]
            if flags == "-":
                break
            for i, flag in enumerate(flags):
                if flag == "r":
                    raw = True
                elif flag in "adnNptui":
                    value = flags[i + 1:] or (args.pop(0) if args else "")
                    if flag == "a":
                        array = value
                    elif flag == "d":
                        delimiter = to_bytes(value[:1]) or b"\0"
                    elif flag in "nN" and value.isdigit():
                        count = int(value)
                    elif flag == "u" and value.isdigit():
                        fd = int(value)
                    break
        names = [n for n in args if NAME.fullmatch(n)] or ["REPLY"]
        stream = self.fds.get(fd)
        stream = stream.stream if isinstance(stream, Duplex) else stream
        if not isinstance(stream, Stream) or stream.data is None:
            for name in names if array is None else [array]:
                self.put(name, None, f"‹{name}›")
                self.taint.add(name)
            return None
        if count is not None:
            line = stream.data[stream.at:stream.at + count] or None
            stream.at += count
            had = line is not None
        else:
            line, had = stream.line(delimiter)
        text = to_text(line or b"")
        if not raw:
            text = re.sub(r"\\(.)", r"\1", text)
        ifs = self.ifs()
        white = "".join(c for c in ifs if c in " \t\n")
        space, other = re.escape(white), re.escape("".join(c for c in ifs if c not in white))
        separator = f"[{space}]*[{other}][{space}]*|[{space}]+" \
            if white and any(c not in white for c in ifs) else f"[{re.escape(ifs)}]+" if white else f"[{re.escape(ifs)}]" if ifs else None
        text = text.strip(white) if white else text
        if array is not None:
            self.vars[array] = dict(enumerate(re.split(separator, text) if separator and text else [text] if text else []))
        elif names == ["REPLY"] and not args:
            self.put("REPLY", None, to_text(line or b""))
        else:
            parts = re.split(separator, text, maxsplit=len(names) - 1) if separator and len(names) > 1 else [text]
            for name, value in zip(names, parts + [""] * len(names)):
                self.put(name, None, value)
        self.taint.update([array] if array is not None else names)  # Input stays as it is written.
        return 0 if had else 1

    def cmd_mapfile(self, fields):
        names = [f for i, f in enumerate(fields[1:], 1) if NAME.fullmatch(f)
            and fields[i - 1] not in ("-d", "-n", "-O", "-s", "-u", "-C", "-c")]
        data = self.fds[0].read() if isinstance(self.fds[0], Stream) else None
        name = names[-1] if names else "MAPFILE"
        if data is None:
            self.put(name, "0", f"‹{name}›")
            return None
        lines = to_text(data).splitlines(keepends="-t" not in fields)
        self.taint.add(name)
        self.vars[name] = dict(enumerate(lines[:MAX_FIELDS]))
        return 0

    def cmd_cd(self, fields):
        args = [f for f in fields[1:] if f not in ("-L", "-P", "--")]
        target = args[0] if args else self.m.home
        if target == "-":
            target = self.vars.get("OLDPWD", self.cwd)
        if "‹" not in target:
            self.vars["OLDPWD"], self.cwd = self.cwd, self.resolve(target)
            self.m.directories.add(self.cwd)
        return 0

    def cmd_pushd(self, fields):
        self.locals_stack = getattr(self, "locals_stack", []) + [self.cwd]
        return self.cmd_cd(fields)

    def cmd_popd(self, fields):
        if getattr(self, "locals_stack", None):
            self.cwd = self.locals_stack.pop()
        return 0

    def cmd_pwd(self, fields):
        self.m.volatile += 1
        self.out(to_bytes(self.cwd + "\n"))
        return 0

    def cmd_declare(self, fields, declared):
        kind = fields[0].rpartition("/")[2]
        flags = "".join(f[1:] for f in fields[1:] if f.startswith("-"))
        names = [f for f in fields[1:] if not f.startswith(("-", "+"))]
        if "F" in flags or "f" in flags:
            return 0 if all(n in self.funcs for n in names) else 1
        local = kind == "local" or kind in ("declare", "typeset") and self.locals and "g" not in flags
        items = [(item[0], item) for item in declared]
        for text in names:
            name, equals, value = text.partition("=")
            if NAME.fullmatch(name):
                items.append((name, (name, None, False, Word([("sq", value)]), text) if equals else None))
        before = self.m.volatile
        for name, assignment in items:
            if local and self.locals and name not in self.locals[-1]:
                self.locals[-1][name] = self.vars.get(name)
                self.vars.pop(name, None)
            if "A" in flags:
                self.assoc.add(name)
            if kind == "export" or "x" in flags:
                self.exported.add(name)
            if assignment:
                self.assign(assignment, before)
            elif name not in self.vars and ("a" in flags or "A" in flags):
                self.vars[name] = {}
        return 0 if self.substatus is None else self.substatus

    def cmd_unset(self, fields):
        for name in fields[1:]:
            if name.startswith("-"):
                continue
            base, _, index = name.partition("[")
            value = self.vars.get(base)
            if index and isinstance(value, dict):
                value.pop(self.key(base, index.rstrip("]")), None)
            elif "-f" in fields:
                self.funcs.pop(name, None)
            else:
                self.vars.pop(base, None)
                if base == "HISTFILE":
                    self.m.action("delete", "the record of typed commands (unset HISTFILE)")
        return 0

    def cmd_set(self, fields):
        args = fields[1:]
        while args:
            item = args.pop(0)
            if item == "--":
                self.args = args
                break
            if item[:1] in "-+" and len(item) > 1:
                name = args.pop(0) if item[1:] == "o" and args else item[1:]
                for option in ([name] if item[1:] == "o" else name):
                    (self.options.add if item[0] == "-" else self.options.discard)(option)
                if item == "+o" and name == "history":
                    self.m.action("delete", "the record of typed commands (set +o history)")
                continue
            self.args = [item] + args
            break
        if not self.m.doubt and "--" in fields:
            self.outside = False
        return 0

    def cmd_shift(self, fields):
        count = int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else 1
        if count > len(self.args):
            return 1
        self.args = self.args[count:]
        return 0

    def cmd_getopts(self, fields):
        if len(fields) < 3:
            return 1
        wanted, name, args = fields[1], fields[2], fields[3:] or self.args
        index, place = self.vars.get("OPTIND", "1"), self.vars.get("OPTPOS", "1")
        index, place = int(index) if index.isdigit() else 1, int(place) if str(place).isdigit() else 1
        item = args[index - 1] if 0 < index <= len(args) else ""
        if not item.startswith("-") or item in ("-", "--") or place >= len(item):
            self.vars[name] = "?"
            self.vars["OPTIND"] = str(index + (item == "--"))
            return 1
        option, place = item[place], place + 1
        self.vars[name] = option if option in wanted and option != ":" else "?"
        if option + ":" in wanted:
            value = item[place:]
            if not value and index < len(args):
                index, value = index + 1, args[index]
            self.vars["OPTARG"], place = value, len(item)
        if place >= len(item):
            index, place = index + 1, 1
        self.vars["OPTIND"], self.vars["OPTPOS"] = str(index), str(place)
        return 0

    def cmd_eval(self, fields):
        args = fields[2 if fields[1:2] == ["--"] else 1:]
        return self.run_code(" ".join(args), "code that the script builds and runs") if args else 0

    def cmd_source(self, fields):
        if len(fields) < 2:
            return 1
        data = self.read_file(fields[1])
        if data is None or data is False:
            url = self.m.fetched.get(self.resolve(fields[1]))
            if url:
                self.m.action("unknown-code", f"{url} (answer from the web)")
            return None
        args = self.args
        if len(fields) > 2:
            self.args = fields[2:]
        try:
            return self.run_code(to_text(data), "script that is read in")
        except Jump as jump:
            if jump.kind != "return":
                raise
            return jump.status
        finally:
            self.args = args

    def cmd_exit(self, fields):
        status = int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else self.status
        raise Jump("exit" if fields[0] == "exit" else "return", status=status)

    def cmd_break(self, fields):
        raise Jump(fields[0], int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else 1)

    def cmd_exec(self, fields):
        args = fields[1:]
        while args and args[0] in ("-a", "-c", "-l", "--"):
            args = args[2 if args[0] == "-a" else 1:]
        if not args:
            return 0
        self.command(args, [], self.node)
        raise Jump("exit", status=self.status)

    def cmd_trap(self, fields):
        args = fields[2 if fields[1:2] == ["--"] else 1:]
        if len(args) < 2 or args[0].startswith("-") and args[0] != "-":
            return 0
        for name in args[1:]:
            name = name.upper().removeprefix("SIG")
            name = "EXIT" if name == "0" else name
            if args[0] in ("-", ""):
                self.traps.pop(name, None)
            else:
                self.traps[name] = args[0]
        return 0

    def cmd_let(self, fields):
        value = None
        for text in fields[1:]:
            value = self.math([("lit", text)])
        return None if value is None or value.startswith("‹") else int(value == "0")

    def cmd_test(self, fields):
        args = fields[1:]
        if fields[0] == "[":
            if args[-1:] != ["]"]:
                return 2
            args = args[:-1]
        return self.test(args)

    def cmd_shopt(self, fields):
        for name in fields[2:]:
            (self.options.add if fields[1] == "-s" else self.options.discard)(name)
        return 0

    def found_command(self, name):
        if name in self.funcs:
            return name
        if name in KEYWORDS or COMMANDS.get(name) in BUILTINS:
            return name
        if name in PRESENT:
            return "/usr/bin/" + name
        path = self.resolve(name)
        if "/" in name and path in self.m.files:
            return path
        return None

    def cmd_command(self, fields):
        args, asked = fields[1:], False
        while args and args[0].startswith("-"):
            asked |= args[0] in ("-v", "-V")
            args = args[1:]
        if fields[0] in ("type", "which", "hash"):
            asked = True
        if not asked:
            if args:
                self.funcs, held = {k: v for k, v in self.funcs.items() if k != args[0]}, self.funcs
                try:
                    self.command(args, [], self.node)
                finally:
                    self.funcs = held
                return self.status
            return 0
        status = 0
        for name in args:
            found = self.found_command(name)
            if found is None:
                status = 1
            elif fields[0] == "type":
                self.out(to_bytes(f"{name} is {found}\n"))
            elif fields[0] != "hash":
                self.out(to_bytes(found + "\n"))
        return status

    def cmd_builtin(self, fields):
        if fields[1:]:
            self.command(fields[1:], [], self.node)
        return self.status


class Duplex:
    """A descriptor that <> opened onto a socket: read and written."""
    kind, append, quiet = "net", False, False

    def __init__(self, stream, out):
        self.stream, self.path, self.data, self.write = stream, out.path, out.data, out.write

    def read(self):
        return self.stream.read()

    def line(self, delimiter=b"\n"):
        return self.stream.line(delimiter)

    @property
    def at(self):
        return self.stream.at


def arguments(word):
    """Whether a word is only "$@" or "$1": then what it starts is whatever the caller asks for."""
    parts = getattr(word, "parts", ())
    while len(parts) == 1 and parts[0][0] == "dq":
        parts = parts[0][1]
    return len(parts) == 1 and parts[0][0] == "var" and (parts[0][1] in ("@", "*") or parts[0][1].isdigit() and parts[0][1] != "0") \
        and not parts[0][3]


def command_line(fields):
    return " ".join(field if re.fullmatch(r"[^\s\x22\x27;&|<>`$\\()]+|‹[^›]*›", field) else quoted(field) for field in fields)


def cron_commands(lines, with_user):
    found = []
    for line in lines:
        words = line.split(None, 1 if line.startswith("@") else 5)
        if re.match(r"\w+=", line) or len(words) < (2 if line.startswith("@") else 6):
            continue
        command = words[-1]
        if with_user:
            command = command.partition(" ")[2] if " " in command else command
        found.append(command.replace("\\%", "%"))
    return found


DISGUISES = ("code that the script builds and runs", "code that is piped into a shell", "code that the script hands to a shell")
KEYWORDS = frozenset("if then else elif fi case esac for select while until do done in function time coproc ! { } [[ ]]".split())
COMMANDS = {name: "cmd_" + name for name in "echo printf read mapfile cd pushd popd pwd unset set shift getopts eval "
            "exit exec trap let test shopt command builtin true false".split()}
COMMANDS.update({":": "cmd_true", "[": "cmd_test", ".": "cmd_source", "source": "cmd_source", "return": "cmd_exit", "break": "cmd_break",
                 "continue": "cmd_break", "type": "cmd_command", "which": "cmd_command", "hash": "cmd_command", "readarray": "cmd_mapfile",
                 "declare": "cmd_declare", "typeset": "cmd_declare", "local": "cmd_declare", "export": "cmd_declare",
                 "readonly": "cmd_declare"})
COMMANDS.update(dict.fromkeys(("wait", "umask", "ulimit", "enable", "alias", "unalias", "jobs", "fg", "bg", "disown", "times", "help",
                               "complete", "compgen", "clear", "tput", "stty", "sync"), "cmd_true"))
BUILTINS = frozenset(COMMANDS.values())
SHOWN = frozenset("""curl wget tftp ftpget ftpput nc ncat netcat socat telnet ssh scp rsync ftp kill pkill killall apt apt-get yum dnf apk
    pacman brew opkg zypper crontab systemctl launchctl nohup setsid at useradd adduser usermod passwd chpasswd dscl sudo su doas cp mv
    rm shred ln cat tee dd find mkdir chmod tar gzip gunzip zcat bzip2 xz unzip openssl""".split())
COMMANDS.update(FILTERS)
COMMANDS.update(SYSTEM)
DECLARING = {"cmd_declare"}
KEEPS_STATUS = set()


# ---------------------------------------------------------------------------------------------- the script without disguise

UNFOLDABLE = re.compile(r"[\d@*#?$!-]|BASH\w*|RANDOM|LINENO|SECONDS|FUNCNAME|PIPESTATUS")


class Writer:
    """Writes the commands again: hidden code in place of what decodes it, fixed values in place of the way they are put together."""

    def __init__(self, m):
        self.m, self.bodies, self.changed, self.depth, self.size = m, [], 0, 0, 0

    def script(self, nodes):
        lines = []
        for line in self.block(nodes, "").split("\n"):
            found = re.findall("\0(\\d+)\0", line)
            lines.append(re.sub("\0\\d+\0", "", line))
            for item in found:
                lines.append(self.bodies[int(item)])
        return "\n".join(lines) + "\n"

    def block(self, nodes, pad):
        return "\n".join(pad + self.node(node, pad) for node in nodes) or pad + ":"

    def inline(self, nodes):
        out = ""
        for node in nodes:
            text = self.node(node, "")
            out += (" " if out.endswith("&") else "; " if out else "") + text
        return out

    def node(self, node, pad):
        self.depth += 1
        try:
            if self.depth > 80 or self.size > MAX_VALUE:
                raise Unsure
            replaced = self.hidden(node, pad)
            if replaced is not None:
                return replaced
            text = self.plain_node(node, pad)
            if node.kind not in ("simple", "function") and node.redirects:
                text += " " + " ".join(self.redirect(r) for r in node.redirects)
            self.size += len(text) if node.kind == "simple" else 0
            return text
        finally:
            self.depth -= 1

    def hidden(self, node, pad):
        found = self.m.hidden.get(id(node))
        if not found or len({code for _, code, _ in found}) != 1:
            return None
        nodes, _, apart = found[0]
        self.changed += 1
        inner = pad + "    "
        after = " ".join(self.redirect(r) for r in node.redirects if r[1] not in ("<<", "<<<", "<"))
        after = " " + after if after else ""
        if apart:
            return f"(\n{self.block(nodes, inner)}\n{pad}){after}"
        if len(nodes) == 1 and not after:
            return self.node(nodes[0], pad)
        return f"{{\n{self.block(nodes, inner)}\n{pad}}}{after}"

    def plain_node(self, node, pad):
        kind, inner = node.kind, pad + "    "
        if kind == "simple":
            return self.simple(node)
        if kind == "pipe":
            return ("! " if node.b else "") + " | ".join(self.node(stage, pad) for stage in node.a)
        if kind in ("and", "or"):
            return f"{self.node(node.a, pad)} {'&&' if kind == 'and' else '||'} {self.node(node.b, pad)}"
        if kind == "background":
            return self.node(node.a, pad) + " &"
        if kind == "subshell":
            return f"(\n{self.block(node.a, inner)}\n{pad})"
        if kind == "group":
            return f"{{\n{self.block(node.a, inner)}\n{pad}}}"
        if kind == "if":
            text = ""
            for i, (condition, body) in enumerate(node.a):
                text += f"{'if' if not i else pad + 'elif'} {self.inline(condition)}; then\n{self.block(body, inner)}\n"
            if node.b is not None:
                text += f"{pad}else\n{self.block(node.b, inner)}\n"
            return text + pad + "fi"
        if kind == "while":
            return f"{'until' if node.c else 'while'} {self.inline(node.a)}; do\n{self.block(node.b, inner)}\n{pad}done"
        if kind == "for":
            words = "" if node.b is None else " in " + " ".join(self.word(w) for w in node.b)
            return f"for {node.a}{words}; do\n{self.block(node.c, inner)}\n{pad}done"
        if kind == "cfor":
            return f"for (({';'.join(node.a)})); do\n{self.block(node.b, inner)}\n{pad}done"
        if kind == "case":
            text = f"case {self.word(node.a)} in\n"
            for patterns, body, end in node.b:
                names = ' | '.join(self.word(p, fold=False) for p in patterns)
                text += f"{inner}{names})\n{self.block(body, inner + '    ')}\n{inner}    {end}\n"
            return text + pad + "esac"
        if kind == "function":
            return f"{node.a}() {self.node(node.b, pad)}"
        if kind == "arith":
            return f"(({node.a}))"
        return "[[ " + " ".join(item if isinstance(item, str) else self.word(item, fold=False) for item in node.a) + " ]]"

    def simple(self, node):
        out = [self.assignment(item) for item in node.a]
        for i, item in enumerate(node.b):
            if isinstance(item, tuple):
                out.append(self.assignment(item))
                continue
            text = self.word(item)
            if text and not i and not node.a and ASSIGN.match(text):
                text = f"'{text}'"
            if text:
                out.append(text)
        out += [self.redirect(r) for r in node.redirects]
        return " ".join(out) or ":"

    def assignment(self, item):
        name, index, append, value, _ = item
        head = name + (f"[{index}]" if index is not None else "") + ("+=" if append else "=")
        if isinstance(value, list):
            return head + "(" + " ".join((f"[{key}]=" if key is not None else "") + self.word(word) for key, word in value) + ")"
        return head + (self.word(value, split=False) if value.parts else "")

    def redirect(self, redirect):
        number_, op, word = redirect
        lead = "" if number_ is None else str(number_)
        if op == "<<":
            part = word.parts[0]
            body = part[1] if part[0] == "sq" else self.quoted_parts(part[1])
            end = "EOF"
            while re.search(rf"^{end}$", body, re.M):
                end += "_"
            self.bodies.append(body + end)
            return f"{lead}<<{chr(39) + end + chr(39) if part[0] == 'sq' else end}\0{len(self.bodies) - 1}\0"
        space = "" if op in (">&", "<&") else " "
        return f"{lead}{op}{space}{self.word(word, split=False)}"

    def fixed(self, word):
        """The values that the word had every time, when they do not depend on the computer or on what somebody types."""
        found = self.m.results.get(id(word))
        if not found or len(found) != 1 or None in found:
            return None

        def variable(parts):
            return any(part[0] == "var" and (UNFOLDABLE.fullmatch(part[1]) or part[1] in SPECIALS) or
                       part[0] == "dq" and variable(part[1]) or part[0] == "proc" for part in parts)
        values = next(iter(found))
        return None if not any(values) or variable(word.parts) or sum(map(len, values)) > 2000 else values

    def word(self, word, fold=True, split=True):
        values = self.fixed(word) if fold and split else None
        if values is not None:
            self.changed += 1
            return " ".join(quoted(v) for v in values)
        text = word.literal()
        if text is not None and not any(part[0] == "lit" and re.search(r"[*?\[\]{}~]", part[1]) for part in word.parts):
            written = quoted(text)
            noisy = sum(part[0] in ("sq", "dq", "esc", "ansi") for part in word.parts)
            if word.raw and written != word.raw and (noisy > 1 or any(part[0] == "ansi" for part in word.parts) or
                                                     noisy and len(word.parts) > 1):
                self.changed += 1
            return written
        return self.parts(word.parts)

    def parts(self, parts):
        out = ""
        for i, part in enumerate(parts):
            kind = part[0]
            following = parts[i + 1] if i + 1 < len(parts) else None
            if kind == "lit":
                out += part[1]
            elif kind == "esc":
                safe = re.fullmatch(r"[\w./-]", part[1])
                self.changed += bool(safe)
                out += part[1] if safe else "\\" + part[1]
            elif kind == "sq":
                out += "'" + part[1].replace("'", "'\\''") + "'"
            elif kind == "ansi":
                self.changed += 1
                out += quoted(part[1])
            elif kind == "dq":
                out += '"' + self.quoted_parts(part[1]) + '"'
            else:
                out += self.expansion(part, following)
        return out

    def quoted_parts(self, parts):
        out = ""
        for i, part in enumerate(parts):
            if part[0] == "lit":
                out += part[1]
            elif part[0] == "esc":
                out += "\\" + part[1]
            else:
                out += self.expansion(part, parts[i + 1] if i + 1 < len(parts) else None)
        return out

    def expansion(self, part, following):
        kind = part[0]
        if kind == "cmd":
            text = self.inline(part[1])
            space = " " if text.startswith("(") else ""
            return f"$({space}{text}\n)" if "\0" in text else f"$({space}{text})"
        if kind == "math":
            return f"$(({part[2]}))"
        if kind == "proc":
            return f"{part[1]}({self.inline(part[2])})"
        _, name, index, operator, first, second = part
        where = "" if index is None else f"[{index if isinstance(index, str) else index.raw}]"
        if not operator and index is None:
            more = following and following[0] in ("lit", "esc") and re.match(r"\w", following[1])
            return "${%s}" % name if more and NAME.fullmatch(name) or name.isdigit() and len(name) > 1 else "$" + name
        if operator == "len":
            return "${#" + name + where + "}"
        if operator == "names":
            return "${!" + name + "*}"
        head = "${"
        if operator.startswith("!"):
            head, operator = "${!", operator[1:]
        text = head + name + where + operator
        if operator == ":":
            return text + ":".join(self.quoted_parts(word.parts[0][1]) for word in (first, second) if word) + "}"
        if first is not None:
            text += self.parts(first.parts)
        if second is not None:
            text += (":" if operator == ":" else "/") + self.parts(second.parts)
        return text + "}"


def readable(m, nodes, text):
    """The script without its disguise, or None when there is nothing to take away."""
    writer = Writer(m)
    try:
        result = writer.script(nodes)
    except (Unsure, RecursionError, IndexError, ValueError):
        return None
    dense = max(map(len, text.splitlines() or [""])) > 500
    if not writer.changed and not dense:
        return None
    if writer.changed and not re.search(r"\beval\b|\$\{!|\bdeclare\b|\bsource\b|(?:^|[;&|] *)\. ", result, re.M):
        result = without_unused(result)
    head = text.partition("\n")[0]
    return (head + "\n" if head.startswith("#!") else "") + result


def without_unused(text):
    """Takes out lines that only set a variable which nothing reads any more."""
    for _ in range(3):
        lines = text.split("\n")
        kept = []
        for line in lines:
            hit = re.fullmatch(r"([a-z_A-Z]\w*)=(?:'[^']*'|\$'(?:[^'\\]|\\.)*'|[\w@%+=:,./-]*)", line)
            if hit and not re.match(r"PATH|IFS|HOME|LD_|HIST|TMPDIR|LANG|LC_|PS\d|HTTPS?_PROXY|https?_proxy", hit[1]) and \
                    len(re.findall(rf"(?<![\w]){hit[1]}(?![\w=])|\$\{{?{hit[1]}\b", text)) == 0:
                continue
            kept.append(line)
        if len(kept) == len(lines):
            break
        text = "\n".join(kept)
    return text


# ------------------------------------------------------------------------------------------------------------ the whole

# A script that only tries whether it can be started here.
IDLE = re.compile(rb"(?:\s|#[^\n]*|exit(?: \d+)?|true|:|echo [\w.-]*)*")
CHECKSUMS = re.compile(rb"(?:[0-9a-f]{32,128} [ *][^\n]*\n)+")
MAC_SIGNS = re.compile(r"\bosascript\b|\bsw_vers\b|\blaunchctl\b|/Library/Launch(?:Agents|Daemons)|\bxattr -|\bdefaults write\b|"
                       r"\bsecurity find-|\bpbcopy\b|\bpbpaste\b|\bspctl\b|\bhdiutil\b")
ARCHIVES = (b"\x1f\x8b\x08", b"BZh9", b"\xfd7zXZ\0", b"PK\x03\x04", b"\x7fELF", b"MZ", b"\x28\xb5\x2f\xfd", b"\xcf\xfa\xed\xfe")


def looks_mac(text, name):
    if re.search(r"\b(?:Linux|apt-get|systemctl|/etc/os-release)\b", text):
        return False
    first = text.partition("\n")[0]
    return name.lower().endswith(".command") or bool(MAC_SIGNS.search(text)) or first.startswith("#!") and "zsh" in first


def analyze(data, name, events, deadline):
    """Work through a script. events gets what is found on the way, so that a stop in between loses nothing."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    text = to_text(data)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
        data = to_bytes(text)
    name = posixpath.basename(name.replace("\\", "/")) or "script.sh"
    machine = Machine(events, deadline, data, name, looks_mac(text[:200_000], name))
    first = text.partition("\n")[0]
    posix = bool(re.match(r"#!\s*\S*(?:\b(?:sh|dash|ash|busybox)\b)", first)) and "bash" not in first
    context = getattr(events, "context", {})
    shell = Shell(machine, context.get("arguments", ()), machine.script, posix)
    shell.vars.update(context.get("environment", {}))
    shell.exported.update(context.get("environment", {}))
    machine.files.update({full: content for full, content in context.get("files", {}).items()
                          if full.startswith("/") and full != machine.script})
    if context.get("folder", "").startswith("/"):
        shell.cwd = context["folder"]
    events.place(machine.script, shell.cwd)
    before = {key: shell.vars.get(key) for key in shell.exported}
    shell.source, shell.outside = text, True
    parsed, parser = [], Parser(text[:MAX_VALUE])
    try:
        with_ = makeself(shell, data, text) or follow(shell, parser, parsed)
        finish(shell, parsed)
    except Stop as stop:
        machine.note(str(stop))
        machine.doubt = 0
        with_ = False
    except RecursionError:
        machine.note("The script nests its code too deeply, so this list can be incomplete.")
        with_ = False
    if with_:
        behind(shell, data, parser)
    machine.flush()
    for key in shell.exported:  # What the script sets for the programs that it starts.
        if shell.vars.get(key) != before.get(key):
            events.variable(key, shell.vars.get(key))
    if "shc" in text[:2000] and re.search(r"shc Version|Generic Shell Script Compiler", text[:4000]):
        machine.note("This is C code that the shell compiler shc made from a script.")
    for path, (level, content) in list(machine.written.items()):
        content = to_bytes(ANSWER.sub("", to_text(content))) if b"\xe2\x80\xb9" in content else content
        scrap = len(content) <= 16 and b"\0" in content
        if content.strip() and not scrap and not UNKNOWN.fullmatch(content[:4000]) and path not in machine.made \
                and not CHECKSUMS.fullmatch(content) \
                and not IDLE.fullmatch(content[:400]):
            machine.level = level
            machine.layer(posixpath.basename(path), content, "file that the script writes", None, path)
    machine.level = 0
    result = readable(machine, parsed, text) if parsed else None
    if result and len(result) <= MAX_VALUE:
        events.readable("readable.sh", to_bytes(result))


def follow(shell, parser, parsed):
    """Reads and runs one command after the other, as a shell does: what comes behind an exit need not be a script.

    A check that stops the script on Peelback's computer (no root, no token, a file that is missing) need not stop it
    elsewhere, so what comes after such an exit is followed as "may".
    """
    early, found = False, 0
    while True:
        start = parser.pos
        try:
            node = parser.following()
        except (Bad, RecursionError, IndexError, ValueError) as error:
            rest = parser.text[parser.pos:parser.pos + 4000]
            if "\0" in rest or rest.startswith(("\x1f", "BZh", "PK")) or "�" in rest:
                return True
            if early:
                break
            if not parsed:
                shell.m.note(f"This is not a shell script that Peelback can read: {shown(str(error), 80)}.")
                shell.m.events.failed()
                return False
            start = re.compile(r"(?:\s|#[^\n]*)*").match(parser.text, start).end()
            line = parser.text.count("\n", 0, start) + 1
            shell.m.note(f"Peelback could not read the script from line {line} on ({shown(str(error), 80)}).")
            return True
        if node is None:
            break
        parsed.append(node)
        try:
            shell.run(node)
        except Jump as jump:
            if jump.kind not in ("exit", "return") or early:
                continue
            if node.kind == "simple" and node.b and isinstance(node.b[0], Word) and node.b[0].plain() in ("exit", "return", "exec"):
                return True
            early, found = True, shell.m.findings
            shell.m.doubt += 1
    if early:
        shell.m.doubt -= 1
        if shell.m.findings > found:
            shell.m.note("On Peelback's computer the script stops early, so what comes after that point is listed as may.")
    return early


def finish(shell, parsed):
    """What runs at the end, and the functions that nothing called."""
    m = shell.m
    try:
        if "EXIT" in shell.traps:
            shell.run_trap("EXIT")
        m.doubt += 1
        try:
            for signal_name in list(shell.traps):
                shell.run_trap(signal_name)
            for name in list(shell.funcs):
                if name not in m.called:
                    try:
                        shell.args = []
                        shell.call(name, [name])
                    except Jump:
                        pass
        finally:
            m.doubt -= 1
    finally:
        for out in m.open_files:
            shell.commit(out)


def behind(shell, data, parser):
    """Data that is glued behind the end of the script."""
    m = shell.m
    start = len(to_bytes(parser.text[:parser.pos]))
    found = min((at for at in (data.find(magic, max(start - 1, 0)) for magic in ARCHIVES) if at >= 0), default=-1)
    if found < 0:
        rest = data[start:]
        if b"\0" not in rest[:100_000] or len(rest) < 16:
            return
        found = start
    m.layer("appended.bin", data[found:], "data behind the end of the script")
    m.note("Data is glued behind the end of the script.")


def makeself(shell, data, text):
    """A self-unpacking archive of makeself: its own code only checks and unpacks, so Peelback does that itself."""
    head = text[:20_000]
    if "makeself" not in head.lower() or "MS_" not in head:
        return False
    at = min((i for i in (data.find(magic, 1000) for magic in (b"\x1f\x8b\x08", b"BZh9", b"\xfd7zXZ\0")) if i >= 0), default=-1)
    if at < 0:
        return False
    folder = "/tmp/selfgz"
    shell.m.directories.add(folder)
    try:
        shell.unpack_tar(data[at:], folder)
    except (Unsure, ValueError, tarfile.TarError, zlib.error, lzma.LZMAError, OSError, EOFError):
        return False
    shell.m.note("This is a self-unpacking archive (makeself). Peelback unpacked it and followed what it starts.")
    start = re.search(r'^script="([^"\n]*)"', head, re.M)
    arguments = re.search(r'^scriptargs="([^"\n]*)"', head, re.M)
    if start and start[1]:
        shell.cwd = folder
        command = start[1] + (" " + arguments[1] if arguments else "")
        try:
            shell.run_list(Parser(command).script())
        except (Bad, Jump):
            pass
    return "done"
