"""What a PowerShell script keeps in tables, objects of its own classes and texts that it builds piece by piece.

These change in place, and more than one name can stand for the same one. A step that is not understood makes the whole
object unknown, so that an old value does not pass for a certain one. An object that goes to where it is not followed
is forgotten as soon as something unknown changes."""

from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from itertools import count
import json
import re

from unpack_shell import MAX_NUMBER, MAX_SCRIPT_LINES, MAX_TOKENS, _Char, _Unknown, _Unordered, _Value
from unpack_shell import _call_values, _commas, _group, _group_end, _group_ends, _numbered, _script_code, _statements

MAX_BUILT = 3_000_000  # One text in a StringBuilder. The steps that build it hold several copies.
_births = count(1)

# Where a statement names a variable, or a static member of a class, and what can follow: ".name", ".name(" and "[".
# In "$a.$b" the second one only names a member of the first.
PS_ROOT = re.compile(r"(?i)(\[ref\]\s*\(?\s*)?(?:(?<![\w)\]}'\"]\.)\$\{?(?:(?:script|global|local|private):)?\w+\}?|\[(\w+)\]\s*::\s*(\w+))")
# With a blank in front of its bracket it is no call: "Write-Host $x.n (1)" has two arguments.
PS_STEP = re.compile(r"\s*\.(?!\.)\s*(\$?\w*)(\()?|\s*\[")
PS_CHANGES = re.compile(r"\s*(?:([-+*/%]?=)(?!=)|\+\+|--)")
# A change of what a group gives back, as in "($a).u = 1" and "@($a)[0].u = 1".
PS_GROUP_CHANGES = re.compile(r"\)\s*(?:\.\s*\$?\w+\s*|\[[^\[\]]*\]\s*)+(?:[-+*/%]?=(?!=)|\+\+|--)|\)[\w.\s\[\]]*\.\s*(\w+)\(")
# Steps that change a variable without an assignment.
PS_RESETS = re.compile(r"(?i)(?<![\w-])(?:(?:clear-variable|remove-variable|clv|rv)\s+(?:-name\s+)?|-(?:(?:out|error|information|warning|pipeline|session)?"
                       r"variable|ov|ev|iv|wv|pv|sv)\s+\+?|(?:remove-item|ri|del|rm|clear-item)\s+variable:)['\"]?(\w+)"
                       r"|\$\{variable:(\w+)\}\s*[-+*/%]?=(?!=)"
                       r"|(?:\bpsvariable\s*\.\s*set\s*\(\s*|(?<![\w-])(?:copy-item|copy|cp|cpi)\s+\S+\s+variable:)['\"]?(\w+)")
# Commands inside of an expression that set a variable, and the text that they set it to.
PS_SETS_INSIDE = re.compile(r"""(?i)(?<![\w-])(?:(?:set-item|si)\s+(?:-(?:path|literalpath)\s+)?['"]?variable:[\\/]?"""
                            r"""|(?:set-variable|sv|set|new-variable|nv)\s+(?:-name\s+)?['"]?)"""
                            r"""(\w+)['"]?(?:\s+(?:-value\s+)?('[^']*'|"[^"$\x60]*")\s*\))?""")
# What can change the fields that PSObject.Properties gives.
PS_SETS_FIELDS = re.compile(r"(?i)\.\s*(?:['\"]?value['\"]?|\$\w+|\([^()\n]*\))\s*(?:[-+*/%]?=(?!=)|\+\+|--)|\bproperties\s*\.\s*(?:add|remove)|\binvokeset\b|\[ref\]")
# "| % Name" calls the method of each object that comes.
PS_EACH_CALL = re.compile(r"(?i)\s*(?:%|foreach|foreach-object)\s+(?:-membername\s+)?(\w+)")
PS_CLASS_CALL = re.compile(r"(?i)\(\s*new-object\s+(?:-typename\s+)?(\w+)|(?:\[(\w+)\]\s*::\s*(\w+)|\$\w+(?:\.\w+)*\.(\w+))\s*(?=\()")
# Methods that only look, and those that change what they are called on, or can.
PS_LOOKS = {"tostring", "containskey", "contains", "containsvalue", "containsproperty", "getenumerator", "get_item", "gettype",
            "equals", "gethashcode", "clone", "copy", "copyto", "invoke", "getnetworkcredential"}
PS_ALTERS = {"add", "remove", "clear", "set_item", "append", "appendline", "appendformat", "insert", "replace", "write", "writeline", "setvalue",
             "set", "sort", "reverse", "fill", "removeat", "addrange", "insertrange", "removerange", "removeall"}
# Commands that show or count what they are given, and change nothing in it.
PS_READING = re.compile(r"(?i)\s*(?:(?:out|format|write|convertto|export|measure|test)-\w+|echo|write|fl|ft|oh|get-member|gm)(?![\w-])")
PS_ARRAY_CHANGES = re.compile(r"(?i)\[(?:system\.)?(?:array|buffer)\]\s*::\s*(?!copy|blockcopy|indexof|lastindexof|exists|find)\w+\("
                              r"|\.\s*copyto\(")
# Calls of .NET, the types of .NET that only read the arrays which they are given, and the methods of its objects that do so.
PS_NET_CALL = re.compile(r"(?i)(?:\[([\w.]+(?:\[[\w.\[\],]{0,200}\])?)\]\s*::|(?<=[\w)\]}])\s*(?:\.|::))\s*(\$?\w+)(?=\()|(?<![\w-])new-object\s+(?:-typename\s+)?([\w.]+)\s*(?=[(\s])")
PS_NET_TYPE = re.compile(r"(?i)system\.|(?:io|text|security|net|collections|reflection|management|diagnostics|linq|numerics|drawing|windows|xml|web"
                         r"|threading|microsoft|globalization|componentmodel|convert|bitconverter|string|char|int\d*|byte|math|console|environment|guid"
                         r"|uri|version|datetime|random|regex|scriptblock|ipaddress|activator|type|appdomain|void)(?:$|[.\[])")
PS_ONLY_READS = re.compile(r"(?i)(?:getstring|getchars|getbytecount|getcharcount|getencoding|to(?:string|array|list|base64\w*|u?int\d*|char|single|double|boolean)|load\w*"
                           r"|write\w*|append\w*|add\w*|insert\w*|push|enqueue|\w*indexof\w*|contains\w*|equals|join|concat|format|split|trim\w*"
                           r"|replace|match\w*|ismatch|computehash\w*|hashdata|transformfinalblock|create\w*|upload\w*|(?:post|put|send)\w*|set\w*|open\w*"
                           r"|start|import\w*|verify\w*|sign\w*|foreach|where|run|exec|shellexecute)")
PS_REVERSED = re.compile(r"(?i)(?:\[void\]\s*)?\[(?:system\.)?array\]\s*::\s*reverse\s*\(\s*\$\w+(?:\.\w+)*(?:\s*,[^,()]+,[^,()]+)?\s*\)\s*;?")
PS_EXPANDED = re.compile(r"""'[^']*(?:''[^']*)*'|("[^"\x60]*(?:(?:\x60.|"")[^"\x60]*)*")""", re.S)
# "$i++" and "++$i", and the statements that ask for their condition themselves.
PS_COUNTS = re.compile(r"(?<![\w.$])(?:(\$\w+)\s*(?:\+\+|--)(?![\w$])|(?:\+\+|--)\s*(\$\w+)(?![\w.\[]))")
PS_TESTS = re.compile(r"(?i)\s*(?:\$[\w:.]+\s*=\s*)?(?:if|elseif|while|do|for)(?=[\s({])")
PS_MATCHING = re.compile(r"(?i)(?<!\S)-[ci]?(?:not)?match\b")
# A loop that reads one stream piece by piece and writes each piece to another, without blanks and in lower case.
_READ = r"\(?(?:\[int\])?(?P<n>\$\w+)=(?P<s>\$\w+)\.read\((?P<b>\$\w+),0,(?:[1-9]\d*|(?P=b)\.(?:length|count))\)"
_WRITE = r"(?P<d>\$\w+)\.write\((?P=b),0,(?P=n)\);?"
_UNTIL = r"\}(?:while\((?P=n)-(?:gt0|ne0)\)|until\((?P=n)-(?:le0|eq0)\))"
PS_COPY_LOOPS = [re.compile(shape) for shape in (
    rf"while\({_READ}\)-(?:gt0|ne0)\)\{{;?{_WRITE}\}}",
    rf"while\(\$true\)\{{;?{_READ};if\((?P=n)-(?:le0|eq0|lt1)\)\{{;?break;?\}};?{_WRITE}\}}",
    rf"do\{{;?{_READ};if\((?P=n)-gt0\)\{{;?{_WRITE}\}};?{_UNTIL}", rf"do\{{;?{_READ};{_WRITE}{_UNTIL}")]

# RC4 as Empire writes it, without blanks and in lower case. The variables can have any name.
_RC4 = ("$d,$k=$args;$s=0..255;0..255|%{$j=($j+$s[$_]+$k[$_%$k.count])%256;$s[$_],$s[$j]=$s[$j],$s[$_]};$d|%{$i=($i+1)%256;$h=($h+$s[$i])%256;"
        "$s[$i],$s[$h]=$s[$h],$s[$i];$_-bxor$s[($s[$i]+$s[$h])%256]}")
PS_RC4 = re.compile(re.sub(r"\\\$([a-z])(?!\w)", lambda name: rf"(?P={name[1]})" if name.start() > re.escape(_RC4).index(name[0])
                           else rf"(?P<{name[1]}>\$[a-z]\w*)", re.escape(_RC4)))


class _Table(dict):
    """A table, or the fields of an object. Keys that are texts are in lower case, and written says how the script spells them."""

    def __init__(self, pairs=(), ordered=True, exact=False):
        super().__init__()
        self.known, self.written, self.born, self.casts, self.nested = True, {}, next(_births), {}, False
        self.maybe = False  # Whether it stands for nothing or for several as well.
        self.ordered = ordered  # A plain table gives its keys back in no order that can be told.
        self.new = set()  # Keys that an uncertain block added.
        self.methods = {}  # Blocks that Add-Member made methods of the object.
        self.exact = exact  # Whether capital letters count, as in New-Object Hashtable.
        for key, value in pairs:
            self.put(key, value)

    @staticmethod
    def key(name):
        return name if type(name) is int else str(name).casefold()

    def at(self, name):
        """What stands behind a key, or at a place of an ordered table. None when that cannot be told."""
        if type(name) is int and name not in self and self.ordered and self.known and 0 <= name < len(self):
            return list(self.values())[name]
        key = self.key(name)
        return None if self.exact and self.written.get(key) != name else self.get(key)

    def put(self, name, value):
        key = self.key(name)
        if self.exact and self.written.get(key, name) != name:  # Two keys that differ only in capital letters.
            return self.forget()
        value = bytearray(value) if isinstance(value, bytes) else value  # Its bytes can change in place.
        self.nested = self.nested or isinstance(value, (_Table, _Builder, tuple, list))
        self.written.setdefault(key, name)
        self[key] = value
        return None

    def joined(self, other):
        """A new table with the entries of both. None when that cannot be told, or when both have the same key."""
        if not self.known or not other.known or self.exact or other.exact or self.keys() & other.keys():
            return None
        return _Table(((written[key], value) for table, written in ((self, self.written), (other, other.written))
                       for key, value in table.items()), self.ordered and other.ordered)

    def copied(self):
        """A table of its own with the same entries, casts and methods."""
        copy = _Table(((self.written[key], value) for key, value in self.items()), self.ordered, self.exact)
        copy.casts, copy.known, copy.maybe = dict(self.casts), not self.maybe, self.maybe
        copy.methods = self.methods.copied() if isinstance(self.methods, _Table) else dict(self.methods)
        return copy

    def listed(self, items):
        return list(items) if self.ordered or len(self) < 2 else _Unordered(items)

    def forget(self):
        self.clear()
        self.written.clear()
        self.known = False

    def doubt(self, name):
        """What stands behind one key may have changed, or the key may be new."""
        key = self.key(name)
        if self.exact or not self.known and key not in self:
            return self.forget()
        self.known = self.known and key in self and key not in self.new
        if key in self:
            self[key] = None
        return None


class _Growing(list):
    """An ArrayList or List of .NET. When it cannot be told it holds one unknown item."""

    def __init__(self, items=(), counts=False):
        super().__init__(items)
        self.known, self.born = True, next(_births)
        self.counts = counts  # Whether its method Add gives back the place, as that of an ArrayList does.

    def forget(self):
        self[:], self.known = [None], False


class _Builder:
    """A System.Text.StringBuilder. Its text is None when it cannot be told."""

    def __init__(self, text=""):
        self.text, self.born = text, next(_births)

    def forget(self):
        self.text = None


@dataclass
class _Step:
    """A statement that can change objects, as ps_change looks at it."""
    part: str
    visible: str  # With its texts and blocks blanked.
    own: int  # Where the variable stands that it assigns to.
    called: str  # The expression that it assigns, or all of it.
    alone: int  # Where a call stands that is all that it does.
    several: int  # Where the "=" of "$a.u, $b.u = 1, 2" ends.
    header: object  # Whether it is the head of a loop.
    adds: object  # Whether it calls Add-Member.
    reads: object  # Whether it only shows what it is given.
    guard: bool
    block: bool
    ran: object
    counts: object  # Where it counts a variable up or down inside of an expression.
    methods: object  # Names of the methods of the script's own classes.


def _is_object(value):
    return isinstance(value, (_Table, _Builder)) or isinstance(value, tuple) and value[:1] == ("instance",)


def _held(value):
    """The tables, objects and builders that a value is or holds."""
    seen, left = {}, [value]
    while left:
        item = left.pop()
        if isinstance(item, tuple) and item[:1] == ("instance",):
            item = item[2]
        if not isinstance(item, (_Table, _Builder, list)) or id(item) in seen:
            continue
        seen[id(item)] = item
        if isinstance(item, _Table):
            left.extend(item.values() if item.nested else ())
        elif isinstance(item, list) and not all(type(part) in (int, str) for part in item[:64]):
            left.extend(item)
    return [item for item in seen.values() if not isinstance(item, list) or isinstance(item, _Growing)]


class _Results(list):
    """What a block gives back. One that may give the one thing or the other gives nothing that is known."""
    chancy = False
    several = False  # Whether more than one thing in it can come at a time.
    said, blank = 0, False  # How often a statement gave something, and whether the last one gave something that is not known.
    open = False  # Whether there can be more in it than is known.

    def __iter__(self):
        return iter([None]) if self.chancy and len(_told(self)) > 1 else super().__iter__()


def _told(items):
    """The first different things that a block gives back, without the nothing of a failure."""
    found = []
    for item in list.__iter__(items):
        if len(found) < 5 and not (item is None or isinstance(item, str) and not item) and item not in found:
            found.append(item)
    return found


@lru_cache(maxsize=8)
def _ps_sets_fields(code):
    """Whether a script holds something that can change an object through the list of its fields. Asked for each statement, so it is kept."""
    return PS_SETS_FIELDS.search(code) is not None


@lru_cache(maxsize=32)
def _ps_outer(part):
    """The statement with its texts and the insides of its blocks blanked: a call in a block is not a call of the statement."""
    masked = list(_script_code(part, ".ps1", mask_strings=True))
    opened = []
    for at, char in enumerate(masked):
        if char == "{":
            opened.append(at)
        elif char == "}" and opened:
            start = opened.pop()
            if not opened:
                masked[start + 1:at] = " " * (at - start - 1)
    return "".join(masked)


# The signs that open and close what a statement holds, and those that do so inside of a text.
PS_NESTS = re.compile(r"""@'[ \t]*\r?\n.*?\n'@|'[^']*(?:''[^']*)*'|\x60.|@"[ \t]*\r?\n|["(){}]|@\{""", re.S)
PS_TEXT_NESTS = re.compile(r"""\x60.|""|\$\(|\n"@|\"""", re.S)


def _ps_visible(part):
    """The same, but with the code that stands in "$( )" of a text."""
    masked = _ps_outer(part)
    if '"' not in part or "$(" not in part:
        return masked
    chars, open_ends = list(masked), 0
    for text in PS_EXPANDED.finditer(part):
        at = text.start(1) if text[1] else text.end()
        while open_ends < 8 and (sign := PS_TEXT_NESTS.search(part, at, text.end())):  # PowerShell does not run a text whose "$(" stays open.
            at = sign.end()
            if sign[0] == "$(":
                end = _group_end(part, "(", ")", at - 1, text.end())
                if not end:
                    open_ends += 1
                    continue
                if not masked[at - 2:at].strip():
                    chars[at - 2:end] = "$(" + _ps_visible(part[at:end - 1]) + ")"
                at = end
    return "".join(chars[:len(part)])


# What a block stands behind that runs right where it is, in the variables around it.
PS_RUNS_HERE = re.compile(r"(?i)(?:\)|(?<![\w-])(?:else|do|try|catch|finally|begin|process|end|foreach|foreach-object|where|where-object|default|%|\?|\.))\s*$")


def _ps_set_inside(part):
    """The variables that code in "$( )", "@( )" or a table sets in blocks which run in the variables around it, as those of "if" do."""
    masked, opened, found = _script_code(part, ".ps1", mask_strings=True), [], set()
    for match in re.finditer(r"[$@]?[({]|[)}]|\$(\w+)\s*(?:(?:[-+*/%]|\?\?)?=(?!=)|\+\+|--)|(?:\+\+|--)\$(\w+)|(\bforeach\s*\(\s*)\$(\w+)", masked, re.I):
        if name := match[1] or match[2] or match[4]:
            if "" not in opened and opened[-1:] != ["@"] and {"$", "@"} & {*opened} and (match[4] or {"{", "@"} & {*opened}):  # In a table it is a key.
                found.add("$" + name.casefold())
            if match[4]:
                opened.append("(")
        elif match[0] in ")}":
            del opened[-1:]
        elif match[0][-1] == "{" and match[0] != "@{":
            before = masked[max(0, match.start() - 200):match.start()]
            here = PS_RUNS_HERE.search(before) and not re.search(r"(?i)\bfunction\s+[\w:-]+\s*(?:\([^()]*\))?\s*$", before)
            opened.append("{" if here else "")
        else:
            opened.append("$" if match[0] in ("$(", "@(") else "@" if match[0] == "@{" else "(")
    return found


def _ps_said(part):
    """The code in "$( )" of the texts of a statement, but not of the texts inside of its blocks."""
    # opened holds the signs that are open here, and where each began. others counts those that are no "(".
    found, opened, others, at = [], [], 0, 0
    while match := (PS_TEXT_NESTS if opened and '"' in opened[-1][0] else PS_NESTS).search(part, at):
        token, at = match[0], match.end()
        inside = opened[-1][0] if opened else ""
        if '"' in inside:
            if token == ('\n"@' if inside[0] == "@" else '"'):
                opened.pop()
                others -= 1
            elif token == "$(":
                opened.append(("(", at))
            elif token == '\n"@':  # Only a line break and the end of a plain text.
                opened.pop()
                others -= 1
        elif token[-1] in "({":
            opened.append(("(" if token == "@{" else token, at))  # A table is no block.
            others += token == "{"
        elif token[0] in '"@' and token[1:2] != "'":
            opened.append((token, at))
            others += 1
        elif token in ")}" and opened:
            sign, start = opened.pop()
            others -= sign != "("
            if token == ")" and others == 1 and '"' in opened[-1][0]:
                found.append(part[start:at - 1])
    return found


class Objects:
    """The part of the PowerShell reader that follows them."""

    classes = {}  # Of each class of the script: what its fields begin with, its static fields, and whether all was read.
    ps_repeats = False  # Whether the block that is read may run again, nobody knows how often.
    ps_doubted = None  # What an uncertain block has changed, to be forgotten when it ends.
    ps_loose = {}  # The objects that ps_let_go was given.
    ps_shuffled = False  # In a loop over the keys or values of a table without an order.
    ps_returned = None  # What the last "return" gave back.
    ps_pending = ()  # The variables that the statement counts, and what they hold behind it.
    ps_since = 0  # Only what is younger than this can change: an expression is read more than once.

    # Changes.

    def ps_forget(self, value):
        for item in _held(value):
            item.forget()

    def ps_let_go(self, value):
        """An object that is handed on to where it is not followed. A change of something unknown can be a change of it."""
        if value is not None and not isinstance(value, (str, int)):
            self.ps_loose = {**self.ps_loose, **{id(item): item for item in _held(value)}}

    def ps_forget_loose(self):
        for item in self.ps_loose.values():
            item.forget()
        self.ps_loose = {}

    def ps_forget_statics(self, kind=None):
        for name, (_, statics, _) in self.classes.items():
            if kind in (None, name):
                statics.forget()

    @contextmanager
    def ps_any_order(self, items):
        """One round of a loop over items without an order: what it assigns depends on which one came last."""
        if not isinstance(items, _Unordered):
            yield
            return
        before = self.ps_shuffled, self.ps_doubted
        self.ps_shuffled, self.ps_doubted = True, {}
        try:
            yield
        finally:
            self.ps_end_doubt()
            self.ps_shuffled, self.ps_doubted = before

    @contextmanager
    def ps_again(self, unknown):
        """One round of a loop, and whether it is unknown how many there are."""
        before, self.ps_repeats = self.ps_repeats, self.ps_repeats or bool(unknown)
        try:
            yield
        finally:
            self.ps_repeats = before

    def ps_doubt(self, holder, key=None):
        """Forget a variable, or a whole object, when the uncertain block ends."""
        if self.ps_doubted is None:
            self.ps_doubted = {}
        self.ps_doubted[id(holder), key] = holder, key

    def ps_end_doubt(self):
        for holder, key in (self.ps_doubted or {}).values():
            if key is None:
                holder.forget()
            elif isinstance(holder, _Table):
                holder.doubt(key)
            else:
                holder[key] = None
        self.ps_doubted = None

    def ps_changing(self, item, guard, block, field=None):
        """Whether a table or a builder can take a change now. Otherwise it is forgotten, or only the field that is known to change."""
        if guard or item.born < self.ps_since:
            item.forget() if field is None or item.born < self.ps_since else item.doubt(field)
            return False
        if block:
            self.ps_doubt(item, field)
            if field is not None and isinstance(item, _Table) and item.key(field) not in item:
                item.new.add(item.key(field))
        return True

    def ps_put(self, item, field, op, value, guard, block):
        """Give a field of a table or an object its value."""
        if isinstance(item, _Builder):
            if field == "length" and op == "=" and type(value) is int and item.text is not None and 0 <= value <= len(item.text):
                if self.ps_changing(item, guard, block):
                    item.text = item.text[:value]
            else:
                item.forget()
        elif type(field) not in (str, int):
            self.ps_forget(item)
        elif self.ps_changing(item, guard, block, field if isinstance(field, str) else None):
            if item.ordered and type(field) is int and field not in item:  # The place of an entry.
                if not 0 <= field < len(item):
                    return item.forget()
                field = list(item.written.values())[field]
            key = item.key(field)
            if op != "=" and not (op == "+=" and item.known and key not in item and isinstance(value, (str, int))):
                value = self.ps_sum(op, item.get(key), value)
            item.put(field, self.ps_cast(item.casts[key], value) if key in item.casts else value)
        return None

    def ps_sum(self, op, prior, value):
        """What "+=" and its like make of two values. None when that cannot be told."""
        if type(prior) is int and op in ("++", "--"):
            return prior + (1 if op == "++" else -1)
        if op == "+=" and type(prior) is int and isinstance(value, str):  # What stands there already decides how the two are added.
            value = _numbered(value)
        elif op == "+=" and isinstance(prior, str) and not isinstance(prior, _Char) and type(value) is int:
            value = str(value)
        if op in ("*=", "/=", "%="):
            try:
                value = _Value.multiplied(op[0], prior, value)
            except (_Unknown, TypeError):
                return None
            return value if type(value) is not int or abs(value) < 1 << 31 else None
        if type(prior) is int and type(value) is int:
            made = {"+=": prior + value, "-=": prior - value}.get(op)
            return made if made is not None and abs(made) < 1 << 31 else None
        if op == "+=" and isinstance(prior, _Table) and isinstance(value, _Table):
            return prior.joined(value)
        if op != "+=" or value is None or isinstance(prior, _Unordered) or isinstance(value, _Unordered):
            return None
        if isinstance(prior, str) and isinstance(value, str):
            return prior + value if self.world.within(len(prior) + len(value) <= self.ps_size) else None
        if isinstance(prior, (list, bytes, bytearray, range)):
            more = value if isinstance(value, (list, bytes, bytearray, range)) else [value]
            return [*prior, *more] if self.world.within(len(prior) + len(more) <= self.ps_size) else None
        return None

    def ps_holder(self, value, fields):
        """The table, object or builder behind these fields of a value. None when there is none or it cannot be told."""
        for field in fields:
            value = self.ps_member(value, "", field) if _is_object(value) else None
        if isinstance(value, tuple) and value[:1] == ("instance",):
            return value[2]
        return value if isinstance(value, (_Table, _Builder)) else None

    def ps_call_on(self, item, name, args, guard, block):
        """A method that changes a table or a builder. One that is not modeled leaves it unknown."""
        if None in (args[:1] if isinstance(item, _Table) else args):
            item.forget()
        if not self.ps_changing(item, guard, block):
            return None
        if isinstance(item, _Table):
            if name in ("add", "set_item") and len(args) == 2 and type(args[0]) in (str, int):
                if name == "set_item" or item.key(args[0]) not in item:  # Add refuses a key that is there.
                    item.put(*args)
            elif name == "remove" and len(args) == 1 and type(args[0]) in (str, int):
                if item.exact and item.written.get(item.key(args[0]), args[0]) != args[0]:
                    return None
                item.pop(item.key(args[0]), None)
                item.written.pop(item.key(args[0]), None)
            elif name == "clear" and not args:
                item.forget()
                item.known = True
            else:
                item.forget()
            return None
        if isinstance(item, _Growing):
            if any(isinstance(arg, (list, dict)) and id(item) in map(id, _held(arg)) for arg in args):
                item.forget()  # It would hold itself.
            elif name == "add" and len(args) == 1 and item.known:
                item.append(args[0])
            elif name == "insert" and len(args) == 2 and item.known and type(args[0]) is int and 0 <= args[0] <= len(item):
                item.insert(*args)
            elif name == "addrange" and len(args) == 1 and item.known and isinstance(args[0], list) and not isinstance(args[0], _Unordered):
                item.extend(args[0])
            else:
                item.forget()
            return None
        text, kinds = item.text, [type(arg) for arg in args]
        plain = len(args) == 1 and (isinstance(args[0], str) or kinds == [int])
        if text is None:
            return None
        if name in ("append", "appendline") and (plain or name == "appendline" and not args):
            text += "".join(map(str, args)) + ("\r\n" if name == "appendline" else "")
        elif name == "append" and len(args) == 2 and isinstance(args[0], str) and len(args[0]) == 1 and kinds[1] is int:
            text = text + args[0] * args[1] if self.world.within(0 <= args[1] <= self.ps_size) else None
        elif name == "clear" and not args:
            text = ""
        elif name == "insert" and len(args) == 2 and kinds[0] is int and isinstance(args[1], str) and 0 <= args[0] <= len(text):
            text = text[:args[0]] + args[1] + text[args[0]:]
        elif name == "remove" and kinds == [int, int] and 0 <= args[0] <= args[0] + args[1] <= len(text) and args[1] >= 0:
            text = text[:args[0]] + text[args[0] + args[1]:]
        elif name == "replace" and len(args) == 2 and args[0] and all(isinstance(arg, str) for arg in args):
            size = len(text) + text.count(args[0]) * (len(args[1]) - len(args[0]))
            text = text.replace(*args) if self.world.within(size <= self.ps_size) else None
        else:
            text = None
        fits = text is not None and self.world.within(len(text) <= MAX_BUILT) and self.world.spend(len(text) >> 4)
        item.text = text if fits else None
        return None

    def ps_member_added(self, rest, piped, guard, block):
        """Add-Member with a plain field or a method for one object. True when that is all it does."""
        value = r"""('[^']*'|"[^"]*"|\((?:[^()]|\([^()]*\))*\)|[^\s'"(-][^\s(]*)(?!\S)"""
        if (at := _ps_outer(rest).find("{")) >= 0 and rest[at - 1:at] not in ("@", "$"):
            self.names["$ps_block"] = "scriptblock", _group(rest[at:], "{", "}")[0]
            rest = f"{rest[:at]}$ps_block {_group(rest[at:], '{', '}')[1]}"
        alone = value.replace("('", "(?:'", 1)
        if first := re.match(rf"(?i)((?:\s*-(?:force|passthru|inputobject\s+{alone})(?=\s))+)(\s+[^\s-].*)", rest, re.S):
            rest = first[2] + first[1]
        rest = re.sub(rf"(?i)^\s*(noteproperty|scriptmethod|scriptproperty|aliasproperty)\s+{value}\s+{value}(?=\s*$|\s+-)", r" -MemberType \1 -Name \2 -Value \3", rest)  # By position.
        rest = re.sub(rf"(?i)^\s*{value}\s+{value}(?=\s*$|\s+-)", r" -NotePropertyName \1 -NotePropertyValue \2", rest)
        given = dict((name.casefold(), word) for name, word in
                     re.findall(r"(?i)-(membertype|type|name|value|notepropertyname|notepropertyvalue|inputobject)\s+" + value, rest))
        item = piped if piped is not None else self.ps_assigned(given.get("inputobject", "$null"))
        name = given.get("notepropertyname", given.get("name"))
        kind = given.get("membertype", given.get("type", "noteproperty")).casefold()
        force = re.search(r"(?i)-force\b", rest)
        if isinstance(item, _Table) and (several := re.match(r"(?i)\s*(?:-notepropertymembers\s+)?(@\{.*\}|\$\w+)\s*(?:-(?:force|passthru|inputobject\s+\$\w+)\s*)*$", rest, re.S)):
            fields = self.ps_assigned(several[1])
            if not isinstance(fields, _Table) or not fields.known:
                return False
            for key, value in fields.items():
                if key not in item or force:
                    self.ps_put(item, fields.written[key], "=", value, guard, block)
            return True
        if not isinstance(item, _Table) or not name or kind not in ("noteproperty", "scriptmethod", "scriptproperty", "aliasproperty"):
            return False
        name, value = (word if word[:1] not in "'\"$(" else self.ps_assigned(word)
                       for word in (name, given.get("notepropertyvalue", given.get("value", "$null"))))
        if not isinstance(name, str) or kind == "scriptmethod" and not (isinstance(value, tuple) and value[0] == "scriptblock"):
            return False
        if kind == "scriptmethod":
            item.methods[name.casefold()] = value[1]
            self.classes = {**self.classes, "#added": (({}, {}), _Table(), True)}  # From here on calls of methods are looked at.
            return True
        value = value if kind == "noteproperty" else None
        if item.key(name) not in item or force:  # Without -Force a field that is there stays.
            self.ps_put(item, name, "=", value, guard, block)
        return True

    def ps_perhaps(self, code):
        """Forget what a block changes that may have run, such as the one behind catch."""
        for name in {match[0].casefold() for match in re.finditer(r"\$\w+", code)}:
            if re.search(rf"(?i){re.escape(name)}\b[^=;\n]*?(?:[-+*/%]?=(?!=)|\+\+|--|\()", code):
                if _is_object(self.names.get(name)):
                    self.ps_forget(self.names[name])
                elif re.search(rf"(?i){re.escape(name)}\s*(?:[-+*/%]?=(?!=)|\+\+|--)", code):
                    if name in self.names:
                        self.ps_was(name, self.names[name])
                    self.names[name] = None

    def ps_was(self, name, value):
        """A variable that can hold something else by now. The report shows what it held."""

    def ps_change(self, part, assignment, guard, block, piped=None, ran=()):
        """Follow what a statement does to objects in other ways than PS_ASSIGN takes: calls of methods, "$l[0].u = 1"
        and "[Name]::u = 1". Exact where the call is all that the statement does. Otherwise the object is forgotten.

        ran holds the calls of the script's own classes that were followed already."""
        visible = _ps_visible(part)
        adds = re.search(r"(?i)\badd-member\b", visible)
        self.ps_change_names(part, visible)
        reads = PS_READING.match(visible)  # What it is given stays as it is.
        if adds and self.ps_member_added(part[adds.end():], piped, guard, block):
            return
        each = PS_EACH_CALL.match(visible)
        if adds or each and not all(isinstance(item, _Table) and item.key(each[1]) in item for item in (piped if isinstance(piped, list) else [piped])):
            self.ps_forget(piped)
        elif not reads:
            self.ps_let_go(piped)
        several = re.match(r"[^=(){}]*=(?!=)", visible)  # "$a.u, $b.u = 1, 2".
        methods = {name.rpartition(".")[2].partition("/")[0] for name in self.functions if name.startswith("[")} if self.classes else ()
        step = _Step(part, visible, *((assignment.start(2), assignment[5].strip()) if assignment else (-1, part)),
                     alone=re.match(r"\s*(?:\[void\]|\$[\w.]+\s*=(?!=))?[\s(]*", visible).end(),
                     several=several.end() if several and "," in several[0] else 0,
                     header=re.match(r"(?i)\s*for\b", visible), adds=adds, reads=reads, guard=guard, block=block, ran=ran,
                     counts=self.ps_counts(visible), methods=methods)
        if "tostring" in step.methods:
            self.ps_change_by_text(step)
        lost = False  # Whether something unknown was changed.
        for root in PS_ROOT.finditer(visible):
            lost = self.ps_change_root(step, root) or lost
        lost = self.ps_change_group(step) or lost
        self.ps_change_array(visible, part)
        if self.classes and (re.search(r"\$\w+\s*::\s*\w+\s*[-+]?=(?!=)", visible) or any(
                kind[1].casefold() in self.classes for kind in re.finditer(r"\[(\w+)\](?=\s*(?:[).,;|]|$))", visible))):
            self.ps_forget_statics()  # The type itself is handed on.
        if lost:
            self.ps_forget_loose()
        if step.counts and not PS_TESTS.match(visible) and not PS_COUNTS.fullmatch(step.called):
            self.ps_pending = [*self.ps_pending, *self.ps_count(part, guard, block, step.own)]

    @staticmethod
    def ps_counts(visible):
        """Where a statement counts a variable up or down, as in "$a[$i++]". Between the arguments of a command that is only text."""
        command = re.match(r"(?i)\s*(?!(?:return|if|while|do|for|foreach|switch|until)\b)[a-z]", visible)
        return {at for match in PS_COUNTS.finditer(visible) if (at := match.start(1 if match[1] else 2)) >= 0
                and not (command and visible.count("(", 0, at) <= visible.count(")", 0, at))}

    def ps_count(self, text, guard, block, own=-1):
        """What the variables that an expression counts hold when it is done: their scope, name and value."""
        visible, found = _ps_visible(text), {}
        places, given = self.ps_counts(visible), re.match(r"(\$\w+)\s*[-+*/%]?=", visible[own:]) if own >= 0 else None
        for match in PS_COUNTS.finditer(visible):
            name, at = (match[1] or match[2]).casefold(), match.start(1 if match[1] else 2)
            if at in places and at != own and not (given and given[1].casefold() == name):  # "$i = $a[$i++]" keeps what it is given.
                told = not re.search(r"(?i)-(?:and|or)\b|\?|\|\||&&", visible[:at]) and not (
                    "," in visible and len(re.findall(re.escape(name) + r"(?!\w)", visible, re.I)) > 1)
                value = found.get(name, self.names.get(name))
                found[name] = value + (1 if "++" in match[0] else -1) if told and type(value) is int and not guard else None
        for name in found if block and not guard else ():
            self.ps_doubt(self.names, name)
        return [(self.names, name, value) for name, value in found.items()]

    def ps_settle(self, counted=()):
        """Give the variables that the last statement counted what they hold now."""
        for names, name, value in (*self.ps_pending, *counted):
            names[name] = value
        self.ps_pending = []

    def ps_change_names(self, part, visible):
        """Forget the variables that commands change, such as Clear-Variable or a Set-Variable inside of an expression."""
        for reset in PS_RESETS.finditer(part):
            if visible[reset.start():reset.start() + 1].strip():
                name = "$" + (reset[1] or reset[2] or reset[3]).casefold()
                self.names[name] = None
                if re.match(r"(?i)r|del", reset[0]):  # One that is made anew has no type yet.
                    self.names[("$type", name)] = None
        if ("$(" in visible or "@(" in visible or "@{" in visible) and "{" in visible:
            for name in _ps_set_inside(part):
                self.names[name] = None
        found = {"$" + setting[1].casefold(): setting[2] and setting[2][1:-1] for setting in PS_SETS_INSIDE.finditer(part)
                 if visible[setting.start():setting.start() + 1].strip() and visible[:setting.start()].rstrip()[-1:] in ("(", ";", "=")}
        # Obfuscators set $OFS and put it back in one expression.
        self.names.update({name: None for name, value in found.items() if name != "$ofs" or value != self.names.get(name, " ")})

    def ps_change_by_text(self, step):
        """Text that holds an object calls its method ToString, which can change it."""
        for name in {match[1].casefold() for text in (step.visible, *(text[1] or "" for text in PS_EXPANDED.finditer(step.part)))
                     for match in re.finditer(r"(\$\w+)(?!\w|\s*\.)" if text is step.visible else r"(\$\w+)", text)}:
            if isinstance(value := self.names.get(name), tuple) and value[:1] == ("instance",):
                self.ps_forget(value)
                self.ps_forget_statics()

    def ps_change_root(self, step, root):
        """What the statement does to one variable, or to a static member of a class. True when something unknown was changed."""
        part, visible, lost = step.part, step.visible, False
        start, end = root.start() + len(root[1] or ""), root.end()
        name = re.sub(r"[{}]|\b\w+:", "", root[0][start - root.start():].casefold())
        if root[2]:
            kind = root[2].casefold()
            if kind not in self.classes:
                return False
            if call := re.compile(r"\s*\(").match(visible, end):
                close = _group_ends(visible, "(", ")").get(call.end() - 1) or call.end() + 1
                if part[start:close] in step.ran or part[start:] == step.called and self.ps_method_call(step.called):
                    return False
                self.ps_forget_statics()
                return True
            value, steps = self.classes[kind][1], [(root[3], "", start, end)]
        else:
            value, steps = self.names.get(name) if name != "$args" else list(self.arguments) or None, []
        while found := PS_STEP.match(visible, end):
            opened = "(" if found[2] else "[" if found[0].endswith("[") else ""
            begin, end = end, found.end()
            if opened:
                close = _group_ends(visible, opened, ")" if opened == "(" else "]").get(end - 1) or end + 1
                if not self.world.spend(close - end):
                    break
                end = close
            steps.append((found[1], opened, begin, end))
        changes = PS_CHANGES.match(visible, end)
        if steps and (steps[-1][0] or "").casefold() in ("properties", "members") and end == len(visible.rstrip()):
            if _ps_sets_fields(self.ps_code or ""):
                self.ps_forget(value)  # The fields themselves are handed on.
            return False
        if self.classes and value is not None and any(opened != "(" and (method or "").casefold() in ("psobject", *step.methods)
                                                      for method, opened, _, _ in steps) and (steps[-1][0] or "").casefold() != "copy":
            self.ps_forget(value)  # A method that is handed on.
            self.ps_forget_statics()
            lost = True
        if type(value) is dict and changes and [method.casefold() for method, *_ in steps] == ["value"] and isinstance(value.get("name"), str):
            self.names["$" + value["name"].casefold()] = None  # What Get-Variable gave.
        if root[1] or step.adds:
            self.ps_forget(value)
            if root[1] and not steps:
                self.names[name] = None
            return lost
        if not steps:
            if re.fullmatch(r"\$\w+(?:\+\+|--)|\+\+\s*\$\w+", step.called):
                pass  # "$a = $b++", which ps_assignment_value follows.
            elif start in step.counts and start != step.own:
                pass  # It changes when the statement is done.
            elif (changes or start < step.several or visible[max(0, start - 20):start].rstrip().endswith(("++", "--"))) and start != step.own and not step.header:
                self.names[name] = None  # An assignment inside of an expression.
            elif (part[start:end] != step.called or "[ref]" in part[:start].casefold()) and not step.reads:
                self.ps_let_go(value)
            return lost
        if (isinstance(value, _Table) and value.nested or isinstance(value, list) or isinstance(value, tuple) and value[0] == "instance"
                ) and not (not changes and all(opened != "(" for _, opened, _, _ in steps)  # A text or a number was read.
                           and isinstance(self.ps_assigned(part[start:end]), (str, int))):
            self.ps_let_go([item for item in _held(value) if item is not (value[2] if isinstance(value, tuple) else value)])
        lost = self.ps_change_by_calls(step, value, start, steps, bool(root[2])) or lost
        before = visible[max(0, start - 20):start].rstrip().endswith(("++", "--"))
        if not (changes or before or start < step.several) or start == step.own:
            return lost
        method, opened, begin, _ = steps[-1]
        holder = value if root[2] and len(steps) == 1 else self.ps_holder(self.ps_assigned(part[start:begin]), ())
        if holder is None:
            self.ps_invalidate(self.ps_assigned(part[start:begin]))
            self.ps_forget(value)
            return lost or value is None
        if changes and changes[1] and not start and not opened and not method.startswith("$") and method:
            self.ps_put(holder, method, changes[1], self.ps_assigned(part[changes.end():]), step.guard, step.block)
        else:
            holder.forget()
        return lost

    def ps_change_by_calls(self, step, value, start, steps, static):
        """The methods that the statement calls on a variable or on what it holds. True when something unknown was changed."""
        part, visible, end, lost, told = step.part, step.visible, steps[-1][3], False, 0
        for method, opened, begin, close in steps:
            method = (method or "").casefold()
            if opened != "(" or method in PS_LOOKS and method not in step.methods:
                continue
            if begin == steps[0][2] and not static:
                owner = value
            elif told < 0 or not self.world.within(told < 200):  # What is not known gives nothing that is.
                owner = None
            else:
                owner = self.ps_assigned(part[start:begin])
                told = -1 if owner is None else told + 1
            if isinstance(owner, tuple) and owner[:1] == ("instance",):
                if part[start:close] in step.ran or part[start:] == step.called and self.ps_method_call(step.called):
                    continue
                self.ps_forget(owner)
                self.ps_forget_statics()
                lost = True
            elif isinstance(owner, _Table) and method in owner.methods:
                pass  # Its block says what it changes, and it is followed.
            elif isinstance(owner, (_Table, _Builder, _Growing)):
                if start == step.alone and re.fullmatch(r"[\s);]*", visible[end:]):
                    given = part[visible.index("(", begin):close]
                    args = _call_values(given, ".ps1", self) if given.strip("() \t\r\n") else []
                    self.ps_call_on(owner, method, args, step.guard, step.block)
                else:
                    owner.forget()
            elif isinstance(owner, (list, bytearray)) and method in PS_ALTERS:
                self.ps_invalidate(owner)
                self.ps_forget(value)
            elif method in ("write", "writeasync", "writebyte", "setlength") and start != step.alone:
                self.ps_invalidate(owner)  # A stream, for which a statement of its own is followed.
            elif owner is None:
                self.ps_forget(value)
                lost = lost or method in step.methods or method in PS_ALTERS and value is None
        return lost

    def ps_change_group(self, step):
        """Changes of what a group gives back. True when something unknown was changed."""
        lost = False
        for group in PS_GROUP_CHANGES.finditer(step.visible):
            if not group[1] or group[1].casefold() in PS_ALTERS or group[1].casefold() in step.methods:
                lost = True
                if self.functions:  # A function can give back any object.
                    self.ps_forget([value for value in self.names.values() if _is_object(value)])
                # "(Get-Variable u).Value = 1" and "(Get-Item variable:u).Value = 1". No other group reaches a variable by its name.
                for reach in re.finditer(r"(?i)(?<![\w$-])(?:get-variable|gv)\b|(?<![\w$])variable:", step.part):
                    if not step.visible[reach.start():reach.end()].strip() and step.part[reach.start() - 1:reach.start()] not in ("'", '"'):
                        continue
                    told = re.sub(r"\$(?:\{[^{}]*\}|\w[\w:]*)", lambda m: f" {self.names.get(m[0].casefold())} ", re.match(r"[^)]*", step.part[reach.end():])[0])
                    self.names.update({"$" + word: None for word in re.findall(r"\w+", told.casefold()) if "$" + word in self.names})
        return lost

    def ps_change_array(self, visible, part):
        """Methods of .NET that change the array that they are given."""
        if PS_ARRAY_CHANGES.search(visible) and not PS_REVERSED.fullmatch(visible.strip()):
            for word in re.finditer(r"\$\w+(?:\s*\.\s*\w+(?!\w|\s*\())*", visible):
                if isinstance(value := self.ps_assigned(part[word.start():word.end()]), (list, bytearray)):
                    self.ps_invalidate(value)
        for call in PS_NET_CALL.finditer(visible) if "$" in visible else ():
            kind, method = (call[1] or call[3] or "").casefold(), (call[2] or "new").casefold()
            if kind in self.classes or re.fullmatch(r"(?:system\.)?(?:array|buffer)", kind) or method == "copyto":
                continue  # Followed elsewhere.
            if kind:
                if PS_NET_TYPE.match(kind) and method != "fill" and not kind.endswith("marshal"):
                    continue
            elif PS_ONLY_READS.fullmatch(method):
                continue
            start = re.compile("[ ,]*").match(part, call.end()).end() if call[3] else call.end()
            end = _group_ends(visible, "(", ")").get(start, 0) if visible[start:start + 1] == "(" else len(part) + 1 if call[3] else 0
            inside = part[start + (visible[start:start + 1] == "("):end - 1] if end else ""
            if not self.world.spend(len(inside)):
                break
            for at, given in enumerate(_commas(inside, ".ps1") if "$" in inside else ()):
                name = re.fullmatch(r"[\s(,@]*(?:\[[\w.\[\]]+\]\s*)?(\$[\w:]+(?:\.\w+)*)[\s)]*", given)
                value = self.ps_assigned(name[1]) if name else None
                if not isinstance(value, (list, bytearray, bytes)) or kind.endswith("marshal") and method == "copy" and at != 1:
                    continue
                if method == "getbytes" and at != 3 and (not isinstance(value, bytearray) or re.search(
                        r"(?i)encoding[^;|]*$", visible[max(0, call.start() - 100):call.start()])):
                    continue  # The letters of a text.
                owner = re.search(r"(\$\w+(?:\.\w+)*)\s*$", part[max(0, call.start() - 100):call.start()]) if not kind else None
                owner = self.ps_assigned(owner[1]) if owner else None
                if not isinstance(owner, tuple) or owner[:1] not in (("scriptblock",), ("instance",)):  # These are followed.
                    self.ps_invalidate(value)

    def ps_class_calls(self, part, guard, depth):
        """Run the calls of the script's own classes that stand inside a larger expression, the innermost first, and put a variable
        with the answer in their place. Gives the statement, the calls that were run, and how the last one ended."""
        ran, ended = set(), None
        if not self.classes or re.match(r"(?i)\s*(?:while|do|for|class|function|filter|enum)\b", part):
            return part, ran, ended
        for number in range(16):
            visible, found = _ps_visible(part), None
            called = re.sub(r"(?i)^\s*(?:\[[\w.\[\]]+\]\s*)?(?:\$[\w:.]+\s*=(?!=)|return\b)?\s*", "", part)
            for match in PS_CLASS_CALL.finditer(visible):
                kind = (match[1] or match[2] or "").casefold()
                if kind and kind not in self.classes:
                    continue
                opened = match.start() if match[1] else match.end()
                end = opened + visible[opened:].index("(") + len(_group(visible[opened:], "(", ")")[0]) + 2
                start, stop = (match.start() + 1, end - 1) if match[1] else (match.start(), end)
                text = part[start:stop].strip()
                if text in ran or text == called or found and found[1] < end or not self.ps_method_call(text):
                    continue
                found = match.start(), end, text
            if not found:
                break
            start, end, text = found
            name = f"$ps_answer{depth}_{number}"
            # What stands behind "-and" or in the other arm of a choice may not run.
            chancy = guard or bool(re.search(r"(?i)-(?:and|or)\b|\?|\|\||&&|\}", visible[:start]))
            ended = (yield from self.powershell(f"{name}={text}", chancy, depth + 1)) or ended
            ran.add(text)
            if self.names.get(name) is not None:
                part = part[:start] + name + part[end:]
                part = re.sub(rf"(?<![\w$)\]])\(\s*({re.escape(name)})\s*\)", r"\1", part)
        return part, ran, ended

    # What -match found.

    def ps_matched(self, found):
        """Keep what -match found as $Matches. None when that cannot be told."""
        if self.ps_quiet():
            return
        if found is None:
            self.names["$matches"] = None
            return
        groups = {**dict(enumerate((found[0], *found.groups()))), **found.groupdict()}
        if self.ps_guard:
            self.ps_doubt(self.names, "$matches")
        self.names["$matches"] = _Table(((name, item) for name, item in groups.items() if item is not None), ordered=False)

    def ps_json(self, text):
        """What ConvertFrom-Json makes of a text: tables, lists and plain values."""
        if not isinstance(text, str) or not self.world.spend(len(text)):
            return None

        def number(digits):
            return int(digits) if len(digits) < MAX_NUMBER // 4 else None

        try:
            return json.loads(text, object_pairs_hook=_Table, parse_int=number, parse_float=lambda _: None,
                              parse_constant=lambda _: None)
        except (ValueError, RecursionError):
            return None

    # Classes.

    def ps_class(self, part, body):
        """Keep the methods of a class like functions, so that a call of one runs what stands in it."""
        if not (declared := re.match(r"(?i)class\s+(\w+)(?:\s*:\s*(\w+))?", part)):
            return
        kind, base = declared[1].casefold(), (declared[2] or "").casefold()
        fields, casts, statics, known, methods = {}, {}, _Table(), True, {}
        if base in self.classes:
            fields, casts = map(dict, self.classes[base][0])
            statics.known = False  # A static field of the first class is shared, which is not modeled.
            # What a constructor of the first class does to the object is not followed.
            known = self.classes[base][2] and not any(name.startswith(f"[{base}]::new/") and entry[0] for name, entry
                                                      in self.functions.items())
            for name, entry in list(self.functions.items()):
                if name.startswith(f"[{base}].") or name.startswith(f"[{base}]::") and "::new/" not in name:
                    self.functions[f"[{kind}]" + name.partition("]")[2]] = entry

        pieces, starts = [], []  # starts is code that runs when an object is made or a method is called.
        for before, piece in self.world.limit(_statements(body, ".ps1"), MAX_SCRIPT_LINES):
            # The braces of a method can stand on the next line, and so can what an attribute belongs to.
            if pieces and (before in ("|", "||", "&", "&&") or piece.startswith("{") or re.fullmatch(r"\[[^$]*\]", pieces[-1])):
                pieces[-1] += (before if before.strip() else " ") + piece
            else:
                pieces.append(piece)
        for piece in pieces:
            while piece := piece.strip():
                static, typed, rest = False, "", piece
                while word := re.match(r"(?i)(?:(static)|hidden)\b\s*|\[", rest):
                    static = static or bool(word[1])
                    if word[0] == "[":
                        typed, rest = _group(rest, "[", "]")
                        starts += [f"& {typed[typed.index('{'):].rstrip(' )')}"] if "{" in typed else []
                    else:
                        rest = rest[word.end():]
                    rest = rest.lstrip()
                cast = typed.strip().casefold().removeprefix("system.")
                if field := re.fullmatch(r"\$(\w+)\s*(?:=(.*))?", rest, re.S):
                    start = field[2] or {"int": "0", "string": "''", "bool": "$false"}.get(cast, "$null")
                    value = self.ps_assigned(start)
                    starts += [f"${field[1]} = {start}"] if value is None else []
                    if static:
                        statics.put(field[1], value)
                    else:
                        fields[field[1]] = start
                    if cast in ("int", "int32", "byte", "string", "char"):
                        (statics.casts if static else casts)[field[1].casefold()] = f"[{cast}]"
                    break
                method = re.match(r"(\w+)\s*(?=\()", rest)
                params, tail = _group(rest[method.end():], "(", ")") if method else ("", "")
                for param in _commas(params, ".ps1"):
                    default = re.search(r"(\$\w+)\s*=(?!=)(.+)", param, re.S)
                    starts += [f"{default[1]} = {default[2]}"] if default and self.ps_assigned(default[2]) is None else []
                if chained := re.match(r"(?i)\s*:\s*(?:base|this)\s*(?=\()", tail):
                    given, tail = _group(tail[chained.end():], "(", ")")
                    known = False
                    starts += [f"$given = {value}" for value in _commas(given, ".ps1") if value.strip()]
                if not tail.lstrip().startswith("{"):  # Not understood, so it only counts as code that may run.
                    starts.append(piece)
                    known = self.world.within(False)
                    break
                inside, piece = _group(tail.lstrip(), "{", "}")
                name, entry = method[1].casefold(), [inside, False, f"({params})"]
                if static and name == kind:  # It runs before the class is first used.
                    starts.append(inside)
                    statics.known = False
                    continue
                taken = len(list(_commas(params, ".ps1"))) if params.strip() else 0
                name = f"[{kind}]" + ("::new" if name == kind else "::" + name if static else "." + name) + f"/{taken}"
                methods.setdefault(name, []).append(entry)
        for at, code in enumerate(starts):
            self.functions[f"[{kind}]?{at}"] = [code, False, ""]
        if not statics.known:
            statics.forget()
        if not any(name.startswith(f"[{kind}]::new/") for name in methods):
            methods[f"[{kind}]::new/0"] = [["", True, "()"]]
        for name, entries in methods.items():  # Two of one name that take as many values cannot be told apart.
            self.functions.pop(name, None)
            self.functions.update({name + "+" * at: entry for at, entry in enumerate(entries, len(entries) > 1)})
        self.classes = {**self.classes, kind: ((fields, casts), statics, known)}

    def ps_method_call(self, text):
        """The method of a class that a statement calls, and the values it is given. None when it is not only that."""
        if not self.classes:
            return None
        if match := re.match(r"(?i)new-object\s+(?:-typename\s+)?(\w+)(?:\s+-(?:argumentlist|args))?(?=[\s(]|$)", text):
            name, rest = f"[{match[1].casefold()}]::new", text[match.end():].strip().removeprefix("@")
            rest = rest if rest.startswith("(") else f"({rest})"
        elif match := re.match(r"\s*(\[\w+\]\s*::\s*\w+)\s*(?=\()", text):
            name, rest = re.sub(r"\s+", "", match[1].casefold()), text[match.end():]
        elif match := re.match(r"(\$\w+(?:\.\w+)*)\.(\w+)\s*(?=\()", text):
            owner, rest = self.ps_assigned(match[1]), text[match.end():]
            added = owner.methods.get(match[2].casefold()) if isinstance(owner, _Table) else None
            if added is None and (not isinstance(owner, tuple) or owner[0] != "instance"):
                return None
            name = f"[{owner[1] if added is None else f'#{owner.born}'}].{match[2].casefold()}"
        else:
            return None
        inside, tail = _group(rest, "(", ")")
        name += f"/{len(list(self.world.limit(_commas(inside, '.ps1'), MAX_TOKENS))) if inside.strip() else 0}"
        if name[1] == "#":
            self.functions[name] = [added, True, ""]
        return (name, rest) if name in self.functions and not tail.strip() else None

    def ps_object(self, name, text):
        """What $this stands for while a method runs. A constructor gets a new object with the values that its class gives."""
        kind, _, method = name[1:].partition("]")
        if method.startswith("."):
            return self.ps_assigned(re.match(r"\$\w+(?:\.\w+)*(?=\.\w+\s*\()", text)[0])
        if not method.startswith("::new/"):
            return None
        (fields, casts), _, known = self.classes[kind]
        made = _Table((field, self.ps_assigned(start)) for field, start in fields.items())
        made.casts = casts
        if not known:
            made.forget()
        return "instance", kind, made

    # Streams and ciphers.

    def ps_rc4(self, code, args):
        """What the block that decrypts RC4 gives back, worked out at once. None when it is another block."""
        found = PS_RC4.fullmatch(re.sub(r"\s+", "", code).casefold().replace("foreach-object", "%").replace(";}", "}").strip(";")) if len(code) < 600 else None
        if not found or len(args) != 2 or not all(isinstance(arg, (list, bytes, bytearray)) and arg for arg in args) or any(
                found[name] in self.names for name in "jih") or len({*found.groups()}) < 6:
            return None
        data, key = args
        if not all(type(item) is int and 0 <= item < 256 for item in (*data, *key)) or not self.world.spend(len(data) * 8):
            return None
        state, last = list(range(256)), 0
        for at in range(256):
            last = (last + state[at] + key[at % len(key)]) % 256
            state[at], state[last] = state[last], state[at]
        at, last, made = 0, 0, []
        for byte in data:
            at = (at + 1) % 256
            last = (last + state[at]) % 256
            state[at], state[last] = state[last], state[at]
            made.append(byte ^ state[(state[at] + state[last]) % 256])
        return made

    def ps_copy_loop(self, loop, guard):
        """Apply a loop that does nothing else than copy one stream to another piece by piece. True when it was one."""
        plain = re.sub(r";+", ";", re.sub(r"[ \t]+", "", re.sub(r"[\r\n]+", ";", loop.strip().casefold())))
        found = next((match for shape in PS_COPY_LOOPS if (match := shape.fullmatch(plain.strip(";").replace(");{", "){").replace("};while", "}while")))), None)
        if found is None:
            return False
        copy = f"{found['s']}.CopyTo({found['d']})"
        if not (self.ps_stream_call(copy, guard) or self.ps_side_method(copy, guard)):
            return False
        self.names[found["n"]], self.names[found["b"]] = None if guard else 0, None
        return True
