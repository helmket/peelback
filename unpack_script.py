"""What a batch, PowerShell, VBScript or JScript file or a command line starts, read without running it."""

import base64
from itertools import islice
import ntpath
import re
from subprocess import list2cmdline

from unpack_batch import BatchFiles, CMD_RUNS, _forfiles_runs
from unpack_powershell import PowerShell, _powershell_code
from unpack_shell import MAX_SCRIPT, MAX_SCRIPT_LINES, MAX_SCRIPT_STARTS, MODELED_TOOLS, READ_METHODS, Shell, UTF16_BOM
from unpack_shell import World, _branches, _call_values, _commas, _group, _method_command, _script_code, _script_string
from unpack_shell import _statements, _unknown_start, _unread_target, _value
from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, MAX_SHELLS, POWERSHELL_RUNS, _stem, shell_path, split_command_line
from unpack_start import start_target

SCRIPT_STARTS = re.compile(r"\.(run|exec|shellexecute|create)\b", re.I)  # Methods of WScript.Shell, Shell.Application and WMI.
SCRIPT_CALLS = re.compile(SCRIPT_STARTS.pattern + r"|\.(copy|move|delete|create)(file|folder)\b", re.I)
UNKNOWN_METHOD = r"(?:\.|::)(\w+)(?=\s*\(|[ \t])"
VBS_ENTER, VBS_LEAVE = object(), object()


class _Shell(BatchFiles, PowerShell, Shell):
    def follow(self, command, doubtful, folder):
        """What a program that a script starts runs in turn."""
        return command_contexts(command, self.world, folder, self.level + 1, doubtful or self.doubtful)


def command_steps(command, *world):
    """Yield commands and whether their execution is uncertain."""
    return ((part, doubtful) for part, doubtful, _ in command_contexts(command, World(*world)))


def _commands(steps, world, doubtful=False):
    """Keep the emitted commands within the Windows command line limit."""
    for command, guard, cwd in steps:
        limit = MAX_SCRIPT if command.casefold().startswith("powershell register-scheduledtask ") else MAX_COMMAND_LINE
        world.within(len(command) <= limit)
        yield command[:limit], doubtful or guard, cwd


def command_contexts(command, world, cwd="", depth=0, doubtful=False):
    """Yield commands, uncertainty and the directory at each invocation."""
    yield from _commands(_command_contexts(command, world, cwd, depth, doubtful), world)


def _command_contexts(command, world, cwd, depth, doubtful):
    command = command.strip()
    world.within(len(command) <= MAX_COMMAND_LINE)
    command = command[:MAX_COMMAND_LINE]
    if not command:
        return
    if not world.within(depth < MAX_SHELLS):
        yield _unknown_start(command), True, cwd
        return
    inner, folder = start_target(command)
    # PowerShell's own reader expands the lists and variables that the short way leaves as they are.
    if inner != command and _stem(split_command_line(inner)[0]) in MODELED_TOOLS and not (
            POWERSHELL_RUNS.match(command) and _unread_target(inner)):
        current = shell_path(folder, cwd) if folder else cwd
        if current and folder and world.state(current, world.directory(current), directory=True) is not True:
            current = None
        yield from command_contexts(inner, world, current, depth + 1, doubtful or current is None)
        return
    shell = CMD_RUNS.match(command)
    if shell:
        rest = command[shell.end():].strip()
        plain = rest.count('"') == 2 and not re.search(r"[&<>()@^|]", rest) and "/s" not in shell[1].lower()
        if rest.startswith('"') and not plain:
            before, _, after = rest[1:].rpartition('"')
            rest = before + after
        delayed = shell[1].casefold().rfind("/v:on") > shell[1].casefold().rfind("/v:off")
        for part, guard, folder in _Shell(world, cwd=cwd, delayed=delayed, doubtful=doubtful).batch(rest):
            yield from command_contexts(part, world, folder, depth + 1, doubtful or guard)
        return
    shell = POWERSHELL_RUNS.match(command)
    if shell:
        kind, code = _powershell_code(command[shell.end():].strip())
        reader = _Shell(world, cwd=cwd, doubtful=doubtful)
        reader.level = depth
        if kind == "encodedcommand":
            try:
                code = base64.b64decode(code.split(None, 1)[0].strip("\"'"), validate=True).decode("utf-16le")
            except (ValueError, IndexError):
                yield _unknown_start(command), True, cwd
                return
            yield from _commands(reader.powershell(_script_code(code, ".ps1")), world, doubtful)
        elif kind == "file":
            target = split_command_line(code)[0]
            if target.casefold().endswith(".ps1"):
                yield "powershell -File " + code, doubtful, cwd
            elif "$" in target or "%" in target:
                yield _unknown_start(command), True, cwd
        elif code == "-":
            yield _unknown_start(command), True, cwd  # The code comes from another program.
        else:
            if len(code) >= 2 and code[0] == code[-1] == '"':
                code = code[1:-1]
            yield from _commands(reader.powershell(_script_code(code, ".ps1")), world, doubtful)
        return
    program, *args = split_command_line(command)
    tool = _stem(program)
    if tool in ("wmic", "forfiles"):
        options = [arg.casefold() for arg in args]
        created = tool == "wmic" and {"process", "win32_process"} & set(options) and next(
            (at + 2 for at in range(len(options)) if options[at:at + 2] == ["call", "create"]), 0)
        if created:
            target = args[created] if len(args) > created else ""
        elif tool == "forfiles":
            target = next((arg for flag, arg in zip(options, args[1:]) if flag == "/c"), "")
            target = re.sub("0x22", '"', target, flags=re.I)
        else:
            target = ""
        if target:
            remote = any(option.startswith("/node:") for option in options)
            runs = _forfiles_runs(target, args, world, cwd) if tool == "forfiles" else ((target, cwd),)
            for line, folder in runs:
                yield from command_contexts(line, world, folder, depth + 1, doubtful or remote or tool == "forfiles")
        elif created:
            yield _unknown_start(command), True, cwd
        return
    if tool == "certutil" and _Shell(world, cwd=cwd).certutil(command, doubtful):
        return
    if re.match(r'(?:"[^"]*?|[^"\s]*?)\bschtasks(?:\.exe)?"?\s', command, re.I):
        # SCHTASKS reads quotes inside the quotes of /tr as quotes around the program.
        command = re.sub(r"""(/tr\s+")(?:'([^'"]*)'|\\"([^"\\]*(?:\\(?!")[^"\\]*)*)\\")""",
                         lambda m: m[1] + (m[2] or m[3] or ""), command, flags=re.I)
    world.unknown_command(inner, shell_path(folder, cwd) if folder else cwd)
    yield command, doubtful, cwd


def command_parts(command, exists=lambda _: None):
    """The shell commands whose execution can be established."""
    return tuple(part for part, doubtful in command_steps(command, str, exists) if not doubtful)


def _js_statements(text, world, doubtful=False, depth=0, functions=None):
    """Yield statements in the order they run. A function runs where it is called."""
    if not world.within(depth <= MAX_SHELLS) or not world.spend(len(text)):
        return
    parts, top = [], functions is None
    functions = {} if top else functions
    for before, part in world.limit(_statements(text, ".js"), MAX_SCRIPT_LINES):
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
    possible_throw = False
    for before, part in parts:
        guard = doubtful or before in ("&&", "||")
        if re.match(r"throw\b", part):
            return "maybe throw" if guard else "throw"
        ended = None
        condition = re.fullmatch(r"if\s*\((.*?)\)\s*(.+)", part, re.S)
        block = re.match(r"(else|for|while|switch|try|do)\b[^{]*(?=\{)|[(!+~-]*function\b[^{]*(?=\{)", part)
        loop = None if block else re.match(r"(?:for|while)\s*(?=\()", part)
        if loop:
            body = _group(part[loop.end():], "(", ")", ".js")[1].strip()
            ended = yield from _js_statements(body, world, True, depth + 1, functions)
        elif condition:
            test = condition[1].strip()
            yes, no = _branches(condition[2], "{", "}", ".js")
            if test != "false":
                ended = yield from _js_statements(yes, world, guard or test != "true", depth + 1, functions)
            if test != "true" and no:
                body, _ = _branches(no, "{", "}", ".js")
                other = yield from _js_statements(body, world, guard or test != "false", depth + 1, functions)
                ended = ended or other
        elif block:
            body, tail = _group(part[block.end():], "{", "}", ".js")
            ended = yield from _js_statements(body, world, guard or block[1] not in (None, "try", "do"), depth + 1, functions)
            if block[1] == "try":
                if handler := re.match(r"\s*catch\s*\([^()]*\)\s*(?=\{)", tail):
                    body, tail = _group(tail[handler.end():], "{", "}", ".js")
                    if ended:
                        ended = yield from _js_statements(body, world, guard or ended != "throw", depth + 1, functions)
                if handler := re.match(r"\s*finally\s*(?=\{)", tail):
                    body, _ = _group(tail[handler.end():], "{", "}", ".js")
                    ended = (yield from _js_statements(body, world, guard, depth + 1, functions)) or ended
        else:
            for name in re.findall(r"(?<![\w.$])(\w+)\s*\(", _script_code(part, ".js", mask_strings=True)):
                if name in functions and not functions[name][1]:
                    functions[name][1] = not guard
                    ended = yield from _js_statements(functions[name][0], world, guard, depth + 1, functions)
                    if ended:
                        break
            if ended != "throw":
                yield part, guard or bool(ended)
        if ended == "throw":
            return ended
        if ended:
            possible_throw = doubtful = True
    if top:
        for body, called in list(functions.values()):
            if not called:
                yield from _js_statements(body, world, True, 1, functions)
    return "maybe throw" if possible_throw else None


def _vbs_statements(text, world):
    """Yield lines in the order they run. A procedure runs where it is called."""
    main, procedures, inside = [], {}, None
    for line in world.limit((part.strip() for line in text.splitlines() for part in _vbs_parts(line)), MAX_SCRIPT_LINES):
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
            if name in procedures and world.within(depth < MAX_SHELLS):
                procedures[name][1] = True
                yield VBS_ENTER, False
                yield from follow(procedures[name][0], depth + 1)
                yield VBS_LEAVE, False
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


def script_steps(path, data, expand, command="", *files):
    """Yield a script's commands with their control-flow certainty."""
    return ((part, doubtful) for part, doubtful, _ in script_contexts(path, data, World(expand, *files), command))


def script_contexts(path, data, world, command="", cwd="", doubtful=False):
    yield from _commands(_script_contexts(path, data, world, command, cwd, doubtful), world, doubtful)


def _script_contexts(path, data, world, command, cwd, doubtful):
    kind = ntpath.splitext(path)[1].lower()
    if kind not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        return
    arguments = split_command_line(command)[1:]
    text = _script_string(data)
    if not world.within(len(data) <= MAX_SCRIPT):
        text = text[:text.rfind("\n") + 1]
    shell = _Shell(world, path, arguments, cwd, doubtful=doubtful)
    if kind in (".bat", ".cmd"):
        if data[:2] in UTF16_BOM:
            shell.doubtful = True
        elif "\ufffd" in text:
            text = bytes(data[:MAX_SCRIPT]).decode("cp1252", "replace")
        yield from _commands(shell.batch(text), world, shell.doubtful)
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


def _script_lines(text, kind, shell, unsure=False, depth=0, resume=False):
    """Follow the statements of VBScript or JScript. Returns True when they end the script, "maybe" when they may."""
    if kind == ".js":  # object['Run'] is object.Run.
        text = re.sub(r"""(?<=[\w)\]])\[\s*(["'])([A-Za-z_]\w*)\1\s*\]""", r".\2", text)
    blocks, frames, ended, raising = [], [], False, False
    shell.wmi = shell.wmi or "win32_process" in text.casefold()
    statements = (_js_statements if kind == ".js" else _vbs_statements)(text, shell.world)
    for line, doubtful in shell.world.limit(statements, MAX_SCRIPT_LINES):
        if line is VBS_ENTER:
            frames.append((resume, len(blocks)))
            resume = False
            continue
        if line is VBS_LEAVE:
            resume, level = frames.pop()
            del blocks[level:]
            if raising and resume is not False:
                ended, raising = ended or resume is None, False
            if raising and not frames:
                return True
            continue
        if raising:
            continue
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
            if re.fullmatch(r"on\s+error\s+(?:resume\s+next|goto\s+0)", line, re.I):
                setting = "resume" in line.casefold()
                resume = None if doubtful and resume != setting else setting
                continue
        doubtful = doubtful or ended
        _assign(line, kind, shell, doubtful)
        if line:
            code = _script_code(line, kind, mask_strings=True)
            quit_call = re.search(r"\bwscript\.quit\b", code, re.I)
            if kind == ".vbs" and resume is not True and re.match(r"(?:call\s+)?err\s*\.\s*raise\b", code, re.I):
                if not doubtful and resume is False:
                    if not frames:
                        return True
                    raising = True
                else:
                    ended = True
                continue
            evaluated = re.search(r"(?<![\w.])(?:execute(?:global)?|eval)\b", code, re.I)
            if evaluated:
                source = _call_values(line[evaluated.end():], kind, shell)[0]
                if not isinstance(source, str) or not shell.world.within(depth < MAX_SHELLS):
                    yield "$unknown " + line, True, shell.cwd
                else:
                    end = yield from _script_lines(_script_code(source, kind), kind, shell, doubtful, depth + 1, resume)
                    if end is True and not doubtful:
                        return True
                    ended = ended or bool(end)
                continue
            for match in shell.world.limit(re.finditer(SCRIPT_CALLS.pattern + "|" + UNKNOWN_METHOD, code, re.I), MAX_SCRIPT_STARTS):
                if quit_call and quit_call.start() < match.start():
                    break
                values = _call_values(line[match.end():], kind, shell)
                if match[4]:
                    method = match[4].casefold()
                    if method in ("regwrite", "regdelete"):
                        owner = re.search(r"([\w$]+)\s*$", code[:match.start()])
                        name = owner[1].casefold() if owner and kind == ".vbs" else owner[1] if owner else ""
                        if shell.names.get(name) == ("wsh",) or not owner and re.search(
                                r"""(?:CreateObject|ActiveXObject)\s*\(["']WScript\.Shell["']\s*\)\s*$""", line[:match.start()], re.I):
                            if isinstance(values[0], str):
                                key, _, value_name = values[0].rpartition("\\")
                                if key and method == "regdelete":
                                    args = ["reg", "delete", key, *(("/v", value_name) if value_name else ("/f",))]
                                    yield list2cmdline(args), doubtful, shell.cwd
                                elif key and len(values) > 1 and isinstance(values[1], (str, int)):
                                    args = ["reg", "add", key, *(("/v", value_name) if value_name else ("/ve",))]
                                    if len(values) > 2 and isinstance(values[2], str):
                                        args += ["/t", values[2]]
                                    yield list2cmdline(args + ["/d", str(values[1])]), doubtful, shell.cwd
                            continue
                    if method not in READ_METHODS:
                        shell.world.doubt_paths(values, shell.cwd)
                    continue
                method = (match[1] or match[2]).casefold()
                if match[2]:
                    owner = re.search(r"([\w$]+)\s*$", code[:match.start()])
                    name = owner[1].casefold() if owner and kind == ".vbs" else owner[1] if owner else ""
                    if shell.names.get(name) == ("fso",) or not owner and re.search(
                            r"""(?:CreateObject|ActiveXObject)\s*\(["']Scripting\.FileSystemObject["']\s*\)\s*$""",
                            line[:match.start()], re.I):
                        folder = match[3].casefold() == "folder"
                        if method == "create" and folder:
                            success = shell.mkdir(values[0], doubtful) if isinstance(values[0], str) else None
                        else:
                            success = shell.change_files(method, values[:1 if method == "delete" else 2], doubtful,
                                                         replace=method == "copy" and (len(values) < 3 or values[2] is not False),
                                                         directories=folder, recurse=folder)
                        if success is False and kind == ".vbs" and resume is not True:
                            if not doubtful and resume is False:
                                if not frames:
                                    return True
                                raising = True
                            else:
                                ended = True
                            break
                    else:
                        shell.world.doubt_paths(values, shell.cwd)
                    continue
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
    parts = _commas(line[declared.end() if declared else 0:], kind)
    parts = shell.world.limit(parts, MAX_MENTIONS) if declared else islice(parts, 1)
    for part in parts:
        assignment = re.match(r"\s*([\w.]+)\s*([+&]?)=(?!=)(.*)", part, re.S)
        if not assignment:
            continue
        key = assignment[1].casefold() if kind == ".vbs" else assignment[1]
        value = _value(assignment[3], kind, shell)
        if assignment[2]:
            old = shell.names.get(key)
            size = len(old) + len(value) if isinstance(old, str) and isinstance(value, str) else 0
            value = old + value if size and size <= MAX_SCRIPT and shell.world.spend(size) else None
        if key.casefold().endswith(".currentdirectory"):
            shell.location(value if isinstance(value, str) else "$unknown", doubtful)
        elif doubtful or value is None:
            shell.names.pop(key, None)
        else:
            shell.names[key] = value


def script_commands(path, data, expand, command=""):
    """The commands a supported script reaches."""
    return (part for part, doubtful in script_steps(path, data, expand, command) if not doubtful)
