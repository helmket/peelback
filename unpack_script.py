"""What a batch, PowerShell, VBScript or JScript file or a command line starts, read without running it."""

import base64
import ntpath
import re

from unpack_batch import BATCH_TOOLS, OBSERVED_TOOLS, BatchFiles, CMD_RUNS, _cmd_arguments, _cmd_body, _forfiles_runs
from unpack_powershell import PowerShell, _powershell_code
from unpack_shell import MAX_SCRIPT, MODELED_TOOLS, Shell, UTF16_BOM
from unpack_shell import World, _script_code, _script_string, _unknown_start, _unread_target
from unpack_start import MAX_COMMAND_LINE, MAX_SHELLS, POWERSHELL_RUNS, _stem, dll_invocation, shell_path, split_command_line
from unpack_start import start_target
from unpack_wsh import SCRIPT_KINDS, run_script, script_text
from unpack_wsh_syntax import MAX_SOURCE

HOSTED_KINDS = {".vbs", ".vbe", ".js", ".jse", ".wsf"}  # What Windows Script Host opens, with its own options after //.
# Methods of WScript.Shell, Shell.Application and WMI. The code that mshta is given on its line is read where it runs.
SCRIPT_STARTS = re.compile(r"""^(?!\s*(?:"[^"]*?|[^"\s]*?)mshta(?:\.exe)?"?\s+"?(?:vbscript|javascript|about):)"""
                           r""".*?\.(run|exec|shellexecute|create)\b""", re.I | re.S)


class _Shell(BatchFiles, PowerShell, Shell):
    def follow(self, command, doubtful, folder):
        """What a program that a script starts runs in turn."""
        return command_contexts(command, self.world, folder, self.level + 1, doubtful or self.doubtful)

    def ps_hosted(self, engine, code):
        reader = _Shell(self.world, cwd=self.cwd)
        return _commands(run_script(engine, code, reader), self.world)


def command_steps(command, *world):
    """Yield commands and whether their execution is uncertain."""
    return ((part, doubtful) for part, doubtful, _ in command_contexts(command, World(*world)))


def _commands(steps, world, doubtful=False):
    """Keep the emitted commands within the Windows command line limit, and a fault of the reader within its script."""
    while True:
        try:
            command, guard, cwd = next(steps)
        except StopIteration:
            return
        except TimeoutError:
            raise
        except Exception as error:  # The report says that this script was not read to its end.
            world.faults.append(error)
            world.within(False)
            world.affect(None)
            return
        limit = MAX_SCRIPT if command.casefold().startswith("powershell register-scheduledtask ") else MAX_COMMAND_LINE
        world.within(len(command) <= limit)
        yield command[:limit], doubtful or guard, cwd


def _passed_on(shell, steps):
    """What a shell starts, each with the environment that the shell has by then."""
    for step in steps:
        with shell.world.started_by(shell):
            yield step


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
    if inner != command and _stem(split_command_line(inner)[0]) in MODELED_TOOLS | BATCH_TOOLS | OBSERVED_TOOLS and not (
            POWERSHELL_RUNS.match(command) and _unread_target(inner)):
        current = shell_path(folder, cwd) if folder else cwd
        if current and folder:
            state = world.state(current, world.directory(current), directory=True)
            if state is False:
                return
            if state is None:
                current = None
        yield from command_contexts(inner, world, current, depth + 1, doubtful or current is None)
        return
    shell = CMD_RUNS.match(command)
    if shell:
        options = shell[1].casefold()
        rest = _cmd_body(command[shell.end():].strip(), options, lambda path: _stem(path) in MODELED_TOOLS or
                         ntpath.splitext(path)[1].casefold() in (".exe", ".com", ".bat", ".cmd"))
        delayed = options.rfind("/v:on") > options.rfind("/v:off")
        reader = _Shell(world, cwd=cwd, delayed=delayed, doubtful=doubtful)
        reader.extensions = options.rfind("/e:off") <= options.rfind("/e:on")
        if "/u" in options.split():
            reader.batch_output_encoding = "utf-16le"
        caller = world.waiting_for("cmd")
        for part, guard, folder in _passed_on(reader, reader.batch(rest, doubtful)):
            yield from command_contexts(part, world, folder, depth + 1, doubtful or guard)
        if caller:
            caller.returned = reader
        return
    shell = POWERSHELL_RUNS.match(command)
    if shell:
        kind, code = _powershell_code(command[shell.end():].strip())
        reader = _Shell(world, cwd=cwd, doubtful=doubtful)
        reader.level = depth
        executable = split_command_line(command)[0]
        if _stem(executable) == "pwsh":
            reader.ps_home, reader.ps_default_encoding = ntpath.dirname(executable) or None, "utf-8"
        elif ntpath.isabs(executable):
            reader.ps_home = ntpath.dirname(executable)
        if kind == "encodedcommand":
            try:
                code = base64.b64decode(code.split(None, 1)[0].strip("\"'"), validate=True).decode("utf-16le")
            except (ValueError, IndexError):
                yield _unknown_start(command), True, cwd
                return
            yield from _commands(_passed_on(reader, reader.powershell(_script_code(code, ".ps1"))), world, doubtful)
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
            yield from _commands(_passed_on(reader, reader.powershell(_script_code(code, ".ps1"))), world, doubtful)
        return
    program, *args = split_command_line(command)
    tool = _stem(program)
    world.note_tool(command, doubtful)
    if tool == "rundll32" and (invocation := dll_invocation(command)):
        library, (call,) = invocation
        target = {"shell32.dll": {"shellexec_rundll", "shellexec_rundlla", "shellexec_rundllw"},
                  "url.dll": {"fileprotocolhandler"}}.get(library.casefold(), ())
        if call[1].casefold() in target and call[2] and "://" not in call[2]:
            yield from command_contexts(call[2], world, cwd, depth + 1, doubtful)
            return
    if tool in ("conhost", "pcalua", "explorer"):
        action, current = _runner_command(tool, command, args, cwd, world)
        if action:
            yield from command_contexts(action, world, current, depth + 1, doubtful or current is None)
            return
        if action == "":
            return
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
            runs = _forfiles_runs(target, args, world, cwd) if tool == "forfiles" else ((target, cwd, remote),)
            for line, folder, uncertain in runs:
                for part, guard, current in command_contexts(line, world, folder, depth + 1, doubtful or uncertain):
                    yield part, guard or tool == "forfiles", current
        elif created:
            yield _unknown_start(command), True, cwd
        return
    if tool == "certutil" and _Shell(world, cwd=cwd).certutil(command, doubtful):
        return
    if tool in BATCH_TOOLS and _Shell(world, cwd=cwd).batch_tool(command, doubtful):
        return
    observed = tool in OBSERVED_TOOLS | {"net", "net1"} and _Shell(world, cwd=cwd).observe_tool(tool, args, command, doubtful)
    if re.match(r'(?:"[^"]*?|[^"\s]*?)\bschtasks(?:\.exe)?"?\s', command, re.I):
        # SCHTASKS reads quotes inside the quotes of /tr as quotes around the program.
        command = re.sub(r"""(/tr\s+")(?:'([^'"]*)'|\\"([^"\\]*(?:\\(?!")[^"\\]*)*)\\")""",
                         lambda m: m[1] + (m[2] or m[3] or ""), command, flags=re.I)
    caller, cuts = world.waiting_for(tool), world.cuts
    yield command, doubtful or tool == "at", cwd
    if not observed and not (caller and caller.returned and cuts == world.cuts):
        world.unknown_command(inner, shell_path(folder, cwd) if folder else cwd)
    if tool in ("mshta", "rundll32", "regsvr32", "wscript", "cscript"):
        reader = _Shell(world, cwd=cwd, doubtful=doubtful)
        yield from _commands(_passed_on(reader, _hosted(tool, command, args, reader)), world, doubtful)


def _runner_command(tool, command, args, cwd, world):
    if not args:
        return "", cwd
    if tool == "explorer":
        if args[0].casefold().startswith(("/select,", "/root,", "/idlist,")):
            return "", cwd
        if any(arg.startswith(("/", ",")) for arg in args):
            return None, cwd
        return (command[len(_cmd_arguments(command)[0]):].lstrip() if len(args) == 1 else None), cwd
    if tool == "conhost":
        tail = command[len(_cmd_arguments(command)[0]):].lstrip()
        options = r"^(?:(?:--(?:headless|inheritcursor|vtmode|resizeQuirk)\s+)|(?:--(?:width|height|signal|server)\s+\S+\s+))*"
        action = re.sub(options, "", tail, count=1, flags=re.I)
        return (action if not action.startswith("-") else None), cwd
    options = dict(zip((arg.casefold() for arg in args[::2]), args[1::2]))
    if len(args) % 2 or not options.get("-a") or options.keys() - {"-a", "-d", "-c"}:
        return None, cwd
    if "-d" in options:
        cwd = shell_path(options["-d"], cwd)
        if cwd and world.state(cwd, world.directory(cwd), directory=True) is not True:
            cwd = None
    return '"' + options["-a"] + '" ' + options.get("-c", ""), cwd


def _host_options(arguments):
    """The arguments for a script, and what those for its host choose: the engine, None for an unknown one, and the jobs."""
    options = [argument for argument in arguments if argument.startswith("//")]
    chosen = next((option[4:].casefold() for option in options if option.casefold().startswith("//e:")), "")
    engine = "vbs" if chosen.startswith("vbs") else "js" if re.match(r"(?:j|java|ecma|live)script|js$|\{16d51579-", chosen) else None
    jobs = [option[6:].casefold() for option in options if option.casefold().startswith("//job:")]
    return [argument for argument in arguments if not argument.startswith("//")], engine if chosen else "", jobs


def _hosted(tool, command, args, reader):
    """Script code that a command line holds itself or names with another extension than a script's."""
    named = engine = ""
    if tool == "mshta":
        tail = re.match(r'\s*(?:"[^"]*"|\S+)\s*(.*)', command, re.S)[1].strip()
        if tail[:1] == '"' and tail[-1:] == '"' and re.match(r"(?i)(?:vbscript|javascript|about):", tail[1:]):
            tail = tail[1:-1]
        if inline := re.match(r"(?i)(vbscript|javascript|about):(.*)", tail, re.S):
            kind = {"vbscript": "vbs", "javascript": "js", "about": ".hta"}[inline[1].lower()]
            code = re.sub(r"(?i)\(\s*(?:window\.|self\.)?close(?:\(\))?\s*\)\s*$", "", inline[2])
            yield from run_script(kind, code, reader)
            return
        named, engine = args[0] if args else "", ".hta"
    elif tool == "rundll32":
        if inline := re.search(r'(?i)javascript:.*?RunHTMLApplication\s*"?\s*;(.*)', command, re.S):
            yield from run_script("js", inline[1].replace("%20", " "), reader)
        return
    elif tool == "regsvr32":
        if any(_stem(arg) in ("scrobj", "scrobj.dll") for arg in args):
            named, engine = next((arg[3:] for arg in args if arg[:3].lower() == "/i:"), ""), ".sct"
    else:
        args, engine, _ = _host_options(args)
        named = args[0] if args else ""
    if not named or not engine or "://" in named or ntpath.splitext(named)[1].lower() in SCRIPT_KINDS and tool != "regsvr32":
        return
    data = reader.read_file(reader.expand(named))
    if data is not None:
        reader.path = shell_path(reader.expand(named), reader.cwd) or ""
        reader.arguments = args[args.index(named) + 1:] if named in args else []
        yield from run_script(engine, script_text(data), reader)


def command_parts(command, exists=lambda _: None):
    """The shell commands whose execution can be established."""
    return tuple(part for part, doubtful in command_steps(command, str, exists) if not doubtful)


def script_steps(path, data, expand, command="", *files):
    """Yield a script's commands with their control-flow certainty."""
    return ((part, doubtful) for part, doubtful, _ in script_contexts(path, data, World(expand, *files), command))


def script_contexts(path, data, world, command="", cwd="", doubtful=False):
    shell = _Shell(world, path, split_command_line(command)[1:], cwd, doubtful=doubtful)
    yield from _commands(_passed_on(shell, _script_contexts(path, data, shell, command)), world, doubtful)


def _script_contexts(path, data, shell, command):
    kind = ntpath.splitext(path)[1].lower()
    if kind not in (".bat", ".cmd", ".ps1", *SCRIPT_KINDS):
        return
    world = shell.world
    if kind in SCRIPT_KINDS:
        jobs = ()
        if kind in HOSTED_KINDS:
            shell.arguments, engine, jobs = _host_options(shell.arguments)
            if not world.within(engine is not None):
                return
            kind = engine or kind
        world.within(len(data) <= MAX_SOURCE)
        yield from run_script(kind, script_text(data), shell, jobs)
        return
    text = _script_string(data)
    if not world.within(len(data) <= MAX_SCRIPT):
        text = text[:text.rfind("\n") + 1]
    if kind in (".bat", ".cmd"):
        raw = bytes(data[:MAX_SCRIPT])
        if len(data) > MAX_SCRIPT:
            raw = raw[:raw.rfind(b"\n") + 1]
        if data[:2] in UTF16_BOM:
            if b"\0" in data[2:200]:  # cmd.exe cannot run UTF-16.
                shell.doubtful = True
                raw = b""
            else:  # The mark only makes editors show nonsense. cmd.exe reads past the two bytes and runs the rest.
                raw, text = raw[2:], _script_string(raw[2:])
        caller = world.waiting_for(ntpath.basename(path))
        if caller:
            shell.batch_inherit(caller)
        shell.ended = yield from shell.batch_source(raw, text, command)
        if caller:
            caller.returned = shell
        return
    text = _script_code(text, kind)
    shell.ps_source = data
    yield from shell.powershell(shell.ps_params(text, shell.arguments))


def script_commands(path, data, expand, command=""):
    """The commands a supported script reaches."""
    return (part for part, doubtful in script_steps(path, data, expand, command) if not doubtful)
