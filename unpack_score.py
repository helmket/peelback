"""Turn observed behavior into a suspicion score without treating it as a verdict."""

from collections import defaultdict
from functools import lru_cache, partial
from ipaddress import ip_address
import math
import ntpath
import posixpath
import re
import shlex
import unicodedata
from urllib.parse import urlsplit

from unpack_describe import SCRIPT_ACTIONS
from unpack_source import ACTIONS
from unpack_start import USER_HOME, split_command_line, started_as


LEVELS = ((0, "low", "low", "Peelback saw nothing that stands out."),
          (15, "some", "some signs", "Peelback saw some signs that stand out."),
          (40, "high", "suspicious", "Peelback saw suspicious behavior."),
          (70, "very-high", "very suspicious", "Peelback saw strong signs of suspicious behavior."))
LEVEL_WORDS = {**{level: words for _, level, words, _ in LEVELS}, "unknown": "not known"}
# What each reader of a script says in a note when it gave up on something, whatever stopped it, and when it left out commands.
STOPPED = "so this list can be incomplete|did not get to these commands"
NOT_KNOWN = "Peelback did not get through all of it and found little until then, so this score says nothing about the file."
MAY_VERBS = {"Has": "have", "Uses": "use", "Tries": "try", "Watches": "watch", "Disguises": "disguise"}
# These actions describe context that is insufficient to weigh even conditionally.
NEUTRAL_ACTIONS = {"camera", "input", "install", "listen", "microphone", "native", "navigate", "offer", "screen"}
SCORED_ACTIONS = {
    "account", "append", "ask-password", "assembly", "checks", "clipboard", "connect", "contacts", "cookies", "copy",
    "delete", "download", "end-process", "form", "inject", "keys", "persist", "protect", "protection", "read",
    "registry", "request", "run", "secrets", "send", "send-data", "send-mail", "shellcode", "unknown-code", "write",
}
ACTION_WORDS = {words: (kind, bool(may)) for kind, pair in {**ACTIONS, **SCRIPT_ACTIONS}.items()
                for may, words in enumerate(pair)}
ACTION_WORDS.update({
    "Started a program": ("run", False),
    "Started a program that Peelback could not follow": ("run", False),
    "Tried to start something that Peelback could not follow": ("run", True),
    "Tried to download a file": ("download", False),
    "Tried to reach": ("request", False),
    "Wrote into another program": ("remote-write", False),
    "Ran code inside another program": ("remote-run", False),
    "Wrote a file": ("write", False),
    "Changed the registry": ("registry", False),
    "Deleted a file": ("delete", False),
    "Set Windows to delete a file at the next start": ("delete", False),
    "Disabled a Windows service": ("disable-service", False),
    "Stopped a Windows service": ("disable-service", False),
    "Made checks that can reveal a virtual machine": ("checks", False),
    "Made checks that can reveal a debugger": ("checks", False),
})

BROWSER = r"(?:chrome|chromium|firefox|edge|brave(?:software)?|opera(?: software)?|vivaldi|safari|yandexbrowser)"
SAVED = ((r"(?:^|[/\\])(?:login data(?: for account)?|logins\.json|key[34]\.db)(?=$|[/\\ ,])",
          "Reads the passwords that browsers save"),
         (rf"(?:{BROWSER}.*[/\\](?:cookies?(?:\.sqlite(?:-wal)?|\.binarycookies)?|web data)\b|\bcookies\.sqlite\b)",
          "Reads data that browsers save about signed-in accounts"),
         (r"(?:^|[/\\])discord(?:canary|ptb)?[/\\].*(?:leveldb|local storage|tokens?)(?=$|[/\\ ,])",
          "Reads a folder where Discord keeps sign-in data"),
         (r"(?:^|[/\\])(?:wallets?[/\\]|wallet\.dat\b|electrum[/\\]wallets\b|exodus[/\\]exodus\.wallet\b)",
          "Reads files used by cryptocurrency wallets"),
         (r"(?:^|[/\\])\.ssh(?:$|[/\\][^ ]*)", "Reads files in the folder that can hold SSH keys"),
         (r"[/\\]\.aws[/\\]credentials\b|(?:^|\s)/etc/(?:shadow|gshadow)\b", "Reads a file that holds account credentials"),
         (r"(?:~/|/)Library/Keychains/|\bsecurity\s+(?:dump-keychain|find-(?:generic|internet)-password)\b.*(?:-w|-g)|"
          r"the keychain, where macOS keeps passwords", "Reads passwords or files from the macOS keychain"),
         (r"passwords of saved wireless networks", "Reads passwords saved for wireless networks"))
AUTOSTART = r"[/\\]currentversion[/\\](?:policies[/\\]explorer[/\\])?run(?:once)?\b"
STARTUP = r"[/\\]start menu[/\\]programs[/\\]startup[/\\]"
PROGRAM = r"\.(?:exe|dll|msi|scr|com|bat|cmd|ps1|vbs|js|jse|py|pyw|jar|lnk|sh)"
TEMP_HIDDEN = r"(?:^|[\s\x22\x27])/(?:private/)?(?:tmp|var/tmp|dev/shm)/\.[^/\s]+/"
UNIX_START = (r"/(?:etc/(?:cron(?:tab|[./])|systemd/system/|rc(?:\.local|\.d/)|profile(?:\.d/|\b)|init\.d/)"
              r"|var/spool/cron/|Library/Launch(?:Agents|Daemons)/)|/\.config/systemd/user/|/\.(?:bashrc|bash_profile|profile|zshrc)\b")
UNIX_PROTECT = (r"\bsetenforce\s+(?:0|permissive)\b|turns selinux off|\baa-(?:teardown|disable)\b|"
                r"\b(?:iptables|ip6tables|nft|ufw|pfctl)\b.*(?:\s-(?:F|d)\b|\bflush\b|\bdisable\b)|"
                r"\b(?:(?:systemctl|service|launchctl)\b.*\b(?:stop|disable|mask|kill|bootout)\b|pkill|killall)\b"
                r".*\b(?:apparmor|auditd|falcon-sensor|osqueryd|sentinelagent|wdavdaemon|mdatp|xprotect)\b|"
                r"\bspctl\b.*--(?:master|global)-disable\b|"
                r"\bcsrutil\s+disable\b")
WEB_WINDOWS = r"\b(?:mshta|regsvr32|rundll32)(?:\.exe)?\b.*https?://"
INVENTORY = (r"\b(?:systeminfo|tasklist|whoami|hostname|netstat|getmac|ipconfig|wmic|uname|sw_vers|get-computerinfo)\b"
             r"|(?:\$env:|%)(?:computername|username)\b")
DISGUISE = r"^The commands are disguised\.|^Two bytes in front make editors show the file as nonsense\."
PS_HIDDEN = (r"\bpowershell(?:\.exe)?\b.*(?:-windowstyle\s+hidden|-w\s+hidden|"
             r"\b[\x22\x27][a-z\d+/_-]{96,}={0,2}[\x22\x27]|[\x22\x27][a-z\d+/_-]{150,})")
URL = re.compile(r"(?:https?|ftps?|wss?)://[^\s<>\x22\x27›]+", re.I)
WEB_RESULT = (r"answer from the web|\b(?:requests|httpx|aiohttp|urllib\w*|cloudscraper|http\.client)\..*"
              r"\b(?:get|post|request|urlopen|read)\(")
SHELL = r"(?:^|[/\\\s\x22\x27])(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|(?:ba|da|z|k)?sh)(?=$|[\s\x22\x27])"
SOCKET_LINK = r"/dev/(?:tcp|udp)/|\b(?:dup2|dup3|socket\.fileno|getoutputstream)\b|\bstdin\s*[=:].*\bsocket\b"
WIN_SECURITY = (
    r"\b(?:set|add)-mppreference\b.*(?:-disable\w*\s+(?:\$true|1)|-exclusion(?:path|process|extension)\b)"
    r"|\bnetsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\S+\s+state\s+off|firewall\s+set\s+opmode\s+disable)\b"
    r"|\bset-netfirewallprofile\b.*-enabled\s+(?:\$false|false|0)\b"
    r"|\b(?:sc|net)(?:\.exe)?\s+(?:stop|config|delete)\s+[\x22\x27]?(?:windefend|sense|mpssvc|wdfilter|securityhealthservice)\b"
    r"|\b(?:vssadmin|diskshadow)(?:\.exe)?\s+delete\s+shadows\b"
    r"|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b|\b(?:remove|delete)-computersnapshot\b"
    r"|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s+|\bclear-eventlog\b"
    r"|\bbcdedit(?:\.exe)?\b.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures|(?:testsigning|nointegritychecks)\s+on)\b"
)
TUNNELS = ("ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net")
HOSTS = ("pastebin.com", "paste.ee", "hastebin.com", "transfer.sh", "file.io", "gofile.io",
         "mediafire.com", "mega.nz", "dropboxusercontent.com", "pixeldrain.com", "anonfiles.com")
VM = (r"\b(?:isdebuggerpresent|checkremotedebuggerpresent|threadhidefromdebugger|processdebug(?:port|flags|objecthandle)"
      r"|debugger|beingdebugged|vbox\w*|virtualbox|vmware\w*|qemu|cuckoo|sandboxie|hypervisor|int3)\b")


def _text(value, limit=2000):
    return value[:limit] if isinstance(value, str) else ""


def _brief(value, limit=200):
    text = " ".join(_text(value).split())
    text = re.sub(r"(discord(?:app)?\.com/api/(?:v\d+/)?webhooks/|api\.telegram\.org/bot)[^\s|]+", r"\1...", text, flags=re.I)
    text = "".join("?" if unicodedata.category(char) in ("Cc", "Cf") else char for char in text)
    return text[:limit - 3] + "..." if len(text) > limit else text


def _items(value):
    return value if isinstance(value, (list, tuple)) else ()


def _dict(value):
    return value if isinstance(value, dict) else {}


def _records(obj, key):
    return (item for item in _items(obj.get(key)) if isinstance(item, dict))


def _find(pattern, text):
    return re.search(pattern, text, re.I) is not None


def _path(value):
    return ntpath.normpath(value.strip("\x22\x27 ")).casefold().replace("\\", "/")


def _contains_path(command, path):
    if not path or _path(path) in (".", "/"):
        return False
    path = re.escape(_path(path))
    return _find(r"(?:^|[\s\x22\x27,=]|(?<=/))" + path + r"(?=$|[\s\x22\x27,;&|])", command.replace("\\", "/"))


def _reg(item):
    return " ".join(filter(None, (_text(item.get("key")) + "\\" + _text(item.get("name")),
                                  "=", _text(item.get("value")))))


def _evidence(report, layers):
    """Use one vocabulary for script actions and emulator records."""
    facts = defaultdict(dict)

    def add(kind, detail, may=False):
        if isinstance(kind, str) and kind not in NEUTRAL_ACTIONS:
            # Keep the strongest observation when the readable and raw records repeat it.
            detail = _text(detail)
            facts[kind][detail] = facts[kind].get(detail, True) and may is True

    for action in _records(report, "behavior"):
        add(action.get("kind"), action.get("detail"), action.get("may"))
    for action in _records(report, "actions"):
        words = action.get("what")
        if isinstance(words, str) and words in ACTION_WORDS:
            kind, may = ACTION_WORDS[words]
            detail = _text(action.get("detail"))
            if kind == "write" and words == "Wrote a file":
                detail = detail.partition(" (")[0]
            add(kind, detail, may)
    for backend in _records(report, "backends"):
        seen = _dict(backend.get("behavior"))
        for key, kind, may in (("commands", "run", False), ("starts_not_followed", "run", True)):
            for value in _items(seen.get(key)):
                add(kind, value, may)
        for item in _records(seen, "processes"):
            if item.get("memory_written") is True:
                add("remote-run" if item.get("code_started") is True else "remote-write", item.get("name"))
        for item in _records(seen, "files_written"):
            add("write", item.get("path"))
            if item.get("deleted") is True:
                add("delete", item.get("path"))
        for item in _records(seen, "files_read"):
            add("read", item.get("path"))
        for item in _records(seen, "registry_written"):
            if item.get("operation") in (None, "set", "write", "create"):
                add("registry", _reg(item))
        for item in _records(seen, "potential_launch_values"):
            add("registry", _reg(item), True)
        for item in _records(seen, "script_actions"):
            add(item.get("kind"), item.get("value"), item.get("doubtful"))
        for item in _records(seen, "changes"):
            words = item.get("what")
            if isinstance(words, str) and words in ACTION_WORDS:
                add(ACTION_WORDS[words][0], item.get("detail"), ACTION_WORDS[words][1])
        for item in _records(seen, "reboot_file_moves"):
            if not item.get("target"):
                add("delete", item.get("source"))
        for item in _records(backend, "dumped_payloads"):
            if item.get("kind") == "shellcode" and item.get("started") is True:
                add("machine-code", item.get("origin"))
        for check in _items(backend.get("anti_checks")):
            add("checks", check)
    network = _dict(report.get("network"))
    for place in _items(network.get("destinations")):
        add("request", place)
    for place in _items(network.get("sent")):
        add("send", place)
    for place in _items(network.get("connections")):
        add("connect", place)
    for download in _records(network, "downloads"):
        if _text(download.get("url")) and _text(download.get("file")):
            add("download", download["url"] + " to " + download["file"])
    for layer in layers:
        origin = _text(layer.get("origin"))
        if origin.startswith("written to "):
            path = origin[len("written to "):]
            add("write", path, not layer.get("run"))
            if layer.get("run") == "scheduled":
                add("autostart", path)
            if layer.get("run") in ("scheduled", "started"):
                add("start-file", path)
            for launch in _records(layer, "launches"):
                if launch.get("run") == "scheduled" and _text(launch.get("method")):
                    add("autostart", _text(launch["method"]) + " | " + path, launch.get("uncertain"))
        program = layer.get("format") in ("pe", "upx", "elf", "mach-o") or layer.get("executable") is True
        if program and origin == "file that the page builds itself":
            add("page-exe", layer.get("name"))
    return {kind: tuple(items.items()) for kind, items in facts.items()}


def _join(*items, may=False):
    return " | ".join(dict.fromkeys(detail for detail, _ in items if detail)), may or any(doubt for _, doubt in items)


def _matches(items, pattern):
    return (item for item in items if _find(pattern, item[0]))


def _actions(evidence, *kinds):
    return tuple(item for kind in kinds for item in evidence.get(kind, ()))


def _secret(e):
    reads = (*e("read", "secrets"), *((detail.split(" to ", 1)[0], may) for detail, may in e("copy")))
    return ((what, item) for pattern, what in SAVED for item in _matches(reads, pattern))


def _same_unknown(command, path):
    """Both texts with a plain name for each unknown value of the path, such as ‹a or b›, or None for another unknown folder."""
    begins = path.startswith("‹")
    if begins and path.replace("/", "\\").casefold() not in command.replace("/", "\\").casefold():
        return None
    number = 0xE000  # These characters have no meaning, so a script does not use them.
    while value := re.search("‹[^‹›]*›", path):  # The inner one first, as in ‹a ‹b››.
        name = chr(number) + (".ps1" if value[0].endswith(".ps1›") else "")  # PowerShell's -File only takes these.
        command, path = (text.replace(value[0], name) for text in (command, path))
        number += 1
    if begins:  # The unknown value can be a folder, so it needs a place.
        command = re.sub(r"(?<![^\s\"'=:,])" + re.escape(path[0]), lambda value: "C:\\" + value[0], command)
        path = "C:\\" + path
    return command, path


def _starts(command, path):
    if "‹" in path:
        both = _same_unknown(command, path)
        return bool(both and started_as(both[0], ntpath.normpath(both[1])))
    if not path.startswith(("/", "./", "../")):
        return bool(started_as(command, ntpath.normpath(path)))
    try:
        args = shlex.split(command)
    except ValueError:
        return False
    while args and posixpath.basename(args[0]) in ("sudo", "env", "nohup", "setsid", "exec"):
        args.pop(0)
    if args and posixpath.basename(args[0]) in ("sh", "bash", "zsh", "dash", "python", "python3", "perl"):
        args = args[1:]
    return bool(args) and posixpath.normpath(args[0]) == posixpath.normpath(path)


def _written_response(report, linked=False):
    prior = None
    pairs = []
    for action in _records(report, "behavior"):
        kind, detail = action.get("kind"), _text(action.get("detail"))
        if kind == "request" and URL.match(detail):
            prior = detail
        elif kind == "write" and prior:
            pairs.append((prior, detail))
            prior = None
        elif kind == "run":
            prior = None
    for url, path in pairs:
        same_name = ntpath.basename(path).casefold() == posixpath.basename(_destination(url).path).casefold()
        if _find(PROGRAM + r"$", path) and (linked or len(set(pairs)) > 1 or same_name):
            yield f"{url} to {path}", True


def _curl_output(command):
    match = re.search(r"(?:^|[\s\x22\x27\\])curl(?:\.exe)?\s+", command, re.I)
    if not match or not (url := URL.search(command, match.end())):
        return ""
    args = split_command_line("curl " + command[match.end():])
    for at, arg in enumerate(args[:-1]):
        if arg in ("-o", "--output"):
            return f"{url[0]} to {args[at + 1]}"
    return ""


def _download_links(e, handoffs, report, *, linked=False):
    grouped = ((detail, True) for detail, _ in e("request") if " more like this: " in detail)
    shares = ((detail, may) for detail, may in e("copy") if _find(r"^(?:\\\\|//)[^/\\\s]+[/\\]", detail))
    commands = ((download, may) for command, may in e("run") if (download := _curl_output(command)))
    return (*e("download", "download-url"), *handoffs, *grouped, *shares, *commands, *_written_response(report, linked))


def _written_started(e, report):
    kind = report.get("format")
    if kind not in ("javascript", "vbscript", "powershell", "batch", "shell", "python", "java", "java-class", "pe"):
        return
    writes = e("write", "append", "copy")
    runs = e("run", "persist", "start-file")
    context = {item[0] for item in _matches(runs, r"xecutionpolicy\s+bypass|windowstyle\s+hidden|\b(?:wmic|win32_process)\b")}
    name = _text(_dict(report.get("input")).get("name"))
    reads_self = name and any(_contains_path(path, name) for path, _ in e("read"))
    for file in writes:
        path = file[0].partition(" to ")[2] if " to " in file[0] else file[0].partition(" (")[0]
        if not _find(PROGRAM + r"$", path):
            continue
        for run in runs:
            hidden = kind in ("javascript", "vbscript") and _find(r"[/\\](?:tmp|temp|appdata|programdata)[/\\]", path)
            if (hidden or reads_self or run[0] in context) and _starts(run[0], path):
                yield _join(file, run)
    if reads_self:
        for archive in _matches(writes, r"\.(?:zip|cab|7z|rar|tar)\b"):
            for unpack in _matches(runs, r"\b(?:expand-archive|extractto\w*|7z\w*|unzip|expand|extrac32|cabarc)\b"):
                if not _contains_path(unpack[0], ntpath.basename(archive[0])):
                    continue
                for start in _matches(runs, PROGRAM + r"(?=$|[\s\x22\x27])"):
                    if start != unpack and start[0] not in context and not _find(r"^\s*(?:del|rm|echo|copy)\b", start[0]):
                        yield _join(archive, unpack, start, may=True)


def _archive_started(e, layers):
    archives = {layer["id"]: layer for layer in layers if type(layer.get("id")) is int and
                _find(r"^written to .*\.(?:zip|cab|7z|rar|tar)$", _text(layer.get("origin")))}
    for layer in layers:
        parent = layer.get("parent")
        if type(parent) is not int or parent not in archives:
            continue
        name = _text(layer.get("name"))
        if not _find(PROGRAM + r"$", name):
            continue
        for start in e("run", "persist", "start-file"):
            if _contains_path(start[0], name):
                yield _join((_text(archives[parent].get("origin")), False), (name, False), start)
    for archive in _matches(e("write"), r"\.(?:zip|cab|7z|rar|tar)$"):
        stem = ntpath.splitext(ntpath.basename(archive[0]))[0]
        if not stem:
            continue
        for start in _matches(e("run", "start-file"), rf"(?:^|[/\\\s\x22\x27]){re.escape(stem)}" + PROGRAM + r"\b"):
            yield _join(archive, start, may=True)


def _downloads_run(e, downloads, linked):
    runs = (*e("run", "persist", "start-file"), *linked)

    @lru_cache(maxsize=512)
    def starts(path):
        found = []
        for command, may in runs:
            if _starts(command, path):
                found.append((command, may))
            elif not path.startswith("/") and started_as(command, path, ntpath.dirname(path), allow_relative=True):
                found.append((command, True))
        return found

    for source in downloads:
        url, sep, path = source[0].partition(" to ")
        if sep and path and (URL.search(url) or "‹" in url or url.startswith(("%", "\\\\", "//"))):
            for start in starts(path):
                yield _join(source, start)
            for copy in e("copy"):
                original, _, target = copy[0].partition(" to ")
                # A name in one unknown folder says nothing about the same name in another one.
                name = path if path.startswith("‹") else ntpath.basename(path)
                if not target or not _contains_path(original.replace("+", " "), name):
                    continue
                for start in starts(target):
                    yield _join(source, copy, start)
            continue
        for url in URL.findall(url):
            name = posixpath.basename(_destination(url).path.rstrip(","))
            if not name or not _find(PROGRAM + r"$", name) and not source[0].partition(" more like this: ")[1]:
                continue
            for start in runs:
                if _starts(start[0], name) or start[0].startswith(("/", "./")) and _contains_path(start[0], name):
                    yield _join(source, start, may=True)
        if re.match(r"\d+ more like this: ", source[0]) and URL.search(source[0]):
            local = tuple(item for item in runs if _find(r"^\d+ more like this: (?:\./|/)|^(?:\./|/(?:var/tmp|tmp|dev/shm)/)", item[0]))
            if len(local) >= 2 or any(" more like this: " in item[0] for item in local):
                yield _join(source, *local[:2], may=True)


def _run_web(e):
    for item in _matches(e("unknown-code", "run"), WEB_RESULT):
        requests = e("request", "download") or (("", False),)
        for request in requests:
            yield _join(item, (request[0], False))
    for item in e("run"):
        if _find(WEB_WINDOWS + r"|\b(?:iex|invoke-expression)\b.*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)"
                 r"\b.*https?://", item[0]):
            yield item


def _server_code(e):
    for code in _matches(e("unknown-code"), r"response|return(?:ed)? (?:data|text)|answer|rpc|blockchain|https?://"):
        places = e("request", "download", "connect")
        if places and not _find(WEB_RESULT, code[0]):
            yield _join(code, places[0])


def _socket_shell(e, names):
    run = tuple(_matches(e("run"), SHELL))
    sockets = e("connect")
    for start in run:
        if _find(SOCKET_LINK + r"|shell (?:over|,? connected to) .*network socket", start[0]):
            yield start
        for socket in sockets:
            related = _find(SOCKET_LINK, names) or _find(r"socket|stream", start[0])
            if related or e("send-data"):
                yield _join(start, socket, may=not related)


def _injection(e):
    yield from e("remote-run")
    for write in _matches(e("inject"), r"write(?:process|virtual)memory|mapviewofsection"):
        for start in _matches(e("inject"), r"remotethread|createthreadex|queueuserapc|setthreadcontext"):
            yield _join(write, start)
    for write in _matches(e("shellcode"), r"rtl(?:move|copy)memory|memmove"):
        for start in _matches(e("shellcode"), r"createthread|enumwindows|cfunctype"):
            yield _join(write, start)
    for code in e("machine-code"):
        if _find(r"another process|written to process|remote thread", code[0]):
            yield code


def _security(e):
    yield from e("protection")
    yield from _matches(e("run", "windows-tool"), WIN_SECURITY)
    yield from _matches(e("disable-service"), r"^(?:windefend|sense|mpssvc|wdfilter|securityhealthservice)$")
    yield from _matches(e("registry"), r"windows defender.*(?:disableantispyware|disablerealtimemonitoring)\s*=\s*1\b"
                                       r"|firewallpolicy.*enablefirewall\s*=\s*0\b")
    yield from _matches(e("delete"), r"[/\\]system32[/\\]winevt[/\\]logs[/\\].*\.evtx\b")
    yield from _matches(e("protect", "end-process", "run"), UNIX_PROTECT)
    yield from _matches(e("end-process"), r"^(?:the process |the service )?(?:falcon-sensor|sentinelagent|wdavdaemon|mdatp|xprotect)$")


def _unix_start(e):
    yield from _matches(e("persist"), r"^crontab: .*comes from (?:https?|ftp)://")
    places = tuple(_matches(e("persist", "write", "append"), UNIX_START))
    for place in places:
        if _find(TEMP_HIDDEN + r"|https?://|/(?:var/tmp|dev/shm|tmp)/", place[0]):
            yield place
        for source in e("download", "download-url"):
            path = source[0].partition(" to ")[2]
            if _contains_path(place[0], path):
                yield _join(place, source)


def _drops_msi(e):
    for start in _matches(e("run"), r"\bmsiexec(?:\.exe)?\b.*(?:\s/q(?:n|uiet)?\b|\s/passive\b)"):
        candidates = (*e("write"), *((item[0].partition(" to ")[2], item[1]) for item in e("download", "download-url")))
        for file in _matches(candidates, r"\.msi\b"):
            if _starts(start[0], file[0]):
                yield _join(start, file)
        if _find(r"(?:https?://|[\\/](?:temp|appdata)[\\/]|‹[^›]*(?:temp|appdata)[^›]*›).*\.msi\b", start[0]):
            yield start[0], True


def _autostart(e):
    yield from e("autostart")
    yield from _matches(e("write", "append"), STARTUP + ".*" + PROGRAM + r"$")
    places = (*_matches(e("registry"), AUTOSTART),
              *_matches(e("persist", "run", "windows-tool"),
                        AUTOSTART + "|" + STARTUP + r"|scheduled task .* runs |schtasks(?:\.exe)?\s+/create\b|"
                        r"\bsc(?:\.exe)?\s+(?:create|config)\b.*\bstart\s*=\s*(?:auto|boot|system)\b"))
    for place in places:
        if _find(r"\b(?:reg|sc)(?:\.exe)?\s+delete\b", place[0]):
            continue
        target = place[0].partition(" = ")[2] or place[0]
        for file in e("write"):
            if _contains_path(target, file[0]):
                yield _join(place, file)


def _destination(value):
    url = URL.search(value)
    value = url[0] if url else value
    try:
        return urlsplit(value if url else "//" + value)
    except ValueError:
        return urlsplit("")


def _network(e, category):
    for item in e("request", "send", "connect", "download", "download-url", "request-url"):
        url = _destination(item[0])
        host = (url.hostname or "").lower().rstrip(".")
        if category == "webhook":
            if host in ("discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com") and url.path.startswith("/api/"):
                if _find(r"^/api/(?:v\d+/)?webhooks/[^/]+", url.path):
                    yield host + url.path.split("webhooks/")[0] + "webhooks/...", item[1]
            elif host == "api.telegram.org" and _find(r"^/bot[^/]+/", url.path):
                yield host + "/bot.../" + url.path.rpartition("/")[2], item[1]
        elif category == "source":
            if any(host == site or host.endswith("." + site) for site in TUNNELS) or (
                    item in e("download", "download-url") and any(host == site or host.endswith("." + site) for site in HOSTS)):
                yield host, item[1]
        elif host:
            try:
                address = ip_address(host)
            except ValueError:
                continue
            if not (address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast):
                yield str(address), item[1]


def _clipboard(e):
    for read in e("clipboard"):
        if read[0] and not _find(r"readtext|paste|openclipboard|getclipboarddata", read[0]):
            continue
        for write in e("clipboard"):
            if write[0] and write != read and not _find(r"paste|readtext|openclipboard|closeclipboard|when the visitor|"
                                                       r"the text that the page selects|‹clipboard›", write[0]):
                yield _join(read, write)


def _static_urls(report):
    iocs = _dict(report.get("iocs"))
    return tuple((_text(url), True) for url in (*_items(iocs.get("urls")),
                 *(item.get("value") for item in _records(iocs, "xor_iocs"))) if URL.match(_text(url)))


def _self_delete(e, name):
    if not name:
        return
    desktop = (_path(ntpath.join(home, "Desktop", name)) for home in (USER_HOME, r"C:\Users\User"))
    own = {_path(name), *desktop}
    for path, may in e("delete"):
        if _path(path) in own or _find(r"\b(?:__file__|process\.execpath)\b", path):
            yield path, may


def _rules(report, layers, e, downloads, starts):
    sending = (*tuple(item for item in e("send", "send-mail", "send-data") if item[0]),
               *_matches(e("request"), r"‹(?:typed text|event\.key|file [^›]+)›"),
               *_matches(e("request", "connect"), r"(?:\?|&)(?:user(?:name)?|computer(?:name)?|host(?:name)?|machine|uid)="))
    secret = tuple(_secret(e))
    abilities = [ability for area in _records(report, "capabilities") for ability in _records(area, "abilities")]
    names = " ".join(_text(name) for area in _records(report, "capabilities") for name in _items(area.get("functions")))
    name = _text(_dict(report.get("input")).get("name"))
    hidden = [(_text(layer.get("name")), False) for layer in layers if _find(
        r"^(?:code that the program (?:makes|decodes|unpacks|decrypts)|(?:compiled|decoded) .*code|compiled code that the program runs)",
        _text(layer.get("origin"))) and layer.get("status") != "duplicate"]
    pack = [(_text(item.get("family")), False) for item in _records(report, "packer_candidates") if _text(item.get("family"))]
    if not pack:
        pack = [(item, True) for item in _items(_dict(report.get("packing_signs")).get("reasons")) if isinstance(item, str)]
    if report.get("format") == "upx" and not pack:
        pack = [("UPX", False)]
    checks = tuple(_matches(e("checks"), VM))

    def several(items):
        kinds = {hit[0].casefold() for detail, _ in items for hit in re.finditer(VM, detail, re.I)} - {"debugger"}
        return len(kinds) >= 2

    sure_checks = tuple(item for item in checks if not item[1])
    multiple = ([_join(*sure_checks)] if several(sure_checks) else [_join(*checks)] if several(checks) else [])
    webhook = tuple(_network(e, "webhook"))
    clipboard = tuple(_clipboard(e))
    wallet = tuple(_matches(clipboard, r"\b(?:0x[0-9a-f]{40}|bc1[0-9a-z]{25,62}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b"))
    disguise = tuple((note, False) for note in _items(_dict(report.get("about")).get("text")) if _find(DISGUISE, _text(note)))
    encoded = tuple((_text(layer.get("origin")), False) for layer in layers if
                    _find(r"^encoded block inside", _text(layer.get("origin"))))
    hidden_commands = (*encoded, *(item for item in disguise if item[0].startswith("Two bytes")))
    if disguise:
        suspicious_context = tuple(_matches(e("run", "send", "download"), r"https?://"))
        hidden_commands += tuple(_join(disguise[0], item) for item in suspicious_context)
    web_code = tuple(_run_web(e))
    server_code = tuple(_server_code(e)) if report.get("format") != "shell" else ()
    rpc = tuple(_matches(e("send-data"), r'"method"\s*:\s*"(?:eth_|solana_)'))
    rpc_hosts = tuple(item for item in e("send") if URL.search(item[0]))
    blockchain = (_join(*rpc[:1], *rpc_hosts[:1], start, may=True) for start in _matches(e("run"), r"^node(?:\.exe)?\s*$")
                  if rpc and len(rpc_hosts) >= 2)
    ordinary_web = tuple(item for item in web_code if report.get("format") == "shell" and not _find(WEB_WINDOWS, item[0])
                         and (not (url := URL.search(item[0])) or _destination(url[0]).scheme == "https"
                              and not tuple(_network(lambda *args: (item,), "ip"))))
    risky_web = tuple(item for item in web_code if item not in ordinary_web)
    network_launch = tuple(_downloads_run(e, downloads, starts))
    written_launch = tuple(_written_started(e, report))
    remote_orders = (*_matches(e("unknown-code", "run"), r"commands? from (?:a |the )?(?:remote )?server|commands? sent over|orders from"),
                     *_matches(e("run"), r"shell.*(?:network socket|whoever connects)"))
    weak_unix = (*_matches(e("persist", "write", "append"), UNIX_START), *_matches(e("account"), r"\b(?:useradd|adduser|dscl)\b"))

    # Weight, plain description, and the observations that can support one finding.
    return (
        (.60, "Reads saved sign-in data or private keys", ((detail, may, what) for what, (detail, may) in secret)),
        (.48, "Tries to send data as well as reading saved sign-in data", (_join(read, send) for _, read in secret for send in sending)),
        (.82, "Brings files from the network to start a program", network_launch),
        (.74, "Writes a program or script to start it", written_launch),
        (.82, "Starts a program from an archive it writes", _archive_started(e, layers)),
        (.76, "Runs a downloaded or dropped installer silently", _drops_msi(e)),
        (.80, "Runs code that comes from a server", (*risky_web, *server_code)),
        (.45, "Starts a JavaScript process while querying blockchain servers", blockchain),
        (.08, "Runs a script straight from the web", () if risky_web else ordinary_web),
        (.79, "Connects a command shell to a network socket", _socket_shell(e, names)),
        (.61, "Takes commands from another computer", remote_orders),
        (.42, "Connects to a new address supplied by a server", _matches(e("connect"), r"address that the answer from .* names")),
        (.77, "Runs code from memory or inside another program", _injection(e)),
        (.45, "Writes into another program", (*e("remote-write"),
                                               *_matches(e("inject"), r"/proc/[^/]+/mem\b|memory of another running program"))),
        (.78, "Interferes with security settings, recovery data, or logs", _security(e)),
        (.12, "Removes the mark macOS uses to check a downloaded file", _matches(e("protect"), r"before it starts|com\.apple\.quarantine")),
        (.68, "Loads a .NET program directly into memory", _matches(e("assembly"), r"\b(?:from memory|byte array|in memory)\b")),
        (.58, "Sets a file it wrote to start again later", _autostart(e)),
        (.48, "Sets up code from a temporary folder or the web to run later", _unix_start(e)),
        (.49, "Changes which SSH keys can sign in or which code runs in every program",
         _matches(e("persist", "write", "append"), r"authorized_keys2?\b|/etc/ld\.so\.preload\b")),
        (.06, "Changes startup settings or a local account", weak_unix),
        (.24, "Adds a Windows user or grants administrator access", _matches(e("account", "run"),
         r"\bnet(?:1|\.exe)?\s+(?:user\s+.*\s/add\b|localgroup\s+administrators\b.*\s/add\b)"
         r"|\b(?:useradd|usermod)\b.*(?:-u\s+0\b|sudo|wheel)")),
        (.55, "Asks for a password in its own window", e("ask-password")),
        (.11, "Reads messages or contacts", e("contacts")),
        (.36, "Reads messages or contacts while also trying to send data",
         (_join(read, send) for read in e("contacts") for send in sending)),
        (.25, "Reads browser cookies while also trying to send data", (_join(read, send) for read in e("cookies") for send in sending)),
        (.37, "Looks up details about the computer or user while trying to send data", (_join(check, send) for check in
         _matches(e("checks", "run"), INVENTORY) for send in sending)),
        (.39, "Uses a cryptocurrency miner or mining pool", (*_matches(e("connect"), r"mining pool|stratum\+tcp"),
                                                             *_matches(e("run"), r"\b(?:xmrig|xmr-stak|minerd)\b"))),
        (.21, "Removes system logs or shell history", _matches(e("delete"),
         r"/var/log/|/(?:\.bash|\.zsh|\.sh|\.python)_history\b|the record of typed commands")),
        (.10, "Uses a hidden directory under a temporary folder", _matches(e("write", "append", "download", "run"), TEMP_HIDDEN)),
        (.30, "Copies its own file to a shared or removable drive", (item for item in e("copy") if name and
         _contains_path(item[0].partition(" to ")[0], name) and
         _find(r"(?:^\\\\|/media/|/mnt/|/run/media/|/Volumes/|USB)", item[0].partition(" to ")[2]))),
        (.27, "Disguises its commands so they are harder to read", hidden_commands),
        (.09, "Shows signs of rearranged commands", () if hidden_commands and any(not item[1] for item in hidden_commands) else disguise),
        (.51, "Watches the keyboard while trying to send data", (_join(key, send) for key in e("keys") for send in sending
                                                                if not _find(r"hotkeys|mouse", key[0]))),
        (.64, "Offers an executable the page builds itself", e("page-exe")),
        (.53, "Looks at password fields while trying to send data", (_join(field, send) for field in
         _matches(e("form"), r"pass(?:word|wd)?|\bpin\b") for send in sending if URL.search(send[0]))),
        (.57, "Runs a PowerShell command hidden in encoded text", (item for item in e("run", "windows-tool")
          if _find(r"\b(?:powershell|pwsh)(?:\.exe)?\b.*(?:\s-(?:e|ec|enc|encodedcommand)\s+[\x22\x27]?[a-z0-9+/]{8}|"
                   r"\bfrombase64string\s*\()", item[0]))),
        (.44, "Runs a hidden PowerShell command", (item for item in _matches(e("run", "windows-tool"), PS_HIDDEN)
                                                  if len(item[0]) > 140)),
        (.53, "Tries to reach a Discord webhook or Telegram bot", webhook),
        (.58, "Replaces clipboard contents with a wallet address after reading them", wallet),
        (.18, "Replaces clipboard contents after reading them", () if wallet else clipboard),
        (.22, "Uncovers several layers of code generated by the program", [_join(*hidden[:4])] if len(hidden) >= 2 else ()),
        (.18, "Makes several checks for a virtual machine or debugger", multiple),
        (.05, "Makes a check that can reveal a virtual machine or debugger", () if multiple else checks),
        (.18, "Deletes its own file", _self_delete(e, name)),
        (.11, "Contacts an IP address directly", _network(e, "ip")),
        (.18, "Uses a tunnel, paste site, or file host", _network(e, "source")),
        (.05, "Shows signs of packing", pack),
        (.04, "Has signs of a hidden program inside", ((item, True) for item in _items(report.get("loader_signs"))
                                                       if isinstance(item, str) and not item.startswith("Imports "))),
        (.02, "Contains the address of a webhook or bot", () if webhook else _network(lambda *k: _static_urls(report), "webhook")),
        (.05, "Runs generated code from memory", e("machine-code")),
        (.03, "Names functions that can read protected data or write into another program",
         ((_text(item.get("can")), False) for item in abilities if _find(
             r"saved passwords|secrets that windows protects|write into other programs|run code in other programs",
             _text(item.get("can"))))),
    )


def _limit(report, layers):
    final = _dict(report.get("final_result"))
    extraction = _dict(report.get("extraction"))
    parts = (report, final, extraction, *layers)
    backends = tuple(_records(report, "backends"))
    unicorn = next((backend for backend in backends if backend.get("backend") == "unicorn"), {})
    notes = " ".join(_text(item) for item in _items(report.get("warnings")))
    notes += " " + " ".join(_text(item) for item in _items(_dict(report.get("about")).get("text")))
    notes += " " + " ".join(_text(item.get("reason")) for item in parts)
    if any(item.get("locked") == "password" or item.get("status") == "blocked" and _find(r"password", notes) for item in parts):
        return "Peelback could not open all the contents because they were protected by a password."
    if any(item.get("locked") == "unsupported" for item in parts):
        return "Peelback could not read the way some contents are encrypted."
    if any(item.get("still_packed") for item in parts):
        return "Some code is still packed, so Peelback could not see what it does."
    if (unicorn.get("ended") == "time" or any(item.get("not_emulated") for item in parts) or
            _find(r"time (?:budget|limit)|ran out of time|took too long|ran for a long time", notes)):
        return "Peelback reached a time limit, so it may have missed later behavior."
    if _dict(report.get("about")).get("managed") or report.get("dotnet") or report.get("format") == "dotnet-bundle":
        return "Peelback did not run the .NET code, so later behavior is unknown."
    if report.get("format") == "python-bytecode" and (not report.get("behavior") or _find(r"names and texts|could not follow", notes)):
        return "Peelback could only read some of the compiled Python, so it may miss what the code does."
    if (any(item.get("status") in ("partial", "failed", "invalid", "blocked", "unsupported")
            or item.get("depth_limit") or item.get("pe_report_omitted") or item.get("emulator_stopped") for item in parts)
            or report.get("transport_limited") or unicorn.get("emulator_error") or unicorn.get("ended") in ("crash", "settled", "waiting")
            or any(item.get("what") == "This list is not complete" for item in _records(report, "actions"))
            or _find(r"java analysis limit|engine of peelback is not part|peelback failed on this program|list can be incomplete|did not get to these", notes)
            or _find(r"limit.*(?:left out|reached)|left out.*limit", _text(report.get("final_result_note")))):
        return "Peelback could only see part of the contents or behavior."
    if report.get("format") in ("pe", "elf", "mach-o", "wasm", "upx") and not unicorn.get("arch"):
        return "Peelback did not run this program in its emulator."
    if any(item.get("kind") == "unknown-code" for item in _records(report, "behavior")):
        return "Some code was unavailable, so Peelback could not see what it does."
    return ""


def score_report(report, nested=(), layers=None, script_children=()):
    """Score a report and keep the highest score of any program it contains."""
    report = _dict(report)
    owner = layers[0].get("id") if layers else 0
    layers = tuple(_records(report, "layers")) if layers is None else layers
    owned, branch = [], {owner if type(owner) is int else 0}
    for layer in layers:
        if type(layer.get("parent")) is int and layer["parent"] in branch:
            owned.append(layer)
            if not layer.get("pe_report") and type(layer.get("id")) is int:
                branch.add(layer["id"])
    evidence = _evidence(report, owned)
    downloads, starts, sources = [], [], {}
    for layer, child in script_children:
        child_evidence = _evidence(child, ())
        doubtful = layer.get("run") == "released"
        for detail, may in _download_links(partial(_actions, child_evidence), (), child, linked=True):
            downloads.append((detail, may or doubtful))
            sources.setdefault(detail, _text(layer.get("name")))
        for detail, may in child_evidence.get("run", ()):
            starts.append((detail, may or doubtful))
            sources.setdefault(detail, _text(layer.get("name")))
    findings = []
    e = partial(_actions, evidence)
    for weight, what, items in _rules(report, owned, e, _download_links(e, downloads, report), starts):
        best = None
        for item in items:
            if not item[1]:
                best = item
                break
            if best is None:
                best = item
        if best is not None:
            detail, may, *words = best
            finding = words[0] if words else what
            if may:
                verb, rest = finding.split(" ", 1)
                finding = f"May {MAY_VERBS.get(verb, verb.removesuffix('s').lower())} {rest}"
            file = next((sources[part] for part in detail.split(" | ") if sources.get(part)), "")
            if file:
                detail = f"{_brief(file, 100)}: {detail}"
            findings.append((weight * (.5 if may else 1), finding, _brief(detail), _brief(file, 120)))
    findings.sort(key=lambda item: -item[0])
    value = min(99, round(100 * (1 - math.prod(1 - finding[0] for finding in findings))))
    total = sum(finding[0] for finding in findings)
    reasons, assigned, share = [], 0, 0.0
    for weight, what, detail, file in findings:
        share += weight
        points = round(value * share / total) - assigned
        reasons.append({"points": points, "what": what, "detail": detail, **({"file": file} if file else {})})
        assigned += points
    _, level, _, words = next(item for item in reversed(LEVELS) if value >= item[0])
    stopped = bool(_find(STOPPED, " ".join(map(_text, (*_items(report.get("warnings")), *_items(_dict(report.get("about")).get("text")))))))
    result = {"value": value, "level": level, "text": words, "reasons": reasons}
    own_limit = _limit(report, layers)
    limit = own_limit
    for name, child in nested:
        score = _dict(_dict(child).get("score"))
        child_value = score.get("value")
        if type(child_value) is not int or not 0 <= child_value <= 100 or score.get("level") not in tuple(LEVEL_WORDS):
            continue
        limit = limit or _text(score.get("limit"))
        stopped = stopped or score["level"] == "unknown"
        if child_value > result["value"]:
            file = _brief(name, 120)
            result = {**score, "reasons": [reason if reason.get("file") else
                       {**reason, "file": file, "detail": _brief(f"{file}: {_text(reason.get('detail'))}")}
                       for reason in _records(score, "reasons")]}
            limit = own_limit or _text(score.get("limit")) or limit
    if stopped and result["level"] == "low":  # What was not read can be anything, so this never looks harmless.
        result = {**result, "level": "unknown", "text": NOT_KNOWN}
    if limit:
        result["limit"] = limit
    return result
