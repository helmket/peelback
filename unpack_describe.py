"""Says in plain words what a program is and what the Windows functions it links to allow it to do."""

import datetime
import re
import struct
from urllib.parse import urlsplit

from unpack_triage import _pe_data_directory, extract_version_strings, function_name

OTHER = "Program basics"
MAX_NAMES = 60  # Named functions per area. The full import list is in the report anyway.
MAX_RESOURCES = 32 * 1024 * 1024
COMPRESSED = 7.2  # Bits per byte. Machine code and text stay well below, packed or encrypted data does not.

# Each area: its name, the functions that belong to it wherever they come from, and the DLLs whose other functions do.
# The first area that knows a function gets it, so special cases stand before general words such as "file".
AREAS = tuple((name, re.compile(functions), re.compile(libraries)) for name, functions, libraries in (
    (OTHER, r"getmodulefilename|getmodulehandle|(get|set)processheap|getcurrentprocess(id|token)?|exitprocess|terminateprocess|"
            r"getstartupinfo|isprocessorfeaturepresent|setprocessdpi\w*|getprocessaffinitymask|get(file|std)type|"
            r"getsystemtimeasfiletime|filetimeto\w+|\w+tofiletime|comparefiletime|createfilemapping|openfilemapping|"
            r"mapviewoffile(ex)?|unmapviewoffile|systemparametersinfo|flushprocesswritebuffers", r"(?!)"),
    ("Other programs and services",
     r"(create|open|debugactive|suspend|resume|enum\w*)process(?!token)\w*|"
     r"(read|write)processmemory|shellexecute(ex)?|winexec|createtoolhelp32snapshot|(process|module|thread)32(first|next)|"
     r"(virtual(alloc|protect|query|free)|createremotethread)ex|createremotethread|writevirtualmemory|readvirtualmemory|"
     r"queueuserapc|[gs]etthreadcontext|\w*(service|scmanager)\w*|loaddriver|deviceiocontrol|\w+jobobject|getexitcodeprocess|"
     r"queryinformationprocess|querysysteminformation|(exitwindows|initiatesystemshutdown|initiateshutdown)(ex)?|"
     r"generateconsolectrlevent|wts\w+|netschedulejob\w+|checkremotedebuggerpresent", r"psapi|wtsapi32|taskschd|dbghelp"),
    ("Encryption and certificates", r"(b|n)?crypt\w+|cert\w+|winverifytrust\w*|systemfunction\d+",
     r"bcrypt|ncrypt|crypt32|cryptui|wintrust|bcryptprimitives|rsaenh"),
    ("Registry", r"reg(?!ister)\w+|sh\w*(reg\w+|(get|set|delete)(value|key))|"
                 r"(open|create|set|query|delete|enumerate)(value)?key(ex)?", r"(?!)"),
    ("Users and permissions",
     r"\w*(token|privilege|impersonat|logon|lookupaccount|securitydescriptor|securityinfo|filesecurity)\w*|"
     r"(allocateandinitialize|equal|copy|free|isvalid|getlength|convert)\w*sid\w*|\w+acl(ex)?|(add\w*|get|delete)ace(ex)?|"
     r"cred\w+|lsa\w+|"
     r"get(user|computer)name(ex)?|net(user|localgroup|group)\w+", r"secur32|sspicli|credui|authz|aclui|samcli|vaultcli"),
    ("Network", r"internet\w+|(win)?http\w+|url\w+tofile|gethostby\w+|(get|free)addrinfo\w*|dns\w+|wsa\w+|getadapters\w+|wnet\w+",
     r"ws2_32|wsock32|mswsock|wininet|winhttp|urlmon|dnsapi|iphlpapi|rasapi32|httpapi|wldap32|mpr|netapi32|netutils|icmp|webservices"),
    ("Sound and video", r"playsound|mci\w+|(wave|midi|mixer)\w+", r"dsound|avifil32|msacm32|mf\w*|xaudio.*|quartz|msvfw32|avrt|"
                                                               r"xinput.*|mmdevapi"),
    ("Graphics and printing", r"(start|end)(doc|page)\w*|\w*printer\w*|bitblt|stretchblt|\w*bitmap\w*|(get|release)(window)?dc(ex)?",
     r"gdi32(full)?|gdiplus|msimg32|d3d.*|dxgi|opengl32|glu32|winspool|d2d1|dwrite|ddraw|dwmapi|usp10|t2embed"),
    ("Files and folders",
     r"\w*(file|directory|folder|volume|drive|diskfree|temppath)\w*|find(first|next|close)\w*|path\w+|searchpath|"
     r"sh(create|get)\w*(path|item)\w*", r"version|shfolder|cabinet|imagehlp"),
    ("Windows, mouse and keyboard",
     r"\w*(window|dialog|dlg|menu|cursor|icon|clipboard|keyboard|messagebox|caret|tooltip)\w*|sendinput|(keybd|mouse)_event|"
     r"get(async)?keystate|(get|peek|dispatch|translate|send|post)message\w*",
     r"user32|comctl32|comdlg32|uxtheme|imm32|oleacc|shell32|msftedit|riched20|uiautomationcore|ext-ms-win-uiacore.*"),
    ("Windows components (COM)", r"(co|ole|ro|safearray|variant|sys)(?=(create|init|uninit|get|register|free|alloc|re|clear|string)).*",
     r"ole32|oleaut32|rpcrt4|combase|propsys|api-ms-win-core-(com|winrt).*"),
))

# What a program can do with a function: its area, the words for it, and the functions, of which one of each group is needed.
# A name that ends in ! stands for any function of that DLL.
# IsDebuggerPresent is not among them, because Visual C++ puts it into nearly every program.
ABILITIES = tuple((area, words, tuple(re.compile(group) for group in groups)) for area, words, *groups in (
    ("Other programs and services", "write into other programs or run code inside them",
     r"writeprocessmemory|writevirtualmemory|createremotethread(ex)?|createthreadex|queueuserapc(thread)?"),
    ("Other programs and services", "read the memory of other programs", r"readprocessmemory|readvirtualmemory"),
    ("Other programs and services", "start other programs", r"(create|createuser)process(asuser|withlogon|withtoken|internal)?|"
                                                            r"shellexecute(ex)?|winexec"),
    ("Other programs and services", "list running programs",
     r"createtoolhelp32snapshot|enumprocesses|(k32)?enumprocesses|wtsenumerateprocesses(ex)?|querysysteminformation"),
    ("Other programs and services", "end other programs", r"openprocess", r"terminateprocess"),
    ("Other programs and services", "install or change Windows services and drivers",
     r"createservice|changeserviceconfig2?|loaddriver"),
    ("Other programs and services", "start or stop Windows services", r"startservice|controlservice(ex)?"),
    ("Other programs and services", "talk to device drivers", r"deviceiocontrol(file)?"),
    ("Other programs and services", "schedule programs for later", r"netschedulejobadd"),
    ("Other programs and services", "shut down or restart Windows",
     r"exitwindowsex|initiatesystemshutdown(ex)?|initiateshutdown|shutdownsystem"),
    ("Other programs and services", "check whether a debugger is watching",
     r"checkremotedebuggerpresent|queryinformationprocess|setinformationthread"),
    ("Encryption and certificates", "encrypt data", r"(b|n)?cryptencrypt|cryptprotectdata|cryptencryptmessage"),
    ("Encryption and certificates", "decrypt data", r"(b|n)?cryptdecrypt|cryptdecryptmessage"),
    ("Encryption and certificates", "read secrets that Windows protects for the user", r"cryptunprotectdata"),
    ("Encryption and certificates", "calculate checksums", r"cryptcreatehash|bcrypt(create)?hash(data)?"),
    ("Encryption and certificates", "check signatures and certificates",
     r"winverifytrust(ex)?|certgetcertificatechain|certverify\w+|cryptverifysignature|bcryptverifysignature"),
    ("Registry", "read the registry", r"reg(query|enum|get)\w*(value|key)\w*|(sh)?reggetvalue|shgetvalue|queryvaluekey"),
    ("Registry", "change the registry", r"reg(set|create)(key)?(value|key)\w*|shsetvalue|setvaluekey|createkey"),
    ("Registry", "delete registry entries", r"regdelete\w+|shdelete(key|value)|delete(value)?key"),
    ("Users and permissions", "raise its own permissions", r"adjusttokenprivileges|adjustprivilegestoken|rtladjustprivilege"),
    ("Users and permissions", "act as another user",
     r"impersonateloggedonuser|logonuser(ex)?|duplicatetokenex|setthreadtoken|impersonatenamedpipeclient"),
    ("Users and permissions", "read saved passwords", r"cred(read|enumerate)|lsaretrieveprivatedata|vaultenumerateitems"),
    ("Users and permissions", "add or change user accounts", r"netuser(add|setinfo|del)|netlocalgroupaddmembers"),
    ("Users and permissions", "list user accounts", r"netuser(enum|getinfo|getgroups|getlocalgroups)|netlocalgroupgetmembers"),
    ("Users and permissions", "read the name of the user or computer", r"get(user|computer)name(ex)?"),
    ("Users and permissions", "change who may use a file or object", r"set(named)?securityinfo|setfilesecurity|setsecuritydescriptordacl"),
    ("Network", "download files", r"urldownloadto(cache)?file|urlopen\w*stream"),
    ("Network", "send web requests", r"httpsendrequest(ex)?|internetopenurl|winhttpsendrequest"),
    ("Network", "connect to other computers", r"connect|wsaconnect(by\w+)?|internetconnect|winhttpconnect|connectex"),
    ("Network", "accept connections from other computers", r"listen|accept|acceptex|wsaaccept|httpcreatehttphandle"),
    ("Network", "look up internet names", r"gethostbyname|getaddrinfo(ex)?|dnsquery\w*"),
    ("Network", "read the network settings", r"getadapters(info|addresses)|getnetworkparams|getiftable2?|getextendedtcptable"),
    ("Network", "look up entries on a directory server", r"wldap32!"),
    ("Network", "use shared network folders", r"wnetaddconnection\d?|wnetuseconnection|netshareenum|wnetenumresource"),
    ("Sound and video", "play sound", r"playsound|waveoutopen|mcisendstring|directsoundcreate8?"),
    ("Sound and video", "record sound", r"waveinopen|directsoundcapturecreate8?"),
    ("Graphics and printing", "copy what is on the screen", r"bitblt|stretchblt|printwindow",
     r"getdc(ex)?|getwindowdc|getdesktopwindow", r"createcompatiblebitmap|createdibsection"),
    ("Graphics and printing", "print", r"startdoc(printer)?"),
    ("Graphics and printing", "draw 3D graphics", r"d3d(8|9|10|11|12)!|opengl32!|ddraw!|vulkan-1!"),
    ("Files and folders", "open or create files", r"(create|open)file(ex|2|byid|transacted)?"),
    ("Files and folders", "read files", r"readfile(ex|scatter)?"),
    ("Files and folders", "write files", r"writefile(ex|gather)?"),
    ("Files and folders", "search folders", r"findfirstfile(ex)?|querydirectoryfile(ex)?"),
    ("Files and folders", "copy, move or rename files", r"(copy|move)file(ex|2|withprogress|transacted)?|replacefile|shfileoperation"),
    ("Files and folders", "delete files", r"deletefile(transacted)?|shfileoperation|setfiledispositioninfo"),
    ("Files and folders", "create folders", r"createdirectory(ex)?|shcreatedirectory(ex)?"),
    ("Files and folders", "change file dates or attributes", r"setfile(attributes|time)"),
    ("Files and folders", "use the folder for temporary files", r"gettemppath2?|gettempfilename"),
    ("Files and folders", "list drives", r"getlogicaldrives(trings)?|getlogicaldrivestrings|getdrivetype|findfirstvolume"),
    ("Windows, mouse and keyboard", "show windows", r"createwindow(ex)?|dialogboxparam|createdialogparam|dialogboxindirectparam"),
    ("Windows, mouse and keyboard", "show messages", r"messagebox(ex|indirect|timeout)?|taskdialog(indirect)?"),
    ("Windows, mouse and keyboard", "ask for a file to open or save", r"get(open|save)filename"),
    ("Windows, mouse and keyboard", "read the clipboard", r"getclipboarddata"),
    ("Windows, mouse and keyboard", "change the clipboard", r"setclipboarddata"),
    ("Windows, mouse and keyboard", "watch the keyboard or mouse", r"setwindowshook(ex)?|getasynckeystate|registerrawinputdevices"),
    ("Windows, mouse and keyboard", "press keys or move the mouse by itself", r"sendinput|keybd_event|mouse_event"),
    ("Windows, mouse and keyboard", "show an icon beside the clock", r"shell_notifyicon"),
    ("Windows components (COM)", "use other Windows components", r"cocreateinstance(ex)?|cogetclassobject|cogetobject"),
))


def plain_name(name):
    """A function without the parts that only tell variants apart: Nt and Zw in front, A and W at the end."""
    name = re.sub(r"^(Nt|Zw)(?=[A-Z])", "", name)
    return re.sub(r"(?<=[a-z0-9])[AW]$", "", name).lower()


def area_of(dll, name):
    library = re.sub(r"\.(dll|drv|exe|cpl|ocx)$", "", dll.lower())
    runtime = library.startswith("api-ms-win-crt") or re.fullmatch(r"(msvc|ucrt|vcruntime|libgcc|libstdc).*", library)
    if not runtime:
        for area, functions, _ in AREAS:
            if functions.fullmatch(name):
                return area
        for area, _, libraries in AREAS:
            if libraries.fullmatch(library):
                return area
    return OTHER


def capabilities(imports):
    """The linked functions sorted by what they are for, and what they allow. The largest area comes first."""
    known, libraries, home = {}, {}, {}
    for dll, functions in imports.items():
        for function in functions:
            name = function_name(dll, function)
            if name.startswith("ord") and name[3:].isdigit():  # The same number is another function in each library.
                name = f"{dll} function {name[3:]}"
            known.setdefault(name, (plain_name(name), dll.lower().partition(".")[0] + "!"))
            libraries.setdefault(name, dll)
    abilities = {}
    for area, words, groups in ABILITIES:
        hits = [[name for name, forms in known.items() if any(map(group.fullmatch, forms))] for group in groups]
        if all(hits):
            names = list(dict.fromkeys(name for names in hits for name in names))
            abilities.setdefault(area, []).append({"can": words, "functions": names[:12]})
            home.update((name, area) for name in names if name not in home)
    areas = {area: [] for area in abilities}
    for name, dll in libraries.items():
        areas.setdefault(home.get(name) or area_of(dll, known[name][0]), []).append(name)
    return [{"area": area, "count": len(names), "functions": names[:MAX_NAMES], "abilities": abilities.get(area, [])}
            for area, names in sorted(areas.items(), key=lambda item: (item[0] == OTHER, -len(item[1]), item[0]))]


def contents(stats, appended=0):
    """The bytes of a file by what they hold, from the figures for its sections."""
    sizes = dict.fromkeys(("Program code", "Compressed or encrypted", "Data", "Icons, texts and other resources"), 0)
    for section in stats:
        kind = ("Compressed or encrypted" if section["entropy"] >= COMPRESSED else "Program code" if section["executable"] else
                "Icons, texts and other resources" if section["section"].lower() == ".rsrc" else "Data")
        sizes[kind] += section["raw_size"]
    sizes["Appended after the program"] = appended
    return [{"kind": kind, "size": size} for kind, size in sizes.items() if size]


def about(data, pe, signer=None, admin=False):
    """What the program is, with a few sentences that introduce it. A file can claim any name and maker."""
    kind = ("driver" if pe.subsystem == 1 else "DLL" if pe.characteristics & 0x2000 else
            "command line program" if pe.subsystem == 3 else "desktop program" if pe.subsystem == 2 else "program")
    bits = {0x14C: 32, 0x8664: 64, 0xAA64: 64}.get(pe.machine)
    header = pe.file_offset(pe.cli_rva, 20) if pe.cli_rva and bits == 32 else None
    if header is not None and struct.unpack_from("<I", data, header + 16)[0] & 3 == 1:
        bits = None  # Only .NET code, and no flag that asks for 32-bit. Windows picks what fits.
    found = {"kind": kind, "bits": bits, "managed": bool(pe.cli_rva)}
    at, _ = _pe_data_directory(data, pe, 2)
    section = next((section for section in pe.sections if at and section.rva <= at < section.rva + section.raw_size), None)
    info = {}
    if section:
        start = section.raw_offset + at - section.rva
        info = extract_version_strings(data[start:min(section.raw_offset + section.raw_size, start + MAX_RESOURCES)])
    stamp = struct.unpack_from("<I", data, struct.unpack_from("<I", data, 0x3C)[0] + 8)[0]
    built = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc)
    # Reproducible builds and some packers put another number there, which can read as any year.
    if 1995 <= built.year and built <= datetime.datetime.now(datetime.timezone.utc):
        found["built"] = built.strftime("%Y-%m-%d")
    text = [f"This is a {f'{bits}-bit ' if bits else ''}{'.NET ' if pe.cli_rva else 'Windows '}{kind}" +
            (", a library that other programs load. It does not start by itself." if kind == "DLL" else ".")]
    title, product = info.get("FileDescription") or info.get("ProductName"), info.get("ProductName")
    if title:
        text.append(f"It calls itself “{title}”" + (f", part of “{product}”" if product != title and product else "") +
                    (f", version {info['FileVersion']}" if info.get("FileVersion") else "") +
                    (f", by {info['CompanyName']}" if info.get("CompanyName") else "") + ".")
    if signer:
        text.append(f"Its signature names {signer}. Peelback does not check whether the signature is valid.")
    if admin:
        text.append("It asks for administrator rights when it starts.")
    return {**{key: value for key, value in {**found, "version_info": info}.items() if value}, "text": text}


# Ordinary programs make some of these calls too, so the words do not say what a program made them for.
CHECKS = tuple((kind, re.compile(pattern, re.IGNORECASE)) for kind, pattern in (
    ("Made checks that can reveal a virtual machine",
     r"vbox|virtual|vmware|vmtools|vmmouse|vmhgfs|qemu|xen|hyper-?v|sbie|sandbox|cuckoo|wine|bochs|cpuid|firmware|bios"),
    ("Made checks that can reveal a debugger", r"debug|int ?(3|2d)|single ?step|page_guard|breakpoint|exception|threadhide|threadcontext"),
))


# What scripts and command lines do besides starting programs. The model reads them and runs none of it.
SCRIPT_ACTIONS = {"download-url": ("A script downloads from", "A script may download from"),
                  "request-url": ("A script sends a request to", "A script may send a request to"),
                  "network-drive": ("A script requests a network drive mapping", "A script may request a network drive mapping"),
                  "windows-tool": ("A script or command line runs a Windows tool", "A script or command line may run a Windows tool"),
                  "add-type-source": ("A script compiles this code", "A script may compile this code"),
                  "hide-file": ("Hid a file", "A script or command line may hide a file")}


def host_of(url):
    """The host that a program named in an address, or None. A program can ask for any text."""
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def actions(report):
    """What the code did while the emulator ran it, in the order of the report."""
    found = []
    for record in report.get("backends") or ():
        seen = record.get("behavior") or {}
        unfollowed = seen.get("starts_not_followed", ())
        found += [("Started a program that Peelback could not follow" if command in unfollowed else "Started a program", command)
                  for command in seen.get("commands", ())]
        found += [("Tried to start something that Peelback could not follow", command)
                  for command in unfollowed if command not in seen.get("commands", ())]
        found += [("Ran again as", command) for command in record.get("restarts") or ()]
        found += [("Ran code inside another program" if process.get("code_started") else "Wrote into another program", process["name"])
                  for process in seen.get("processes", ()) if process["memory_written"]]
        found += [("Wrote a file", f"{file['path']} ({file['size']:,} bytes)" +
                   (", and deleted it again" if file.get("deleted") else "")) for file in seen.get("files_written", ())]
        found += [_registry_change(value) for value in seen.get("registry_written", ())]
        found += [(change["what"], change["detail"]) for change in seen.get("changes", ())]
        found += [(SCRIPT_ACTIONS[action["kind"]][action["doubtful"]], action["value"])
                  for action in seen.get("script_actions", ())
                  if action["kind"] in SCRIPT_ACTIONS and action["value"] not in seen.get("commands", ())]
        found += [("Created a named lock (mutex)", name) for name in seen.get("mutexes", ())[:16]]
        found += [("Set Windows to move a file at the next start" if move["target"] else
                   "Set Windows to delete a file at the next start",
                   move["source"] + (f" to {move['target']}" if move["target"] else ""))
                  for move in seen.get("reboot_file_moves", ())]
        checks = {}
        for check in record.get("anti_checks") or ():
            kind = next((kind for kind, pattern in CHECKS if pattern.search(check)), "Made other checks that can reveal analysis")
            checks.setdefault(kind, []).append(check)
        found += [(kind, ", ".join(names)) for kind, names in checks.items()]
        if seen.get("printed"):
            found.append(("Printed text", "\n".join(seen["printed"])))
        found += [("This list is not complete", f"Peelback lists only {kept}") for kept in seen.get("left_out", ())]
    return _entries(found) + network_actions(report)


def _registry_change(entry):
    operation, place = entry.get("operation"), entry["key"]
    if operation == "delete key":
        return "Deleted a registry key", place
    place += "\\" + (entry["name"] or "(Default)")
    return ("Deleted a registry value", place) if operation == "delete" else ("Changed the registry", f"{place} = {entry['value']}")


def network_actions(report):
    network = report.get("network") or {}
    downloads = network.get("downloads", ())
    found = [("Tried to download a file", f"{item['url']} to {item['file']}") for item in downloads]
    places = network.get("destinations", ())
    named = {host_of(place) for place in places if "://" in place}
    found += [("Tried to reach", place) for place in places
              if place.casefold() not in named and place not in {item["url"] for item in downloads}]
    prepared = network.get("prepared", ())
    # One of the events that were not recorded may be the request.
    found += [("Prepared to contact" if network.get("dropped_events") else "Prepared to contact, but sent nothing", place)
              for place in prepared]
    more = [(network.get("destinations_left_out", 0) + network.get("prepared_left_out", 0), "place"),
            (network.get("downloads_left_out", 0), "download")]
    if more := [f"{count} more {kind}{'s' if count != 1 else ''}" for count, kind in more if count]:
        found.append(("This list is not complete", f"Peelback leaves out {' and '.join(more)}" if network.get("retained") is False else
                      f"Peelback lists {' and '.join(more)} only in network.json"))
    if lost := network.get("dropped_events"):
        found.append(("This list is not complete", f"Peelback did not record {lost} further network event{'s' if lost != 1 else ''}"))
    return _entries(found)


def _entries(found):
    return [{"what": what, "detail": detail} for what, detail in dict.fromkeys(found)]
