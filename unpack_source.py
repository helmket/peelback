"""Reads programs that are code themselves: which language they are in, what they do and which code they hide.

Each one is read in a process of its own that has limits for memory and time, because the program decides how much there is
to work through. What that process finds arrives line by line, so an early end keeps everything up to that point.
"""

import ast
import base64
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

SECONDS = 25  # For one program.
MEMORY = 640 * 1024 * 1024
GRACE = 3  # Seconds that the process may take longer than it was told to.
MAX_LINES = 20_000
MAX_LAYERS = 200
MAX_ACTIONS = 400
MAX_USED = 3000
MAX_PRINTED = 60
MAX_DETAIL = 2000
MAX_COMMAND = 200_000  # A command line that is taken apart for the code in it, before the report cuts it.
MAX_COMMANDS = 100
MAX_HANDED = 24  # Pieces of code that command lines of one program hold.
MAX_CARRIERS = 6  # One command inside the other.
MAX_CONTEXT = 256 * 1024  # The variables of the environment that go on to the next program. Code is often kept in them.
MAX_SHARED, MAX_SHARED_FILES = 4 * 1024 * 1024, 24  # The files that go on: the script itself and what it wrote.
MAX_TEXT = 4 * 1024 * 1024  # A longer text is no program that someone wrote.
ENGINES = {"python": "unpack_python", "python-bytecode": "unpack_python", "javascript": "unpack_javascript",
           "java": "unpack_java", "java-class": "unpack_java", "batch": "unpack_batch_file", "powershell": "unpack_powershell_file",
           "vbscript": "unpack_wsh_file", "shell": "unpack_sh"}
SOURCE_FORMATS = frozenset(ENGINES)
ENDINGS = {".py": "python", ".pyw": "python", ".py3": "python", ".pyc": "python-bytecode", ".pyo": "python-bytecode",
           ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jse": "javascript", ".es6": "javascript",
           ".bat": "batch", ".cmd": "batch", ".ps1": "powershell", ".psm1": "powershell", ".vbs": "vbscript", ".vbe": "vbscript",
           ".wsf": "vbscript", ".hta": "vbscript", ".sct": "vbscript", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".command": "shell"}
LANGUAGES = {"python": "Python program", "python-bytecode": "compiled Python program", "javascript": "JavaScript program",
             "java": "Java archive", "java-class": "Java class", "batch": "batch file", "powershell": "PowerShell script",
             "vbscript": "Windows script", "shell": "shell script"}

# What a program does, and the words when it only may do that: when a condition is not known, or nothing calls the function.
ACTIONS = {
    "run": ("Starts a program", "May start a program"),
    "download": ("Downloads a file from", "May download a file from"),
    "request": ("Sends a request to", "May send a request to"),
    "send": ("Sends data to", "May send data to"),
    "connect": ("Connects to", "May connect to"),
    "listen": ("Waits for connections at", "May wait for connections at"),
    "send-mail": ("Sends a mail or a file", "May send a mail or a file"),
    "send-data": ("Sends over the connection", "May send over the connection"),
    "install": ("Installs packages", "May install packages"),
    "read": ("Reads the file", "May read the file"),
    "write": ("Writes the file", "May write the file"),
    "append": ("Adds to the file", "May add to the file"),
    "delete": ("Deletes", "May delete"),
    "copy": ("Copies, moves or renames", "May copy, move or rename"),
    "registry": ("Changes the registry", "May change the registry"),
    "inject": ("Writes into another program or runs code there", "May write into another program or run code there"),
    "shellcode": ("Prepares memory for machine code", "May prepare memory for machine code"),
    "native": ("Calls a function of Windows or of a DLL", "May call a function of Windows or of a DLL"),
    "keys": ("Watches the keyboard or mouse", "May watch the keyboard or mouse"),
    "input": ("Presses keys or moves the mouse", "May press keys or move the mouse"),
    "screen": ("Takes a picture of the screen", "May take a picture of the screen"),
    "camera": ("Uses the camera", "May use the camera"),
    "microphone": ("Records sound", "May record sound"),
    "clipboard": ("Reads or changes the clipboard", "May read or change the clipboard"),
    "secrets": ("Reads saved passwords or cookies", "May read saved passwords or cookies"),
    "checks": ("Looks at the computer or for a debugger", "May look at the computer or for a debugger"),
    "end-process": ("Ends a program", "May end a program"),
    "persist": ("Sets a program to start again later", "May set a program to start again later"),
    "account": ("Adds or changes a user account", "May add or change a user account"),
    "protect": ("Changes a protection of the system", "May change a protection of the system"),
    "ask-password": ("Asks the user to type a password into", "May ask the user to type a password into"),
    "navigate": ("Opens the page", "May open the page"),
    "offer": ("Offers a file to save", "May offer a file to save"),
    "cookies": ("Reads the cookies of the page", "May read the cookies of the page"),
    "contacts": ("Reads mails or addresses of", "May read mails or addresses of"),
    "form": ("Looks at a field for passwords or payment data", "May look at a field for passwords or payment data"),
    "protection": ("Turns off or gets around a protection", "May turn off or get around a protection"),
    "assembly": ("Loads a .NET program", "May load a .NET program"),
    "unknown-code": ("Runs code that Peelback could not see, from", "May run code that Peelback could not see, from"),
}

# What the names in a program allow it to do: the area, the words for it, and the functions or modules that stand for it.
ABILITIES = tuple((area, words, re.compile(pattern)) for area, words, pattern in (
    ("Network", "send web requests and download files", r"java\.net\.(?:URL|URLConnection|HttpURLConnection|http\.\w+|http\.\w+\$\w+)\..*"),
    ("Network", "talk to other computers directly", r"java\.net\.(?:Socket|ServerSocket|DatagramSocket|InetAddress)\..*"),
    ("Network", "use a Discord or Telegram account", r"(?:net\.dv8tion\.jda|org\.javacord|org\.telegram|com\.pengrad\.telegrambot)\..*"),
    ("Other programs and services", "start other programs", r"java\.lang\.(?:Runtime\.exec|ProcessBuilder\.start)"),
    ("Other programs and services", "load or call native libraries",
     r"java\.lang\.(?:(?:Runtime|System)\.load(?:Library)?|foreign\..*)|com\.sun\.jna\..*|jdk\.incubator\.foreign\..*"),
    ("Files and folders", "read and write files",
     r"(?:java\.io\.(?:File\w*|RandomAccessFile)|java\.nio\.file\.(?:Files|Path|Paths))\..*"),
    ("Files and folders", "pack or unpack archives", r"java\.util\.(?:zip|jar)\..*"),
    ("Encryption and certificates", "encrypt or decrypt data", r"javax\.crypto\..*"),
    ("Encryption and certificates", "calculate checksums", r"java\.security\.MessageDigest\..*"),
    ("Registry", "use the registry", r"reg\.exe\.registry|com\.sun\.jna\.platform\.win32\.Advapi32(?:Util)?\..*"),
    ("Windows, mouse and keyboard", "use the clipboard", r"java\.awt\.(?:Toolkit\.getSystemClipboard|datatransfer\.Clipboard\..*)"),
    ("Windows, mouse and keyboard", "watch the keyboard or mouse", r"(?:org\.jnativehook|com\.github\.kwhat\.jnativehook)\..*"),
    ("Windows, mouse and keyboard", "press keys or move the mouse by itself", r"java\.awt\.Robot\.(?:key|mouse).*"),
    ("Graphics and printing", "take pictures of the screen", r"java\.awt\.Robot\.(?:create\w*ScreenCapture|getPixelColor)"),
    ("Sound and video", "use the camera", r"(?:com\.github\.sarxos\.webcam|org\.opencv\.videoio\.VideoCapture)\..*"),
    ("Program basics", "load or define Java classes", r"(?:[\w.$]+\.(?:defineClass|defineHiddenClass)|java\.lang\.Class\.forName|"
     r"java\.(?:lang\.ClassLoader|net\.URLClassLoader|security\.SecureClassLoader)\..*)"),
    ("Program basics", "inspect and call Java methods through reflection",
     r"java\.lang\.(?:reflect\..*|invoke\..*|Class\.(?:get(?:Declared)?(?:Method|Field|Constructor)s?|newInstance))"),
    ("Network", "send web requests and download files",
     r"(?:requests|httpx|aiohttp|urllib3?|urllib2|cloudscraper|curl_cffi|tls_client|http\.client|wget)\b.*|"
     r"https?(?:\.(?:get|request|Agent))?|(?:axios|got|request|needle|superagent|node-fetch|undici|jquery)\b.*|fetch|"
     r"(?:MSXML2|Microsoft|WinHttp)\.\w*(?:XMLHTTP|WinHttpRequest)\b.*"),
    ("Network", "talk to other computers directly", r"(?:socket|websockets?|asyncio\.open_connection|paramiko|ftplib|telnetlib)\b.*|"
     r"(?:net|tls|dgram|ws|socket\.io-client|ssh2|basic-ftp|mqtt)(?:\.(?!createServer).*)?"),
    ("Network", "send mails", r"(?:smtplib|nodemailer|emailjs|Outlook\.Application|CDO\.Message)\b.*"),
    ("Network", "use a Discord or Telegram account", r"(?:discord|disnake|nextcord|telebot|telegram|telethon|pyrogram|aiogram|discord\.js|discord-webhook-node|"
     r"node-telegram-bot-api|telegraf|whatsapp-web\.js)\b.*"),
    ("Network", "accept connections from other computers", r"(?:flask|fastapi|http\.server|socketserver|django|bottle|express|koa|fastify)\b.*|"
     r"(?:http|https|net)\.createServer"),
    ("Other programs and services", "start other programs", r"subprocess\b.*|os\.(?:system|popen|startfile|exec\w+|spawn\w+)|pty\b.*|"
     r"(?:child_process|execa|cross-spawn|shelljs|node-pty|Shell\.Application)\b.*|WScript\.Shell(?:\.(?:Run|Exec))?|"
     r"Win32_Process\b.*"),
    ("Other programs and services", "list or end running programs", r"psutil\b.*|os\.kill|wmi\b.*|ps-list|find-process|tree-kill|process\.kill|WMI\b.*"),
    ("Other programs and services", "call Windows functions directly", r"ctypes\b.*|win32\w+\b.*|pywintypes|cffi\b.*|(?:ffi-napi|koffi|edge-js)\b.*"),
    ("Other programs and services", "install more packages", r"pip\b.*|ensurepip\b.*"),
    ("Encryption and certificates", "encrypt or decrypt data", r"(?:Crypto|Cryptodome|cryptography|pyaes|nacl|rsa|crypto-js|node-forge|tweetnacl)\b.*|"
     r"crypto\.(?:create(?:Dec|C)ipher(?:iv)?|public\w+|private\w+|subtle)"),
    ("Encryption and certificates", "read secrets that Windows protects for the user", r"(?:.*\.)?(?:CryptUnprotectData|unprotectData)|win32crypt\b.*|"
     r"(?:win-dpapi|@primno/dpapi|electron\.safeStorage)\b.*"),
    ("Encryption and certificates", "calculate checksums", r"hashlib\b.*|crypto\.create(?:Hash|Hmac)"),
    ("Registry", "use the registry", r"_?winreg\b.*|(?:regedit|registry-js|native-reg|windows\.registry)\b.*|WScript\.Shell\.Reg\w+"),
    ("Users and permissions", "read passwords and cookies that browsers keep", r"browser_cookie3\b.*|(?:keyring|keytar)\b.*"),
    ("Users and permissions", "read the name of the user or computer", r"getpass\b.*|platform\b.*|os\.(?:getlogin|hostname|userInfo|cpus|networkInterfaces)|"
     r"(?:systeminformation|node-machine-id|WScript\.Network)\b.*"),
    ("Files and folders", "read databases", r"(?:better-)?sqlite3\b.*|sql\.js"),
    ("Files and folders", "copy, move or delete files", r"shutil\b.*|os\.(?:remove|unlink|rename|replace|rmdir)|(?:rimraf|fs-extra)\b.*|"
     r"fs\.(?:promises\.)?(?:copyFile|cp|rename|unlink|rm|rmdir)(?:Sync)?|Scripting\.FileSystemObject\.(?:Copy|Move|Delete)\w+"),
    ("Files and folders", "read and write files", r"open|io\.open|pathlib\b.*|fs(?:\.(?!promises|copy|cp|rename|unlink|rm).*)?|Scripting\.FileSystemObject|ADODB\.Stream"),
    ("Files and folders", "pack or unpack archives", r"(?:zipfile|tarfile|pyzipper|rarfile|py7zr|zlib|adm-zip|archiver|jszip|unzipper|7zip-min|tar)\b.*"),
    ("Windows, mouse and keyboard", "watch the keyboard or mouse", r"(?:pynput|keyboard|mouse|pyHook|pyWinhook|iohook|uiohook-napi|node-global-key-listener|gkm)\b.*"),
    ("Windows, mouse and keyboard", "press keys or move the mouse by itself", r"(?:pyautogui|pydirectinput|robotjs|@nut-tree/nut-js)\b.*|WScript\.Shell\.SendKeys"),
    ("Windows, mouse and keyboard", "use the clipboard", r"(?:pyperclip|win32clipboard|clipboard|clipboardy|navigator\.clipboard|electron\.clipboard)\b.*"),
    ("Windows, mouse and keyboard", "show windows", r"(?:tkinter|Tkinter|PyQt\d|PySide\d|wx|customtkinter|kivy|pygame|webview|electron\.(?:app|BrowserWindow))\b.*|electron"),
    ("Graphics and printing", "take pictures of the screen", r"(?:PIL\.)?ImageGrab\b.*|(?:mss|pyscreenshot|screenshot-desktop|"
     r"electron\.desktopCapturer)\b.*"),
    ("Sound and video", "use the camera", r"cv2\b.*|node-webcam\b.*|navigator\.(?:mediaDevices\.)?getUserMedia"),
    ("Sound and video", "record or play sound", r"(?:pyaudio|sounddevice|speech_recognition|pyttsx3|playsound|winsound)\b.*"),
    ("Network", "send web requests and download files", r"curl|tftp|ftpget|ftpput"),
    ("Network", "talk to other computers directly", r"nc|ncat|netcat|socat|telnet|ssh|scp|rsync|ftp"),
    ("Other programs and services", "list or end running programs", r"kill|pkill|killall"),
    ("Other programs and services", "install more packages", r"apt|apt-get|yum|dnf|apk|pacman|brew|opkg|zypper"),
    ("Other programs and services", "set programs to run later or keep them running", r"crontab|systemctl|launchctl|nohup|setsid|at"),
    ("Users and permissions", "add or change user accounts", r"useradd|adduser|usermod|passwd|chpasswd|dscl"),
    ("Users and permissions", "run commands as the administrator", r"sudo|su|doas"),
    ("Files and folders", "copy, move or delete files", r"cp|mv|rm|shred|ln"),
    ("Files and folders", "read and write files", r"cat|tee|dd|find|mkdir|chmod"),
    ("Files and folders", "pack or unpack archives", r"gzip|gunzip|zcat|bzip2|xz|unzip"),
    ("Encryption and certificates", "encrypt or decrypt data", r"openssl"),
    ("Program basics", "run code that it makes itself", r"marshal\b.*|types\.(?:FunctionType|CodeType)|exec|eval|vm\b.*|module"),
    # Cmdlets of PowerShell, written as it writes them.
    ("Network", "send web requests and download files", r"Invoke-(?:WebRequest|RestMethod)|Start-BitsTransfer"),
    ("Network", "talk to other computers directly", r"Test-(?:Net)?Connection"),
    ("Network", "send mails", r"Send-MailMessage"),
    ("Other programs and services", "start other programs", r"Start-(?:Process|Job)|Invoke-(?:Item|Command|WmiMethod|CimMethod)"),
    ("Other programs and services", "list or end running programs", r"(?:Get|Stop)-Process|(?:Get|Stop|New|Set|Start)-Service"),
    ("Registry", "use the registry", r"(?:New|Set|Get|Remove)-ItemProperty"),
    ("Files and folders", "copy, move or delete files", r"(?:Copy|Move|Remove|Rename)-Item"),
    ("Files and folders", "read and write files", r"(?:Get|Set|Add)-Content|Out-File|New-Item|Get-ChildItem"),
    ("Files and folders", "pack or unpack archives", r"(?:Compress|Expand)-Archive"),
    ("Windows, mouse and keyboard", "use the clipboard", r"(?:Get|Set)-Clipboard"),
    ("Program basics", "run code that it makes itself", r"Invoke-Expression|Add-Type"),
))


def language_of(data, name="", guess=False):
    """The format of a program that is code, or None. guess allows an opinion on a text without a name that says it."""
    from unpack_python import bytecode_version, decode
    if bytecode_version(data):
        return "python-bytecode"
    ending = os.path.splitext(name)[1].lower()
    kind = ENDINGS.get(ending)
    if kind == "python-bytecode" and data[:1] in (b"c", b"\xe3"):  # Code without the header of a file.
        return kind
    if kind == "python-bytecode" or len(data) > MAX_TEXT and kind is None:
        return None
    marked = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    wide = None if marked else _wide(data)
    if b"\0" in data[:4096] and not marked and not wide and not _carries_data(data, kind):
        return None
    # A batch file under the name of a PowerShell script: no script of PowerShell can begin this way.
    if kind == "powershell" and BATCH_START.match(data[:600].decode("utf-16" if marked else wide or "latin-1", "replace")):
        return "batch"
    if kind:  # A page that only carries the name of a script is none.
        return None if ending not in PAGE_ENDINGS and PAGE.match(data[:600].decode(wide or "latin-1", "replace").lstrip("\xef\xbb\xbf")) else kind
    first = data[:200].partition(b"\n")[0]
    if first.startswith(b"#!") and (hit := re.search(SHEBANG, first)):
        return "python" if hit["python"] else "javascript" if hit["js"] else "powershell" if hit["pwsh"] else "shell"
    if not guess or not re.fullmatch(r"(?:\.(?:txt|log|bin|dat|tmp|sample|vir|malware|mal))?|\.[\da-f]{32,64}", ending):
        return None
    # A batch file can put the mark of UTF-16 in front of plain text, so that an editor shows nothing readable.
    if data[:2] == b"\xff\xfe" and b"\0" not in data[:4096] and data[2:12].isascii():
        return _guess(data[2:].decode("latin-1"))
    return _guess(data.decode(wide, "replace") if wide else decode(data))


def _carries_data(data, kind):
    """A shell script with packed data behind the line that ends it, as gzexe and makeself write them."""
    head = data[:4096].partition(b"\0")[0]
    first = head[:200].partition(b"\n")[0]
    hit = first.startswith(b"#!") and re.search(SHEBANG, first)
    shell = kind == "shell" or kind is None and hit and not (hit["python"] or hit["js"] or hit["pwsh"])
    return bool(shell and re.search(rb"(?m)^[^#\n]*\bexit\b", head))


def _wide(data):
    """The encoding of UTF-16 text without a mark, or None."""
    start = data[:4096]
    for name, low in (("utf-16-le", 0), ("utf-16-be", 1)):
        half = len(start) // 2
        if half > 3 and start[1 - low::2].count(0) > half * 0.9 and start[low::2].count(0) == 0:
            return name
    return None


BATCH_START = re.compile(r"(?i)\ufeff?(?:\xef\xbb\xbf)?(?:[ \t\r]*(?:(?:cls|rem\b|::)[^\n]*)?\n)*[ \t]*@echo[ \t]+off\b")
PAGE_ENDINGS = (".hta", ".wsf", ".sct")
PAGE = re.compile(r"\s*(?:<!--.*?-->\s*)*<(?:!doctype html|html\b)", re.I | re.S)
SHEBANG = rb"(?P<python>python)|\b(?:(?P<js>node|bun|deno)|(?P<pwsh>pwsh)|(?:ba|da|a|k|z)?sh|busybox)\b"
JAVASCRIPT_SIGNS = re.compile(r"^[ \t]*(?:(?:var|let|const) [\w$\[{]|(?:async )?function\b[ *\w$]*\(|(?:if|for|while|switch) ?\(.*\{[ \t]*$|"
                              r"import .*? from [\"']|import [\"']|export (?:default|const|function|class)|\}[ \t]*(?:else|catch)|[!(;+]*\(?(?:async )?function\b)|"
                              r"\brequire\([\"']|=>|^[ \t]*(?:[\w$.]+\(.*\);?|(?:while|for|if) ?\(.*)[ \t]*$|\beval\(|\bnew (?:Function|ActiveXObject|Function)\(|"
                              r"\b(?:document|window|console|WScript|process)\.\w|\b(?:window|self|this|globalThis)\[|\bString\.fromCharCode\b|"
                              r"\[\]\[\(!\[\]\+\[\]\)|\u03c9", re.M)
# Words that only JavaScript starts a program with, whatever its texts say.
JAVASCRIPT_START = re.compile(r"(?:^|[;{}])[ \t]*(?:var|let|const) [\w$]+[ \t]*(?:=|;|,)|\bfunction\b[ \w]*\([\w, ]*\)[ \t]*\{", re.M)
OTHER_SIGNS = re.compile(r"^[ \t]*(?:#include\b|using [\w.]+;|namespace \w|package [\w.;]+|import java|<\?php|<\?xml|@echo|Dim \w|Sub \w|\$\w+ ?=|"
                         r"param ?\(|public (?:static |final )*(?:class|void)|FROM \S+(?: AS \w+)?$|\{\s*\"|#(?:requires|define|pragma)\b)", re.M | re.I)
# Source of languages that Peelback does not read. Looked for outside of texts, which often hold code of another kind.
FOREIGN_SIGNS = re.compile(r"^[ \t]*(?:#include\b|#define \w|<\?php|using [\w.]+;|namespace [\w.]+[ \t]*(?:\{|;|$)|package [\w.]+;?[ \t]*$|"
                           r"import java[\w.]*;|(?:public|private|internal|protected) [\w<>\[\] ]*?\b(?:class|static|void|interface)\b|"
                           r"func (?:\(\w+ \*?\w+\) )?\w+\(.*\{|(?:pub )?fn \w+.*\(|use \w+::|let mut \w|(?:int|void|char) \*?\w+\([^$]*\)[ \t]*\{?[ \t]*$|"
                           r"(?:SELECT .+ FROM|INSERT INTO|CREATE (?:TABLE|VIEW|DATABASE)|UPDATE \w+ SET|DELETE FROM)\b|"
                           r"FROM [\w./-]+(?::[\w.-]+)?(?: AS \w+)?[ \t]*$|Imports [\w.]+|Attribute VB_)", re.M)
TEXTS = re.compile(r"(\"|')(?:\\.|(?!\1)[^\\\n])*\1")
PYTHON_SIGNS = re.compile(r"^[ \t]*(?:import [\w., ]+(?:;|$)|from [\w.]+ import |def \w+\(.*\).*:|class \w+.*:[ \t]*$|"
                          r"(?:if|elif|while|for|with|try|except|else)\b[^{;]*:[ \t]*(?:#.*)?$|exec\(|print[ (]|@\w)|__import__\b", re.M)

# Where a command can begin in a script.
_START = r"(?:^|[;&|({]|\bthen |\bdo )[ \t]*@?"


def _signs(flags, *pairs):
    return tuple((weight, re.compile(pattern.replace("\0", _START), flags)) for weight, pattern in pairs)


# What only one of the script languages writes. Each kind of sign counts once; two points are enough.
SCRIPT_SIGNS = {
    "batch": _signs(
        re.M | re.I,
        (3, r"^[ \t]*@?\^?e\^?c\^?h\^?o\^? +\^?o\^?f\^?f\b"), (2, r"^[ \t]*@echo "), (2, r"%[\w#$]+:~-?\d+(?:,-?\d+)?%"),
        (1, r"%[\w#$]+:[^%=\n]+=[^%\n]*%"), (1, "\0set (?:/[ap] )?\"?[\\w#$]*=?[\\w#$]+=|\0set \"\""), (2, r"%~[a-z]*\d"),
        (2, "\0(?:goto :?\\w+|call :\\w+|setlocal\\b|endlocal\\b|exit /b)"), (1, r"^[ \t]*:\w+[ \t]*$"), (1, r"^[ \t]*(?:@?rem\b|::)"),
        (2, r"\bif (?:/i )?(?:not )?(?:exist |defined |errorlevel |\"?%)"), (2, r"\bfor /[dflr] "), (1, r"%%~?[a-z]\b"), (1, r"![a-z_]\w*!"),
        (2, "\0(?:cmd(?:\\.exe)? /[a-z]|powershell(?:\\.exe)?[ \\t]+[-/]|start /|reg (?:add|delete) |schtasks /|taskkill /|del /|copy /y|"
            r"attrib [+-]|mshta |bitsadmin /|certutil (?:-|/)|wmic |net (?:user|start|stop|localgroup) |timeout /t |chcp \d)"),
        (2, r"(?:%[\w#$]+%){3}"), (1, r"%[a-z_]\w*%"), (2, r"\w\^\w\^\w"), (1, r">[ \t]*nul\b"),
    ),
    "powershell": _signs(
        re.M | re.I,
        (2, r"(?<![\w$-])(?:get|set|new|invoke|start|stop|add|remove|write|out|import|foreach|where|select|convertto|convertfrom|test|"
            r"join|expand|register|copy|move|rename)-[a-z]{2,}(?![\w-])"),
        (2, r"\[(?:system\.)?(?:convert|text\.|io\.|net\.|reflection\.|runtime\.|char\b|string\b|int\b|byte\b|environment\b)[\w.]*(?:\[\])?\]"),
        (2, r"\$env:\w"), (2, r"(?:^|[\s(;|&.])(?:iex|iwr|irm|gci|gal|gcm)(?=[\s(;|)]|$)"), (2, r"(?<![\w-])-(?:join|bxor)\b"),
        (2, r"(?<![\w-])-(?:replace|split)[ \t]*[\"'(]"), (2, r"[\"'][ \t]*-f[ \t]*[\"'($]"), (2, r"\$(?:true|false|null)\b"),
        (2, r"\|[ \t]*[%?][ \t]*\{"), (2, r"\bparam[ \t]*\([ \t]*(?:\[|\$)"), (2, r"\w`\w+`\w"), (1, r"^[ \t]*\$\w+[ \t]*\+?="),
        (1, r"\$_\b"), (1, r"&[ \t]*\("), (1, r"\$\w+\.\w+\("), (2, r"\$\{\w+\}[ \t]*="), (2, r"::\w+\("),
        (2, r"(?:^|[;|({])[ \t]*[&.][ \t]*\([ \t]*(?:''|\"\")[ \t]*\+"),
    ),
    "vbscript": _signs(
        re.M | re.I,
        (2, r"(?:^|:)[ \t]*dim \w+(?:\([\d, ]*\))?(?:[ \t]*,[ \t]*\w+(?:\([\d, ]*\))?)*[ \t]*(?:$|:|')"),
        (2, r"\bset \w+[ \t]*=[ \t]*(?:createobject|getobject|wscript\.|new )"), (1, r"\bcreateobject[ \t]*\("),
        (2, r"(?:^|:)[ \t]*on error (?:resume next|goto 0)"), (2, r"(?:^|:)[ \t]*end (?:sub|function|if|with|select|class)\b"),
        (2, r"(?:^|:)[ \t]*execute(?:global)?[ \t(]"), (2, r"^[ \t]*(?:else)?if .+ then[ \t]*(?:'.*)?$"), (2, r"^[ \t]*wscript\.\w+[ \t]+[\"\w]"),
        (1, r"\bchr[wb]?[ \t]*\([ \t]*[\d(]"), (1, r"[\"')][ \t]*&[ \t]*(?:chr|vb|\"|\w+\()"), (1, r"\bvb(?:crlf|hide|nullstring|lf)\b"),
        (1, r"^[ \t]*(?:sub|function) \w+(?:\(.*\))?[ \t]*$"), (1, r"^[ \t]*(?:for each \w+ in |next\b|loop\b|wend\b)"),
        (1, r"\b(?:strreverse|msgbox)\b"), (1, r"\bwscript\.(?:shell|sleep|quit|scriptfullname|arguments)\b"),
    ),
    "shell": _signs(
        re.M,
        (2, "\0(?:el)?if \\[\\[? "), (2, r"(?:^|;)[ \t]*(?:fi|done|esac)\b"), (2, r"(?:^|;|\]\]?;)[ \t]*then[ \t]*$|\]\]?;[ \t]*then\b"),
        (2, r"\|[ \t]*(?:sudo )?(?:/bin/)?(?:ba|da|z)?sh\b"), (2, r"\bbase64[ \t]+(?:-d|-D|--decode)\b"), (2, r"\$\{IFS\}|\$IFS\b"),
        (2, r"\$''"), (2, "\0(?:sudo |chmod |chown |apt(?:-get)? |yum |dnf |apk |export \\w+=|unset \\w|nohup |wget |curl |"
            r"mkdir -p |rm -[rf]+ |uname\b|systemctl |crontab |launchctl |echo -[en]+ |cd [/~]|cp -|tar -?[xcz]|xxd -)"),
        (1, "\0(?:echo|printf|grep|sed|awk|cat|mv|read|source) "), (1, r"\$\("), (1, r"\$\{\w+[^}\n]*\}"), (1, r"\$[\w@#?*]"),
        (1, r"^[ \t]*\w+=(?:\"\"|''|\$|[\w/.:-]*)[ \t]*(?:$|;)"), (2, r">[ \t]*/dev/null"), (1, r"/(?:tmp|etc|usr|bin|dev|var)/"),
        (2, r"^[ \t]*\w+[ \t]*\(\)[ \t]*\{"), (2, "\0eval (?:\"\"|''|\\$)"),
    ),
}


def _script(text):
    """Which script language the text is written in, or None."""
    bare = TEXTS.sub(lambda hit: hit[1] * 2, text)
    points = {form: sum(weight for weight, pattern in signs if pattern.search(bare)) for form, signs in SCRIPT_SIGNS.items()}
    if re.search(r"^[ \t]*(?:var|let|const|function)\b.*[;{][ \t]*$|;[ \t]*$", bare, re.M):
        points["vbscript"] = 0
    if re.search(r"\bAs (?:String|Integer|Long|Object|Boolean|Byte|Variant)\b", bare):  # Visual Basic and VBA name the types.
        points["vbscript"] = 0
    best = max(points, key=points.get)
    return best if points[best] >= 2 else None


def _guess(text):
    if not text.strip() or not text[:4096].isprintable() and any(c < " " and c not in "\t\r\n\f" for c in text[:4096]):
        return None
    sample = text[:200_000].replace("\r\n", "\n")
    start = sample.lstrip()
    if start.startswith("<"):  # Pages and XML, of which only those that Windows runs are programs.
        head = start[:20_000]
        if re.search(r"<hta:application|<(?:job|package)\b[\s\S]*?<script\b|<script[^>]*\blanguage[ \t]*=[ \t]*[\"']?vbscript", head, re.I):
            return "vbscript"
        if not head.startswith("<#"):  # A comment of PowerShell.
            return None
    if start[:1] in ("{", "["):
        try:
            json.loads(text)
            return None
        except (ValueError, RecursionError):
            pass
    if len(re.findall(r"^[ \t]{0,3}```[\w+-]*[ \t]*$", sample, re.M)) > 1:  # A text that quotes code.
        return None
    lines = [line for line in sample[:20_000].split("\n") if line.strip() and not line.lstrip().startswith("#")]
    if sum(bool(re.match(r"[ \t]*(?:- )?[\w.-]+:(?:[ \t]|$)|[ \t]*- ", line)) for line in lines) > len(lines) * 0.6:
        return None  # YAML, whose values can be commands.
    if PYTHON_SIGNS.search(sample) and not JAVASCRIPT_START.search(sample):
        try:
            ast.parse(text)
            return "python"
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            if re.search(r"^[ \t]*(?:import [\w., ]+$|from [\w.]+ import |def \w+\(|print[ \t]+['\"])", sample, re.M):
                return "python"
    # Texts of several lines, such as C# that a script compiles, say nothing about the script around them.
    bare = TEXTS.sub(lambda hit: hit[1] * 2, re.sub(r"@([\"'])\n[\s\S]*?\n\1@|\"\"\"[\s\S]*?\"\"\"", "", sample))
    if FOREIGN_SIGNS.search(bare):
        return None
    from unpack_javascript import looks_right
    if JAVASCRIPT_START.search(bare) and looks_right(text):
        return "javascript"
    if form := _script(sample):
        return form
    if JAVASCRIPT_SIGNS.search(sample) and not OTHER_SIGNS.search(sample[:20_000]):
        return "javascript" if looks_right(text) else None
    return None


class Events:
    """The side of the process: writes down each finding once, as a line of JSON."""

    def __init__(self, stream, room):
        self.stream, self.room, self.seen = stream, room, set()
        self.counts = {}
        self.commands, self.texts, self.written, self.environment, self.context = {}, {}, {}, {}, {}
        self.script, self.folder = "", ""

    def send(self, kind, limit, key, record):
        if (kind, key) in self.seen:
            return
        count = self.counts[kind] = self.counts.get(kind, 0) + 1
        if count > limit:
            if count == limit + 1:
                self.write({"kind": "left-out", "what": kind})
            return
        self.seen.add((kind, key))
        self.write({"kind": kind, **record})

    def write(self, record):
        self.stream.write(json.dumps(record, ensure_ascii=True).encode("ascii") + b"\n")
        self.stream.flush()

    def layer(self, name, data, what, form, level=0, path=None, **more):
        """Something that the program held inside. form is its format, or None when that is still to be found out.

        path is where the program writes it, for a file.
        """
        if len(data) > self.room:
            self.write({"kind": "left-out", "what": "layer"})
            return
        before = len(self.seen)
        self.send("layer", MAX_LAYERS, (form, data), {"name": name, "data": base64.b64encode(data).decode("ascii"), "what": what,
                                                     "format": form, "level": level, "path": path, **more})
        if len(self.seen) > before:
            self.room -= len(data)
            self.texts[_same(data)] = name
            if path:
                self.written[str(path).casefold()] = str(path)

    def command(self, line, may=False):
        """A command line that the program starts, whole. The code in it is taken out at the end."""
        line = str(line)[:MAX_COMMAND]
        if line in self.commands or len(self.commands) < MAX_COMMANDS:
            self.commands[line] = self.commands.get(line, True) and bool(may)

    def variable(self, name, value):
        """A variable of the environment that the program sets for what it starts."""
        # A disguised script sets hundreds of variables, so there is room for many.
        if isinstance(name, str) and isinstance(value, str) and "\u2039" not in name + value and (
                name in self.environment or len(self.environment) < 4000):
            self.environment[name] = value

    def place(self, script, folder=""):
        """Where the program is and in which folder it works, which the next one can ask for."""
        self.script, self.folder = str(script), str(folder or "")

    def hand_over(self):
        """Take the code out of the commands that were started, once everything that was written is known."""
        handover, ended = _Handover(), list(self.commands.items())
        for line, may in ended:
            handover.may = may
            try:
                handover.take(line)
            except (ValueError, IndexError, RecursionError):
                pass  # A command line that cannot be taken apart stays as it is in the list of actions.
        known = [detail.casefold() for (kind, key) in self.seen if kind == "action" for name, detail, _ in [key] if name == "unknown-code"]
        for url, may in handover.fetched:
            if not any(url.casefold() in detail for detail in known):
                self.action("unknown-code", f"{url} (answer from the web)", may)
        count = 0
        for data, form, what, may in handover.code:
            if count >= MAX_HANDED or (key := _same(data)) in self.texts:
                if self.texts.get(_same(data)):  # The engine made this layer itself.
                    self.send("onward", MAX_HANDED, self.texts[_same(data)], {"name": self.texts[_same(data)]})
                continue
            count += 1
            ending = {"powershell": "ps1", "batch": "cmd", "shell": "sh", "python": "py", "javascript": "js", "vbscript": "vbs"}
            self.layer(f"command.{ending.get(form, 'txt')}", data, what, form, handed=True, may=may)
        names = {}
        for path in self.written.values():
            names.setdefault(path.casefold(), path)
            names.setdefault(path.replace("\\", "/").rsplit("/", 1)[-1].casefold(), path)
        for target, arguments, form, line, may in handover.files:
            wanted = target.casefold()
            if not (path := names.get(wanted) or names.get(wanted.replace("\\", "/").rsplit("/", 1)[-1])):
                continue
            self.send("started", MAX_HANDED, path, {"path": path, "format": form, "command": line[:MAX_DETAIL], "may": may,
                                                    "arguments": [word[:MAX_DETAIL] for word in arguments]})
        environment, room = {}, MAX_CONTEXT
        for name, value in self.environment.items():
            if len(name) + len(value) <= room:
                environment[name] = value
                room -= len(name) + len(value)
        self.write({"kind": "world", "environment": environment, "folder": self.folder[:1000], "path": self.script[:1000]})

    def action(self, kind, detail="", may=False):
        if kind == "run":
            self.command(detail, may)
        detail = str(detail)[:MAX_DETAIL]
        if not may or ("action", (kind, detail, False)) not in self.seen:
            self.send("action", MAX_ACTIONS, (kind, detail, may), {"action": kind, "detail": detail, "may": bool(may)})

    def used(self, name, module=False):
        self.send("used", MAX_USED, name, {"name": str(name)[:200]})

    def note(self, text):
        self.send("note", 20, text, {"text": text})

    def printed(self, text):
        self.send("printed", MAX_PRINTED, text, {"text": text[:MAX_DETAIL]})

    def readable(self, name, data):
        if len(data) <= self.room:
            self.write({"kind": "readable", "name": name, "data": base64.b64encode(data).decode("ascii")})

    def failed(self):
        self.write({"kind": "failed"})


class Findings:
    """What the process said about one program."""

    def __init__(self):
        self.layers, self.actions, self.used, self.notes, self.printed = [], [], [], [], []
        self.readable, self.failed, self.ended, self.left_out = None, False, None, []
        self.world = {}
        self.started, self.onward = {}, []  # The files of the program that a command starts, and the next pieces of code.
        self.done = False

    def take(self, line):
        item = json.loads(line)
        kind = item.pop("kind")
        if kind == "layer":
            self.layers.append({**item, "data": base64.b64decode(item["data"])})
        elif kind == "action":
            self.actions.append(item)
        elif kind == "started":
            self.started[item["path"].casefold()] = item
        elif kind == "world":
            self.world = item
        elif kind == "onward":
            self.onward.append(item["name"])
        elif kind == "used":
            self.used.append(item["name"])
        elif kind == "note":
            self.notes.append(item["text"])
        elif kind == "printed":
            self.printed.append(item["text"])
        elif kind == "readable":
            self.readable = item["name"], base64.b64decode(item["data"])
        elif kind == "left-out":
            self.left_out.append(item["what"])
        elif kind == "failed":
            self.failed = True
        elif kind == "done":
            self.done = True

    def hands_on(self, data, name, inherited):
        """What code that this program starts finds: the variables, the folder, this script and the files that it wrote."""
        path = self.world.get("path") or f"C:\\Users\\Alex\\Desktop\\{os.path.basename(name.replace(chr(92), '/'))}"
        folder = self.world.get("folder") or inherited.get("folder", "")
        files, room = {}, MAX_SHARED
        written = [(item["path"], item["data"]) for item in self.layers if item.get("path")]
        for target, content in [(path, data), *written, *inherited.get("files", {}).items()]:
            if folder and not re.match(r"[A-Za-z]:|[\\/%\u2039]", target):
                target = folder.rstrip("\\/") + ("\\" if "\\" in folder else "/") + target
            if target not in files and len(files) < MAX_SHARED_FILES and len(content) <= room:
                files[target] = content
                room -= len(content)
        environment = {**inherited.get("environment", {}), **self.world.get("environment", {})}
        return {"environment": environment, "folder": folder, "path": path, "files": files}

    def report(self, form):
        """The part of report.json that says what the program is and does."""
        name = LANGUAGES[form]
        text = [f"This is a {name}."] + self.notes
        onward = self.onward + [item["name"] for item in self.layers if item.get("handed")]
        onward += [item["path"].replace("\\", "/").rsplit("/", 1)[-1] for item in self.started.values()]
        if onward:
            text.append(f"It goes on in code that it starts: {', '.join(list(dict.fromkeys(onward))[:6])}.")
        sure = {(item["action"], item["detail"]) for item in self.actions if not item["may"]}
        listed = [(ACTIONS[item["action"]][item["may"]], item["detail"]) for item in self.actions
                  if not item["may"] or (item["action"], item["detail"]) not in sure]
        if self.printed:
            listed.append(("Prints text", "\n".join(self.printed)))
        if left := [{"action": "actions", "layer": "pieces of code or files", "used": "names", "printed": "lines of text"}[kind]
                    for kind in dict.fromkeys(self.left_out) if kind != "note"]:
            listed.append(("This list is not complete", f"Peelback leaves out some {' and '.join(left)}"))
        return {"about": {"kind": name, "text": text}, "capabilities": abilities(self.used),
                "actions": [{"what": what, "detail": detail} for what, detail in dict.fromkeys(listed)],
                "behavior": [{"kind": item["action"], "detail": item["detail"], "may": item["may"]} for item in self.actions]}


def abilities(names):
    """What the libraries and functions that a program names are for."""
    areas, other = {}, []
    for name in names:
        hits = [(area, words) for area, words, pattern in ABILITIES if pattern.fullmatch(name)]
        for area, words in hits:
            areas.setdefault(area, {}).setdefault(words, []).append(name)
        if not hits:
            other.append(name)
    found = []
    for area, words in areas.items():
        functions = list(dict.fromkeys(name for listed in words.values() for name in listed))
        found.append({"area": area, "count": len(functions), "functions": functions[:60],
                      "abilities": [{"can": can, "functions": listed[:12]} for can, listed in words.items()]})
    found.sort(key=lambda item: (item["area"] == "Program basics", -item["count"], item["area"]))
    if other:
        found.append({"area": "Other names", "count": len(other), "functions": other[:60], "abilities": []})
    return found


def _same(data):
    """What makes two pieces of code the same one: quotes, blanks and escapes differ with the way they were passed on."""
    return hash(data.translate(None, b" \t\n\r\v\f\0\"'\\^`").lower())


POSIX = re.compile(r"(?:^|[\s;|&='\"(])/(?:bin|usr|tmp|etc|var|dev|opt|home|Users|Library)/|"
                   r"\b(?:sudo|chmod|nohup|bash|zsh)\b|\$\(|\bsh -c\b|\|\s*(?:ba|da|z)?sh\b|/dev/null")
WINDOWS = re.compile(r"\.(?:exe|bat|cmd|ps1|vbs)\b|\b(?:cmd|powershell|pwsh|mshta|[wc]script|schtasks|rundll32)\b|"
                     r"%\w+%|\b[a-z]:\\|>\s*nul\b", re.I)
WEB = re.compile(r"\b(?:https?|ftp)://[^\s\"'|<>;&)`]+", re.I)
FETCHERS = ("curl", "wget", "iwr", "invoke-webrequest", "fetch", "lwp-download")
# Languages of a command line: the format of the code, and the options that the code follows.
INTERPRETERS = {"sh": ("shell", "-c"), "bash": ("shell", "-c"), "zsh": ("shell", "-c"), "dash": ("shell", "-c"), "ash": ("shell", "-c"),
                "ksh": ("shell", "-c"), "python": ("python", "-c"), "py": ("python", "-c"), "pythonw": ("python", "-c"),
                "node": ("javascript", "-e", "-p", "--eval", "--print"), "perl": (None, "-e", "-E"), "ruby": (None, "-e"),
                "php": (None, "-r"), "osascript": (None, "-e")}
# Commands that do nothing by themselves, so a chain with only one other command needs no layer of its own.
FILLERS = {"chcp", "cd", "echo", "exit", "timeout", "ping", "sleep", "cls", "pause", "set-location", "title", "color", "true", ":"}


class _Handover:
    """Finds the code that command lines hold, the files with code that they start and the code that they fetch."""

    def __init__(self):
        self.code, self.files, self.fetched, self.may = [], [], [], False
        self.work = 4 * MAX_COMMAND

    def layer(self, code, form, what):
        code = code.strip()
        if isinstance(form, str) or form is None:
            if code and not re.fullmatch(r"(?:\s|\u2039[^\u203a]*\u203a|[\"'&|;()])*", code):
                self.code.append(((code + "\n").encode("utf-8", "replace"), form, what, self.may))

    def fetch(self, text):
        for url in WEB.findall(text):
            if (url, self.may) not in self.fetched:
                self.fetched.append((url, self.may))

    def file(self, target, arguments, form, line):
        target = target.strip().strip("\"'")
        if target and "://" not in target:
            self.files.append((target, [str(word) for word in arguments][:30], form, line, self.may))

    def take(self, line, depth=0):
        from unpack_start import split_command_line
        line = line.strip().lstrip("@").strip()
        self.work -= len(line) + 1
        if not line or depth > MAX_CARRIERS or self.work < 0:
            return
        posix = bool(POSIX.search(line)) and not WINDOWS.search(line)
        # A path of Windows with blanks in it is often given without quotes.
        head = re.match(r'(?i)([a-z]:\\[^"\n]*?\\(?:powershell|pwsh|cmd|wscript|cscript|mshta|node|pythonw?)\.exe)(?=\s|$)', line)
        head = head or re.match(r'"[^"]*"|[^\s"]+', line)
        if not head:
            return
        program, rest = head[0].strip('"'), line[head.end():].strip()
        tool = _tool(program.replace("^", ""))
        if tool in ("powershell", "pwsh"):
            return self.powershell(rest, line, depth)
        if tool == "cmd" or program.casefold() in ("%comspec%", "%comspec:~0%"):
            return self.cmd(rest, depth)
        parts = _split(line, posix)
        if len(parts) > 1:
            return self.chain(line, parts, posix, depth)
        words = split_command_line(line)[1:]
        if posix or tool in INTERPRETERS:
            words = _words(rest)
        low = [word.casefold() for word in words]
        if tool in INTERPRETERS:
            return self.interpreter(tool, words, line, depth)
        if tool in ("java", "javaw") and "-jar" in low:
            at = low.index("-jar") + 1
            if at < len(words):
                self.file(words[at], words[at + 1:], None, line)
            return
        if tool == "mshta":
            tail = rest
            if tail[:1] == '"' and tail[-1:] == '"' and re.match(r"(?i)(?:vbscript|javascript|about):", tail[1:]):
                tail = tail[1:-1]
            if inline := re.match(r"(?i)(vbscript|javascript|about):(.*)", tail, re.S):
                form = {"vbscript": "vbscript", "javascript": "javascript", "about": None}[inline[1].casefold()]
                self.layer(inline[2], form, "code on the line of mshta")
            elif WEB.match(tail.lstrip('"')):
                self.fetch(tail)
            elif words:
                self.file(words[0], words[1:], "vbscript", line)
        elif tool == "rundll32":
            if inline := re.search(r'(?i)javascript:.*?RunHTMLApplication\s*"?\s*;(.*)', rest, re.S):
                self.layer(inline[1].replace("%20", " "), "javascript", "code on the line of rundll32")
        elif tool == "regsvr32":
            if any(word.startswith("/i:") and "://" in word for word in low):
                self.fetch(rest)
        elif tool in ("wscript", "cscript"):
            forms = {"//e:vbscript": "vbscript", "//e:jscript": "javascript"}
            chosen = next((forms[word] for word in low if word in forms), None)
            named = [word for word in words if not word.startswith("//")]
            if named:
                ending = os.path.splitext(named[0])[1].lower()
                self.fetch(named[0]) if "://" in named[0] else self.file(named[0], named[1:], chosen or ENDINGS.get(ending), line)
        elif tool == "wmic":
            if "create" in low and "call" in low and len(words) > low.index("create") + 1:
                self.take(re.sub(r"^'(.*)'$", r"\1", " ".join(words[low.index("create") + 1:]), flags=re.S), depth + 1)
        elif tool in ("forfiles", "schtasks"):
            flag = "/c" if tool == "forfiles" else "/tr"
            if flag in low and len(words) > low.index(flag) + 1:
                action = re.sub("(?i)0x22", '"', words[low.index(flag) + 1])
                self.take(re.sub(r"^'([^']*)'", r'"\1"', action), depth + 1)
        elif tool == "pcalua":
            if "-a" in low and len(words) > low.index("-a") + 1:
                extra = words[low.index("-c") + 1] if "-c" in low and len(words) > low.index("-c") + 1 else ""
                self.take(f'"{words[low.index("-a") + 1]}" {extra}', depth + 1)
        elif tool in ("conhost", "start", "call", "sudo", "nohup", "setsid", "env", "exec", "nice", "doas", "stdbuf"):
            options = {"conhost": r"(?:--?\w+(?:\s+\d+)?\s+)*", "start": r'(?:"[^"]*"\s+)?(?:/(?:d\s+(?:"[^"]*"|\S+)|\w+)\s+)*(?:""\s+)?',
                       "env": r"(?:(?:-\S+|\w+=\S*)\s+)*"}.get(tool, r"(?:-\S+\s+)*")
            skipped = re.match(options, rest)
            self.take(rest[skipped.end():] if skipped else rest, depth + 1)
        elif tool == "explorer":
            if len(words) == 1:
                self.take(rest, depth + 1)
        else:
            self.file(program, words, None, line)

    def interpreter(self, tool, words, line, depth):
        form, *options = INTERPRETERS[tool]
        for at, word in enumerate(words):
            inline = word in options or form in ("shell", "python") and re.fullmatch(r"-[a-zA-Z]*c", word)
            if inline and at + 1 < len(words):
                codes = [words[at + 1]]
                if tool == "osascript":
                    codes = [words[i + 1] for i in range(len(words) - 1) if words[i] == "-e"]
                code = "\n".join(codes)
                # Code that fetches what it runs says where from.
                if form == "shell" and re.fullmatch(r"\s*\$\(\s*(?:curl|wget)\b[^)]*\)\s*", code):
                    return self.fetch(code)
                return self.layer(code, form, f"code on the line of {tool}")
            if word == "-m" or not word.startswith("-"):
                break
        else:
            return
        if word.startswith("<("):
            return self.fetch(line)
        if not word.startswith("-"):
            self.file(word, words[at + 1:], form, line)

    def powershell(self, rest, line, depth):
        from unpack_powershell import _powershell_code
        from unpack_start import split_command_line
        kind, code = _powershell_code(rest)
        code = code.strip()
        if kind == "encodedcommand":
            word = code.split()[0].strip("\"'") if code else ""
            if re.fullmatch(r"[A-Za-z0-9+/]{4,}={0,2}", word):
                try:
                    text = base64.b64decode(word + "=" * (-len(word) % 4), validate=True).decode("utf-16-le", "replace")
                except ValueError:
                    return
                self.layer(text, "powershell", "encoded PowerShell command that the script starts")
        elif kind == "file" or re.match(r'"?[^\s"|;]+\.ps1\b', code, re.I):
            if code:
                target, *arguments = split_command_line(code)
                self.file(target, arguments, "powershell", line)
        elif code not in ("", "-"):
            quoted = len(code) > 1 and code[0] == code[-1] == '"'
            code = (code[1:-1] if quoted else code).replace('\\"', '"')
            self.layer(code, "powershell", "PowerShell command that the script starts")

    def cmd(self, rest, depth):
        from unpack_batch import _cmd_body
        switch = re.match(r"(?i)\s*((?:/(?![ckr](?![a-z]))[a-z](?::\w+)?\s*)*)/[ckr]\s*", rest)
        if not switch:
            return
        body = _cmd_body(rest[switch.end():].strip(), switch[1], lambda path: path.casefold().endswith((".exe", ".com", ".bat", ".cmd")))
        parts = _split(body, False)
        # cmd.exe reads a command line only up to its first line break.
        parts = parts[:next((at + 1 for at, (_, mark) in enumerate(parts) if mark == "\n"), len(parts))]
        # Code that only cmd.exe can put together goes to its reader as it is.
        # One program that reads its code itself needs no reader of cmd.exe, whatever signs that code holds.
        first = re.match(r'\s*("[^"]*"|[^\s"]+)', body)
        plain = first and len(parts) == 1 and _tool(first[1]) in (*INTERPRETERS, "powershell", "pwsh", "mshta", "wscript", "cscript")
        disguised = not plain and re.search(r"\w\^\w|%\w+:[~\w]|![\w#$]+!|(?i:\bset\s+\"?\w+=)|(?i:\bfor\s+/[flr]\b)", body)
        if disguised or len(_working(parts)) > 1:
            self.layer(body, "batch", "commands that the script gives to cmd.exe")
        else:
            for part, _ in parts:
                self.take(part, depth + 1)

    def chain(self, line, parts, posix, depth):
        """Several commands on one line. What one of them pipes into an interpreter is its code."""
        for at in range(1, len(parts)):
            if parts[at - 1][1] != "|":
                continue
            words = _words(parts[at][0])
            while words and _tool(words[0]) in ("sudo", "env", "nohup"):
                words = words[1:]
            tool = _tool(words[0]) if words else ""
            if tool not in (*INTERPRETERS, "powershell", "pwsh", "cmd", "iex") or any(not word.startswith("-") for word in words[1:]):
                continue
            form = INTERPRETERS[tool][0] if tool in INTERPRETERS else "batch" if tool == "cmd" else "powershell"
            before = [_words(part) for part, _ in parts[:at]]
            first = _tool(before[0][0]) if before[0] else ""
            if first in FETCHERS:
                return self.fetch(parts[0][0])
            if first in ("echo", "printf"):
                text = " ".join(word for word in before[0][1:] if word not in ("-n", "-e") and not re.match(r"\d?>", word))
                if len(before) == 1:
                    return self.layer(text, form, f"code that is piped to {tool}")
                if len(before) == 2 and _tool(before[1][0]) == "base64" and {"-d", "-D", "--decode"} & set(before[1]):
                    try:
                        data = base64.b64decode(text + "=" * (-len(text) % 4))
                    except ValueError:
                        return
                    return self.layer(data.decode("utf-8", "replace"), form, f"Base64 code that is piped to {tool}")
        if posix:
            if len(_working(parts)) > 1:
                self.layer(line, "shell", "shell commands that the script starts")
        elif len(_working(parts)) > 1 and any(mark in ("&", "&&", "||") for _, mark in parts):
            self.layer(line, "batch", "commands that the script gives to cmd.exe")
        else:
            for part, _ in parts:
                self.take(part, depth + 1)


def _tool(word):
    """The program that a word names, without its folder, ending and version."""
    from unpack_start import _stem
    return re.sub(r"^(pythonw?)[\d.]+$", r"\1", _stem(word))


def _split(line, posix):
    """The commands of a line, each with the mark that follows it."""
    quotes = "\"'" if posix else '"'
    parts, start, quote, at, nested = [], 0, "", 0, 0
    while at < len(line) and len(parts) < 200:
        char = line[at]
        # A caret escapes only outside quotes, a backslash of a Linux shell also inside double ones.
        escapes = char == "\\" and quote != "'" if posix else char == "^" and not quote
        if escapes or char == "\\" and line[at + 1:at + 2] == '"':
            at += 1
        elif quote:
            quote = "" if char == quote else quote
        elif char in quotes:
            quote = char
        elif char in "()":
            nested = max(0, nested + (1 if char == "(" else -1))
        elif not nested and (char in "|\n" or char == ";" and posix or
                             char == "&" and line[at - 1:at] != ">" and line[at + 1:at + 2] != ">"):
            mark = line[at:at + 2] if line[at:at + 2] in ("&&", "||") else char
            parts.append((line[start:at].strip(), mark))
            at += len(mark)
            start = at
            continue
        at += 1
    parts.append((line[start:].strip(), ""))
    return [(part, mark) for part, mark in parts if part]


def _working(parts):
    """The commands of a chain that do something of their own."""
    return [part for part, mark in parts if re.search(r"\w", re.sub(r"\u2039[^\u203a]*\u203a", "", part)) and
            re.split(r"[\s>]", part.lstrip("@( "), maxsplit=1)[0].casefold() not in FILLERS]


def _words(text):
    """The words of a command, without the quotes that hold them together."""
    found = re.findall(r"""(?:"(?:\\.|[^"\\])*(?:"|$)|'[^']*(?:'|$)|[^\s"']+)+""", text)
    return [re.sub(r""""((?:\\.|[^"\\])*)(?:"|$)|'([^']*)(?:'|$)""",
                   lambda m: re.sub(r'\\(["\\$`])', r"\1", m[1]) if m[1] is not None else m[2] or "", word) for word in found]


def _limit():
    """Limits for the process that reads the program. It is also the first to go when memory runs out."""
    try:
        Path("/proc/self/oom_score_adj").write_text("1000")
    except OSError:
        pass  # Not Linux.
    try:
        import resource
        if sys.platform == "linux":
            resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass  # Windows has no such limits, and macOS refuses some.


def _child(form, name, seconds, room, shared=0):
    data = sys.stdin.buffer.read()
    events = Events(sys.stdout.buffer, room)
    if shared:  # What the script that starts this one left for it stands in front of the program.
        events.context, data = json.loads(data[:shared]), data[shared:]
        events.context["files"] = {path: base64.b64decode(content) for path, content in events.context.get("files", {}).items()}
    events.texts[_same(data)] = None  # What the program holds itself is not a next step.
    sys.stdout = sys.stderr
    _limit()
    engine = __import__(ENGINES[form])
    deadline = time.monotonic() + seconds

    def work():
        try:
            (engine.analyze_bytecode if form == "python-bytecode" else engine.analyze)(data, name, events, deadline)
        except MemoryError:
            events.note("The program needs more memory than Peelback allows, so this list can be incomplete.")
        except Exception as exc:
            events.note(f"Peelback failed on this program ({type(exc).__name__}: {str(exc)[:200]}), so this list can be incomplete.")
            if os.environ.get("PEELBACK_DEBUG"):
                raise
        try:
            events.hand_over()
        except MemoryError:
            events.note("The program needs more memory than Peelback allows, so this list can be incomplete.")
        events.write({"kind": "done"})
    sys.setrecursionlimit(30_000)
    threading.stack_size(192 * 1024 * 1024)
    worker = threading.Thread(target=work)
    worker.start()
    worker.join()


def read(data, form, name, seconds=SECONDS, room=64 * 1024 * 1024, context=None):
    """Work through one program in a process of its own.

    context is what the script that starts it left: arguments, variables of the environment, the folder and files.
    """
    shared = b""
    if context:
        files = {path: base64.b64encode(content).decode("ascii") for path, content in context.get("files", {}).items()}
        shared = json.dumps({**context, "files": files}).encode("ascii")
    found = Findings()
    command = [sys.executable, "-I", "-B", "-W", "ignore", str(Path(__file__).resolve()), form, os.path.basename(name.replace("\\", "/")),
               str(seconds), str(room), str(len(shared))]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=None if os.environ.get("PEELBACK_DEBUG") else subprocess.DEVNULL,
                               start_new_session=os.name == "posix")
    longest = 2 * room + 65536

    def listen():
        for _ in range(MAX_LINES):
            line = process.stdout.readline(longest)
            if not line.endswith(b"\n"):
                break
            found.take(line)

    def feed():
        try:
            process.stdin.write(shared + data)
            process.stdin.close()
        except OSError:
            pass  # The process ended before it read everything.
    threads = [threading.Thread(target=target, daemon=True) for target in (feed, listen)]
    for thread in threads:
        thread.start()
    threads[1].join(seconds + GRACE)
    late = threads[1].is_alive()
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # It ended by itself.
    else:
        process.kill()
    process.wait()
    for thread in threads:
        thread.join(5)
    process.stdout.close()
    if not found.done:
        found.ended = "time" if late else "crash"
        found.notes.append("Reading this program took too long and was stopped, so this list can be incomplete." if late else
                           "The process that read this program ended early, so this list can be incomplete.")
    return found


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _child(sys.argv[1], sys.argv[2], float(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
