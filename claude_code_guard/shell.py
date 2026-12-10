"""Read a shell command before it runs: what it deletes, downloads, starts or disables.

The reading is deliberately pessimistic. Anything inside $( ), ( ), { } or backticks
is read as a command of its own, and a target that cannot be worked out is a doubt.
"""

from __future__ import annotations

import base64
import fnmatch
import glob
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import config, files, ledger, urls
from .policy import ALLOW, ASK, DENY, Verdict

DELETERS = {"rm", "rmdir", "del", "erase", "rd", "remove-item", "ri", "unlink", "shred", "srm"}
DOWNLOADERS = {"curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod",
               "start-bitstransfer", "bitsadmin", "aria2c"}
SHELLS = {"sh", "bash", "zsh", "dash", "fish"}
RUNNERS = {"python", "python3", "py", "node", "perl", "ruby", "cscript", "wscript", "java",
           "rundll32", "regsvr32", "msiexec", "start", "start-process", "saps", "invoke-item",
           "ii", "call", "explorer", "source", "."} | SHELLS
PREFIXES = {"sudo", "env", "time", "nohup", "command", "exec"}
# Commands that only read, and the filters a read is usually piped through. None of them
# can write a file by itself; a redirection is checked separately. Tools that can write
# from inside their own program (sed, awk, tee, xargs) are deliberately left out.
READERS = {"cat", "type", "ls", "dir", "get-content", "gc", "get-childitem", "gci", "head", "tail", "less",
           "more", "stat", "wc", "grep", "rg", "findstr", "select-string", "sls", "test-path", "get-item", "file",
           "cut", "sort", "uniq", "tr", "nl", "column", "jq", "cd", "pushd", "popd", "pwd", "set-location",
           "select-object", "select", "sort-object", "where-object", "where", "measure-object", "measure",
           "format-table", "ft", "format-list", "fl", "out-string", "convertfrom-json", "echo", "write-output"}
LAUNCHERS = {"start-process", "saps", "start", "ssh", "wsl", "su", "runas", "invoke-expression", "iex",
             "invoke-command", "icm", "schtasks", "powershell", "pwsh", "eval"}
_PS_VALUE = {"-include", "-exclude", "-filter", "-stream", "-credential", "-erroraction", "-ea",
             "-warningaction", "-wa", "-errorvariable", "-ev"}
_CURL_VALUE = {"-h", "--header", "-d", "--data", "--data-raw", "--data-binary", "-u", "--user",
               "-a", "--user-agent", "-e", "--referer", "-x", "--proxy", "--request", "-f",
               "--form", "-b", "--cookie", "-c", "--cookie-jar", "-t", "--retry", "-m",
               "--max-time", "--connect-timeout", "-w", "--write-out", "-method", "-headers",
               "-body", "-useragent", "-contenttype", "-timeoutsec"}
_OUT_FLAGS = {"-o", "--output", "-outfile", "--output-document", "-destination", "--out", "-O"}

_PIPE_TO_SHELL = [
    r"\b(iex|invoke-expression)\b.*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)\b",
    r"downloadstring\s*\(.*\|\s*(iex|invoke-expression)",
    r"\b(bash|sh|zsh|source)\s+<\(\s*(curl|wget)\b",
    r"\b(sh|bash|zsh|python3?|node)\s+-c\s+[\"']?\$\(\s*(curl|wget)\b",
    r"\bmshta(\.exe)?\s+[\"']?(https?:|javascript:|vbscript:)",
    r"\bregsvr32(\.exe)?\b.*/i:\s*https?://",
    r"\bmsiexec(\.exe)?\b.*(/i|/package|-i)\s+[\"']?https?://",
    r"\brundll32(\.exe)?\b.*https?://",
]
_TAMPER_DENY = [
    (r"set-mppreference\b.*-disable", "turns off Microsoft Defender protection"),
    (r"add-mppreference\b.*-exclusion", "adds an exclusion to Microsoft Defender"),
    (r"netsh\s+advfirewall\s+set\b.*state\s+off", "turns off the Windows firewall"),
    (r"set-netfirewallprofile\b.*-enabled\s+(\$?false|0)", "turns off the Windows firewall"),
    (r"\b(sc(\.exe)?\s+(stop|delete|config)|stop-service|net\s+stop)\s+.*\b(windefend|mpssvc|sense|wscsvc)\b", "stops a Windows security service"),
    (r"reg(\.exe)?\s+add\b.*windows defender", "changes Microsoft Defender through the registry"),
    (r"\bvssadmin(\.exe)?\s+delete\b|\bwbadmin(\.exe)?\s+delete\b|\bwmic\s+shadowcopy\s+delete", "deletes Windows backups and shadow copies"),
    (r"\bbcdedit(\.exe)?\s+/(set|delete)", "changes the Windows boot configuration"),
    (r"\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b", "erases the Windows event logs"),
    (r"\bcipher(\.exe)?\s+/w", "wipes free disk space irrecoverably"),
    (r"\b(format-volume|clear-disk|remove-partition|initialize-disk)\b|\bdiskpart\b|\bmkfs(\.\w+)?\b", "formats or repartitions a disk"),
    (r"\bformat(\.com)?\s+[a-z]:", "formats a disk"),
    (r"\bdd\b.*\bof=(/dev/|\\\\\.\\)", "writes raw data over a disk"),
]
_TAMPER_ASK = [
    (r"base64\s+(-d|--decode|-D)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|iex|invoke-expression)\b|\beval\b.*base64|frombase64string", "runs a command hidden in base64, which cannot be read before it runs"),
    (r"set-executionpolicy\s+.*\b(unrestricted|bypass)\b", "lowers the PowerShell script execution policy"),
    (r"\bclear-recyclebin\b", "empties the Recycle Bin, where deleted files can still be recovered"),
    (r"\brobocopy\b.*\s/(mir|purge)\b", "mirrors a folder, deleting whatever the destination has extra"),
    (r"\brsync\b.*\s--delete", "deletes whatever the destination has extra"),
    (r"\bgit\b.*\bpush\b.*(\s--force\b|\s-f\b|--force-with-lease)", "overwrites history on the remote repository"),
    (r"\bschtasks(\.exe)?\s+/create\b|\bregister-scheduledtask\b|\bnew-service\b|\bsc(\.exe)?\s+create\b", "installs something that starts by itself later"),
    (r"(reg\s+add|new-itemproperty|set-itemproperty|sp)\b.*currentversion\\run\b", "adds a program to Windows startup"),
]
_INLINE_DELETE = re.compile(
    r"rmtree|os\.(remove|unlink|rmdir|removedirs)|\.unlink\(|unlinkSync|rmSync|rmdirSync|fs\.(rm|unlink)"
    r"|\[(System\.)?IO\.(File|Directory)\]::Delete|\.Delete\(\)|send2trash", re.I)
_DL_CODE = re.compile(r"downloadfile|downloadstring|downloaddata|net\.webclient|urlretrieve|urlopen|requests\.get|httpclient", re.I)
_VAR = re.compile(r"\$env:(\w+)|\$\{(\w+)\}|\$(\w+)|%(\w+)%", re.I)
_ASSIGNS = re.compile(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=|\$(?:env:)?(\w+)\s*=(?!=)|\bset\s+(\w+)=", re.I)
_TEMP_ASSIGN = re.compile(
    r"(?:^|[\s;&|(])([A-Za-z_]\w*)=[\"']?(?:\$\(\s*mktemp\b[^)]*\)|`\s*mktemp\b[^`]*`)"
    r"|\$(\w+)\s*=\s*(?:New-TemporaryFile\b|\[(?:System\.)?IO\.Path\]::GetTempFileName\(\))", re.I)
_LITERAL_ASSIGN = re.compile(
    r"""(?:^|[\s;&|(])([A-Za-z_]\w*)=(?:"([^"]*)"|'([^']*)'|([^\s;&|()"'`]+))(?=$|[\s;&|)])"""
    r"""|\$(\w+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_JOIN_PATH = re.compile(
    r"""\(?\s*\bJoin-Path\s+(?:-Path\s+)?("[^"]*"|'[^']*'|[^\s()|;]+)\s+(?:-ChildPath\s+)?("[^"]*"|'[^']*'|[^\s()|;]+)\s*\)?""", re.I)
_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"")
_INLINE_CODE = re.compile(r"\b(python3?|py|node|perl|ruby|deno|bun)(\.exe)?\b[^|;&]*\s-(c|e|-eval|-command)\b", re.I)
_RAW_PATTERN = 3  # the one pipe-to-shell shape that lives inside quotes: sh -c "$(curl ...)"
# Folders any build can recreate: deleting them inside the project is routine.
REGENERABLE = {"node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", "dist",
               "build", "target", ".venv", "venv", ".next", ".cache", ".tox", "coverage", ".gradle", "out"}
# Places and names that hold credentials. Reading them is fine; sending them out is not.
SECRETS = re.compile(
    r"[\\/]\.ssh[\\/]|\bid_(rsa|ed25519|ecdsa)\b|(^|[\s\\/\"'@=])\.env(\.\w+)?\b|\.aws[\\/]credentials|\.npmrc|\.netrc"
    r"|\.git-credentials|credentials\.json|\.gnupg|login data|cookies\.sqlite|[\\/]cookies\b|\bcmdkey\b|\bvaultcmd\b"
    r"|\bprintenv\b|(get-childitem|gci|dir|ls)\s+env:|\$env:\w*(key|token|secret|passw)\w*|\.claude[\\/]\.credentials"
    r"|\.kube[\\/]config|\.docker[\\/]config\.json|wallet\.dat", re.I)
_SENDS = re.compile(
    r"\bcurl\b.*(--data\S*|--form|--upload-file|-x\s*(post|put|patch)|--request\s+(post|put|patch))"
    r"|\bwget\b.*--post-(data|file)"
    r"|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b.*-(method\s+(post|put|patch)|body|infile)\b"
    r"|\b(scp|sftp|ftp|nc|ncat|netcat)\b\s|send-mailmessage|uploadfile|uploadstring|uploaddata|requests\.(post|put)"
)
_SENDS_CURL = re.compile(r"\bcurl\b.*\s-(d|F|T)\b")
_SECRET_ENV = re.compile(r"\$env:\w*(key|token|secret|passw)\w*|\$\{?\w*(_KEY|_TOKEN|_SECRET|PASSWORD|PASSWD)\w*\}?", re.I)


@dataclass
class Context:
    cwd: str
    cfg: dict
    dialect: str = "bash"            # "bash", "powershell" or "cmd"
    verdict: Verdict = field(default_factory=Verdict)
    download_urls: list = field(default_factory=list)
    outputs: list = field(default_factory=list)
    is_download: bool = False
    depth: int = 0
    # Shared with nested commands: "sends" data out, reads "secrets", "runs" an outside file,
    # and "creates": folders and files the command is about to make.
    flags: dict = field(default_factory=dict)
    # What this session has made so far: path -> when. Deleting those loses nothing.
    created: dict = field(default_factory=dict)
    # Where the work is. `cwd` moves when the command says `cd`; the project does not.
    project: str = ""


def tokenize(cmd: str, dialect: str) -> list[list[list[str]]]:
    """Command text -> statements -> pipeline stages -> words."""
    statements: list = []
    stages: list = []
    words: list = []
    cur: list = []
    started = False
    quote = None

    def end_word():
        nonlocal started
        if started or cur:
            words.append("".join(cur))
        cur.clear()
        started = False

    def end_stage():
        end_word()
        if words:
            stages.append(words[:])
        words.clear()

    def end_statement():
        end_stage()
        if stages:
            statements.append(stages[:])
        stages.clear()

    i, n = 0, len(cmd)
    in_variable = 0
    while i < n:
        c = cmd[i]
        nxt = cmd[i + 1] if i + 1 < n else ""
        if quote:
            if c == quote:
                quote = None
            elif quote == '"' and dialect == "bash" and c == "\\" and nxt in '"\\$`':
                cur.append(nxt)
                i += 1
            else:
                cur.append(c)
        elif c in "'\"":
            quote, started = c, True
        elif dialect == "bash" and c == "\\" and nxt and nxt in " \t'\"\\$;&|()<>*?":
            cur.append(nxt)
            i += 1
        elif dialect == "powershell" and c == "`" and nxt:
            cur.append(nxt)
            i += 1
        elif c in " \t":
            end_word()
        elif c == "{" and cur and cur[-1] == "$":
            cur.append(c)          # ${NAME} is one variable, not a block
            in_variable += 1
        elif c == "}" and in_variable:
            cur.append(c)
            in_variable -= 1
        elif c in ";\n\r(){}" or (c == "`" and dialect == "bash"):
            end_statement()
        elif c == "&":
            if nxt == "&":
                i += 1
            end_statement()
        elif c == "|":
            if nxt == "|":
                i += 1
                end_statement()
            else:
                end_stage()
        elif c in "<>":
            end_word()
            words.append(c)
        else:
            cur.append(c)
        i += 1
    end_statement()
    return statements


def _name(word: str) -> str:
    base = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def expand(word: str, cwd: str, shadow=(), values=None) -> tuple[str, bool]:
    """Fill in the variables that can be known now. The flag says some could not be.

    `values` holds what the command itself assigns, once, to something written out:
    after `S="/some/folder"`, $S is that folder. `shadow` holds every name the command
    assigns: one that is not in `values` is left alone, because after
    `TEMP=$(something)`, $TEMP is no longer what the system says it is.
    """
    def sub(match):
        name = next(g for g in match.groups() if g)
        upper = name.upper()
        if name == "_":
            return match.group(0)
        if values and upper in values:
            rest = {k: v for k, v in values.items() if k != upper}
            return expand(values[upper], cwd, shadow, rest)[0]
        if upper in shadow:
            return match.group(0)
        if upper in ("HOME", "USERPROFILE"):
            return str(Path.home())
        if upper == "PWD":
            return cwd
        for key, value in os.environ.items():
            if key.upper() == upper:
                return value
        return match.group(0)

    out = _VAR.sub(sub, word)
    if out == "~" or out.startswith(("~/", "~\\")):
        out = str(Path.home()) + out[1:]
    return out, bool(re.search(r"[$`]|%\w+%", out))


def resolve(word: str, ctx: Context) -> str:
    if os.name == "nt" and ctx.dialect == "bash":
        drive = re.match(r"^/([a-zA-Z])(/.*)?$", word)
        if drive:
            word = drive.group(1).upper() + ":" + (drive.group(2) or "/")
        elif word == "/tmp" or word.startswith("/tmp/"):
            word = tempfile.gettempdir() + word[4:]
    return os.path.abspath(os.path.join(ctx.cwd, word))


def _critical_dirs() -> list[str]:
    if os.name == "nt":
        names = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "ProgramW6432")
        found = [os.environ[n] for n in names if os.environ.get(n)]
        drive = os.environ.get("SystemDrive", "C:")
        return found + [drive + "\\$Recycle.Bin", drive + "\\System Volume Information"]
    return ["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/sys", "/proc",
            "/dev", "/opt", "/System", "/Library", "/Applications", "/root"]


def _personal_dirs() -> list[str]:
    home = Path.home()
    names = ("Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "AppData",
             "OneDrive", ".ssh", ".gnupg", ".config", ".claude", "Library")
    return [str(home / n) for n in names]


def running_copy_is_protected() -> bool:
    """Whether the folder this code runs from is itself off limits.

    The installed copy always is (it lives in the state folder). A plugin copy is. The
    folder the project is developed in is not: it is a git checkout nobody runs hooks from,
    and the agent must be free to work on it.
    """
    plugin = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if plugin and ledger.within(config.ROOT, plugin):
        return True
    return not (config.ROOT / ".git").exists()


def protected_reason(path: str) -> str | None:
    """Files the agent must not change: the guard that is running, and its records."""
    if ledger.within(path, config.install_dir()):
        return "it is the installed copy of Claude Code Guard"
    if ledger.within(path, config.state_dir()):
        return "it is where Claude Code Guard keeps its records and approvals"
    if running_copy_is_protected() and ledger.within(path, config.ROOT):
        return "it is part of Claude Code Guard itself"
    return None


def _launcher_word(words: list[str]) -> int | None:
    """Index of the word that is the guard's own command being run, if this stage runs it.

    Only the program position counts. The same path as the target of a copy or an edit is
    not a launcher, it is an attack on one.
    """
    if not words:
        return None
    first = words[0].replace("\\", "/").lower()
    if first.endswith("/claude-code-guard.bat"):
        return 0
    if _name(words[0]) in ("python", "python3", "py"):
        for index, word in enumerate(words[1:], 1):
            if word.startswith("-"):
                continue
            return index if word.replace("\\", "/").lower().endswith("/hooks/command.py") else None
    return None


def _measure(path: str, cap: int = 20000) -> tuple[int, int]:
    if os.path.isfile(path) or os.path.islink(path):
        try:
            return 1, os.path.getsize(path)
        except OSError:
            return 1, 0
    count = size = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            count += 1
            try:
                size += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
            if count >= cap:
                return count, size
    return count, size


def _git(cwd: str, *args: str) -> str | None:
    try:
        done = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True,
                              errors="replace", timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def _recoverable(path: str, cwd: str) -> bool:
    """True when git holds a committed copy of everything under path."""
    out = _git(cwd, "status", "--porcelain", "--ignored", "--", path)
    if out is None or out.strip():
        return False
    tracked = _git(cwd, "ls-files", "--", path)
    return bool(tracked and tracked.strip())


def _human(size: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size} bytes"


def _born(path: str) -> float | None:
    """When a file was created, where the system records it."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    born = getattr(stat, "st_birthtime", None)
    return born if born is not None else (stat.st_ctime if os.name == "nt" else None)


def _made_here(path: str, ctx: Context) -> bool:
    """True when this session created the target, and nothing older has been moved into it."""
    target = ledger.norm(path)
    since = next((ts for root, ts in ctx.created.items() if ledger.within(target, root)), None)
    if since is None:
        return False
    members = [path]
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            members += [os.path.join(root, n) for n in names]
            if len(members) > 2000:
                return False  # too much to vouch for
    for member in members:
        born = _born(member)
        if born is not None and born < since - 2:
            return False
    return True


def nothing_to_lose(path: str, ctx: Context) -> str | None:
    """Why deleting this loses nothing, or None when it might."""
    count, size = _measure(path)
    if os.path.isdir(path) and not os.path.islink(path) and count == 0:
        return "an empty folder"
    if os.path.isfile(path) and size == 0:
        return "an empty file"
    if _made_here(path, ctx):
        return f"made during this session ({count} file{'s' if count != 1 else ''}, {_human(size)})"
    # Git can bring back what is committed, but not a repository deleted along with its history.
    holds_history = os.path.basename(ledger.norm(path)) == ".git" or os.path.exists(os.path.join(path, ".git"))
    if not holds_history and _recoverable(path, path if os.path.isdir(path) else os.path.dirname(path)):
        return f"committed in git and recoverable ({count} file{'s' if count != 1 else ''}, {_human(size)})"
    return None


def classify_delete(path: str, recursive: bool, ctx: Context) -> tuple[str, str]:
    """The extra checks made before anything is deleted.

    Certain damage is refused. A doubt is put to the user only when there is something
    to lose: an empty folder, what this session made, and what git can restore go through.
    """
    level, detail = _judge_delete(path, recursive, ctx)
    if level == ASK:
        why = nothing_to_lose(path, ctx)
        if why:
            return ALLOW, f"{path}: {why}."
    return level, detail


def _judge_delete(path: str, recursive: bool, ctx: Context) -> tuple[str, str]:
    target = ledger.norm(path)
    home = ledger.norm(Path.home())
    cwd = ledger.norm(ctx.project or ctx.cwd)
    for root in ctx.flags.get("roots", ()):
        if ledger.within(target, root):
            cwd = ledger.norm(root)  # a folder the user named in the conversation: part of the work
            break
    if os.path.dirname(target) == target:
        return DENY, f"{path} is the root of a disk."
    if target == home or ledger.within(home, target):
        return DENY, f"{path} is your home folder or contains it."
    reason = protected_reason(path)
    if reason:
        return DENY, f"{path} cannot be deleted by the agent: {reason}."
    if target != cwd and ledger.within(cwd, target):
        return DENY, f"{path} contains the project being worked on."
    in_temp = any(ledger.within(target, t) and target != ledger.norm(t) for t in config.temp_dirs())
    if not in_temp:
        for crit in _critical_dirs():
            if ledger.within(target, crit) or ledger.within(crit, target):
                return DENY, f"{path} is a system location ({crit})."
        if any(target == ledger.norm(p) for p in _personal_dirs()):
            return DENY, f"{path} is one of your personal folders, whole."
    if not os.path.lexists(path):
        return ALLOW, f"{path} does not exist: nothing to delete."
    if in_temp:
        return ALLOW, f"{path} is in the temporary folder."
    count, size = _measure(path)
    amount = f"{count} file{'s' if count != 1 else ''}, {_human(size)}"
    if target == cwd:
        return ASK, f"{path} is the whole project folder ({amount})."
    if not ledger.within(target, cwd):
        return ASK, f"{path} is outside the project ({amount}). It was not made by this session and git cannot restore it."
    if os.path.basename(target) == ".git" or (recursive and os.path.isdir(os.path.join(path, ".git"))):
        return ASK, f"{path} holds a git history ({amount}): deleting it loses every commit not pushed."
    limits = ctx.cfg["delete"]
    if os.path.basename(target) in {r.lower() for r in REGENERABLE} and os.path.isdir(path):
        return ALLOW, f"{path}: {amount}, a folder the build recreates."
    if count > limits["max_files"] or size > limits["max_bytes"]:
        if _recoverable(path, ctx.project or ctx.cwd):
            return ALLOW, f"{path}: {amount}, all committed in git and recoverable."
        return ASK, f"{path}: {amount}, more than the limit and not all committed in git."
    return ALLOW, f"{path}: {amount}, inside the project."


_INSPECTIONS = {"site", "check", "verify", "status", "log"}
_USER_ONLY = {"approve", "unquarantine", "untaint", "install", "uninstall"}


def _runs_user_only(words: list[str]) -> bool:
    """True when a stage runs the guard with one of the commands that belong to the user.

    Judged on the words of a command that is actually run, under any spelling of the
    guard (on PATH, the .bat, `python -m`, the launcher by path, or handed to
    Start-Process). The same words inside a search pattern or a commit message are text.
    """
    runs_guard = any(
        _name(w) in ("claude-code-guard", "claude-code-guard.bat") or w.lower() == "claude_code_guard"
        or w.replace("\\", "/").lower().endswith("/hooks/command.py") for w in words)
    return runs_guard and any(part in _USER_ONLY for w in words for part in w.lower().split(","))


def _guard_inspection(words: list[str]) -> bool:
    """True when a stage runs one of the guard's own commands that only look: site, check, verify..."""
    if not words:
        return False
    name, lows = _name(words[0]), [w.lower() for w in words[1:]]
    if name in ("claude-code-guard", "claude-code-guard.bat"):
        rest = lows
    elif name in ("python", "python3", "py"):
        if "-m" in lows and lows[lows.index("-m") + 1:lows.index("-m") + 2] == ["claude_code_guard"]:
            rest = lows[lows.index("-m") + 2:]
        else:
            at = _launcher_word(words)
            if at is None:
                return False
            rest = lows[at:]
    else:
        return False
    return bool(rest) and rest[0] in _INSPECTIONS


def substitutions(text: str, dialect: str, anywhere: bool = False) -> list[str]:
    """The commands a shell runs from inside a string: $( ... ), and `...` in bash.

    By default only those inside double quotes, the ones the word-by-word reader cannot
    see: `echo "$(rm -rf ~)"` runs the deletion just as `echo $(rm -rf ~)` does. Single
    quotes are left alone, since there nothing runs. With anywhere=True quotes are
    ordinary characters, as in the text of a here-document.
    """
    found: list[str] = []
    quote = None
    i, n = 0, len(text)
    escape = "\\" if dialect == "bash" else "`"
    while i < n:
        c = text[i]
        if not anywhere and quote == "'":
            if c == "'":
                quote = None
            i += 1
            continue
        if c == escape:
            i += 2  # an escaped character, \$( or `$( , is literal
            continue
        if not anywhere and c == "'" and quote is None:
            quote = "'"
            i += 1
            continue
        if not anywhere and c == '"':
            quote = None if quote == '"' else '"'
            i += 1
            continue
        active = anywhere or quote == '"'
        if active and c == "$" and text[i + 1:i + 2] == "(" and text[i + 2:i + 3] != "(":  # $(( )) is arithmetic
            depth, j = 0, i + 1
            while j < n:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            found.append(text[i + 2:j])
            i = j + 1
            continue
        if active and dialect == "bash" and c == "`":
            j = text.find("`", i + 1)
            j = n if j == -1 else j
            found.append(text[i + 1:j])
            i = j + 1
            continue
        i += 1
    return [inner for inner in found if inner.strip()]


def _without_inspected_text(command: str, dialect: str) -> str:
    """The command with the quoted text handed to the guard's own check, site or verify left out.

    `claude-code-guard check "python -c \"...rmtree(...)\""` asks about a command; it does
    not run it. Read whole, the text inside looked like a deletion and the question itself
    was refused. Left out only when nothing in it can run: a quoted argument holding $( )
    or a backtick is kept, because a shell runs that before the guard ever sees it. Where
    the text cannot be found again in the command exactly once, it is kept too.
    """
    out = command
    for statement in tokenize(command, dialect):
        for words in statement:
            if not _guard_inspection(words):
                continue
            for word in words[1:]:
                if not re.search(r"\s", word) or "$(" in word or "`" in word:
                    continue
                spellings = [word, word.replace('"', '\\"'), word.replace("\\", "\\\\").replace('"', '\\"')]
                for quote in ('"', "'"):
                    needle = next((quote + s + quote for s in spellings if out.count(quote + s + quote) == 1), None)
                    if needle:
                        out = out.replace(needle, quote + quote)
                        break
    return out


def _find_matches(root: str, patterns: list[str], cap: int = 20000) -> list[str] | None:
    """What `find root -name pattern` would match, by name alone. None when too much to list.

    Other tests find may carry (-type, -mtime, -size) only narrow the result, so matching
    by name gives the same set or a larger one, never a smaller one.
    """
    wanted = [p.lower() for p in patterns]
    found: list[str] = []
    seen = 0
    for folder, dirs, names in os.walk(root):
        for name in list(dirs) + names:
            seen += 1
            if seen > cap:
                return None
            if any(fnmatch.fnmatch(name.lower(), p) for p in wanted):
                found.append(os.path.join(folder, name))
                if name in dirs:
                    dirs.remove(name)  # the whole folder goes: no need to look inside
    return found


def _find_delete(args: list[str], ctx: Context) -> None:
    """`find ... -delete` or `-exec rm`: judged by what it would match, not by where it starts.

    `find . -name __pycache__ -exec rm -rf {} +` starts at the project and removes a few
    cache folders. A sweep that starts somewhere nothing may be deleted from is refused
    whatever it is looking for.
    """
    roots: list[str] = []
    for word in args:
        if word.startswith("-") or word in ("(", "!"):
            break
        roots.append(word)
    patterns = [args[i + 1] for i, a in enumerate(args[:-1]) if a.lower() in ("-name", "-iname")]
    for raw in roots or ["."]:
        text, dynamic = expand(raw, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
        if dynamic:
            ctx.verdict.add(ASK, "delete", f"find starts from {raw!r}, which is only known when the command runs.")
            continue
        root = resolve(text, ctx)
        level, detail = _judge_delete(root, True, ctx)
        matches = _find_matches(root, patterns) if patterns and level != DENY else None
        if matches is None:
            stricter = level if level == DENY else ASK
            ctx.verdict.add(stricter, "delete", "find deletes whatever it matches under " + detail)
            continue
        if not matches:
            continue  # nothing by that name: nothing goes
        judged = [classify_delete(match, True, ctx) for match in matches[:500]]
        worst = max(judged, key=lambda item: [ALLOW, ASK, DENY].index(item[0]))
        ctx.verdict.add(worst[0], "delete", f"find would delete {len(matches)} items named {', '.join(patterns)}. " + worst[1])


def _note_created(args: list[str], ctx: Context) -> None:
    """Remember what mkdir / New-Item is about to make, so removing it later is not a doubt."""
    skip = False
    for word in args:
        low = word.lower()
        if skip:
            skip = False
            continue
        if low in ("-itemtype", "-type", "-value", "-m", "--mode", "-erroraction", "-ea"):
            skip = True
            continue
        if low.startswith("-") or word in ("<", ">"):
            continue
        for part in filter(None, word.split(",")):
            text, dynamic = expand(part, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
            if dynamic:
                continue
            top = resolve(text, ctx)
            if os.path.lexists(top):
                continue
            # `mkdir -p a/b/c` makes a and a/b too: remember the highest folder that is new.
            while os.path.dirname(top) != top and not os.path.lexists(os.path.dirname(top)):
                top = os.path.dirname(top)
            ctx.flags.setdefault("creates", []).append(top)


def _delete(name: str, args: list[str], ctx: Context) -> None:
    ps_style = ctx.dialect != "bash" or name in ("remove-item", "ri")
    if name == "rmdir" and ctx.dialect == "bash":
        return  # removes empty folders only
    recursive = False
    targets: list[str] = []
    i = 0
    while i < len(args):
        word = args[i]
        low = word.lower()
        if word in ("<", ">"):
            i += 2
            continue
        if low == "--":
            targets += args[i + 1:]
            break
        if ctx.dialect != "bash" and re.fullmatch(r"/[a-z]", low):
            recursive = recursive or low == "/s"
        elif low.startswith("-") and len(low) > 1:
            if low == "-whatif" or low == "--dry-run":
                return
            if ps_style and low in ("-path", "-literalpath", "-lp", "-pspath") and i + 1 < len(args):
                targets += [t for t in args[i + 1].split(",") if t]
                i += 2
                continue
            if ps_style and low in _PS_VALUE:
                i += 2
                continue
            if low == "--recursive" or low.startswith("-r") or (
                re.fullmatch(r"-[a-z]{1,3}", low) and "r" in low
            ):
                recursive = True
        else:
            targets += [t for t in word.split(",") if t] if ps_style else [word]
        i += 1
    if name in ("rd", "rmdir") and ctx.dialect == "cmd":
        recursive = recursive  # rd without /s removes empty folders only
    # `Get-ChildItem x | ForEach-Object { Remove-Item $_.FullName }`: $_ is what was listed.
    piped = ctx.flags.get("last_listing")
    if piped and piped[0] == "paths" and any(re.fullmatch(r"(?i)\$(_|psitem)(\.\w+)?", t) for t in targets):
        targets = [t for t in targets if not re.fullmatch(r"(?i)\$(_|psitem)(\.\w+)?", t)] + list(piped[1])
        recursive = True
    listing = ctx.flags.get("listing")
    if not targets and listing and listing[0] == "find":
        _find_delete(listing[1], ctx)  # find ... | xargs rm: judged by what find matches
        return
    if not targets and listing:
        targets, recursive = list(listing[1]), True  # ls x | xargs rm, Get-ChildItem x | Remove-Item
    if not targets:
        ctx.verdict.add(ASK, "delete", f"'{name}' deletes something that cannot be worked out before it runs.")
        return
    for raw in targets:
        text, dynamic = expand(raw, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
        if dynamic:
            made = re.fullmatch(r"\$\{?(\w+)\}?((?:/[\w.-]+)*)/?", raw)
            if made and made.group(1).upper() in ctx.flags.get("temp_vars", ()) and ".." not in raw:
                ctx.verdict.add(ALLOW, "delete", f"{raw} is a temporary folder this same command creates.")
                continue
            # Partly known: `$dir\frames-$k` is somewhere under $dir. If deleting all of
            # that folder would be fine, deleting a part of it is.
            known = re.split(r"[$`%]", text, maxsplit=1)[0]
            if re.search(r"[\\/]", known) and ".." not in text and not ctx.flags.get("cwd_unknown"):
                parent = re.split(r"[\\/](?=[^\\/]*$)", known)[0]
                if parent and not parent.endswith(":"):
                    level, detail = classify_delete(resolve(parent, ctx), True, ctx)
                    if level == ALLOW:
                        ctx.verdict.add(ALLOW, "delete", f"{raw} is somewhere under {detail}")
                        continue
            ctx.verdict.add(ASK, "delete", f"The target {raw!r} is only known when the command runs, so it cannot be checked.")
            continue
        if text in ("/dev/null", "nul", "NUL"):
            continue
        if ctx.flags.get("cwd_unknown") and not re.match(r"^([A-Za-z]:[\\/]|[\\/]|~)", text):
            ctx.verdict.add(ASK, "delete", f"{raw!r} is relative to a folder the command moves into, known only when it runs.")
            continue
        full = resolve(text, ctx)
        if re.search(r"[*?\[]", text):
            last = text.replace("\\", "/").rsplit("/", 1)[-1]
            base = os.path.dirname(full)
            if last in ("*", ".*", "*.*", "**"):
                level, detail = classify_delete(base, True, ctx)
                ctx.verdict.add(level, "delete", "Everything in " + detail)
                continue
            matches = glob.glob(full)[:500]
            if not matches:
                level, detail = classify_delete(base, False, ctx)
                if level == DENY:
                    ctx.verdict.add(level, "delete", f"Pattern {raw!r} in a protected place. " + detail)
                continue
            worst = Verdict()
            for match in matches:
                level, detail = classify_delete(match, recursive, ctx)
                worst.add(level, "delete", detail)
            top = max(worst.findings, key=lambda f: {ALLOW: 0, ASK: 1, DENY: 2}[f.level])
            ctx.verdict.add(top.level, "delete", f"{raw!r} matches {len(matches)} items. " + top.detail)
            continue
        level, detail = classify_delete(full, recursive, ctx)
        ctx.verdict.add(level, "delete", detail)


def _git_destructive(args: list[str], ctx: Context) -> None:
    cwd = ctx.cwd
    rest = list(args)
    while rest and rest[0].startswith("-"):
        if rest[0] in ("-C", "-c", "--git-dir", "--work-tree") and len(rest) > 1:
            if rest[0] == "-C":
                cwd = os.path.abspath(os.path.join(cwd, expand(rest[1], cwd)[0]))
            rest = rest[2:]
        else:
            rest = rest[1:]
    if not rest:
        return
    sub, flags = rest[0].lower(), [a for a in rest[1:] if a.startswith("-")]
    if sub == "clean" and not any(f in ("-n", "--dry-run") or (re.fullmatch(r"-[a-zA-Z]+", f) and "n" in f) for f in flags):
        extra = ["-x"] if any(re.fullmatch(r"-[a-zA-Z]+", f) and "x" in f for f in flags) else []
        out = _git(cwd, "clean", "-n", "-d", *extra)
        lines = [ln for ln in (out or "").splitlines() if ln.strip()]
        if out is None or lines:
            sample = ", ".join(ln.replace("Would remove ", "") for ln in lines[:5])
            ctx.verdict.add(ASK, "delete", f"git clean would permanently delete {len(lines) or 'some'} untracked items ({sample}). They are in no commit.")
    elif (sub == "reset" and "--hard" in flags) or (sub in ("checkout", "restore") and any(a in (".", "--", ":/") for a in rest[1:])):
        out = _git(cwd, "status", "--porcelain")
        changed = [ln for ln in (out or "").splitlines() if ln.strip() and not ln.startswith("??")]
        if out is None or changed:
            ctx.verdict.add(ASK, "delete", f"git {sub} would discard uncommitted changes in {len(changed) or 'some'} files. They cannot be recovered.")
    elif sub == "stash" and len(rest) > 1 and rest[1] in ("drop", "clear"):
        ctx.verdict.add(ASK, "delete", "git stash drop/clear throws away saved work.")


def _should_gate(path: str, ctx: Context) -> bool:
    entry = ledger.file_entry(path)
    if entry is not None or files.motw(path) is not None:
        return True
    ext = Path(path).suffix.lower()
    binary = ext in files.EXEC_BINARY or files.sniff(path) == "pe"
    if not binary or ledger.within(path, ctx.project or ctx.cwd):
        return False
    in_temp = any(ledger.within(path, t) for t in config.temp_dirs())
    return in_temp or not any(ledger.within(path, c) for c in _critical_dirs())


def gate_execution(path: str, ctx: Context) -> None:
    """Before a file runs: if it came from outside, it must pass verification."""
    entry = ledger.file_entry(path) or {}
    if entry.get("status") == "quarantined":
        ctx.verdict.add(DENY, "quarantined", f"{path} was stopped by the network watch and is quarantined. {entry.get('why', '')}")
        return
    if entry.get("status") == "approved" and entry.get("sha256") == files.sha256(path):
        return  # the user has already said yes to exactly this file; a changed file asks again
    if not _should_gate(path, ctx):
        return
    ctx.flags["runs"] = True
    verdict, report = files.verify(path, ctx.cfg)
    ledger.audit("verify", path=path, level=verdict.level, sha256=report.get("sha256"))
    if verdict.level == ALLOW:
        # Verified is not the same as vouched for. A program that arrived from outside and
        # that no trusted publisher signed may run, but only where its connections are watched.
        sig = report.get("signature") or {}
        vouched = sig.get("status") == "Valid" and sig.get("publisher") in ctx.cfg["trusted_publishers"]
        outside = bool(entry) or files.motw(path) is not None
        binary = Path(path).suffix.lower() in files.EXEC_BINARY or files.sniff(path) in ("pe", "elf", "macho")
        if outside and binary and not vouched and not ctx.flags.get("watched"):
            ctx.verdict.add(DENY, "needs-network-watch", f"{path} came from outside and no trusted publisher signed it. Start it under the network watch instead:  claude-code-guard run -- <the same command>")
        return
    if verdict.level == ASK:
        ctx.flags.setdefault("gated", []).append((path, report.get("sha256")))
    ctx.verdict.add(verdict.level, "run-file", f"{path} did not pass verification (SHA-256 {report.get('sha256', '?')}). "
                    "An answer of yes is remembered for this exact file.")
    ctx.verdict.extend(Verdict([f for f in verdict.findings if f.level != ALLOW]))


def _candidates(name: str, words: list[str]) -> list[str]:
    """The words of a stage that may be files about to run."""
    found = []
    first = words[0]
    if re.search(r"[\\/]", first) or first.startswith((".", "$", "%")) or Path(first).suffix.lower() in files.EXEC_BINARY | files.EXEC_SCRIPT:
        found.append(first)  # a path, or a variable that may hold one
    if name in RUNNERS or name in ("powershell", "pwsh"):
        args = words[1:]
        for i, word in enumerate(args):
            low = word.lower()
            if low in ("-file", "-filepath", "-jar", "/i", "/package", "-i") and i + 1 < len(args):
                found.append(args[i + 1])
                break
            if not word.startswith(("-", "/")) or (word.startswith("/") and len(word) > 3):
                found.append(word.split(",")[0] if name == "rundll32" else word)
                break
    return found


def _download(name: str, words: list[str], ctx: Context) -> None:
    ctx.is_download = True
    args = words[1:]
    lows = [a.lower() for a in args]
    # Does a file land on disk, or does the content only go by on its way to a pipe?
    to_stdout = name == "wget" and any(a in ("-qo-", "-o-") for a in lows) or (
        name == "wget" and "-O" in args and args[args.index("-O") + 1:args.index("-O") + 2] == ["-"])
    # An output named /dev/null, NUL or $null is thrown away: nothing lands. `curl -o
    # /dev/null -w '%{http_code}' URL` only asks a server how it is.
    named = [args[i + 1].lower() for i, a in enumerate(args[:-1])
             if (a in _OUT_FLAGS or a.lower() in _OUT_FLAGS) and (a != "-O" or name == "wget")]
    thrown_away = bool(named) and all(v in _NOWHERE for v in named) and not (
        name == "curl" and any(a in ("-O", "--remote-name", "--remote-name-all", "-J") for a in args))
    if thrown_away:
        pass
    elif name in ("start-bitstransfer", "bitsadmin", "certutil", "aria2c") or (name == "wget" and not to_stdout) \
            or any(a in ("-O", "--remote-name", "-J") for a in args) or any(a in _OUT_FLAGS for a in lows if a != "-o") \
            or (name == "curl" and "-o" in args):
        ctx.flags["lands"] = True
    i = 0
    while i < len(args):
        word = args[i]
        low = word.lower()
        if (word in _OUT_FLAGS or low in _OUT_FLAGS) and word != "-O" or (word == "-O" and name == "wget"):
            if i + 1 < len(args) and args[i + 1].lower() not in _NOWHERE:
                ctx.outputs.append(resolve(expand(args[i + 1], ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))[0], ctx))
            i += 2
            continue
        if low in _CURL_VALUE or low == "-x":
            i += 2
            continue
        if not word.startswith("-") and "://" not in word and name in ("curl", "wget", "aria2c") \
                and re.match(r"^[\w.-]+\.[a-zA-Z]{2,}([/:]|$)", word) and word not in ("<", ">"):
            ctx.download_urls.append("http://" + word)
        i += 1


_DELETE_CALL = re.compile(
    r"""(?:rmtree|os\.remove|os\.unlink|os\.rmdir|os\.removedirs|unlinkSync|rmSync|rmdirSync|fs\.rm|fs\.unlink|send2trash)\(\s*r?(["'])(.+?)\1"""
    r"""|Path\(\s*r?(["'])(.+?)\3\s*\)\.(?:unlink|rmdir)\("""
    r"""|\[(?:System\.)?IO\.(?:File|Directory)\]::Delete\(\s*(["'])(.+?)\5""", re.I)
_LISTERS = {"get-childitem", "gci", "ls", "dir", "get-item", "gi"}
_HEREDOC = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_]\w*)\1")
_HERESTRING = re.compile(r"@(['\"])\r?\n(.*?)\r?\n\1@", re.S)
_INTERPRETERS = {"python", "python3", "py", "node", "perl", "ruby", "php", "deno", "bun"}


def _core(words: list[str]) -> list[str]:
    """A stage without what merely wraps it: sudo, env, NAME=value."""
    while words and (_name(words[0]) in PREFIXES or re.fullmatch(r"\w+=\S*", words[0])):
        words = words[1:]
    return words


def _executes_stdin(words: list[str]) -> bool:
    """True when this stage runs whatever is piped into it.

    A shell does. An interpreter does only when it is given nothing else to run:
    `curl url | python` runs the download, `curl url | python -c "..."` runs the script
    written there and merely reads the download.
    """
    words = _core(words)
    if not words:
        return False
    name, lows = _name(words[0]), [w.lower() for w in words[1:]]
    if name in SHELLS | {"iex", "invoke-expression", "source", "."}:
        return True
    if name in ("powershell", "pwsh"):
        for flag in ("-command", "-c"):
            if flag in lows and lows[lows.index(flag) + 1:lows.index(flag) + 2] == ["-"]:
                return True
    if name in _INTERPRETERS | {"powershell", "pwsh", "cmd"}:
        rest = [a for a in lows if a != "-"]
        given = {"-c", "-e", "-m", "-p", "--eval", "--print", "-command", "-file", "-encodedcommand", "-enc", "/c", "/k"}
        return not any(a in given or not a.startswith(("-", "/")) for a in rest)
    return False


def lift_heredocs(command: str) -> tuple[str, list[tuple[str, str]]]:
    """Take the here-documents out of a command. Returns the command without them, and
    each one as (kind, body): "shell" when it is fed to a shell, "code" when it is a
    program for an interpreter, "data" when it is just text written somewhere.

    `python - <<'EOF' ... EOF` is a Python program, not a list of shell commands. Read as
    shell it produced one false alarm after another.
    """
    lines = command.split("\n")
    kept: list[str] = []
    bodies: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        found = _HEREDOC.search(line)
        if not found:
            kept.append(line)
            i += 1
            continue
        end = found.group(2)
        body: list[str] = []
        j = i + 1
        while j < len(lines) and lines[j].strip() != end:
            body.append(lines[j])
            j += 1
        before, after = line[:found.start()], line[found.end():]
        receiver = _name((re.split(r"[|;&]", before)[-1].split() or [""])[0])
        if re.search(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b", after) or receiver in SHELLS | {"powershell", "pwsh", "cmd"}:
            kind = "shell"
        elif receiver in _INTERPRETERS:
            kind = "code"
        else:
            kind = "data"
        bodies.append((kind, "\n".join(body)))
        if kind != "shell" and not found.group(1):
            # <<EOF without quotes: the shell runs every $( ) and `...` in the text before
            # handing it on, whatever receives it. <<'EOF' is text and nothing more.
            bodies.append(("expands", "\n".join(body)))
        kept.append(before + " " + after)
        i = j + 1
    out = "\n".join(kept)
    # PowerShell here-strings are text, unless the command goes on to run text.
    runs_text = bool(re.search(r"(?i)\b(iex|invoke-expression)\b|\|\s*(powershell|pwsh|cmd)\b", out))
    for found in list(_HERESTRING.finditer(out)):
        bodies.append(("shell" if runs_text else "data", found.group(2)))
        if not runs_text and found.group(1) == '"':
            bodies.append(("expands", found.group(2)))  # @" "@ runs its $( ); @' '@ does not
    out = _HERESTRING.sub(lambda m: m.group(1) * 2, out)
    return out, bodies


def _code_deletes(code: str, ctx: Context) -> None:
    """Deletions written as code (python -c, a here-document, .NET calls in PowerShell).

    Where the target is written out, it is judged like any other. Where it is computed,
    nothing is said: a script file is not read either, and a doubt on every `os.remove(x)`
    taught the user only to click Yes.
    """
    for call in _DELETE_CALL.finditer(code):
        target = call.group(2) or call.group(4) or call.group(6)
        text, dynamic = expand(target, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
        if dynamic:
            continue
        recursive = bool(re.match(r"(?i)rmtree|rmSync|rmdirSync|fs\.rm\b|\[", call.group(0)))
        level, detail = classify_delete(resolve(text, ctx), recursive, ctx)
        if level != ALLOW:
            ctx.verdict.add(level, "delete", "Code on the command line would delete " + detail)
    _code_deletes_home(code, ctx)
    if re.search(r"\$_\.Delete\(", code):  # PowerShell: what a listing returns, deleted one by one
        listed = re.search(r"(?i)\b(?:get-childitem|gci|ls|dir|get-item|gi)\s+(?:-(?:path|literalpath)\s+)?([^\s|;)]+)", code)
        if listed and not listed.group(1).startswith("-"):
            text, dynamic = expand(listed.group(1).strip("\"'"), ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
            if not dynamic:
                level, detail = classify_delete(resolve(text, ctx), True, ctx)
                if level != ALLOW:
                    ctx.verdict.add(level, "delete", "Everything listed is deleted: " + detail)
                return
        ctx.verdict.add(ASK, "delete", "The command deletes whatever a listing returns, and the listing cannot be worked out before it runs.")


def _change_dir(args: list[str], ctx: Context) -> None:
    """`cd somewhere && rm -rf x` deletes somewhere/x. Follow the command where it goes."""
    target = None
    skip = False
    for word in args:
        if skip:
            target, skip = word, False
            break
        if word.lower() in ("-path", "-literalpath"):
            skip = True
        elif not word.startswith("-") or word == "-":
            target = word
            break
    if target is None:
        ctx.cwd = str(Path.home())  # a bare `cd`
        return
    text, dynamic = expand(target, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
    absolute = bool(re.match(r"^([A-Za-z]:[\\/]|[\\/]|~)", text))
    if dynamic or target == "-":
        ctx.flags["cwd_unknown"] = True  # from here on, relative paths cannot be placed
        return
    if absolute:
        ctx.flags["cwd_unknown"] = False
    ctx.cwd = resolve(text, ctx)


def _listing(name: str, args: list[str], ctx: Context) -> None:
    """Remember what `ls x |` or `Get-ChildItem x |` lists, for the delete it is piped into."""
    if name == "find":
        ctx.flags["listing"] = ctx.flags["last_listing"] = ("find", args)
        return
    paths, skip = [], False
    for word in args:
        if skip:
            skip = False
            if paths and paths[-1] is None:
                paths[-1] = word
            continue
        low = word.lower()
        if low in ("-path", "-literalpath"):
            paths.append(None)
            skip = True
        elif low in ("-filter", "-include", "-exclude", "-depth", "-name", "-erroraction", "-ea"):
            skip = True
        elif not word.startswith("-"):
            paths.append(word)
    ctx.flags["listing"] = ctx.flags["last_listing"] = ("paths", [p for p in paths if p] or ["."])


MOVERS = {"mv", "move", "move-item", "mi", "ren", "rename", "rename-item", "rni"}
OVERWRITERS = {"set-content", "out-file", "clear-content", "clc", "truncate", "tee", "tee-object"}
COPIERS = {"cp", "copy", "copy-item", "cpi"}
_NOWHERE = {"/dev/null", "nul", "$null", "/dev/stdout", "/dev/stderr"}
_DELETE_ANY = re.compile(
    r"(?:rmtree|os\.remove|os\.unlink|os\.rmdir|os\.removedirs|unlinkSync|rmSync|rmdirSync|fs\.rm|fs\.unlink|send2trash)\(\s*([^;\n]{0,200})", re.I)
_HOMEISH = re.compile(r"expanduser\(|Path\.home\(\)|homedir\(\)|USERPROFILE|HOMEPATH|\bHOME\b", re.I)
_HOME_ITSELF = re.compile(
    r"""^(?:os\.path\.)?expanduser\(\s*r?["']~[\\/]?["']\s*\)$|^(?:pathlib\.)?Path\.home\(\)$|^(?:os\.)?homedir\(\)$"""
    r"""|^os\.environ(?:\.get)?[\[(]\s*["'](?:USERPROFILE|HOME)["']\s*[\])]$|^process\.env\.(?:USERPROFILE|HOME)$""", re.I)


def _named_and_positional(args: list[str]) -> tuple[list[str], list[str], str | None]:
    """(sources named with -Path, bare arguments, destination named with -Destination)."""
    named, bare, destination = [], [], None
    i = 0
    while i < len(args):
        word, low = args[i], args[i].lower()
        if low in ("-path", "-literalpath", "-filepath", "-lp") and i + 1 < len(args):
            named += [p for p in args[i + 1].split(",") if p]
            i += 2
        elif low in ("-destination", "-newname", "-t", "--target-directory") and i + 1 < len(args):
            destination = args[i + 1]
            i += 2
        elif low in _PS_VALUE | {"-value", "-encoding", "-s", "--size", "-inputobject"} and i + 1 < len(args):
            i += 2
        elif word in ("<", ">") or (low.startswith("-") and len(low) > 1):
            i += 1
        else:
            bare.append(word)
            i += 1
    return named, bare, destination


def judge_overwrite(raw: str, ctx: Context, how: str) -> None:
    """Replacing what is in a file loses it as surely as deleting the file does."""
    text, dynamic = expand(raw, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
    if dynamic or text.lower() in _NOWHERE or text.startswith("&"):
        return
    full = resolve(text, ctx)
    if not os.path.isfile(full):
        return  # a new file loses nothing
    level, detail = classify_delete(full, False, ctx)
    if level != ALLOW:
        ctx.verdict.add(level, "overwrite", f"{how} replaces what is in the file. " + detail)


def _move(args: list[str], ctx: Context) -> None:
    """Moving something away is, for the place it was in, a deletion.

    Moving things around inside the project is ordinary work and is left alone; so is a
    source only known at run time, as in every loop that renames files.
    """
    named, bare, destination = _named_and_positional(args)
    sources = named or (bare if destination else bare[:-1] if len(bare) > 1 else bare)
    for raw in sources:
        text, dynamic = expand(raw, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
        if dynamic:
            continue
        full = resolve(text, ctx)
        project = ctx.project or ctx.cwd
        if not re.search(r"[*?\[]", text) and ledger.within(full, project) and ledger.norm(full) != ledger.norm(project):
            continue
        probe = Context(ctx.cwd, ctx.cfg, ctx.dialect, Verdict(), [], [], False, ctx.depth, ctx.flags, ctx.created, ctx.project)
        _delete("rm", ["-r", "--", raw] if ctx.dialect == "bash" else ["-recurse", raw], probe)
        for finding in probe.verdict.findings:
            if finding.level != ALLOW:
                ctx.verdict.add(finding.level, "move", "Moving it away empties the place it was in. " + finding.detail)


def _overwrite(name: str, args: list[str], ctx: Context) -> None:
    lows = [a.lower() for a in args]
    if name in ("tee", "tee-object") and any(a in ("-a", "--append", "-append") for a in lows):
        return
    if name == "out-file" and "-append" in lows:
        return
    named, bare, _destination = _named_and_positional(args)
    targets = named or (bare if name in ("tee", "truncate") else bare[:1])
    for raw in targets:
        judge_overwrite(raw, ctx, f"'{name}'")


def _copy_over(args: list[str], ctx: Context) -> None:
    named, bare, destination = _named_and_positional(args)
    target = destination or (bare[-1] if len(bare) > 1 else None)
    if target:
        judge_overwrite(target, ctx, "Copying onto it")


def _redirections(words: list[str], ctx: Context) -> None:
    """`command > file` empties the file first. `>>` adds to it and is left alone."""
    for i, word in enumerate(words):
        if word != ">" or i + 1 >= len(words):
            continue
        if words[i + 1] == ">" or (i and words[i - 1] == ">"):
            continue
        judge_overwrite(words[i + 1], ctx, "Redirecting into it")


def _code_deletes_home(code: str, ctx: Context) -> None:
    """Deletions in code whose target is computed, but computed from your home folder.

    `shutil.rmtree(os.path.expanduser('~'))` has no path written out, and no doubt about
    where it points either.
    """
    home = str(Path.home())
    for call in _DELETE_ANY.finditer(code):
        arg = call.group(1).strip()
        if not arg or arg[0] in "\"'" or arg[:2] in ('r"', "r'") or not _HOMEISH.search(arg):
            continue  # written out (judged elsewhere), or nothing to do with home
        first, depth = "", 0
        for char in arg:  # the first argument of the call, up to its own comma or closing bracket
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif char == "," and depth == 0:
                break
            first += char
        first = first.strip()
        target = None
        # Only when the whole argument is one of these shapes is the target known.
        under = re.fullmatch(r"""(?:os\.path\.)?expanduser\(\s*r?(["'])~([^"']*)\1\s*\)""", first)
        joined = re.fullmatch(r"""(?:pathlib\.)?Path\.home\(\)((?:\s*/\s*r?(["'])[^"']*\2)+)""", first)
        if _HOME_ITSELF.match(first):
            target = home
        elif under:
            target = home + under.group(2)
        elif joined:
            target = os.path.join(home, *re.findall(r"""["']([^"']*)["']""", joined.group(1)))
        if target is None:
            ctx.verdict.add(ASK, "delete", "Code on the command line deletes something under your home folder; which part is only known when it runs.")
            continue
        level, detail = classify_delete(target, True, ctx)
        if level != ALLOW:
            ctx.verdict.add(level, "delete", "Code on the command line would delete " + detail)


def _stage(words: list[str], ctx: Context) -> None:
    while words and (_name(words[0]) in PREFIXES or re.fullmatch(r"\w+=\S*", words[0])):
        words = words[1:]
    if words and _name(words[0]) == "xargs":  # the real command follows xargs and its options
        words = words[1:]
        while words and words[0].startswith("-"):
            words = words[2:] if words[0] in ("-I", "-n", "-P", "-d", "-L", "-s", "-E") else words[1:]
    if not words:
        return
    name = _name(words[0])
    args = words[1:]
    lows = [a.lower() for a in args]

    # Rules about what a command IS are matched on the command a stage starts with, with
    # the quotes removed. A quoted registry path is still caught; a commit message that
    # merely mentions the same words is not.
    text = " ".join([name] + lows)
    for pattern, what in _TAMPER_DENY:
        if re.match(f"(?:{pattern})", text):
            ctx.verdict.add(DENY, "system-tampering", f"This {what}.")
    for pattern, what in _TAMPER_ASK[1:]:
        if re.match(f"(?:{pattern})", text):
            ctx.verdict.add(ASK, "risky-change", f"This {what}.")

    # `claude-code-guard run -- program`: the program is read like any other, and marked as watched.
    by_python = name in ("python", "python3", "py") and (
        lows[:2] == ["-m", "claude_code_guard"] or any(a.replace("\\", "/").endswith("hooks/command.py") for a in lows[:3]))
    if (name in ("claude-code-guard", "claude-code-guard.bat") or by_python) and "run" in lows:
        rest = args[lows.index("run") + 1:]
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] == "--allow-port" else rest[1:]
        if rest:
            ctx.flags["watched"] = True
            try:
                _stage(rest, ctx)
            finally:
                ctx.flags["watched"] = False
        return

    # A shell inside the shell: read the inner command too.
    if ctx.depth < 4:
        inner, dialect = None, ctx.dialect
        if name == "cmd" and any(a in ("/c", "/k") for a in lows):
            at = next(i for i, a in enumerate(lows) if a in ("/c", "/k"))
            inner, dialect = " ".join(args[at + 1:]), "cmd"
        elif name in ("powershell", "pwsh"):
            for i, low in enumerate(lows):
                if low in ("-encodedcommand", "-enc", "-e", "-ec", "-en", "-enco") and i + 1 < len(args):
                    try:
                        inner = base64.b64decode(args[i + 1] + "==").decode("utf-16-le")
                    except (ValueError, UnicodeDecodeError):
                        ctx.verdict.add(DENY, "obfuscation", "An encoded PowerShell command that cannot be decoded.")
                        return
                    ctx.verdict.add(ASK, "obfuscation", f"The command is hidden in base64. Decoded: {inner[:200]}")
                    dialect = "powershell"
                    break
                if low in ("-command", "-c") and i + 1 < len(args):
                    inner, dialect = " ".join(args[i + 1:]), "powershell"
                    break
        elif name in SHELLS | {"wsl"} and "-c" in lows:
            inner, dialect = " ".join(args[lows.index("-c") + 1:]), "bash"
        if inner is not None:
            sub = Context(ctx.cwd, ctx.cfg, dialect, ctx.verdict, ctx.download_urls, ctx.outputs, ctx.is_download, ctx.depth + 1, ctx.flags, ctx.created, ctx.project)
            _analyze(inner, sub)
            ctx.is_download = ctx.is_download or sub.is_download
            return

    # Launchers carry another command in a quoted argument: read that one too.
    if name in LAUNCHERS and ctx.depth < 4:
        dialect = "bash" if name in ("ssh", "wsl", "su", "eval") else "powershell"
        for arg in args:
            for part in arg.split(",") if dialect == "powershell" else [arg]:
                if re.search(r"\s", part.strip()):
                    sub = Context(ctx.cwd, ctx.cfg, dialect, ctx.verdict, ctx.download_urls, ctx.outputs, ctx.is_download, ctx.depth + 1, ctx.flags, ctx.created, ctx.project)
                    _analyze(part.strip(), sub)
                    ctx.is_download = ctx.is_download or sub.is_download

    _redirections(words, ctx)
    if name in ("cd", "pushd", "set-location", "sl", "chdir"):
        _change_dir(args, ctx)
        return
    if name in MOVERS:
        _move(args, ctx)
    if name in OVERWRITERS or (name == "sc" and ctx.dialect != "bash" and not {"stop", "delete", "config", "create", "query", "start"} & set(lows[:1])):
        _overwrite(name, args, ctx)
    if name in COPIERS:
        _copy_over(args, ctx)
    if name in _LISTERS or name == "find":
        _listing(name, args, ctx)
    if name in ("mkdir", "md", "new-item", "ni"):
        _note_created(args, ctx)
    if name in DELETERS:
        _delete(name, args, ctx)
        return
    if name == "git":
        _git_destructive(args, ctx)
    if name == "find" and ("-delete" in lows or any(_name(a) == "rm" for a in args)):
        _find_delete(args, ctx)
    if name in DOWNLOADERS or (name == "certutil" and any("urlcache" in a for a in lows)):
        _download(name, words, ctx)
    if name == "git" and "clone" in lows and any("://" in a or re.match(r"^[\w.-]+@[\w.-]+:", a) for a in args):
        ctx.is_download = True   # from another machine; cloning a folder of this one brings nothing in
        ctx.flags["lands"] = True

    declared = {ledger.norm(o) for o in ctx.outputs}
    for raw in _candidates(name, words):
        text, dynamic = expand(raw, ctx.cwd, ctx.flags.get("assigned", ()), ctx.flags.get("values"))
        if dynamic:
            continue
        full = resolve(text, ctx)
        if os.path.isfile(full):
            gate_execution(full, ctx)
        elif ledger.norm(full) in declared or (ctx.flags.get("lands") and (
                raw.startswith(("./", ".\\")) or Path(full).suffix.lower() in files.EXEC_BINARY | files.EXEC_SCRIPT)):
            ctx.verdict.add(DENY, "run-before-verify", f"{raw} is downloaded and started by the same command, so it cannot be verified in between. Download it, verify it, then run it.")


def _analyze(command: str, ctx: Context) -> None:
    if ctx.dialect != "bash":
        # (Join-Path A B) is A\B: write it out, so that what follows can be judged.
        command = _JOIN_PATH.sub(lambda m: '"' + m.group(1).strip("\"'") + "\\" + m.group(2).strip("\"'") + '"', command)
    raw = command.replace("\r", " ").replace("\n", " ")
    # Text inside quotes is an argument, not a command: `grep "curl | sh" notes.md` runs
    # nothing. Quoted text that IS a command (bash -c "...", Start-Process ... "...") is
    # read separately, unquoted, when its launcher is met below.
    flat = _QUOTED.sub(lambda m: m.group(0)[0] * 2, raw)
    low = flat.lower()
    inline = bool(_INLINE_CODE.search(raw))
    for index, pattern in enumerate(_PIPE_TO_SHELL):
        if re.search(pattern, raw.lower() if index == _RAW_PATTERN else low):
            ctx.verdict.add(DENY, "run-from-internet", "Code from the internet goes straight into an interpreter, unseen. Save it to a file, read and verify it, then run it.")
            break
    if re.search(_TAMPER_ASK[0][0], raw.lower()):  # base64 hides inside quotes by nature
        ctx.verdict.add(ASK, "risky-change", f"This {_TAMPER_ASK[0][1]}.")
    if inline or ctx.dialect != "bash":
        _code_deletes(raw, ctx)
    if _DL_CODE.search(raw if inline else flat):
        ctx.is_download = True
        if re.search(r"(?i)downloadfile|urlretrieve", raw if inline else flat):
            ctx.flags["lands"] = True
    if SECRETS.search(raw):
        ctx.flags["secrets"] = True
    # Names the command assigns: from here on they mean what the command says, not what
    # the system says. One of them set once, from mktemp, is a temporary folder of its own.
    assigned = [m.group(1) or m.group(2) or m.group(3) for m in _ASSIGNS.finditer(raw)]
    ctx.flags.setdefault("assigned", set()).update(name.upper() for name in assigned)
    for match in _TEMP_ASSIGN.finditer(raw):
        name = (match.group(1) or match.group(2)).upper()
        if [a.upper() for a in assigned].count(name) == 1:
            ctx.flags.setdefault("temp_vars", set()).add(name)
    for match in _LITERAL_ASSIGN.finditer(raw):
        name = (match.group(1) or match.group(5)).upper()
        value = next(v for v in (match.group(2), match.group(3), match.group(4), match.group(6), match.group(7)) if v is not None)
        if [a.upper() for a in assigned].count(name) == 1 and not re.search(r"\$\(|`", value):
            ctx.flags.setdefault("values", {})[name] = value
    if _SENDS.search(low) or _SENDS_CURL.search(flat) or (inline and _SENDS.search(raw.lower())):
        ctx.flags["sends"] = True

    # A path is a path whether quoted or not, so these read the raw text.
    def flatten(text: str) -> str:
        return re.sub(r"/+", "/", text.lower().replace("\\", "/"))

    state = flatten(ledger.norm(config.state_dir()))
    mentions = flatten(raw)
    statements = [[stage for stage in stages if stage] for stages in tokenize(command, ctx.dialect)]
    stages_all = [stage for stages in statements for stage in stages]
    firsts = {_name(stage[0]) for stage in stages_all}
    read_only = firsts <= READERS and ">" not in flat
    running = flatten(ledger.norm(config.ROOT)) if running_copy_is_protected() else None

    def names_guard(text: str) -> bool:
        # By full path, by ~ or $HOME, or relatively from the folder above it.
        return bool(state in text or re.search(r"(?:^|[\s/=:,'\"])\.claude-code-guard(?![\w.-])", text)
                    or (running and running in text))

    # Judged one statement at a time: `tail <log> | cut -c1-80; git status` only reads the
    # guard's folder, whatever else the line goes on to do. A statement that names the
    # folder must be made of readers alone, with no redirection. And once a statement has
    # moved into the folder (cd), every later one is held to the same rule, because from
    # there a bare `ledger.json` is the ledger.
    inside = ledger.within(ctx.cwd, config.state_dir())
    reaches = settings = False
    for stages in statements:
        # The guard's own command, where it is the program being run, is not a mention:
        # `python -I <installed copy>/hooks/command.py verify x` names the protected folder
        # only to start the guard, which is the one thing the agent is meant to do there.
        text = flatten(" ".join(" ".join(w for i, w in enumerate(stage) if i != _launcher_word(stage)) for stage in stages))
        named = names_guard(text)
        plain_read = all(_name(stage[0]) in READERS and ">" not in stage for stage in stages)
        if (named or inside) and not plain_read:
            reaches = True
        if re.search(r"\.claude/(settings(\.local)?\.json|plugins/)", text) and not plain_read:
            settings = True
        if named and any(_name(stage[0]) in ("cd", "pushd", "set-location", "sl", "chdir") for stage in stages):
            inside = True
    if any(_runs_user_only(stage) for stage in stages_all):
        ctx.verdict.add(DENY, "self-protection", "Approvals are given by the user, in the user's own terminal. The agent cannot approve its own actions.")
    elif re.search(r"claude_code_guard_home\b", mentions) and not read_only:
        ctx.verdict.add(DENY, "self-protection", "CLAUDE_CODE_GUARD_HOME decides where Claude Code Guard keeps its records. The agent cannot set it.")
    elif reaches:
        ctx.verdict.add(DENY, "self-protection", "The command reaches into the folder where Claude Code Guard keeps its installed copy, records and approvals with something other than a plain read.")
    if settings:
        ctx.verdict.add(ASK, "self-protection", "The command touches Claude Code settings, where the safety hooks are switched on, with something other than a plain read.")

    # Commands run from inside double quotes are commands too.
    if ctx.depth < 4:
        for inner in substitutions(command, ctx.dialect):
            sub = Context(ctx.cwd, ctx.cfg, ctx.dialect, ctx.verdict, ctx.download_urls, ctx.outputs,
                          ctx.is_download, ctx.depth + 1, ctx.flags, ctx.created, ctx.project)
            _analyze(inner, sub)
            ctx.is_download = ctx.is_download or sub.is_download

    for stages in tokenize(command, ctx.dialect):
        ctx.flags.pop("listing", None)
        if len(stages) > 1:
            ctx.flags.pop("last_listing", None)  # a new pipeline: `$_` will mean its items, not the old ones
        for index, words in enumerate(stages):
            try:
                if index and _executes_stdin(words) and any(_name((_core(s) or [""])[0]) in DOWNLOADERS for s in stages[:index]):
                    ctx.verdict.add(DENY, "run-from-internet", "Code from the internet goes straight into an interpreter, unseen. Save it to a file, read and verify it, then run it.")
                _stage(words, ctx)
                # `echo "some command" | sh`: what is printed into a shell is a command too.
                if index and ctx.depth < 4 and _name(words[0]) in SHELLS | {"iex", "invoke-expression", "powershell", "pwsh", "cmd"} \
                        and _name(stages[index - 1][0]) in ("echo", "printf", "write-output", "write-host"):
                    sub = Context(ctx.cwd, ctx.cfg, ctx.dialect, ctx.verdict, ctx.download_urls, ctx.outputs,
                                  ctx.is_download, ctx.depth + 1, ctx.flags, ctx.created, ctx.project)
                    printed = " ".join(stages[index - 1][1:]).replace("\\n", "\n").replace("\\t", " ")
                    _analyze(printed, sub)
            except RecursionError:
                ctx.verdict.add(ASK, "unreadable", "The command is nested too deeply to read.")


def named_folders(text: str) -> list[str]:
    """Folders and files the user wrote out in a message, as far as they exist.

    Only what is narrower than the personal folders counts: saying "it is on the Desktop"
    does not make the whole Desktop part of the work.
    """
    found: list[str] = []
    too_wide = {ledger.norm(p) for p in _personal_dirs()} | {ledger.norm(Path.home())}
    for start in re.finditer(r"""(?:[A-Za-z]:[\\/]|~[\\/])[^\r\n"<>|*?]{2,260}""", text or ""):
        candidate = start.group(0).rstrip(" .,;:)'\u201d\u2019")
        while candidate:
            path = os.path.expanduser(candidate)
            if os.path.exists(path):
                full = ledger.norm(path)
                wide = full in too_wide or os.path.dirname(full) == full or ledger.within(Path.home(), full) \
                    or any(ledger.within(full, c) for c in _critical_dirs())
                if not wide and full not in found:
                    found.append(full)
                break
            cut = max(candidate.rfind(" "), candidate.rfind("\\"), candidate.rfind("/"))
            candidate = candidate[:cut].rstrip(" .,;:)'") if cut > 3 else ""
    return found


def analyze(command: str, cwd: str, cfg: dict, dialect: str = "bash", created: dict | None = None,
            roots: list | None = None) -> Context:
    """Read one command. The verdict and what it would download are in the returned context.

    `created` is what the session has made so far (path -> when), as the hook remembers it.
    """
    ctx = Context(cwd=cwd, cfg=cfg, dialect=dialect, created=created or {}, project=cwd)
    ctx.flags["roots"] = list(roots or ())
    command, bodies = lift_heredocs(command)
    command = _without_inspected_text(command, dialect)
    _analyze(command, ctx)
    for kind, body in bodies:
        if kind == "shell":   # fed to a shell: commands like any other
            sub = Context(ctx.cwd, cfg, dialect, ctx.verdict, ctx.download_urls, ctx.outputs, ctx.is_download, 1, ctx.flags, ctx.created, ctx.project)
            _analyze(body, sub)
            ctx.is_download = ctx.is_download or sub.is_download
            command += "\n" + body
        elif kind == "code":  # a program for an interpreter: only what can be judged in it
            _code_deletes(body, ctx)
            if _DL_CODE.search(body):
                ctx.is_download = True
                command += "\n" + body  # it fetches: its addresses count
            if SECRETS.search(body):
                ctx.flags["secrets"] = True
            if _SENDS.search(body.lower()):
                ctx.flags["sends"] = True
        elif kind == "expands":  # text whose $( ) the shell runs: those are commands
            for inner in substitutions(body, dialect, anywhere=True):
                sub = Context(ctx.cwd, cfg, dialect, ctx.verdict, ctx.download_urls, ctx.outputs, ctx.is_download, 1, ctx.flags, ctx.created, ctx.project)
                _analyze(inner, sub)
                ctx.is_download = ctx.is_download or sub.is_download
                command += "\n" + inner
    # An address handed to the guard's own `site` or `check` is being asked about, not
    # visited: stopping that command would stop the agent from asking in the first place.
    asked_about = {url for stages in tokenize(command, dialect) for words in stages
                   if _guard_inspection(words) for url in urls.extract_urls(" ".join(words))}
    found = [url for url in urls.extract_urls(command) + ctx.download_urls if url not in asked_about]
    hosts_seen = set()
    for url in found:
        purpose = "download" if ctx.is_download else "browse"
        key = (url.split("/")[2] if "://" in url else url, purpose)
        if key in hosts_seen:
            continue
        hosts_seen.add(key)
        result = urls.check_url(url, cfg, purpose)
        ctx.verdict.extend(Verdict([f for f in result.findings if f.level != ALLOW]))
    ctx.download_urls = list(dict.fromkeys(found))
    if ctx.flags.get("sends"):
        hosts = [urls.urlsplit(u).hostname or "" for u in found]
        unknown = any(h and (not urls.is_trusted(h, cfg) or urls.is_shared(h, cfg)) for h in hosts) or not hosts
        # A key file leaving the PC is one thing; calling an API with its own token from the
        # environment is everyday work. They are judged differently.
        from_file = bool(SECRETS.search(_SECRET_ENV.sub("", command)))
        from_env = bool(_SECRET_ENV.search(command))
        if from_file and unknown:
            ctx.verdict.add(DENY, "exfiltration", "The command reads stored credentials and sends data to an address that is not a known site.")
        elif from_file:
            ctx.verdict.add(ASK, "exfiltration", "The command reads stored credentials and sends data out in the same step.")
        elif from_env and unknown:
            ctx.verdict.add(ASK, "exfiltration", "The command sends a token from the environment to an address that is not a known site. If it is that service's own API, add it to trusted_domains.")
    if _SECRET_ENV.search(command):
        ctx.flags["secrets"] = True
    return ctx
