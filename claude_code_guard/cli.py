"""The `claude-code-guard` command: the same checks the hooks make, by hand, plus the user's controls."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

from . import __version__, config, files, hook, ledger, netwatch, reputation, shell, urls

_EVENTS = {"PreToolUse": "*", "PostToolUse": "*", "UserPromptSubmit": None, "SessionStart": None}


def _print(verdict, extra: dict | None = None) -> int:
    print(f"Verdict: {verdict.level.upper()}")
    if verdict.findings:
        print(verdict.reason(limit=30))
    for key, value in (extra or {}).items():
        if value not in (None, "", {}):
            print(f"{key}: {value}")
    return {"allow": 0, "ask": 3, "deny": 4}[verdict.level]


def cmd_verify(args) -> int:
    verdict, report = files.verify(os.path.abspath(args.file), config.load(), args.sha256, not args.offline)
    if args.json:
        print(json.dumps({"verdict": verdict.as_dict(), "evidence": report}, indent=2, default=str))
        return {"allow": 0, "ask": 3, "deny": 4}[verdict.level]
    sig = report.get("signature") or {}
    return _print(verdict, {
        "SHA-256": report.get("sha256"), "Signed by": sig.get("publisher"),
        "Came from": (report.get("origin") or {}).get("url") or report.get("downloaded_from"),
        "VirusTotal page": report.get("virustotal_page"),
    })


def cmd_site(args) -> int:
    return _print(urls.check_url(args.url, config.load(), "download" if args.download else "browse", not args.offline))


def cmd_check(args) -> int:
    ctx = shell.analyze(args.command, os.getcwd(), config.load(), "powershell" if args.powershell else "bash")
    return _print(ctx.verdict)


def cmd_run(args) -> int:
    if not args.argv:
        print("usage: claude-code-guard run [--allow-listen] [--allow-port N] -- program [arguments]", file=sys.stderr)
        return 2
    cfg = config.load()
    target = netwatch.launched_file(args.argv)
    if target and (ledger.file_entry(target) or {}).get("status") == "quarantined":
        print(f"claude-code-guard: {target} is quarantined and will not be started.", file=sys.stderr)
        return 4
    return netwatch.supervise(args.argv, cfg, args.allow_listen, tuple(args.allow_port or ()))


def cmd_approve(args) -> int:
    data = ledger.load()
    entry = data["approvals"].get(args.code)
    if not entry:
        print("No action is waiting under that code.")
        return 1
    print(f"Tool:   {entry['tool']}\nAction: {entry['what']}\nWhy it was stopped:\n{entry['why']}\n")
    if not args.yes and input("Allow this once? Type yes: ").strip().lower() != "yes":
        print("Not approved.")
        return 1
    entry.update(state="approved", ts=time.time())
    ledger.save(data)
    ledger.audit("approval", code=args.code, tool=entry["tool"])
    print("Approved once, for 15 minutes. Ask the agent to repeat the action.")
    return 0


def cmd_untaint(_args) -> int:
    data = ledger.load()
    cleared = sum(1 for s in data["sessions"].values() if s.get("taint"))
    for session in data["sessions"].values():
        session["taint"] = None
    ledger.save(data)
    print(f"Cleared the injection mark on {cleared} session(s).")
    return 0


def cmd_unquarantine(args) -> int:
    data = ledger.load()
    key = ledger.norm(args.file)
    if data["files"].get(key, {}).get("status") != "quarantined":
        print("That file is not quarantined.")
        return 1
    data["files"][key]["status"] = "unverified"
    ledger.save(data)
    print("Released. It will be verified again before it runs.")
    return 0


def cmd_status(_args) -> int:
    data = ledger.load()
    state = config.state_dir()
    statuses: dict = {}
    for entry in data["files"].values():
        statuses[entry.get("status", "?")] = statuses.get(entry.get("status", "?"), 0) + 1
    settings = Path.home() / ".claude" / "settings.json"
    try:
        hooks = json.loads(settings.read_text(encoding="utf-8")).get("hooks", {})
        active = [event for event in _EVENTS if any(_is_ours(e) for e in hooks.get(event, []))]
    except (OSError, ValueError):
        active = []
    print(f"Claude Code Guard {__version__}")
    print(f"Hooks in settings: {', '.join(active) if active else 'not installed (claude-code-guard install), or installed as a plugin'}")
    app = config.install_dir()
    installed, here = fingerprint(app), fingerprint(config.ROOT)
    if installed is None:
        copy = "none"
    elif ledger.norm(app) == ledger.norm(config.ROOT):
        copy = f"{app} (this is it)"
    elif installed == here:
        copy = f"{app} (same code as this folder)"
    else:
        copy = f"{app} (differs from this folder: run install to update it)"
    print(f"Installed copy:    {copy}")
    print(f"State folder:      {state}")
    print(f"VirusTotal key:    {'set' if config.vt_key() else 'not set (hash lookups are by hand, through the link)'}")
    defender = {True: "active: files are scanned before they run",
                False: "not active (another antivirus is in charge): Claude Code Guard cannot scan files with it",
                None: "state unknown"}[reputation.defender_active()]
    print(f"Defender:          {defender}")
    print(f"Tracked files:     {statuses or 'none'}")
    print(f"Waiting approvals: {[k for k, v in data['approvals'].items() if v.get('state') == 'pending'] or 'none'}")
    cfg = config.load()
    print(f"Marked sessions:   {sum(1 for s in data['sessions'].values() if hook.active_mark(s, cfg))}")
    print(f"Doubts reach you:  {'in a window, one click' if cfg['confirm_with'] == 'dialog' else 'as a code to type in your terminal'}")
    incidents = sorted((state / "incidents").glob("*.json")) if (state / "incidents").is_dir() else []
    print(f"Network incidents: {len(incidents)}" + (f" (latest {incidents[-1].name})" if incidents else ""))
    return 0


def cmd_log(args) -> int:
    path = config.state_dir() / "audit.jsonl"
    if not path.is_file():
        print("Nothing recorded yet.")
        return 0
    for line in path.read_text(encoding="utf-8").splitlines()[-args.n:]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        rest = {k: v for k, v in rec.items() if k not in ("ts", "event", "findings")}
        print(f"{rec.get('ts')}  {rec.get('event'):<12} {json.dumps(rest, default=str)[:300]}")
    return 0


_SHIPPED = ("claude_code_guard", "hooks", "skills", "claude-code-guard.bat", "LICENSE")


def fingerprint(root: Path) -> str | None:
    """One hash for the code in a copy of the guard, to tell whether two copies are the same."""
    files = sorted(p for folder in ("claude_code_guard", "hooks") for p in (root / folder).rglob("*")
                   if p.is_file() and p.suffix in (".py", ".json"))
    if not files:
        return None
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()[:12]


def _copy_to_install_dir() -> Path:
    """Put a copy of this folder's code where the hooks will run it from.

    Built beside the old copy and swapped in, so a hook that fires in the middle finds
    either the old code or the new, never half of each.
    """
    app = config.install_dir()
    if ledger.norm(app) == ledger.norm(config.ROOT):
        return app  # already running from the installed copy: nothing to copy
    staging = app.with_name("app.new")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    for name in _SHIPPED:
        source = config.ROOT / name
        if source.is_dir():
            shutil.copytree(source, staging / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        elif source.is_file():
            shutil.copy2(source, staging / name)
    retired = app.with_name("app.old")
    shutil.rmtree(retired, ignore_errors=True)
    if app.exists():
        os.replace(app, retired)
    os.replace(staging, app)
    shutil.rmtree(retired, ignore_errors=True)
    return app


def _hook_entry(event: str) -> dict:
    entry = {"hooks": [{"type": "command", "command": sys.executable,
                        "args": ["-I", str(config.install_dir() / "hooks" / "run.py")], "timeout": 180}]}
    if _EVENTS[event]:
        entry["matcher"] = _EVENTS[event]
    if event == "PreToolUse":
        entry["hooks"][0]["onFailure"] = "block"  # a guard that times out must not wave the action through
    return entry


def _is_ours(entry: dict) -> bool:
    """A hook entry that starts this guard, wherever its folder is and whatever it is called.

    Recognised by what it points at (a hooks/run.py with the guard's package beside it),
    not by the folder's name, which the user is free to choose.
    """
    for item in entry.get("hooks", []):
        for word in list(item.get("args", [])) + [item.get("command", "")]:
            path = str(word).replace("\\", "/")
            if not path.endswith("/hooks/run.py"):
                continue
            root = Path(path).parent.parent
            if root == Path(str(config.ROOT).replace("\\", "/")) or (root / "claude_code_guard").is_dir():
                return True
    return False


def cmd_install(args) -> int:
    """Switch the hooks on for every Claude Code session of this user."""
    path = Path.home() / ".claude" / "settings.json"
    settings = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    hooks = settings.setdefault("hooks", {})
    for event in _EVENTS:
        kept = [e for e in hooks.get(event, []) if not _is_ours(e)]
        hooks[event] = kept + ([] if args.remove else [_hook_entry(event)])
        if not hooks[event]:
            del hooks[event]
    if not hooks:
        del settings["hooks"]
    app = config.install_dir()
    plan = (f"remove Claude Code Guard's hooks from {path} and delete its installed copy in {app}" if args.remove
            else f"copy Claude Code Guard to {app} and add its hooks to {path}")
    if not args.yes and input(f"This will {plan}. Type yes to continue: ").strip().lower() != "yes":
        print("Nothing changed.")
        return 1
    if not args.remove:
        _copy_to_install_dir()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        shutil.copy2(path, path.with_name("settings.json.before-claude-code-guard"))
    path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    if args.remove:
        # Only ever the folder this program made: <state folder>/app, never anything wider.
        if app.name == "app" and app.parent == config.state_dir() and ledger.norm(app) != ledger.norm(config.ROOT):
            shutil.rmtree(app, ignore_errors=True)
        print("Claude Code Guard hooks removed. Its records and log are kept in " + str(config.state_dir()) + ".")
    else:
        print(f"Done. Installed copy: {app}")
        print(f"A copy of the previous settings is in {path.with_name('settings.json.before-claude-code-guard')}.")
        print("This folder is no longer needed for the guard to run. After changing it, run install again to update the installed copy.")
    print("Start a new Claude Code session for the change to apply.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="claude-code-guard", description="Checks that run before an AI agent acts.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("verify", help="check a file before running it")
    p.add_argument("file")
    p.add_argument("--sha256", help="the hash the publisher states")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("site", help="check an address before going there")
    p.add_argument("url")
    p.add_argument("--download", action="store_true", help="judge it as the source of a file")
    p.add_argument("--offline", action="store_true")
    p.set_defaults(fn=cmd_site)

    p = sub.add_parser("check", help="show what Claude Code Guard would say about a command, without running it")
    p.add_argument("command")
    p.add_argument("--powershell", action="store_true")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("run", help="run a program under the network watch")
    p.add_argument("--allow-listen", action="store_true", help="let it open a port to the network")
    p.add_argument("--allow-port", type=int, action="append", help="one more remote port it may reach")
    p.add_argument("argv", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("approve", help="(user only) allow one stopped action, by its code")
    p.add_argument("code")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_approve)

    p = sub.add_parser("untaint", help="(user only) clear the injection mark on sessions")
    p.set_defaults(fn=cmd_untaint)
    p = sub.add_parser("unquarantine", help="(user only) release a quarantined file")
    p.add_argument("file")
    p.set_defaults(fn=cmd_unquarantine)

    p = sub.add_parser("status", help="state of the guard")
    p.set_defaults(fn=cmd_status)
    p = sub.add_parser("log", help="latest decisions")
    p.add_argument("-n", type=int, default=20)
    p.set_defaults(fn=cmd_log)

    p = sub.add_parser("install", help="(user only) switch the hooks on in ~/.claude/settings.json")
    p.add_argument("--remove", action="store_true")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_install)
    p = sub.add_parser("hook", help="hook entry point (reads the event on stdin)")
    p.set_defaults(fn=lambda _a: hook.main())

    args = parser.parse_args(argv)
    if getattr(args, "argv", None) and args.argv[0] == "--":
        args.argv = args.argv[1:]
    return args.fn(args)
