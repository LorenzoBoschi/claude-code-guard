"""The entry point Claude Code calls before and after every tool.

It answers on stdout in the hook protocol. Silence means "no objection":
Claude Code Guard never grants permission, it only withholds it, so the normal prompts of
the other permission modes are left as they are.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time

from . import config, files, injection, ledger, prompt, shell, urls
from .policy import ALLOW, ASK, DENY, Verdict

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
_PERSISTENCE = re.compile(
    r"start menu[\\/]programs[\\/]startup|microsoft\.powershell_profile\.ps1|[\\/]\.(bashrc|zshrc|profile|bash_profile|zprofile)$"
    r"|[\\/]\.git[\\/]hooks[\\/]|[\\/]\.gitconfig$|[\\/]etc[\\/]hosts$|[\\/]drivers[\\/]etc[\\/]hosts$", re.I)
_SETTINGS = re.compile(r"[\\/]\.claude[\\/](settings(\.local)?\.json|plugins[\\/])", re.I)
_SENDING_TOOL = re.compile(r"(send|post|reply|forward|upload|share|publish|create_draft|comment|message)", re.I)
_APPROVAL_MINUTES = 15

CONTEXT = "\n".join([
    "CLAUDE CODE GUARD is active in this session. It checks every tool call before it runs and can refuse it.",
    injection.RULE,
    "Rules it enforces, so plan for them instead of running into them:",
    "- Deleting: empty folders, what you created in this session and what git can restore go through. Anything else outside the project, a git history, or a large uncommitted folder waits for the user. Name the targets literally.",
    "- Sites: an address that imitates a known one, hides its destination or is on a blocklist is refused. Find the official site from two independent sources before downloading.",
    "- Downloads: never pipe a download into an interpreter. Save the file, run `claude-code-guard verify <file>` (add --sha256 <value> when the publisher states one), and only then run it.",
    "- Programs nothing vouches for: start them with `claude-code-guard run -- <program>`; a connection to an unusual port ends the program at once and quarantines it.",
    "- A refusal is final for you. Do not rephrase the command, split it, encode it or use another tool to get the same effect. Explain to the user what you wanted and why.",
    "- A doubt is put to the user directly, in a window with Yes and No, outside this conversation. If they refuse or do not answer, that is the answer: do not retry.",
    "- Where no window can be shown the guard prints a code instead. Only the user can run `claude-code-guard approve <code>`, in their own terminal.",
    f'- If `claude-code-guard` is not on PATH, the same command is:  python -I "{config.ROOT / "hooks" / "command.py"}" <verify|site|check|run|status> ...',
])


_SECRET_VALUE = re.compile(
    r"(?i)(bearer\s+|basic\s+|(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|pwd)[\"']?\s*[=:]\s*[\"']?)[^\s\"'&,;]{6,}")


def _redact(text: str, limit: int = 500) -> str:
    """What goes into the log and the approval list must not carry a password with it."""
    return _SECRET_VALUE.sub(r"\1***", text)[:limit]


def _session(data: dict, event: dict) -> dict:
    sid = str(event.get("session_id") or "none")
    session = data["sessions"].setdefault(sid, {"external_hosts": [], "user_hosts": [], "taint": None})
    session.setdefault("created", {})  # what the session has made: path -> when
    return session


def _hosts(text: str) -> list[str]:
    out = []
    for url in urls.extract_urls(text):
        try:
            host = urls.urlsplit(url).hostname
        except ValueError:
            host = None
        if host and host not in out:
            out.append(host.lower())
    return out


def _find_urls(value, found: list[str]) -> list[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in ("url", "uri", "href", "link") and isinstance(item, str) and "://" in item:
                found.append(item)
            else:
                _find_urls(item, found)
    elif isinstance(value, list):
        for item in value:
            _find_urls(item, found)
    return found


def _check_write(path: str, cwd: str, verdict: Verdict) -> None:
    full = os.path.abspath(os.path.join(cwd, path))
    reason = shell.protected_reason(full)
    if reason:
        verdict.add(DENY, "self-protection", f"{full} cannot be changed by the agent: {reason}.")
    elif _SETTINGS.search(full):
        verdict.add(ASK, "self-protection", f"{full} belongs to Claude Code's settings, where the safety hooks are switched on.")
    elif _PERSISTENCE.search(full):
        verdict.add(ASK, "persistence", f"{full} runs by itself later (startup, shell profile, git hook or hosts file).")
    else:
        for crit in shell._critical_dirs():
            if ledger.within(full, crit):
                verdict.add(ASK, "system-write", f"{full} is in a system location ({crit}).")
                break


def pre_tool(event: dict, cfg: dict) -> tuple[Verdict, dict]:
    tool = event.get("tool_name") or ""
    inp = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    verdict = Verdict()
    risky: list[str] = []
    info: dict = {}
    targets: list[str] = []
    data = ledger.load()
    session = _session(data, event)

    if tool in ("Bash", "PowerShell"):
        command = str(inp.get("command") or "")
        ctx = shell.analyze(command, cwd, cfg, "bash" if tool == "Bash" else "powershell", session["created"])
        verdict.extend(ctx.verdict)
        info["creates"] = ctx.flags.get("creates", [])
        targets = _hosts(" ".join(ctx.download_urls))
        if ctx.is_download:
            risky.append("downloads a file")
            info["download"] = {"urls": ctx.download_urls, "outputs": ctx.outputs, "cwd": cwd, "ts": time.time()}
        for flag, text in (("sends", "sends data out"), ("secrets", "reads credentials"), ("runs", "runs a file from outside")):
            if ctx.flags.get(flag):
                risky.append(text)
    elif tool in WRITE_TOOLS:
        path = inp.get("file_path") or inp.get("notebook_path")
        if path:
            _check_write(str(path), cwd, verdict)
            full = os.path.abspath(os.path.join(cwd, str(path)))
            if not os.path.lexists(full):
                info["creates"] = [full]  # a new file, not an overwrite: the session's own
    elif tool == "Read":
        if shell.SECRETS.search(str(inp.get("file_path") or "")):
            risky.append("reads credentials")
    elif tool == "WebFetch":
        url = str(inp.get("url") or "")
        verdict.extend(urls.check_url(url, cfg, "browse"))
        if len(urls.urlsplit(url).query) > 200:
            risky.append("sends data out")
    elif tool.startswith("mcp__"):
        for url in _find_urls(inp, []):
            verdict.extend(urls.check_url(url, cfg, "browse"))
        if _SENDING_TOOL.search(tool.rsplit("__", 1)[-1]):
            risky.append("sends data out")

    taint = active_mark(session, cfg)
    if risky and taint:
        verdict.add(ASK, "after-injection", f"This action {' and '.join(risky)}. Earlier in this session {taint['source']} returned text addressed to the AI ({taint['kinds']}); this is the kind of action such text tries to cause.")
    elif "sends data out" in risky:
        foreign = [h for h in targets if h in session["external_hosts"] and h not in session["user_hosts"] and not urls.is_trusted(h, cfg)]
        if foreign:
            verdict.add(ASK, "unrequested-destination", f"Data would be sent to {foreign[0]}, an address that came from outside content and that the user never named.")
    return verdict, info


def active_mark(session: dict, cfg: dict) -> dict | None:
    """The session's injection mark, while it still counts."""
    taint = session.get("taint")
    if taint and time.time() - taint["ts"] < cfg["injection"]["mark_minutes"] * 60:
        return taint
    return None


def _describe(event: dict) -> str:
    """The action in the fewest words: the command itself, or the tool's input."""
    inp = event.get("tool_input") or {}
    return str(inp.get("command") or inp.get("url") or inp.get("file_path") or inp)


def _ask_in_a_window(verdict: Verdict, event: dict, cfg: dict) -> str | None:
    """One click instead of a code. Returns "yes", "no", "timeout", or None if no window can be shown."""
    tool = event.get("tool_name") or ""
    findings = [f.detail for f in verdict.findings if f.level == ASK]
    seconds = cfg["dialog_timeout"]
    answer = prompt.ask_user(prompt.doubt_text(tool, _redact(_describe(event), 700), findings, seconds), timeout=seconds)
    if answer == prompt.YES and any(f.rule == "after-injection" for f in verdict.findings):
        # The same click that allowed the action can end the questions for this session.
        again = prompt.ask_user(
            "Allowed, this once.\n\nThis session is marked because outside content tried to give orders. "
            "While it is marked, downloads, running outside files, sending data and reading credentials are put to you.\n\n"
            "Yes  =  remove the mark: stop asking for this session.\nNo  =  keep asking each time.",
            timeout=30)
        if again == prompt.YES:
            data = ledger.load()
            _session(data, event)["taint"] = None
            ledger.save(data)
            ledger.audit("mark-cleared", by="dialog")
    return answer


def _decide(verdict: Verdict, event: dict, cfg: dict) -> dict | None:
    """Turn a verdict into the hook answer: a prompt, a window, or an approval code."""
    level = verdict.level
    tool = event.get("tool_name") or ""
    if level == ALLOW:
        return None
    reason = "Claude Code Guard stopped this action.\n" + verdict.reason()
    ledger.audit("decision", tool=tool, level=level, mode=event.get("permission_mode"),
                 findings=verdict.as_dict()["findings"], input=_redact(str(event.get("tool_input"))))
    if level == ASK and cfg["doubt_mode"] == "ask":
        mode = event.get("permission_mode")
        if mode is None or mode in cfg["prompting_modes"]:
            return _answer("ask", "Claude Code Guard wants your decision.\n" + verdict.reason())
        # A mode that never prompts: the user decides out of band.
        code = hashlib.sha256((tool + json.dumps(event.get("tool_input"), sort_keys=True, default=str)).encode()).hexdigest()[:10]
        data = ledger.load()
        approval = data["approvals"].get(code)
        now = time.time()
        if approval and approval.get("state") == "approved" and now - approval["ts"] < _APPROVAL_MINUTES * 60:
            del data["approvals"][code]
            ledger.save(data)
            ledger.audit("approved-run", tool=tool, code=code)
            return None
        if cfg["confirm_with"] == "dialog":
            answer = _ask_in_a_window(verdict, event, cfg)
            if answer == prompt.YES:
                ledger.audit("approved-dialog", tool=tool)
                return None
            if answer in (prompt.NO, prompt.TIMEOUT):
                ledger.audit("refused-dialog", tool=tool, answer=answer)
                said = "refused" if answer == prompt.NO else f"did not answer within {cfg['dialog_timeout']} seconds"
                return _answer("deny", reason + f"\nThe user was asked in a window and {said}. Do not repeat the action "
                               "and do not look for another way to the same effect. Say what you wanted and carry on with the rest.")
            # No window could be shown here: fall back to a code.
        data["approvals"][code] = {"state": "pending", "ts": now, "tool": tool,
                                   "what": _redact(str(event.get("tool_input")), 400), "why": verdict.reason()}
        data["approvals"] = {k: v for k, v in data["approvals"].items() if now - v["ts"] < 86400}
        ledger.save(data)
        reason += (
            f"\nThis is a doubt, not a certainty, so the user can allow it once. Tell the user exactly what you "
            f"wanted to do and why Claude Code Guard objected. If they agree they run, in their own terminal:  claude-code-guard approve {code}\n"
            f"Then repeat the same action unchanged. Do not look for another way to reach the same effect."
        )
    return _answer("deny", reason)


def _answer(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def _new_files(cwd: str, since: float, cap: int = 4000) -> list[str]:
    found, seen = [], 0
    for root, dirs, names in os.walk(cwd):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv")]
        for name in names:
            seen += 1
            if seen > cap:
                return found
            path = os.path.join(root, name)
            try:
                if os.path.getmtime(path) >= since - 1 and files.is_executable(path):
                    found.append(path)
            except OSError:
                continue
    return found


def post_tool(event: dict, cfg: dict) -> dict | None:
    tool = event.get("tool_name") or ""
    inp = event.get("tool_input") or {}
    notes: list[str] = []
    data = ledger.load()
    key = str(event.get("tool_use_id") or event.get("session_id") or "none")
    if key not in data["pending"]:  # no call id on this event: fall back to the session's oldest download
        sid = str(event.get("session_id") or "none")
        key = next((k for k, v in data["pending"].items() if v.get("session") == sid), key)
    pending = data["pending"].pop(key, None)
    data["pending"] = {k: v for k, v in data["pending"].items() if time.time() - v["ts"] < 3600}
    if pending:
        ledger.save(data)
        paths = [p for p in pending["outputs"] if os.path.isfile(p)]
        paths += [p for p in _new_files(pending["cwd"], pending["ts"]) if p not in paths]
        source = ", ".join(pending["urls"][:3])
        for path in paths[:5]:
            ledger.record_file(path, source=source, status="unverified")
            verdict, report = files.verify(path, cfg)
            ledger.audit("download", path=path, level=verdict.level, sha256=report.get("sha256"), source=source)
            notes.append(f"CLAUDE CODE GUARD checked the downloaded file {path} (SHA-256 {report.get('sha256')}): {verdict.level.upper()}.\n{verdict.reason()}")
        for path in paths[5:]:
            ledger.record_file(path, source=source, status="unverified")
        if len(paths) > 5:
            notes.append(f"CLAUDE CODE GUARD registered {len(paths) - 5} more downloaded files as unverified; each is checked when it is about to run.")

    # Outside content: what a web tool or a connector returned, and what a download printed.
    # A shell command that merely mentions an address is not outside content.
    external = tool in ("WebFetch", "WebSearch") or tool.startswith("mcp__") or (
        tool in ("Bash", "PowerShell") and pending is not None)
    if external:
        text = json.dumps(event.get("tool_response"), ensure_ascii=False, default=str)[:600_000]
        hits = injection.scan(text)
        data = ledger.load()
        session = _session(data, event)
        for host in _hosts(text)[:200]:
            if host not in session["external_hosts"] and len(session["external_hosts"]) < 1000:
                session["external_hosts"].append(host)
        if hits:
            source = tool + (f" ({str(inp.get('url'))[:80]})" if inp.get("url") else "")
            session["taint"] = {"ts": time.time(), "source": source, "kinds": ", ".join(h["kind"] for h in hits)}
            ledger.audit("injection", tool=tool, source=source, hits=hits)
            notes.append(injection.warning(source, hits))
        ledger.save(data)
    if not notes:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "\n\n".join(notes)}}


def handle(event: dict) -> dict | None:
    cfg = config.load()
    name = event.get("hook_event_name")
    if name == "PreToolUse":
        verdict, info = pre_tool(event, cfg)
        answer = _decide(verdict, event, cfg)
        if answer is None and (info.get("download") or info.get("creates")):
            data = ledger.load()
            if info.get("download"):
                info["download"]["session"] = str(event.get("session_id") or "none")
                data["pending"][str(event.get("tool_use_id") or event.get("session_id") or "none")] = info["download"]
            created = _session(data, event)["created"]
            for path in info.get("creates") or []:
                if len(created) < 500:
                    created.setdefault(ledger.norm(path), time.time())
            ledger.save(data)
        return answer
    if name == "PostToolUse":
        return post_tool(event, cfg)
    if name == "UserPromptSubmit":
        data = ledger.load()
        session = _session(data, event)
        for host in _hosts(str(event.get("prompt") or "")):
            if host not in session["user_hosts"]:
                session["user_hosts"].append(host)
        ledger.save(data)
        return None
    if name == "SessionStart":
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": CONTEXT}}
    return None


def main() -> int:
    raw = sys.stdin.buffer.read().decode("utf-8", "replace")
    try:
        answer = handle(json.loads(raw))
    except Exception as exc:  # fail closed: a broken guard must not wave things through
        ledger.audit("error", error=repr(exc))
        answer = _answer("deny", f"Claude Code Guard failed while checking this action ({exc!r}), so it is refused. Tell the user; `claude-code-guard status` shows the state of the guard.") if '"PreToolUse"' in raw else None
    if answer is not None:
        sys.stdout.write(json.dumps(answer))
    return 0
