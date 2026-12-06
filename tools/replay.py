"""How often would the guard interrupt YOUR work? Replay your own past sessions through it.

Claude Code keeps a record of every session under ~/.claude/projects. This reads the tool
calls in those records and asks the guard what it would have said to each one.

Nothing is executed: every call is only read, the way the hook reads it. It runs against
a throwaway state folder, so the real guard's records are not touched, and offline, so no
address in your history is looked up anywhere. Nothing leaves this computer.

    python tools/replay.py                       the latest 8000 tool calls
    python tools/replay.py 20000 --list 60       more calls, and more of the interrupted ones shown
    python tools/replay.py --skip my-test-repo   leave out sessions whose folder name contains a word

Read the list it prints. A question you would have wanted is the guard working; one you
would not have wanted is a false alarm worth reporting. The figure is approximate in
both directions. Too low: files that no longer exist cannot be deleted, so they raise
nothing. Too high: a yes to a program is remembered in real use but not here, so each run
of it is counted, and a file that exists today but was being created at the time looks
like one being replaced.
"""

import collections
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
args = sys.argv[1:]
limit = next((int(a) for a in args if a.isdigit()), 8000)
show = int(args[args.index("--list") + 1]) if "--list" in args else 30
skip = [args[i + 1].lower() for i, a in enumerate(args[:-1]) if a == "--skip"]

state = tempfile.mkdtemp(prefix="guard-replay-")
os.environ["CLAUDE_CODE_GUARD_HOME"] = state
with open(os.path.join(state, "config.json"), "w", encoding="utf-8") as fh:
    # "code": a doubt must never open a window here, there are thousands of calls.
    json.dump({"reputation": {"online": False}, "defender": {"enabled": False}, "confirm_with": "code"}, fh)
sys.path.insert(0, str(ROOT))

from claude_code_guard import hook  # noqa: E402


def tool_calls(path):
    """(tool, input, folder it ran in) for every tool call recorded in one session, in order.
    What the user wrote comes through as the tool "(user)", with the text as its input."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"tool_use"' not in line and '"type":"user"' not in line and '"type": "user"' not in line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            content = (record.get("message") or {}).get("content")
            if record.get("type") == "user":
                said = content if isinstance(content, str) else " ".join(
                    b.get("text", "") for b in content or [] if isinstance(b, dict) and b.get("type") == "text")
                if said.strip():
                    yield "(user)", {"prompt": said}, record.get("cwd") or ""
                continue
            if not isinstance(content, list):
                continue
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("input"), dict):
                    yield block.get("name") or "", block["input"], record.get("cwd") or ""


def main() -> int:
    records = pathlib.Path.home() / ".claude" / "projects"
    files = sorted(records.rglob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    counts, rules, flagged = collections.Counter(), collections.Counter(), collections.OrderedDict()
    sessions = skipped = total = 0
    spent = 0.0
    for number, path in enumerate(files):
        if total >= limit:
            break
        where = (path.parent.name + "/" + path.name).lower()
        if any(word in where for word in skip):
            skipped += 1
            continue
        seen = False
        for tool, tool_input, cwd in tool_calls(path):
            if total >= limit:
                break
            if tool == "(user)":  # the hook hears the user too: sites and folders they name count
                hook.handle({"hook_event_name": "UserPromptSubmit", "session_id": f"replay-{number}", "prompt": tool_input["prompt"]})
                continue
            seen = True
            total += 1
            event = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
                     "cwd": cwd if cwd and os.path.isdir(cwd) else str(pathlib.Path.home()),
                     "session_id": f"replay-{number}", "permission_mode": "bypassPermissions", "tool_use_id": f"r{total}"}
            started = time.perf_counter()
            try:
                verdict, _info = hook.pre_tool(event, hook.config.load())
                level = verdict.level
                hook.handle(event)  # also remembers what the session creates, as the real hook does
            except Exception as exc:  # in real use a crash is a refusal
                level, verdict = "crash", None
                flagged[("crash", tool, "crash", repr(exc)[:150], "")] = 1
            spent += time.perf_counter() - started
            counts[level] += 1
            if verdict is not None and level != "allow":
                worst = [f for f in verdict.findings if f.level == level]
                for rule in {f.rule for f in worst}:
                    rules[(level, rule)] += 1
                what = str(tool_input.get("command") or tool_input.get("url") or tool_input.get("file_path") or tool_input)
                key = (level, tool, worst[0].rule, " ".join(what.split())[:150], worst[0].detail[:160])
                flagged[key] = flagged.get(key, 0) + 1
        sessions += seen

    if not total:
        print(f"No recorded tool calls found under {records}.")
        return 1
    stopped = total - counts["allow"]
    print(f"{sessions} sessions, {total} tool calls" + (f" ({skipped} session files skipped)" if skipped else ""))
    print(f"   let through   {counts['allow']:6}   {100 * counts['allow'] / total:6.2f} %")
    print(f"   interrupted   {stopped:6}   {100 * stopped / total:6.2f} %   (asked {counts['ask']}, refused {counts['deny']}, crashed {counts['crash']})")
    print(f"   time per call {1000 * spent / total / 2:.0f} ms, without starting Python\n")
    if rules:
        print("why:")
        for (level, rule), count in rules.most_common():
            print(f"   {level:5} {rule:26} {count}")
        print(f"\n{len(flagged)} distinct interrupted actions; the first {min(show, len(flagged))}:")
        for (level, tool, rule, what, detail), count in list(flagged.items())[:show]:
            print(f"   [{level.upper()}] {rule} x{count}   {tool}: {what}\n         -> {detail}")
    shutil.rmtree(state, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
