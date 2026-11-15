"""Hook launcher. Started as `python -I hooks/run.py`, so nothing in the project
being worked on (a planted json.py, an claude_code_guard/ folder) can be imported in its place."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from claude_code_guard.hook import main
except Exception as exc:  # fail closed
    raw = sys.stdin.read()
    if '"PreToolUse"' in raw:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": f"Claude Code Guard could not start ({exc!r}), so the action is refused. Tell the user.",
        }}))
    sys.exit(0)

sys.exit(main())
