"""What Claude Code Guard remembers: downloaded files, verdicts, and an append-only audit log."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from . import config


def norm(path: str | os.PathLike) -> str:
    """One spelling per file: absolute, links resolved, case folded on Windows."""
    return os.path.normcase(os.path.realpath(str(path)))


def within(child: str | os.PathLike, parent: str | os.PathLike) -> bool:
    c, p = norm(child), norm(parent)
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def _path() -> Path:
    return config.state_dir() / "ledger.json"


def load() -> dict:
    data = {}
    for attempt in range(5):
        try:
            data = json.loads(_path().read_text(encoding="utf-8"))
            break
        except FileNotFoundError:
            break
        except (OSError, ValueError):  # caught mid-swap by another hook: look again
            time.sleep(0.02 * (attempt + 1))
    for key in ("files", "pending", "verdicts", "reputation", "sessions", "approvals"):
        data.setdefault(key, {})
    return data


def save(data: dict) -> None:
    # Claude Code runs tool calls in parallel, so several hooks may write at once. Each
    # writes its own temporary file; on Windows the swap can be refused for an instant
    # while another process holds the ledger, so it is retried rather than failing closed.
    target = _path()
    tmp = target.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    for attempt in range(20):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            time.sleep(0.02 * (attempt + 1))
    os.replace(tmp, target)


def audit(event: str, **fields) -> None:
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **fields}
    try:
        with open(config.state_dir() / "audit.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except OSError:
        pass


def file_entry(path: str | os.PathLike) -> dict | None:
    return load()["files"].get(norm(path))


def record_file(path: str | os.PathLike, **fields) -> None:
    data = load()
    entry = data["files"].setdefault(norm(path), {"first_seen": time.time()})
    entry.update(fields)
    save(data)
