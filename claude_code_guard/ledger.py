"""What Claude Code Guard remembers: downloaded files, verdicts, and an append-only audit log."""

from __future__ import annotations

import contextlib
import json
import os
import threading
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
    tmp = target.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    for attempt in range(20):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            time.sleep(0.02 * (attempt + 1))
    os.replace(tmp, target)


_mine = threading.local()  # how deep this thread already is inside locked()


@contextlib.contextmanager
def locked():
    """One hook at a time may read the ledger, change it and write it back.

    Claude Code runs tool calls in parallel. Without this, two hooks that both read, both
    change and both write lose one of the two changes, and the one lost can be the mark
    that outside content tried to give orders. Hold it for the few lines of a change,
    never while a window is open or a lookup is running.
    """
    if getattr(_mine, "depth", 0):  # already ours, further up the same call
        yield
        return
    lock = config.state_dir() / "ledger.lock"
    handle = None
    give_up = time.monotonic() + 5
    while handle is None:
        try:
            handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except (FileExistsError, PermissionError):
            # PermissionError too: on Windows a lock file another hook is deleting stays
            # "pending delete" for an instant, and creating it then is refused with that
            # error. It means "busy", not "no lock possible": wait like for any busy lock.
            try:
                if time.time() - lock.stat().st_mtime > 10:  # left behind by a hook that died
                    lock.unlink()
                    continue
            except OSError:
                pass
            if time.monotonic() > give_up:
                break  # better a rare lost write than a guard that refuses everything
            time.sleep(0.01)
        except OSError:
            break  # the state folder itself cannot be written: nothing to lock
    _mine.depth = 1
    try:
        yield
    finally:
        _mine.depth = 0
        if handle is not None:
            os.close(handle)
            with contextlib.suppress(OSError):
                lock.unlink()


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
    with locked():
        data = load()
        entry = data["files"].setdefault(norm(path), {"first_seen": time.time()})
        entry.update(fields)
        save(data)
