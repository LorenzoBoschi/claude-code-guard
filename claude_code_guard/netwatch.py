"""Run a program under watch. An unexpected connection ends it at once.

The program and every process it starts are checked several times a second. The
moment one of them talks to the internet on a port outside the allowed list, or
opens a port to the whole network, the entire process tree is killed first and
examined after.

Limits, stated plainly: this polls, so a connection that opens and closes between
two looks (a quarter of a second apart by default) is missed, and UDP traffic is
only seen as an open local port. It is a tripwire, not a firewall.
"""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import sys
import time

from . import config, files, ledger, urls


def process_table() -> dict[int, tuple[int, str]]:
    """pid -> (parent pid, name)."""
    table: dict[int, tuple[int, str]] = {}
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class Entry(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        snap = k32.CreateToolhelp32Snapshot(0x2, 0)
        if snap in (None, wintypes.HANDLE(-1).value):
            return table
        entry = Entry()
        entry.dwSize = ctypes.sizeof(Entry)
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            table[entry.th32ProcessID] = (entry.th32ParentProcessID, entry.szExeFile)
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
        k32.CloseHandle(snap)
        return table
    try:
        out = subprocess.run(["ps", "-eo", "pid=,ppid=,comm="], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return table
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit():
            table[int(parts[0])] = (int(parts[1]), parts[2])
    return table


def image_path(pid: int) -> str | None:
    if os.name != "nt":
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return None
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    buf = ctypes.create_unicode_buffer(1024)
    size = wintypes.DWORD(1024)
    ok = k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))
    k32.CloseHandle(handle)
    return buf.value if ok else None


def _split(addr: str) -> tuple[str, int]:
    host, _, port = addr.rpartition(":")
    return host.strip("[]").split("%")[0], int(port) if port.isdigit() else 0


def parse_netstat(text: str) -> list[dict]:
    """Rows of `netstat -ano`, whatever language the headings are in."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] not in ("TCP", "UDP") or not parts[-1].isdigit():
            continue
        lhost, lport = _split(parts[1])
        rhost, rport = _split(parts[2]) if parts[2] != "*:*" else ("", 0)
        rows.append({"proto": parts[0], "lhost": lhost, "lport": lport, "rhost": rhost, "rport": rport, "pid": int(parts[-1])})
    return rows


def connections() -> list[dict]:
    if os.name == "nt":
        try:
            out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, errors="replace", timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return []
        return parse_netstat(out)
    rows = []
    try:
        out = subprocess.run(["ss", "-Htnp"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return rows
    for line in out.splitlines():
        parts = line.split()
        pid = next((int(p.split("pid=")[1].split(",")[0]) for p in parts if "pid=" in p), None)
        if pid is None or len(parts) < 5:
            continue
        lhost, lport = _split(parts[3])
        rhost, rport = _split(parts[4])
        rows.append({"proto": "TCP", "lhost": lhost, "lport": lport, "rhost": "" if rhost in ("*", "0.0.0.0", "::") else rhost, "rport": rport, "pid": pid})
    return rows


def violation(row: dict, allowed_ports: set[int], allow_listen: bool) -> str | None:
    """Why this connection is not acceptable, or None."""
    remote = row["rhost"]
    if remote and remote not in ("0.0.0.0", "::") and row["rport"]:
        try:
            ip = ipaddress.ip_address(remote)
        except ValueError:
            return None
        outside = not (urls.is_lan(ip) or ip.is_multicast or ip.is_unspecified)
        if outside and row["rport"] not in allowed_ports:
            return f"connected to {remote} on port {row['rport']}, outside the allowed ports"
        return None
    if row["proto"] == "TCP" and row["lhost"] in ("0.0.0.0", "::") and not allow_listen:
        return f"opened port {row['lport']} to the whole network"
    return None


_INTERPRETERS = {"python", "python3", "pythonw", "py", "node", "bash", "sh", "zsh", "powershell", "pwsh",
                 "cmd", "java", "javaw", "perl", "ruby", "wscript", "cscript", "dotnet", "deno", "bun"}


def launched_file(argv: list[str]) -> str | None:
    """The file to blame: the script when an interpreter was started, else the program itself.

    Blaming the interpreter would quarantine python.exe for what one script did.
    """
    stem = os.path.splitext(os.path.basename(argv[0]))[0].lower()
    if stem in _INTERPRETERS:
        return next((os.path.abspath(a) for a in argv[1:] if not a.startswith("-") and os.path.isfile(a)), None)
    return os.path.abspath(argv[0]) if os.path.isfile(argv[0]) else None


def kill_tree(root: int, tree: set[int]) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(root), "/T", "/F"], capture_output=True)
        for pid in tree - {root}:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)
    else:
        import signal
        for pid in tree:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def supervise(argv: list[str], cfg: dict, allow_listen: bool = False, extra_ports: tuple[int, ...] = ()) -> int:
    """Start argv and watch it. Returns its exit code, or 97 when it was stopped."""
    allowed = set(cfg["netwatch"]["allowed_ports"]) | set(extra_ports)
    interval = float(cfg["netwatch"]["interval"])
    try:
        proc = subprocess.Popen(argv)
    except OSError as exc:
        print(f"claude-code-guard: cannot start {argv[0]}: {exc}", file=sys.stderr)
        return 127
    tree = {proc.pid}
    while proc.poll() is None:
        table = process_table()
        grew = True
        while grew:
            grew = False
            for pid, (parent, _name) in table.items():
                if parent in tree and pid not in tree:
                    tree.add(pid)
                    grew = True
        for row in connections():
            if row["pid"] not in tree:
                continue
            why = violation(row, allowed, allow_listen)
            if not why:
                continue
            image = image_path(row["pid"])
            kill_tree(proc.pid, tree)  # stop first, examine after
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            return _incident(argv, row, why, image, table, cfg)
        time.sleep(interval)
    return proc.returncode


def _incident(argv: list[str], row: dict, why: str, image: str | None, table: dict, cfg: dict) -> int:
    name = table.get(row["pid"], (0, "?"))[1]
    report: dict = {
        "when": time.strftime("%Y-%m-%dT%H:%M:%S"), "command": argv, "process": name,
        "pid": row["pid"], "image": image, "reason": why, "connection": row,
    }
    if row["rhost"] and row["rhost"] not in ("0.0.0.0", "::"):  # a remote address, not an opened port
        report["virustotal_ip_page"] = f"https://www.virustotal.com/gui/ip-address/{row['rhost']}"
    culprit = launched_file(argv)
    for label, path in (("launched_file", culprit), ("process_image", image)):
        if path and os.path.isfile(path):
            verdict, evidence = files.verify(path, cfg)
            report[label] = {"verdict": verdict.as_dict(), "evidence": evidence}
    if culprit:
        ledger.record_file(culprit, status="quarantined", why=f"On {report['when']} it {why}.")
    folder = config.state_dir() / "incidents"
    folder.mkdir(exist_ok=True)
    out = folder / (time.strftime("%Y%m%d-%H%M%S") + ".json")
    out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    ledger.audit("incident", reason=why, command=argv, report=str(out))
    print(f"\nCLAUDE CODE GUARD stopped the program: {name} (pid {row['pid']}) {why}.", file=sys.stderr)
    print("Every process it had started was terminated.", file=sys.stderr)
    if culprit:
        print(f"{culprit} is quarantined: Claude Code Guard will refuse to run it again.", file=sys.stderr)
    print(f"Analysis written to {out}", file=sys.stderr)
    return 97
