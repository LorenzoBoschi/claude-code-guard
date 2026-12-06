"""Outside opinions: a filtering DNS, domain age, VirusTotal by hash, Microsoft Defender.

Nothing here uploads a file. VirusTotal receives a SHA-256 and nothing else.
Every lookup has a short timeout and returns None when it could not answer:
no answer is never read as "clean".
"""

from __future__ import annotations

import glob
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import config, ledger

_UA = "claude-code-guard/0.1"


def _get_json(url: str, headers: dict, timeout: float) -> tuple[int, dict | None]:
    req = urllib.request.Request(url, headers={"User-Agent": _UA, **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (OSError, ValueError):
        return 0, None


def _cached(kind: str, key: str, cfg: dict):
    entry = ledger.load()["reputation"].get(f"{kind}:{key}")
    if entry and time.time() - entry["ts"] < cfg["reputation"]["cache_hours"] * 3600:
        return True, entry["value"]
    return False, None


def _store(kind: str, key: str, value) -> None:
    with ledger.locked():
        data = ledger.load()
        data["reputation"][f"{kind}:{key}"] = {"ts": time.time(), "value": value}
        ledger.save(data)


def dns_blocked(host: str, cfg: dict) -> bool | None:
    """True when Cloudflare's malware-filtering resolver refuses the name.

    The resolver answers 0.0.0.0 for a name it blocks. The name is all it learns,
    which any DNS lookup for the site would reveal anyway.
    """
    hit, value = _cached("dns", host, cfg)
    if hit:
        return value
    url = "https://security.cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": host, "type": "A"})
    status, body = _get_json(url, {"Accept": "application/dns-json"}, cfg["reputation"]["timeout"])
    if status != 200 or body is None:
        return None
    answers = [a.get("data") for a in body.get("Answer", []) if a.get("type") == 1]
    blocked = bool(answers) and all(a == "0.0.0.0" for a in answers)
    _store("dns", host, blocked)
    return blocked


def domain_age_days(domain: str, cfg: dict) -> int | None:
    """Days since registration, from the registry's public RDAP record."""
    hit, value = _cached("age", domain, cfg)
    if hit:
        return value
    status, body = _get_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", {}, cfg["reputation"]["timeout"])
    if status != 200 or body is None:
        return None
    for event in body.get("events", []):
        if event.get("eventAction") == "registration":
            try:
                born = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                return None
            if born.tzinfo is None:
                born = born.replace(tzinfo=timezone.utc)
            days = (datetime.now(timezone.utc) - born).days
            _store("age", domain, days)
            return days
    return None


def vt_link(sha256: str) -> str:
    return f"https://www.virustotal.com/gui/file/{sha256}"


def vt_file(sha256: str, cfg: dict) -> dict | None:
    """VirusTotal's record for a hash: {"known": bool, "malicious": n, ...}, or None without a key."""
    key = config.vt_key()
    if not key:
        return None
    status, body = _get_json(
        f"https://www.virustotal.com/api/v3/files/{sha256}", {"x-apikey": key}, cfg["reputation"]["timeout"] + 6
    )
    if status == 404:
        return {"known": False}
    if status != 200 or body is None:
        return None
    attrs = body.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "known": True,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)) + int(stats.get("undetected", 0)),
        "name": attrs.get("meaningful_name"),
    }


def _mpcmdrun() -> str | None:
    candidates = sorted(
        glob.glob(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                               "Microsoft", "Windows Defender", "Platform", "*", "MpCmdRun.exe")),
        reverse=True,
    )
    candidates.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                                   "Windows Defender", "MpCmdRun.exe"))
    return next((c for c in candidates if os.path.isfile(c)), None)


def defender_active() -> bool | None:
    """Whether Microsoft Defender is the antivirus in charge. None when it cannot be told."""
    if os.name != "nt":
        return None
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", "(Get-MpComputerStatus).AntivirusEnabled"],
            capture_output=True, text=True, errors="replace", timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    answer = done.stdout.strip().lower()
    return {"true": True, "false": False}.get(answer)


def defender_scan(path: str, cfg: dict) -> dict | None:
    """Scan one file with Microsoft Defender. {"threat": bool, "detail": str}, or None if unavailable."""
    if os.name != "nt" or not cfg["defender"]["enabled"]:
        return None
    exe = _mpcmdrun()
    if not exe:
        return None
    try:
        done = subprocess.run(
            [exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
            capture_output=True, text=True, errors="replace", timeout=cfg["defender"]["timeout"],
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (done.stdout or "") + (done.stderr or "")
    # Exit code 2 means "threat found" but also "the scan itself failed" (Defender switched
    # off, another antivirus in charge). A failed scan says nothing about the file.
    if "Failed with hr" in output or "[Failed]" in output:
        return None
    if done.returncode == 0:
        return {"threat": False, "detail": "no threat found"}
    if done.returncode == 2:
        lines = [ln.strip() for ln in output.splitlines() if ln.strip() and not ln.lower().startswith(("scan starting", "scan finished"))]
        return {"threat": True, "detail": "; ".join(lines[:3])[:300] or "threat reported"}
    return None
