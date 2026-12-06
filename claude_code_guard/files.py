"""Is this file what it claims to be? Hash, signature, origin, Defender, VirusTotal."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

from . import ledger, reputation
from .policy import ALLOW, ASK, DENY, Verdict

EXEC_BINARY = {".exe", ".msi", ".dll", ".scr", ".com", ".cpl", ".sys", ".msix", ".appx", ".jar",
               ".appimage", ".deb", ".rpm", ".dmg", ".pkg"}
EXEC_SCRIPT = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
               ".sh", ".py", ".pl", ".rb", ".lnk", ".reg"}
_PASSIVE = {".pdf", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".doc", ".docx", ".xls", ".xlsx",
            ".mp3", ".mp4", ".csv", ".md", ".json", ".html", ".svg"}
_SIGNABLE = {".exe", ".dll", ".msi", ".sys", ".ps1", ".psm1", ".cpl", ".scr", ".msix", ".appx"}


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sniff(path: str) -> str:
    """What the first bytes say the file is, whatever its name says."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return "unreadable"
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:4] == b"%PDF":
        return "pdf"
    if head[:2] == b"#!":
        return "script"
    return "other"


def motw(path: str) -> dict | None:
    """The Mark of the Web: Windows' note that a file came from the internet."""
    if os.name != "nt":
        return None
    try:
        with open(path + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(4096)
    except OSError:
        return None
    info = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    return {"zone": info.get("ZoneId"), "url": info.get("HostUrl"), "referrer": info.get("ReferrerUrl")}


def signature(path: str) -> dict | None:
    """Authenticode status and signer, through PowerShell. None where it does not apply."""
    if os.name != "nt":
        return None
    script = (
        "$s = Get-AuthenticodeSignature -LiteralPath $env:CLAUDE_CODE_GUARD_TARGET; "
        "[pscustomobject]@{Status=$s.Status.ToString(); Subject=[string]$s.SignerCertificate.Subject} "
        "| ConvertTo-Json -Compress"
    )
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=40,
            env={**os.environ, "CLAUDE_CODE_GUARD_TARGET": path},
        )
        data = json.loads(done.stdout.strip())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    subject = data.get("Subject") or ""
    publisher = None
    if "CN=" in subject:
        rest = subject.split("CN=", 1)[1]
        publisher = rest[1:].split('"', 1)[0] if rest.startswith('"') else rest.split(",", 1)[0]
    return {"status": data.get("Status"), "subject": subject, "publisher": publisher}


def is_executable(path: str) -> bool:
    ext = Path(path).suffix.lower()
    return ext in EXEC_BINARY or ext in EXEC_SCRIPT or sniff(path) in ("pe", "elf", "macho", "script")


def verify(path: str, cfg: dict, expected: str | None = None, online: bool | None = None) -> tuple[Verdict, dict]:
    """Every check Claude Code Guard can make on one file. Returns the verdict and the evidence."""
    verdict = Verdict()
    if online is None:
        online = bool(cfg["reputation"]["online"])
    if not os.path.isfile(path):
        return verdict.add(DENY, "missing-file", f"{path} does not exist."), {}
    digest = sha256(path)
    stat = os.stat(path)
    report: dict = {"path": path, "sha256": digest, "size": stat.st_size, "virustotal_page": reputation.vt_link(digest)}

    if expected:
        if expected.lower().strip() != digest:
            verdict.add(DENY, "hash-mismatch", f"SHA-256 is {digest}, the publisher states {expected.lower()}. The file is not the one published.")
        else:
            verdict.add(ALLOW, "hash-match", "SHA-256 matches the value stated by the publisher.")

    # The name is part of the key: "is this a program dressed as a document" depends on
    # what the file is called, so the same bytes under another name are judged afresh.
    cache_key = f"{digest}:{Path(path).name.lower()}"
    data = ledger.load()
    cached = data["verdicts"].get(cache_key)
    if cached and time.time() - cached["ts"] < 6 * 3600 and not expected:
        for f in cached["findings"]:
            verdict.add(f["level"], f["rule"], f["detail"])
        report.update(cached.get("report", {}), cached=True)
        return verdict, report

    name = Path(path).name.lower()
    ext = Path(path).suffix.lower()
    kind = sniff(path)
    report["kind"] = kind
    if kind in ("pe", "elf", "macho") and ext in _PASSIVE:
        verdict.add(DENY, "disguised-executable", f"{name} is named like a document but is a program ({kind}).")
    inner = Path(Path(path).stem).suffix.lower()
    if inner in _PASSIVE and (ext in EXEC_BINARY or ext in EXEC_SCRIPT):
        verdict.add(ASK, "double-extension", f"{name} hides an executable ending behind a document one.")

    origin = motw(path)
    if origin:
        report["origin"] = origin
    entry = data["files"].get(ledger.norm(path)) or {}
    if entry.get("source"):
        report["downloaded_from"] = entry["source"]

    positive = False
    scan = reputation.defender_scan(path, cfg)
    report["defender"] = scan
    if scan and scan["threat"]:
        verdict.add(DENY, "defender", f"Microsoft Defender reports: {scan['detail']}")
    elif scan:
        verdict.add(ALLOW, "defender", "Microsoft Defender found no threat.")
    elif os.name == "nt" and cfg["defender"]["enabled"]:
        verdict.add(ALLOW, "defender", "Microsoft Defender could not scan this file (switched off, or another antivirus is in charge). This check did not run.")

    vt = reputation.vt_file(digest, cfg) if online else None
    report["virustotal"] = vt
    if vt and vt.get("known"):
        bad = vt["malicious"] + vt["suspicious"]
        if vt["malicious"] >= cfg["vt"]["block_at"]:
            verdict.add(DENY, "virustotal", f"{vt['malicious']} engines on VirusTotal call this file malicious.")
        elif bad >= cfg["vt"]["ask_at"]:
            verdict.add(ASK, "virustotal", f"{bad} engines on VirusTotal flag this file. {report['virustotal_page']}")
        else:
            positive = True
            verdict.add(ALLOW, "virustotal", f"Known to VirusTotal, no engine flags it ({vt['harmless']} clean).")

    sig = None
    if ext in _SIGNABLE or kind == "pe":
        sig = signature(path)
        report["signature"] = sig
        status = (sig or {}).get("status")
        if status == "Valid":
            publisher = sig.get("publisher") or "unknown publisher"
            positive = True
            trusted = publisher in cfg["trusted_publishers"]
            verdict.add(ALLOW, "signature", f"Valid digital signature by {publisher}" + ("" if trusted else " (not on the trusted publisher list)") + ".")
        elif status == "HashMismatch":
            verdict.add(DENY, "signature", "The digital signature does not match the file: it was altered after signing.")
        elif status == "NotSigned":
            verdict.add(ALLOW, "signature", "No digital signature.")
        elif status:
            verdict.add(ASK, "signature", f"The digital signature is not valid ({status}).")

    if verdict.level == ALLOW and not positive and (ext in EXEC_BINARY or ext in EXEC_SCRIPT or kind in ("pe", "elf", "macho", "script")):
        if vt is None:
            how = f"Look the hash up by hand: {report['virustotal_page']}"
        else:
            how = "VirusTotal has never seen this file."
        what = "script: read it in full first" if ext in EXEC_SCRIPT or kind == "script" else "program"
        verdict.add(ASK, "unproven-file", f"Nothing vouches for this {what}: no valid signature and no VirusTotal record. {how}")

    with ledger.locked():
        _remember(cache_key, ledger.norm(path), digest, verdict, report)
    return verdict, report


def _remember(cache_key: str, key: str, digest: str, verdict: Verdict, report: dict) -> None:
    data = ledger.load()
    data["verdicts"] = {k: v for k, v in data["verdicts"].items() if time.time() - v["ts"] < 86400}
    data["verdicts"][cache_key] = {
        "ts": time.time(),
        "findings": verdict.as_dict()["findings"],
        "report": {k: report.get(k) for k in ("kind", "signature", "defender", "virustotal")},
    }
    if key in data["files"] and data["files"][key].get("status") not in ("quarantined", "approved"):
        data["files"][key].update(status={ALLOW: "verified", ASK: "doubtful", DENY: "blocked"}[verdict.level], sha256=digest)
    ledger.save(data)
