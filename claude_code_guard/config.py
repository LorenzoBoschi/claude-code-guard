"""Defaults, the user's overrides, and the places Claude Code Guard keeps its state."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULTS: dict = {
    # "ask": a doubtful action stops and the user is prompted.
    # "deny": a doubtful action is blocked outright.
    "doubt_mode": "ask",
    # Permission modes in which a doubt can be put to the user with Claude Code's own
    # prompt. In every other mode a doubt is refused with a one-time approval code.
    "prompting_modes": ["default", "plan", "acceptEdits"],
    # How a doubt reaches the user in every other mode. "dialog": a window with Yes and
    # No, one click. "code": the action is refused and a one-time code is printed, to be
    # typed in the user's own terminal. Slower, but nothing on the screen can answer it.
    "confirm_with": "dialog",
    "dialog_timeout": 120,
    # After outside content tried to give orders, risky actions need the user's word.
    # The mark runs out by itself: the longer ago it was, the less it explains.
    "injection": {"mark_minutes": 30},
    # Sites whose identity is known. This says who they are, not that every file on
    # them is safe: a download from a trusted site is still verified before it runs.
    "trusted_domains": [
        "github.com", "githubusercontent.com", "githubassets.com", "gitlab.com", "bitbucket.org",
        "microsoft.com", "windows.com", "live.com", "office.com", "microsoftonline.com",
        "azure.com", "visualstudio.com", "windowsupdate.com", "aka.ms",
        "python.org", "pypi.org", "pythonhosted.org", "npmjs.com", "npmjs.org", "nodejs.org",
        "google.com", "googleapis.com", "gstatic.com", "mozilla.org", "anthropic.com",
        "claude.ai", "claude.com", "stackoverflow.com", "stackexchange.com", "wikipedia.org",
        "rust-lang.org", "crates.io", "docs.rs", "golang.org", "go.dev", "debian.org",
        "ubuntu.com", "apple.com", "amazon.com", "amazonaws.com", "cloudflare.com",
        "docker.com", "docker.io", "virustotal.com", "huggingface.co", "readthedocs.io",
        "youtube.com", "youtu.be", "bing.com", "duckduckgo.com", "git-scm.com",
        "jsdelivr.net", "unpkg.com",
        # The same owners under other endings. Without these, the impostor check would
        # question them for carrying a known name on an unexpected ending.
        "github.io", "google.it", "google.co.uk", "google.de", "google.fr", "google.es",
        "amazon.it", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "apple.it",
        "microsoft.it", "adobe.io", "whatsapp.net", "fbcdn.net", "googleusercontent.com",
        "windows.net", "office.net", "azureedge.net", "media-amazon.com",
    ],
    # Hosts whose owner is known but where anyone can put a page or a bucket. Fine to
    # read from; as a place to SEND credentials they count as unknown.
    "shared_hosting": [
        r"(^|\.)s3[.-][\w.-]*amazonaws\.com$", r"(^|\.)s3\.amazonaws\.com$", r"\.execute-api\.[\w-]+\.amazonaws\.com$",
        r"\.lambda-url\.[\w-]+\.on\.aws$", r"\.(blob|web|file)\.core\.windows\.net$", r"(^|\.)azureedge\.net$",
        r"(^|\.)github\.io$", r"(^|\.)githubusercontent\.com$", r"(^|\.)storage\.googleapis\.com$",
        r"(^|\.)googleusercontent\.com$", r"(^|\.)script\.google\.com$", r"(^|\.)jsdelivr\.net$", r"(^|\.)unpkg\.com$",
        r"(^|\.)huggingface\.co$", r"(^|\.)readthedocs\.io$",
    ],
    # Names that impostors imitate. Compared with every untrusted address.
    "brands": [
        "paypal.com", "facebook.com", "instagram.com", "netflix.com", "binance.com",
        "coinbase.com", "steampowered.com", "steamcommunity.com", "discord.com",
        "telegram.org", "whatsapp.com", "dropbox.com", "adobe.com", "poste.it",
        "intesasanpaolo.com", "unicredit.it", "openai.com", "linkedin.com",
    ],
    "shorteners": [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly",
        "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "t.ly",
    ],
    "risky_tlds": [
        "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "country",
        "kim", "work", "loan", "men", "quest", "rest", "cam", "icu", "cfd", "sbs",
    ],
    "web_ports": [80, 443, 8080, 8443],
    # Publishers whose valid signature is enough on its own.
    "trusted_publishers": [
        "Microsoft Corporation", "Microsoft Windows", "Microsoft Windows Publisher",
        "Google LLC", "Mozilla Corporation", "Python Software Foundation", "GitHub, Inc.",
        "OpenJS Foundation", "Node.js Foundation", "Anthropic, PBC", "Docker Inc",
        "Oracle America, Inc.", "Apple Inc.", "Adobe Inc.", "Git for Windows",
        "JetBrains s.r.o.", "NVIDIA Corporation", "Intel Corporation",
    ],
    "delete": {"max_files": 50, "max_bytes": 100 * 1024 * 1024},
    # VirusTotal: engines calling a file malicious before it is blocked / questioned.
    "vt": {"block_at": 3, "ask_at": 1},
    "reputation": {"online": True, "timeout": 4, "new_domain_days": 30, "cache_hours": 24},
    # Remote ports a supervised program may reach on the internet without being stopped.
    "netwatch": {"allowed_ports": [53, 80, 443, 853, 123], "interval": 0.25},
    "defender": {"enabled": True, "timeout": 90},
}


def state_dir() -> Path:
    """Where the ledger, the audit log and the incident reports live."""
    base = os.environ.get("CLAUDE_CODE_GUARD_HOME")
    path = Path(base) if base else Path.home() / ".claude-code-guard"
    path.mkdir(parents=True, exist_ok=True)
    return path


def install_dir() -> Path:
    """Where the installed copy lives, the one the hooks run.

    It sits inside the state folder so that one rule protects both, and so that the
    folder the project is developed in stays an ordinary folder the agent may work on.
    """
    return state_dir() / "app"


def temp_dirs() -> list[Path]:
    found = {Path(tempfile.gettempdir())}
    for name in ("TEMP", "TMP", "TMPDIR"):
        if os.environ.get(name):
            found.add(Path(os.environ[name]))
    return list(found)


def _merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load() -> dict:
    """Defaults plus ~/.claude-code-guard/config.json. Lists named extra_<key> are appended."""
    cfg = json.loads(json.dumps(DEFAULTS))
    path = state_dir() / "config.json"
    if path.is_file():
        try:
            user = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            user = {}
        extras = {k[6:]: v for k, v in user.items() if k.startswith("extra_") and isinstance(v, list)}
        cfg = _merge(cfg, {k: v for k, v in user.items() if not k.startswith("extra_")})
        for key, values in extras.items():
            if isinstance(cfg.get(key), list):
                cfg[key] = cfg[key] + [v for v in values if v not in cfg[key]]
    return cfg


def vt_key() -> str | None:
    for name in ("VT_API_KEY", "VIRUSTOTAL_API_KEY"):
        if os.environ.get(name):
            return os.environ[name].strip()
    path = state_dir() / "vt.key"
    if path.is_file():
        try:
            return path.read_text(encoding="utf-8").strip() or None
        except OSError:
            return None
    return None
