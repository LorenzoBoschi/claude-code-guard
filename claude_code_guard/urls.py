"""Is this address the site it claims to be? Checked before the agent goes there."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from . import reputation
from .policy import ALLOW, ASK, DENY, Verdict

_URL_RE = re.compile(r"""(?i)\b(?:https?|ftp)://[^\s'"<>`|;)\]}]+""")
_MULTI = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
    "com.br", "com.cn", "com.mx", "co.in", "co.za", "com.tr", "com.ar", "co.kr", "com.sg",
    "com.hk", "com.tw", "gov.it", "edu.it",
}
# 1, i and l fold to one letter: each is used to imitate the others.
_HOMO = str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "7": "t", "$": "s", "@": "a"})
_EXEC_EXT = (".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".jar", ".dll", ".sh", ".hta", ".lnk")


def extract_urls(text: str) -> list[str]:
    seen: list[str] = []
    for match in _URL_RE.findall(text or ""):
        url = match.rstrip(".,:")
        if url not in seen:
            seen.append(url)
    return seen


def registrable(host: str) -> str:
    """The part of a host someone had to register: sub.example.co.uk -> example.co.uk."""
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _skeleton(name: str) -> str:
    """Fold the tricks an impostor uses: digits for letters, rn for m, hyphens."""
    return name.lower().replace("rn", "m").replace("vv", "w").replace("-", "").translate(_HOMO)


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def is_lan(ip) -> bool:
    """This machine or its own network. Narrower than ipaddress's is_private, which
    also counts reserved and documentation ranges that are not anyone's local network."""
    return ip.is_loopback or ip.is_link_local or any(ip.version == n.version and ip in n for n in _LAN)


def is_shared(host: str, cfg: dict) -> bool:
    """A host on a known domain where anyone can rent space: a bucket, a pages site, a CDN path."""
    return any(re.search(pattern, host.lower()) for pattern in cfg.get("shared_hosting", ()))


def is_trusted(host: str, cfg: dict) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in cfg["trusted_domains"])


def _impostor(host: str, cfg: dict, verdict: Verdict) -> None:
    reg = registrable(host)
    name = reg.split(".")[0]
    tokens = set(re.split(r"[.\-]", host))
    known = list(cfg["trusted_domains"]) + list(cfg["brands"])
    if reg in known:
        return  # one of the real ones, whichever of a brand's several addresses it is
    if host.rsplit(".", 1)[-1] in {d.split(".")[0] for d in known if len(d.split(".")[0]) >= 5}:
        return  # an ending only that brand can register under: antigravity.google, azure.microsoft
    for official in known:
        brand = official.split(".")[0]
        if len(brand) < 5 or reg == official:
            continue
        if name != brand and _skeleton(name) == _skeleton(brand):
            verdict.add(DENY, "impostor-site", f"{host} imitates {official} with look-alike characters. The official site is {official}.")
        elif name == brand:
            verdict.add(ASK, "impostor-site", f"{host} uses the name of {official} under a different ending. The official site is {official}.")
        elif _distance(name, brand) == 1:
            verdict.add(ASK, "impostor-site", f"{host} is one character away from {official}. If {official} was meant, use that address.")
        elif brand in tokens or any(_skeleton(t) == _skeleton(brand) for t in tokens if len(t) >= 5):
            verdict.add(ASK, "impostor-site", f"{host} carries the name '{brand}' but is not {official}.")
        else:
            continue
        return


def check_url(url: str, cfg: dict, purpose: str = "browse", online: bool | None = None) -> Verdict:
    """purpose is "browse" (reading a page) or "download" (bringing a file to this PC)."""
    verdict = Verdict()
    if online is None:
        online = bool(cfg["reputation"]["online"])
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return verdict  # not an address at all (a pattern, a fragment): nothing can be fetched from it
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https", "ftp"):
        return verdict
    if not host:
        return verdict
    if parts.username is not None:
        verdict.add(DENY, "hidden-host", f"The text before '@' in {url!r} is a disguise: the real destination is {host}.")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    local = host == "localhost" or host.endswith((".localhost", ".local", ".test", ".internal")) or (
        ip is not None and is_lan(ip)
    )
    if local:
        return verdict
    if ip is not None:
        return verdict.add(ASK, "raw-ip", f"{host} is a bare IP address with no name to verify.")

    trusted = is_trusted(host, cfg)
    insecure = scheme != "https"
    if insecure and purpose == "download":
        verdict.add(ASK, "insecure-download", f"{url} is not encrypted: the file can be replaced on the way. Use https.")
    if trusted:
        return verdict

    if any(label.startswith("xn--") for label in host.split(".")) or not host.isascii():
        verdict.add(ASK, "lookalike-letters", f"{host} uses non-Latin letters that can imitate another name.")
    _impostor(host, cfg, verdict)
    reg = registrable(host)
    if reg in cfg["shorteners"] or host in cfg["shorteners"]:
        verdict.add(ASK, "shortened-link", f"{host} is a link shortener: the real destination is hidden.")
    if host.rsplit(".", 1)[-1] in cfg["risky_tlds"]:
        verdict.add(ASK, "risky-ending", f"Addresses ending in .{host.rsplit('.', 1)[-1]} are heavily used for abuse.")
    if port is not None and port not in cfg["web_ports"]:
        verdict.add(ASK, "odd-port", f"{host} is addressed on port {port}, which is not a normal web port.")

    if online:
        blocked = reputation.dns_blocked(host, cfg)
        if blocked:
            verdict.add(DENY, "known-malicious", f"{host} is on Cloudflare's malware and phishing blocklist.")
        if purpose == "download" or verdict.level != ALLOW:
            age = reputation.domain_age_days(reg, cfg)
            if age is not None and age < cfg["reputation"]["new_domain_days"]:
                verdict.add(ASK, "new-domain", f"{reg} was registered {age} days ago.")

    if purpose == "download" and verdict.level == ALLOW:
        path = parts.path.lower()
        note = "an executable" if path.endswith(_EXEC_EXT) else "a file"
        verdict.add(ALLOW, "unverified-source", f"{host} is not a known site; {note} from it must be verified before it runs.")
    return verdict
