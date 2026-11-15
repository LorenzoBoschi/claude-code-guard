"""The three answers Claude Code Guard can give, and how several findings become one."""

from __future__ import annotations

from dataclasses import dataclass, field

ALLOW, ASK, DENY = "allow", "ask", "deny"
_RANK = {ALLOW: 0, ASK: 1, DENY: 2}


@dataclass
class Finding:
    level: str
    rule: str
    detail: str


@dataclass
class Verdict:
    """A list of findings. The verdict is as severe as its worst finding."""

    findings: list[Finding] = field(default_factory=list)

    def add(self, level: str, rule: str, detail: str) -> "Verdict":
        self.findings.append(Finding(level, rule, detail))
        return self

    def extend(self, other: "Verdict") -> "Verdict":
        self.findings.extend(other.findings)
        return self

    @property
    def level(self) -> str:
        return max((f.level for f in self.findings), key=_RANK.__getitem__, default=ALLOW)

    def reason(self, limit: int = 10) -> str:
        ordered = sorted(self.findings, key=lambda f: -_RANK[f.level])
        return "\n".join(f"[{f.level.upper()}] {f.rule}: {f.detail}" for f in ordered[:limit])

    def as_dict(self) -> dict:
        return {
            "level": self.level,
            "findings": [{"level": f.level, "rule": f.rule, "detail": f.detail} for f in self.findings],
        }
