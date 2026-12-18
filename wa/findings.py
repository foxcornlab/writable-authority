from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    check: str
    severity: str
    invariant: str
    message: str
    pid: int | None = None
    process: str | None = None
    structure: str | None = None
    evidence: dict = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    remediation: str = ""

    def __post_init__(self):
        if self.severity not in _SEV_ORDER:
            raise ValueError(f"unknown severity: {self.severity!r}")

    def sort_key(self):
        return (-_SEV_ORDER[self.severity], self.pid if self.pid is not None else -1, self.check)

    def to_dict(self) -> dict:
        return asdict(self)
