from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    OK = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()


# Worst finding on a host decides its grade. Kept deliberately coarse: the
# point is to sort a long list so a human looks at the F's first.
_GRADE = {Severity.OK: "A", Severity.LOW: "B", Severity.MEDIUM: "C", Severity.HIGH: "F"}


@dataclass(frozen=True)
class Finding:
    check: str
    severity: Severity
    detail: str


@dataclass
class Observation:
    """Raw facts gathered from a host. No judgement here on purpose; the
    scoring lives in checks.py so it can be tested without a network."""

    host: str
    port: int = 443
    reachable: bool = False
    error: str | None = None

    cert_trusted: bool = False
    cert_error: str | None = None
    not_after: float | None = None          # epoch seconds, trusted certs only
    issuer: str | None = None
    negotiated: str | None = None           # e.g. "TLSv1.3"

    legacy_protocols: list[str] = field(default_factory=list)

    redirects_to_https: bool | None = None  # None = no plain-HTTP service
    headers: dict[str, str] | None = None


@dataclass
class HostReport:
    observation: Observation
    findings: list[Finding] = field(default_factory=list)

    @property
    def host(self) -> str:
        return self.observation.host

    @property
    def worst(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.OK)

    @property
    def grade(self) -> str:
        if not self.observation.reachable:
            return "-"
        return _GRADE[self.worst]
