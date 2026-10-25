"""Core data structures.

The vocabulary here is deliberately audit vocabulary rather than scanner vocabulary:
a control has an objective, a test procedure and pass criteria; a test has a
population and produces exceptions; every conclusion is backed by evidence.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "N/A"


class Risk(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass(frozen=True)
class Control:
    """A control and how it is tested. One instance per control in the register."""

    control_id: str
    title: str
    domain: str
    objective: str
    test_procedure: str
    pass_criteria: str
    cis_reference: str
    risk: Risk
    scope: str  # "global" (account wide) or "regional" (tested in every region in scope)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["risk"] = self.risk.value
        return d


@dataclass(frozen=True)
class Exception_:
    """A single item in the population that did not meet the pass criteria.

    Named with a trailing underscore to avoid shadowing Python's built-in Exception.
    """

    resource: str
    detail: str
    region: str = "global"

    def to_dict(self) -> dict[str, str]:
        return {"resource": self.resource, "region": self.region, "detail": self.detail}


@dataclass
class Outcome:
    """What a check function returns: the conclusion plus the evidence behind it."""

    status: Status
    summary: str
    population: int
    exceptions: list[Exception_] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckResult:
    """An Outcome bound to its Control, as recorded for one run."""

    control: Control
    outcome: Outcome
    error: str | None = None

    @property
    def status(self) -> Status:
        return self.outcome.status
