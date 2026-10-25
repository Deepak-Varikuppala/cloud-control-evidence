"""Control tests, grouped by domain. Importing a module registers its controls."""

from __future__ import annotations

from ..models import Exception_, Outcome, Status


def conclude(
    exceptions: list[Exception_],
    population: int,
    evidence: dict,
    *,
    noun: str,
    passed: str | None = None,
) -> Outcome:
    """Turn a list of exceptions into a conclusion with a consistent, readable summary.

    An empty population is Not Applicable rather than a pass: there was nothing to test,
    which is a different statement from 'tested and found effective'.
    """
    if population == 0:
        return Outcome(
            Status.NOT_APPLICABLE, f"No {noun} in scope, so nothing to test.", 0, [], evidence
        )
    if exceptions:
        summary = (
            f"{exceptions[0].detail}."
            if population == 1 and len(exceptions) == 1
            else f"{len(exceptions)} of {population} {noun} did not meet the criteria."
        )
        return Outcome(
            Status.FAIL,
            summary,
            population,
            exceptions,
            evidence,
        )
    return Outcome(
        Status.PASS,
        passed or f"All {population} {noun} met the criteria.",
        population,
        [],
        evidence,
    )
