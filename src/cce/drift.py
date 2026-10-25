"""Control state over a period.

A single run says what a control looked like at one moment. Operating effectiveness is
a statement about a period, so this module reads every run in the period and reports:

* the status of each control at each observation (the timeline)
* every change between consecutive observations, including which individual
  exceptions appeared or were resolved (the changes)
* a conclusion per control for the period as a whole (the assessment)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import pandas as pd

from .evidence import RunRecord


def filter_period(
    runs: list[RunRecord], since: datetime | None = None, until: datetime | None = None
) -> list[RunRecord]:
    return [
        r
        for r in runs
        if (since is None or r.collected_at >= since) and (until is None or r.collected_at <= until)
    ]


def _exception_keys(record: dict) -> dict[tuple[str, str], str]:
    return {
        (e["resource"], e.get("region", "global")): e["detail"]
        for e in record["result"]["exceptions"]
    }


def timeline(runs: list[RunRecord]) -> pd.DataFrame:
    rows = {}
    for run in runs:
        for cid, rec in run.results.items():
            rows.setdefault(cid, {})[run.run_id] = rec["result"]["status"]
    frame = pd.DataFrame.from_dict(rows, orient="index")
    if frame.empty:
        return frame
    frame = frame.reindex(columns=[r.run_id for r in runs])
    frame.index.name = "control_id"
    return frame.sort_index().fillna("not tested")


@dataclass
class Change:
    control_id: str
    title: str
    from_run: str
    to_run: str
    from_status: str
    to_status: str
    appeared: list[str]
    resolved: list[str]

    def describe(self) -> str:
        parts = []
        if self.from_status != self.to_status:
            parts.append(f"{self.from_status} to {self.to_status}")
        if self.appeared:
            parts.append(f"new: {'; '.join(self.appeared)}")
        if self.resolved:
            parts.append(f"resolved: {'; '.join(self.resolved)}")
        return ", ".join(parts)


def changes(runs: list[RunRecord]) -> list[Change]:
    found = []
    for before, after in zip(runs, runs[1:], strict=False):
        for cid in sorted(set(before.results) & set(after.results)):
            a, b = before.results[cid], after.results[cid]
            ka, kb = _exception_keys(a), _exception_keys(b)
            appeared = [f"{res} [{reg}]: {kb[(res, reg)]}" for res, reg in sorted(kb.keys() - ka)]
            resolved = [f"{res} [{reg}]" for res, reg in sorted(ka.keys() - kb)]
            sa, sb = a["result"]["status"], b["result"]["status"]
            if sa != sb or appeared or resolved:
                found.append(
                    Change(
                        cid,
                        b["control"]["title"],
                        before.run_id,
                        after.run_id,
                        sa,
                        sb,
                        appeared,
                        resolved,
                    )
                )
    return found


def conclusion(statuses: list[str]) -> str:
    n = len(statuses)
    fails = statuses.count("FAIL")
    errors = statuses.count("ERROR")
    if n == 0:
        return "Not observed in the period"
    if statuses.count("N/A") == n:
        return "Not applicable in the period"
    if fails == 0 and errors == 0:
        return "Operated effectively throughout the period"
    if fails == 0:
        return f"Could not be fully tested ({errors} of {n} observations errored)"
    if fails == n:
        return "Not effective at any observation in the period"
    return f"Not effective throughout the period (exceptions at {fails} of {n} observations)"


def assessment(runs: list[RunRecord]) -> pd.DataFrame:
    by_control: dict[str, dict] = {}
    for run in runs:
        for cid, rec in run.results.items():
            entry = by_control.setdefault(
                cid,
                {
                    "control_id": cid,
                    "title": rec["control"]["title"],
                    "risk": rec["control"]["risk"],
                    "statuses": [],
                    "first": run.collected_at,
                    "last": run.collected_at,
                },
            )
            entry["statuses"].append(rec["result"]["status"])
            entry["last"] = run.collected_at
    rows = []
    for cid in sorted(by_control):
        e = by_control[cid]
        s = e["statuses"]
        tested = [x for x in s if x in ("PASS", "FAIL")]
        rows.append(
            {
                "Control": cid,
                "Title": e["title"],
                "Risk": e["risk"],
                "Observations": len(s),
                "Pass": s.count("PASS"),
                "Fail": s.count("FAIL"),
                "Error": s.count("ERROR"),
                "N/A": s.count("N/A"),
                "Pass rate": (s.count("PASS") / len(tested)) if tested else None,
                "First observed": e["first"],
                "Last observed": e["last"],
                "Conclusion for period": conclusion(s),
            }
        )
    return pd.DataFrame(rows)
