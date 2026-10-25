"""Evidence files.

Each run writes one folder named after the time of the test. Inside it:

    <CONTROL-ID>.json   the conclusion and the raw data it was drawn from
    manifest.json       run metadata and the SHA-256 of every evidence file
    SHA256SUMS          the same hashes in sha256sum format, plus the manifest's own

SHA256SUMS means anyone can confirm the evidence has not been edited since collection
with a standard tool (`sha256sum -c SHA256SUMS`, or `shasum -a 256 -c` on macOS) without
having to trust this program.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .context import AwsContext
from .models import CheckResult, Status

SCHEMA_VERSION = 1
TOOL_NAME = "cloud-control-evidence"
MANIFEST = "manifest.json"
SUMS = "SHA256SUMS"


def _json_default(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, (set, tuple)):
        return list(value)
    if hasattr(value, "value"):
        return value.value
    raise TypeError(f"Cannot serialise {type(value).__name__}")


def _dumps(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, default=_json_default) + "\n").encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_id_for(when: datetime) -> str:
    return when.strftime("%Y%m%dT%H%M%SZ")


def write_run(results: list[CheckResult], ctx: AwsContext, root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    run_id = run_id_for(ctx.now)
    run_dir = root / run_id
    suffix = 2
    while run_dir.exists():
        run_dir = root / f"{run_id}-{suffix}"
        suffix += 1
    run_dir.mkdir()

    collected_at = ctx.now.isoformat()
    files = []
    for r in results:
        record = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_dir.name,
            "collected_at": collected_at,
            "account_id": ctx.account_id,
            "regions": ctx.regions,
            "tool": {"name": TOOL_NAME, "version": __version__},
            "control": r.control.to_dict(),
            "result": {
                "status": r.status.value,
                "summary": r.outcome.summary,
                "population": r.outcome.population,
                "exceptions": [e.to_dict() for e in r.outcome.exceptions],
                "error": r.error,
            },
            "evidence": r.outcome.evidence,
        }
        data = _dumps(record)
        name = f"{r.control.control_id}.json"
        (run_dir / name).write_bytes(data)
        files.append(
            {
                "file": name,
                "control_id": r.control.control_id,
                "status": r.status.value,
                "sha256": sha256(data),
            }
        )

    counts = {s.value: sum(1 for r in results if r.status is s) for s in Status}
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_dir.name,
        "collected_at": collected_at,
        "account_id": ctx.account_id,
        "regions": ctx.regions,
        "endpoints": ctx.endpoints,
        "thresholds": ctx.thresholds.to_dict(),
        "tool": {"name": TOOL_NAME, "version": __version__},
        "summary": counts,
        "files": files,
    }
    manifest_bytes = _dumps(manifest)
    (run_dir / MANIFEST).write_bytes(manifest_bytes)
    lines = [f"{f['sha256']}  {f['file']}" for f in files]
    lines.append(f"{sha256(manifest_bytes)}  {MANIFEST}")
    (run_dir / SUMS).write_text("\n".join(lines) + "\n")
    return run_dir


def verify_run(run_dir: Path) -> list[str]:
    """Recompute every hash. Returns a list of problems; empty means intact."""
    problems = []
    sums = run_dir / SUMS
    if not sums.exists():
        return [f"{run_dir.name}: {SUMS} is missing"]
    listed = set()
    for line in sums.read_text().splitlines():
        if not line.strip():
            continue
        expected, _, name = line.partition("  ")
        listed.add(name)
        path = run_dir / name
        if not path.exists():
            problems.append(f"{run_dir.name}/{name}: listed but missing")
        elif sha256(path.read_bytes()) != expected:
            problems.append(f"{run_dir.name}/{name}: hash mismatch, file has been modified")
    for path in run_dir.glob("*.json"):
        if path.name not in listed:
            problems.append(f"{run_dir.name}/{path.name}: not covered by {SUMS}")
    return problems


@dataclass
class RunRecord:
    run_id: str
    collected_at: datetime
    account_id: str
    path: Path
    intact: bool
    results: dict[str, dict] = field(default_factory=dict)  # control_id -> evidence record


def load_runs(root: Path) -> list[RunRecord]:
    """Every run under root, oldest first, each checked for integrity as it is loaded."""
    runs = []
    if not root.exists():
        return runs
    for manifest_path in sorted(root.glob(f"*/{MANIFEST}")):
        run_dir = manifest_path.parent
        manifest = json.loads(manifest_path.read_text())
        results = {}
        for f in manifest["files"]:
            path = run_dir / f["file"]
            if path.exists():
                results[f["control_id"]] = json.loads(path.read_text())
        runs.append(
            RunRecord(
                run_id=manifest["run_id"],
                collected_at=datetime.fromisoformat(manifest["collected_at"]),
                account_id=manifest["account_id"],
                path=run_dir,
                intact=not verify_run(run_dir),
                results=results,
            )
        )
    runs.sort(key=lambda r: r.collected_at)
    return runs
