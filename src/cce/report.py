"""The Excel workpaper.

Audit teams review and file work in Excel, so the output is a workpaper rather than a
dashboard. Sheets, in the order a reviewer reads them:

    Cover              scope, period, how to re-perform and verify
    Period assessment  one conclusion per control for the whole period
    Exceptions         every exception at the latest observation
    Changes            what changed between observations (drift)
    Timeline           status of every control at every observation
    Latest results     the latest observation in full
    Control matrix     objective, procedure and criteria for every control
    Evidence index     every evidence file, its hash, and whether it is intact
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from . import __version__
from .drift import assessment, changes, timeline
from .evidence import RunRecord
from .models import Control
from .registry import sort_key

HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(bold=True, color="FFFFFF")
TITLE_FONT = Font(bold=True, size=16, color="1F3864")
LABEL_FONT = Font(bold=True)
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
STATUS_FILLS = {
    "PASS": PatternFill("solid", fgColor="C6EFCE"),
    "FAIL": PatternFill("solid", fgColor="FFC7CE"),
    "ERROR": PatternFill("solid", fgColor="FFEB9C"),
    "N/A": PatternFill("solid", fgColor="E7E6E6"),
    "not tested": PatternFill("solid", fgColor="E7E6E6"),
}
RISK_FILLS = {
    "High": PatternFill("solid", fgColor="FFC7CE"),
    "Medium": PatternFill("solid", fgColor="FFEB9C"),
    "Low": PatternFill("solid", fgColor="DDEBF7"),
}


def _naive(dt: datetime) -> datetime:
    """Excel has no time zones. Everything is stored as UTC and labelled as such."""
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def _print_setup(ws: Worksheet, header_row: int | None = 1) -> None:
    """Workpapers get printed and filed as PDF: landscape, one page wide, header repeated."""
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.page_margins.left = ws.page_margins.right = 0.4
    if header_row:
        ws.print_title_rows = f"{header_row}:{header_row}"
    ws.oddFooter.center.text = "&A  |  Page &P of &N"


def _table(
    ws: Worksheet,
    headers: list[str],
    rows: list[list],
    widths: list[int],
    status_cols: tuple[int, ...] = (),
    risk_cols: tuple[int, ...] = (),
    start_row: int = 1,
) -> None:
    for col, header in enumerate(headers, 1):
        cell = ws.cell(row=start_row, column=col, value=header)
        cell.fill, cell.font, cell.border = HEADER_FILL, HEADER_FONT, BORDER
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    for r, row in enumerate(rows, start_row + 1):
        for c, value in enumerate(row, 1):
            if isinstance(value, datetime):
                value = _naive(value)
            cell = ws.cell(row=r, column=c, value=value)
            cell.alignment, cell.border = WRAP, BORDER
            if isinstance(value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm"
            if c in status_cols and value in STATUS_FILLS:
                cell.fill = STATUS_FILLS[value]
            if c in risk_cols and value in RISK_FILLS:
                cell.fill = RISK_FILLS[value]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.freeze_panes = ws.cell(row=start_row + 1, column=1)
    _print_setup(ws, start_row)
    if rows:
        ws.auto_filter.ref = (
            f"A{start_row}:{get_column_letter(len(headers))}{start_row + len(rows)}"
        )


def _cover(ws: Worksheet, runs: list[RunRecord], title: str) -> None:
    latest = runs[-1]
    ws["A1"] = title
    ws["A1"].font = TITLE_FONT
    ws.merge_cells("A1:D1")
    regions = sorted({reg for r in runs for rec in r.results.values() for reg in rec["regions"]})
    intact = sum(1 for r in runs if r.intact)
    rows = [
        ("AWS account", latest.account_id),
        ("Regions in scope", ", ".join(regions)),
        ("Period start (UTC)", _naive(runs[0].collected_at)),
        ("Period end (UTC)", _naive(latest.collected_at)),
        ("Observations in period", len(runs)),
        ("Evidence integrity", f"{intact} of {len(runs)} runs verified intact against SHA256SUMS"),
        ("Prepared with", f"cloud-control-evidence {__version__}"),
        ("Workpaper generated (UTC)", _naive(datetime.now(timezone.utc))),
    ]
    for i, (label, value) in enumerate(rows, 3):
        ws.cell(row=i, column=1, value=label).font = LABEL_FONT
        cell = ws.cell(row=i, column=2, value=value)
        if isinstance(value, datetime):
            cell.number_format = "yyyy-mm-dd hh:mm"
        cell.alignment = Alignment(horizontal="left")

    notes_row = len(rows) + 5
    ws.cell(row=notes_row, column=1, value="Basis of preparation").font = LABEL_FONT
    notes = [
        "Each observation is an automated run of the test procedures in the Control matrix "
        "sheet against the live account configuration, through read only API access.",
        "Every conclusion is supported by a JSON evidence file holding the raw API data it was "
        "drawn from. The Evidence index lists each file and its SHA-256 hash.",
        "To verify the evidence has not been altered since collection, run "
        "'sha256sum -c SHA256SUMS' (or 'shasum -a 256 -c SHA256SUMS' on macOS) inside each run "
        "folder, or 'cce verify'.",
        "To re-perform, run the same tool version against the same account. The configuration "
        "may have changed since, which the Changes sheet is designed to show.",
        "A conclusion for the period covers the observations in it, not the time between them. "
        "A change that was made and reversed between two observations would not be detected.",
    ]
    for i, note in enumerate(notes, notes_row + 1):
        ws.cell(row=i, column=1, value=f"{i - notes_row}.").alignment = Alignment(vertical="top")
        cell = ws.cell(row=i, column=2, value=note)
        cell.alignment = WRAP
        ws.merge_cells(start_row=i, start_column=2, end_row=i, end_column=4)
        ws.row_dimensions[i].height = 32
    ws.column_dimensions["A"].width = 28
    for col in "BCD":
        ws.column_dimensions[col].width = 38
    _print_setup(ws, header_row=None)

    summary_row = notes_row + len(notes) + 2
    ws.cell(row=summary_row, column=1, value="Latest observation").font = LABEL_FONT
    statuses = [rec["result"]["status"] for rec in latest.results.values()]
    for i, status in enumerate(("PASS", "FAIL", "ERROR", "N/A"), summary_row + 1):
        ws.cell(row=i, column=1, value=status).fill = STATUS_FILLS[status]
        ws.cell(row=i, column=2, value=statuses.count(status)).alignment = Alignment(
            horizontal="left"
        )


def build_workpaper(
    runs: list[RunRecord], out: Path, title: str = "AWS Control Evidence Workpaper"
) -> Path:
    if not runs:
        raise ValueError("No runs to report on")
    latest = runs[-1]
    ordered = sorted(latest.results, key=sort_key)
    wb = Workbook()

    _cover(wb.active, runs, title)
    wb.active.title = "Cover"

    ws = wb.create_sheet("Period assessment")
    frame = assessment(runs)
    frame["_order"] = frame["Control"].map(sort_key)
    frame = frame.sort_values("_order").drop(columns="_order")
    _table(
        ws,
        list(frame.columns),
        frame.values.tolist(),
        [10, 44, 9, 13, 7, 7, 7, 7, 10, 17, 17, 52],
        risk_cols=(3,),
    )
    for row in range(2, len(frame) + 2):
        ws.cell(row=row, column=9).number_format = "0%"
        conclusion = ws.cell(row=row, column=12)
        if conclusion.value and conclusion.value.startswith("Operated effectively"):
            conclusion.fill = STATUS_FILLS["PASS"]
        elif conclusion.value and conclusion.value.startswith("Not effective"):
            conclusion.fill = STATUS_FILLS["FAIL"]
        elif conclusion.value and conclusion.value.startswith("Could not"):
            conclusion.fill = STATUS_FILLS["ERROR"]

    ws = wb.create_sheet("Exceptions")
    rows = []
    for cid in ordered:
        rec = latest.results[cid]
        for e in rec["result"]["exceptions"]:
            rows.append(
                [
                    cid,
                    rec["control"]["title"],
                    rec["control"]["risk"],
                    e["resource"],
                    e["region"],
                    e["detail"],
                    "",
                    "",
                    "",
                ]
            )
    _table(
        ws,
        [
            "Control",
            "Title",
            "Risk",
            "Resource",
            "Region",
            "Exception",
            "Owner",
            "Agreed action",
            "Target date",
        ],
        rows,
        [10, 38, 9, 38, 13, 52, 16, 30, 13],
        risk_cols=(3,),
    )

    ws = wb.create_sheet("Changes")
    rows = [
        [
            c.control_id,
            c.title,
            c.from_run,
            c.to_run,
            c.from_status,
            c.to_status,
            "\n".join(c.appeared),
            "\n".join(c.resolved),
        ]
        for c in changes(runs)
    ]
    _table(
        ws,
        [
            "Control",
            "Title",
            "From observation",
            "To observation",
            "Status before",
            "Status after",
            "Exceptions that appeared",
            "Exceptions resolved",
        ],
        rows,
        [10, 38, 18, 18, 12, 12, 50, 40],
        status_cols=(5, 6),
    )

    ws = wb.create_sheet("Timeline")
    tl = timeline(runs)
    tl = tl.loc[sorted(tl.index, key=sort_key)]
    _table(
        ws,
        ["Control", *tl.columns],
        [[cid, *vals] for cid, vals in zip(tl.index, tl.values.tolist(), strict=True)],
        [10] + [18] * len(tl.columns),
        status_cols=tuple(range(2, len(tl.columns) + 2)),
    )

    ws = wb.create_sheet("Latest results")
    rows = []
    for cid in ordered:
        rec = latest.results[cid]
        res = rec["result"]
        rows.append(
            [
                cid,
                rec["control"]["title"],
                rec["control"]["risk"],
                res["status"],
                res["population"],
                len(res["exceptions"]),
                res["summary"],
                res.get("error") or "",
                f"{latest.run_id}/{cid}.json",
            ]
        )
    _table(
        ws,
        [
            "Control",
            "Title",
            "Risk",
            "Status",
            "Population tested",
            "Exceptions",
            "Summary",
            "Error",
            "Evidence file",
        ],
        rows,
        [10, 40, 9, 9, 11, 11, 50, 30, 30],
        status_cols=(4,),
        risk_cols=(3,),
    )

    ws = wb.create_sheet("Control matrix")
    rows = []
    for cid in ordered:
        c = latest.results[cid]["control"]
        rows.append(
            [
                c["control_id"],
                c["domain"],
                c["title"],
                c["risk"],
                c["cis_reference"],
                c["scope"],
                c["objective"],
                c["test_procedure"],
                c["pass_criteria"],
            ]
        )
    _table(
        ws,
        [
            "Control",
            "Domain",
            "Title",
            "Risk",
            "CIS reference",
            "Scope",
            "Control objective (risk addressed)",
            "Test procedure",
            "Pass criteria",
        ],
        rows,
        [10, 20, 36, 9, 14, 10, 50, 60, 40],
        risk_cols=(4,),
    )

    ws = wb.create_sheet("Evidence index")
    rows = []
    for run in runs:
        manifest_hashes = {}
        sums = run.path / "SHA256SUMS"
        if sums.exists():
            for line in sums.read_text().splitlines():
                digest, _, name = line.partition("  ")
                manifest_hashes[name] = digest
        for cid in sorted(run.results, key=sort_key):
            rows.append(
                [
                    run.run_id,
                    run.collected_at,
                    cid,
                    run.results[cid]["result"]["status"],
                    f"{run.run_id}/{cid}.json",
                    manifest_hashes.get(f"{cid}.json", ""),
                    "Intact" if run.intact else "MODIFIED OR INCOMPLETE",
                ]
            )
    _table(
        ws,
        [
            "Observation",
            "Collected (UTC)",
            "Control",
            "Status",
            "Evidence file",
            "SHA-256",
            "Integrity",
        ],
        rows,
        [18, 17, 10, 9, 28, 68, 14],
        status_cols=(4,),
    )

    out.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out)
    return out


_SCOPE_TEXT = {"regional": "tested in every region in scope", "global": "account wide"}


def control_matrix_markdown(controls: list[Control], detailed: bool = False) -> str:
    """The control matrix as Markdown. docs/control-matrix.md is generated from this, and a
    test fails if the committed file and the code ever disagree."""
    lines = [
        "| ID | Control | Risk | CIS | Scope | Pass criteria |",
        "|---|---|---|---|---|---|",
    ]
    for c in controls:
        lines.append(
            f"| {c.control_id} | {c.title} | {c.risk.value} | {c.cis_reference} | "
            f"{c.scope} | {c.pass_criteria} |"
        )
    if not detailed:
        return "\n".join(lines)

    out = [
        "# Control matrix",
        "",
        "Generated from the control definitions in `src/cce/checks/` with "
        "`cce controls --markdown --detailed`. Do not edit by hand.",
        "",
        "CIS references are to the CIS Amazon Web Services Foundations Benchmark v3.0.0. "
        "Recommendation numbers change between benchmark versions, so check each reference "
        "against the version your organisation has adopted before relying on it.",
        "",
        "## Summary",
        "",
        *lines,
    ]
    domain = None
    for c in controls:
        if c.domain != domain:
            domain = c.domain
            out += ["", f"## {domain}"]
        out += [
            "",
            f"### {c.control_id}: {c.title}",
            "",
            f"**Risk:** {c.risk.value}  ",
            f"**CIS reference:** {c.cis_reference}  ",
            f"**Scope:** {_SCOPE_TEXT[c.scope]}",
            "",
            f"**Control objective.** {c.objective}",
            "",
            f"**Test procedure.** {c.test_procedure}",
            "",
            f"**Pass criteria.** {c.pass_criteria}",
        ]
    return "\n".join(out) + "\n"
