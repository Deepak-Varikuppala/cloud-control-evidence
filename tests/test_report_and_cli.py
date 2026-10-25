from __future__ import annotations

import json

from openpyxl import load_workbook

from cce.cli import main

SHEETS = [
    "Cover",
    "Period assessment",
    "Exceptions",
    "Changes",
    "Timeline",
    "Latest results",
    "Control matrix",
    "Evidence index",
]


def test_demo_end_to_end(tmp_path, capsys):
    """The demo exercises every layer: simulated account, all controls, three observations,
    evidence, drift and the workpaper."""
    assert main(["demo", "--out", str(tmp_path)]) == 0
    printed = capsys.readouterr().out
    assert "Drift detected across the period" in printed
    assert "NET-01  PASS to FAIL" in printed

    evidence = tmp_path / "evidence"
    runs = sorted(p for p in evidence.iterdir() if p.is_dir())
    assert len(runs) == 3

    wb = load_workbook(tmp_path / "northwind-demo-workpaper.xlsx")
    assert wb.sheetnames == SHEETS

    assessment = {
        row[0]: row for row in wb["Period assessment"].iter_rows(min_row=2, values_only=True)
    }
    assert len(assessment) == 23
    assert assessment["NET-01"][-1].startswith("Not effective throughout the period")
    assert assessment["IAM-01"][-1] == "Operated effectively throughout the period"
    assert assessment["CRY-05"][-1] == "Not applicable in the period"

    changes = [row for row in wb["Changes"].iter_rows(min_row=2, values_only=True)]
    assert any(r[0] == "NET-01" and r[4] == "PASS" and r[5] == "FAIL" for r in changes)

    index = list(wb["Evidence index"].iter_rows(min_row=2, values_only=True))
    assert len(index) == 69
    assert {r[-1] for r in index} == {"Intact"}

    exceptions = list(wb["Exceptions"].iter_rows(min_row=2, values_only=True))
    assert any(r[3] == "northwind-public-assets" for r in exceptions)


def test_verify_and_report_commands(tmp_path, capsys):
    main(["demo", "--out", str(tmp_path)])
    capsys.readouterr()
    evidence = tmp_path / "evidence"
    assert main(["verify", str(evidence)]) == 0
    assert capsys.readouterr().out.count("OK") == 3

    out = tmp_path / "period.xlsx"
    latest = sorted(p.name for p in evidence.iterdir())[-1]
    since = f"{latest[:4]}-{latest[4:6]}-{latest[6:8]}"
    assert main(["report", "--evidence", str(evidence), "--since", since, "--out", str(out)]) == 0
    assert "1 observation" in capsys.readouterr().out
    assert load_workbook(out)["Cover"]["B7"].value == 1

    # Edit a conclusion after the fact: verify and report must both refuse to vouch for it.
    record_path = evidence / latest / "NET-02.json"
    record = json.loads(record_path.read_text())
    record["result"]["status"] = "PASS"
    record_path.write_text(json.dumps(record))
    assert main(["verify", str(evidence)]) == 1
    assert "hash mismatch" in capsys.readouterr().out
    assert main(["report", "--evidence", str(evidence), "--out", str(out)]) == 1


def test_controls_markdown(capsys):
    assert main(["controls", "--markdown"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2 + 23
    assert lines[2].startswith("| IAM-01 |")


def test_drift_command_needs_two_runs(tmp_path, capsys):
    assert main(["drift", "--evidence", str(tmp_path)]) == 0
    assert "At least two observations" in capsys.readouterr().out


def test_run_command_against_simulated_account(aws, tmp_path, capsys):
    """The exact command a user runs against real AWS, pointed at the simulator."""
    evidence = tmp_path / "evidence"
    assert main(["run", "--regions", "eu-west-2", "--evidence", str(evidence)]) == 0
    printed = capsys.readouterr().out
    assert "Testing 23 controls in account 123456789012" in printed
    assert "ERROR: 0" in printed
    assert main(["verify", str(evidence)]) == 0

    # --strict turns findings into a non-zero exit code, for use in a pipeline.
    assert main(["run", "--regions", "eu-west-2", "--evidence", str(evidence), "--strict"]) == 1


def test_run_selected_controls_and_thresholds(aws, tmp_path, capsys):
    aws.client("iam").update_account_password_policy(MinimumPasswordLength=10)
    args = ["run", "--controls", "iam-03", "--evidence", str(tmp_path)]
    assert main(args) == 0
    assert "MinimumPasswordLength is 10, required 14" in capsys.readouterr().out
    assert main([*args, "--min-password-length", "10"]) == 0
    assert "Minimum password length is 10" in capsys.readouterr().out


def test_unknown_control_gives_clear_message(aws, tmp_path, capsys):
    assert main(["run", "--controls", "IAM-99", "--evidence", str(tmp_path)]) == 2
    assert "Unknown control id(s): IAM-99" in capsys.readouterr().err
