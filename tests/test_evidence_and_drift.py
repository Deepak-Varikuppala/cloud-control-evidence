from __future__ import annotations

import json
import shutil
import subprocess
from datetime import timedelta

import pytest
from botocore.exceptions import ClientError
from conftest import days_ago

from cce.drift import changes, conclusion, timeline
from cce.evidence import load_runs, verify_run, write_run
from cce.models import Control, Outcome, Risk, Status
from cce.registry import all_controls, get_controls
from cce.runner import run_controls


def _ssh_group(aws, open_to_world: bool):
    ec2 = aws.client("ec2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    groups = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["ssh"]}])
    gid = (
        groups["SecurityGroups"][0]["GroupId"]
        if groups["SecurityGroups"]
        else ec2.create_security_group(GroupName="ssh", Description="ssh", VpcId=vpc)["GroupId"]
    )
    rule = [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    ]
    if open_to_world:
        ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=rule)
    else:
        ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=rule)


def test_every_control_has_complete_metadata():
    controls = [c for c, _ in all_controls()]
    assert len(controls) == len({c.control_id for c in controls}) == 24
    for c in controls:
        for attr in (
            "title",
            "domain",
            "objective",
            "test_procedure",
            "pass_criteria",
            "cis_reference",
        ):
            assert getattr(c, attr).strip(), f"{c.control_id} has no {attr}"
        text = c.title + c.objective + c.test_procedure + c.pass_criteria
        assert "\u2014" not in text and "\u2013" not in text, c.control_id


def test_unknown_control_id_is_rejected():
    with pytest.raises(KeyError):
        get_controls(["IAM-99"])


def test_a_failing_check_is_recorded_as_error_not_a_crash(aws, make_ctx):
    def denied(ctx):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not allowed"}}, "X")

    def boom(ctx):
        raise RuntimeError("bug")

    control = Control("T-01", "t", "d", "o", "p", "c", "-", Risk.LOW, "global")
    results = run_controls(make_ctx(), [(control, denied), (control, boom)])
    assert [r.status for r in results] == [Status.ERROR, Status.ERROR]
    assert results[0].error == "AccessDenied: not allowed"
    assert "RuntimeError" in results[1].error


def test_full_run_writes_one_evidence_file_per_control(aws, make_ctx, tmp_path):
    results = run_controls(make_ctx(), all_controls())
    assert not [r for r in results if r.status is Status.ERROR], [
        (r.control.control_id, r.error) for r in results if r.error
    ]
    run_dir = write_run(results, make_ctx(), tmp_path)
    files = sorted(p.name for p in run_dir.glob("*.json"))
    assert len(files) == 25  # 24 controls plus the manifest
    record = json.loads((run_dir / "NET-02.json").read_text())
    assert record["control"]["control_id"] == "NET-02"
    assert record["result"]["status"] in {"PASS", "FAIL"}
    assert record["account_id"] == "123456789012"
    assert verify_run(run_dir) == []


def test_tampering_is_detected(aws, make_ctx, tmp_path):
    run_dir = write_run(run_controls(make_ctx(), get_controls(["IAM-02"])), make_ctx(), tmp_path)
    path = run_dir / "IAM-02.json"
    record = json.loads(path.read_text())
    record["result"]["status"] = "PASS"
    path.write_text(json.dumps(record))
    problems = verify_run(run_dir)
    assert len(problems) == 1 and "hash mismatch" in problems[0]
    assert load_runs(tmp_path)[0].intact is False


def test_unlisted_file_is_detected(aws, make_ctx, tmp_path):
    run_dir = write_run(run_controls(make_ctx(), get_controls(["IAM-02"])), make_ctx(), tmp_path)
    (run_dir / "EXTRA.json").write_text("{}")
    assert any("not covered" in p for p in verify_run(run_dir))


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="sha256sum not installed")
def test_evidence_verifies_with_standard_tool(aws, make_ctx, tmp_path):
    run_dir = write_run(run_controls(make_ctx(), get_controls(["IAM-01"])), make_ctx(), tmp_path)
    result = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS"],
        cwd=run_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_drift_across_observations(aws, make_ctx, tmp_path):
    """SSH is opened between the first and second observation and closed again before the
    third. The timeline and the changes must both show it."""
    controls = get_controls(["NET-01"])

    def observe(when):
        ctx = make_ctx(now=when)
        write_run(run_controls(ctx, controls), ctx, tmp_path)

    observe(days_ago(14))
    _ssh_group(aws, open_to_world=True)
    observe(days_ago(7))
    _ssh_group(aws, open_to_world=False)
    observe(days_ago(0))

    runs = load_runs(tmp_path)
    assert len(runs) == 3
    assert list(timeline(runs).loc["NET-01"]) == ["PASS", "FAIL", "PASS"]
    found = changes(runs)
    assert [(c.from_status, c.to_status) for c in found] == [("PASS", "FAIL"), ("FAIL", "PASS")]
    assert "Port(s) 22 open" in found[0].appeared[0]
    assert found[1].resolved


def test_same_second_runs_get_distinct_folders(aws, make_ctx, tmp_path):
    ctx = make_ctx()
    a = write_run(run_controls(ctx, get_controls(["IAM-01"])), ctx, tmp_path)
    b = write_run(run_controls(ctx, get_controls(["IAM-01"])), ctx, tmp_path)
    assert a != b and b.name.endswith("-2")


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (["PASS", "PASS"], "Operated effectively throughout the period"),
        (["PASS", "FAIL", "PASS"], "Not effective throughout the period (exceptions at 1 of 3"),
        (["FAIL", "FAIL"], "Not effective at any observation"),
        (["PASS", "ERROR"], "Could not be fully tested"),
        (["N/A", "N/A"], "Not applicable in the period"),
    ],
)
def test_period_conclusions(statuses, expected):
    assert conclusion(statuses).startswith(expected)


def test_outcome_defaults():
    o = Outcome(Status.PASS, "ok", 1)
    assert o.exceptions == [] and o.evidence == {}


def test_run_ids_follow_observation_time(aws, make_ctx, tmp_path):
    when = days_ago(3).replace(microsecond=0)
    ctx = make_ctx(now=when)
    run_dir = write_run(run_controls(ctx, get_controls(["IAM-01"])), ctx, tmp_path)
    assert run_dir.name == when.strftime("%Y%m%dT%H%M%SZ")
    assert load_runs(tmp_path)[0].collected_at == when
    assert timedelta(0) == load_runs(tmp_path)[0].collected_at - when
