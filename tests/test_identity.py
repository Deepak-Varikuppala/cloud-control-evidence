from __future__ import annotations

from datetime import timedelta

from conftest import days_ahead

from cce.context import parse_aws_date
from cce.models import Status


def _console_user(iam, name, mfa=False, group=None):
    iam.create_user(UserName=name)
    iam.create_login_profile(UserName=name, Password="Test-Password-123!")
    if group:
        iam.add_user_to_group(UserName=name, GroupName=group)
    if mfa:
        serial = iam.create_virtual_mfa_device(VirtualMFADeviceName=name)["VirtualMFADevice"][
            "SerialNumber"
        ]
        iam.enable_mfa_device(
            UserName=name,
            SerialNumber=serial,
            AuthenticationCode1="111111",
            AuthenticationCode2="222222",
        )


def test_root_has_no_access_keys_passes_in_clean_account(aws, make_ctx, check):
    out = check("IAM-01", make_ctx())
    assert out.status is Status.PASS
    assert out.population == 1


def test_root_without_mfa_fails(aws, make_ctx, check):
    out = check("IAM-02", make_ctx())
    assert out.status is Status.FAIL
    assert out.evidence["AccountMFAEnabled"] == 0


def test_missing_password_policy_fails(aws, make_ctx, check):
    out = check("IAM-03", make_ctx())
    assert out.status is Status.FAIL
    assert "No password policy" in out.exceptions[0].detail


def test_short_password_policy_fails_and_strong_one_passes(aws, make_ctx, check):
    iam = aws.client("iam")
    iam.update_account_password_policy(MinimumPasswordLength=8)
    assert check("IAM-03", make_ctx()).status is Status.FAIL
    iam.update_account_password_policy(MinimumPasswordLength=14)
    assert check("IAM-03", make_ctx()).status is Status.PASS


def test_password_length_threshold_is_configurable(aws, make_ctx, check):
    aws.client("iam").update_account_password_policy(MinimumPasswordLength=12)
    assert check("IAM-03", make_ctx()).status is Status.FAIL
    assert check("IAM-03", make_ctx(min_password_length=12)).status is Status.PASS


def test_password_reuse(aws, make_ctx, check):
    iam = aws.client("iam")
    iam.update_account_password_policy(MinimumPasswordLength=14, PasswordReusePrevention=5)
    assert check("IAM-04", make_ctx()).status is Status.FAIL
    iam.update_account_password_policy(MinimumPasswordLength=14, PasswordReusePrevention=24)
    assert check("IAM-04", make_ctx()).status is Status.PASS


def test_console_users_without_mfa_are_exceptions(aws, make_ctx, check):
    iam = aws.client("iam")
    _console_user(iam, "with-mfa", mfa=True)
    _console_user(iam, "without-mfa")
    iam.create_user(UserName="api-only")  # no console password, outside the population
    out = check("IAM-05", make_ctx())
    assert out.status is Status.FAIL
    assert out.population == 2
    assert [e.resource for e in out.exceptions] == ["without-mfa"]


def test_no_console_users_is_not_applicable(aws, make_ctx, check):
    aws.client("iam").create_user(UserName="api-only")
    assert check("IAM-05", make_ctx()).status is Status.NOT_APPLICABLE


def test_unused_credentials(aws, make_ctx, check):
    iam = aws.client("iam")
    _console_user(iam, "never-logged-in")
    iam.create_user(UserName="svc")
    iam.create_access_key(UserName="svc")
    # Today everything is new, so nothing is dormant yet.
    assert check("IAM-06", make_ctx()).status is Status.PASS
    # Fifty days later, neither has ever been used.
    out = check("IAM-06", make_ctx(now=days_ahead(50)))
    assert out.status is Status.FAIL
    assert out.population == 2
    assert {e.resource for e in out.exceptions} == {"never-logged-in", "svc (access key 1)"}
    assert all("never used" in e.detail for e in out.exceptions)


def test_key_rotation(aws, make_ctx, check):
    iam = aws.client("iam")
    iam.create_user(UserName="svc")
    iam.create_access_key(UserName="svc")
    assert check("IAM-07", make_ctx(now=days_ahead(90))).status is Status.PASS
    out = check("IAM-07", make_ctx(now=days_ahead(91)))
    assert out.status is Status.FAIL
    assert "91 days" in out.exceptions[0].detail


def test_inactive_keys_are_outside_rotation_population(aws, make_ctx, check):
    iam = aws.client("iam")
    iam.create_user(UserName="svc")
    key = iam.create_access_key(UserName="svc")["AccessKey"]["AccessKeyId"]
    iam.update_access_key(UserName="svc", AccessKeyId=key, Status="Inactive")
    assert check("IAM-07", make_ctx(now=days_ahead(200))).status is Status.NOT_APPLICABLE


def test_direct_permissions(aws, make_ctx, check):
    iam = aws.client("iam")
    arn = iam.create_policy(
        PolicyName="p",
        PolicyDocument='{"Version":"2012-10-17","Statement":'
        '[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}',
    )["Policy"]["Arn"]
    iam.create_group(GroupName="g")
    iam.attach_group_policy(GroupName="g", PolicyArn=arn)
    iam.create_user(UserName="via-group")
    iam.add_user_to_group(UserName="via-group", GroupName="g")
    iam.create_user(UserName="attached")
    iam.attach_user_policy(UserName="attached", PolicyArn=arn)
    iam.create_user(UserName="inline")
    iam.put_user_policy(
        UserName="inline",
        PolicyName="adhoc",
        PolicyDocument='{"Version":"2012-10-17","Statement":'
        '[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}',
    )
    out = check("IAM-08", make_ctx())
    assert out.status is Status.FAIL
    assert out.population == 3
    details = {e.resource: e.detail for e in out.exceptions}
    assert set(details) == {"attached", "inline"}
    assert "attached: p" in details["attached"]
    assert "inline: adhoc" in details["inline"]


def test_parse_aws_date_handles_markers():
    assert parse_aws_date("N/A") is None
    assert parse_aws_date("no_information") is None
    assert parse_aws_date("not_supported") is None
    assert parse_aws_date("") is None
    parsed = parse_aws_date("2026-01-02T03:04:05+00:00")
    assert parsed.year == 2026 and parsed.utcoffset() == timedelta(0)


def _root_row(ctx, **fields):
    row = {
        k: "N/A"
        for k in (
            "password_last_used",
            "access_key_1_last_used_date",
            "access_key_2_last_used_date",
        )
    }
    row.update(fields)
    row["user"] = "<root_account>"
    ctx._credential_report = [row]
    return ctx


def test_root_not_used_recently_passes(aws, make_ctx, check):
    old = (make_ctx().now - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    out = check("IAM-09", _root_row(make_ctx(), password_last_used=old))
    assert out.status is Status.PASS


def test_recent_root_sign_in_and_key_use_are_exceptions(aws, make_ctx, check):
    ctx = make_ctx()
    recent = (ctx.now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    out = check(
        "IAM-09",
        _root_row(ctx, password_last_used=recent, access_key_1_last_used_date=recent),
    )
    assert out.status is Status.FAIL
    assert len(out.exceptions) == 2
    assert "Signed in to the console 3 days ago" in out.exceptions[0].detail


def test_root_never_used_passes(aws, make_ctx, check):
    out = check("IAM-09", _root_row(make_ctx(), password_last_used="no_information"))
    assert out.status is Status.PASS
