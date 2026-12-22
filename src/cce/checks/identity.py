"""Identity and access management: who can get in, and with what."""

from __future__ import annotations

from botocore.exceptions import ClientError

from ..context import AwsContext, days_between, parse_aws_date
from ..models import Exception_, Outcome, Risk
from ..registry import control
from . import conclude

DOMAIN = "Identity and access"
ROOT = "<root_account>"
ROOT_USE_DAYS = 30

# Credential report columns kept as evidence. Everything the conclusions rely on, nothing else.
REPORT_FIELDS = (
    "user",
    "user_creation_time",
    "password_enabled",
    "password_last_used",
    "mfa_active",
    "access_key_1_active",
    "access_key_1_last_rotated",
    "access_key_1_last_used_date",
    "access_key_2_active",
    "access_key_2_last_rotated",
    "access_key_2_last_used_date",
)


def _report_evidence(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    return [{k: row.get(k, "") for k in REPORT_FIELDS} for row in rows]


def _users(ctx: AwsContext) -> list[dict[str, str]]:
    return [r for r in ctx.credential_report() if r["user"] != ROOT]


def _password_policy(ctx: AwsContext) -> dict | None:
    try:
        return ctx.client("iam").get_account_password_policy()["PasswordPolicy"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchEntity":
            return None
        raise


@control(
    control_id="IAM-01",
    title="Root user has no access keys",
    domain=DOMAIN,
    objective="The root user cannot be restricted by IAM policy, so programmatic keys for it "
    "would give unrestricted, hard to trace access to the whole account.",
    test_procedure="Read the IAM account summary and inspect AccountAccessKeysPresent.",
    pass_criteria="AccountAccessKeysPresent is 0.",
    cis_reference="1.4",
    risk=Risk.HIGH,
)
def root_has_no_access_keys(ctx: AwsContext) -> Outcome:
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    present = summary.get("AccountAccessKeysPresent", 0)
    exceptions = (
        [Exception_("root user", f"{present} active access key(s) exist for the root user")]
        if present
        else []
    )
    return conclude(
        exceptions,
        1,
        {"AccountAccessKeysPresent": present},
        noun="root user",
        passed="The root user has no access keys.",
    )


@control(
    control_id="IAM-02",
    title="Root user has MFA enabled",
    domain=DOMAIN,
    objective="A password alone is not sufficient protection for the most privileged identity "
    "in the account.",
    test_procedure="Read the IAM account summary and inspect AccountMFAEnabled.",
    pass_criteria="AccountMFAEnabled is 1.",
    cis_reference="1.5",
    risk=Risk.HIGH,
)
def root_has_mfa(ctx: AwsContext) -> Outcome:
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    enabled = summary.get("AccountMFAEnabled", 0)
    exceptions = [] if enabled else [Exception_("root user", "MFA is not enabled")]
    return conclude(
        exceptions,
        1,
        {"AccountMFAEnabled": enabled},
        noun="root user",
        passed="MFA is enabled on the root user.",
    )


@control(
    control_id="IAM-03",
    title="Password policy requires a minimum length",
    domain=DOMAIN,
    objective="Short passwords are quicker to guess or crack, weakening every console login.",
    test_procedure="Read the account password policy and compare MinimumPasswordLength with "
    "the configured threshold.",
    pass_criteria="A password policy exists and MinimumPasswordLength is at least the threshold "
    "(default 14).",
    cis_reference="1.8",
    risk=Risk.MEDIUM,
)
def password_minimum_length(ctx: AwsContext) -> Outcome:
    policy = _password_policy(ctx)
    required = ctx.thresholds.min_password_length
    evidence = {"PasswordPolicy": policy, "required_minimum_length": required}
    if policy is None:
        exceptions = [
            Exception_(
                "account password policy", "No password policy is set, so AWS defaults apply"
            )
        ]
    elif policy.get("MinimumPasswordLength", 0) < required:
        exceptions = [
            Exception_(
                "account password policy",
                f"MinimumPasswordLength is {policy.get('MinimumPasswordLength')}, "
                f"required {required}",
            )
        ]
    else:
        exceptions = []
    return conclude(
        exceptions,
        1,
        evidence,
        noun="password policy",
        passed=f"Minimum password length is {policy and policy.get('MinimumPasswordLength')}.",
    )


@control(
    control_id="IAM-04",
    title="Password policy prevents password reuse",
    domain=DOMAIN,
    objective="Allowing old passwords to be reused undoes the benefit of changing them after "
    "a suspected compromise.",
    test_procedure="Read the account password policy and compare PasswordReusePrevention with "
    "the configured threshold.",
    pass_criteria="PasswordReusePrevention is at least the threshold (default 24).",
    cis_reference="1.9",
    risk=Risk.LOW,
)
def password_reuse_prevention(ctx: AwsContext) -> Outcome:
    policy = _password_policy(ctx)
    required = ctx.thresholds.password_reuse_prevention
    remembered = (policy or {}).get("PasswordReusePrevention", 0)
    exceptions = (
        []
        if remembered >= required
        else [
            Exception_(
                "account password policy",
                f"{remembered} previous passwords remembered, required {required}",
            )
        ]
    )
    return conclude(
        exceptions,
        1,
        {"PasswordPolicy": policy, "required_reuse_prevention": required},
        noun="password policy",
        passed=f"The last {remembered} passwords cannot be reused.",
    )


@control(
    control_id="IAM-05",
    title="MFA is enabled for every user with console access",
    domain=DOMAIN,
    objective="A stolen or phished password should not on its own be enough to sign in to "
    "the console.",
    test_procedure="Generate the IAM credential report. Population: every IAM user with a "
    "console password. Exception: any of them without an active MFA device.",
    pass_criteria="Every user with password_enabled = true has mfa_active = true.",
    cis_reference="1.10",
    risk=Risk.HIGH,
)
def console_users_have_mfa(ctx: AwsContext) -> Outcome:
    console_users = [u for u in _users(ctx) if u["password_enabled"] == "true"]
    exceptions = [
        Exception_(u["user"], "Console password enabled without an MFA device")
        for u in console_users
        if u["mfa_active"] != "true"
    ]
    return conclude(
        exceptions,
        len(console_users),
        {"credential_report": _report_evidence(console_users)},
        noun="console users",
    )


@control(
    control_id="IAM-06",
    title="Credentials unused for the threshold period are disabled",
    domain=DOMAIN,
    objective="Dormant credentials belong to people or systems no longer using them, and are "
    "the ones least likely to be noticed if misused.",
    test_procedure="Generate the IAM credential report. Population: every enabled console "
    "password and every active access key. For each, take the last used date, or the creation "
    "or rotation date if it has never been used, and calculate its age at the time of the test.",
    pass_criteria="No enabled credential has gone unused for the threshold or longer "
    "(default 45 days).",
    cis_reference="1.12",
    risk=Risk.MEDIUM,
)
def unused_credentials_disabled(ctx: AwsContext) -> Outcome:
    limit = ctx.thresholds.unused_credential_days
    population = 0
    exceptions: list[Exception_] = []
    for u in _users(ctx):
        if u["password_enabled"] == "true":
            population += 1
            last = parse_aws_date(u["password_last_used"]) or parse_aws_date(
                u["user_creation_time"]
            )
            if last and days_between(last, ctx.now) >= limit:
                never = parse_aws_date(u["password_last_used"]) is None
                exceptions.append(
                    Exception_(
                        u["user"],
                        f"Console password {'never used' if never else 'unused'} for "
                        f"{days_between(last, ctx.now)} days",
                    )
                )
        for n in (1, 2):
            if u.get(f"access_key_{n}_active") != "true":
                continue
            population += 1
            used = parse_aws_date(u.get(f"access_key_{n}_last_used_date"))
            last = used or parse_aws_date(u.get(f"access_key_{n}_last_rotated"))
            if last and days_between(last, ctx.now) >= limit:
                exceptions.append(
                    Exception_(
                        f"{u['user']} (access key {n})",
                        f"Access key {'never used' if used is None else 'unused'} for "
                        f"{days_between(last, ctx.now)} days",
                    )
                )
    return conclude(
        exceptions,
        population,
        {
            "threshold_days": limit,
            "tested_at": ctx.now.isoformat(),
            "credential_report": _report_evidence(_users(ctx)),
        },
        noun="enabled credentials",
    )


@control(
    control_id="IAM-07",
    title="Access keys are rotated within the threshold period",
    domain=DOMAIN,
    objective="The longer a key lives, the more places it may have been copied to and the "
    "longer a leaked key stays useful.",
    test_procedure="Generate the IAM credential report. Population: every active access key. "
    "Calculate the age of each from access_key_N_last_rotated.",
    pass_criteria="No active access key is older than the threshold (default 90 days).",
    cis_reference="1.14",
    risk=Risk.MEDIUM,
)
def access_keys_rotated(ctx: AwsContext) -> Outcome:
    limit = ctx.thresholds.key_rotation_days
    population = 0
    exceptions: list[Exception_] = []
    for u in _users(ctx):
        for n in (1, 2):
            if u.get(f"access_key_{n}_active") != "true":
                continue
            population += 1
            rotated = parse_aws_date(u.get(f"access_key_{n}_last_rotated"))
            if rotated and days_between(rotated, ctx.now) > limit:
                exceptions.append(
                    Exception_(
                        f"{u['user']} (access key {n})",
                        f"Last rotated {days_between(rotated, ctx.now)} days ago",
                    )
                )
    return conclude(
        exceptions,
        population,
        {
            "threshold_days": limit,
            "tested_at": ctx.now.isoformat(),
            "credential_report": _report_evidence(_users(ctx)),
        },
        noun="active access keys",
    )


@control(
    control_id="IAM-08",
    title="Users receive permissions only through groups",
    domain=DOMAIN,
    objective="Permissions granted directly to individuals are hard to review and are often "
    "left behind when people change roles, which undermines access reviews and segregation "
    "of duties.",
    test_procedure="List every IAM user, then list the managed policies attached to and the "
    "inline policies embedded in each one.",
    pass_criteria="No user has a directly attached managed policy or an inline policy.",
    cis_reference="1.15",
    risk=Risk.MEDIUM,
)
def permissions_through_groups(ctx: AwsContext) -> Outcome:
    iam = ctx.client("iam")
    users = [u for page in iam.get_paginator("list_users").paginate() for u in page["Users"]]
    exceptions: list[Exception_] = []
    detail: list[dict] = []
    for user in users:
        name = user["UserName"]
        attached = [
            p["PolicyName"]
            for page in iam.get_paginator("list_attached_user_policies").paginate(UserName=name)
            for p in page["AttachedPolicies"]
        ]
        inline = [
            p
            for page in iam.get_paginator("list_user_policies").paginate(UserName=name)
            for p in page["PolicyNames"]
        ]
        groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=name)["Groups"]]
        detail.append(
            {
                "user": name,
                "groups": groups,
                "attached_policies": attached,
                "inline_policies": inline,
            }
        )
        if attached or inline:
            parts = []
            if attached:
                parts.append(f"attached: {', '.join(attached)}")
            if inline:
                parts.append(f"inline: {', '.join(inline)}")
            exceptions.append(Exception_(name, "Direct permissions (" + "; ".join(parts) + ")"))
    return conclude(exceptions, len(users), {"users": detail}, noun="IAM users")


@control(
    control_id="IAM-09",
    title="The root user is not used for everyday tasks",
    domain=DOMAIN,
    objective="The root user has unrestricted access that no policy can limit, and its actions "
    "cannot be traced to a named person. It should be locked away and used only for the few "
    "tasks that need it, so any recent use is worth explaining.",
    test_procedure="Generate the IAM credential report and read the root user's row: the date "
    "its password was last used and the date each of its access keys was last used. Compare "
    "each date with the time of the test.",
    pass_criteria="The root user has not signed in or used an access key in the last 30 days.",
    cis_reference="1.7",
    risk=Risk.HIGH,
)
def root_not_used(ctx: AwsContext) -> Outcome:
    limit = ROOT_USE_DAYS
    rows = [r for r in ctx.credential_report() if r["user"] == ROOT]
    exceptions: list[Exception_] = []
    if rows:
        root = rows[0]
        uses = [("Signed in to the console", root.get("password_last_used"))]
        uses += [
            (f"Used access key {n}", root.get(f"access_key_{n}_last_used_date")) for n in (1, 2)
        ]
        for what, value in uses:
            when = parse_aws_date(value)
            if when and days_between(when, ctx.now) < limit:
                age = days_between(when, ctx.now)
                exceptions.append(
                    Exception_("root user", f"{what} {age} days ago ({when.date().isoformat()})")
                )
    return conclude(
        exceptions,
        len(rows),
        {
            "threshold_days": limit,
            "tested_at": ctx.now.isoformat(),
            "credential_report": _report_evidence(rows),
        },
        noun="root user",
        passed=f"The root user has not been used in the last {limit} days.",
    )
