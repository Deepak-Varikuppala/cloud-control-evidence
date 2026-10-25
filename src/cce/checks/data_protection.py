"""Data protection: whether stored data can be reached by people who should not reach it,
and whether it is protected in transit and at rest."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from ..context import AwsContext
from ..models import Exception_, Outcome, Risk
from ..registry import control
from . import conclude

DOMAIN = "Data protection"
BPA_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _bucket_region(ctx: AwsContext, name: str) -> str:
    loc = ctx.client("s3").get_bucket_location(Bucket=name).get("LocationConstraint")
    if loc in (None, ""):
        return "us-east-1"
    return "eu-west-1" if loc == "EU" else loc


def _buckets(ctx: AwsContext) -> list[tuple[str, str]]:
    return [
        (b["Name"], _bucket_region(ctx, b["Name"]))
        for b in ctx.client("s3").list_buckets().get("Buckets", [])
    ]


def _account_bpa(ctx: AwsContext) -> dict | None:
    try:
        return ctx.client("s3control").get_public_access_block(AccountId=ctx.account_id)[
            "PublicAccessBlockConfiguration"
        ]
    except ClientError as err:
        if err.response["Error"]["Code"] in {
            "NoSuchPublicAccessBlockConfiguration",
            "NoSuchPublicAccessBlock",
        }:
            return None
        raise


def _all_on(cfg: dict | None) -> bool:
    return bool(cfg) and all(cfg.get(k) for k in BPA_SETTINGS)


@control(
    control_id="DAT-01",
    title="S3 Block Public Access is enabled at account level",
    domain=DOMAIN,
    objective="An account wide guardrail stops any single bucket, including ones created in "
    "future, from being made public by mistake.",
    test_procedure="Read the account level S3 Public Access Block configuration.",
    pass_criteria="All four settings are enabled.",
    cis_reference="2.1.4",
    risk=Risk.HIGH,
)
def s3_account_block_public_access(ctx: AwsContext) -> Outcome:
    cfg = _account_bpa(ctx)
    if cfg is None:
        exceptions = [Exception_("account", "No account level Public Access Block is set")]
    else:
        off = [k for k in BPA_SETTINGS if not cfg.get(k)]
        exceptions = [Exception_("account", f"Disabled: {', '.join(off)}")] if off else []
    return conclude(
        exceptions,
        1,
        {"PublicAccessBlockConfiguration": cfg},
        noun="account setting",
        passed="All four Block Public Access settings are enabled for the account.",
    )


@control(
    control_id="DAT-02",
    title="Every S3 bucket blocks public access",
    domain=DOMAIN,
    objective="Publicly readable buckets are one of the most common causes of cloud data exposure.",
    test_procedure="List every bucket and read its Public Access Block configuration. A bucket "
    "is treated as protected if either its own settings or the account level settings have all "
    "four options enabled.",
    pass_criteria="Every bucket is protected by bucket or account level Block Public Access.",
    cis_reference="2.1.4",
    risk=Risk.HIGH,
)
def s3_bucket_block_public_access(ctx: AwsContext) -> Outcome:
    account_ok = _all_on(_account_bpa(ctx))
    exceptions = []
    detail = []
    buckets = _buckets(ctx)
    for name, region in buckets:
        try:
            cfg = ctx.client("s3", region).get_public_access_block(Bucket=name)[
                "PublicAccessBlockConfiguration"
            ]
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                raise
            cfg = None
        protected = account_ok or _all_on(cfg)
        detail.append(
            {
                "bucket": name,
                "region": region,
                "bucket_setting": cfg,
                "covered_by_account_setting": account_ok,
            }
        )
        if not protected:
            exceptions.append(
                Exception_(name, "Neither the bucket nor the account blocks public access", region)
            )
    return conclude(exceptions, len(buckets), {"buckets": detail}, noun="buckets")


def _denies_insecure_transport(policy: dict) -> bool:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Deny":
            continue
        principal = st.get("Principal")
        if principal not in ("*", {"AWS": "*"}):
            continue
        actions = st.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        if not any(a in ("s3:*", "*") for a in actions):
            continue
        for operator, conditions in (st.get("Condition") or {}).items():
            for key, value in conditions.items():
                values = value if isinstance(value, list) else [value]
                if (
                    operator == "Bool"
                    and key.lower() == "aws:securetransport"
                    and any(str(v).lower() == "false" for v in values)
                ):
                    return True
                if (
                    operator == "NumericLessThan"
                    and key.lower() == "s3:tlsversion"
                    and any(float(v) >= 1.2 for v in values)
                ):
                    return True
    return False


@control(
    control_id="DAT-03",
    title="S3 bucket policies deny requests that do not use TLS",
    domain=DOMAIN,
    objective="Data requested over plain HTTP can be read or altered in transit.",
    test_procedure="List every bucket and read its bucket policy. Look for a Deny statement for "
    "all principals and all S3 actions, conditioned on aws:SecureTransport being false or on "
    "s3:TlsVersion being below 1.2.",
    pass_criteria="Every bucket has a policy that denies requests not made over TLS.",
    cis_reference="2.1.1",
    risk=Risk.MEDIUM,
)
def s3_deny_insecure_transport(ctx: AwsContext) -> Outcome:
    exceptions = []
    detail = []
    buckets = _buckets(ctx)
    for name, region in buckets:
        try:
            policy = json.loads(ctx.client("s3", region).get_bucket_policy(Bucket=name)["Policy"])
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchBucketPolicy":
                raise
            policy = None
        enforced = bool(policy) and _denies_insecure_transport(policy)
        detail.append(
            {"bucket": name, "region": region, "policy": policy, "tls_enforced": enforced}
        )
        if not enforced:
            reason = (
                "No bucket policy"
                if policy is None
                else "Bucket policy does not deny non-TLS requests"
            )
            exceptions.append(Exception_(name, reason, region))
    return conclude(exceptions, len(buckets), {"buckets": detail}, noun="buckets")


@control(
    control_id="DAT-04",
    title="EBS encryption by default is enabled in every region in scope",
    domain=DOMAIN,
    objective="Default encryption means new volumes and snapshots are protected even when the "
    "person creating them forgets to ask for it.",
    test_procedure="In each region in scope, read the EBS encryption by default setting.",
    pass_criteria="EbsEncryptionByDefault is true in every region.",
    cis_reference="2.2.1",
    risk=Risk.MEDIUM,
    scope="regional",
)
def ebs_default_encryption(ctx: AwsContext) -> Outcome:
    detail = {}
    exceptions = []
    for region in ctx.regions:
        enabled = ctx.client("ec2", region).get_ebs_encryption_by_default()[
            "EbsEncryptionByDefault"
        ]
        detail[region] = enabled
        if not enabled:
            exceptions.append(Exception_("EBS default encryption", "Disabled", region))
    return conclude(
        exceptions, len(ctx.regions), {"EbsEncryptionByDefault": detail}, noun="regions"
    )
