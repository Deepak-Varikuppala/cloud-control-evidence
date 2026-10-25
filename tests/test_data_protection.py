from __future__ import annotations

import json

import pytest

from cce.checks.data_protection import _denies_insecure_transport
from cce.models import Status

REGION = "eu-west-2"
ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _bucket(aws, name, region=REGION):
    kwargs = {"Bucket": name}
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    aws.client("s3", region_name=region).create_bucket(**kwargs)


def _tls_policy(bucket):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ],
        }
    )


def test_account_block_public_access(aws, make_ctx, check):
    assert check("DAT-01", make_ctx()).status is Status.FAIL
    aws.client("s3control").put_public_access_block(
        AccountId="123456789012",
        PublicAccessBlockConfiguration={**ALL_ON, "BlockPublicPolicy": False},
    )
    out = check("DAT-01", make_ctx())
    assert out.status is Status.FAIL
    assert "BlockPublicPolicy" in out.exceptions[0].detail
    aws.client("s3control").put_public_access_block(
        AccountId="123456789012", PublicAccessBlockConfiguration=ALL_ON
    )
    assert check("DAT-01", make_ctx()).status is Status.PASS


def test_bucket_block_public_access(aws, make_ctx, check):
    _bucket(aws, "protected")
    aws.client("s3").put_public_access_block(
        Bucket="protected", PublicAccessBlockConfiguration=ALL_ON
    )
    _bucket(aws, "exposed")
    out = check("DAT-02", make_ctx())
    assert out.status is Status.FAIL
    assert [e.resource for e in out.exceptions] == ["exposed"]


def test_account_setting_covers_every_bucket(aws, make_ctx, check):
    _bucket(aws, "no-own-setting")
    aws.client("s3control").put_public_access_block(
        AccountId="123456789012", PublicAccessBlockConfiguration=ALL_ON
    )
    out = check("DAT-02", make_ctx())
    assert out.status is Status.PASS
    assert out.evidence["buckets"][0]["covered_by_account_setting"] is True


def test_buckets_in_other_regions_are_found(aws, make_ctx, check):
    _bucket(aws, "virginia", region="us-east-1")
    out = check("DAT-02", make_ctx())
    assert out.exceptions[0].region == "us-east-1"


def test_tls_only_policy(aws, make_ctx, check):
    _bucket(aws, "enforced")
    aws.client("s3").put_bucket_policy(Bucket="enforced", Policy=_tls_policy("enforced"))
    _bucket(aws, "no-policy")
    out = check("DAT-03", make_ctx())
    assert out.status is Status.FAIL
    assert {e.resource: e.detail for e in out.exceptions} == {"no-policy": "No bucket policy"}


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        (
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            True,
        ),
        (
            {
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": ["s3:*"],
                "Condition": {"Bool": {"aws:SecureTransport": False}},
            },
            True,
        ),
        (
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"NumericLessThan": {"s3:TlsVersion": "1.2"}},
            },
            True,
        ),
        # Wrong effect, too narrow an action, or a single principal: not enforced.
        (
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            False,
        ),
        (
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            False,
        ),
        (
            {
                "Effect": "Deny",
                "Principal": {"AWS": "arn:aws:iam::1:root"},
                "Action": "s3:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            False,
        ),
        (
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"NumericLessThan": {"s3:TlsVersion": "1.0"}},
            },
            False,
        ),
    ],
)
def test_tls_policy_recognition(statement, expected):
    assert _denies_insecure_transport({"Statement": [statement]}) is expected


def test_ebs_default_encryption(aws, make_ctx, check):
    assert check("DAT-04", make_ctx()).status is Status.FAIL
    aws.client("ec2").enable_ebs_encryption_by_default()
    assert check("DAT-04", make_ctx()).status is Status.PASS
    out = check("DAT-04", make_ctx(regions=["eu-west-2", "eu-west-1"]))
    assert out.status is Status.FAIL
    assert [e.region for e in out.exceptions] == ["eu-west-1"]
