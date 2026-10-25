from __future__ import annotations

from cce.models import Status

REGION = "eu-west-2"


def _trail(aws, name="org", multi=True, validation=False, kms=None, start=True):
    s3 = aws.client("s3")
    bucket = f"{name}-logs"
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": REGION})
    kwargs = {
        "Name": name,
        "S3BucketName": bucket,
        "IsMultiRegionTrail": multi,
        "EnableLogFileValidation": validation,
    }
    if kms:
        kwargs["KmsKeyId"] = kms
    ct = aws.client("cloudtrail")
    ct.create_trail(**kwargs)
    if start:
        ct.start_logging(Name=name)


def test_no_trail_fails(aws, make_ctx, check):
    out = check("LOG-01", make_ctx())
    assert out.status is Status.FAIL
    assert out.exceptions[0].detail == "No CloudTrail trail exists"


def test_multi_region_logging_trail_passes(aws, make_ctx, check):
    _trail(aws)
    out = check("LOG-01", make_ctx())
    assert out.status is Status.PASS
    assert out.evidence["trails"][0]["is_logging"] is True


def test_single_region_or_stopped_trail_fails_with_reasons(aws, make_ctx, check):
    _trail(aws, name="regional", multi=False)
    _trail(aws, name="stopped", start=False)
    out = check("LOG-01", make_ctx())
    assert out.status is Status.FAIL
    reasons = {e.resource: e.detail for e in out.exceptions}
    assert "not multi-region" in reasons["regional"]
    assert "not logging" in reasons["stopped"]


def test_log_file_validation(aws, make_ctx, check):
    _trail(aws, name="trail-a", validation=True)
    _trail(aws, name="trail-b", validation=False)
    out = check("LOG-02", make_ctx())
    assert out.status is Status.FAIL
    assert [e.resource for e in out.exceptions] == ["trail-b"]


def test_trail_kms_encryption(aws, make_ctx, check):
    key = aws.client("kms").create_key()["KeyMetadata"]["Arn"]
    _trail(aws, name="encrypted", kms=key)
    assert check("LOG-03", make_ctx()).status is Status.PASS


def test_config_recorder(aws, make_ctx, check):
    out = check("LOG-04", make_ctx())
    assert out.status is Status.FAIL
    assert out.exceptions[0].detail == "No configuration recorder exists"

    cfg = aws.client("config")
    cfg.put_configuration_recorder(
        ConfigurationRecorder={
            "name": "default",
            "roleARN": "arn:aws:iam::123456789012:role/config",
            "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True},
        }
    )
    out = check("LOG-04", make_ctx())
    assert out.status is Status.FAIL
    assert "stopped" in out.exceptions[0].detail

    aws.client("s3").create_bucket(
        Bucket="config-b", CreateBucketConfiguration={"LocationConstraint": REGION}
    )
    cfg.put_delivery_channel(DeliveryChannel={"name": "default", "s3BucketName": "config-b"})
    cfg.start_configuration_recorder(ConfigurationRecorderName="default")
    assert check("LOG-04", make_ctx()).status is Status.PASS


def test_config_is_tested_per_region(aws, make_ctx, check):
    out = check("LOG-04", make_ctx(regions=["eu-west-2", "us-east-1"]))
    assert out.population == 2
    assert {e.region for e in out.exceptions} == {"eu-west-2", "us-east-1"}
