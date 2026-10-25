from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from cce.context import AwsContext, Thresholds
from cce.registry import all_controls

REGION = "eu-west-2"


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    """Tests must never be able to reach a real AWS account."""
    for var, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", REGION),
    ):
        monkeypatch.setenv(var, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.Session(region_name=REGION)


@pytest.fixture
def make_ctx(aws):
    def _make(now: datetime | None = None, regions=None, **thresholds) -> AwsContext:
        return AwsContext(
            session=aws,
            regions=regions or [REGION],
            now=now or datetime.now(timezone.utc),
            thresholds=Thresholds(**thresholds),
            poll_interval=0,
        )

    return _make


@pytest.fixture
def check():
    """Look up a control's test function by id."""
    funcs = {c.control_id: fn for c, fn in all_controls()}

    def _check(control_id: str, ctx: AwsContext):
        return funcs[control_id](ctx)

    return _check


def days_ago(n: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=n)


def days_ahead(n: int) -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=n)


os.environ.setdefault("NO_COLOR", "1")
