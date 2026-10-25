"""Everything a check needs: an AWS session, the regions in scope, the time of the test
and the thresholds the pass criteria refer to.

Thresholds are configuration, not code, so the same tool can be run against a client's
own policy (for example 60 day key rotation rather than the CIS default of 90).
"""

from __future__ import annotations

import csv
import io
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import boto3


@dataclass
class Thresholds:
    unused_credential_days: int = 45
    key_rotation_days: int = 90
    min_password_length: int = 14
    password_reuse_prevention: int = 24
    certificate_warning_days: int = 30
    admin_ports: tuple[int, ...] = (22, 3389)
    approved_tls_protocols: tuple[str, ...] = ("TLSv1.2", "TLSv1.3")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AwsContext:
    session: boto3.session.Session
    regions: list[str]
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    thresholds: Thresholds = field(default_factory=Thresholds)
    endpoints: list[str] = field(default_factory=list)
    poll_interval: float = 2.0

    _clients: dict[tuple[str, str], Any] = field(default_factory=dict, init=False, repr=False)
    _account_id: str | None = field(default=None, init=False, repr=False)
    _credential_report: list[dict[str, str]] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.now.tzinfo is None:
            raise ValueError("now must be timezone aware")
        if not self.regions:
            raise ValueError("At least one region must be in scope")

    @property
    def home_region(self) -> str:
        return self.regions[0]

    def client(self, service: str, region: str | None = None) -> Any:
        region = region or self.home_region
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=region)
        return self._clients[key]

    @property
    def account_id(self) -> str:
        if self._account_id is None:
            self._account_id = self.client("sts").get_caller_identity()["Account"]
        return self._account_id

    def credential_report(self) -> list[dict[str, str]]:
        """The IAM credential report, parsed. Generated once and shared by every IAM check
        in the run, so all of them are tested against the same snapshot."""
        if self._credential_report is None:
            iam = self.client("iam")
            for _ in range(30):
                if iam.generate_credential_report()["State"] == "COMPLETE":
                    break
                time.sleep(self.poll_interval)
            else:
                raise TimeoutError("IAM credential report was not ready after 30 attempts")
            raw = iam.get_credential_report()["Content"].decode("utf-8")
            self._credential_report = list(csv.DictReader(io.StringIO(raw)))
        return self._credential_report


def parse_aws_date(value: str | None) -> datetime | None:
    """Credential report dates are ISO 8601, or one of several 'no value' markers."""
    if not value or value in {"N/A", "no_information", "not_supported", "false"}:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def days_between(earlier: datetime, later: datetime) -> int:
    return (later - earlier).days
