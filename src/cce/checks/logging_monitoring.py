"""Logging and monitoring: whether activity in the account is recorded, and whether that
record can be trusted."""

from __future__ import annotations

from botocore.exceptions import ClientError

from ..context import AwsContext
from ..models import Exception_, Outcome, Risk, Status
from ..registry import control
from . import conclude

DOMAIN = "Logging and monitoring"


def _trails(ctx: AwsContext) -> list[dict]:
    """Every trail visible from the home region, including multi-region trails created in
    other regions, de-duplicated by ARN."""
    trails = ctx.client("cloudtrail").describe_trails(includeShadowTrails=True)["trailList"]
    seen: dict[str, dict] = {}
    for t in trails:
        seen.setdefault(t["TrailARN"], t)
    return list(seen.values())


def _logs_management_events(ctx: AwsContext, trail: dict) -> bool | None:
    """True if the trail records read and write management events. None if it cannot be
    determined, which is reported rather than silently treated as a pass."""
    client = ctx.client("cloudtrail", trail.get("HomeRegion"))
    try:
        resp = client.get_event_selectors(TrailName=trail["TrailARN"])
    except ClientError:
        return None
    for selector in resp.get("EventSelectors") or []:
        if selector.get("IncludeManagementEvents") and selector.get("ReadWriteType") == "All":
            return True
    for selector in resp.get("AdvancedEventSelectors") or []:
        for f in selector.get("FieldSelectors", []):
            if f.get("Field") == "eventCategory" and "Management" in f.get("Equals", []):
                if not any(x.get("Field") == "readOnly" for x in selector["FieldSelectors"]):
                    return True
    if not resp.get("EventSelectors") and not resp.get("AdvancedEventSelectors"):
        # No selectors configured means the CloudTrail default: all management events.
        return True
    return False


@control(
    control_id="LOG-01",
    title="CloudTrail records management activity in every region",
    domain=DOMAIN,
    objective="Without an account wide audit trail, changes to access, configuration and "
    "data cannot be attributed to anyone, and an incident cannot be reconstructed.",
    test_procedure="List every trail, including multi-region trails created in other "
    "regions. For each, read its status and event selectors.",
    pass_criteria="At least one trail is multi-region, is currently logging, and records "
    "both read and write management events.",
    cis_reference="3.1",
    risk=Risk.HIGH,
)
def cloudtrail_multi_region(ctx: AwsContext) -> Outcome:
    trails = _trails(ctx)
    detail = []
    compliant = []
    for t in trails:
        status = ctx.client("cloudtrail", t.get("HomeRegion")).get_trail_status(Name=t["TrailARN"])
        mgmt = _logs_management_events(ctx, t)
        row = {
            "name": t["Name"],
            "home_region": t.get("HomeRegion"),
            "multi_region": t.get("IsMultiRegionTrail", False),
            "is_logging": status.get("IsLogging", False),
            "management_events_all": mgmt,
        }
        detail.append(row)
        if row["multi_region"] and row["is_logging"] and mgmt:
            compliant.append(t["Name"])

    evidence = {"trails": detail}
    if compliant:
        return Outcome(
            Status.PASS,
            f"Compliant multi-region trail(s): {', '.join(compliant)}.",
            len(trails),
            [],
            evidence,
        )
    reasons = []
    for row in detail:
        missing = [
            label
            for label, ok in (
                ("not multi-region", row["multi_region"]),
                ("not logging", row["is_logging"]),
                ("management events not fully recorded", row["management_events_all"]),
            )
            if not ok
        ]
        reasons.append(Exception_(row["name"], "; ".join(missing), row["home_region"]))
    if not trails:
        reasons = [Exception_("account", "No CloudTrail trail exists")]
    return Outcome(
        Status.FAIL,
        "No trail records management activity across all regions.",
        len(trails),
        reasons,
        evidence,
    )


@control(
    control_id="LOG-02",
    title="CloudTrail log file validation is enabled",
    domain=DOMAIN,
    objective="Logs are only useful as evidence if it can be shown they have not been "
    "altered or deleted after delivery.",
    test_procedure="List every trail and inspect LogFileValidationEnabled.",
    pass_criteria="Every trail has log file validation enabled.",
    cis_reference="3.2",
    risk=Risk.MEDIUM,
)
def cloudtrail_log_validation(ctx: AwsContext) -> Outcome:
    trails = _trails(ctx)
    exceptions = [
        Exception_(t["Name"], "Log file validation is disabled", t.get("HomeRegion", "global"))
        for t in trails
        if not t.get("LogFileValidationEnabled")
    ]
    evidence = {
        "trails": [
            {"name": t["Name"], "LogFileValidationEnabled": t.get("LogFileValidationEnabled")}
            for t in trails
        ]
    }
    return conclude(exceptions, len(trails), evidence, noun="trails")


@control(
    control_id="LOG-03",
    title="CloudTrail logs are encrypted with a customer managed KMS key",
    domain=DOMAIN,
    objective="Encrypting logs with a key the organisation controls adds a second, separately "
    "auditable permission between a reader and the audit trail.",
    test_procedure="List every trail and inspect KmsKeyId.",
    pass_criteria="Every trail specifies a KMS key.",
    cis_reference="3.5",
    risk=Risk.LOW,
)
def cloudtrail_kms(ctx: AwsContext) -> Outcome:
    trails = _trails(ctx)
    exceptions = [
        Exception_(
            t["Name"], "Logs are not encrypted with a KMS key", t.get("HomeRegion", "global")
        )
        for t in trails
        if not t.get("KmsKeyId")
    ]
    evidence = {"trails": [{"name": t["Name"], "KmsKeyId": t.get("KmsKeyId")} for t in trails]}
    return conclude(exceptions, len(trails), evidence, noun="trails")


@control(
    control_id="LOG-04",
    title="AWS Config is recording in every region in scope",
    domain=DOMAIN,
    objective="A configuration history is what allows an auditor to show what a resource "
    "looked like on a given date, not only what it looks like today.",
    test_procedure="In each region in scope, list configuration recorders and their status.",
    pass_criteria="Each region has a recorder that is recording all supported resource types.",
    cis_reference="3.3",
    risk=Risk.MEDIUM,
    scope="regional",
)
def config_recording(ctx: AwsContext) -> Outcome:
    exceptions = []
    detail = {}
    for region in ctx.regions:
        cfg = ctx.client("config", region)
        recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
        statuses = {
            s["name"]: s.get("recording", False)
            for s in cfg.describe_configuration_recorder_status().get(
                "ConfigurationRecordersStatus", []
            )
        }
        detail[region] = {
            "recorders": [
                {
                    "name": r["name"],
                    "all_supported": r.get("recordingGroup", {}).get("allSupported", False),
                    "recording": statuses.get(r["name"], False),
                }
                for r in recorders
            ]
        }
        ok = any(r["all_supported"] and r["recording"] for r in detail[region]["recorders"])
        if not ok:
            reason = (
                "No configuration recorder exists"
                if not recorders
                else "Recorder exists but is stopped or not recording all resource types"
            )
            exceptions.append(Exception_("AWS Config", reason, region))
    return conclude(exceptions, len(ctx.regions), detail, noun="regions")
