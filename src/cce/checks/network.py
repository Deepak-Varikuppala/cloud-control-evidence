"""Network: whether administrative access is exposed to the internet."""

from __future__ import annotations

from ..context import AwsContext
from ..models import Exception_, Outcome, Risk
from ..registry import control
from . import conclude

DOMAIN = "Network security"
WORLD = {"0.0.0.0/0", "::/0"}


def _security_groups(ctx: AwsContext, region: str) -> list[dict]:
    paginator = ctx.client("ec2", region).get_paginator("describe_security_groups")
    return [g for page in paginator.paginate() for g in page["SecurityGroups"]]


def _open_sources(permission: dict) -> list[str]:
    return [r["CidrIp"] for r in permission.get("IpRanges", []) if r.get("CidrIp") in WORLD] + [
        r["CidrIpv6"] for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") in WORLD
    ]


def exposed_admin_ports(permission: dict, admin_ports: tuple[int, ...]) -> list[int]:
    """Which administrative ports a single ingress rule exposes. A rule for all protocols
    ("-1") exposes every port, including the administrative ones."""
    protocol = str(permission.get("IpProtocol"))
    if protocol == "-1":
        return list(admin_ports)
    if protocol not in ("tcp", "6"):
        return []
    low, high = permission.get("FromPort", 0), permission.get("ToPort", 65535)
    return [p for p in admin_ports if low <= p <= high]


@control(
    control_id="NET-01",
    title="No security group allows administrative ports from the internet",
    domain=DOMAIN,
    objective="SSH and RDP open to the whole internet are scanned and brute forced within "
    "minutes of being exposed.",
    test_procedure="In each region in scope, list every security group and inspect each ingress "
    "rule for a source of 0.0.0.0/0 or ::/0 whose port range covers an administrative port "
    "(default 22 and 3389), or that allows all protocols.",
    pass_criteria="No ingress rule exposes an administrative port to the internet.",
    cis_reference="5.2, 5.3",
    risk=Risk.HIGH,
    scope="regional",
)
def no_admin_ports_open(ctx: AwsContext) -> Outcome:
    ports = ctx.thresholds.admin_ports
    population = 0
    exceptions = []
    detail = []
    for region in ctx.regions:
        for group in _security_groups(ctx, region):
            population += 1
            for perm in group.get("IpPermissions", []):
                sources = _open_sources(perm)
                exposed = exposed_admin_ports(perm, ports) if sources else []
                if exposed:
                    label = f"{group['GroupId']} ({group.get('GroupName', '')})"
                    exceptions.append(
                        Exception_(
                            label,
                            f"Port(s) {', '.join(map(str, exposed))} open to {', '.join(sources)}",
                            region,
                        )
                    )
                    detail.append(
                        {
                            "region": region,
                            "group_id": group["GroupId"],
                            "group_name": group.get("GroupName"),
                            "rule": perm,
                        }
                    )
    return conclude(
        exceptions,
        population,
        {"admin_ports": list(ports), "offending_rules": detail},
        noun="security groups",
    )


@control(
    control_id="NET-02",
    title="Default security groups restrict all traffic",
    domain=DOMAIN,
    objective="Resources launched without an explicit security group fall into the default "
    "one. If it allows traffic, they are reachable without anyone having decided they should be.",
    test_procedure="In each region in scope, find every security group named 'default' and "
    "inspect its inbound and outbound rules.",
    pass_criteria="Every default security group has no inbound and no outbound rules.",
    cis_reference="5.4",
    risk=Risk.LOW,
    scope="regional",
)
def default_groups_restricted(ctx: AwsContext) -> Outcome:
    exceptions = []
    detail = []
    population = 0
    for region in ctx.regions:
        for group in _security_groups(ctx, region):
            if group.get("GroupName") != "default":
                continue
            population += 1
            inbound = len(group.get("IpPermissions", []))
            outbound = len(group.get("IpPermissionsEgress", []))
            detail.append(
                {
                    "region": region,
                    "group_id": group["GroupId"],
                    "vpc_id": group.get("VpcId"),
                    "inbound_rules": inbound,
                    "outbound_rules": outbound,
                }
            )
            if inbound or outbound:
                exceptions.append(
                    Exception_(
                        f"{group['GroupId']} (default, {group.get('VpcId')})",
                        f"{inbound} inbound and {outbound} outbound rule(s)",
                        region,
                    )
                )
    return conclude(
        exceptions, population, {"default_groups": detail}, noun="default security groups"
    )
