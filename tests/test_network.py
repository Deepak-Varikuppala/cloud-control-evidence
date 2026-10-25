from __future__ import annotations

import pytest

from cce.checks.network import exposed_admin_ports
from cce.models import Status


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}, [22]),
        ({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}, [22, 3389]),
        ({"IpProtocol": "tcp", "FromPort": 3000, "ToPort": 4000}, [3389]),
        ({"IpProtocol": "-1"}, [22, 3389]),
        ({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}, []),
        ({"IpProtocol": "udp", "FromPort": 0, "ToPort": 65535}, []),
        ({"IpProtocol": "6", "FromPort": 22, "ToPort": 22}, [22]),
    ],
)
def test_exposed_admin_ports(rule, expected):
    assert exposed_admin_ports(rule, (22, 3389)) == expected


def _group(ec2, name, rules):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    if rules:
        ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=rules)
    return gid


def test_ssh_from_internet_is_an_exception(aws, make_ctx, check):
    ec2 = aws.client("ec2")
    _group(
        ec2,
        "web",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    _group(
        ec2,
        "office-ssh",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "203.0.113.0/24"}],
            }
        ],
    )
    assert check("NET-01", make_ctx()).status is Status.PASS

    bad = _group(
        ec2,
        "debug",
        [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
    )
    out = check("NET-01", make_ctx())
    assert out.status is Status.FAIL
    assert len(out.exceptions) == 1
    assert out.exceptions[0].resource.startswith(bad)
    assert "::/0" in out.exceptions[0].detail


def test_admin_ports_are_configurable(aws, make_ctx, check):
    ec2 = aws.client("ec2")
    _group(
        ec2,
        "db",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    assert check("NET-01", make_ctx()).status is Status.PASS
    assert check("NET-01", make_ctx(admin_ports=(22, 3389, 5432))).status is Status.FAIL


def test_default_group_with_rules_fails_and_empty_passes(aws, make_ctx, check):
    ec2 = aws.client("ec2")
    out = check("NET-02", make_ctx())
    assert out.status is Status.FAIL
    default = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}])[
        "SecurityGroups"
    ][0]
    if default["IpPermissions"]:
        ec2.revoke_security_group_ingress(
            GroupId=default["GroupId"], IpPermissions=default["IpPermissions"]
        )
    ec2.revoke_security_group_egress(
        GroupId=default["GroupId"], IpPermissions=default["IpPermissionsEgress"]
    )
    assert check("NET-02", make_ctx()).status is Status.PASS
