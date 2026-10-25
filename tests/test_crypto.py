from __future__ import annotations

from datetime import timedelta

from conftest import days_ago, days_ahead

from cce.demo import _self_signed
from cce.models import Status


def test_kms_rotation(aws, make_ctx, check):
    kms = aws.client("kms")
    rotating = kms.create_key(Description="rotating")["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=rotating)
    kms.create_key(Description="static")
    disabled = kms.create_key(Description="disabled")["KeyMetadata"]["KeyId"]
    kms.disable_key(KeyId=disabled)  # outside the population
    out = check("CRY-01", make_ctx())
    assert out.status is Status.FAIL
    assert out.population == 2
    assert "static" in out.exceptions[0].resource


def test_no_customer_keys_is_not_applicable(aws, make_ctx, check):
    assert check("CRY-01", make_ctx()).status is Status.NOT_APPLICABLE


def _import(acm, name, not_after):
    pem, key = _self_signed(name, not_after - timedelta(days=365), not_after)
    return acm.import_certificate(Certificate=pem, PrivateKey=key)["CertificateArn"]


def test_certificate_expiry_window(aws, make_ctx, check):
    acm = aws.client("acm")
    _import(acm, "fine.example", days_ahead(200))
    _import(acm, "soon.example", days_ahead(10))
    out = check("CRY-02", make_ctx())
    assert out.status is Status.FAIL
    assert [(e.resource, e.detail) for e in out.exceptions] == [
        ("soon.example", "Expires in 9 days")
    ]
    # With a shorter warning window, a 10 day certificate is acceptable.
    assert check("CRY-02", make_ctx(certificate_warning_days=7)).status is Status.PASS


def test_expired_certificate(aws, make_ctx, check):
    _import(aws.client("acm"), "old.example", days_ahead(5))
    out = check("CRY-02", make_ctx(now=days_ahead(10)))
    assert out.exceptions[0].detail == "Certificate has expired"


def test_iam_server_certificates(aws, make_ctx, check):
    assert check("CRY-03", make_ctx()).status is Status.NOT_APPLICABLE
    pem, key = _self_signed("legacy.example", days_ago(500), days_ago(30))
    aws.client("iam").upload_server_certificate(
        ServerCertificateName="legacy", CertificateBody=pem, PrivateKey=key
    )
    out = check("CRY-03", make_ctx())
    assert out.status is Status.FAIL
    assert out.exceptions[0].resource == "legacy"


def _load_balancer(aws):
    ec2, elbv2 = aws.client("ec2"), aws.client("elbv2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    subnets = [
        s["SubnetId"]
        for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]
    ][:2]
    lb = elbv2.create_load_balancer(Name="lb", Subnets=subnets)["LoadBalancers"][0]
    tg = elbv2.create_target_group(Name="tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][
        0
    ]
    cert = _import(aws.client("acm"), "lb.example", days_ahead(300))
    return elbv2, lb["LoadBalancerArn"], tg["TargetGroupArn"], cert


def test_load_balancer_tls_policies(aws, make_ctx, check):
    elbv2, lb, tg, cert = _load_balancer(aws)
    forward = [{"Type": "forward", "TargetGroupArn": tg}]
    elbv2.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTPS",
        Port=443,
        Certificates=[{"CertificateArn": cert}],
        SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06",
        DefaultActions=forward,
    )
    elbv2.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[
            {
                "Type": "redirect",
                "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"},
            }
        ],
    )
    assert check("CRY-04", make_ctx()).status is Status.PASS

    elbv2.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTPS",
        Port=8443,
        Certificates=[{"CertificateArn": cert}],
        SslPolicy="ELBSecurityPolicy-2016-08",
        DefaultActions=forward,
    )
    elbv2.create_listener(LoadBalancerArn=lb, Protocol="HTTP", Port=8080, DefaultActions=forward)
    out = check("CRY-04", make_ctx())
    assert out.status is Status.FAIL
    details = {e.resource: e.detail for e in out.exceptions}
    assert "TLSv1, TLSv1.1" in details["lb:8443"]
    assert "does not redirect" in details["lb:8080"]
    assert out.population == 4


def test_endpoint_check_is_not_applicable_without_endpoints(aws, make_ctx, check):
    assert check("CRY-05", make_ctx()).status is Status.NOT_APPLICABLE
