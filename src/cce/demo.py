"""A demonstration against a simulated AWS account, so anyone can see the tool work
without an AWS account or credentials.

The simulated company, Northwind Retail, is fictional. Its account is built with moto,
an open source AWS simulator, and observed three times a week apart. Between
observations the configuration changes the way real environments do:

    Observation 1 (14 days ago)  baseline
    Observation 2 (7 days ago)   SSH opened to the internet for "temporary" debugging,
                                 CloudTrail log validation switched on, a certificate
                                 crosses into its 30 day warning window
    Observation 3 (today)        SSH rule removed, password policy strengthened,
                                 a user's direct permissions moved into a group

The workpaper should therefore show controls that drifted between checks, which is the
point of observing a period rather than taking one sample.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACCOUNT_ID = "123456789012"
REGION = "eu-west-2"


def _self_signed(common_name: str, not_before: datetime, not_after: datetime) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode(),
    )


def _backdate(
    user: str,
    today: datetime,
    *,
    created: int,
    key_rotated: int | None = None,
    last_login: int | None = None,
) -> None:
    """moto stamps everything with the real current time. Real environments have history,
    so dates are moved back (in days before today) to give the IAM checks something
    realistic to age. A last_login in the future of an earlier observation simply reads as
    recent activity."""
    from moto.iam.models import iam_backends

    record = iam_backends[ACCOUNT_ID]["global"].users[user]
    record.create_date = (today - timedelta(days=created)).replace(tzinfo=None)
    if last_login is not None:
        record.password_last_used = (today - timedelta(days=last_login)).replace(tzinfo=None)
    if key_rotated is not None:
        for key in record.access_keys:
            key.create_date = (today - timedelta(days=key_rotated)).replace(tzinfo=None)


def _tls_only_policy(bucket: str, extra: list[dict] | None = None) -> str:
    statements = [
        {
            "Sid": "DenyInsecureTransport",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }
    ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements + (extra or [])})


ALL_BLOCKED = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def build_baseline(session, today: datetime) -> dict:
    iam = session.client("iam")
    s3 = session.client("s3")
    ec2 = session.client("ec2")
    loc = {"LocationConstraint": REGION}

    # People and access
    admin_policy = iam.create_policy(
        PolicyName="NorthwindAdministrator",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )["Policy"]["Arn"]
    finance_policy = iam.create_policy(
        PolicyName="NorthwindFinanceRead",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [
                            "arn:aws:s3:::northwind-finance-exports",
                            "arn:aws:s3:::northwind-finance-exports/*",
                        ],
                    }
                ],
            }
        ),
    )["Policy"]["Arn"]
    iam.create_group(GroupName="Administrators")
    iam.attach_group_policy(GroupName="Administrators", PolicyArn=admin_policy)
    iam.create_group(GroupName="FinanceReadOnly")
    iam.attach_group_policy(GroupName="FinanceReadOnly", PolicyArn=finance_policy)

    iam.create_user(UserName="alice.admin")
    iam.add_user_to_group(UserName="alice.admin", GroupName="Administrators")
    iam.create_login_profile(UserName="alice.admin", Password="Demo-Only-Password-1!")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice.admin")["VirtualMFADevice"][
        "SerialNumber"
    ]
    iam.enable_mfa_device(
        UserName="alice.admin",
        SerialNumber=serial,
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )
    _backdate("alice.admin", today, created=400, last_login=1)

    iam.create_user(UserName="bob.finance")
    iam.create_login_profile(UserName="bob.finance", Password="Demo-Only-Password-2!")
    iam.attach_user_policy(UserName="bob.finance", PolicyArn=finance_policy)
    _backdate("bob.finance", today, created=300, last_login=3)

    iam.create_user(UserName="dave.contractor")
    iam.create_login_profile(UserName="dave.contractor", Password="Demo-Only-Password-3!")
    iam.add_user_to_group(UserName="dave.contractor", GroupName="FinanceReadOnly")
    _backdate("dave.contractor", today, created=120)

    iam.create_user(UserName="svc-reporting")
    iam.add_user_to_group(UserName="svc-reporting", GroupName="FinanceReadOnly")
    iam.create_access_key(UserName="svc-reporting")
    _backdate("svc-reporting", today, created=500, key_rotated=200)

    iam.update_account_password_policy(MinimumPasswordLength=8)

    # Logging
    s3.create_bucket(Bucket="northwind-cloudtrail-logs", CreateBucketConfiguration=loc)
    s3.put_public_access_block(
        Bucket="northwind-cloudtrail-logs", PublicAccessBlockConfiguration=ALL_BLOCKED
    )
    s3.put_bucket_policy(
        Bucket="northwind-cloudtrail-logs", Policy=_tls_only_policy("northwind-cloudtrail-logs")
    )
    trail = session.client("cloudtrail")
    trail.create_trail(
        Name="northwind-org-trail",
        S3BucketName="northwind-cloudtrail-logs",
        IsMultiRegionTrail=True,
        EnableLogFileValidation=False,
    )
    trail.start_logging(Name="northwind-org-trail")

    # Data
    s3.create_bucket(Bucket="northwind-finance-exports", CreateBucketConfiguration=loc)
    s3.put_public_access_block(
        Bucket="northwind-finance-exports", PublicAccessBlockConfiguration=ALL_BLOCKED
    )
    s3.put_bucket_policy(
        Bucket="northwind-finance-exports", Policy=_tls_only_policy("northwind-finance-exports")
    )
    s3.create_bucket(Bucket="northwind-public-assets", CreateBucketConfiguration=loc)

    # Keys and certificates
    kms = session.client("kms")
    finance_key = kms.create_key(Description="finance-exports")["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=finance_key)
    kms.create_key(Description="legacy-app")

    acm = session.client("acm")
    pem, key = _self_signed(
        "shop.northwind.example", today - timedelta(days=345), today + timedelta(days=20)
    )
    shop_cert = acm.import_certificate(Certificate=pem, PrivateKey=key)["CertificateArn"]
    pem, key = _self_signed(
        "api.northwind.example", today - timedelta(days=30), today + timedelta(days=335)
    )
    acm.import_certificate(Certificate=pem, PrivateKey=key)

    pem, key = _self_signed(
        "old-portal.northwind.example", today - timedelta(days=800), today - timedelta(days=60)
    )
    iam.upload_server_certificate(
        ServerCertificateName="old-portal-2024", CertificateBody=pem, PrivateKey=key
    )

    # Network and load balancing
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]
    subnets = [
        s["SubnetId"]
        for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc["VpcId"]]}])[
            "Subnets"
        ]
    ][:2]
    web_sg = ec2.create_security_group(
        GroupName="web-public", Description="Public web", VpcId=vpc["VpcId"]
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=web_sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
        ],
    )
    debug_sg = ec2.create_security_group(
        GroupName="temp-debug", Description="Engineer access", VpcId=vpc["VpcId"]
    )["GroupId"]

    elbv2 = session.client("elbv2")
    lb = elbv2.create_load_balancer(
        Name="northwind-shop", Subnets=subnets, SecurityGroups=[web_sg]
    )["LoadBalancers"][0]
    tg = elbv2.create_target_group(Name="shop-web", Protocol="HTTP", Port=80, VpcId=vpc["VpcId"])[
        "TargetGroups"
    ][0]
    forward = [{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}]
    elbv2.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"],
        Protocol="HTTPS",
        Port=443,
        Certificates=[{"CertificateArn": shop_cert}],
        SslPolicy="ELBSecurityPolicy-2016-08",
        DefaultActions=forward,
    )
    elbv2.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTP", Port=80, DefaultActions=forward
    )
    return {"debug_sg": debug_sg, "finance_policy": finance_policy}


def change_week_one(session, state: dict) -> list[str]:
    session.client("ec2").authorize_security_group_ingress(
        GroupId=state["debug_sg"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "temporary"}],
            }
        ],
    )
    session.client("cloudtrail").update_trail(
        Name="northwind-org-trail", EnableLogFileValidation=True
    )
    return [
        "SSH (22) opened to 0.0.0.0/0 on temp-debug for 'temporary' debugging",
        "CloudTrail log file validation enabled",
        "No change made, but shop.northwind.example is now inside its 30 day warning window",
    ]


def change_week_two(session, state: dict) -> list[str]:
    session.client("ec2").revoke_security_group_ingress(
        GroupId=state["debug_sg"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    iam = session.client("iam")
    iam.update_account_password_policy(MinimumPasswordLength=14, PasswordReusePrevention=24)
    iam.detach_user_policy(UserName="bob.finance", PolicyArn=state["finance_policy"])
    iam.add_user_to_group(UserName="bob.finance", GroupName="FinanceReadOnly")
    return [
        "SSH rule on temp-debug removed",
        "Password policy raised to 14 characters, last 24 remembered",
        "bob.finance's directly attached policy replaced by FinanceReadOnly group membership",
    ]


def run_demo(out: Path) -> int:
    try:
        import boto3
        from moto import mock_aws
    except ImportError:
        print("The demo needs the simulator: pip install 'cloud-control-evidence[demo]'")
        return 2

    from .cli import print_results
    from .context import AwsContext
    from .drift import changes
    from .evidence import load_runs, write_run
    from .registry import all_controls
    from .report import build_workpaper
    from .runner import run_controls

    # Fake credentials so nothing can ever reach a real account from the demo.
    for var, value in (
        ("AWS_ACCESS_KEY_ID", "demo"),
        ("AWS_SECRET_ACCESS_KEY", "demo"),
        ("AWS_SESSION_TOKEN", "demo"),
        ("AWS_DEFAULT_REGION", REGION),
    ):
        os.environ[var] = value
    os.environ.pop("AWS_PROFILE", None)

    evidence_root = out / "evidence"
    today = datetime.now(timezone.utc).replace(microsecond=0)
    schedule = [
        (today - timedelta(days=14), None),
        (today - timedelta(days=7), change_week_one),
        (today, change_week_two),
    ]

    with mock_aws():
        session = boto3.Session(region_name=REGION)
        state = build_baseline(session, today)
        for number, (observed_at, change) in enumerate(schedule, 1):
            print(
                f"\n=== Observation {number} of 3: {observed_at:%Y-%m-%d} "
                f"(simulated Northwind Retail account) ==="
            )
            if change:
                print("Changes made in the environment since the last observation:")
                for line in change(session, state):
                    print(f"  * {line}")
                print()
            ctx = AwsContext(session=session, regions=[REGION], now=observed_at, poll_interval=0)
            results = run_controls(ctx, all_controls())
            run_dir = write_run(results, ctx, evidence_root)
            print_results(results)
            print(f"\n  Evidence: {run_dir}")

    runs = load_runs(evidence_root)
    print("\n=== Drift detected across the period ===")
    for c in changes(runs):
        print(f"  {c.to_run}  {c.control_id}  {c.describe()}")
    workpaper = build_workpaper(
        runs,
        out / "northwind-demo-workpaper.xlsx",
        title="AWS Control Evidence Workpaper (DEMO, simulated account)",
    )
    print(f"\nWorkpaper: {workpaper}")
    print(f"Verify the evidence yourself: cd {runs[-1].path} && sha256sum -c SHA256SUMS")
    return 0
