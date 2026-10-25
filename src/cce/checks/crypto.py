"""Cryptography: keys, certificates and the TLS actually offered to clients."""

from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from ..context import AwsContext
from ..models import Exception_, Outcome, Risk
from ..registry import control
from ..tls_probe import probe
from . import conclude

DOMAIN = "Cryptography"


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


@control(
    control_id="CRY-01",
    title="Customer managed KMS keys have automatic rotation enabled",
    domain=DOMAIN,
    objective="Rotating key material limits how much data any single version of a key "
    "protects, and how long a compromised version stays useful.",
    test_procedure="In each region in scope, list every KMS key. Population: enabled, "
    "customer managed, symmetric keys. Read the rotation status of each.",
    pass_criteria="Every key in the population has KeyRotationEnabled = true.",
    cis_reference="3.6",
    risk=Risk.MEDIUM,
    scope="regional",
)
def kms_rotation(ctx: AwsContext) -> Outcome:
    exceptions = []
    detail = []
    for region in ctx.regions:
        kms = ctx.client("kms", region)
        for page in kms.get_paginator("list_keys").paginate():
            for key in page["Keys"]:
                meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
                if (
                    meta.get("KeyManager") != "CUSTOMER"
                    or meta.get("KeyState") != "Enabled"
                    or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
                ):
                    continue
                rotating = kms.get_key_rotation_status(KeyId=key["KeyId"])["KeyRotationEnabled"]
                detail.append(
                    {
                        "region": region,
                        "key_id": key["KeyId"],
                        "description": meta.get("Description", ""),
                        "rotation_enabled": rotating,
                    }
                )
                if not rotating:
                    label = key["KeyId"]
                    if meta.get("Description"):
                        label += f" ({meta['Description']})"
                    exceptions.append(Exception_(label, "Automatic rotation is disabled", region))
    return conclude(exceptions, len(detail), {"keys": detail}, noun="customer managed keys")


@control(
    control_id="CRY-02",
    title="ACM certificates are not expired or close to expiry",
    domain=DOMAIN,
    objective="An expired certificate causes an outage or teaches users to click through "
    "browser warnings. Catching it early turns an incident into routine maintenance.",
    test_procedure="In each region in scope, list every ACM certificate and read its expiry "
    "date and status. Calculate days remaining at the time of the test.",
    pass_criteria="No certificate is expired, and none expires within the warning window "
    "(default 30 days).",
    cis_reference="None (supplementary)",
    risk=Risk.MEDIUM,
    scope="regional",
)
def acm_expiry(ctx: AwsContext) -> Outcome:
    warn = ctx.thresholds.certificate_warning_days
    exceptions = []
    detail = []
    for region in ctx.regions:
        acm = ctx.client("acm", region)
        for page in acm.get_paginator("list_certificates").paginate():
            for summary in page["CertificateSummaryList"]:
                cert = acm.describe_certificate(CertificateArn=summary["CertificateArn"])[
                    "Certificate"
                ]
                not_after = cert.get("NotAfter")
                remaining = (_as_utc(not_after) - ctx.now).days if not_after else None
                domain = cert.get("DomainName", summary["CertificateArn"])
                detail.append(
                    {
                        "region": region,
                        "domain": domain,
                        "arn": summary["CertificateArn"],
                        "status": cert.get("Status"),
                        "not_after": not_after,
                        "days_remaining": remaining,
                        "in_use_by": cert.get("InUseBy", []),
                    }
                )
                if cert.get("Status") == "EXPIRED" or (remaining is not None and remaining < 0):
                    exceptions.append(Exception_(domain, "Certificate has expired", region))
                elif remaining is not None and remaining <= warn:
                    exceptions.append(Exception_(domain, f"Expires in {remaining} days", region))
    return conclude(
        exceptions,
        len(detail),
        {"warning_days": warn, "certificates": detail},
        noun="certificates",
    )


@control(
    control_id="CRY-03",
    title="Expired IAM server certificates have been removed",
    domain=DOMAIN,
    objective="An expired certificate left in IAM can be attached to a load balancer by "
    "mistake, and shows that certificate housekeeping is not being performed.",
    test_procedure="List every server certificate stored in IAM and compare its expiration "
    "date with the time of the test.",
    pass_criteria="No stored server certificate has expired.",
    cis_reference="1.19",
    risk=Risk.LOW,
)
def iam_server_certificates(ctx: AwsContext) -> Outcome:
    iam = ctx.client("iam")
    certs = [
        c
        for page in iam.get_paginator("list_server_certificates").paginate()
        for c in page["ServerCertificateMetadataList"]
    ]
    exceptions = []
    detail = []
    for c in certs:
        expiry = _as_utc(c["Expiration"])
        detail.append({"name": c["ServerCertificateName"], "expiration": expiry})
        if expiry < ctx.now:
            exceptions.append(
                Exception_(
                    c["ServerCertificateName"], f"Expired {(ctx.now - expiry).days} days ago"
                )
            )
    return conclude(
        exceptions, len(certs), {"server_certificates": detail}, noun="IAM server certificates"
    )


def _policy_protocols(elbv2, policy: str) -> list[str] | None:
    try:
        policies = elbv2.describe_ssl_policies(Names=[policy])["SslPolicies"]
    except ClientError:
        return None
    return policies[0].get("SslProtocols", []) if policies else None


def _redirects_to_https(listener: dict) -> bool:
    for action in listener.get("DefaultActions", []):
        cfg = action.get("RedirectConfig") or {}
        if action.get("Type") == "redirect" and cfg.get("Protocol") == "HTTPS":
            return True
    return False


@control(
    control_id="CRY-04",
    title="Load balancers only offer TLS 1.2 or later",
    domain=DOMAIN,
    objective="TLS 1.0 and 1.1 have known weaknesses and are no longer accepted by current "
    "standards. Plain HTTP that is not redirected sends data unencrypted.",
    test_procedure="In each region in scope, list every Application and Network Load Balancer "
    "and its listeners. For HTTPS and TLS listeners, look up the protocols allowed by the "
    "attached security policy. For HTTP listeners, check whether the default action redirects "
    "to HTTPS.",
    pass_criteria="Every encrypted listener allows only approved protocols (default TLS 1.2 "
    "and 1.3), and every HTTP listener redirects to HTTPS.",
    cis_reference="None (supplementary)",
    risk=Risk.MEDIUM,
    scope="regional",
)
def elb_tls_policies(ctx: AwsContext) -> Outcome:
    approved = set(ctx.thresholds.approved_tls_protocols)
    exceptions = []
    detail = []
    for region in ctx.regions:
        elbv2 = ctx.client("elbv2", region)
        for page in elbv2.get_paginator("describe_load_balancers").paginate():
            for lb in page["LoadBalancers"]:
                listeners = elbv2.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])[
                    "Listeners"
                ]
                for listener in listeners:
                    proto = listener.get("Protocol")
                    label = f"{lb['LoadBalancerName']}:{listener.get('Port')}"
                    row = {
                        "region": region,
                        "listener": label,
                        "protocol": proto,
                        "ssl_policy": listener.get("SslPolicy"),
                    }
                    if proto in ("HTTPS", "TLS"):
                        allowed = _policy_protocols(elbv2, listener.get("SslPolicy", ""))
                        row["allowed_protocols"] = allowed
                        if allowed is None:
                            exceptions.append(
                                Exception_(
                                    label,
                                    f"Could not resolve policy {listener.get('SslPolicy')}",
                                    region,
                                )
                            )
                        elif set(allowed) - approved:
                            weak = sorted(set(allowed) - approved)
                            exceptions.append(
                                Exception_(
                                    label,
                                    f"Policy {listener.get('SslPolicy')} allows {', '.join(weak)}",
                                    region,
                                )
                            )
                    elif proto == "HTTP":
                        row["redirects_to_https"] = _redirects_to_https(listener)
                        if not row["redirects_to_https"]:
                            exceptions.append(
                                Exception_(
                                    label, "Plain HTTP listener does not redirect to HTTPS", region
                                )
                            )
                    else:
                        continue
                    detail.append(row)
    return conclude(
        exceptions,
        len(detail),
        {"approved_protocols": sorted(approved), "listeners": detail},
        noun="listeners",
    )


@control(
    control_id="CRY-05",
    title="Public endpoints present a valid certificate over modern TLS",
    domain=DOMAIN,
    objective="Configuration says what should be served; this tests what a client actually "
    "receives, which is the operating effectiveness of the controls above.",
    test_procedure="Connect to each endpoint passed with --endpoint as an ordinary client would. "
    "Verify the certificate chain and hostname, record the negotiated protocol and the days "
    "until expiry, then attempt separate handshakes offering only TLS 1.0 and only TLS 1.1.",
    pass_criteria="Every endpoint verifies, negotiates an approved protocol, is outside the "
    "certificate warning window, and refuses TLS 1.0 and 1.1.",
    cis_reference="None (supplementary)",
    risk=Risk.MEDIUM,
)
def endpoint_tls(ctx: AwsContext) -> Outcome:
    approved = set(ctx.thresholds.approved_tls_protocols)
    warn = ctx.thresholds.certificate_warning_days
    exceptions = []
    results = []
    for endpoint in ctx.endpoints:
        r = probe(endpoint, now=ctx.now)
        results.append(r.to_dict())
        if not r.reachable or not r.verified:
            exceptions.append(Exception_(r.endpoint, r.error or "Not reachable", "external"))
            continue
        problems = []
        if r.negotiated_version not in approved:
            problems.append(f"negotiated {r.negotiated_version}")
        if r.days_remaining is not None and r.days_remaining <= warn:
            problems.append(f"certificate expires in {r.days_remaining} days")
        accepted = [v for v, ok in r.legacy_accepted.items() if ok]
        if accepted:
            problems.append(f"accepts {', '.join(accepted)}")
        if problems:
            exceptions.append(Exception_(r.endpoint, "; ".join(problems), "external"))
    return conclude(exceptions, len(ctx.endpoints), {"probes": results}, noun="endpoints")
