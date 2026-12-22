# Control matrix

Generated from the control definitions in `src/cce/checks/` with `cce controls --markdown --detailed`. Do not edit by hand.

CIS references are to the CIS Amazon Web Services Foundations Benchmark v3.0.0. Recommendation numbers change between benchmark versions, so check each reference against the version your organisation has adopted before relying on it.

## Summary

| ID | Control | Risk | CIS | Scope | Pass criteria |
|---|---|---|---|---|---|
| IAM-01 | Root user has no access keys | High | 1.4 | global | AccountAccessKeysPresent is 0. |
| IAM-02 | Root user has MFA enabled | High | 1.5 | global | AccountMFAEnabled is 1. |
| IAM-03 | Password policy requires a minimum length | Medium | 1.8 | global | A password policy exists and MinimumPasswordLength is at least the threshold (default 14). |
| IAM-04 | Password policy prevents password reuse | Low | 1.9 | global | PasswordReusePrevention is at least the threshold (default 24). |
| IAM-05 | MFA is enabled for every user with console access | High | 1.10 | global | Every user with password_enabled = true has mfa_active = true. |
| IAM-06 | Credentials unused for the threshold period are disabled | Medium | 1.12 | global | No enabled credential has gone unused for the threshold or longer (default 45 days). |
| IAM-07 | Access keys are rotated within the threshold period | Medium | 1.14 | global | No active access key is older than the threshold (default 90 days). |
| IAM-08 | Users receive permissions only through groups | Medium | 1.15 | global | No user has a directly attached managed policy or an inline policy. |
| IAM-09 | The root user is not used for everyday tasks | High | 1.7 | global | The root user has not signed in or used an access key in the last 30 days. |
| LOG-01 | CloudTrail records management activity in every region | High | 3.1 | global | At least one trail is multi-region, is currently logging, and records both read and write management events. |
| LOG-02 | CloudTrail log file validation is enabled | Medium | 3.2 | global | Every trail has log file validation enabled. |
| LOG-03 | CloudTrail logs are encrypted with a customer managed KMS key | Low | 3.5 | global | Every trail specifies a KMS key. |
| LOG-04 | AWS Config is recording in every region in scope | Medium | 3.3 | regional | Each region has a recorder that is recording all supported resource types. |
| DAT-01 | S3 Block Public Access is enabled at account level | High | 2.1.4 | global | All four settings are enabled. |
| DAT-02 | Every S3 bucket blocks public access | High | 2.1.4 | global | Every bucket is protected by bucket or account level Block Public Access. |
| DAT-03 | S3 bucket policies deny requests that do not use TLS | Medium | 2.1.1 | global | Every bucket has a policy that denies requests not made over TLS. |
| DAT-04 | EBS encryption by default is enabled in every region in scope | Medium | 2.2.1 | regional | EbsEncryptionByDefault is true in every region. |
| NET-01 | No security group allows administrative ports from the internet | High | 5.2, 5.3 | regional | No ingress rule exposes an administrative port to the internet. |
| NET-02 | Default security groups restrict all traffic | Low | 5.4 | regional | Every default security group has no inbound and no outbound rules. |
| CRY-01 | Customer managed KMS keys have automatic rotation enabled | Medium | 3.6 | regional | Every key in the population has KeyRotationEnabled = true. |
| CRY-02 | ACM certificates are not expired or close to expiry | Medium | None (supplementary) | regional | No certificate is expired, and none expires within the warning window (default 30 days). |
| CRY-03 | Expired IAM server certificates have been removed | Low | 1.19 | global | No stored server certificate has expired. |
| CRY-04 | Load balancers only offer TLS 1.2 or later | Medium | None (supplementary) | regional | Every encrypted listener allows only approved protocols (default TLS 1.2 and 1.3), and every HTTP listener redirects to HTTPS. |
| CRY-05 | Public endpoints present a valid certificate over modern TLS | Medium | None (supplementary) | global | Every endpoint verifies, negotiates an approved protocol, is outside the certificate warning window, and refuses TLS 1.0 and 1.1. |

## Identity and access

### IAM-01: Root user has no access keys

**Risk:** High  
**CIS reference:** 1.4  
**Scope:** account wide

**Control objective.** The root user cannot be restricted by IAM policy, so programmatic keys for it would give unrestricted, hard to trace access to the whole account.

**Test procedure.** Read the IAM account summary and inspect AccountAccessKeysPresent.

**Pass criteria.** AccountAccessKeysPresent is 0.

### IAM-02: Root user has MFA enabled

**Risk:** High  
**CIS reference:** 1.5  
**Scope:** account wide

**Control objective.** A password alone is not sufficient protection for the most privileged identity in the account.

**Test procedure.** Read the IAM account summary and inspect AccountMFAEnabled.

**Pass criteria.** AccountMFAEnabled is 1.

### IAM-03: Password policy requires a minimum length

**Risk:** Medium  
**CIS reference:** 1.8  
**Scope:** account wide

**Control objective.** Short passwords are quicker to guess or crack, weakening every console login.

**Test procedure.** Read the account password policy and compare MinimumPasswordLength with the configured threshold.

**Pass criteria.** A password policy exists and MinimumPasswordLength is at least the threshold (default 14).

### IAM-04: Password policy prevents password reuse

**Risk:** Low  
**CIS reference:** 1.9  
**Scope:** account wide

**Control objective.** Allowing old passwords to be reused undoes the benefit of changing them after a suspected compromise.

**Test procedure.** Read the account password policy and compare PasswordReusePrevention with the configured threshold.

**Pass criteria.** PasswordReusePrevention is at least the threshold (default 24).

### IAM-05: MFA is enabled for every user with console access

**Risk:** High  
**CIS reference:** 1.10  
**Scope:** account wide

**Control objective.** A stolen or phished password should not on its own be enough to sign in to the console.

**Test procedure.** Generate the IAM credential report. Population: every IAM user with a console password. Exception: any of them without an active MFA device.

**Pass criteria.** Every user with password_enabled = true has mfa_active = true.

### IAM-06: Credentials unused for the threshold period are disabled

**Risk:** Medium  
**CIS reference:** 1.12  
**Scope:** account wide

**Control objective.** Dormant credentials belong to people or systems no longer using them, and are the ones least likely to be noticed if misused.

**Test procedure.** Generate the IAM credential report. Population: every enabled console password and every active access key. For each, take the last used date, or the creation or rotation date if it has never been used, and calculate its age at the time of the test.

**Pass criteria.** No enabled credential has gone unused for the threshold or longer (default 45 days).

### IAM-07: Access keys are rotated within the threshold period

**Risk:** Medium  
**CIS reference:** 1.14  
**Scope:** account wide

**Control objective.** The longer a key lives, the more places it may have been copied to and the longer a leaked key stays useful.

**Test procedure.** Generate the IAM credential report. Population: every active access key. Calculate the age of each from access_key_N_last_rotated.

**Pass criteria.** No active access key is older than the threshold (default 90 days).

### IAM-08: Users receive permissions only through groups

**Risk:** Medium  
**CIS reference:** 1.15  
**Scope:** account wide

**Control objective.** Permissions granted directly to individuals are hard to review and are often left behind when people change roles, which undermines access reviews and segregation of duties.

**Test procedure.** List every IAM user, then list the managed policies attached to and the inline policies embedded in each one.

**Pass criteria.** No user has a directly attached managed policy or an inline policy.

### IAM-09: The root user is not used for everyday tasks

**Risk:** High  
**CIS reference:** 1.7  
**Scope:** account wide

**Control objective.** The root user has unrestricted access that no policy can limit, and its actions cannot be traced to a named person. It should be locked away and used only for the few tasks that need it, so any recent use is worth explaining.

**Test procedure.** Generate the IAM credential report and read the root user's row: the date its password was last used and the date each of its access keys was last used. Compare each date with the time of the test.

**Pass criteria.** The root user has not signed in or used an access key in the last 30 days.

## Logging and monitoring

### LOG-01: CloudTrail records management activity in every region

**Risk:** High  
**CIS reference:** 3.1  
**Scope:** account wide

**Control objective.** Without an account wide audit trail, changes to access, configuration and data cannot be attributed to anyone, and an incident cannot be reconstructed.

**Test procedure.** List every trail, including multi-region trails created in other regions. For each, read its status and event selectors.

**Pass criteria.** At least one trail is multi-region, is currently logging, and records both read and write management events.

### LOG-02: CloudTrail log file validation is enabled

**Risk:** Medium  
**CIS reference:** 3.2  
**Scope:** account wide

**Control objective.** Logs are only useful as evidence if it can be shown they have not been altered or deleted after delivery.

**Test procedure.** List every trail and inspect LogFileValidationEnabled.

**Pass criteria.** Every trail has log file validation enabled.

### LOG-03: CloudTrail logs are encrypted with a customer managed KMS key

**Risk:** Low  
**CIS reference:** 3.5  
**Scope:** account wide

**Control objective.** Encrypting logs with a key the organisation controls adds a second, separately auditable permission between a reader and the audit trail.

**Test procedure.** List every trail and inspect KmsKeyId.

**Pass criteria.** Every trail specifies a KMS key.

### LOG-04: AWS Config is recording in every region in scope

**Risk:** Medium  
**CIS reference:** 3.3  
**Scope:** tested in every region in scope

**Control objective.** A configuration history is what allows an auditor to show what a resource looked like on a given date, not only what it looks like today.

**Test procedure.** In each region in scope, list configuration recorders and their status.

**Pass criteria.** Each region has a recorder that is recording all supported resource types.

## Data protection

### DAT-01: S3 Block Public Access is enabled at account level

**Risk:** High  
**CIS reference:** 2.1.4  
**Scope:** account wide

**Control objective.** An account wide guardrail stops any single bucket, including ones created in future, from being made public by mistake.

**Test procedure.** Read the account level S3 Public Access Block configuration.

**Pass criteria.** All four settings are enabled.

### DAT-02: Every S3 bucket blocks public access

**Risk:** High  
**CIS reference:** 2.1.4  
**Scope:** account wide

**Control objective.** Publicly readable buckets are one of the most common causes of cloud data exposure.

**Test procedure.** List every bucket and read its Public Access Block configuration. A bucket is treated as protected if either its own settings or the account level settings have all four options enabled.

**Pass criteria.** Every bucket is protected by bucket or account level Block Public Access.

### DAT-03: S3 bucket policies deny requests that do not use TLS

**Risk:** Medium  
**CIS reference:** 2.1.1  
**Scope:** account wide

**Control objective.** Data requested over plain HTTP can be read or altered in transit.

**Test procedure.** List every bucket and read its bucket policy. Look for a Deny statement for all principals and all S3 actions, conditioned on aws:SecureTransport being false or on s3:TlsVersion being below 1.2.

**Pass criteria.** Every bucket has a policy that denies requests not made over TLS.

### DAT-04: EBS encryption by default is enabled in every region in scope

**Risk:** Medium  
**CIS reference:** 2.2.1  
**Scope:** tested in every region in scope

**Control objective.** Default encryption means new volumes and snapshots are protected even when the person creating them forgets to ask for it.

**Test procedure.** In each region in scope, read the EBS encryption by default setting.

**Pass criteria.** EbsEncryptionByDefault is true in every region.

## Network security

### NET-01: No security group allows administrative ports from the internet

**Risk:** High  
**CIS reference:** 5.2, 5.3  
**Scope:** tested in every region in scope

**Control objective.** SSH and RDP open to the whole internet are scanned and brute forced within minutes of being exposed.

**Test procedure.** In each region in scope, list every security group and inspect each ingress rule for a source of 0.0.0.0/0 or ::/0 whose port range covers an administrative port (default 22 and 3389), or that allows all protocols.

**Pass criteria.** No ingress rule exposes an administrative port to the internet.

### NET-02: Default security groups restrict all traffic

**Risk:** Low  
**CIS reference:** 5.4  
**Scope:** tested in every region in scope

**Control objective.** Resources launched without an explicit security group fall into the default one. If it allows traffic, they are reachable without anyone having decided they should be.

**Test procedure.** In each region in scope, find every security group named 'default' and inspect its inbound and outbound rules.

**Pass criteria.** Every default security group has no inbound and no outbound rules.

## Cryptography

### CRY-01: Customer managed KMS keys have automatic rotation enabled

**Risk:** Medium  
**CIS reference:** 3.6  
**Scope:** tested in every region in scope

**Control objective.** Rotating key material limits how much data any single version of a key protects, and how long a compromised version stays useful.

**Test procedure.** In each region in scope, list every KMS key. Population: enabled, customer managed, symmetric keys. Read the rotation status of each.

**Pass criteria.** Every key in the population has KeyRotationEnabled = true.

### CRY-02: ACM certificates are not expired or close to expiry

**Risk:** Medium  
**CIS reference:** None (supplementary)  
**Scope:** tested in every region in scope

**Control objective.** An expired certificate causes an outage or teaches users to click through browser warnings. Catching it early turns an incident into routine maintenance.

**Test procedure.** In each region in scope, list every ACM certificate and read its expiry date and status. Calculate days remaining at the time of the test.

**Pass criteria.** No certificate is expired, and none expires within the warning window (default 30 days).

### CRY-03: Expired IAM server certificates have been removed

**Risk:** Low  
**CIS reference:** 1.19  
**Scope:** account wide

**Control objective.** An expired certificate left in IAM can be attached to a load balancer by mistake, and shows that certificate housekeeping is not being performed.

**Test procedure.** List every server certificate stored in IAM and compare its expiration date with the time of the test.

**Pass criteria.** No stored server certificate has expired.

### CRY-04: Load balancers only offer TLS 1.2 or later

**Risk:** Medium  
**CIS reference:** None (supplementary)  
**Scope:** tested in every region in scope

**Control objective.** TLS 1.0 and 1.1 have known weaknesses and are no longer accepted by current standards. Plain HTTP that is not redirected sends data unencrypted.

**Test procedure.** In each region in scope, list every Application and Network Load Balancer and its listeners. For HTTPS and TLS listeners, look up the protocols allowed by the attached security policy. For HTTP listeners, check whether the default action redirects to HTTPS.

**Pass criteria.** Every encrypted listener allows only approved protocols (default TLS 1.2 and 1.3), and every HTTP listener redirects to HTTPS.

### CRY-05: Public endpoints present a valid certificate over modern TLS

**Risk:** Medium  
**CIS reference:** None (supplementary)  
**Scope:** account wide

**Control objective.** Configuration says what should be served; this tests what a client actually receives, which is the operating effectiveness of the controls above.

**Test procedure.** Connect to each endpoint passed with --endpoint as an ordinary client would. Verify the certificate chain and hostname, record the negotiated protocol and the days until expiry, then attempt separate handshakes offering only TLS 1.0 and only TLS 1.1.

**Pass criteria.** Every endpoint verifies, negotiates an approved protocol, is outside the certificate warning window, and refuses TLS 1.0 and 1.1.
