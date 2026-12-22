# Cloud Control Evidence

[![CI](https://github.com/Deepak-Varikuppala/cloud-control-evidence/actions/workflows/ci.yml/badge.svg)](https://github.com/Deepak-Varikuppala/cloud-control-evidence/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20to%203.13-blue)
![Licence](https://img.shields.io/badge/licence-MIT-green)

Automated, re-performable control evidence for AWS, written the way an IT auditor works rather than the way a scanner works.

The tool tests 24 controls mapped to the CIS AWS Foundations Benchmark through read only API access. For every control it records the population tested, each exception, and the raw data behind the conclusion in a dated, hashed evidence file. Run on a schedule, it observes the account across a period, shows where controls drifted between observations, and reaches a conclusion for the period as a whole in an Excel workpaper.

## Why this exists

A screenshot of a console page proves what a setting looked like at one moment, to one person, and cannot be checked by anyone else. Audit needs more than that:

| Audit need | How this tool meets it |
|---|---|
| **Sufficient evidence** | Tests the whole population (every user, key, bucket, rule) instead of a sample |
| **Reliable evidence** | Collected directly from the source system's API by a documented procedure, not transcribed by hand |
| **Re-performable** | Every control has a written test procedure and pass criteria; the same tool version reproduces the test |
| **Unaltered since collection** | Every evidence file is SHA-256 hashed; anyone can verify with `sha256sum -c` without trusting this tool |
| **Operating effectiveness over a period** | Repeated observations, a timeline per control, and a period conclusion that distinguishes "effective throughout" from "failed at 2 of 30 observations" |
| **Drift** | Every change between observations is listed, down to the individual exception that appeared or was resolved |

## Try it in two minutes, no AWS account needed

```bash
git clone https://github.com/Deepak-Varikuppala/cloud-control-evidence.git
cd cloud-control-evidence
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[demo]"
cce demo
```

The demo builds a fictional company's AWS account (Northwind Retail) inside [moto](https://github.com/getmoto/moto), an AWS simulator, and observes it three times a week apart. Between observations the account changes the way real ones do: SSH is opened to the internet for "temporary" debugging and closed a week later, a certificate drifts into its expiry window, and the password policy is fixed. Output:

```
=== Drift detected across the period ===
  20261018T033808Z  CRY-02  PASS to FAIL, new: shop.northwind.example [eu-west-2]: Expires in 27 days
  20261018T033808Z  LOG-02  FAIL to PASS, resolved: northwind-org-trail [eu-west-2]
  20261018T033808Z  NET-01  PASS to FAIL, new: sg-5651... (temp-debug) [eu-west-2]: Port(s) 22 open to 0.0.0.0/0
  20261025T033808Z  IAM-03  FAIL to PASS, resolved: account password policy [global]
  20261025T033808Z  IAM-04  FAIL to PASS, resolved: account password policy [global]
  20261025T033808Z  IAM-08  FAIL to PASS, resolved: bob.finance [global]
  20261025T033808Z  NET-01  FAIL to PASS, resolved: sg-5651... (temp-debug) [eu-west-2]
```

NET-01 passes at the first and last observation. Anyone who only tested at those two points would conclude the control was effective. The workpaper concludes **"Not effective throughout the period (exceptions at 1 of 3 observations)"**, which is the correct answer.

The workpaper is written to `demo-output/northwind-demo-workpaper.xlsx`. Every CI run also publishes it as a downloadable artifact.

## The workpaper

| Sheet | Contents |
|---|---|
| Cover | Account, regions, period, number of observations, integrity status, basis of preparation and limitations |
| Period assessment | One row per control: observations, passes, failures, pass rate, conclusion for the period |
| Exceptions | Every exception at the latest observation, with blank Owner, Agreed action and Target date columns for remediation tracking |
| Changes | Every change between consecutive observations |
| Timeline | Status of every control at every observation |
| Latest results | Population tested, exception count and summary per control |
| Control matrix | Objective, test procedure and pass criteria for every control |
| Evidence index | Every evidence file, its SHA-256, and whether it is still intact |

## Controls

| ID | Control | Risk | CIS |
|---|---|---|---|
| IAM-01 | Root user has no access keys | High | 1.4 |
| IAM-02 | Root user has MFA enabled | High | 1.5 |
| IAM-03 | Password policy requires a minimum length | Medium | 1.8 |
| IAM-04 | Password policy prevents password reuse | Low | 1.9 |
| IAM-05 | MFA is enabled for every user with console access | High | 1.10 |
| IAM-06 | Credentials unused for the threshold period are disabled | Medium | 1.12 |
| IAM-07 | Access keys are rotated within the threshold period | Medium | 1.14 |
| IAM-08 | Users receive permissions only through groups | Medium | 1.15 |
| IAM-09 | The root user is not used for everyday tasks | High | 1.7 |
| LOG-01 | CloudTrail records management activity in every region | High | 3.1 |
| LOG-02 | CloudTrail log file validation is enabled | Medium | 3.2 |
| LOG-03 | CloudTrail logs are encrypted with a customer managed KMS key | Low | 3.5 |
| LOG-04 | AWS Config is recording in every region in scope | Medium | 3.3 |
| DAT-01 | S3 Block Public Access is enabled at account level | High | 2.1.4 |
| DAT-02 | Every S3 bucket blocks public access | High | 2.1.4 |
| DAT-03 | S3 bucket policies deny requests that do not use TLS | Medium | 2.1.1 |
| DAT-04 | EBS encryption by default is enabled in every region in scope | Medium | 2.2.1 |
| NET-01 | No security group allows administrative ports from the internet | High | 5.2, 5.3 |
| NET-02 | Default security groups restrict all traffic | Low | 5.4 |
| CRY-01 | Customer managed KMS keys have automatic rotation enabled | Medium | 3.6 |
| CRY-02 | ACM certificates are not expired or close to expiry | Medium | Supplementary |
| CRY-03 | Expired IAM server certificates have been removed | Low | 1.19 |
| CRY-04 | Load balancers only offer TLS 1.2 or later | Medium | Supplementary |
| CRY-05 | Public endpoints present a valid certificate over modern TLS | Medium | Supplementary |

Full objectives, test procedures and pass criteria: [docs/control-matrix.md](docs/control-matrix.md). CIS references are to version 3.0.0 of the benchmark.

Thresholds such as key age, unused credential age and minimum password length are configuration, not code, so the same tests can be run against an organisation's own policy rather than the CIS defaults:

```bash
cce run --rotation-days 60 --unused-days 30 --min-password-length 16
```

## How it works

```mermaid
flowchart LR
    A[AWS account] -- read only API calls --> B[24 control tests]
    B --> C[Evidence folder per observation<br/>one JSON file per control<br/>manifest + SHA256SUMS]
    C -- repeated daily --> D[(Evidence over a period)]
    D --> E[Drift and period assessment]
    E --> F[Excel workpaper]
    D -- sha256sum -c --> G[Independent verification]
```

Each control is a small function next to its own metadata:

```python
@control(
    control_id="NET-01",
    title="No security group allows administrative ports from the internet",
    objective="SSH and RDP open to the whole internet are scanned and brute forced within minutes...",
    test_procedure="In each region in scope, list every security group and inspect each ingress rule...",
    pass_criteria="No ingress rule exposes an administrative port to the internet.",
    cis_reference="5.2, 5.3",
    risk=Risk.HIGH,
    scope="regional",
)
def no_admin_ports_open(ctx): ...
```

The control matrix in the documentation and in the workpaper is generated from this metadata, so the description of a test can never drift away from what the code actually does.

Design decisions worth knowing:

* **An empty population is N/A, not PASS.** "Nothing to test" and "tested and effective" are different statements.
* **A control that cannot be tested is ERROR, not a crash.** A missing permission for one control is recorded against that control; the rest of the run continues. The period assessment reports controls that could not be fully tested separately from controls that failed.
* **One credential report per run.** All IAM controls test the same snapshot, so they cannot disagree because the data changed mid-run.
* **The time of the test is explicit.** Ages are calculated from the observation time recorded in the evidence, so a result can be re-checked later against the same reference point.

## Running it against a real account

The tool only reads. It needs nothing beyond the 30 read only actions in [policy/cce-read-only-policy.json](policy/cce-read-only-policy.json), which is narrower than AWS's own SecurityAudit policy.

```bash
cce run --profile cce --regions eu-west-2,us-east-1      # one observation
cce run --profile cce --endpoint www.example.com         # also probe a live endpoint's TLS
cce drift                                                # what changed between observations
cce report --since 2026-11-01 --until 2026-11-30         # workpaper for November
cce verify                                               # check no evidence has been edited
```

[docs/aws-setup.md](docs/aws-setup.md) goes from no AWS account to a scheduled daily run, step by step. [infra/cce-audit-role.yaml](infra/cce-audit-role.yaml) is a CloudFormation template that creates the read only policy, an Auditors group, a GitHub Actions role that needs no stored keys, and an evidence bucket with Object Lock so evidence cannot be deleted or overwritten during its retention period.

## Limitations

* Observations are points in time. A change made and reversed between two observations is not detected. Daily observation narrows that gap; AWS Config history or CloudTrail would close it.
* The tool tests configuration. It does not review whether the configuration is appropriate for the business, which remains a judgement for the auditor.
* Change management controls are out of scope, because they are evidenced by process records (tickets, approvals) rather than configuration.
* In the demo, the simulator's credential report has no row for the root user, so IAM-09 shows N/A. Real AWS always includes that row.
* In the demo, the simulator returns a fixed 2012 expiry date for every IAM server certificate, so CRY-03's day count is not meaningful there. Against real AWS the true date is used.

## Development

```bash
pip install -e ".[dev]"
pytest --cov=cce        # 80+ tests against simulated AWS and a real local TLS server
ruff check . && ruff format --check .
```

Every control has tests for both its passing and failing paths. The TLS probe is tested against a real TLS server started on localhost with a certificate generated for the test.

## Project layout

```
src/cce/
  checks/            control tests, one module per domain
  context.py         AWS session, regions in scope, time of test, thresholds
  runner.py          runs controls; failures to test become ERROR results
  evidence.py        evidence files, manifest, SHA256SUMS, verification
  drift.py           timeline, changes and period conclusions
  report.py          Excel workpaper
  tls_probe.py       direct TLS handshake testing of live endpoints
  demo.py            simulated account for the demo
docs/                setup guide, methodology, control matrix
infra/               CloudFormation for the audit role and evidence bucket
policy/              least privilege IAM policy
tests/
```

## Licence

MIT. See [LICENSE](LICENSE).
