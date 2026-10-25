# Methodology

This document explains the audit reasoning behind the tool: what it tests, what its evidence can and cannot support, and where judgement is still needed.

## 1. What a control test is here

Every control in the register has four parts, and the workpaper reports all of them:

| Part | Meaning | Example (IAM-05) |
|---|---|---|
| Control objective | The risk the control exists to address | A stolen password alone should not be enough to sign in |
| Test procedure | Exactly what is done to test it | Generate the IAM credential report; population is every user with a console password |
| Pass criteria | The objective standard each item is judged against | Every such user has an active MFA device |
| Evidence | The data the conclusion was drawn from | The credential report rows for the population, at the time of the test |

Writing the procedure and criteria down before testing is what makes a test re-performable: a second person following the same procedure against the same data must reach the same conclusion.

## 2. Population, not sample

Manual control testing usually selects a sample, sized according to how often the control operates and how much reliance is placed on it, because examining every item by hand is too slow. Sampling brings sampling risk: the sample may happen to miss the exceptions.

An automated test can examine the entire population at almost no extra cost, so this tool does. Every evidence file records the size of the population tested (`population`) next to the number of exceptions, so a reader can see "2 of 37 users" rather than only "fail".

Completeness of the population is the risk that replaces sampling risk. The tool addresses it by:

* paginating every list call, so large accounts are not silently truncated
* reading CloudTrail with shadow trails included, so a multi-region trail created in another region is still found
* testing every region in scope for regional controls, and offering `--all-regions` so that scope is a decision, not an accident
* recording the regions in scope in every evidence file, so a reviewer can see what was and was not covered

## 3. Design, implementation and operating effectiveness

| Question | What answers it | What this tool does |
|---|---|---|
| Is the control designed to address the risk? | Judgement about the control's objective and the business | Documents the objective; the judgement stays with the auditor |
| Is it implemented? | The configuration exists, today | One observation (`cce run`) |
| Did it operate effectively throughout the period? | Repeated evidence that it was in place across the period | Scheduled observations, the Timeline and Changes sheets, and the period conclusion |

A single run can only support "implemented at this moment". A conclusion about a period needs observations across the period, which is why the tool is built to be run on a schedule and why the workpaper leads with the period assessment rather than the latest result.

The period conclusions are deliberately literal:

| Conclusion | When it is used |
|---|---|
| Operated effectively throughout the period | Every observation passed |
| Not effective throughout the period (exceptions at N of M observations) | At least one observation failed |
| Not effective at any observation in the period | Every observation failed |
| Could not be fully tested | No failures, but at least one observation could not be completed |
| Not applicable in the period | Nothing was ever in scope |

A control that fails once and is then fixed has still not operated effectively throughout the period. The tool says so even though it passes today.

## 4. Exceptions are not deficiencies

The tool reports **exceptions**: items in the population that did not meet the pass criteria. Whether an exception is a **deficiency** is a judgement it does not make. That judgement depends on things outside the configuration, for example:

* Is there a compensating control? An access key older than 90 days may be acceptable if the key is restricted to one IP range and one read only action.
* What is the root cause? One forgotten user is different from no leaver process at all.
* How long did it last, and was it exploited? CloudTrail can answer that; configuration cannot.

The Exceptions sheet has blank Owner, Agreed action and Target date columns for recording that follow up, because closing an exception is a conversation with the control owner, not a script.

## 5. Evidence reliability

Evidence is generally more reliable when it is obtained directly from the source by the person relying on it, in documentary form, through a process with controls of its own. The design follows that:

* **Direct from source.** Every conclusion comes from an AWS API response, not from someone's description or a screenshot.
* **Raw data kept.** The evidence file contains the data the conclusion was drawn from, not only the conclusion, so the reasoning can be checked.
* **Time recorded.** Each file states when it was collected, and ages such as "key last rotated 91 days ago" are calculated from that recorded time, so they can be re-checked later against the same reference point.
* **Integrity.** Each file is hashed with SHA-256 at the moment it is written. `SHA256SUMS` uses the standard format, so anyone can verify the evidence with `sha256sum -c` (or `shasum -a 256 -c` on macOS) without trusting this tool. `cce report` re-verifies every run and warns if any evidence has changed.
* **Retention.** For scheduled runs, evidence is stored in an S3 bucket with versioning and Object Lock, so it cannot be deleted or overwritten during the retention period, including by the role that wrote it.
* **Least privilege.** The tool can only read, and only the 30 actions it needs. It cannot change the environment it is testing.

## 6. Relying on the tool itself

If an auditor relies on a tool's output, the tool is part of the evidence chain and its accuracy needs supporting too. That is covered by:

* **Tests for every control**, for both the passing and failing case, run on every change in CI across four Python versions.
* **Generated documentation.** The control matrix is generated from the same definitions the code runs, and a test fails if the committed matrix and the code ever disagree.
* **Versioning.** Every evidence file records the tool version that produced it, so a result can be traced to the exact code that produced it.
* **No silent failures.** A control that cannot be tested is recorded as ERROR with the reason, never as a pass and never by stopping the run.

## 7. Mapping to IT general controls

| ITGC area | Controls |
|---|---|
| Logical access: authentication | IAM-01, IAM-02, IAM-03, IAM-04, IAM-05 |
| Logical access: user administration, dormant and leaver accounts | IAM-06, IAM-07 |
| Logical access: authorisation and segregation of duties | IAM-08 |
| IT operations: logging and monitoring | LOG-01, LOG-02, LOG-03, LOG-04 |
| Infrastructure security: data, network and cryptography | DAT-01 to DAT-04, NET-01, NET-02, CRY-01 to CRY-05 |
| Change management | Not in scope. Change controls are evidenced by process records (tickets, approvals, deployment logs), not configuration |

## 8. Known limitations

* **Gaps between observations.** A change made and reversed between two observations is invisible. Daily runs narrow the gap; AWS Config history or CloudTrail would close it.
* **Configuration, not appropriateness.** The tool can show a user has permissions only through groups. It cannot show the groups give the right people the right access. That needs an access review with the business.
* **Benchmark versions.** CIS references are to v3.0.0 of the AWS Foundations Benchmark. Recommendation numbers change between versions, so references should be checked against the version an organisation has adopted.
* **Root user activity.** CIS also recommends checking that the root user is not used day to day. That needs CloudTrail analysis rather than configuration, and is not tested.
* **Simulator dates.** In the demo only, the AWS simulator returns a fixed 2012 expiry for IAM server certificates.
