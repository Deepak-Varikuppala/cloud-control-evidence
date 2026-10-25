# AWS setup, from no account to a scheduled daily run

This guide assumes a Mac and no existing AWS account. Every step is something you do yourself, in order. Nothing here creates anything that costs money unless the step says so, and each of those steps is optional.

Time needed: about two hours for Parts 1 to 4, another hour for Part 5.

## Part 1: Create the account safely

### 1.1 Sign up

1. Go to <https://aws.amazon.com/free> and choose **Create a Free Tier account**.
2. When asked to choose a plan, choose the **Free plan**. On the Free plan you are not charged at all. You get USD 100 in credits, and can earn up to another USD 100 by completing AWS activities.
3. Understand the trade off before you continue: a Free plan account **closes automatically after six months, or when the credits are used up**, whichever is first. AWS keeps the content for 90 days after that, and you can upgrade to a paid plan to keep it. For this project that is fine, because you will keep your evidence and workpapers on your own laptop (Part 4 shows how).
4. Use an email address you will keep. Write down the account ID shown after sign up (12 digits). You will need it later.

### 1.2 Protect the root user (this fixes two of the tool's own controls)

The email and password you signed up with are the **root user**. It can do anything, including close the account, and IAM policies cannot restrict it.

1. Sign in as root. Open the account menu (top right) and choose **Security credentials**.
2. Under **Multi-factor authentication (MFA)**, choose **Assign MFA device**. Use an authenticator app such as Google Authenticator or Microsoft Authenticator. This is control **IAM-02**.
3. On the same page, check **Access keys** is empty. Never create one for root. This is control **IAM-01**.

### 1.3 Set a budget alert

Even on the Free plan, set this up. It is a good habit and costs nothing.

1. Search for **Billing and Cost Management** in the top search bar, then open **Budgets**.
2. Choose **Create budget**, then the **Zero spend budget** template.
3. Enter your email and create it. You will be emailed if anything at all is charged.

### 1.4 Create your own administrator user, and stop using root

1. Search for **IAM** and open it.
2. **User groups** > **Create group**. Name it `Administrators`, attach the AWS managed policy `AdministratorAccess`, create it.
3. **Users** > **Create user**. Name it something like `deepak-admin`. Tick **Provide user access to the AWS Management Console**, choose **I want to create an IAM user**, set a custom password, and untick "must create a new password". Add it to the `Administrators` group.
4. Sign out of root. Sign in using the **IAM user sign-in URL** shown on the IAM dashboard (it contains your account ID), with the new user.
5. As that user: account menu > **Security credentials** > **Assign MFA device**. This is control **IAM-05**.

From now on you only use root to change billing or account level settings. Your admin user does everything else.

## Part 2: Create the read only access the tool uses

The tool must not be able to change anything. You will give it exactly the 30 read only permissions it needs, through a group, which is how controls **IAM-08** (permissions through groups) and least privilege are meant to work.

### 2.1 Deploy the CloudFormation template

The template in `infra/cce-audit-role.yaml` creates, in one step:

* a managed policy `cce-read-only` with exactly the tool's read only actions
* an IAM group `Auditors` with that policy attached
* an S3 bucket for evidence, with versioning, encryption, public access blocked, TLS enforced and Object Lock
* a role for GitHub Actions (used in Part 5)

Steps:

1. Make sure the region selector (top right) shows the region you mainly use, for example **Europe (London) eu-west-2**.
2. Search for **CloudFormation** > **Create stack** > **With new resources (standard)**.
3. **Upload a template file** and choose `infra/cce-audit-role.yaml` from this repository.
4. Stack name: `cce`. Parameters:
   * `GitHubOwner`: your GitHub username
   * `GitHubRepo`: `cce-evidence-runner` (the private repository you create in Part 5; it does not need to exist yet)
   * leave the rest as they are
5. On the last page tick **I acknowledge that AWS CloudFormation might create IAM resources with custom names**, then **Submit**.
6. Wait for `CREATE_COMPLETE`, then open the **Outputs** tab and copy the three values somewhere safe.

If you would rather not use CloudFormation, create the policy by hand from `policy/cce-read-only-policy.json` (IAM > Policies > Create policy > JSON) and a group called `Auditors` with it attached. Skip the bucket and role; you only need them for Part 5.

### 2.2 Create the user the tool runs as

1. IAM > **Users** > **Create user**. Name: `cce-auditor`. Do **not** give it console access.
2. Add it to the `Auditors` group. Nothing else.
3. Open the user > **Security credentials** > **Create access key** > **Command Line Interface (CLI)**. Tick the confirmation and create.
4. Copy the access key ID and secret access key now. The secret is shown once.

Treat the secret like a password. Never paste it into code, a chat, a document or a commit. If it ever leaks, deactivate it in IAM immediately.

Your own tool will check this key: IAM-07 flags it when it is more than 90 days old and IAM-06 when it goes unused for 45 days. That is deliberate. Part 5 replaces stored keys entirely for scheduled runs.

## Part 3: Install everything on your Mac

Open **Terminal**.

### 3.1 Tools

```bash
# Homebrew, if you do not have it already (see https://brew.sh)
brew install python@3.12 awscli git

python3 --version   # 3.10 or newer
aws --version       # aws-cli/2.x
```

### 3.2 AWS credentials

```bash
aws configure --profile cce
#   AWS Access Key ID:      paste the cce-auditor key ID
#   AWS Secret Access Key:  paste the secret
#   Default region name:    eu-west-2
#   Default output format:  json

aws sts get-caller-identity --profile cce
```

The last command should print your account ID and an ARN ending in `user/cce-auditor`. If it does, the credentials work.

The credentials are stored in `~/.aws/credentials`, outside the repository, so they can never be committed by accident.

### 3.3 The tool

```bash
git clone https://github.com/Deepak-Varikuppala/cloud-control-evidence.git
cd cloud-control-evidence
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

pytest          # everything should pass before you point it at a real account
cce demo        # see the full output once against the simulated account
```

## Part 4: Your first real observations

### 4.1 Run it

```bash
cce run --profile cce --regions eu-west-2
```

You will see every control with PASS, FAIL, ERROR or N/A, and a folder under `evidence/` named after the time of the test.

What to expect on a brand new account:

* Some controls fail, because new accounts are not configured to CIS. That is the point: you now have real findings in your own environment.
* Many controls are N/A, because there is nothing in scope yet (no load balancers, no KMS keys).
* There should be **no ERROR results**. If there is one, the message names the permission that was refused. Check that `cce-auditor` is in the `Auditors` group.

`evidence/` is listed in `.gitignore`. Evidence from your real account must never be committed to a public repository, because it describes your account's weaknesses.

### 4.2 Verify the evidence independently

```bash
cd evidence/<the folder that was just created>
shasum -a 256 -c SHA256SUMS
cd ../..
```

Every file should report `OK`. Now open one evidence file, change one character, and run the check again. It will report a failure for that file. Undo the change. You have just demonstrated why the hashes exist.

### 4.3 Remediate, then observe again

This is the part that turns the project into something you can talk about. Fix findings one at a time, run the tool after each change, and keep every observation.

| Control | How to fix it | Cost |
|---|---|---|
| IAM-02, IAM-05 | MFA on root and on your admin user (Part 1) | Free |
| IAM-03, IAM-04 | IAM > Account settings > Password policy > Edit: minimum length 14, prevent reuse of 24 | Free |
| LOG-01 | CloudTrail > Create trail. Name `org-trail`, apply to all regions, new S3 bucket, management events read and write | First trail of management events is free; log storage in S3 is pennies |
| LOG-02 | In the trail settings, enable **Log file validation** | Free |
| DAT-01 | S3 > Block Public Access settings for this account > Edit > tick all four | Free |
| DAT-04 | EC2 > Settings (Data protection and security) > EBS encryption > Always encrypt new EBS volumes. Per region. | Free |
| NET-02 | VPC > Security groups > the `default` group > remove the inbound and outbound rules | Free, and nothing in your account uses it |
| LOG-03 | Create a KMS key and set it on the trail | KMS keys cost about USD 1 a month (covered by credits) |
| LOG-04 | AWS Config > Get started, record all resources | Charged per configuration item recorded; small on an empty account, covered by credits |

After each fix:

```bash
cce run --profile cce --regions eu-west-2
cce drift
```

`cce drift` lists exactly which controls changed and which exceptions were resolved. After a week of this you have a genuine before and after, with hashed evidence for every step.

### 4.4 Show drift on purpose (safely)

To see the tool catch a control failing and recovering, the way the demo does:

1. VPC > Security groups > **Create security group**, named `drift-test`. Add an inbound rule: SSH, source `Anywhere-IPv4`. Do not attach it to anything. A security group attached to nothing exposes nothing, so this is safe.
2. `cce run --profile cce`. NET-01 fails, naming `drift-test`.
3. The next day, delete the security group and run again. NET-01 passes.
4. `cce report` and open the workpaper. The Period assessment sheet concludes NET-01 was **not effective throughout the period**, even though it passes now. That is the difference between a point in time check and an assessment of operating effectiveness.

### 4.5 Produce the workpaper

```bash
cce report                          # all observations
cce report --since 2026-11-01       # a defined period
open workpaper-*.xlsx               # opens in Excel or Numbers
```

### 4.6 Keep your evidence

The Free plan account closes after six months. Your evidence lives on your laptop in `evidence/`, so it survives that. Back the folder up somewhere private (an external drive or private cloud storage, not GitHub).

## Part 5: Scheduled daily observation from GitHub (optional, recommended)

Running the tool by hand is fine. Running it every day without you is what turns individual tests into evidence over a period. This part uses GitHub's OpenID Connect so **no AWS keys are stored in GitHub at all**. Each run receives temporary credentials that expire within an hour.

### 5.1 Why a separate private repository

GitHub Actions logs and artifacts in a **public** repository can be read by anyone, and these runs print your account's findings. Keep the public repository as your portfolio, and run the schedule from a private copy.

1. On GitHub: **New repository**, name `cce-evidence-runner`, **Private**.
2. Push the code to it:

```bash
cd cloud-control-evidence
git remote add runner https://github.com/<your-username>/cce-evidence-runner.git
git push runner main
```

### 5.2 Connect it to AWS

1. In the private repository: **Settings** > **Secrets and variables** > **Actions** > **Variables** tab.
2. Add these repository variables, using the CloudFormation outputs from Part 2.1:

| Name | Value |
|---|---|
| `CCE_ROLE_ARN` | the `AuditRoleArn` output |
| `CCE_EVIDENCE_BUCKET` | the `EvidenceBucketName` output |
| `CCE_REGIONS` | `eu-west-2` (comma separate more if you use them) |

3. **Actions** tab > **Scheduled evidence collection** > **Run workflow**. Watch it run.

It then runs every day at 06:17 UTC. Each run restores earlier evidence from the bucket, verifies none of it has been altered, adds the new observation, stores it back, and attaches a rolling 30 day workpaper to the run.

### 5.3 What the evidence bucket protects against

* **Object Lock in governance mode** stops any evidence file being deleted or overwritten for 90 days, even by the role that wrote it.
* **Versioning** keeps every version of every object.
* The role can only read and add objects under `evidence/`. It cannot delete anything.
* The bucket blocks public access and refuses connections that do not use TLS, so it passes the tool's own DAT-02 and DAT-03.

## Tidying up

If you want to remove everything:

1. CloudFormation > `cce` stack > **Delete**. The evidence bucket is deliberately retained; empty it after the Object Lock retention period ends, then delete it.
2. IAM > Users > `cce-auditor` > delete.
3. Delete anything you created in Part 4.3, especially any KMS key (schedule deletion) and AWS Config recorder.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `AWS credentials problem: ... profile (cce) could not be found` | Run `aws configure --profile cce` again |
| A control shows `ERROR` with `AccessDenied` | The user is not in the `Auditors` group, or the policy was edited. Re-check Part 2 |
| `ExpiredToken` | The key was deactivated or rotated. Create a new key for `cce-auditor` |
| Scheduled run fails at "configure-aws-credentials" | The repository or branch name does not match the `GitHubOwner`, `GitHubRepo` or `GitHubBranch` stack parameters. Update the stack |
| A service is unavailable on the Free plan | The affected control shows ERROR with the reason. Record it as a limitation of scope rather than a failure |
