# aws-cloud-security-baseline

A Terraform baseline that turns on the core AWS security services in an account — audit logging, threat detection, configuration rules, external-access analysis, encryption — plus **one safe auto-remediation**: if someone removes S3 Block Public Access, a Lambda puts it back within seconds and alerts a human.

Personal portfolio project by **Robert Mbeng** — Senior DevOps Engineer | SRE | Cloud Security & DevSecOps (AWS Certified Security – Specialty).

---

## What it deploys

| Area | Service | What you get |
|---|---|---|
| Audit logging | CloudTrail | Multi-region trail, log-file validation, KMS-encrypted S3 bucket, CloudWatch Logs integration |
| Encryption | KMS | Customer-managed key with automatic rotation + key policy scoped to CloudTrail |
| Threat detection | GuardDuty | Detector with S3 Protection, EKS audit-log + runtime monitoring, RDS login events, Lambda network logs, runtime monitoring |
| Findings hub | Security Hub | CIS AWS Foundations Benchmark v1.2.0 + AWS Foundational Security Best Practices standards, GuardDuty/Access Analyzer product subscriptions |
| Detective controls | AWS Config | Recorder + delivery channel (S3/SNS) and 8 managed rules (see below) |
| External access | IAM Access Analyzer | Account-level analyzer — findings whenever a resource is reachable from outside the account |
| IAM hardening | IAM | Account password policy (14+ chars, complexity, 90-day age, 24-password reuse) |
| Auto-remediation | EventBridge + Lambda + SNS | Block Public Access removal → Lambda re-applies it → SNS alert |

Config rules deployed: `s3-bucket-public-read-prohibited`, `s3-bucket-public-write-prohibited`, `encrypted-volumes`, `iam-password-policy` (with parameters), `root-account-mfa-enabled`, `vpc-flow-logs-enabled`, `cloud-trail-enabled`, `restricted-common-ports` (SSH).

## Architecture

```mermaid
flowchart TB
    subgraph Account["AWS Account"]
        CT["CloudTrail<br/>(multi-region, log validation)"]
        CTLogs[("S3 bucket<br/>KMS-encrypted, versioned")]
        CW["CloudWatch Logs"]
        KMS["KMS CMK<br/>(rotation on)"]
        GD["GuardDuty<br/>S3 / EKS / RDS / Lambda protection"]
        CFG["AWS Config<br/>recorder + 8 managed rules"]
        AA["IAM Access Analyzer<br/>(external access)"]
        SH["Security Hub<br/>CIS + FSBP standards"]
        EB["EventBridge rule<br/>DeletePublicAccessBlock"]
        LAM["Lambda (Python 3.12)<br/>re-apply Block Public Access"]
        SNS["SNS alert topic"]
        IAMH["IAM password policy"]
    end

    CT --> CTLogs
    CT --> CW
    KMS -. encrypts .-> CTLogs
    CT -. findings/events .-> GD
    GD --> SH
    CFG --> SH
    AA --> SH
    CT -. "S3 API events" .-> EB
    EB --> LAM
    LAM -. "PutBucketPublicAccessBlock" .-> S3ALL["All S3 buckets"]
    LAM --> SNS
    SNS --> Human["Security engineer<br/>(investigates WHY)"]
```

## CIS AWS Foundations Benchmark — control mapping

Mapping to CIS AWS Foundations Benchmark v1.2.0 controls. "Deploys" = this repo creates the control; "Detects" = a Config rule / Security Hub check reports drift; "Partial" = this repo covers the account-level part.

| CIS control | Requirement | How this repo covers it |
|---|---|---|
| 1.4 | No root access keys | Detects — Security Hub CIS checks + Access Analyzer review notes in `modules/iam-hardening` |
| 1.5–1.10 | Strong IAM password policy | **Deploys** — `aws_iam_account_password_policy` (14 chars, all character classes, 90-day age, reuse 24); **Detects** — `iam-password-policy` Config rule with matching parameters |
| 1.2 / 1.13 | MFA on root account | **Detects** — `root-account-mfa-enabled` Config rule (MFA itself is enabled manually — Terraform cannot enrol a hardware/virtual MFA for root) |
| 2.1 | CloudTrail enabled in all regions | **Deploys** — one multi-region trail; **Detects** — `cloud-trail-enabled` Config rule |
| 2.2 | CloudTrail log file validation enabled | **Deploys** — `enable_log_file_validation = true` |
| 2.3 | CloudTrail bucket not publicly accessible | **Deploys** — bucket policy + full Block Public Access on the trail bucket |
| 2.4 | CloudTrail integrated with CloudWatch Logs | **Deploys** — log group + scoped IAM role for the trail |
| 2.6 | S3 bucket access logging on the trail bucket | Partial — versioning + KMS on the trail bucket; server access logging can be layered on (noted as a next step) |
| 2.7 | CloudTrail logs encrypted with KMS | **Deploys** — CMK with rotation, trail `kms_key_id`, bucket SSE-KMS |
| 3.x | Monitoring / alerting on CloudTrail events | Partial — events land in CloudWatch Logs + GuardDuty consumes them; metric filters/alarms are a documented next step |
| 4.x (networking) | No security group allows 0.0.0.0/0 to SSH; VPC flow logs on | **Detects** — `restricted-common-ports` and `vpc-flow-logs-enabled` Config rules |
| 5.x (storage) | S3 buckets block public access; EBS encrypted | **Deploys + auto-fixes** — Block Public Access pattern on all buckets this repo creates + the remediation Lambda; **Detects** — S3 public read/write + `encrypted-volumes` Config rules |

## Alert / auto-remediation flow

1. A principal calls `DeletePublicAccessBlock` on a bucket (console, CLI, or a compromised credential).
2. CloudTrail records the API call. EventBridge matches it (`source: aws.s3`, `eventName: DeletePublicAccessBlock`).
3. EventBridge invokes the Lambda (`lambda/auto-remediate-s3-public-access/handler.py`).
4. The Lambda calls `PutBucketPublicAccessBlock` with all four settings `true` — the bucket is private again in seconds.
5. The Lambda publishes an SNS alert with the bucket, the event, and **who made the change**. The fix is automatic; the investigation is not. A removed block is treated as an incident until someone explains it.

The Lambda's role is least-privilege: `s3:PutBucketPublicAccessBlock` / `GetBucketPublicAccessBlock`, publish to the one alert topic, write its own logs. Nothing else.

## Design decisions

**Detective vs preventive.** Config rules and Security Hub are *detective* — they tell you something is wrong after it happens. SCPs and permission boundaries are *preventive* — they stop it happening. This repo deploys the detective layer in-account, and ships the preventive layer as a reviewed artifact (`docs/scp-preventive-controls.json`: deny removing Block Public Access, deny leaving the org, deny disabling CloudTrail/Config/GuardDuty) because SCPs are applied from the Organizations management account, not from inside a member account. Pretending account-level Terraform can apply SCPs would be wrong, so the boundary is explicit.

**Alert-first for most findings.** Auto-fixing is dangerous when the "fix" can break a workload — re-encrypting a volume, closing a security group, rotating a credential. Those findings go to a human with context.

**Auto-fix only for S3 public access.** The one exception earns it: re-applying Block Public Access is instant, reversible, cannot break a correctly-built private workload, and a public bucket is the highest-blast-radius mistake in AWS. Narrow trigger, narrow permissions, always alert.

**KMS choices.** A customer-managed key (not the AWS-managed `aws/s3` key) because you control the key policy, rotation, and disablement. Rotation is on — KMS rotates backing material yearly and keeps old material, so old log files stay readable. The key policy grants the account root full control (a key with a bad policy and no root statement can be locked forever) and gives CloudTrail only `GenerateDataKey*` + `DescribeKey`, conditioned on this account's trails.

**Security Hub aggregator.** This baseline targets one home region. The finding aggregator is behind a variable (default off) — it only makes sense once Security Hub is enabled in other regions; then this region becomes the aggregation region.

**CI that eats its own cooking.** The GitHub Actions pipeline runs `fmt`, `validate`, `tflint`, **checkov and tfsec**, and plans with OIDC credentials — no static AWS keys in GitHub. A security project that fails its own scanners would not be credible, so both scanners gate the PR.

## Deploy

```bash
cd environments/dev
cp terraform.tfvars.example terraform.tfvars   # fill in your values
terraform init                                  # set your real state bucket in versions.tf first
terraform plan
terraform apply
```

Order inside the apply is handled by module dependencies: KMS key → CloudTrail → detectors/standards → Config recorder → rules → remediation.

## Repo structure

```
aws-cloud-security-baseline/
├── modules/
│   ├── cloudtrail/        # Multi-region trail, KMS S3 bucket, CloudWatch Logs
│   ├── guardduty/         # Detector + S3/EKS/RDS/Lambda/runtime protection
│   ├── securityhub/       # Account, CIS + FSBP standards, aggregator (optional)
│   ├── config/            # Recorder, delivery channel, 8 managed rules
│   ├── access-analyzer/   # Account external-access analyzer
│   ├── kms/               # Customer-managed key, rotation, CloudTrail key policy
│   ├── iam-hardening/     # Account password policy + Access Analyzer review notes
│   └── remediation/       # EventBridge rule, Lambda role/function, SNS topic
├── lambda/
│   └── auto-remediate-s3-public-access/handler.py
├── environments/
│   └── dev/               # Root module wiring everything together (S3 backend)
├── docs/
│   ├── scp-preventive-controls.json   # Example SCP - applied from the org mgmt account, not here
│   └── interview-talk-track.md        # How I explain this project in interviews
└── .github/workflows/terraform.yml    # fmt / validate / tflint / checkov / tfsec / OIDC plan
```

## Limitations / honest next steps

- Single account, single home region. An org rollout would use delegated admin accounts, Security Hub/GuardDuty/Config aggregators, and the SCP in `docs/` applied from the management account.
- The EventBridge rule watches the bucket-level `DeletePublicAccessBlock`. The account-level Block Public Access (`s3control`) should be watched the same way in production.
- CloudWatch metric filters + alarms for CIS 3.x monitoring controls (root usage, unauthorised API calls, console sign-in failures) are the natural next module.
- GuardDuty Malware Protection for S3 and Security Hub custom insights are not enabled here.
