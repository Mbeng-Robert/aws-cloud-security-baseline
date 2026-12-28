# Interview Talk Track — aws-cloud-security-baseline

## 60-second pitch

"I built a Terraform baseline that secures a fresh AWS account end to end. One apply turns on a multi-region CloudTrail with log validation into a KMS-encrypted bucket, GuardDuty with the S3, EKS, RDS and Lambda protection plans, Security Hub scored against CIS and the AWS best-practices standard, Config with eight managed rules, and Access Analyzer for external access. On top of the detection, there is one auto-remediation: if anybody removes S3 Block Public Access, EventBridge fires a Lambda that puts it back in seconds and sends an SNS alert with who did it. Everything is modular Terraform, and the CI pipeline runs checkov and tfsec with an OIDC plan — no static AWS keys anywhere."

## Walk-through (how to explain the repo in order)

1. **Start with the flow of a bad event.** "Somebody makes a bucket public. Five things see it: CloudTrail records it, Config flags the bucket non-compliant, Access Analyzer raises an external-access finding, Security Hub shows all of it in one place — and my EventBridge rule fixes the block before a human even reads the alert."
2. **Then the layers.** Logging first (you cannot secure what you cannot see), detection second (GuardDuty, Config, Access Analyzer), aggregation third (Security Hub), response last (one narrow auto-fix, everything else alert-first).
3. **Then the guardrails around the code itself.** Modules per service, remote state, CI scanning, OIDC instead of access keys, least-privilege IAM everywhere — including the Lambda, which can do exactly one remediation action.
4. **Close with the honest limits.** Single account, single region, SCP shipped as a reviewed artifact because SCPs belong to the org management account. Interviewers trust a candidate who knows where his project stops.

## Likely questions — short, strong answers

**1. GuardDuty vs Security Hub vs Config vs Access Analyzer — what is the difference?**
"GuardDuty is threat *detection* — it analyses CloudTrail, flow logs, DNS and EKS audit logs and finds bad behaviour. Config is *configuration state* — it records what resources look like and judges them against rules, like 'is this bucket public'. Access Analyzer is *reachability* — it proves whether a resource policy makes something accessible from outside the account. Security Hub *collects* — it takes findings from all three, normalises them, and scores you against CIS. Detection, state, reachability, aggregation. Different jobs."

**2. Why does CloudTrail log file validation matter?**
"Without it, someone who compromises an account could edit or delete log files in S3 and you would never know. With validation, CloudTrail drops a signed digest file every hour — a hash chain over the logs. You can run the validation and *prove* the logs are untouched. In an investigation, that is the difference between evidence and a story."

**3. SCP vs permission boundary vs IAM policy — explain them.**
"An IAM policy *grants* — it says what this identity can do. A permission boundary *caps* an IAM user or role — the role can never exceed it, no matter what policies you attach; it is how you safely delegate IAM admin. An SCP caps a whole *account* — it is set from the Organizations management account and even the account's own admin cannot go past it. SCP and boundary never grant anything; effective permissions are the intersection of all the layers."

**4. What encryption choices did you make, and why?**
"Encryption at rest: a customer-managed KMS key for the CloudTrail bucket — I control the key policy and rotation, which I cannot do with the AWS-managed key. Rotation is on; KMS keeps old key material so old logs still decrypt. In transit: bucket policies deny non-TLS requests, and the trail bucket only accepts writes from the CloudTrail service with the bucket-owner-full-control ACL. If I needed cross-account log access, I would grant it in the *key policy* — that is the part people forget: S3 permissions alone do not decrypt KMS objects."

**5. Is auto-remediation not risky? What are your guardrails?**
"It is risky if you automate the wrong thing, so I only automated the safest fix in AWS: turning Block Public Access back *on*. It is instant, reversible, and cannot break a workload that was built to be private. Guardrails: the Lambda role can only call that one S3 action, publish to one topic, and write its own logs. The trigger is one specific API call. And it always alerts with the identity that removed the block — because the fix is not the point, the investigation is. Everything that could break a workload — closing ports, re-encrypting volumes — stays alert-first."

**6. What is the CIS AWS Foundations Benchmark and how did you use it?**
"It is a community security standard for AWS accounts — concrete checks like 'CloudTrail on in all regions', 'root MFA on', 'no public S3'. I used it two ways: Security Hub runs it as a standard and scores the account, and I mapped each relevant control in the README to the exact module or rule that covers it — and marked the ones that are only partial or detect-only. A mapping table you cannot defend line by line is worse than none."

**7. Scenario: at 2 a.m. you get the alert — a public S3 bucket was found. Walk me through it.**
"First, containment is already done — the Lambda re-applied Block Public Access, so the exposure window is seconds, and I confirm that in the alert and in S3. Second, exposure assessment: CloudTrail S3 data events and bucket access logs — did anything *read* the data while it was public, and what data was in the bucket? Third, identity: who removed the block — the alert has the principal; was it a deployment role, a human, or a credential I do not recognise? If unrecognised, I treat it as an incident: disable those credentials, check GuardDuty findings for the same principal, and look for other changes in CloudTrail in that window. Fourth, fix the cause — pipeline, policy, or person — and only then close it, with a timeline written from the logs. Contain, assess exposure, identify, eradicate, document — in that order."

**8. Why a separate KMS key instead of just using S3 default encryption?**
"Control. With a customer-managed key I decide who can decrypt — down to the CloudTrail service only, scoped by encryption context to this account's trails. I can disable the key to cut access instantly, audit every decrypt in CloudTrail because KMS logs every use, and rotate on my terms. Default SSE-S3 gives me none of that — no key policy, no per-use audit trail."

**9. How does EventBridge know Block Public Access was removed?**
"CloudTrail records management API calls as events. `DeletePublicAccessBlock` on S3 shows up as an 'AWS API Call via CloudTrail' event, and my EventBridge rule pattern matches exactly that source and event name and invokes the Lambda. No polling, no cron — it is event-driven, so remediation lands seconds after the API call, and the full event detail, including the caller identity, goes into the SNS alert."

**10. How would you roll this out across a whole AWS Organization?**
"Same modules, different landing zone. A delegated security account runs Security Hub, GuardDuty and Config aggregators; member accounts get the detector and recorder via auto-enable from the org. CloudTrail becomes an organization trail into a locked-down log archive account. The SCP in my docs folder gets applied from the management account to the OUs — deny disabling the baseline, deny leaving the org, deny removing Block Public Access. And the baseline itself is applied per account with the same Terraform, just different state keys. The account-level project is the building block; the org design is mostly about where findings and logs *land*."

## Three honest trade-offs

1. **One auto-fix, not ten.** "I could have wired auto-remediation to Security Hub findings for everything. I chose not to — one fix I can prove is safe beats ten that might page me at 2 a.m. for breaking production. In a real team I would expand the list slowly, one proven-safe fix at a time."
2. **Single region, single account.** "The aggregator and org trail are designed but not deployed here, because this is a personal account. I kept the aggregator behind a variable so the design decision is visible in code instead of pretending multi-region was free."
3. **Cost of always-on detection.** "GuardDuty protection plans, Config recording on every resource, and a year of CloudTrail in CloudWatch Logs all cost money per account per month. For a production account that is cheap insurance; for a fleet of sandbox accounts I would record fewer resource types in Config and shorten log retention — and I would say that in the design doc, not hide it."
