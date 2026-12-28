# IAM account hardening that can be expressed at account level.
#
# The account password policy is the one IAM control Terraform can set
# directly on the account, so it lives here. The matching detective control
# is the iam-password-policy Config rule in the config module - the rule
# will report NON_COMPLIANT if anyone weakens this policy in the console.
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = var.minimum_password_length
  max_password_age               = var.max_password_age
  password_reuse_prevention      = var.password_reuse_prevention
  hard_expiry                    = var.hard_expiry
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
}

# ---------------------------------------------------------------------------
# Access Analyzer-driven review notes (read before changing IAM by hand):
#
# 1. Run Access Analyzer policy checks before committing new policies:
#    aws accessanalyzer validate-policy --policy-document file://policy.json
#    --policy-type IDENTITY_POLICY (or RESOURCE_POLICY)
#    It flags errors, security warnings (e.g. wildcard actions on all
#    resources) and suggestions - treat security warnings like a failed
#    checkov scan: fix or document why not.
#
# 2. Use Access Analyzer policy GENERATION from CloudTrail history when
#    right-sizing a role: it builds a policy from the API calls a role
#    actually made in a date window. Generate, review, then replace broad
#    managed policies with the generated least-privilege one.
#
# 3. Review external-access findings weekly. An Access Analyzer finding
#    means a resource policy makes the resource reachable from outside
#    this account. "Outside" includes other AWS accounts, not just
#    anonymous internet access - both need a documented business reason.
#
# 4. Preventive guardrails (SCPs) live in docs/scp-preventive-controls.json.
#    SCPs are applied from the AWS Organizations management account, NOT
#    from this account-level code - see the README for why they are kept
#    as a reviewed artifact instead of being applied here.
# ---------------------------------------------------------------------------
