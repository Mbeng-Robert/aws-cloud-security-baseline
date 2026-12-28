# Security Hub: the single pane of glass. It collects findings from
# GuardDuty, Config, Access Analyzer, Inspector and Macie, normalises them
# into one format (ASFF), and scores you against security standards.
#
# Finding aggregator note: this baseline is written for a SINGLE home
# region. A finding aggregator only makes sense once Security Hub is on in
# other regions too - it designates this region as the aggregation region
# and links findings in from the rest. It is therefore behind a variable
# (default off). Turn it on, deploy, and the other regions' findings will
# show up here.

resource "aws_securityhub_account" "this" {
  enable_default_standards  = false # Standards are subscribed explicitly below, in code.
  auto_enable_controls      = var.auto_enable_standards
  control_finding_generator = "STANDARD_CONTROL"
}

locals {
  standards_arns = {
    # CIS AWS Foundations Benchmark v1.2.0
    cis_v12 = "arn:aws:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/1.2.0"
    # AWS Foundational Security Best Practices v1.0.0
    fsbp = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  }
}

resource "aws_securityhub_standards_subscription" "this" {
  for_each = local.standards_arns

  standards_arn = each.value

  depends_on = [aws_securityhub_account.this]
}

# Product subscriptions: make sure findings from the other services in
# this baseline actually flow into Security Hub.
resource "aws_securityhub_product_subscription" "guardduty" {
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/guardduty"

  depends_on = [aws_securityhub_account.this]
}

resource "aws_securityhub_product_subscription" "access_analyzer" {
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/access-analyzer"

  depends_on = [aws_securityhub_account.this]
}

resource "aws_securityhub_finding_aggregator" "this" {
  count = var.enable_finding_aggregator ? 1 : 0

  linking_mode = "ALL_REGIONS"

  depends_on = [aws_securityhub_account.this]
}
