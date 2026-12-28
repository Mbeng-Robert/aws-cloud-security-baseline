# GuardDuty: threat detection. It watches CloudTrail, VPC Flow Logs, DNS
# logs, EKS audit logs and S3 data events and turns them into findings.
# You do not write rules for it - AWS maintains the detection logic.
resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:This baseline is deliberately single-account (see the CloudTrail module: is_organization_trail = false). Organization-wide GuardDuty - a delegated admin account and organization configuration - is an org-rollout step documented in the README, and its resources would error in an account that is not in an organization.
  enable                       = true
  finding_publishing_frequency = var.finding_publishing_frequency

  tags = var.tags
}

# Protection plans / features, enabled explicitly so the security posture
# is visible in code instead of hidden console clicks.

# S3 Protection: watches S3 data-plane events for suspicious access.
resource "aws_guardduty_detector_feature" "s3_protection" {
  detector_id = aws_guardduty_detector.this.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

# EKS Protection: audit-log monitoring for the cluster control plane.
resource "aws_guardduty_detector_feature" "eks_audit_logs" {
  detector_id = aws_guardduty_detector.this.id
  name        = "EKS_AUDIT_LOGS"
  status      = "ENABLED"
}

# EKS Runtime Monitoring: eBPF agent watching container workloads.
resource "aws_guardduty_detector_feature" "eks_runtime_monitoring" {
  detector_id = aws_guardduty_detector.this.id
  name        = "EKS_RUNTIME_MONITORING"
  status      = "ENABLED"

  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = "ENABLED"
  }
}

# Runtime Monitoring for EC2 / ECS workloads.
resource "aws_guardduty_detector_feature" "runtime_monitoring" {
  detector_id = aws_guardduty_detector.this.id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"

  additional_configuration {
    name   = "EC2_AGENT_MANAGEMENT"
    status = "ENABLED"
  }

  additional_configuration {
    name   = "ECS_FARGATE_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
}

# RDS Protection: login activity monitoring for Aurora / RDS databases.
resource "aws_guardduty_detector_feature" "rds_login_events" {
  detector_id = aws_guardduty_detector.this.id
  name        = "RDS_LOGIN_EVENTS"
  status      = "ENABLED"
}

# Lambda Protection: network activity monitoring for Lambda functions.
resource "aws_guardduty_detector_feature" "lambda_network_logs" {
  detector_id = aws_guardduty_detector.this.id
  name        = "LAMBDA_NETWORK_LOGS"
  status      = "ENABLED"
}

# Optional: near-real-time alerting on findings via SNS.
# GuardDuty publishing destinations export to S3 only, so findings reach
# SNS the standard way: GuardDuty publishes every finding to EventBridge,
# and a rule forwards them to the topic. Most teams consume findings
# through Security Hub instead - this stays optional for that reason.
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  count = var.enable_sns_alerting ? 1 : 0

  name        = "guardduty-findings-to-sns"
  description = "Forward GuardDuty findings to SNS for near-real-time alerting."

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
  })

  tags = var.tags
}

resource "aws_cloudwatch_event_target" "guardduty_findings_sns" {
  count = var.enable_sns_alerting ? 1 : 0

  rule = aws_cloudwatch_event_rule.guardduty_findings[0].name
  arn  = var.sns_topic_arn
}
