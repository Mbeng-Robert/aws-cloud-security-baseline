provider "aws" {
  region = var.aws_region

  default_tags {
    tags = var.tags
  }
}

# 1. Encryption first - the KMS key is consumed by CloudTrail below.
module "kms" {
  source = "../../modules/kms"

  alias_name = "security-baseline-dev"
  tags       = var.tags
}

# 2. Audit logging: multi-region CloudTrail -> KMS-encrypted S3 + CloudWatch.
module "cloudtrail" {
  source = "../../modules/cloudtrail"

  trail_name  = "security-baseline-trail-dev"
  kms_key_arn = module.kms.key_arn
  tags        = var.tags
}

# 3. Threat detection.
module "guardduty" {
  source = "../../modules/guardduty"

  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = var.tags
}

# 4. Findings aggregation + standards scoring (single home region).
module "securityhub" {
  source = "../../modules/securityhub"

  aws_region = var.aws_region
  # Turn this on only when Security Hub is enabled in other regions too
  # and this region should become the aggregation region.
  enable_finding_aggregator = false
}

# 5. Configuration recording + detective rules.
module "config" {
  source = "../../modules/config"

  kms_key_arn = module.kms.key_arn
  tags        = var.tags
}

# 6. External-access findings for resource policies.
module "access_analyzer" {
  source = "../../modules/access-analyzer"

  analyzer_name = "security-baseline-analyzer-dev"
  tags          = var.tags
}

# 7. Account password policy (the preventive twin of the Config rule).
module "iam_hardening" {
  source = "../../modules/iam-hardening"

  minimum_password_length   = 14
  max_password_age          = 90
  password_reuse_prevention = 24
}

# 8. The one auto-fix: S3 Block Public Access removal -> Lambda -> SNS.
module "remediation" {
  source = "../../modules/remediation"

  function_name = "auto-remediate-s3-public-access-dev"
  alert_email   = var.alert_email
  kms_key_arn   = module.kms.key_arn
  tags          = var.tags
}
