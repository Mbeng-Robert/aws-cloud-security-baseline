output "cloudtrail_arn" {
  description = "ARN of the CloudTrail trail."
  value       = module.cloudtrail.trail_arn
}

output "cloudtrail_bucket" {
  description = "S3 bucket receiving CloudTrail logs."
  value       = module.cloudtrail.bucket_name
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = module.guardduty.detector_id
}

output "config_rule_names" {
  description = "Managed Config rules deployed."
  value       = module.config.rule_names
}

output "access_analyzer_arn" {
  description = "IAM Access Analyzer ARN."
  value       = module.access_analyzer.analyzer_arn
}

output "remediation_lambda_arn" {
  description = "Auto-remediation Lambda ARN."
  value       = module.remediation.lambda_function_arn
}

output "alert_topic_arn" {
  description = "SNS topic for remediation alerts."
  value       = module.remediation.alert_topic_arn
}

output "kms_key_arn" {
  description = "Baseline KMS key ARN."
  value       = module.kms.key_arn
}
