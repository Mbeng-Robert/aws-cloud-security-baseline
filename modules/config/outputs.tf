output "recorder_name" {
  description = "Name of the Config configuration recorder."
  value       = aws_config_configuration_recorder.this.name
}

output "delivery_bucket_name" {
  description = "S3 bucket receiving Config snapshots and history."
  value       = aws_s3_bucket.config.id
}

output "sns_topic_arn" {
  description = "SNS topic Config publishes delivery notifications to."
  value       = aws_sns_topic.config.arn
}

output "rule_names" {
  description = "Names of the managed Config rules deployed."
  value = [
    aws_config_config_rule.s3_public_read_prohibited.name,
    aws_config_config_rule.s3_public_write_prohibited.name,
    aws_config_config_rule.encrypted_volumes.name,
    aws_config_config_rule.iam_password_policy.name,
    aws_config_config_rule.root_mfa_enabled.name,
    aws_config_config_rule.vpc_flow_logs_enabled.name,
    aws_config_config_rule.cloud_trail_enabled.name,
    aws_config_config_rule.restricted_common_ports.name,
  ]
}
