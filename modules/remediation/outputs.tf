output "lambda_function_arn" {
  description = "ARN of the auto-remediation Lambda function."
  value       = aws_lambda_function.this.arn
}

output "lambda_function_name" {
  description = "Name of the auto-remediation Lambda function."
  value       = aws_lambda_function.this.function_name
}

output "alert_topic_arn" {
  description = "ARN of the SNS topic that receives remediation alerts."
  value       = aws_sns_topic.alerts.arn
}

output "event_rule_arn" {
  description = "ARN of the EventBridge rule that triggers remediation."
  value       = aws_cloudwatch_event_rule.s3_public_access_removed.arn
}
