output "standards_subscription_arns" {
  description = "ARNs of the enabled Security Hub standards subscriptions."
  value       = { for k, sub in aws_securityhub_standards_subscription.this : k => sub.id }
}

output "finding_aggregator_arn" {
  description = "ARN of the finding aggregator, if enabled."
  value       = var.enable_finding_aggregator ? aws_securityhub_finding_aggregator.this[0].id : null
}
