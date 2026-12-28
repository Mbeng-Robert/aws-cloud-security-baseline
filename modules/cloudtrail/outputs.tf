output "trail_arn" {
  description = "ARN of the CloudTrail trail."
  value       = aws_cloudtrail.this.arn
}

output "trail_name" {
  description = "Name of the CloudTrail trail."
  value       = aws_cloudtrail.this.name
}

output "bucket_name" {
  description = "Name of the S3 bucket receiving trail logs."
  value       = aws_s3_bucket.trail.id
}

output "bucket_arn" {
  description = "ARN of the S3 bucket receiving trail logs."
  value       = aws_s3_bucket.trail.arn
}

output "log_group_arn" {
  description = "ARN of the CloudWatch log group receiving trail events."
  value       = aws_cloudwatch_log_group.trail.arn
}
