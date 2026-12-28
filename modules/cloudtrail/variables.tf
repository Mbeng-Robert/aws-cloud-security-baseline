variable "trail_name" {
  description = "Name of the CloudTrail trail."
  type        = string
  default     = "security-baseline-trail"
}

variable "kms_key_arn" {
  description = "ARN of the customer-managed KMS key used to encrypt the trail S3 bucket and log files. Pass the output of the kms module."
  type        = string
}

variable "log_retention_in_days" {
  description = "CloudWatch Logs retention for the trail log group."
  type        = number
  default     = 365
}

variable "tags" {
  description = "Tags applied to resources in this module."
  type        = map(string)
  default     = {}
}
