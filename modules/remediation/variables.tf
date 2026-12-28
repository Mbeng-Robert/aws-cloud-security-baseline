variable "function_name" {
  description = "Name of the auto-remediation Lambda function."
  type        = string
  default     = "auto-remediate-s3-public-access"
}

variable "lambda_source_dir" {
  description = "Path to the Lambda source folder containing handler.py."
  type        = string
  default     = "../../lambda/auto-remediate-s3-public-access"
}

variable "alert_email" {
  description = "Optional email address to subscribe to the SNS alert topic. Email subscriptions need a manual confirmation click after apply. Leave null to manage subscriptions outside Terraform."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags applied to resources in this module."
  type        = map(string)
  default     = {}
}
