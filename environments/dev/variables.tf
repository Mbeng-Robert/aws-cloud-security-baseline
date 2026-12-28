variable "aws_region" {
  description = "Home region for the baseline (Security Hub aggregation region if enabled later)."
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Optional email for S3 public-access remediation alerts (SNS email subscription - needs a confirmation click after apply)."
  type        = string
  default     = null
}

variable "tags" {
  description = "Default tags for everything in this environment."
  type        = map(string)
  default = {
    Project     = "aws-cloud-security-baseline"
    Environment = "dev"
    ManagedBy   = "terraform"
  }
}
