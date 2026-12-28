variable "finding_publishing_frequency" {
  description = "How often GuardDuty exports findings (FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS)."
  type        = string
  default     = "FIFTEEN_MINUTES"
}

variable "enable_sns_alerting" {
  description = "Forward GuardDuty findings to an SNS topic in near real time via EventBridge (publishing destinations export to S3 only)."
  type        = bool
  default     = false
}

variable "sns_topic_arn" {
  description = "SNS topic ARN that receives GuardDuty findings. Required when enable_sns_alerting is true; the topic policy must allow events.amazonaws.com to publish."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags applied to the detector."
  type        = map(string)
  default     = {}
}
