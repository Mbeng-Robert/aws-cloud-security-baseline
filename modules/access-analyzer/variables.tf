variable "analyzer_name" {
  description = "Name of the IAM Access Analyzer."
  type        = string
  default     = "security-baseline-analyzer"
}

variable "tags" {
  description = "Tags applied to the analyzer."
  type        = map(string)
  default     = {}
}
