variable "alias_name" {
  description = "Alias for the customer-managed key, without the 'alias/' prefix."
  type        = string
  default     = "security-baseline"
}

variable "deletion_window_in_days" {
  description = "Waiting period before a scheduled key deletion takes effect."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Tags applied to the key and alias."
  type        = map(string)
  default     = {}
}
