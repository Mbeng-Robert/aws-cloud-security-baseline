variable "minimum_password_length" {
  description = "Minimum IAM user password length."
  type        = number
  default     = 14
}

variable "max_password_age" {
  description = "Days before IAM user passwords expire."
  type        = number
  default     = 90
}

variable "password_reuse_prevention" {
  description = "How many previous passwords IAM remembers and blocks re-use of."
  type        = number
  default     = 24
}

variable "hard_expiry" {
  description = "If true, expired passwords can only be reset by an administrator."
  type        = bool
  default     = false
}
