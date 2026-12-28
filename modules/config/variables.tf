variable "password_policy_parameters" {
  description = "Input parameters for the iam-password-policy Config rule."
  type = object({
    RequireUppercaseCharacters = optional(string, "true")
    RequireLowercaseCharacters = optional(string, "true")
    RequireSymbols             = optional(string, "true")
    RequireNumbers             = optional(string, "true")
    MinimumPasswordLength      = optional(string, "14")
    PasswordReusePrevention    = optional(string, "24")
    MaxPasswordAge             = optional(string, "90")
  })
  default = {}
}

variable "restricted_ssh_port" {
  description = "Port checked by the restricted-common-ports rule (22 = SSH by default)."
  type        = string
  default     = "22"
}

variable "kms_key_arn" {
  description = "ARN of the customer-managed KMS key used to encrypt the delivery bucket and notification topic. Pass the output of the kms module."
  type        = string
}

variable "tags" {
  description = "Tags applied to resources in this module."
  type        = map(string)
  default     = {}
}
