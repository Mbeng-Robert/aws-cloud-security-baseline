output "password_policy_minimum_length" {
  description = "Minimum password length enforced by the account password policy."
  value       = aws_iam_account_password_policy.this.minimum_password_length
}

output "password_policy_expire_passwords" {
  description = "Whether passwords expire under the account password policy."
  value       = aws_iam_account_password_policy.this.expire_passwords
}
