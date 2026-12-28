# IAM Access Analyzer (external access analyzer): continuously compares
# resource policies (S3, KMS, IAM roles, SQS, SNS, Lambda, Secrets Manager)
# against who can actually reach them, and raises a finding whenever a
# resource is reachable from OUTSIDE this account - public or cross-account.
#
# Type ACCOUNT = the analyzer's zone of trust is this account.
# (The alternative, ORGANIZATION, belongs in the org management account.)
resource "aws_accessanalyzer_analyzer" "this" {
  analyzer_name = var.analyzer_name
  type          = "ACCOUNT"

  tags = var.tags
}
