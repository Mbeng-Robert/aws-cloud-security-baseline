terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }

  # Remote state. Fill in real values before the first init:
  #   terraform init -backend-config="bucket=<your-state-bucket>" ...
  # or replace the placeholders below. The state bucket itself should be
  # versioned, KMS-encrypted and public-access-blocked - same pattern as
  # the buckets this baseline creates.
  backend "s3" {
    bucket       = "REPLACE-ME-terraform-state"
    key          = "aws-cloud-security-baseline/dev/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
