# Auto-remediation for ONE thing only: S3 Block Public Access removal.
#
# Why only this one? Re-applying Block Public Access is:
#   - instant, reversible, and cannot break a workload that was designed
#     to be private (public buckets should not exist in this account), and
#   - the highest-blast-radius misconfiguration in AWS (public data leak).
# Everything else in this baseline is alert-first. See the README.

# ---------------------------------------------------------------------------
# SNS alert topic
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "alerts" {
  name              = "s3-public-access-alerts"
  kms_master_key_id = var.kms_key_arn
  tags              = var.tags
}

resource "aws_sns_topic_subscription" "email" {
  count = var.alert_email != null ? 1 : 0

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------------------------------------------------------------------------
# Lambda: least-privilege execution role
# It can ONLY: re-apply/get the public access block on S3 buckets, write
# its own CloudWatch logs, and publish to the one alert topic above.
# ---------------------------------------------------------------------------
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = var.lambda_source_dir
  output_path = "${path.module}/.build/${var.function_name}.zip"
}

resource "aws_iam_role" "lambda" {
  name = "${var.function_name}-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "lambda" {
  name = "${var.function_name}-policy"
  role = aws_iam_role.lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RemediateS3PublicAccess"
        Effect = "Allow"
        Action = [
          "s3:PutBucketPublicAccessBlock",
          "s3:GetBucketPublicAccessBlock"
        ]
        Resource = "arn:aws:s3:::*"
      },
      {
        Sid      = "PublishAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Sid      = "SendToDeadLetterQueue"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.lambda_dlq.arn
      },
      {
        Sid    = "XRayTracing"
        Effect = "Allow"
        Action = [
          "xray:PutTraceSegments",
          "xray:PutTelemetryRecords"
        ]
        Resource = "*"
      },
      {
        Sid    = "WriteOwnLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:log-group:/aws/lambda/${var.function_name}:*"
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.function_name}"
  retention_in_days = 365
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

# Dead-letter queue: if remediation itself fails (throttling, a deleted
# bucket, a permissions change), the failed event lands here instead of
# vanishing, so a human can see that the safety net missed.
resource "aws_sqs_queue" "lambda_dlq" {
  name                      = "${var.function_name}-dlq"
  kms_master_key_id         = var.kms_key_arn
  message_retention_seconds = 1209600 # 14 days, the SQS maximum
  tags                      = var.tags
}

resource "aws_lambda_function" "this" {
  #checkov:skip=CKV_AWS_272:Code signing is not configured: the deployment package is built from this repository by Terraform's archive_file at apply time and pinned by source_code_hash, so there is no external artefact pipeline for AWS Signer to sign. Adding a Signer profile + code-signing config is an org-level decision documented in the README limitations.
  #checkov:skip=CKV_AWS_173:Not settable from Terraform: aws_lambda_function in AWS provider v5 has no kms_key_id argument, so a customer-managed key for environment variables cannot be selected in code. The only environment variable here is a non-secret SNS topic ARN, and Lambda encrypts environment variables at rest with its AWS-managed key by default.
  #checkov:skip=CKV_AWS_117:This function only calls S3 and SNS public service endpoints and touches no VPC resource. Putting it in a VPC would force NAT or VPC endpoints for those calls - extra cost and moving parts for a 60-second remediation function - with no network-isolation benefit.
  function_name = var.function_name
  description   = "Re-applies S3 Block Public Access when it is removed, and alerts SNS."
  role          = aws_iam_role.lambda.arn
  handler       = "handler.lambda_handler"
  runtime       = "python3.12"
  timeout       = 60

  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256

  # Remediation events are rare (a Block Public Access removal). A small
  # reserved cap keeps a malformed event storm from scaling this function
  # - and its S3 API calls - without limit.
  reserved_concurrent_executions = 10

  dead_letter_config {
    target_arn = aws_sqs_queue.lambda_dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  tags = var.tags

  depends_on = [
    aws_iam_role_policy.lambda,
    aws_cloudwatch_log_group.lambda
  ]
}

# ---------------------------------------------------------------------------
# EventBridge: CloudTrail API event -> Lambda
# DeletePublicAccessBlock is the API call that removes a bucket's block.
# (The account-level equivalent, s3control, should be watched the same way
# in a full org rollout - noted in the README limitations.)
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "s3_public_access_removed" {
  name        = "s3-public-access-block-removed"
  description = "Fires when a bucket-level S3 Block Public Access is deleted via the DeletePublicAccessBlock API."

  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName   = ["DeletePublicAccessBlock"]
    }
  })

  tags = var.tags
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.s3_public_access_removed.name
  arn  = aws_lambda_function.this.arn
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_public_access_removed.arn
}
