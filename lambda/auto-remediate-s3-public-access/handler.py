"""Auto-remediation: re-apply S3 Block Public Access when it is removed.

Trigger : EventBridge rule matching CloudTrail API events
          (DeletePublicAccessBlock on S3) - wired up in modules/remediation.
Action  : PutBucketPublicAccessBlock with all four settings = True on the
          affected bucket, then publish an SNS alert with the bucket name
          and the original event detail so a human still investigates WHY
          the block was removed.

Design notes
------------
- Alert-first mindset: the fix is instant and safe (turning a safety ON),
  but the alert is the important part - a removed block is a signal, not
  just a misconfiguration.
- Least privilege: the execution role for this function can only call
  s3:PutBucketPublicAccessBlock / GetBucketPublicAccessBlock, write its
  own logs, and publish to the one alert topic (see modules/remediation).
- Idempotent: if the block is already fully on, the Put call is a no-op
  success, so duplicate events are harmless.
"""

import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3 = boto3.client("s3")
sns = boto3.client("sns")

ALERT_TOPIC_ARN = os.environ["ALERT_TOPIC_ARN"]

FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _bucket_from_event(event: dict) -> str | None:
    """Pull the bucket name out of a CloudTrail-via-EventBridge event."""
    detail = event.get("detail", {})
    params = detail.get("requestParameters", {}) or {}
    # DeletePublicAccessBlock carries the bucket as a plain string.
    bucket = params.get("bucketName")
    if isinstance(bucket, dict):  # defensive: some events nest the value
        bucket = bucket.get("value")
    return bucket


def _who_removed_it(event: dict) -> str:
    identity = event.get("detail", {}).get("userIdentity", {}) or {}
    return (
        identity.get("arn")
        or identity.get("principalId")
        or "unknown principal"
    )


def lambda_handler(event, context):
    logger.info("Received event: %s", json.dumps(event))

    bucket = _bucket_from_event(event)
    if not bucket:
        logger.warning("No bucket name in event - nothing to remediate.")
        return {"statusCode": 400, "body": "no bucket in event"}

    actor = _who_removed_it(event)
    event_name = event.get("detail", {}).get("eventName", "unknown")

    # 1. Re-apply the full public access block.
    try:
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=FULL_BLOCK,
        )
        logger.info("Re-applied Block Public Access on bucket: %s", bucket)
        remediated = True
    except ClientError as exc:
        logger.error("Failed to remediate bucket %s: %s", bucket, exc)
        remediated = False

    # 2. Always alert a human - fixed or not.
    status = "REMEDIATED" if remediated else "REMEDIATION FAILED"
    message = (
        f"S3 Block Public Access change detected - {status}\n"
        f"Bucket: {bucket}\n"
        f"Event: {event_name}\n"
        f"Changed by: {actor}\n"
        f"Account: {event.get('account', 'unknown')}\n"
        f"Region: {event.get('region', 'unknown')}\n"
        f"Time: {event.get('time', 'unknown')}\n\n"
        "Action taken: full Block Public Access "
        "(BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, "
        "RestrictPublicBuckets) re-applied by Lambda.\n\n"
        "Next step: confirm this change was expected. An unexpected "
        "removal of Block Public Access is a security incident until "
        "proven otherwise.\n\n"
        f"Original event detail:\n{json.dumps(event.get('detail', {}), indent=2, default=str)}"
    )
    sns.publish(
        TopicArn=ALERT_TOPIC_ARN,
        Subject=f"[{status}] S3 public access block removed on {bucket}"[:100],
        Message=message,
    )

    return {
        "statusCode": 200 if remediated else 500,
        "body": json.dumps({"bucket": bucket, "remediated": remediated}),
    }
