"""AWS v2 collector — dispatches to per-service check modules.

This is a thin dispatcher. All SOC 2 evidence-producing logic lives in the
per-service modules (iam_checks, s3_checks, rds_checks, cloudtrail_checks) and the
exercise checks (restore_checks, dr_checks, incident_exercise_checks).
Add a new module and include its functions in ``CHECK_FUNCTIONS`` to extend
coverage.
"""

import logging

from collectors.aws import (
    cloudtrail_checks,
    dr_checks,
    iam_checks,
    incident_exercise_checks,
    rds_checks,
    restore_checks,
    s3_checks,
)
from collectors.base import BaseCollector, CheckResult

logger = logging.getLogger(__name__)


# The complete IAM action list that this collector exercises. The
# PermissionProber uses these to tell the admin exactly which policy
# statements the collector role must grant.
AWS_REQUIRED_PERMISSIONS = [
    "sts:GetCallerIdentity",
    # IAM
    "iam:ListUsers",
    "iam:ListMFADevices",
    "iam:ListVirtualMFADevices",
    "iam:ListAccessKeys",
    "iam:ListUserTags",
    "iam:GetAccountPasswordPolicy",
    "iam:GetLoginProfile",
    # S3
    "s3:ListAllMyBuckets",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketVersioning",
    "s3:GetBucketTagging",
    "s3:GetBucketPublicAccessBlock",
    # RDS
    "rds:DescribeDBInstances",
    # GuardDuty (access key rotation events check)
    "guardduty:ListDetectors",
    "guardduty:ListFindings",
    "guardduty:GetFindings",
    # CloudTrail
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetTrailStatus",
    # Exercise checks (docs/aws-exercise-checks.md). Reading the evidence store's objects
    # (s3:GetObject, s3:GetObjectVersion, s3:GetObjectRetention) is granted by the deployment on the
    # store bucket only, so those actions are not listed here.
    "backup:DescribeRestoreJob",
    "backup:ListRecoveryPointsByBackupVault",
    "backup:DescribeBackupVault",
    "cloudtrail:LookupEvents",
    "cloudwatch:GetMetricStatistics",
    "rds:DescribeDBSnapshots",
    "s3:ListBucketVersions",
    "s3:GetLifecycleConfiguration",
    "states:DescribeExecution",
    "states:GetExecutionHistory",
    "cloudformation:ListStacks",
    "tag:GetResources",
    "ecs:DescribeServices",
    "ecs:DescribeTaskDefinition",
    "ecr:DescribeImages",
    "secretsmanager:ListSecrets",
    "logs:DescribeLogGroups",
    "events:DescribeRule",
    "events:ListTargetsByRule",
    "sns:ListSubscriptionsByTopic",
    "sns:GetSubscriptionAttributes",
    "guardduty:GetDetector",
    "iam:ListRolePolicies",
    "iam:ListAttachedRolePolicies",
    "iam:GetRole",
    "lambda:GetFunctionConfiguration",
    "codecommit:GetFile",
]


CHECK_FUNCTIONS = [
    iam_checks.check_iam_mfa,
    iam_checks.check_password_policy,
    s3_checks.check_s3_encryption,
    s3_checks.check_s3_versioning,
    s3_checks.check_s3_public_access_block,
    rds_checks.check_rds_encryption,
    rds_checks.check_rds_backups,
    cloudtrail_checks.check_cloudtrail_enabled,
]

# Checks configured by the collector's non-secret settings: called as ``fn(session, settings)``
# with ``collector_config.config`` (see the ``iam_checks`` docstring for the access key settings).
SETTINGS_CHECK_FUNCTIONS = [
    iam_checks.check_access_key_age_for,
    iam_checks.check_access_key_rotation_events,
    restore_checks.check_restore_exercise,
    dr_checks.check_dr_exercise,
    incident_exercise_checks.check_incident_exercise,
]


class AWSCollector(BaseCollector):
    """Dispatches evidence collection across AWS services."""

    name = "aws"
    required_permissions = AWS_REQUIRED_PERMISSIONS

    def run(self) -> list[CheckResult]:
        resolved = self.resolved
        session = resolved.boto_session
        if session is None:
            return [
                CheckResult(
                    check_name="aws_run",
                    status="error",
                    message="No boto3 session available for AWS collector",
                )
            ]

        settings = dict(self.config.config or {})
        results: list[CheckResult] = []
        calls = [(fn, (session,)) for fn in CHECK_FUNCTIONS]
        calls += [(fn, (session, settings)) for fn in SETTINGS_CHECK_FUNCTIONS]
        for fn, args in calls:
            try:
                results.extend(fn(*args))
            except Exception as exc:  # noqa: BLE001
                logger.exception("Check function %s raised", fn.__name__)
                results.append(
                    CheckResult(
                        check_name=fn.__name__,
                        status="error",
                        message=str(exc),
                    )
                )
        return results
