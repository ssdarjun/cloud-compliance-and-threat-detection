data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  common_tags = merge(
    var.tags,
    {
      Environment = var.environment
    }
  )

  config_bucket_name = "aws-config-compliance-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.name}-${var.environment}"

  managed_rules = {
    restricted_ssh = {
      source_identifier = "INCOMING_SSH_DISABLED"
      description       = "Checks that security groups do not allow unrestricted incoming SSH (0.0.0.0/0 or ::/0)."
      input_parameters  = null
    }
    restricted_common_ports = {
      source_identifier = "RESTRICTED_INCOMING_TRAFFIC"
      description       = "Checks that security groups do not allow unrestricted incoming traffic to sensitive ports."
      input_parameters = jsonencode({
        for idx, port in var.restricted_ports : "blockedPort${idx + 1}" => tostring(port)
      })
    }
    s3_public_read_prohibited = {
      source_identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      description       = "Checks that S3 buckets do not allow public read access."
      input_parameters  = null
    }
    s3_encryption_enabled = {
      source_identifier = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
      description       = "Checks that S3 buckets have server-side encryption enabled."
      input_parameters  = null
    }
    ebs_encrypted_volumes = {
      source_identifier = "ENCRYPTED_VOLUMES"
      description       = "Checks that attached EBS volumes are encrypted."
      input_parameters  = null
    }
    root_account_mfa = {
      source_identifier = "ROOT_ACCOUNT_MFA_ENABLED"
      description       = "Checks that MFA is enabled for the AWS account root user."
      input_parameters  = null
    }
    iam_user_mfa = {
      source_identifier = "IAM_USER_MFA_ENABLED"
      description       = "Checks that IAM users have MFA enabled."
      input_parameters  = null
    }
    cloudtrail_enabled = {
      source_identifier = "CLOUD_TRAIL_ENABLED"
      description       = "Checks that AWS CloudTrail is enabled in the account."
      input_parameters  = null
    }
    cloudtrail_log_validation = {
      source_identifier = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
      description       = "Checks that CloudTrail log file integrity validation is enabled."
      input_parameters  = null
    }
    cloudformation_drift_check = {
      source_identifier = "CLOUDFORMATION_STACK_DRIFT_DETECTION_CHECK"
      description       = "Checks whether CloudFormation stacks have drifted from their template configurations."
      input_parameters  = null
    }
  }
}

# -----------------------------------------------------------------------------
# Encrypted S3 Delivery Bucket for AWS Config Snapshots
# -----------------------------------------------------------------------------

resource "aws_s3_bucket" "config" {
  bucket = local.config_bucket_name
  tags   = local.common_tags
}

resource "aws_s3_bucket_versioning" "config" {
  bucket = aws_s3_bucket.config.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "config" {
  bucket = aws_s3_bucket.config.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "config" {
  bucket = aws_s3_bucket.config.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# -----------------------------------------------------------------------------
# AWS Config IAM Role, Configuration Recorder & Delivery Channel
# -----------------------------------------------------------------------------

resource "aws_iam_role" "config" {
  name = "aws-config-compliance-role-${var.environment}"
  tags = local.common_tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "config.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_s3" {
  name = "aws-config-s3-delivery"
  role = aws_iam_role.config.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketAcl", "s3:ListBucket"]
        Resource = aws_s3_bucket.config.arn
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.config.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/Config/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "main" {
  name     = "compliance-recorder-${var.environment}"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  depends_on = [aws_config_configuration_recorder.main]

  name           = "compliance-delivery-${var.environment}"
  s3_bucket_name = aws_s3_bucket.config.bucket
  sns_topic_arn  = var.sns_topic_arn != "" ? var.sns_topic_arn : null

  snapshot_delivery_properties {
    delivery_frequency = var.delivery_frequency
  }
}

resource "aws_config_configuration_recorder_status" "main" {
  depends_on = [aws_config_delivery_channel.main]

  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
}

# -----------------------------------------------------------------------------
# AWS Config Managed Compliance & Drift Rules
# -----------------------------------------------------------------------------

resource "aws_config_config_rule" "compliance" {
  for_each   = local.managed_rules
  depends_on = [aws_config_configuration_recorder_status.main]

  name             = "${each.key}-${var.environment}"
  description      = each.value.description
  input_parameters = each.value.input_parameters
  tags             = local.common_tags

  source {
    owner             = "AWS"
    source_identifier = each.value.source_identifier
  }
}

# -----------------------------------------------------------------------------
# EventBridge Rule for Non-Compliant / Drift State Changes
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "config_non_compliant" {
  name        = "config-compliance-drift-alert-${var.environment}"
  description = "Captures AWS Config compliance changes transitioning to NON_COMPLIANT."
  tags        = local.common_tags

  event_pattern = jsonencode({
    source      = ["aws.config"]
    detail-type = ["Config Rules Compliance Change"]
    detail = {
      messageType = ["ComplianceChangeNotification"]
      newEvaluationResult = {
        complianceType = ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "config_sns" {
  count     = var.sns_topic_arn != "" ? 1 : 0
  rule      = aws_cloudwatch_event_rule.config_non_compliant.name
  target_id = "ComplianceAlertsSNS"
  arn       = var.sns_topic_arn
}
