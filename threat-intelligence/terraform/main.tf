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

  guardduty_features = {
    S3_DATA_EVENTS         = var.enable_s3_protection
    EKS_AUDIT_LOGS         = var.enable_eks_audit_logs
    EBS_MALWARE_PROTECTION = var.enable_ebs_malware_protection
    RDS_LOGIN_EVENTS       = var.enable_rds_login_events
    LAMBDA_NETWORK_LOGS    = var.enable_lambda_network_logs
    RUNTIME_MONITORING     = var.enable_runtime_monitoring
  }
}

# -----------------------------------------------------------------------------
# AWS GuardDuty Detector & Protection Features
# -----------------------------------------------------------------------------

resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = var.finding_publishing_frequency
  tags                         = local.common_tags
}

resource "aws_guardduty_detector_feature" "protection" {
  for_each = local.guardduty_features

  detector_id = aws_guardduty_detector.main.id
  name        = each.key
  status      = each.value ? "ENABLED" : "DISABLED"
}

# -----------------------------------------------------------------------------
# Optional Threat Intelligence / Trusted IP S3 Storage
# -----------------------------------------------------------------------------

resource "aws_s3_bucket" "threat_intel" {
  count  = var.create_threat_intel_bucket ? 1 : 0
  bucket = "guardduty-threat-intel-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.name}-${var.environment}"
  tags   = local.common_tags
}

resource "aws_s3_bucket_versioning" "threat_intel" {
  count  = var.create_threat_intel_bucket ? 1 : 0
  bucket = aws_s3_bucket.threat_intel[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "threat_intel" {
  count  = var.create_threat_intel_bucket ? 1 : 0
  bucket = aws_s3_bucket.threat_intel[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "threat_intel" {
  count  = var.create_threat_intel_bucket ? 1 : 0
  bucket = aws_s3_bucket.threat_intel[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_guardduty_threatintelset" "custom" {
  count = var.create_threat_intel_bucket && var.threat_intel_list_key != "" ? 1 : 0

  activate    = true
  detector_id = aws_guardduty_detector.main.id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.threat_intel[0].bucket}/${var.threat_intel_list_key}"
  name        = "custom-threat-intel-${var.environment}"
  tags        = local.common_tags
}

resource "aws_guardduty_ipset" "trusted" {
  count = var.create_threat_intel_bucket && var.trusted_ip_list_key != "" ? 1 : 0

  activate    = true
  detector_id = aws_guardduty_detector.main.id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.threat_intel[0].bucket}/${var.trusted_ip_list_key}"
  name        = "trusted-ip-list-${var.environment}"
  tags        = local.common_tags
}

# -----------------------------------------------------------------------------
# AWS Security Hub & GuardDuty Integration
# -----------------------------------------------------------------------------

resource "aws_securityhub_account" "main" {
  enable_default_standards  = false
  auto_enable_controls      = true
  control_finding_generator = "SECURITY_CONTROL"
}

resource "aws_securityhub_product_subscription" "guardduty" {
  depends_on  = [aws_securityhub_account.main, aws_guardduty_detector.main]
  product_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::product/aws/guardduty"
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count         = var.enable_fsbp_standard ? 1 : 0
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
}

resource "aws_securityhub_standards_subscription" "cis" {
  count         = var.enable_cis_standard ? 1 : 0
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::standards/cis-aws-foundations-benchmark/v/1.4.0"
}

resource "aws_securityhub_standards_subscription" "pci_dss" {
  count         = var.enable_pci_dss_standard ? 1 : 0
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::standards/pci-dss/v/3.2.1"
}

resource "aws_securityhub_insight" "high_severity_guardduty" {
  depends_on = [aws_securityhub_product_subscription.guardduty]
  name       = "High and Critical GuardDuty Findings (${var.environment})"

  filters {
    product_name {
      comparison = "EQUALS"
      value      = "GuardDuty"
    }

    severity_label {
      comparison = "EQUALS"
      value      = "HIGH"
    }

    severity_label {
      comparison = "EQUALS"
      value      = "CRITICAL"
    }

    workflow_status {
      comparison = "EQUALS"
      value      = "NEW"
    }

    record_state {
      comparison = "EQUALS"
      value      = "ACTIVE"
    }
  }

  group_by_attribute = "ResourceId"
}
