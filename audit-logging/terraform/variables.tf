variable "environment" {
  description = "Deployment environment name (e.g., dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "trail_name" {
  description = "Name of the centralized AWS CloudTrail trail."
  type        = string
  default     = "centralized-security-audit-trail"
}

variable "is_organization_trail" {
  description = "Whether the trail logs events for all accounts in an AWS Organization."
  type        = bool
  default     = false
}

variable "enable_s3_data_events" {
  description = "Capture S3 object-level data events (read/write) in CloudTrail."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "Retention period in days for CloudTrail CloudWatch Logs."
  type        = number
  default     = 365
}

variable "s3_glacier_transition_days" {
  description = "Number of days after which CloudTrail S3 logs transition to Glacier."
  type        = number
  default     = 90
}

variable "s3_expiration_days" {
  description = "Number of days after which CloudTrail S3 logs expire (default 7 years)."
  type        = number
  default     = 2555
}

variable "alarm_sns_topic_arn" {
  description = "Optional SNS Topic ARN to receive CIS CloudWatch alarm notifications."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common tags applied to all taggable resources."
  type        = map(string)
  default = {
    ManagedBy = "Terraform"
    Scope     = "audit-logging"
  }
}
