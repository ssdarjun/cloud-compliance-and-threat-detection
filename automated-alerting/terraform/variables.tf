variable "environment" {
  description = "Deployment environment name (e.g., dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "alert_email" {
  description = "Optional email address subscribed to the security alerts SNS topic."
  type        = string
  default     = ""
}

variable "webhook_url" {
  description = "Optional HTTPS webhook URL (Slack, PagerDuty, MS Teams, or generic endpoint)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "webhook_provider" {
  description = "Webhook payload format: slack, pagerduty, teams, or generic."
  type        = string
  default     = "slack"

  validation {
    condition     = contains(["slack", "pagerduty", "teams", "generic"], var.webhook_provider)
    error_message = "webhook_provider must be one of: slack, pagerduty, teams, generic."
  }
}

variable "webhook_signing_secret" {
  description = "Optional HMAC-SHA256 secret used to sign generic webhook payloads (X-Signature-256 header)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "pagerduty_routing_key" {
  description = "Optional PagerDuty Events API v2 routing key (required when webhook_provider = pagerduty)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "min_alert_severity" {
  description = "Minimum severity level forwarded by the alert router (LOW, MEDIUM, HIGH, CRITICAL)."
  type        = string
  default     = "HIGH"
}

variable "tags" {
  description = "Common tags applied to all taggable resources."
  type        = map(string)
  default = {
    ManagedBy = "Terraform"
    Scope     = "automated-alerting"
  }
}
