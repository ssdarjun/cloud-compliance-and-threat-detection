variable "environment" {
  description = "Deployment environment name (e.g., dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "finding_publishing_frequency" {
  description = "Frequency of notifications sent for subsequent finding occurrences."
  type        = string
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.finding_publishing_frequency)
    error_message = "finding_publishing_frequency must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

variable "enable_s3_protection" {
  description = "Enable GuardDuty S3 Data Events protection."
  type        = bool
  default     = true
}

variable "enable_eks_audit_logs" {
  description = "Enable GuardDuty EKS Audit Logs protection."
  type        = bool
  default     = true
}

variable "enable_ebs_malware_protection" {
  description = "Enable GuardDuty Malware Protection for EC2/EBS."
  type        = bool
  default     = true
}

variable "enable_rds_login_events" {
  description = "Enable GuardDuty RDS Login Activity Monitoring."
  type        = bool
  default     = true
}

variable "enable_lambda_network_logs" {
  description = "Enable GuardDuty Lambda Protection."
  type        = bool
  default     = true
}

variable "enable_runtime_monitoring" {
  description = "Enable GuardDuty Runtime Monitoring."
  type        = bool
  default     = true
}

variable "enable_fsbp_standard" {
  description = "Subscribe to AWS Foundational Security Best Practices v1.0.0 standard."
  type        = bool
  default     = true
}

variable "enable_cis_standard" {
  description = "Subscribe to CIS AWS Foundations Benchmark v1.4.0 standard."
  type        = bool
  default     = true
}

variable "enable_pci_dss_standard" {
  description = "Subscribe to PCI DSS v3.2.1 standard."
  type        = bool
  default     = false
}

variable "create_threat_intel_bucket" {
  description = "Create an encrypted S3 bucket to store custom GuardDuty threat intelligence and trusted IP lists."
  type        = bool
  default     = true
}

variable "threat_intel_list_key" {
  description = "Optional S3 object key for a custom GuardDuty ThreatIntelSet (TXT format). Leave empty to skip."
  type        = string
  default     = ""
}

variable "trusted_ip_list_key" {
  description = "Optional S3 object key for a custom GuardDuty TrustedIPSet (TXT format). Leave empty to skip."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common tags applied to all taggable resources."
  type        = map(string)
  default = {
    ManagedBy = "Terraform"
    Scope     = "native-threat-intelligence"
  }
}
