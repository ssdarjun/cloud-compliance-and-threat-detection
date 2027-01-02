variable "environment" {
  description = "Deployment environment name (e.g., dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "delivery_frequency" {
  description = "Frequency with which AWS Config delivers configuration snapshots."
  type        = string
  default     = "Six_Hours"

  validation {
    condition = contains(
      ["One_Hour", "Three_Hours", "Six_Hours", "Twelve_Hours", "TwentyFour_Hours"],
      var.delivery_frequency
    )
    error_message = "delivery_frequency must be One_Hour, Three_Hours, Six_Hours, Twelve_Hours, or TwentyFour_Hours."
  }
}

variable "restricted_ports" {
  description = "Comma-separated list of sensitive ports blocked from public ingress by RESTRICTED_INCOMING_TRAFFIC."
  type        = list(number)
  default     = [22, 3389, 3306, 5432, 6379]
}

variable "sns_topic_arn" {
  description = "Optional SNS Topic ARN for AWS Config compliance change and drift notifications."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common tags applied to all taggable resources."
  type        = map(string)
  default = {
    ManagedBy = "Terraform"
    Scope     = "compliance-drift"
  }
}
