output "guardduty_detector_id" {
  description = "ID of the AWS GuardDuty detector."
  value       = aws_guardduty_detector.main.id
}

output "guardduty_detector_arn" {
  description = "ARN of the AWS GuardDuty detector."
  value       = aws_guardduty_detector.main.arn
}

output "securityhub_arn" {
  description = "ARN of the AWS Security Hub resource."
  value       = aws_securityhub_account.main.arn
}

output "guardduty_product_subscription_arn" {
  description = "ARN of the GuardDuty integration subscription in Security Hub."
  value       = aws_securityhub_product_subscription.guardduty.arn
}

output "high_severity_insight_arn" {
  description = "ARN of the Security Hub insight tracking high and critical GuardDuty findings."
  value       = aws_securityhub_insight.high_severity_guardduty.arn
}

output "threat_intel_bucket_arn" {
  description = "ARN of the S3 bucket storing custom threat intelligence lists, if created."
  value       = var.create_threat_intel_bucket ? aws_s3_bucket.threat_intel[0].arn : null
}
