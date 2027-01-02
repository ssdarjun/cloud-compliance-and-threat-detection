output "config_recorder_name" {
  description = "Name of the AWS Config configuration recorder."
  value       = aws_config_configuration_recorder.main.name
}

output "config_bucket_name" {
  description = "S3 bucket name storing AWS Config compliance snapshots."
  value       = aws_s3_bucket.config.bucket
}

output "config_rule_arns" {
  description = "Map of deployed AWS Config compliance & drift rule ARNs."
  value       = { for k, v in aws_config_config_rule.compliance : k => v.arn }
}

output "compliance_drift_event_rule_arn" {
  description = "EventBridge rule ARN capturing NON_COMPLIANT AWS Config transitions."
  value       = aws_cloudwatch_event_rule.config_non_compliant.arn
}
