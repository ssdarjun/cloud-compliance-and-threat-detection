output "cloudtrail_arn" {
  description = "ARN of the centralized multi-region CloudTrail."
  value       = aws_cloudtrail.centralized.arn
}

output "cloudtrail_bucket_name" {
  description = "Name of the S3 bucket storing encrypted CloudTrail logs and digest files."
  value       = aws_s3_bucket.cloudtrail.bucket
}

output "cloudtrail_kms_key_arn" {
  description = "ARN of the customer-managed KMS key encrypting CloudTrail logs."
  value       = aws_kms_key.cloudtrail.arn
}

output "cloudwatch_log_group_arn" {
  description = "ARN of the CloudWatch Log Group receiving CloudTrail events."
  value       = aws_cloudwatch_log_group.cloudtrail.arn
}

output "cis_alarm_arns" {
  description = "Map of CIS CloudWatch Metric Alarm ARNs."
  value       = { for k, v in aws_cloudwatch_metric_alarm.cis : k => v.arn }
}
