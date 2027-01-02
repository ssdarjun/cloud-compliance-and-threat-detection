output "sns_topic_arn" {
  description = "ARN of the encrypted security anomaly alerts SNS topic."
  value       = aws_sns_topic.security_alerts.arn
}

output "lambda_function_arn" {
  description = "ARN of the security alert router Lambda function."
  value       = aws_lambda_function.alert_router.arn
}

output "dlq_arn" {
  description = "ARN of the SQS Dead-Letter Queue for failed alert deliveries."
  value       = aws_sqs_queue.alert_dlq.arn
}

output "eventbridge_rule_arns" {
  description = "Map of EventBridge security detection rule ARNs."
  value       = { for k, v in aws_cloudwatch_event_rule.security : k => v.arn }
}
