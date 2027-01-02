locals {
  common_tags = merge(
    var.tags,
    {
      Environment = var.environment
    }
  )

  eventbridge_rules = {
    sg_open_ingress = {
      description = "Detect EC2 security group ingress/egress modifications (inspected for 0.0.0.0/0 and ::/0)."
      pattern     = file("${path.module}/../rules/security-group-open-ingress.json")
    }
    guardduty_high_severity = {
      description = "Detect high and critical AWS GuardDuty findings (severity >= 7)."
      pattern     = file("${path.module}/../rules/guardduty-high-severity.json")
    }
    iam_root_escalation = {
      description = "Detect root console logins and IAM privilege escalation API calls."
      pattern     = file("${path.module}/../rules/iam-root-and-privilege-escalation.json")
    }
    cloudtrail_s3_tampering = {
      description = "Detect CloudTrail logging disruption and S3 public access policy tampering."
      pattern     = file("${path.module}/../rules/cloudtrail-and-s3-tampering.json")
    }
  }
}

# -----------------------------------------------------------------------------
# KMS Key & Encrypted SNS Topic for Security Alerts
# -----------------------------------------------------------------------------

resource "aws_kms_key" "alerts" {
  description             = "CMK for security alerting SNS topic and SQS DLQ (${var.environment})"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = local.common_tags
}

resource "aws_sns_topic" "security_alerts" {
  name              = "security-anomaly-alerts-${var.environment}"
  kms_master_key_id = aws_kms_key.alerts.id
  tags              = local.common_tags
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# -----------------------------------------------------------------------------
# Dead-Letter Queue & Lambda Alert Router
# -----------------------------------------------------------------------------

resource "aws_sqs_queue" "alert_dlq" {
  name                      = "security-alert-router-dlq-${var.environment}"
  kms_master_key_id         = aws_kms_key.alerts.id
  message_retention_seconds = 1209600
  tags                      = local.common_tags
}

data "archive_file" "alert_router" {
  type        = "zip"
  source_file = "${path.module}/../lambda/alert_router.py"
  output_path = "${path.module}/alert_router.zip"
}

resource "aws_iam_role" "alert_router" {
  name = "security-alert-router-role-${var.environment}"
  tags = local.common_tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "alert_router" {
  name = "security-alert-router-policy"
  role = aws_iam_role.alert_router.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.security_alerts.arn
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.alert_dlq.arn
      },
      {
        Effect = "Allow"
        Action = [
          "kms:GenerateDataKey",
          "kms:Decrypt"
        ]
        Resource = aws_kms_key.alerts.arn
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "alert_router" {
  name              = "/aws/lambda/security-alert-router-${var.environment}"
  retention_in_days = 90
  tags              = local.common_tags
}

resource "aws_lambda_function" "alert_router" {
  depends_on = [aws_cloudwatch_log_group.alert_router]

  function_name    = "security-alert-router-${var.environment}"
  description      = "Evaluates high-severity security anomalies and dispatches alerts to SNS and webhooks."
  role             = aws_iam_role.alert_router.arn
  handler          = "alert_router.lambda_handler"
  runtime          = "python3.12"
  timeout          = 30
  memory_size      = 256
  filename         = data.archive_file.alert_router.output_path
  source_code_hash = data.archive_file.alert_router.output_base64sha256
  tags             = local.common_tags

  dead_letter_config {
    target_arn = aws_sqs_queue.alert_dlq.arn
  }

  environment {
    variables = {
      ENVIRONMENT            = var.environment
      SNS_TOPIC_ARN          = aws_sns_topic.security_alerts.arn
      WEBHOOK_URL            = var.webhook_url
      WEBHOOK_PROVIDER       = var.webhook_provider
      WEBHOOK_SIGNING_SECRET = var.webhook_signing_secret
      PAGERDUTY_ROUTING_KEY  = var.pagerduty_routing_key
      MIN_ALERT_SEVERITY     = var.min_alert_severity
    }
  }
}

# -----------------------------------------------------------------------------
# EventBridge Rules & Lambda Targets
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "security" {
  for_each = local.eventbridge_rules

  name          = "security-alert-${each.key}-${var.environment}"
  description   = each.value.description
  event_pattern = each.value.pattern
  tags          = local.common_tags
}

resource "aws_cloudwatch_event_target" "lambda" {
  for_each = aws_cloudwatch_event_rule.security

  rule      = each.value.name
  target_id = "AlertRouterLambda"
  arn       = aws_lambda_function.alert_router.arn

  dead_letter_config {
    arn = aws_sqs_queue.alert_dlq.arn
  }
}

resource "aws_lambda_permission" "eventbridge" {
  for_each = aws_cloudwatch_event_rule.security

  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alert_router.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}
