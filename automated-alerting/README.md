# Automated Alerting (EventBridge + SNS + Lambda Webhooks)

Real-time alerting infrastructure and Lambda webhook dispatcher that detects high-severity cloud security anomalies (such as security group ingress opened to `0.0.0.0/0` or `::/0`, GuardDuty High/Critical findings, root logins, IAM escalation, and CloudTrail/S3 tampering) and instantly notifies security teams via SNS, Slack, PagerDuty, Microsoft Teams, or custom HMAC-signed HTTPS webhooks.

## Capabilities

- **EventBridge Detection Rules (`rules/`):**
  - `security-group-open-ingress.json`: Tracks `AuthorizeSecurityGroupIngress`, `AuthorizeSecurityGroupEgress`, and `ModifySecurityGroupRules`.
  - `guardduty-high-severity.json`: Matches GuardDuty findings with numeric severity `>= 7.0`.
  - `iam-root-and-privilege-escalation.json`: Captures root console logins, IAM policy attachments, inline policy writes, access key creation, and trust policy modifications.
  - `cloudtrail-and-s3-tampering.json`: Detects `StopLogging`, `DeleteTrail`, `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock`, and `PutBucketPolicy`.
- **Lambda Alert Router (`lambda/alert_router.py`):**
  - Deeply inspects EC2 Security Group API events to identify public CIDRs (`0.0.0.0/0`, `::/0`) and sensitive exposed ports (`22`, `3389`, `3306`, `5432`, `6379`, `27017`, or all ports), escalating severity to `CRITICAL` while filtering out benign private-CIDR-only changes.
  - Formats notifications for **Slack (Block Kit)**, **PagerDuty (Events API v2)**, **Microsoft Teams (Adaptive Card)**, and **Generic JSON** webhooks (with optional `X-Signature-256` HMAC-SHA256 signing).
  - Publishes enriched summaries to an encrypted SNS topic and supports dead-letter queuing (SQS DLQ) for failed invocations.
- **Terraform & CloudFormation Templates:** End-to-end IaC provisioning EventBridge rules, encrypted SNS topic, SQS DLQ, IAM roles, and the Lambda router.

## Directory Structure

```text
automated-alerting/
├── cloudformation/
│   └── automated-alerting.yaml
├── lambda/
│   └── alert_router.py
├── rules/
│   ├── cloudtrail-and-s3-tampering.json
│   ├── guardduty-high-severity.json
│   ├── iam-root-and-privilege-escalation.json
│   └── security-group-open-ingress.json
├── terraform/
│   ├── main.tf
│   ├── outputs.tf
│   ├── variables.tf
│   └── versions.tf
├── tests/
│   └── test_alert_router.py
└── README.md
```

## Deployment

### Terraform

```bash
cd automated-alerting/terraform
terraform init
terraform apply \
  -var="environment=prod" \
  -var="alert_email=secops@example.com" \
  -var="webhook_url=https://hooks.slack.com/services/REPLACE/ME/NOW" \
  -var="webhook_provider=slack"
```

### CloudFormation

```bash
aws cloudformation deploy \
  --template-file automated-alerting/cloudformation/automated-alerting.yaml \
  --stack-name automated-security-alerting \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides Environment=prod WebhookProvider=slack WebhookUrl=https://hooks.slack.com/services/REPLACE/ME/NOW
```

## Running Tests

```bash
python3 -m unittest discover -s automated-alerting/tests -v
```
