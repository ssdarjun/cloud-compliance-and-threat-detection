# Centralized Audit Logging & Log Integrity Validation

Multi-region AWS CloudTrail configuration with cryptographic log file validation, KMS encryption, immutable S3 log storage, CloudWatch Logs CIS security metric filters, and local/CI verification tooling.

## Capabilities

- **Multi-Region CloudTrail with Integrity Validation:** Captures management events, global service events, and S3 data events across all regions with `enable_log_file_validation = true` (SHA-256 digest chain) and customer-managed KMS encryption.
- **Hardened S3 Log Archive:** Enforces TLS-only access, public access blocking, versioning, KMS server-side encryption, and Glacier/Deep Archive lifecycle retention.
- **CIS CloudWatch Metric Filters & Alarms:** Tracks unauthorized API calls (`AccessDenied` / `UnauthorizedOperation`), root account usage, console sign-ins without MFA, CloudTrail configuration changes, and KMS/IAM policy modifications.
- **Digest & Hash Chain Verifier (`scripts/verify_cloudtrail_integrity.py`):** Validates SHA-256 hashes of `.json.gz` CloudTrail log files against digest files and verifies digest-to-digest linkage (`previousDigestHashValue`) to detect tampering or missing logs.
- **Unauthorized API Call Analyzer (`scripts/unauthorized_api_analyzer.py`):** Parses CloudTrail logs to surface denied API calls, root account actions, and trail-tampering attempts with principal/IP aggregation.

## Directory Structure

```text
audit-logging/
├── cloudformation/
│   └── centralized-cloudtrail.yaml
├── scripts/
│   ├── unauthorized_api_analyzer.py
│   └── verify_cloudtrail_integrity.py
├── terraform/
│   ├── main.tf
│   ├── outputs.tf
│   ├── variables.tf
│   └── versions.tf
├── tests/
│   └── test_audit_logging.py
└── README.md
```

## Deployment

### Terraform

```bash
cd audit-logging/terraform
terraform init
terraform apply -var="environment=prod" -var="alarm_sns_topic_arn=arn:aws:sns:us-east-1:123456789012:security-alerts"
```

### CloudFormation

```bash
aws cloudformation deploy \
  --template-file audit-logging/cloudformation/centralized-cloudtrail.yaml \
  --stack-name centralized-audit-logging \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides Environment=prod
```

## Scripts Usage

Verify CloudTrail digest chain and log SHA-256 integrity:

```bash
python3 audit-logging/scripts/verify_cloudtrail_integrity.py \
  --digest-dir /path/to/CloudTrail-Digest \
  --log-root /path/to/s3-mirror
```

Analyze CloudTrail logs for unauthorized API calls and suspicious activity:

```bash
python3 audit-logging/scripts/unauthorized_api_analyzer.py \
  --input /path/to/cloudtrail-logs \
  --format markdown
```

## Running Tests

```bash
python3 -m unittest discover -s audit-logging/tests -v
```
