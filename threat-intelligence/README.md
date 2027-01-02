# Native Threat Intelligence (AWS GuardDuty & AWS Security Hub)

Configuration templates and tooling for enabling AWS GuardDuty threat detection and integrating findings into AWS Security Hub with automated compliance standards.

## Capabilities

- **AWS GuardDuty Detector:** Enables threat detection with configurable finding publishing cadence (`FIFTEEN_MINUTES`, `ONE_HOUR`, or `SIX_HOURS`) and protection plans for S3 data events, EKS audit logs, EBS malware scanning, RDS login activity, Lambda network logs, and runtime monitoring.
- **Custom Threat Intel & Trusted IP Lists:** Optional S3-backed `ThreatIntelSet` and `TrustedIPSet` resources with encrypted, versioned, private S3 storage.
- **AWS Security Hub Integration:** Enables Security Hub, activates GuardDuty product integration, subscribes to AWS Foundational Security Best Practices (FSBP) and CIS AWS Foundations Benchmark standards, and configures custom insights for high-severity findings.
- **Findings Aggregator CLI (`scripts/findings_aggregator.py`):** Normalizes GuardDuty and Security Hub findings into a unified schema, deduplicates entries, filters by severity threshold, and produces JSON or Markdown security posture reports.

## Directory Structure

```text
threat-intelligence/
├── cloudformation/
│   └── guardduty-securityhub.yaml
├── scripts/
│   └── findings_aggregator.py
├── terraform/
│   ├── main.tf
│   ├── outputs.tf
│   ├── variables.tf
│   └── versions.tf
├── tests/
│   └── test_findings_aggregator.py
└── README.md
```

## Deployment

### Terraform

```bash
cd threat-intelligence/terraform
terraform init
terraform plan -var="environment=prod"
terraform apply -var="environment=prod"
```

### CloudFormation

```bash
aws cloudformation deploy \
  --template-file threat-intelligence/cloudformation/guardduty-securityhub.yaml \
  --stack-name native-threat-intelligence \
  --parameter-overrides Environment=prod FindingPublishingFrequency=FIFTEEN_MINUTES
```

## Findings Aggregator Usage

Analyze exported findings locally:

```bash
python3 threat-intelligence/scripts/findings_aggregator.py \
  --input findings.json \
  --min-severity HIGH \
  --format markdown
```

Query live AWS Security Hub / GuardDuty (requires `boto3` and AWS credentials):

```bash
python3 threat-intelligence/scripts/findings_aggregator.py \
  --live \
  --region us-east-1 \
  --min-severity MEDIUM \
  --format json
```

## Running Tests

```bash
python3 -m unittest discover -s threat-intelligence/tests -v
```
