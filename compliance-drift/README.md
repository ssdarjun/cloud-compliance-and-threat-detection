# Compliance & Cloud Resource Drift Detection

AWS Config compliance configurations, managed security rules, and a Python drift & compliance auditing scanner designed to track continuous configuration compliance and detect unauthorized cloud resource drift.

## Capabilities

- **AWS Config Recorder & Delivery Channel:** Continuously records all supported regional and global AWS resource types into an encrypted, versioned, private S3 bucket.
- **Managed Compliance Rules Pack:**
  - `INCOMING_SSH_DISABLED` (no open SSH to `0.0.0.0/0`)
  - `RESTRICTED_INCOMING_TRAFFIC` (restricted RDP/database/admin ports)
  - `S3_BUCKET_PUBLIC_READ_PROHIBITED` & `S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED`
  - `ENCRYPTED_VOLUMES` (EBS volume encryption)
  - `ROOT_ACCOUNT_MFA_ENABLED` & `IAM_USER_MFA_ENABLED`
  - `CLOUD_TRAIL_ENABLED` & `CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED`
  - `CLOUDFORMATION_STACK_DRIFT_DETECTION_CHECK` (automated stack drift tracking)
- **Declarative Policy Baseline (`policies/baseline-compliance.json`):** Machine-readable policy definitions for required tags, disallowed public CIDRs, sensitive ports, and encryption/MFA/logging mandates.
- **Drift & Compliance Scanner CLI (`scripts/drift_scanner.py`):** Performs deep recursive drift detection between desired baseline state and observed cloud snapshots (identifying added, removed, and mutated attributes while respecting ignored volatile fields) and evaluates compliance policies with JSON/Markdown reports and CI exit codes.

## Directory Structure

```text
compliance-drift/
├── cloudformation/
│   └── aws-config-compliance.yaml
├── policies/
│   └── baseline-compliance.json
├── scripts/
│   └── drift_scanner.py
├── terraform/
│   ├── main.tf
│   ├── outputs.tf
│   ├── variables.tf
│   └── versions.tf
├── tests/
│   └── test_drift_scanner.py
└── README.md
```

## Deployment

### Terraform

```bash
cd compliance-drift/terraform
terraform init
terraform apply -var="environment=prod"
```

### CloudFormation

```bash
aws cloudformation deploy \
  --template-file compliance-drift/cloudformation/aws-config-compliance.yaml \
  --stack-name compliance-drift-detection \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides Environment=prod
```

## Drift Scanner Usage

```bash
python3 compliance-drift/scripts/drift_scanner.py \
  --baseline desired-state.json \
  --observed live-snapshot.json \
  --policy compliance-drift/policies/baseline-compliance.json \
  --format markdown \
  --fail-on-findings
```

## Running Tests

```bash
python3 -m unittest discover -s compliance-drift/tests -v
```
