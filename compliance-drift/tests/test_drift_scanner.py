import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "baseline-compliance.json"
sys.path.insert(0, str(SCRIPTS_DIR))

import drift_scanner as scanner  # noqa: E402


BASELINE_RESOURCES = [
    {
        "id": "sg-prod-web",
        "type": "AWS::EC2::SecurityGroup",
        "tags": {"Environment": "prod", "Owner": "secops", "ManagedBy": "Terraform"},
        "properties": {
            "ingress": [{"protocol": "tcp", "fromPort": 443, "toPort": 443, "cidr": "10.0.0.0/8"}]
        },
        "updatedAt": "2027-01-01T00:00:00Z",
    },
    {
        "id": "prod-audit-bucket",
        "type": "AWS::S3::Bucket",
        "tags": {"Environment": "prod", "Owner": "secops", "ManagedBy": "Terraform"},
        "properties": {"encryptionEnabled": True, "publicAccessBlocked": True},
    },
    {
        "id": "centralized-trail",
        "type": "AWS::CloudTrail::Trail",
        "tags": {"Environment": "prod", "Owner": "secops", "ManagedBy": "Terraform"},
        "properties": {"isMultiRegionTrail": True, "logFileValidationEnabled": True},
    },
]


class TestDriftScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))

    def test_clean_compliant_snapshot_has_no_drift_or_violations(self) -> None:
        observed = json.loads(json.dumps(BASELINE_RESOURCES))
        # Mutate an ignored volatile timestamp field; should NOT trigger drift.
        observed[0]["updatedAt"] = "2027-01-01T12:34:56Z"

        report = scanner.run_scan(BASELINE_RESOURCES, observed, policy=self.policy)
        self.assertTrue(report["compliant"])
        self.assertEqual(report["drift_count"], 0)
        self.assertEqual(report["violation_count"], 0)

    def test_detects_modified_added_and_removed_resources_with_violations(self) -> None:
        observed = [
            {
                "id": "sg-prod-web",
                "type": "AWS::EC2::SecurityGroup",
                "tags": {"Environment": "prod", "Owner": "secops", "ManagedBy": "Terraform"},
                "properties": {
                    # Drifted: SSH exposed to 0.0.0.0/0
                    "ingress": [{"protocol": "tcp", "fromPort": 22, "toPort": 22, "cidr": "0.0.0.0/0"}]
                },
            },
            {
                "id": "prod-audit-bucket",
                "type": "AWS::S3::Bucket",
                "tags": {"Environment": "prod"},  # Missing Owner & ManagedBy
                "properties": {"encryptionEnabled": False, "publicAccessBlocked": False},
            },
            # centralized-trail removed!
            {
                # Unmanaged EBS volume added without encryption
                "id": "vol-unmanaged-1",
                "type": "AWS::EC2::Volume",
                "tags": {"Environment": "prod", "Owner": "secops", "ManagedBy": "Manual"},
                "properties": {"encrypted": False},
            },
            {
                "id": "iam-user-legacy",
                "type": "AWS::IAM::User",
                "properties": {"mfaEnabled": False},
            },
        ]

        report = scanner.run_scan(BASELINE_RESOURCES, observed, policy=self.policy)
        self.assertFalse(report["compliant"])

        drift_types = {d["drift_type"] for d in report["drifts"]}
        self.assertEqual(drift_types, {"ADDED", "REMOVED", "MODIFIED"})

        rule_ids = {v["rule_id"] for v in report["violations"]}
        self.assertIn("RESTRICTED_INCOMING_TRAFFIC", rule_ids)
        self.assertIn("S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED", rule_ids)
        self.assertIn("S3_BUCKET_PUBLIC_READ_PROHIBITED", rule_ids)
        self.assertIn("ENCRYPTED_VOLUMES", rule_ids)
        self.assertIn("IAM_USER_MFA_ENABLED", rule_ids)
        self.assertIn("REQUIRED_TAGS_MISSING", rule_ids)

    def test_cli_markdown_and_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            base_file = tmp / "baseline.json"
            obs_file = tmp / "observed.json"
            base_file.write_text(json.dumps({"resources": BASELINE_RESOURCES}), encoding="utf-8")

            drifted = json.loads(json.dumps(BASELINE_RESOURCES))
            drifted[2]["properties"]["logFileValidationEnabled"] = False
            obs_file.write_text(json.dumps({"resources": drifted}), encoding="utf-8")

            exit_code = scanner.main(
                [
                    "--baseline",
                    str(base_file),
                    "--observed",
                    str(obs_file),
                    "--policy",
                    str(POLICY_PATH),
                    "--format",
                    "markdown",
                    "--fail-on-findings",
                ]
            )
            self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()
