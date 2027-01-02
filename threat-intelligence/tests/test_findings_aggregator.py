import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import findings_aggregator as fa  # noqa: E402


SAMPLE_GUARDDUTY_FINDING = {
    "id": "gd-001",
    "accountId": "111122223333",
    "region": "us-east-1",
    "type": "UnauthorizedAccess:EC2/SSHBruteForce",
    "severity": 8.0,
    "title": "SSH brute force detected against i-0abc12345",
    "description": "EC2 instance is experiencing repeated SSH login attempts.",
    "updatedAt": "2027-01-01T10:00:00Z",
    "resource": {
        "resourceType": "Instance",
        "instanceDetails": {"instanceId": "i-0abc12345"},
    },
    "service": {"archived": False},
}

SAMPLE_SECURITYHUB_FINDING = {
    "SchemaVersion": "2018-10-08",
    "Id": "sh-001",
    "AwsAccountId": "111122223333",
    "Region": "us-east-1",
    "ProductName": "Security Hub",
    "Title": "S3 bucket should prohibit public read access",
    "Description": "Bucket exposes public read permissions.",
    "Severity": {"Label": "CRITICAL", "Normalized": 90},
    "Types": ["Software and Configuration Checks/Industry and Regulatory Standards/CIS"],
    "Resources": [{"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::public-bucket-example"}],
    "Workflow": {"Status": "NEW"},
    "Compliance": {"Status": "FAILED"},
    "UpdatedAt": "2027-01-01T11:00:00Z",
}

SAMPLE_SUPPRESSED_FINDING = {
    "id": "gd-002",
    "accountId": "111122223333",
    "region": "us-east-1",
    "type": "Recon:EC2/PortProbeUnprotectedPort",
    "severity": 2.0,
    "title": "Suppressed port probe",
    "updatedAt": "2027-01-01T09:00:00Z",
    "resource": {"resourceType": "Instance", "instanceDetails": {"instanceId": "i-0def67890"}},
    "service": {"archived": True},
}


class TestFindingsAggregator(unittest.TestCase):
    def test_numeric_severity_to_label(self) -> None:
        self.assertEqual(fa.numeric_severity_to_label(0.0), "INFORMATIONAL")
        self.assertEqual(fa.numeric_severity_to_label(2.5), "LOW")
        self.assertEqual(fa.numeric_severity_to_label(5.0), "MEDIUM")
        self.assertEqual(fa.numeric_severity_to_label(8.0), "HIGH")
        self.assertEqual(fa.numeric_severity_to_label(9.5), "CRITICAL")
        self.assertEqual(fa.numeric_severity_to_label(75.0), "HIGH")
        self.assertEqual(fa.numeric_severity_to_label(95.0), "CRITICAL")

    def test_normalize_guardduty_and_securityhub(self) -> None:
        gd = fa.normalize_finding(SAMPLE_GUARDDUTY_FINDING)
        self.assertEqual(gd.source, "GuardDuty")
        self.assertEqual(gd.severity_label, "HIGH")
        self.assertEqual(gd.resource_id, "i-0abc12345")
        self.assertEqual(gd.workflow_status, "NEW")

        sh = fa.normalize_finding(SAMPLE_SECURITYHUB_FINDING)
        self.assertEqual(sh.source, "Security Hub")
        self.assertEqual(sh.severity_label, "CRITICAL")
        self.assertEqual(sh.resource_id, "arn:aws:s3:::public-bucket-example")
        self.assertEqual(sh.compliance_status, "FAILED")

    def test_unwrap_eventbridge_envelope(self) -> None:
        envelope = {
            "source": "aws.guardduty",
            "detail-type": "GuardDuty Finding",
            "detail": SAMPLE_GUARDDUTY_FINDING,
        }
        normalized = fa.normalize_finding(envelope)
        self.assertEqual(normalized.finding_id, "gd-001")
        self.assertEqual(normalized.severity_label, "HIGH")

    def test_aggregate_deduplication_and_filtering(self) -> None:
        older_dup = dict(SAMPLE_GUARDDUTY_FINDING, updatedAt="2027-01-01T08:00:00Z", title="Old title")
        report = fa.aggregate_findings(
            [older_dup, SAMPLE_GUARDDUTY_FINDING, SAMPLE_SECURITYHUB_FINDING, SAMPLE_SUPPRESSED_FINDING],
            min_severity="HIGH",
        )
        self.assertEqual(report["total_findings"], 2)
        self.assertEqual(report["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(report["severity_counts"]["HIGH"], 1)
        self.assertEqual(report["findings"][0]["finding_id"], "sh-001")
        self.assertEqual(report["findings"][1]["title"], SAMPLE_GUARDDUTY_FINDING["title"])

    def test_include_suppressed_flag(self) -> None:
        report = fa.aggregate_findings(
            [SAMPLE_SUPPRESSED_FINDING],
            min_severity="LOW",
            include_suppressed=True,
        )
        self.assertEqual(report["total_findings"], 1)
        self.assertEqual(report["findings"][0]["workflow_status"], "SUPPRESSED")

    def test_cli_json_and_fail_on_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            input_path = Path(tmpdir) / "findings.json"
            input_path.write_text(
                json.dumps({"Findings": [SAMPLE_GUARDDUTY_FINDING, SAMPLE_SECURITYHUB_FINDING]}),
                encoding="utf-8",
            )
            exit_code = fa.main(["--input", str(input_path), "--format", "markdown", "--fail-on-high"])
            self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()
