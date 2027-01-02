import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import unauthorized_api_analyzer as analyzer  # noqa: E402
import verify_cloudtrail_integrity as verifier  # noqa: E402


def _write_gzip_json(path: Path, payload: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    compressed = gzip.compress(json.dumps(payload).encode("utf-8"))
    path.write_bytes(compressed)
    return hashlib.sha256(compressed).hexdigest()


class TestCloudTrailIntegrityVerifier(unittest.TestCase):
    def _build_valid_chain(self, root: Path) -> tuple[Path, Path, Path]:
        digest_dir = root / "AWSLogs/111122223333/CloudTrail-Digest/us-east-1/2027/01/01"
        log1_key = "AWSLogs/111122223333/CloudTrail/us-east-1/2027/01/01/log1.json.gz"
        log2_key = "AWSLogs/111122223333/CloudTrail/us-east-1/2027/01/01/log2.json.gz"

        log1_hash = _write_gzip_json(root / log1_key, {"Records": [{"eventName": "DescribeInstances"}]})
        log2_hash = _write_gzip_json(root / log2_key, {"Records": [{"eventName": "ListBuckets"}]})

        digest1_key = "AWSLogs/111122223333/CloudTrail-Digest/us-east-1/2027/01/01/digest1.json.gz"
        digest1_hash = _write_gzip_json(
            root / digest1_key,
            {
                "awsAccountId": "111122223333",
                "digestStartTime": "2027-01-01T00:00:00Z",
                "digestEndTime": "2027-01-01T01:00:00Z",
                "previousDigestS3Object": None,
                "previousDigestHashValue": None,
                "logFiles": [
                    {
                        "s3Object": log1_key,
                        "hashValue": log1_hash,
                        "hashAlgorithm": "SHA-256",
                    }
                ],
            },
        )

        digest2_key = "AWSLogs/111122223333/CloudTrail-Digest/us-east-1/2027/01/01/digest2.json.gz"
        _write_gzip_json(
            root / digest2_key,
            {
                "awsAccountId": "111122223333",
                "digestStartTime": "2027-01-01T01:00:00Z",
                "digestEndTime": "2027-01-01T02:00:00Z",
                "previousDigestS3Object": digest1_key,
                "previousDigestHashValue": digest1_hash,
                "logFiles": [
                    {
                        "s3Object": log2_key,
                        "hashValue": log2_hash,
                        "hashAlgorithm": "SHA-256",
                    }
                ],
            },
        )
        return digest_dir, root / log1_key, root / digest1_key

    def test_valid_digest_chain_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            digest_dir, _, _ = self._build_valid_chain(root)
            report = verifier.verify_digest_chain(digest_dir, root)
            self.assertTrue(report.valid)
            self.assertEqual(report.digests_checked, 2)
            self.assertEqual(report.log_files_checked, 2)
            self.assertEqual(report.chain_links_verified, 1)
            self.assertEqual(report.issues, [])

    def test_tampered_log_file_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            digest_dir, log1_path, _ = self._build_valid_chain(root)
            # Tamper with log1 after digest generation.
            _write_gzip_json(log1_path, {"Records": [{"eventName": "TamperedEvent"}]})

            report = verifier.verify_digest_chain(digest_dir, root)
            self.assertFalse(report.valid)
            self.assertTrue(any(i.category == "LOG_TAMPERING_DETECTED" for i in report.issues))

    def test_broken_digest_chain_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            digest_dir, _, digest1_path = self._build_valid_chain(root)
            # Modify digest1 so digest2's previousDigestHashValue no longer matches.
            digest1_path.write_bytes(gzip.compress(json.dumps({"digestEndTime": "2027-01-01T01:00:00Z", "logFiles": []}).encode("utf-8")))

            report = verifier.verify_digest_chain(digest_dir, root)
            self.assertFalse(report.valid)
            self.assertTrue(any(i.category == "BROKEN_CHAIN_HASH_MISMATCH" for i in report.issues))

    def test_missing_log_file_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            digest_dir, log1_path, _ = self._build_valid_chain(root)
            log1_path.unlink()

            report = verifier.verify_digest_chain(digest_dir, root)
            self.assertFalse(report.valid)
            self.assertTrue(any(i.category == "MISSING_LOG_FILE" for i in report.issues))


class TestUnauthorizedApiAnalyzer(unittest.TestCase):
    def test_detects_unauthorized_calls_root_tampering_and_no_mfa(self) -> None:
        records = [
            {
                "eventTime": "2027-01-01T10:00:00Z",
                "eventName": "RunInstances",
                "eventSource": "ec2.amazonaws.com",
                "sourceIPAddress": "203.0.113.10",
                "errorCode": "Client.UnauthorizedOperation",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-bot"},
            },
            {
                "eventTime": "2027-01-01T10:01:00Z",
                "eventName": "GetSecretValue",
                "eventSource": "secretsmanager.amazonaws.com",
                "sourceIPAddress": "203.0.113.10",
                "errorCode": "AccessDeniedException",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-bot"},
            },
            {
                "eventTime": "2027-01-01T10:02:00Z",
                "eventName": "StopLogging",
                "eventSource": "cloudtrail.amazonaws.com",
                "sourceIPAddress": "198.51.100.7",
                "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"},
            },
            {
                "eventTime": "2027-01-01T10:03:00Z",
                "eventName": "ConsoleLogin",
                "eventSource": "signin.amazonaws.com",
                "sourceIPAddress": "198.51.100.7",
                "additionalEventData": {"MFAUsed": "No"},
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/admin"},
            },
        ]

        report = analyzer.analyze_records(records, unauthorized_threshold=2)
        self.assertEqual(report["total_records_analyzed"], 4)
        self.assertEqual(report["unauthorized_api_calls_count"], 2)
        self.assertEqual(report["root_account_events_count"], 1)
        self.assertEqual(report["trail_tampering_events_count"], 1)
        self.assertEqual(report["console_logins_without_mfa_count"], 1)
        self.assertEqual(len(report["suspicious_principals"]), 1)
        self.assertEqual(report["suspicious_principals"][0]["denied_calls"], 2)


if __name__ == "__main__":
    unittest.main()
