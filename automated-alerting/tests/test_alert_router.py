import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

LAMBDA_DIR = Path(__file__).resolve().parents[1] / "lambda"
sys.path.insert(0, str(LAMBDA_DIR))

import alert_router as router  # noqa: E402


def _sg_event(cidr: str, from_port: int, to_port: int, protocol: str = "tcp", ipv6: bool = False) -> dict:
    perm = {"ipProtocol": protocol, "fromPort": from_port, "toPort": to_port}
    if ipv6:
        perm["ipv6Ranges"] = {"items": [{"cidrIpv6": cidr}]}
    else:
        perm["ipRanges"] = {"items": [{"cidrIp": cidr}]}

    return {
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "account": "111122223333",
        "region": "us-east-1",
        "time": "2027-01-01T12:00:00Z",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "sourceIPAddress": "203.0.113.50",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/devops"},
            "requestParameters": {
                "groupId": "sg-0123456789abcdef0",
                "ipPermissions": {"items": [perm]},
            },
        },
    }


class TestAlertRouter(unittest.TestCase):
    def test_sg_open_ssh_to_world_is_critical(self) -> None:
        alert = router.evaluate_event(_sg_event("0.0.0.0/0", 22, 22))
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.severity, "CRITICAL")
        self.assertEqual(alert.category, "NETWORK_EXPOSURE")
        self.assertEqual(alert.resource, "sg-0123456789abcdef0")
        self.assertIn("0.0.0.0/0", alert.summary)

    def test_sg_open_all_ports_ipv6_is_critical(self) -> None:
        alert = router.evaluate_event(_sg_event("::/0", -1, -1, protocol="-1", ipv6=True))
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.severity, "CRITICAL")

    def test_sg_open_https_to_world_is_high(self) -> None:
        alert = router.evaluate_event(_sg_event("0.0.0.0/0", 443, 443))
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.severity, "HIGH")

    def test_sg_private_cidr_is_benign(self) -> None:
        alert = router.evaluate_event(_sg_event("10.0.1.0/24", 22, 22))
        self.assertIsNone(alert)

    def test_guardduty_high_severity_finding(self) -> None:
        event = {
            "source": "aws.guardduty",
            "detail-type": "GuardDuty Finding",
            "account": "111122223333",
            "region": "us-west-2",
            "detail": {
                "id": "gd-finding-99",
                "severity": 8.5,
                "type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
                "title": "Bitcoin mining activity detected",
                "description": "EC2 instance queried a known mining pool.",
            },
        }
        alert = router.evaluate_event(event)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.severity, "HIGH")
        self.assertEqual(alert.category, "THREAT_INTELLIGENCE")

    def test_root_console_login_and_cloudtrail_stop_logging(self) -> None:
        root_login = {
            "source": "aws.signin",
            "detail-type": "AWS Console Sign In via CloudTrail",
            "account": "111122223333",
            "region": "us-east-1",
            "detail": {
                "eventName": "ConsoleLogin",
                "sourceIPAddress": "198.51.100.22",
                "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"},
                "additionalEventData": {"MFAUsed": "Yes"},
            },
        }
        alert = router.evaluate_event(root_login)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.severity, "CRITICAL")
        self.assertEqual(alert.category, "IDENTITY_ANOMALY")

        stop_logging = {
            "source": "aws.cloudtrail",
            "detail-type": "AWS API Call via CloudTrail",
            "account": "111122223333",
            "region": "us-east-1",
            "detail": {
                "eventName": "StopLogging",
                "sourceIPAddress": "198.51.100.22",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/attacker"},
                "requestParameters": {"name": "centralized-trail"},
            },
        }
        tamper_alert = router.evaluate_event(stop_logging)
        self.assertIsNotNone(tamper_alert)
        assert tamper_alert is not None
        self.assertEqual(tamper_alert.severity, "CRITICAL")
        self.assertEqual(tamper_alert.category, "CONTROL_TAMPERING")

    def test_webhook_formatters_and_hmac_dispatch(self) -> None:
        alert = router.evaluate_event(_sg_event("0.0.0.0/0", 22, 22))
        assert alert is not None

        slack = router.format_webhook_payload(alert, provider="slack")
        self.assertIn("blocks", slack)
        self.assertIn("[CRITICAL]", slack["text"])

        pd = router.format_webhook_payload(alert, provider="pagerduty", pagerduty_routing_key="rk-123")
        self.assertEqual(pd["routing_key"], "rk-123")
        self.assertEqual(pd["payload"]["severity"], "critical")

        teams = router.format_webhook_payload(alert, provider="teams")
        self.assertEqual(teams["attachments"][0]["content"]["type"], "AdaptiveCard")

        sig = router.compute_hmac_signature(b'{"ok":true}', "top-secret")
        self.assertTrue(sig.startswith("sha256="))

    def test_lambda_handler_dispatches_webhook(self) -> None:
        fake_response = mock.MagicMock()
        fake_response.status = 200
        fake_response.__enter__.return_value = fake_response

        with (
            mock.patch.dict(
                os.environ,
                {
                    "ENVIRONMENT": "prod",
                    "MIN_ALERT_SEVERITY": "HIGH",
                    "WEBHOOK_URL": "https://hooks.example.test/security",
                    "WEBHOOK_PROVIDER": "slack",
                    "WEBHOOK_SIGNING_SECRET": "secret-key",
                    "SNS_TOPIC_ARN": "",
                },
                clear=False,
            ),
            mock.patch("alert_router.urllib_request.urlopen", return_value=fake_response) as mock_open,
        ):
            res = router.lambda_handler(_sg_event("0.0.0.0/0", 3389, 3389))
            self.assertTrue(res["dispatched"])
            self.assertEqual(res["webhook_status"], 200)
            req = mock_open.call_args[0][0]
            self.assertIn("x-signature-256", {k.lower(): v for k, v in req.headers.items()})
            sent = json.loads(req.data.decode("utf-8"))
            self.assertIn("sg-0123456789abcdef0", sent["text"])


if __name__ == "__main__":
    unittest.main()
