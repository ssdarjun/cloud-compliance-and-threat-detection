"""AWS Lambda alert router for real-time cloud security anomalies.

Evaluates EventBridge security events (EC2 Security Group modifications to
0.0.0.0/0 or ::/0, GuardDuty findings, root/IAM privilege escalations, and
CloudTrail/S3 tampering) and dispatches enriched notifications to SNS and
Slack, PagerDuty, Microsoft Teams, or HMAC-signed generic HTTPS webhooks.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import os
from typing import Any
from urllib import request as urllib_request

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

SEVERITY_RANK: dict[str, int] = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
SENSITIVE_PORTS = {22, 23, 3389, 3306, 5432, 6379, 9200, 27017}

HIGH_RISK_TAMPERING_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "DeleteBucketPublicAccessBlock",
}

IAM_ESCALATION_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreateAccessKey",
    "UpdateAssumeRolePolicy",
}


@dataclass
class SecurityAlert:
    title: str
    severity: str
    category: str
    summary: str
    account_id: str
    region: str
    actor: str
    source_ip: str
    resource: str
    event_time: str
    recommended_action: str
    metadata: dict[str, Any] = field(default_factory=dict)


def _extract_ip_permissions(request_params: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract EC2 security group permission items across CloudTrail payload variants."""
    permissions: list[dict[str, Any]] = []

    ip_perms = request_params.get("ipPermissions")
    if isinstance(ip_perms, dict) and isinstance(ip_perms.get("items"), list):
        permissions.extend(ip_perms["items"])
    elif isinstance(ip_perms, list):
        permissions.extend(ip_perms)

    # Single-rule shorthand parameters (e.g., cidrIp, fromPort, toPort, ipProtocol).
    if request_params.get("cidrIp") or request_params.get("cidrIpv6"):
        permissions.append(
            {
                "ipProtocol": request_params.get("ipProtocol", "-1"),
                "fromPort": request_params.get("fromPort"),
                "toPort": request_params.get("toPort"),
                "ipRanges": {"items": [{"cidrIp": request_params["cidrIp"]}]} if request_params.get("cidrIp") else {},
                "ipv6Ranges": {"items": [{"cidrIpv6": request_params["cidrIpv6"]}]} if request_params.get("cidrIpv6") else {},
            }
        )

    # ModifySecurityGroupRules format.
    sg_rules = request_params.get("ModifySecurityGroupRulesRequest", {}).get("SecurityGroupRule")
    if isinstance(sg_rules, dict):
        sg_rules = [sg_rules]
    if isinstance(sg_rules, list):
        for entry in sg_rules:
            rule = entry.get("SecurityGroupRule", entry)
            permissions.append(
                {
                    "ipProtocol": rule.get("IpProtocol", "-1"),
                    "fromPort": rule.get("FromPort"),
                    "toPort": rule.get("ToPort"),
                    "ipRanges": {"items": [{"cidrIp": rule["CidrIpv4"]}]} if rule.get("CidrIpv4") else {},
                    "ipv6Ranges": {"items": [{"cidrIpv6": rule["CidrIpv6"]}]} if rule.get("CidrIpv6") else {},
                }
            )

    return permissions


def _port_range_exposes_sensitive_port(from_port: Any, to_port: Any, protocol: Any) -> bool:
    if str(protocol) == "-1":
        return True
    try:
        start = int(from_port)
        end = int(to_port)
    except (TypeError, ValueError):
        return False
    if start <= 0 and end >= 65535:
        return True
    return any(start <= port <= end for port in SENSITIVE_PORTS)


def inspect_security_group_event(event: dict[str, Any]) -> SecurityAlert | None:
    """Inspect EC2 Security Group CloudTrail event for public 0.0.0.0/0 or ::/0 exposure."""
    detail = event.get("detail") or {}
    request_params = detail.get("requestParameters") or {}
    permissions = _extract_ip_permissions(request_params)

    exposed_rules: list[dict[str, Any]] = []
    exposes_sensitive = False

    for perm in permissions:
        protocol = perm.get("ipProtocol", "-1")
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")

        cidrs: list[str] = []
        ip_ranges = perm.get("ipRanges") or {}
        for item in ip_ranges.get("items", []) if isinstance(ip_ranges, dict) else (ip_ranges if isinstance(ip_ranges, list) else []):
            cidr = item.get("cidrIp") or item.get("CidrIp")
            if cidr:
                cidrs.append(str(cidr))

        ipv6_ranges = perm.get("ipv6Ranges") or {}
        for item in ipv6_ranges.get("items", []) if isinstance(ipv6_ranges, dict) else (ipv6_ranges if isinstance(ipv6_ranges, list) else []):
            cidr6 = item.get("cidrIpv6") or item.get("CidrIpv6")
            if cidr6:
                cidrs.append(str(cidr6))

        public_hits = [c for c in cidrs if c in PUBLIC_CIDRS]
        if public_hits:
            sensitive = _port_range_exposes_sensitive_port(from_port, to_port, protocol)
            exposes_sensitive = exposes_sensitive or sensitive
            exposed_rules.append(
                {
                    "cidrs": public_hits,
                    "protocol": str(protocol),
                    "from_port": from_port,
                    "to_port": to_port,
                    "sensitive_port_exposed": sensitive,
                }
            )

    if not exposed_rules:
        return None

    sg_id = str(
        request_params.get("groupId")
        or request_params.get("ModifySecurityGroupRulesRequest", {}).get("GroupId")
        or "unknown-sg"
    )
    event_name = str(detail.get("eventName", "SecurityGroupModification"))
    identity = detail.get("userIdentity") or {}
    actor = str(identity.get("arn") or identity.get("userName") or identity.get("type") or "unknown")
    severity = "CRITICAL" if exposes_sensitive else "HIGH"

    return SecurityAlert(
        title=f"Public Security Group Exposure Detected ({sg_id})",
        severity=severity,
        category="NETWORK_EXPOSURE",
        summary=(
            f"{event_name} modified security group {sg_id} to allow public traffic "
            f"({', '.join(sorted({c for r in exposed_rules for c in r['cidrs']}))})."
        ),
        account_id=str(event.get("account") or detail.get("recipientAccountId") or "unknown"),
        region=str(event.get("region") or detail.get("awsRegion") or "unknown"),
        actor=actor,
        source_ip=str(detail.get("sourceIPAddress") or "unknown"),
        resource=sg_id,
        event_time=str(event.get("time") or detail.get("eventTime") or datetime.now(timezone.utc).isoformat()),
        recommended_action=(
            f"Review and revoke overly permissive rules on {sg_id}; restrict ingress to explicit CIDR ranges or VPN/SSM."
        ),
        metadata={"event_name": event_name, "exposed_rules": exposed_rules},
    )


def evaluate_event(event: dict[str, Any]) -> SecurityAlert | None:
    """Evaluate an EventBridge event and construct a SecurityAlert if actionable."""
    source = str(event.get("source") or "")
    detail_type = str(event.get("detail-type") or "")
    detail = event.get("detail") or {}

    if source == "aws.ec2" and detail.get("eventName") in {
        "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "ModifySecurityGroupRules",
    }:
        return inspect_security_group_event(event)

    if source == "aws.guardduty" or detail_type == "GuardDuty Finding":
        score = float(detail.get("severity", 0.0))
        severity = "CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW"
        return SecurityAlert(
            title=str(detail.get("title") or "GuardDuty Security Finding"),
            severity=severity,
            category="THREAT_INTELLIGENCE",
            summary=str(detail.get("description") or f"GuardDuty finding {detail.get('type', 'Unknown')}"),
            account_id=str(detail.get("accountId") or event.get("account") or "unknown"),
            region=str(detail.get("region") or event.get("region") or "unknown"),
            actor="aws.guardduty",
            source_ip="n/a",
            resource=str(detail.get("id") or "unknown"),
            event_time=str(detail.get("updatedAt") or event.get("time") or ""),
            recommended_action="Investigate the GuardDuty finding in AWS Security Hub and isolate compromised resources.",
            metadata={"finding_type": detail.get("type"), "severity_score": score},
        )

    event_name = str(detail.get("eventName") or "")
    identity = detail.get("userIdentity") or {}
    actor = str(identity.get("arn") or identity.get("userName") or identity.get("type") or "unknown")
    account_id = str(event.get("account") or detail.get("recipientAccountId") or "unknown")
    region = str(event.get("region") or detail.get("awsRegion") or "unknown")
    source_ip = str(detail.get("sourceIPAddress") or "unknown")
    event_time = str(event.get("time") or detail.get("eventTime") or "")

    # Root account ConsoleLogin or non-MFA ConsoleLogin.
    if event_name == "ConsoleLogin":
        is_root = identity.get("type") == "Root"
        mfa_used = str((detail.get("additionalEventData") or {}).get("MFAUsed", "")).lower() == "yes"
        if not is_root and mfa_used:
            return None
        return SecurityAlert(
            title="Root Account Console Login Detected" if is_root else "Console Login Without MFA Detected",
            severity="CRITICAL" if is_root else "HIGH",
            category="IDENTITY_ANOMALY",
            summary=f"AWS ConsoleLogin by {actor} from {source_ip} (MFAUsed={'Yes' if mfa_used else 'No'}).",
            account_id=account_id,
            region=region,
            actor=actor,
            source_ip=source_ip,
            resource=actor,
            event_time=event_time,
            recommended_action="Verify whether this sign-in was authorized; rotate credentials and enforce MFA immediately.",
            metadata={"event_name": event_name, "is_root": is_root, "mfa_used": mfa_used},
        )

    if event_name in HIGH_RISK_TAMPERING_EVENTS or (
        event_name == "PutBucketPublicAccessBlock"
        and not all(
            (detail.get("requestParameters") or {})
            .get("PublicAccessBlockConfiguration", {})
            .get(flag, True)
            for flag in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        )
    ):
        params = detail.get("requestParameters") or {}
        resource = str(params.get("name") or params.get("bucketName") or "unknown")
        return SecurityAlert(
            title=f"Security Control Tampering Detected ({event_name})",
            severity="CRITICAL",
            category="CONTROL_TAMPERING",
            summary=f"{actor} executed {event_name} against {resource} from {source_ip}.",
            account_id=account_id,
            region=region,
            actor=actor,
            source_ip=source_ip,
            resource=resource,
            event_time=event_time,
            recommended_action="Restore logging or S3 Public Access Block settings immediately and audit the calling principal.",
            metadata={"event_name": event_name},
        )

    if event_name in IAM_ESCALATION_EVENTS:
        params = detail.get("requestParameters") or {}
        target = str(params.get("roleName") or params.get("userName") or params.get("policyArn") or "iam-resource")
        return SecurityAlert(
            title=f"IAM Privilege Modification ({event_name})",
            severity="HIGH",
            category="IAM_ESCALATION",
            summary=f"{actor} invoked {event_name} targeting {target} from {source_ip}.",
            account_id=account_id,
            region=region,
            actor=actor,
            source_ip=source_ip,
            resource=target,
            event_time=event_time,
            recommended_action="Confirm change ticket authorization and review granted IAM permissions for least privilege.",
            metadata={"event_name": event_name, "request_parameters": params},
        )

    return None


def format_webhook_payload(
    alert: SecurityAlert,
    provider: str = "slack",
    environment: str = "prod",
    pagerduty_routing_key: str = "",
) -> dict[str, Any]:
    """Format a SecurityAlert for Slack, PagerDuty, Microsoft Teams, or generic JSON."""
    provider = provider.lower()

    if provider == "slack":
        return {
            "text": f"[{alert.severity}] {alert.title}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"[{alert.severity}] {alert.title}"},
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": alert.summary},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Environment:*\n{environment}"},
                        {"type": "mrkdwn", "text": f"*Category:*\n{alert.category}"},
                        {"type": "mrkdwn", "text": f"*Account / Region:*\n{alert.account_id} / {alert.region}"},
                        {"type": "mrkdwn", "text": f"*Resource:*\n`{alert.resource}`"},
                        {"type": "mrkdwn", "text": f"*Actor:*\n`{alert.actor}`"},
                        {"type": "mrkdwn", "text": f"*Source IP:*\n`{alert.source_ip}`"},
                    ],
                },
                {
                    "type": "context",
                    "elements": [
                        {"type": "mrkdwn", "text": f"*Recommended Action:* {alert.recommended_action}"}
                    ],
                },
            ],
        }

    if provider == "pagerduty":
        pd_severity = "critical" if alert.severity == "CRITICAL" else "error" if alert.severity == "HIGH" else "warning"
        return {
            "routing_key": pagerduty_routing_key,
            "event_action": "trigger",
            "payload": {
                "summary": f"[{alert.severity}] {alert.title} ({alert.account_id}/{alert.region})",
                "source": f"aws:{alert.account_id}:{alert.region}:{alert.resource}",
                "severity": pd_severity,
                "component": alert.category,
                "custom_details": asdict(alert),
            },
        }

    if provider == "teams":
        color = "attention" if alert.severity in {"CRITICAL", "HIGH"} else "warning"
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Large",
                                "weight": "Bolder",
                                "color": color,
                                "text": f"[{alert.severity}] {alert.title}",
                            },
                            {"type": "TextBlock", "wrap": True, "text": alert.summary},
                            {
                                "type": "FactSet",
                                "facts": [
                                    {"title": "Account", "value": alert.account_id},
                                    {"title": "Region", "value": alert.region},
                                    {"title": "Resource", "value": alert.resource},
                                    {"title": "Actor", "value": alert.actor},
                                    {"title": "Source IP", "value": alert.source_ip},
                                ],
                            },
                        ],
                    },
                }
            ],
        }

    return {"environment": environment, "alert": asdict(alert)}


def compute_hmac_signature(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def post_webhook(url: str, payload: dict[str, Any], signing_secret: str = "", timeout: int = 10) -> int:
    """POST JSON payload to an HTTPS webhook with optional HMAC-SHA256 signature."""
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "cloud-compliance-alert-router/1.0"}
    if signing_secret:
        headers["X-Signature-256"] = compute_hmac_signature(body, signing_secret)

    req = urllib_request.Request(url, data=body, headers=headers, method="POST")
    with urllib_request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return int(resp.status)


def publish_sns(topic_arn: str, alert: SecurityAlert) -> str:
    """Publish structured alert to AWS SNS."""
    import boto3  # type: ignore[import-not-found]

    client = boto3.client("sns")
    subject = f"[{alert.severity}] {alert.title}"[:100]
    response = client.publish(
        TopicArn=topic_arn,
        Subject=subject,
        Message=json.dumps(asdict(alert), indent=2),
        MessageAttributes={
            "severity": {"DataType": "String", "StringValue": alert.severity},
            "category": {"DataType": "String", "StringValue": alert.category},
        },
    )
    return str(response.get("MessageId", ""))


def lambda_handler(event: dict[str, Any], _context: Any = None) -> dict[str, Any]:
    """AWS Lambda entry point triggered by EventBridge security rules."""
    min_severity = os.environ.get("MIN_ALERT_SEVERITY", "HIGH").upper()
    environment = os.environ.get("ENVIRONMENT", "prod")
    sns_topic_arn = os.environ.get("SNS_TOPIC_ARN", "")
    webhook_url = os.environ.get("WEBHOOK_URL", "")
    webhook_provider = os.environ.get("WEBHOOK_PROVIDER", "slack")
    webhook_secret = os.environ.get("WEBHOOK_SIGNING_SECRET", "")
    pagerduty_key = os.environ.get("PAGERDUTY_ROUTING_KEY", "")

    alert = evaluate_event(event)
    if alert is None:
        logger.info("Event evaluated as benign; no alert triggered.")
        return {"dispatched": False, "reason": "benign_event"}

    if SEVERITY_RANK.get(alert.severity, 0) < SEVERITY_RANK.get(min_severity, 3):
        logger.info("Alert severity %s below threshold %s; suppressed.", alert.severity, min_severity)
        return {"dispatched": False, "reason": "below_severity_threshold", "severity": alert.severity}

    result: dict[str, Any] = {"dispatched": True, "alert": asdict(alert)}

    if sns_topic_arn:
        result["sns_message_id"] = publish_sns(sns_topic_arn, alert)

    if webhook_url:
        payload = format_webhook_payload(
            alert,
            provider=webhook_provider,
            environment=environment,
            pagerduty_routing_key=pagerduty_key,
        )
        result["webhook_status"] = post_webhook(webhook_url, payload, signing_secret=webhook_secret)

    return result
