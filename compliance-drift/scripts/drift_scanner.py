#!/usr/bin/env python3
"""Cloud resource drift and compliance policy scanner.

Compares a desired infrastructure baseline against an observed cloud snapshot to
detect configuration drift (added, removed, and mutated resources/attributes),
and evaluates observed resources against security compliance policies.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Iterable, Sequence

DEFAULT_POLICY: dict[str, Any] = {
    "required_tags": ["Environment", "Owner", "ManagedBy"],
    "ignore_drift_fields": ["lastModified", "updatedAt", "etag", "requestId"],
    "network": {
        "disallowed_public_cidrs": ["0.0.0.0/0", "::/0"],
        "restricted_ports": [22, 23, 3389, 3306, 5432, 6379, 27017],
    },
    "storage": {
        "require_s3_encryption": True,
        "require_s3_public_access_block": True,
        "require_ebs_encryption": True,
    },
    "identity": {"require_iam_user_mfa": True},
    "logging": {
        "require_cloudtrail_multi_region": True,
        "require_cloudtrail_log_validation": True,
    },
}


@dataclass(frozen=True)
class DriftItem:
    resource_id: str
    resource_type: str
    drift_type: str  # ADDED | REMOVED | MODIFIED
    attribute_path: str
    expected: Any
    observed: Any


@dataclass(frozen=True)
class ComplianceViolation:
    rule_id: str
    severity: str
    resource_id: str
    resource_type: str
    message: str


def _diff_values(
    resource_id: str,
    resource_type: str,
    expected: Any,
    observed: Any,
    path: str,
    ignore_fields: set[str],
    out: list[DriftItem],
) -> None:
    if isinstance(expected, dict) and isinstance(observed, dict):
        all_keys = sorted(set(expected.keys()) | set(observed.keys()))
        for key in all_keys:
            if key in ignore_fields:
                continue
            child_path = f"{path}.{key}" if path else key
            if key not in expected:
                out.append(
                    DriftItem(resource_id, resource_type, "ADDED", child_path, None, observed[key])
                )
            elif key not in observed:
                out.append(
                    DriftItem(resource_id, resource_type, "REMOVED", child_path, expected[key], None)
                )
            else:
                _diff_values(resource_id, resource_type, expected[key], observed[key], child_path, ignore_fields, out)
        return

    if expected != observed:
        out.append(DriftItem(resource_id, resource_type, "MODIFIED", path or "$", expected, observed))


def _index_resources(resources: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for res in resources:
        res_id = str(res.get("id") or res.get("resourceId") or "")
        if not res_id:
            raise ValueError(f"Resource entry missing 'id' or 'resourceId': {res}")
        indexed[res_id] = res
    return indexed


def detect_drift(
    baseline_resources: Iterable[dict[str, Any]],
    observed_resources: Iterable[dict[str, Any]],
    ignore_fields: Iterable[str] = (),
) -> list[DriftItem]:
    """Compare desired baseline resources against observed cloud resources."""
    ignored = set(ignore_fields)
    baseline_map = _index_resources(baseline_resources)
    observed_map = _index_resources(observed_resources)
    drifts: list[DriftItem] = []

    for res_id in sorted(set(baseline_map.keys()) | set(observed_map.keys())):
        if res_id not in baseline_map:
            obs = observed_map[res_id]
            drifts.append(
                DriftItem(
                    resource_id=res_id,
                    resource_type=str(obs.get("type", "Unknown")),
                    drift_type="ADDED",
                    attribute_path="$",
                    expected=None,
                    observed=obs,
                )
            )
            continue

        if res_id not in observed_map:
            exp = baseline_map[res_id]
            drifts.append(
                DriftItem(
                    resource_id=res_id,
                    resource_type=str(exp.get("type", "Unknown")),
                    drift_type="REMOVED",
                    attribute_path="$",
                    expected=exp,
                    observed=None,
                )
            )
            continue

        exp = baseline_map[res_id]
        obs = observed_map[res_id]
        res_type = str(obs.get("type") or exp.get("type") or "Unknown")
        _diff_values(res_id, res_type, exp, obs, "", ignored, drifts)

    return drifts


def _rule_exposes_port(rule: dict[str, Any], restricted_ports: set[int]) -> bool:
    proto = str(rule.get("protocol", "-1"))
    if proto == "-1":
        return True
    try:
        start = int(rule.get("fromPort", 0))
        end = int(rule.get("toPort", 0))
    except (TypeError, ValueError):
        return False
    if start <= 0 and end >= 65535:
        return True
    return any(start <= p <= end for p in restricted_ports)


def evaluate_compliance(
    observed_resources: Iterable[dict[str, Any]],
    policy: dict[str, Any] | None = None,
) -> list[ComplianceViolation]:
    """Evaluate observed cloud resources against security compliance rules."""
    cfg = policy or DEFAULT_POLICY
    required_tags = list(cfg.get("required_tags") or [])
    disallowed_cidrs = set((cfg.get("network") or {}).get("disallowed_public_cidrs") or [])
    restricted_ports = {int(p) for p in ((cfg.get("network") or {}).get("restricted_ports") or [])}
    storage_cfg = cfg.get("storage") or {}
    identity_cfg = cfg.get("identity") or {}
    logging_cfg = cfg.get("logging") or {}

    violations: list[ComplianceViolation] = []

    for res in observed_resources:
        res_id = str(res.get("id") or res.get("resourceId") or "unknown")
        res_type = str(res.get("type") or "Unknown")
        props = res.get("properties") or {}
        tags = res.get("tags") or {}

        # 1. Required tags check.
        if required_tags and res_type != "AWS::IAM::User":
            missing_tags = [t for t in required_tags if not tags.get(t)]
            if missing_tags:
                violations.append(
                    ComplianceViolation(
                        rule_id="REQUIRED_TAGS_MISSING",
                        severity="LOW",
                        resource_id=res_id,
                        resource_type=res_type,
                        message=f"Missing required tags: {', '.join(missing_tags)}.",
                    )
                )

        # 2. EC2 Security Group public exposure check.
        if res_type == "AWS::EC2::SecurityGroup":
            for ingress in props.get("ingress", []):
                cidr = str(ingress.get("cidr") or "")
                if cidr in disallowed_cidrs:
                    if _rule_exposes_port(ingress, restricted_ports):
                        violations.append(
                            ComplianceViolation(
                                rule_id="RESTRICTED_INCOMING_TRAFFIC",
                                severity="CRITICAL",
                                resource_id=res_id,
                                resource_type=res_type,
                                message=(
                                    f"Security group exposes restricted port(s) "
                                    f"{ingress.get('fromPort')}-{ingress.get('toPort')} ({ingress.get('protocol')}) to {cidr}."
                                ),
                            )
                        )

        # 3. S3 Bucket encryption & public access block checks.
        if res_type == "AWS::S3::Bucket":
            if storage_cfg.get("require_s3_encryption", True) and not props.get("encryptionEnabled", False):
                violations.append(
                    ComplianceViolation(
                        rule_id="S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED",
                        severity="HIGH",
                        resource_id=res_id,
                        resource_type=res_type,
                        message="S3 bucket does not have server-side encryption enabled.",
                    )
                )
            if storage_cfg.get("require_s3_public_access_block", True) and not props.get("publicAccessBlocked", False):
                violations.append(
                    ComplianceViolation(
                        rule_id="S3_BUCKET_PUBLIC_READ_PROHIBITED",
                        severity="CRITICAL",
                        resource_id=res_id,
                        resource_type=res_type,
                        message="S3 bucket Public Access Block is not fully enabled.",
                    )
                )

        # 4. EBS Volume encryption check.
        if res_type == "AWS::EC2::Volume":
            if storage_cfg.get("require_ebs_encryption", True) and not props.get("encrypted", False):
                violations.append(
                    ComplianceViolation(
                        rule_id="ENCRYPTED_VOLUMES",
                        severity="HIGH",
                        resource_id=res_id,
                        resource_type=res_type,
                        message="EBS volume is not encrypted at rest.",
                    )
                )

        # 5. IAM User MFA check.
        if res_type == "AWS::IAM::User":
            if identity_cfg.get("require_iam_user_mfa", True) and not props.get("mfaEnabled", False):
                violations.append(
                    ComplianceViolation(
                        rule_id="IAM_USER_MFA_ENABLED",
                        severity="HIGH",
                        resource_id=res_id,
                        resource_type=res_type,
                        message="IAM user does not have MFA enabled.",
                    )
                )

        # 6. CloudTrail multi-region & integrity validation checks.
        if res_type == "AWS::CloudTrail::Trail":
            if logging_cfg.get("require_cloudtrail_multi_region", True) and not props.get("isMultiRegionTrail", False):
                violations.append(
                    ComplianceViolation(
                        rule_id="CLOUD_TRAIL_ENABLED",
                        severity="HIGH",
                        resource_id=res_id,
                        resource_type=res_type,
                        message="CloudTrail trail is not configured as multi-region.",
                    )
                )
            if logging_cfg.get("require_cloudtrail_log_validation", True) and not props.get(
                "logFileValidationEnabled", False
            ):
                violations.append(
                    ComplianceViolation(
                        rule_id="CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED",
                        severity="HIGH",
                        resource_id=res_id,
                        resource_type=res_type,
                        message="CloudTrail log file integrity validation is disabled.",
                    )
                )

    return violations


def run_scan(
    baseline_resources: Iterable[dict[str, Any]],
    observed_resources: Iterable[dict[str, Any]],
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run both drift detection and compliance evaluation and return a unified report."""
    cfg = policy or DEFAULT_POLICY
    obs_list = list(observed_resources)
    drifts = detect_drift(
        baseline_resources,
        obs_list,
        ignore_fields=cfg.get("ignore_drift_fields") or [],
    )
    violations = evaluate_compliance(obs_list, cfg)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "resources_evaluated": len(obs_list),
        "drift_count": len(drifts),
        "violation_count": len(violations),
        "compliant": len(drifts) == 0 and len(violations) == 0,
        "drifts": [asdict(d) for d in drifts],
        "violations": [asdict(v) for v in violations],
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Compliance & Cloud Resource Drift Report",
        "",
        f"- **Generated At:** `{report['generated_at']}`",
        f"- **Resources Evaluated:** `{report['resources_evaluated']}`",
        f"- **Configuration Drifts:** `{report['drift_count']}`",
        f"- **Compliance Violations:** `{report['violation_count']}`",
        f"- **Overall Status:** `{'COMPLIANT' if report['compliant'] else 'NON_COMPLIANT'}`",
        "",
    ]
    if report["drifts"]:
        lines.extend(
            [
                "## Resource Drift",
                "",
                "| Resource | Type | Drift | Attribute | Expected | Observed |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for d in report["drifts"]:
            lines.append(
                f"| `{d['resource_id']}` | `{d['resource_type']}` | {d['drift_type']} | "
                f"`{d['attribute_path']}` | `{d['expected']}` | `{d['observed']}` |"
            )
        lines.append("")

    if report["violations"]:
        lines.extend(
            [
                "## Compliance Violations",
                "",
                "| Severity | Rule | Resource | Type | Details |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for v in report["violations"]:
            lines.append(
                f"| {v['severity']} | `{v['rule_id']}` | `{v['resource_id']}` | "
                f"`{v['resource_type']}` | {v['message']} |"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def _load_resources(path: Path) -> list[dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("resources"), list):
        return payload["resources"]
    raise ValueError(f"Expected a JSON list or object with 'resources' key in {path}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan cloud resource snapshots for drift and compliance violations.")
    parser.add_argument("--baseline", type=Path, required=True, help="Desired infrastructure baseline JSON file.")
    parser.add_argument("--observed", type=Path, required=True, help="Observed live/exported cloud snapshot JSON file.")
    parser.add_argument("--policy", type=Path, help="Optional compliance policy JSON file.")
    parser.add_argument("--format", choices=["json", "markdown"], default="json", help="Output format.")
    parser.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 on drift or violations.")
    args = parser.parse_args(argv)

    policy = json.loads(args.policy.read_text(encoding="utf-8")) if args.policy else DEFAULT_POLICY
    report = run_scan(_load_resources(args.baseline), _load_resources(args.observed), policy=policy)

    if args.format == "markdown":
        sys.stdout.write(render_markdown(report))
    else:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")

    if args.fail_on_findings and not report["compliant"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
