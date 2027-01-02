#!/usr/bin/env python3
"""Aggregate, normalize, and summarize AWS GuardDuty and Security Hub findings.

Supports both offline JSON input files (GuardDuty findings, ASFF Security Hub
findings, or EventBridge envelopes) and live AWS API queries via boto3.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Iterable, Sequence

SEVERITY_ORDER: dict[str, int] = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class NormalizedFinding:
    """Unified representation of a GuardDuty or Security Hub security finding."""

    finding_id: str
    source: str
    title: str
    description: str
    severity_label: str
    severity_score: float
    account_id: str
    region: str
    resource_id: str
    resource_type: str
    finding_type: str
    workflow_status: str
    compliance_status: str
    updated_at: str


def numeric_severity_to_label(score: float) -> str:
    """Map numeric GuardDuty (0-10) or Security Hub (0-100) score to a label."""
    if score <= 0:
        return "INFORMATIONAL"
    # GuardDuty uses 0.1 - 8.9 (sometimes up to 10.0); Security Hub uses 0 - 100.
    if score <= 10.0:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"
    if score >= 90.0:
        return "CRITICAL"
    if score >= 70.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def _extract_guardduty_resource(resource: dict[str, Any]) -> tuple[str, str]:
    resource_type = str(resource.get("resourceType") or resource.get("ResourceType") or "Unknown")
    for key, id_field in (
        ("instanceDetails", "instanceId"),
        ("accessKeyDetails", "userName"),
        ("s3BucketDetails", "name"),
        ("eksClusterDetails", "name"),
        ("rdsDbInstanceDetails", "dbInstanceIdentifier"),
        ("lambdaDetails", "functionName"),
    ):
        details = resource.get(key)
        if isinstance(details, list) and details:
            details = details[0]
        if isinstance(details, dict) and details.get(id_field):
            return str(details[id_field]), resource_type
    return "unknown", resource_type


def normalize_finding(raw: dict[str, Any]) -> NormalizedFinding:
    """Normalize a GuardDuty finding, ASFF Security Hub finding, or EventBridge wrapper."""
    # Unwrap EventBridge envelope if present.
    if "detail" in raw and isinstance(raw["detail"], dict) and "detail-type" in raw:
        detail = raw["detail"]
        if "findings" in detail and isinstance(detail["findings"], list) and detail["findings"]:
            raw = detail["findings"][0]
        else:
            raw = detail

    # Detect AWS Security Finding Format (ASFF / Security Hub) via SchemaVersion or Title/AwsAccountId.
    if "SchemaVersion" in raw or ("Id" in raw and "AwsAccountId" in raw):
        sev_obj = raw.get("Severity") or {}
        if isinstance(sev_obj, dict):
            normalized_score = float(sev_obj.get("Normalized", 0.0))
            label = str(sev_obj.get("Label") or numeric_severity_to_label(normalized_score)).upper()
        else:
            normalized_score = float(sev_obj or 0.0)
            label = numeric_severity_to_label(normalized_score)

        resources = raw.get("Resources") or []
        first_res = resources[0] if isinstance(resources, list) and resources else {}
        types = raw.get("Types") or []
        finding_type = str(types[0]) if isinstance(types, list) and types else "SecurityHub/Unknown"
        workflow = raw.get("Workflow") or {}
        compliance = raw.get("Compliance") or {}

        return NormalizedFinding(
            finding_id=str(raw.get("Id", "unknown")),
            source=str(raw.get("ProductName") or raw.get("ProductArn") or "SecurityHub"),
            title=str(raw.get("Title", "Untitled Security Hub Finding")),
            description=str(raw.get("Description", "")),
            severity_label=label if label in SEVERITY_ORDER else "INFORMATIONAL",
            severity_score=normalized_score,
            account_id=str(raw.get("AwsAccountId", "unknown")),
            region=str(raw.get("Region", "unknown")),
            resource_id=str(first_res.get("Id", "unknown")),
            resource_type=str(first_res.get("Type", "Unknown")),
            finding_type=finding_type,
            workflow_status=str(workflow.get("Status", "NEW")).upper(),
            compliance_status=str(compliance.get("Status", "NOT_AVAILABLE")).upper(),
            updated_at=str(raw.get("UpdatedAt") or raw.get("CreatedAt") or ""),
        )

    # GuardDuty native JSON format.
    score = float(raw.get("severity", 0.0))
    label = numeric_severity_to_label(score)
    resource_id, resource_type = _extract_guardduty_resource(raw.get("resource") or {})
    service = raw.get("service") or {}
    archived = bool(service.get("archived", False))

    return NormalizedFinding(
        finding_id=str(raw.get("id") or raw.get("arn") or "unknown"),
        source="GuardDuty",
        title=str(raw.get("title", "Untitled GuardDuty Finding")),
        description=str(raw.get("description", "")),
        severity_label=label,
        severity_score=score,
        account_id=str(raw.get("accountId", "unknown")),
        region=str(raw.get("region", "unknown")),
        resource_id=resource_id,
        resource_type=resource_type,
        finding_type=str(raw.get("type", "GuardDuty/Unknown")),
        workflow_status="SUPPRESSED" if archived else "NEW",
        compliance_status="FAILED" if score >= 4.0 else "WARNING",
        updated_at=str(raw.get("updatedAt") or raw.get("createdAt") or ""),
    )


def aggregate_findings(
    raw_findings: Iterable[dict[str, Any]],
    min_severity: str = "LOW",
    include_suppressed: bool = False,
) -> dict[str, Any]:
    """Normalize, deduplicate, filter, and summarize a collection of findings."""
    threshold = SEVERITY_ORDER.get(min_severity.upper())
    if threshold is None:
        raise ValueError(f"Unsupported min_severity '{min_severity}'. Valid values: {list(SEVERITY_ORDER)}")

    deduped: dict[str, NormalizedFinding] = {}
    for raw in raw_findings:
        finding = normalize_finding(raw)
        if not include_suppressed and finding.workflow_status in {"SUPPRESSED", "RESOLVED"}:
            continue
        if SEVERITY_ORDER[finding.severity_label] < threshold:
            continue
        existing = deduped.get(finding.finding_id)
        if existing is None or finding.updated_at >= existing.updated_at:
            deduped[finding.finding_id] = finding

    ordered = sorted(
        deduped.values(),
        key=lambda f: (-SEVERITY_ORDER[f.severity_label], -f.severity_score, f.finding_id),
    )

    by_severity = Counter(f.severity_label for f in ordered)
    by_source = Counter(f.source for f in ordered)
    by_account = Counter(f.account_id for f in ordered)
    by_resource = Counter(f.resource_id for f in ordered)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "min_severity": min_severity.upper(),
        "total_findings": len(ordered),
        "severity_counts": {k: by_severity.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")},
        "source_counts": dict(by_source),
        "account_counts": dict(by_account),
        "top_affected_resources": [
            {"resource_id": rid, "count": count} for rid, count in by_resource.most_common(10)
        ],
        "findings": [asdict(f) for f in ordered],
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render an aggregated findings report as Markdown."""
    sev = report["severity_counts"]
    lines = [
        "# Threat Intelligence Findings Summary",
        "",
        f"- **Generated At:** `{report['generated_at']}`",
        f"- **Minimum Severity Filter:** `{report['min_severity']}`",
        f"- **Total Active Findings:** `{report['total_findings']}`",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| CRITICAL | {sev['CRITICAL']} |",
        f"| HIGH | {sev['HIGH']} |",
        f"| MEDIUM | {sev['MEDIUM']} |",
        f"| LOW | {sev['LOW']} |",
        f"| INFORMATIONAL | {sev['INFORMATIONAL']} |",
        "",
    ]

    if report["findings"]:
        lines.extend(
            [
                "## Findings",
                "",
                "| Severity | Source | Type | Resource | Account | Title |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in report["findings"]:
            lines.append(
                f"| {item['severity_label']} | {item['source']} | `{item['finding_type']}` | "
                f"`{item['resource_id']}` | `{item['account_id']}` | {item['title']} |"
            )
    else:
        lines.append("_No findings matched the specified filters._")

    return "\n".join(lines) + "\n"


def load_findings_from_file(path: Path) -> list[dict[str, Any]]:
    """Load findings from a JSON file (list or object with 'Findings'/'findings')."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("Findings", "findings"):
            if isinstance(payload.get(key), list):
                return payload[key]
        return [payload]
    raise ValueError(f"Unsupported JSON payload structure in {path}")


def fetch_live_securityhub_findings(region: str, max_results: int = 100) -> list[dict[str, Any]]:
    """Fetch active findings directly from AWS Security Hub using boto3."""
    try:
        import boto3  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("boto3 is required for --live queries. Install it with 'pip install boto3'.") from exc

    client = boto3.client("securityhub", region_name=region)
    findings: list[dict[str, Any]] = []
    paginator = client.get_paginator("get_findings")
    for page in paginator.paginate(
        Filters={"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]},
        PaginationConfig={"MaxItems": max_results},
    ):
        findings.extend(page.get("Findings", []))
    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate AWS GuardDuty and Security Hub findings.")
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--input", type=Path, help="Path to local JSON file containing findings.")
    source_group.add_argument("--live", action="store_true", help="Query live AWS Security Hub findings via boto3.")

    parser.add_argument("--region", default="us-east-1", help="AWS region for --live mode (default: us-east-1).")
    parser.add_argument(
        "--min-severity",
        default="LOW",
        choices=list(SEVERITY_ORDER.keys()),
        help="Minimum severity label to include (default: LOW).",
    )
    parser.add_argument("--include-suppressed", action="store_true", help="Include SUPPRESSED/RESOLVED findings.")
    parser.add_argument(
        "--format",
        default="json",
        choices=["json", "markdown"],
        help="Output format (default: json).",
    )
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 2 if any HIGH or CRITICAL findings are present.",
    )

    args = parser.parse_args(argv)
    raw_findings = (
        fetch_live_securityhub_findings(args.region) if args.live else load_findings_from_file(args.input)
    )
    report = aggregate_findings(
        raw_findings,
        min_severity=args.min_severity,
        include_suppressed=args.include_suppressed,
    )

    if args.format == "markdown":
        sys.stdout.write(render_markdown(report))
    else:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")

    if args.fail_on_high and (
        report["severity_counts"]["HIGH"] > 0 or report["severity_counts"]["CRITICAL"] > 0
    ):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
