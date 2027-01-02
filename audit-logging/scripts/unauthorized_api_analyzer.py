#!/usr/bin/env python3
"""Analyze AWS CloudTrail logs for unauthorized API calls and high-risk audit events.

Detects:
- Unauthorized API calls (AccessDenied / UnauthorizedOperation / Client.UnauthorizedOperation)
- Root account API activity
- CloudTrail tampering attempts (StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors)
- Console logins without MFA
"""

from __future__ import annotations

import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import sys
from typing import Any, Iterable, Sequence

UNAUTHORIZED_ERROR_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
}

TRAIL_TAMPERING_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "DeleteEventDataStore",
}


def load_cloudtrail_records(input_path: Path) -> list[dict[str, Any]]:
    """Load CloudTrail event records from a single file or recursively from a directory."""
    files = (
        [input_path]
        if input_path.is_file()
        else sorted(
            p for p in input_path.rglob("*") if p.is_file() and (p.name.endswith(".json") or p.name.endswith(".json.gz"))
        )
    )

    records: list[dict[str, Any]] = []
    for file_path in files:
        raw = file_path.read_bytes()
        if file_path.suffix == ".gz" or raw[:2] == b"\x1f\x8b":
            data = json.loads(gzip.decompress(raw).decode("utf-8"))
        else:
            data = json.loads(raw.decode("utf-8"))

        if isinstance(data, dict) and isinstance(data.get("Records"), list):
            records.extend(data["Records"])
        elif isinstance(data, list):
            records.extend(data)
        elif isinstance(data, dict):
            records.append(data)
    return records


def _is_unauthorized(record: dict[str, Any]) -> bool:
    error_code = str(record.get("errorCode") or "")
    return error_code in UNAUTHORIZED_ERROR_CODES or error_code.startswith("AccessDenied") or error_code.endswith("UnauthorizedOperation")


def _principal_label(record: dict[str, Any]) -> str:
    identity = record.get("userIdentity") or {}
    return str(
        identity.get("arn")
        or identity.get("userName")
        or identity.get("principalId")
        or identity.get("type")
        or "unknown"
    )


def analyze_records(records: Iterable[dict[str, Any]], unauthorized_threshold: int = 5) -> dict[str, Any]:
    """Inspect CloudTrail records and return structured security audit findings."""
    unauthorized_events: list[dict[str, Any]] = []
    root_events: list[dict[str, Any]] = []
    trail_tampering_events: list[dict[str, Any]] = []
    no_mfa_logins: list[dict[str, Any]] = []

    denied_by_principal: Counter[str] = Counter()
    denied_by_ip: Counter[str] = Counter()
    denied_by_api: Counter[str] = Counter()

    total_records = 0
    for rec in records:
        total_records += 1
        event_name = str(rec.get("eventName") or "Unknown")
        principal = _principal_label(rec)
        source_ip = str(rec.get("sourceIPAddress") or "unknown")
        event_time = str(rec.get("eventTime") or "")
        user_identity = rec.get("userIdentity") or {}

        summary = {
            "event_time": event_time,
            "event_name": event_name,
            "event_source": str(rec.get("eventSource") or ""),
            "principal": principal,
            "source_ip": source_ip,
            "aws_region": str(rec.get("awsRegion") or ""),
            "error_code": str(rec.get("errorCode") or ""),
        }

        if _is_unauthorized(rec):
            unauthorized_events.append(summary)
            denied_by_principal[principal] += 1
            denied_by_ip[source_ip] += 1
            denied_by_api[event_name] += 1

        if (
            user_identity.get("type") == "Root"
            and not user_identity.get("invokedBy")
            and rec.get("eventType") != "AwsServiceEvent"
        ):
            root_events.append(summary)

        if event_name in TRAIL_TAMPERING_EVENTS:
            trail_tampering_events.append(summary)

        if event_name == "ConsoleLogin":
            additional = rec.get("additionalEventData") or {}
            if str(additional.get("MFAUsed", "")).lower() != "yes":
                no_mfa_logins.append(summary)

    suspicious_principals = [
        {"principal": principal, "denied_calls": count}
        for principal, count in denied_by_principal.most_common()
        if count >= unauthorized_threshold
    ]

    return {
        "total_records_analyzed": total_records,
        "unauthorized_api_calls_count": len(unauthorized_events),
        "root_account_events_count": len(root_events),
        "trail_tampering_events_count": len(trail_tampering_events),
        "console_logins_without_mfa_count": len(no_mfa_logins),
        "suspicious_principals": suspicious_principals,
        "top_denied_source_ips": [{"source_ip": ip, "count": cnt} for ip, cnt in denied_by_ip.most_common(10)],
        "top_denied_apis": [{"event_name": api, "count": cnt} for api, cnt in denied_by_api.most_common(10)],
        "unauthorized_events": unauthorized_events,
        "root_events": root_events,
        "trail_tampering_events": trail_tampering_events,
        "console_logins_without_mfa": no_mfa_logins,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# CloudTrail Security Audit Report",
        "",
        f"- **Records Analyzed:** `{report['total_records_analyzed']}`",
        f"- **Unauthorized API Calls:** `{report['unauthorized_api_calls_count']}`",
        f"- **Root Account Events:** `{report['root_account_events_count']}`",
        f"- **CloudTrail Tampering Events:** `{report['trail_tampering_events_count']}`",
        f"- **Console Logins Without MFA:** `{report['console_logins_without_mfa_count']}`",
        "",
    ]
    if report["suspicious_principals"]:
        lines.extend(["## Principals Exceeding Unauthorized Call Threshold", "", "| Principal | Denied Calls |", "| --- | ---: |"])
        for entry in report["suspicious_principals"]:
            lines.append(f"| `{entry['principal']}` | {entry['denied_calls']} |")
        lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze CloudTrail logs for unauthorized API calls and tampering.")
    parser.add_argument("--input", type=Path, required=True, help="CloudTrail log file or directory (.json / .json.gz).")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Minimum denied calls per principal to flag as suspicious (default: 5).",
    )
    parser.add_argument("--format", choices=["json", "markdown"], default="json", help="Output format.")
    args = parser.parse_args(argv)

    records = load_cloudtrail_records(args.input)
    report = analyze_records(records, unauthorized_threshold=args.threshold)

    if args.format == "markdown":
        sys.stdout.write(render_markdown(report))
    else:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")

    has_critical = (
        report["trail_tampering_events_count"] > 0
        or report["root_account_events_count"] > 0
        or len(report["suspicious_principals"]) > 0
    )
    return 2 if has_critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
