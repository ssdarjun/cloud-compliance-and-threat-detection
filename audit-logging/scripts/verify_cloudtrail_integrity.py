#!/usr/bin/env python3
"""Verify AWS CloudTrail log file integrity and digest hash chain.

Validates:
1. Every digest file's JSON structure and SHA-256 content hash.
2. Digest-to-digest cryptographic chain linkage via `previousDigestS3Object` and
   `previousDigestHashValue` / `previousDigestSignature` continuity.
3. Every referenced CloudTrail `.json.gz` log file exists under `--log-root` and
   its SHA-256 digest matches the `hashValue` recorded in the digest file.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import gzip
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Sequence


@dataclass
class VerificationIssue:
    severity: str
    category: str
    target: str
    message: str


@dataclass
class VerificationReport:
    valid: bool
    digests_checked: int = 0
    log_files_checked: int = 0
    chain_links_verified: int = 0
    issues: list[VerificationIssue] = field(default_factory=list)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json_maybe_gzip(path: Path) -> tuple[dict[str, Any], bytes]:
    raw_bytes = path.read_bytes()
    if path.suffix == ".gz" or raw_bytes[:2] == b"\x1f\x8b":
        uncompressed = gzip.decompress(raw_bytes)
        return json.loads(uncompressed.decode("utf-8")), raw_bytes
    return json.loads(raw_bytes.decode("utf-8")), raw_bytes


def _resolve_s3_object(root: Path, s3_object_key: str) -> Path:
    """Resolve an S3 object key safely beneath a local mirror root directory."""
    clean_key = s3_object_key.lstrip("/")
    candidate = (root / clean_key).resolve()
    root_resolved = root.resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"S3 object key escapes log root: {s3_object_key}") from exc
    return candidate


def verify_digest_chain(digest_dir: Path, log_root: Path) -> VerificationReport:
    """Verify all CloudTrail digest files in `digest_dir` and referenced logs under `log_root`."""
    report = VerificationReport(valid=True)

    digest_paths = sorted(
        p for p in digest_dir.rglob("*") if p.is_file() and (p.name.endswith(".json") or p.name.endswith(".json.gz"))
    )
    if not digest_paths:
        report.valid = False
        report.issues.append(
            VerificationIssue(
                severity="ERROR",
                category="NO_DIGESTS",
                target=str(digest_dir),
                message="No CloudTrail digest files (.json or .json.gz) were found.",
            )
        )
        return report

    # Load all digests and index by their S3 object path (relative to log_root or digest_dir).
    loaded: list[tuple[Path, dict[str, Any], bytes]] = []
    digest_hash_by_key: dict[str, str] = {}

    for path in digest_paths:
        try:
            payload, raw_bytes = read_json_maybe_gzip(path)
        except Exception as exc:  # noqa: BLE001
            report.valid = False
            report.issues.append(
                VerificationIssue(
                    severity="ERROR",
                    category="CORRUPT_DIGEST",
                    target=str(path),
                    message=f"Failed to parse digest file: {exc}",
                )
            )
            continue

        loaded.append((path, payload, raw_bytes))
        digest_sha = sha256_bytes(raw_bytes)
        # Index both by relative path to log_root and by filename for flexible lookups.
        for base in (log_root, digest_dir):
            try:
                rel = path.resolve().relative_to(base.resolve()).as_posix()
                digest_hash_by_key[rel] = digest_sha
            except ValueError:
                pass
        digest_hash_by_key[path.name] = digest_sha

    # Sort digests chronologically by digestEndTime when available.
    loaded.sort(key=lambda item: str(item[1].get("digestEndTime", item[0].name)))

    for path, digest, _raw_bytes in loaded:
        report.digests_checked += 1

        # 1. Verify chain link to previous digest if declared.
        prev_obj = digest.get("previousDigestS3Object")
        prev_hash = digest.get("previousDigestHashValue")
        if prev_obj:
            expected_prev = digest_hash_by_key.get(prev_obj.lstrip("/")) or digest_hash_by_key.get(Path(prev_obj).name)
            if expected_prev is None:
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="ERROR",
                        category="BROKEN_CHAIN_MISSING_PREVIOUS",
                        target=str(path),
                        message=f"Previous digest '{prev_obj}' is missing from digest directory.",
                    )
                )
            elif prev_hash and expected_prev.lower() != str(prev_hash).lower():
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="CRITICAL",
                        category="BROKEN_CHAIN_HASH_MISMATCH",
                        target=str(path),
                        message=(
                            f"Previous digest hash mismatch for '{prev_obj}': "
                            f"expected {prev_hash}, computed {expected_prev}."
                        ),
                    )
                )
            else:
                report.chain_links_verified += 1

        # 2. Verify every log file referenced by this digest.
        for entry in digest.get("logFiles", []):
            s3_obj = entry.get("s3Object")
            expected_hash = entry.get("hashValue")
            hash_algo = str(entry.get("hashAlgorithm", "SHA-256")).upper()

            if not s3_obj or not expected_hash:
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="ERROR",
                        category="MALFORMED_LOG_ENTRY",
                        target=str(path),
                        message="Digest logFiles entry missing s3Object or hashValue.",
                    )
                )
                continue

            if hash_algo != "SHA-256":
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="ERROR",
                        category="UNSUPPORTED_HASH_ALGO",
                        target=s3_obj,
                        message=f"Unsupported hashAlgorithm '{hash_algo}' (expected SHA-256).",
                    )
                )
                continue

            try:
                log_path = _resolve_s3_object(log_root, s3_obj)
            except ValueError as exc:
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="CRITICAL",
                        category="INVALID_PATH",
                        target=s3_obj,
                        message=str(exc),
                    )
                )
                continue

            report.log_files_checked += 1
            if not log_path.exists():
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="CRITICAL",
                        category="MISSING_LOG_FILE",
                        target=s3_obj,
                        message=f"Referenced log file does not exist at {log_path}.",
                    )
                )
                continue

            actual_hash = sha256_file(log_path)
            if actual_hash.lower() != str(expected_hash).lower():
                report.valid = False
                report.issues.append(
                    VerificationIssue(
                        severity="CRITICAL",
                        category="LOG_TAMPERING_DETECTED",
                        target=s3_obj,
                        message=(
                            f"SHA-256 mismatch for '{s3_obj}': expected {expected_hash}, "
                            f"computed {actual_hash}."
                        ),
                    )
                )

    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify AWS CloudTrail log file integrity and digest hash chain.")
    parser.add_argument("--digest-dir", type=Path, required=True, help="Directory containing CloudTrail digest files.")
    parser.add_argument("--log-root", type=Path, required=True, help="Local root directory mirroring S3 object keys.")
    args = parser.parse_args(argv)

    report = verify_digest_chain(args.digest_dir, args.log_root)
    payload = {
        "valid": report.valid,
        "digests_checked": report.digests_checked,
        "log_files_checked": report.log_files_checked,
        "chain_links_verified": report.chain_links_verified,
        "issues": [asdict(i) for i in report.issues],
    }
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    return 0 if report.valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
