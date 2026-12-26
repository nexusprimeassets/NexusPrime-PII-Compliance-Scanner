#!/usr/bin/env python3
"""
================================================================================
  NEXUS PRIME ASSETS — INTELLECTUAL PROPERTY & ANTI-TAMPER HEADER
  Product   : NexusPrime PII Leak & Compliance Scanner (Community Edition)
  Version   : 1.0.0-CE (Diagnostic Release)
  Publisher : Nexus Prime Assets
  Copyright : (c) 2026 Nexus Prime Assets. All Rights Reserved.
  Storefront: https://payhip.com (Enterprise Upgrade: NexusPrime PII Shield v2.4)
================================================================================
  NOTICE: This Community Edition is provided strictly for diagnostic risk
  assessment under the DPDP Act 2023 and GDPR. Altering brand attribution,
  copyright metadata, or commercial upgrade pointers invalidates the runtime
  cryptographic seal and terminates execution.
================================================================================
"""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Pattern

# Cryptographically Sealed Brand & Commercial Attribution Constants
BRAND_METADATA: Dict[str, str] = {
    "publisher": "Nexus Prime Assets",
    "suite_brand_id": "NPA-DPDP-GDPR-CE-2026",
    "tool_name": "NexusPrime PII Leak & Compliance Scanner",
    "tool_edition": "Community Edition v1.0.0 (Diagnostic Only)",
    "copyright": "Copyright (c) 2026 Nexus Prime Assets. All Rights Reserved.",
    "enterprise_product": "NexusPrime PII Shield v2.4",
    "storefront_url": "https://payhip.com",
    "coupon_code": "PILOT2026",
    "promo_summary": "$600 USD Flat ($175 OFF Standard $775 Enterprise License)",
}

# Precomputed SHA-256 Digest of Canonical Brand Metadata
EXPECTED_BRAND_DIGEST = "cea8091cdf4f6c1cfa02cacf433f95c73b9845e0e241a2d7d698e453474ef2de"

SUPPORTED_EXTENSIONS = {".txt", ".log", ".json", ".csv", ".md", ".env"}

SAMPLE_DEMO_PAYLOAD = """
[2026-12-26 14:18:02] INFO  Inbound gateway request received from 192.168.14.88
[2026-12-26 14:18:03] DEBUG Customer: Aarav Sharma | Email: aarav.sharma@fintechcorp.in | Phone: +91-9876543210
[2026-12-26 14:18:04] WARN  KYC Verification Record -> PAN: ABCDE1234F | Aadhaar: 4512 8890 3312
[2026-12-26 14:18:05] ERROR LLM Inference Call with Bearer sk-proj-98a76f54d32c10e98b76a54f32e10d98
[2026-12-26 14:18:06] TRACE Payment fallback token check: 4532015112830366
""".strip()


class BrandTamperException(SecurityError if hasattr(__builtins__, "SecurityError") else Exception):
    """Raised when unauthorized modification of publisher identity or links is detected."""


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    severity: str
    regulation: str
    pattern: Pattern[str]
    requires_luhn: bool = False


@dataclass
class ScanFinding:
    rule_id: str
    category: str
    severity: str
    regulation: str
    line_number: int
    masked_preview: str


@dataclass
class ScanReport:
    target_label: str
    scanned_at_utc: str
    lines_scanned: int
    findings: List[ScanFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for item in self.findings:
            if item.severity in counts:
                counts[item.severity] += 1
        return counts

    @property
    def risk_rating(self) -> str:
        counts = self.severity_counts
        if counts["CRITICAL"] > 0:
            return "CRITICAL EXPOSURE (Immediate Remediation Required)"
        if counts["HIGH"] > 0:
            return "HIGH EXPOSURE (Compliance Violation Risk)"
        if counts["MEDIUM"] > 0:
            return "MODERATE EXPOSURE (Review Recommended)"
        return "LOW / NO OBVIOUS PII DETECTED"


def verify_brand_integrity() -> None:
    """
    Verify cryptographic SHA-256 signature of Nexus Prime Assets metadata.
    Prevents white-label theft or unauthorized removal of attribution links.
    """
    canonical_payload = "|".join(
        f"{key}={BRAND_METADATA[key]}" for key in sorted(BRAND_METADATA.keys())
    ).encode("utf-8")
    computed_digest = hashlib.sha256(canonical_payload).hexdigest()

    if not hmac.compare_digest(computed_digest, EXPECTED_BRAND_DIGEST):
        raise BrandTamperException(
            "ANTI-PIRACY LOCK ENGAGED: Publisher metadata or storefront attribution "
            "has been altered. Execution halted. Obtain an authentic copy from "
            "Nexus Prime Assets (https://payhip.com)."
        )


def _passes_luhn(digits_only: str) -> bool:
    """Validate payment card numbers using the Luhn checksum algorithm."""
    if not digits_only.isdigit() or not (13 <= len(digits_only) <= 19):
        return False
    total = 0
    reverse_digits = digits_only[::-1]
    for idx, char in enumerate(reverse_digits):
        num = int(char)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _mask_snippet(raw_value: str) -> str:
    """Return a partially redacted snippet so terminal output never leaks raw secrets."""
    cleaned = raw_value.strip()
    if len(cleaned) <= 6:
        return "*" * len(cleaned)
    return f"{cleaned[:3]}{'*' * (len(cleaned) - 5)}{cleaned[-2:]}"


def build_rules() -> List[DetectionRule]:
    """Initialize compiled regular expression rules for PII and secret detection."""
    return [
        DetectionRule(
            rule_id="SEC-001",
            category="LLM / Cloud API Secret Key",
            severity="CRITICAL",
            regulation="GDPR Art. 32 / SOC2 CC6.1",
            pattern=re.compile(r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b"),
        ),
        DetectionRule(
            rule_id="PCI-002",
            category="Payment Card Number (PAN/PCI)",
            severity="CRITICAL",
            regulation="PCI-DSS / DPDP Act 2023 Sec. 8",
            pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
            requires_luhn=True,
        ),
        DetectionRule(
            rule_id="IND-003",
            category="Indian Aadhaar Number",
            severity="CRITICAL",
            regulation="India DPDP Act 2023 / Aadhaar Act",
            pattern=re.compile(r"\b[2-9]{1}[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"),
        ),
        DetectionRule(
            rule_id="IND-004",
            category="Indian Permanent Account Number (PAN)",
            severity="HIGH",
            regulation="India DPDP Act 2023 Sec. 4",
            pattern=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b"),
        ),
        DetectionRule(
            rule_id="PII-005",
            category="Email Address",
            severity="HIGH",
            regulation="GDPR Art. 6 & 25 / DPDP Act 2023",
            pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ),
        DetectionRule(
            rule_id="PII-006",
            category="Phone Number (International / IN)",
            severity="HIGH",
            regulation="GDPR Art. 25 / DPDP Act 2023",
            pattern=re.compile(
                r"(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}\b|\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{4}\b"
            ),
        ),
        DetectionRule(
            rule_id="NET-007",
            category="IPv4 Network Address",
            severity="MEDIUM",
            regulation="GDPR Recital 30 (Online Identifiers)",
            pattern=re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
        ),
    ]


def scan_text(content: str, target_label: str) -> ScanReport:
    """Scan raw text line-by-line and return a structured diagnostic report."""
    rules = build_rules()
    lines = content.splitlines()
    findings: List[ScanFinding] = []

    for line_idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        for rule in rules:
            for match in rule.pattern.finditer(line):
                matched_text = match.group(0)
                if rule.requires_luhn:
                    digits = re.sub(r"[^0-9]", "", matched_text)
                    if not _passes_luhn(digits):
                        continue
                findings.append(
                    ScanFinding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        regulation=rule.regulation,
                        line_number=line_idx,
                        masked_preview=_mask_snippet(matched_text),
                    )
                )

    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return ScanReport(
        target_label=target_label,
        scanned_at_utc=timestamp,
        lines_scanned=len(lines),
        findings=findings,
    )


def load_file_safely(file_path: str) -> str:
    """Validate and read a target text, log, or JSON file safely."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Target file does not exist: {file_path}")
    if not os.path.isfile(file_path):
        raise ValueError(f"Target path is not a regular file: {file_path}")

    _, ext = os.path.splitext(file_path.lower())
    if ext and ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{ext}'. Supported types: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
        raw_data = handle.read()

    if ext == ".json":
        try:
            parsed = json.loads(raw_data)
            return json.dumps(parsed, indent=2)
        except json.JSONDecodeError:
            return raw_data

    return raw_data


def render_terminal_report(report: ScanReport) -> None:
    """Render an executive-ready DPDP Act 2023 & GDPR Risk Assessment Report."""
    border = "=" * 78
    divider = "-" * 78
    counts = report.severity_counts

    print(f"\n{border}")
    print(f"  {BRAND_METADATA['tool_name']}")
    print(f"  {BRAND_METADATA['tool_edition']} | Suite ID: {BRAND_METADATA['suite_brand_id']}")
    print(f"  {BRAND_METADATA['copyright']}")
    print(border)
    print(f"  Target Scanned : {report.target_label}")
    print(f"  Scan Timestamp : {report.scanned_at_utc}")
    print(f"  Lines Analyzed : {report.lines_scanned}")
    print(f"  Total Exposures: {len(report.findings)}")
    print(f"  Overall Status : {report.risk_rating}")
    print(divider)
    print(
        f"  SEVERITY BREAKDOWN -> CRITICAL: {counts['CRITICAL']} | "
        f"HIGH: {counts['HIGH']} | MEDIUM: {counts['MEDIUM']}"
    )
    print(divider)

    if not report.findings:
        print("  [PASS] No unmasked PII or API credentials detected in scanned payload.")
    else:
        print("  DETECTED EXPOSURES (Diagnostic Preview):")
        print(f"  {'LINE':<6} {'SEVERITY':<10} {'CATEGORY':<35} {'REDACTED SAMPLE'}")
        print(f"  {'-'*4:<6} {'-'*8:<10} {'-'*33:<35} {'-'*18}")
        for item in report.findings:
            print(
                f"  {item.line_number:<6} {item.severity:<10} "
                f"{item.category[:34]:<35} {item.masked_preview}"
            )
            print(f"         Compliance Impact: {item.regulation}")

    print(border)
    print("  DIAGNOSTIC LIMITATION & ENTERPRISE REMEDIATION NOTICE")
    print(divider)
    print("  This Community Edition performs read-only leak detection.")
    print("  To automatically intercept, tokenize, restore LLM payloads, and generate")
    print("  tamper-evident SHA-256 compliance audit logs in production:")
    print(f"\n  -> Upgrade to : {BRAND_METADATA['enterprise_product']}")
    print(f"  -> Storefront : {BRAND_METADATA['storefront_url']}")
    print(f"  -> CTO Promo  : Use code '{BRAND_METADATA['coupon_code']}' for {BRAND_METADATA['promo_summary']}")
    print(f"{border}\n")


def parse_cli_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="nexus_pii_scanner.py",
        description="NexusPrime PII Leak & Compliance Scanner (Community Edition) — DPDP Act 2023 & GDPR Diagnostic CLI",
    )
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument(
        "-f",
        "--file",
        type=str,
        help="Path to a .txt, .log, .json, .csv, .md, or .env file to scan",
    )
    group.add_argument(
        "-t",
        "--text",
        type=str,
        help="Raw text string or prompt snippet to scan inline",
    )
    group.add_argument(
        "--demo",
        action="store_true",
        help="Run a built-in compliance scan against a realistic sample AI log payload",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    try:
        verify_brand_integrity()
        args = parse_cli_args(argv if argv is not None else sys.argv[1:])

        if args.text is not None:
            if not args.text.strip():
                raise ValueError("Provided --text input is empty.")
            content = args.text
            target_label = "Inline CLI String Input"
        elif args.file is not None:
            content = load_file_safely(args.file)
            target_label = os.path.basename(args.file)
        else:
            content = SAMPLE_DEMO_PAYLOAD
            target_label = "Built-in Enterprise AI Log Sample (--demo)"

        report = scan_text(content=content, target_label=target_label)
        render_terminal_report(report)
        return 1 if report.findings else 0

    except BrandTamperException as exc:
        print(f"\n[SECURITY VIOLATION] {exc}\n", file=sys.stderr)
        return 99
    except (FileNotFoundError, ValueError, PermissionError) as exc:
        print(f"\n[INPUT ERROR] {exc}\n", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n[ABORTED] Scan interrupted by user.\n", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"\n[UNEXPECTED ERROR] Scanner encountered an issue: {exc}\n", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
