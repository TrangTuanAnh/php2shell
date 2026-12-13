"""Vulnerability detection pipeline for PHP-CGI CVEs."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from php2shell.core.encoder import BestFitEncoder
from php2shell.core.payloads import PayloadFactory
from php2shell.core.transport import HTTPTransport
from php2shell.scanner.fingerprint import ServerFingerprint

logger = logging.getLogger("php2shell")

# --- CVE-2024-4577 version ranges ---

VULNERABLE_RANGES: list[tuple[tuple[int, int, int], tuple[int, int, int]]] = [
    ((8, 3, 0), (8, 3, 8)),
    ((8, 2, 0), (8, 2, 20)),
    ((8, 1, 0), (8, 1, 29)),
]

EOL_MAJOR_MINOR: set[tuple[int, int]] = {
    (5, 0), (5, 1), (5, 2), (5, 3), (5, 4), (5, 5), (5, 6),
    (7, 0), (7, 1), (7, 2), (7, 3), (7, 4),
    (8, 0),
}

# --- CVE-2026-129538 version ranges ---

PATHINFO_VULNERABLE_RANGES: list[tuple[tuple[int, int, int], tuple[int, int, int]]] = [
    # OOB read dates to PHP 4.3.0, write to 5.2.4
    # Fixed in 8.2.36, 8.3.37, 8.4.28, 8.5.13
    ((8, 5, 0), (8, 5, 13)),
    ((8, 4, 0), (8, 4, 28)),
    ((8, 3, 0), (8, 3, 37)),
    ((4, 3, 0), (8, 2, 36)),
]


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str


@dataclass
class ScanResult:
    target: str
    php_version: str | None = None
    server: str | None = None
    cgi_mode: bool = False
    vulnerable: bool = False
    confidence: float = 0.0
    checks: list[CheckResult] = field(default_factory=list)


def _parse_version(version_str: str) -> tuple[int, int, int] | None:
    parts = version_str.split(".")
    if len(parts) < 3:
        return None
    try:
        return (int(parts[0]), int(parts[1]), int(parts[2].split("-")[0]))
    except ValueError:
        return None


def _is_version_vulnerable(version: tuple[int, int, int]) -> bool:
    major_minor = (version[0], version[1])
    if major_minor in EOL_MAJOR_MINOR:
        return True
    for range_min, range_fix in VULNERABLE_RANGES:
        if range_min <= version < range_fix:
            return True
    return False


def _is_version_pathinfo_vulnerable(version: tuple[int, int, int]) -> bool:
    for range_min, range_fix in PATHINFO_VULNERABLE_RANGES:
        if range_min <= version < range_fix:
            return True
    return False


class VulnerabilityDetector:
    def __init__(self, transport: HTTPTransport | None = None):
        self.transport = transport or HTTPTransport()
        self.fingerprinter = ServerFingerprint(self.transport)
        self.encoder = BestFitEncoder()

    def scan(self, target: str, confirm: bool = False) -> ScanResult:
        result = ScanResult(target=target)
        confidence = 0.0

        # Stage 1: Fingerprint
        fp = self.fingerprinter.fingerprint(target)
        result.php_version = fp.php_version
        result.server = fp.server
        result.cgi_mode = fp.cgi_mode

        if fp.php_version:
            parsed = _parse_version(fp.php_version)
            if parsed and _is_version_vulnerable(parsed):
                result.checks.append(CheckResult(
                    "PHP Version", True,
                    f"PHP/{fp.php_version} is in vulnerable range",
                ))
                confidence += 0.3
            elif parsed:
                result.checks.append(CheckResult(
                    "PHP Version", False,
                    f"PHP/{fp.php_version} is patched",
                ))
            else:
                result.checks.append(CheckResult(
                    "PHP Version", False,
                    f"Could not parse version: {fp.php_version}",
                ))
        else:
            result.checks.append(CheckResult(
                "PHP Version", False, "PHP version not detected in headers",
            ))

        # Stage 2: CGI mode detection
        if fp.cgi_mode:
            result.checks.append(CheckResult("CGI Mode", True, "PHP-CGI detected"))
            confidence += 0.2
        else:
            result.checks.append(CheckResult(
                "CGI Mode", False,
                "CGI mode not detected (may use mod_php/FPM)",
            ))

        # Stage 3: Best-Fit bypass probe
        query = self.encoder.encode_flag("-s")
        probe_url = f"{target}?{query}"
        resp = self.transport.send_get(probe_url)
        if resp.success and ("<?php" in resp.body or "<?=" in resp.body):
            result.checks.append(CheckResult(
                "Best-Fit Bypass", True,
                "Source disclosure via Best-Fit encoded -s flag",
            ))
            confidence += 0.3
        else:
            result.checks.append(CheckResult(
                "Best-Fit Bypass", False,
                "No source disclosure detected",
            ))

        # Stage 4: Confirmation (opt-in)
        if confirm:
            probe_body = PayloadFactory.check_probe()
            marker = PayloadFactory.check_marker()
            exploit_query = self.encoder.build_exploit_query()
            resp = self.transport.send_exploit(target, exploit_query, probe_body)
            if marker in resp.body:
                result.checks.append(CheckResult(
                    "Exploit Confirmation", True,
                    "RCE confirmed via harmless echo probe",
                ))
                confidence += 0.2
            else:
                result.checks.append(CheckResult(
                    "Exploit Confirmation", False,
                    "Exploit probe did not return expected marker",
                ))
        else:
            result.checks.append(CheckResult(
                "Exploit Confirmation", False,
                "Skipped (use --confirm to enable)",
            ))

        result.confidence = min(confidence, 1.0)
        result.vulnerable = confidence >= 0.5
        return result


class PathInfoDetector:
    """Scanner for CVE-2026-129538 (PATH_INFO OOB read/write)."""

    def __init__(self, transport: HTTPTransport | None = None):
        self.transport = transport or HTTPTransport()
        self.fingerprinter = ServerFingerprint(self.transport)

    def scan(self, target: str, confirm: bool = False) -> ScanResult:
        result = ScanResult(target=target)
        confidence = 0.0

        # Stage 1: Fingerprint
        fp = self.fingerprinter.fingerprint(target)
        result.php_version = fp.php_version
        result.server = fp.server
        result.cgi_mode = fp.cgi_mode

        if fp.php_version:
            parsed = _parse_version(fp.php_version)
            if parsed and _is_version_pathinfo_vulnerable(parsed):
                result.checks.append(CheckResult(
                    "PHP Version", True,
                    f"PHP/{fp.php_version} vulnerable to CVE-2026-129538",
                ))
                confidence += 0.3
            elif parsed:
                result.checks.append(CheckResult(
                    "PHP Version", False,
                    f"PHP/{fp.php_version} is patched for CVE-2026-129538",
                ))
            else:
                result.checks.append(CheckResult(
                    "PHP Version", False,
                    f"Could not parse version: {fp.php_version}",
                ))
        else:
            result.checks.append(CheckResult(
                "PHP Version", False, "PHP version not detected in headers",
            ))

        # Stage 2: CGI/FastCGI mode detection
        if fp.cgi_mode:
            result.checks.append(CheckResult(
                "CGI/FastCGI Mode", True, "PHP-CGI or FastCGI detected",
            ))
            confidence += 0.2
        else:
            result.checks.append(CheckResult(
                "CGI/FastCGI Mode", False,
                "CGI/FastCGI mode not detected (may use mod_php/FPM — not affected)",
            ))

        # Stage 3: PATH_INFO rewrite probe
        probe_url = f"{target.rstrip('/')}/P2S_pathinfo_probe"
        resp = self.transport.send_get(probe_url)
        if resp.status_code >= 500:
            result.checks.append(CheckResult(
                "PATH_INFO Probe", True,
                f"Server returned HTTP {resp.status_code} on PATH_INFO probe — possible crash",
            ))
            confidence += 0.3
        elif resp.success:
            result.checks.append(CheckResult(
                "PATH_INFO Probe", False,
                "PATH_INFO probe returned normally",
            ))
        else:
            result.checks.append(CheckResult(
                "PATH_INFO Probe", False,
                f"PATH_INFO probe returned HTTP {resp.status_code}",
            ))

        # Stage 4: Active confirmation (opt-in)
        if confirm:
            from php2shell.core.pathinfo import PathInfoExploit

            engine = PathInfoExploit(target, transport=self.transport)
            status = engine.check()
            if status.vulnerable:
                result.checks.append(CheckResult(
                    "OOB Confirmation", True,
                    status.detail,
                ))
                confidence += 0.2
            else:
                result.checks.append(CheckResult(
                    "OOB Confirmation", False,
                    status.detail,
                ))
        else:
            result.checks.append(CheckResult(
                "OOB Confirmation", False,
                "Skipped (use --confirm to enable)",
            ))

        result.confidence = min(confidence, 1.0)
        result.vulnerable = confidence >= 0.5
        return result
