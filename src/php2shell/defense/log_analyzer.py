"""Apache access log parsing and detection for PHP2Shell defense cases."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

from rich.console import Console
from rich.table import Table

CASE_CVE_2024_4577 = "cve-2024-4577"
CASE_CVE_2026_129538 = "cve-2026-129538"
CASE_CONFIG_FILE_PROBE = "config-file-probe"
CASE_IDS = (CASE_CVE_2024_4577, CASE_CVE_2026_129538, CASE_CONFIG_FILE_PROBE)

APACHE_COMBINED_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+) \S+" '
    r'(?P<status>\d{3}) \S+'
)

OVERLONG_BEST_FIT_RE = re.compile(r"%C0%AD", re.IGNORECASE)
BEST_FIT_RE = re.compile(r"%AD", re.IGNORECASE)
PHP_CONFIG_RE = re.compile(r"auto_(?:prepend|append)_file|allow_url_include", re.IGNORECASE)
PHP_STREAM_RE = re.compile(r"php://(?:input|filter)", re.IGNORECASE)
PHP_CGI_PATH_RE = re.compile(r"php-cgi(?:\.exe)?(?:/|$)", re.IGNORECASE)
CONFIG_PATHS = {"/.env", "/.git/config"}


@dataclass(frozen=True)
class AccessLogEntry:
    line_number: int
    timestamp: str
    ip: str
    method: str
    uri: str
    status: int

    @property
    def path(self) -> str:
        return self.uri.partition("?")[0]


@dataclass(frozen=True)
class LogFinding:
    line_number: int
    case_id: str
    timestamp: str
    ip: str
    method: str
    path: str
    status: int
    indicators: tuple[str, ...]
    classification: str
    request_uri: str

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "line_number": self.line_number,
            "case_id": self.case_id,
            "timestamp": self.timestamp,
            "ip": self.ip,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "indicators": list(self.indicators),
            "classification": self.classification,
        }


@dataclass(frozen=True)
class LogAnalysis:
    findings: tuple[LogFinding, ...]
    parsed_lines: int
    skipped_lines: int


@dataclass
class SuspiciousRequest:
    """Compatibility record returned by :class:`LogAnalyzer`."""

    timestamp: str
    ip: str
    method: str
    uri: str
    status: str
    matched_patterns: list[str]


def parse_access_log_line(line: str, line_number: int) -> AccessLogEntry | None:
    match = APACHE_COMBINED_RE.match(line)
    if match is None:
        return None

    return AccessLogEntry(
        line_number=line_number,
        timestamp=match.group("timestamp"),
        ip=match.group("ip"),
        method=match.group("method"),
        uri=match.group("uri"),
        status=int(match.group("status")),
    )


def detect_cve_2024_4577(entry: AccessLogEntry) -> LogFinding | None:
    indicators: list[str] = []
    if OVERLONG_BEST_FIT_RE.search(entry.uri):
        indicators.append("Overlong UTF-8 Best-Fit bypass (%C0%AD)")
    elif BEST_FIT_RE.search(entry.uri):
        indicators.append("Best-Fit bypass (%AD)")

    if PHP_CONFIG_RE.search(entry.uri):
        indicators.append("PHP configuration injection")
    if PHP_STREAM_RE.search(entry.uri):
        indicators.append("PHP stream wrapper")
    if PHP_CGI_PATH_RE.search(entry.path):
        indicators.append("php-cgi path")

    if len(indicators) < 2:
        return None

    return LogFinding(
        line_number=entry.line_number,
        case_id=CASE_CVE_2024_4577,
        timestamp=entry.timestamp,
        ip=entry.ip,
        method=entry.method,
        path=entry.path,
        status=entry.status,
        indicators=tuple(indicators),
        classification="suspicious-request",
        request_uri=entry.uri,
    )


def detect_config_file_probe(entry: AccessLogEntry) -> LogFinding | None:
    decoded_path = unquote(entry.path)
    if decoded_path not in CONFIG_PATHS:
        return None

    classification = "possible-exposure" if 200 <= entry.status < 300 else "file-probe"
    return LogFinding(
        line_number=entry.line_number,
        case_id=CASE_CONFIG_FILE_PROBE,
        timestamp=entry.timestamp,
        ip=entry.ip,
        method=entry.method,
        path=entry.path,
        status=entry.status,
        indicators=(f"Sensitive configuration path: {decoded_path}",),
        classification=classification,
        request_uri=entry.uri,
    )


PATHINFO_PHP_RE = re.compile(r"\.php/", re.IGNORECASE)
LONG_PATHINFO_RE = re.compile(r"\.php/.{256,}", re.IGNORECASE)


def detect_cve_2026_129538(entry: AccessLogEntry) -> LogFinding | None:
    indicators: list[str] = []

    if not PATHINFO_PHP_RE.search(entry.uri):
        return None

    if entry.status >= 500:
        indicators.append(f"Server error ({entry.status}) on PHP PATH_INFO request")

    if LONG_PATHINFO_RE.search(entry.uri):
        indicators.append("Abnormally long PATH_INFO (>256 chars)")

    php_path_part = entry.uri.split(".php/", 1)
    if len(php_path_part) == 2 and len(php_path_part[1]) == 0:
        indicators.append("Empty PATH_INFO after .php/ (OOB write trigger)")

    if not indicators:
        return None

    classification = "crash-attempt" if entry.status >= 500 else "pathinfo-probe"
    return LogFinding(
        line_number=entry.line_number,
        case_id=CASE_CVE_2026_129538,
        timestamp=entry.timestamp,
        ip=entry.ip,
        method=entry.method,
        path=entry.path,
        status=entry.status,
        indicators=tuple(indicators),
        classification=classification,
        request_uri=entry.uri,
    )


DETECTORS = {
    CASE_CVE_2024_4577: detect_cve_2024_4577,
    CASE_CVE_2026_129538: detect_cve_2026_129538,
    CASE_CONFIG_FILE_PROBE: detect_config_file_probe,
}


def analyze_access_log(log_path: str | Path, case_ids: list[str] | tuple[str, ...]) -> LogAnalysis:
    findings: list[LogFinding] = []
    parsed_lines = 0
    skipped_lines = 0

    with Path(log_path).open(encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            entry = parse_access_log_line(line, line_number)
            if entry is None:
                skipped_lines += 1
                continue

            parsed_lines += 1
            for case_id in case_ids:
                findings_for_case = DETECTORS[case_id](entry)
                if findings_for_case is not None:
                    findings.append(findings_for_case)

    return LogAnalysis(tuple(findings), parsed_lines, skipped_lines)


class LogAnalyzer:
    """Legacy Python interface for analyzing CVE-2024-4577 access logs."""

    def analyze_file(self, log_path: str | Path) -> list[SuspiciousRequest]:
        path = Path(log_path)
        if not path.is_file():
            return []

        report = analyze_access_log(path, [CASE_CVE_2024_4577])
        return [
            SuspiciousRequest(
                timestamp=finding.timestamp,
                ip=finding.ip,
                method=finding.method,
            uri=finding.request_uri,
                status=str(finding.status),
                matched_patterns=list(finding.indicators),
            )
            for finding in report.findings
        ]

    @staticmethod
    def print_results(results: list[SuspiciousRequest]) -> None:
        console = Console()
        if not results:
            console.print("[green]No CVE-2024-4577 indicators found in logs.[/]")
            return

        table = Table(title="CVE-2024-4577 Suspicious Requests", show_lines=True)
        table.add_column("Timestamp", style="dim")
        table.add_column("Source IP", style="bold red")
        table.add_column("Method", style="cyan")
        table.add_column("URI", max_width=60, overflow="ellipsis")
        table.add_column("Status")
        table.add_column("Matched IOCs", style="yellow")

        for request in results:
            table.add_row(
                request.timestamp,
                request.ip,
                request.method,
                request.uri,
                request.status,
                ", ".join(request.matched_patterns),
            )

        console.print(table)
        console.print(f"\n[bold red]Total suspicious requests: {len(results)}[/]")

        ip_counts: dict[str, int] = {}
        for request in results:
            ip_counts[request.ip] = ip_counts.get(request.ip, 0) + 1

        console.print("\n[bold]Top source IPs:[/]")
        for ip, count in sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[:10]:
            console.print(f"  {ip}: {count} requests")
