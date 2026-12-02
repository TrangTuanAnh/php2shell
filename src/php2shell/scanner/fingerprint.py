"""Server and PHP fingerprinting for CVE-2024-4577 detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from php2shell.core.transport import HTTPTransport


@dataclass
class FingerprintResult:
    php_version: str | None = None
    server: str | None = None
    cgi_mode: bool = False
    raw_headers: dict[str, str] = field(default_factory=dict)


class ServerFingerprint:
    def __init__(self, transport: HTTPTransport):
        self.transport = transport

    def fingerprint(self, url: str) -> FingerprintResult:
        resp = self.transport.send_get(url)
        result = FingerprintResult(raw_headers=resp.headers)

        result.php_version = self._extract_php_version(resp.headers)
        result.server = resp.headers.get("Server")
        result.cgi_mode = self._detect_cgi_mode(resp.headers, resp.body)

        return result

    @staticmethod
    def _extract_php_version(headers: dict[str, str]) -> str | None:
        powered_by = headers.get("X-Powered-By", "")
        match = re.search(r"PHP/(\d+\.\d+\.\d+)", powered_by)
        if match:
            return match.group(1)
        # Some servers expose version in Server header
        server = headers.get("Server", "")
        match = re.search(r"PHP/(\d+\.\d+\.\d+)", server)
        if match:
            return match.group(1)
        return None

    @staticmethod
    def _detect_cgi_mode(headers: dict[str, str], body: str) -> bool:
        powered_by = headers.get("X-Powered-By", "")
        if "cgi" in powered_by.lower():
            return True
        # CGI responses sometimes include a Status header echoed in the body
        # or the SAPI name leaks via error pages
        if "cgi" in body.lower() and ("php" in body.lower() or "sapi" in body.lower()):
            return True
        return False
