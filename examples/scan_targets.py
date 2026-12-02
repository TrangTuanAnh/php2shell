"""Scanner usage example."""

from php2shell.core.transport import HTTPTransport
from php2shell.scanner.detector import VulnerabilityDetector
from php2shell.scanner.reporter import ScanReporter

TARGETS = [
    "http://localhost:8080/hello.php",
    "http://localhost:8081/hello.php",
]


def main() -> None:
    transport = HTTPTransport(timeout=10, verify_ssl=False)
    detector = VulnerabilityDetector(transport)
    results = []

    for target in TARGETS:
        print(f"[*] Scanning {target}...")
        result = detector.scan(target)
        results.append(result)

    reporter = ScanReporter()
    reporter.report_text(results)

    transport.close()


if __name__ == "__main__":
    main()
