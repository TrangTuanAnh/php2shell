"""Scan report output in text, JSON, and HTML formats."""

from __future__ import annotations

import json
from dataclasses import asdict

from rich.console import Console
from rich.table import Table

from php2shell.scanner.detector import ScanResult

console = Console()


class ScanReporter:
    @staticmethod
    def report_text(results: list[ScanResult]) -> str:
        table = Table(
            title="PHP2Shell Scan Results — CVE-2024-4577",
            show_lines=True,
        )
        table.add_column("Target", style="cyan", min_width=30)
        table.add_column("PHP Version", style="magenta")
        table.add_column("CGI", justify="center")
        table.add_column("Vulnerable", justify="center")
        table.add_column("Confidence", justify="right")
        table.add_column("Checks", min_width=40)

        for r in results:
            cgi_icon = "[green]Yes[/]" if r.cgi_mode else "[dim]No[/]"
            vuln_icon = "[bold red]VULNERABLE[/]" if r.vulnerable else "[green]Safe[/]"
            conf_text = f"{r.confidence:.0%}"
            checks_text = "\n".join(
                f"{'[green]✓[/]' if c.passed else '[red]✗[/]'} {c.name}: {c.detail}"
                for c in r.checks
            )
            table.add_row(
                r.target,
                r.php_version or "Unknown",
                cgi_icon,
                vuln_icon,
                conf_text,
                checks_text,
            )

        console.print(table)
        return ""

    @staticmethod
    def report_json(results: list[ScanResult]) -> str:
        data = [asdict(r) for r in results]
        return json.dumps(data, indent=2)

    @staticmethod
    def report_html(results: list[ScanResult]) -> str:
        rows = ""
        for r in results:
            vuln_cls = "vuln" if r.vulnerable else "safe"
            vuln_text = "VULNERABLE" if r.vulnerable else "Safe"
            checks_html = "".join(
                f'<div class="check {"pass" if c.passed else "fail"}">'
                f'{"&#10003;" if c.passed else "&#10007;"} '
                f'<strong>{c.name}</strong>: {c.detail}</div>'
                for c in r.checks
            )
            rows += f"""<tr>
<td>{r.target}</td>
<td>{r.php_version or "Unknown"}</td>
<td>{"Yes" if r.cgi_mode else "No"}</td>
<td class="{vuln_cls}">{vuln_text}</td>
<td>{r.confidence:.0%}</td>
<td>{checks_html}</td>
</tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PHP2Shell Scan Report — CVE-2024-4577</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
       margin: 2rem; background: #0d1117; color: #c9d1d9; }}
h1 {{ color: #f85149; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
th, td {{ border: 1px solid #30363d; padding: 0.75rem; text-align: left; }}
th {{ background: #161b22; color: #58a6ff; }}
tr:hover {{ background: #161b22; }}
.vuln {{ color: #f85149; font-weight: bold; }}
.safe {{ color: #3fb950; }}
.check {{ margin: 0.25rem 0; font-size: 0.9em; }}
.pass {{ color: #3fb950; }}
.fail {{ color: #8b949e; }}
</style>
</head>
<body>
<h1>PHP2Shell Scan Report</h1>
<p>CVE-2024-4577 — PHP CGI Argument Injection</p>
<table>
<thead><tr>
<th>Target</th><th>PHP Version</th><th>CGI</th>
<th>Vulnerable</th><th>Confidence</th><th>Checks</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
</body>
</html>"""
