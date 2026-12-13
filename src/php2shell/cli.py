"""CLI interface for PHP2Shell toolkit."""

from __future__ import annotations

import json
import sys
from importlib.resources import as_file
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel

from php2shell.utils.banner import display_banner
from php2shell.utils.logger import setup_logger
from php2shell.utils.package_data import package_data_file
from php2shell.utils.validators import validate_url

console = Console()


@click.group(invoke_without_command=True)
@click.version_option(package_name="php2shell")
@click.option("-v", "--verbose", count=True, help="Increase verbosity (-v info, -vv debug)")
@click.pass_context
def main(ctx: click.Context, verbose: int) -> None:
    """PHP2Shell — PHP-CGI Vulnerability Research Toolkit.

    Covers CVE-2024-4577 (Argument Injection) and CVE-2026-129538 (PATH_INFO OOB).
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    setup_logger(verbose)
    if ctx.invoked_subcommand not in {"analyze-log", "evaluate"}:
        display_banner()
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@main.command()
@click.argument("target")
@click.option(
    "--mode", "-m",
    type=click.Choice(["check", "exec", "shell", "upload", "info"]),
    default="check",
    help="Exploitation mode",
)
@click.option("--command", "-c", default=None, help="Command to execute (exec mode)")
@click.option(
    "--payload", "-p",
    type=click.Choice(["system", "passthru", "shell_exec", "exec", "popen", "proc_open"]),
    default="system",
    help="PHP function for command execution",
)
@click.option("--proxy", default=None, help="HTTP proxy (e.g. http://127.0.0.1:8080)")
@click.option("--timeout", "-t", default=10, help="Request timeout in seconds")
@click.option("--upload-content", default=None, help="Content to upload (upload mode)")
@click.option("--remote-path", default=None, help="Remote path for upload")
def exploit(
    target: str,
    mode: str,
    command: str | None,
    payload: str,
    proxy: str | None,
    timeout: int,
    upload_content: str | None,
    remote_path: str | None,
) -> None:
    """Execute exploit against a target."""
    from php2shell.core.exploit import ExploitEngine
    from php2shell.core.payloads import PayloadType
    from php2shell.core.transport import HTTPTransport

    target = validate_url(target)
    transport = HTTPTransport(timeout=timeout, proxy=proxy)
    payload_type = PayloadType(payload)
    engine = ExploitEngine(target, transport=transport, payload_type=payload_type)

    try:
        if mode == "check":
            status = engine.check()
            if status.vulnerable:
                console.print(f"[bold red][!] VULNERABLE:[/] {status.detail}")
                if status.php_version:
                    console.print(f"    PHP Version: {status.php_version}")
            else:
                console.print(f"[green][+] Not vulnerable:[/] {status.detail}")

        elif mode == "exec":
            if not command:
                console.print("[red]Error:[/] --command/-c is required for exec mode")
                sys.exit(1)
            output = engine.execute(command)
            console.print(output)

        elif mode == "shell":
            engine.interactive_shell()

        elif mode == "upload":
            if not upload_content or not remote_path:
                console.print(
                    "[red]Error:[/] --upload-content and --remote-path are required for upload mode"
                )
                sys.exit(1)
            if engine.upload(upload_content, remote_path):
                console.print(f"[green][+] File uploaded to {remote_path}[/]")
            else:
                console.print("[red][-] Upload failed[/]")

        elif mode == "info":
            info = engine.gather_info()
            if info:
                console.print(Panel(
                    f"OS: {info.os}\nPHP: {info.php_version}\nSAPI: {info.sapi}\n"
                    f"User: {info.user}\nCWD: {info.cwd}\n"
                    f"Disabled: {info.disabled_functions}\nDocRoot: {info.doc_root}",
                    title="[bold]System Information[/]",
                    border_style="cyan",
                ))
            else:
                console.print("[red][-] Could not gather system info[/]")
    finally:
        transport.close()


@main.command()
@click.argument("target")
@click.option(
    "--mode", "-m",
    type=click.Choice(["check", "crash", "leak"]),
    default="check",
    help="Exploitation mode",
)
@click.option("--proxy", default=None, help="HTTP proxy (e.g. http://127.0.0.1:8080)")
@click.option("--timeout", "-t", default=10, help="Request timeout in seconds")
def pathinfo(target: str, mode: str, proxy: str | None, timeout: int) -> None:
    """CVE-2026-129538: PATH_INFO out-of-bounds read/write exploit."""
    from php2shell.core.pathinfo import PathInfoExploit
    from php2shell.core.transport import HTTPTransport

    target = validate_url(target)
    transport = HTTPTransport(timeout=timeout, proxy=proxy)
    engine = PathInfoExploit(target, transport=transport)

    try:
        if mode == "check":
            status = engine.check()
        elif mode == "crash":
            status = engine.crash()
        elif mode == "leak":
            status = engine.leak()
        else:
            console.print(f"[red]Error:[/] Unknown mode: {mode}")
            sys.exit(1)
            return

        if status.vulnerable:
            console.print(f"[bold red][!] VULNERABLE:[/] {status.detail}")
            if status.php_version:
                console.print(f"    PHP Version: {status.php_version}")
            if status.crash_detected:
                console.print("    [yellow]DoS: php-cgi crash confirmed[/]")
            if status.memory_leak:
                console.print("    [yellow]Memory leak indicators:[/]")
                for indicator in status.memory_leak:
                    console.print(f"      - {indicator}")
        else:
            console.print(f"[green][+] Not vulnerable:[/] {status.detail}")
    finally:
        transport.close()


@main.command()
@click.argument("targets", nargs=-1)
@click.option("--file", "-f", type=click.Path(exists=True), help="File with targets (one per line)")
@click.option("--threads", "-t", default=10, help="Number of concurrent threads")
@click.option(
    "--format", "output_format",
    type=click.Choice(["text", "json", "html"]),
    default="text",
    help="Output format",
)
@click.option("--output", "-o", type=click.Path(), help="Save report to file")
@click.option("--confirm", is_flag=True, help="Enable active exploit confirmation (stage 4)")
@click.option(
    "--cve",
    type=click.Choice(["2024-4577", "2026-129538", "all"]),
    default="2024-4577",
    help="CVE to scan for",
)
def scan(
    targets: tuple[str, ...],
    file: str | None,
    threads: int,
    output_format: str,
    output: str | None,
    confirm: bool,
    cve: str,
) -> None:
    """Scan targets for PHP-CGI vulnerabilities."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from php2shell.scanner.detector import PathInfoDetector, VulnerabilityDetector
    from php2shell.scanner.reporter import ScanReporter

    target_list: list[str] = [validate_url(t) for t in targets]
    if file:
        with open(file) as f:
            target_list.extend(validate_url(line.strip()) for line in f if line.strip())

    if not target_list:
        console.print("[red]Error:[/] No targets specified. Provide targets as arguments or via -f")
        sys.exit(1)

    scan_cves = ["2024-4577", "2026-129538"] if cve == "all" else [cve]
    results = []

    for scan_cve in scan_cves:
        console.print(f"[cyan]Scanning {len(target_list)} target(s) for CVE-{scan_cve}...[/]\n")

        if scan_cve == "2024-4577":
            detector = VulnerabilityDetector()
        else:
            detector = PathInfoDetector()

        with ThreadPoolExecutor(max_workers=min(threads, len(target_list))) as pool:
            futures = {pool.submit(detector.scan, t, confirm): t for t in target_list}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:
                    console.print(f"[red]Error scanning {futures[future]}:[/] {exc}")

    reporter = ScanReporter()
    if output_format == "text":
        reporter.report_text(results)
    elif output_format == "json":
        json_output = reporter.report_json(results)
        if output:
            Path(output).write_text(json_output, encoding="utf-8")
            console.print(f"[green]Report saved to {output}[/]")
        else:
            console.print(json_output)
    elif output_format == "html":
        html_output = reporter.report_html(results)
        dest = output or "scan_report.html"
        Path(dest).write_text(html_output, encoding="utf-8")
        console.print(f"[green]HTML report saved to {dest}[/]")

    vuln_count = sum(1 for r in results if r.vulnerable)
    console.print(
        f"\n[bold]Summary:[/] {vuln_count}/{len(results)} targets vulnerable"
    )


@main.command()
@click.option(
    "--type", "rule_type",
    type=click.Choice(["modsecurity", "snort", "suricata", "yara", "sigma", "all"]),
    default="all",
    help="Type of defense rules to generate",
)
@click.option("--output-dir", "-o", type=click.Path(), default=".", help="Output directory")
@click.option(
    "--cve",
    type=click.Choice(["2024-4577", "2026-129538", "all"]),
    default="all",
    help="CVE to generate rules for",
)
def defend(rule_type: str, output_dir: str, cve: str) -> None:
    """Generate defense rules and signatures."""
    from php2shell.defense.ids_signatures import (
        generate_snort_rules,
        generate_snort_rules_pathinfo,
        generate_suricata_rules,
        generate_suricata_rules_pathinfo,
    )
    from php2shell.defense.waf_rules import (
        generate_modsecurity_rules,
        generate_modsecurity_rules_pathinfo,
    )

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    gen_4577 = cve in ("2024-4577", "all")
    gen_129538 = cve in ("2026-129538", "all")

    generated: list[str] = []

    if rule_type in ("modsecurity", "all"):
        if gen_4577:
            path = out / "cve-2024-4577.conf"
            path.write_text(generate_modsecurity_rules(), encoding="utf-8")
            generated.append(str(path))
        if gen_129538:
            path = out / "cve-2026-129538.conf"
            path.write_text(generate_modsecurity_rules_pathinfo(), encoding="utf-8")
            generated.append(str(path))

    if rule_type in ("snort", "all"):
        if gen_4577:
            path = out / "cve-2024-4577-snort.rules"
            path.write_text(generate_snort_rules(), encoding="utf-8")
            generated.append(str(path))
        if gen_129538:
            path = out / "cve-2026-129538-snort.rules"
            path.write_text(generate_snort_rules_pathinfo(), encoding="utf-8")
            generated.append(str(path))

    if rule_type in ("suricata", "all"):
        if gen_4577:
            path = out / "cve-2024-4577-suricata.rules"
            path.write_text(generate_suricata_rules(), encoding="utf-8")
            generated.append(str(path))
        if gen_129538:
            path = out / "cve-2026-129538-suricata.rules"
            path.write_text(generate_suricata_rules_pathinfo(), encoding="utf-8")
            generated.append(str(path))

    if rule_type in ("yara", "all"):
        if gen_4577:
            resource = package_data_file(
                ("rules", "cve-2024-4577.yar"),
                ("defense", "yara", "cve-2024-4577.yar"),
            )
            try:
                contents = resource.read_text(encoding="utf-8")
            except OSError as exc:
                raise click.ClickException("Packaged YARA rule is missing") from exc
            dest = out / "cve-2024-4577.yar"
            dest.write_text(contents, encoding="utf-8")
            generated.append(str(dest))
        if gen_129538:
            resource = package_data_file(
                ("rules", "cve-2026-129538.yar"),
                ("defense", "yara", "cve-2026-129538.yar"),
            )
            try:
                contents = resource.read_text(encoding="utf-8")
            except OSError as exc:
                raise click.ClickException(
                    "Packaged YARA rule for CVE-2026-129538 is missing"
                ) from exc
            dest = out / "cve-2026-129538.yar"
            dest.write_text(contents, encoding="utf-8")
            generated.append(str(dest))

    if rule_type in ("sigma", "all"):
        if gen_4577:
            resource = package_data_file(
                ("rules", "cve-2024-4577.yml"),
                ("defense", "sigma", "cve-2024-4577.yml"),
            )
            try:
                contents = resource.read_text(encoding="utf-8")
            except OSError as exc:
                raise click.ClickException("Packaged Sigma rule is missing") from exc
            dest = out / "cve-2024-4577.yml"
            dest.write_text(contents, encoding="utf-8")
            generated.append(str(dest))
        if gen_129538:
            resource = package_data_file(
                ("rules", "cve-2026-129538.yml"),
                ("defense", "sigma", "cve-2026-129538.yml"),
            )
            try:
                contents = resource.read_text(encoding="utf-8")
            except OSError as exc:
                raise click.ClickException(
                    "Packaged Sigma rule for CVE-2026-129538 is missing"
                ) from exc
            dest = out / "cve-2026-129538.yml"
            dest.write_text(contents, encoding="utf-8")
            generated.append(str(dest))

    for g in generated:
        console.print(f"[green]  +[/] {g}")
    console.print(f"\n[bold]Generated {len(generated)} defense artifact(s)[/]")


@main.command("analyze-log")
@click.argument(
    "log_path",
    required=False,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@click.option("--demo", is_flag=True, help="Analyze the bundled sample access log")
@click.option(
    "--format", "output_format",
    type=click.Choice(["text", "jsonl"]),
    default="text",
    show_default=True,
    help="Output format",
)
@click.option(
    "--case", "case_id",
    type=click.Choice(["all", "cve-2024-4577", "cve-2026-129538", "config-file-probe"]),
    default="all",
    show_default=True,
    help="Detection case to run",
)
def analyze_log(log_path: Path | None, demo: bool, output_format: str, case_id: str) -> None:
    """Analyze an Apache Combined access log file."""
    from php2shell.defense.log_analyzer import CASE_IDS, analyze_access_log

    if bool(log_path) == demo:
        raise click.UsageError("Provide one log file or use --demo")

    selected_cases = CASE_IDS if case_id == "all" else (case_id,)
    if demo:
        resource = package_data_file(
            ("logs", "demo-access.log"), ("examples", "logs", "demo-access.log")
        )
        with as_file(resource) as demo_path:
            report = analyze_access_log(demo_path, selected_cases)
    elif log_path is not None:
        try:
            report = analyze_access_log(log_path, selected_cases)
        except OSError as exc:
            raise click.ClickException(f"Could not read access log: {exc}") from exc

    if output_format == "jsonl":
        for finding in report.findings:
            click.echo(json.dumps(finding.to_dict(), ensure_ascii=False))
    elif not report.findings:
        click.echo("No findings.")
    else:
        for finding in report.findings:
            indicators = ", ".join(finding.indicators)
            click.echo(
                f"line {finding.line_number} [{finding.case_id}] {finding.status} "
                f"{finding.method} {finding.path} {finding.classification}: {indicators}"
            )

    click.echo(f"Skipped malformed lines: {report.skipped_lines}", err=True)


@main.command("evaluate")
@click.option(
    "--format", "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    show_default=True,
    help="Output format",
)
@click.option(
    "--case", "case_id",
    type=click.Choice(["all", "cve-2024-4577", "cve-2026-129538", "config-file-probe"]),
    default="all",
    show_default=True,
    help="Detection case to evaluate",
)
def evaluate(output_format: str, case_id: str) -> None:
    """Measure detection quality against the bundled labeled dataset."""
    from php2shell.defense.evaluation import evaluate_dataset
    from php2shell.defense.log_analyzer import CASE_IDS

    selected_cases = CASE_IDS if case_id == "all" else (case_id,)
    metrics = evaluate_dataset(case_ids=selected_cases)
    if output_format == "json":
        click.echo(
            json.dumps(
                {case: result.to_dict() for case, result in metrics.items()},
                indent=2,
            )
        )
        return

    for case, result in metrics.items():
        click.echo(
            f"{case}: TP={result.true_positive} FP={result.false_positive} "
            f"FN={result.false_negative} TN={result.true_negative} "
            f"precision={result.precision:.3f} recall={result.recall:.3f}"
        )


@main.command("info")
@click.option(
    "--cve",
    type=click.Choice(["2024-4577", "2026-129538", "all"]),
    default="all",
    help="CVE to show details for",
)
def show_info(cve: str) -> None:
    """Show technical details for covered CVEs."""
    if cve in ("2024-4577", "all"):
        from php2shell.core.encoder import BestFitEncoder

        mapping = BestFitEncoder.demonstrate_mapping()
        console.print(Panel(
            mapping, title="[bold]CVE-2024-4577 Best-Fit Mapping[/]", border_style="yellow",
        ))

    if cve in ("2026-129538", "all"):
        pathinfo_info = (
            "CVE-2026-129538 — PHP-CGI PATH_INFO Out-of-Bounds Read/Write\n"
            "=" * 60 + "\n\n"
            "CVSS:        6.9 (Medium) — CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N\n"
            "CWE:         CWE-125 (OOB Read), CWE-787 (OOB Write), CWE-823\n"
            "Disclosed:   2026-11-19\n"
            "Advisory:    GHSA-5j3f-64r7-f564\n\n"
            "Affected:    PHP < 8.2.36, 8.3.x < 8.3.37, 8.4.x < 8.4.28,\n"
            "             8.5.x < 8.5.13\n"
            "Fixed in:    8.2.36, 8.3.37, 8.4.28, 8.5.13\n"
            "Module:      CGI/FastCGI SAPI (php-cgi) — not PHP-FPM or mod_php\n\n"
            "Root Cause:\n"
            "  init_request_info() computes replacement PATH_INFO by\n"
            "  subtracting the removed suffix length from the supplied value.\n"
            "  If the suffix is longer, the pointer lands before the buffer.\n\n"
            "Impact:\n"
            "  • DoS — single request crashes php-cgi (confirmed)\n"
            "  • Info disclosure — leaked memory in PATH_INFO/PATH_TRANSLATED\n"
            "  • Memory corruption — heap/stack overwrite (RCE unconfirmed)\n\n"
            "Trigger:\n"
            "  Web server passes inconsistent SCRIPT_FILENAME and PATH_INFO\n"
            "  to php-cgi (e.g. Apache RewriteRule to absolute filesystem path\n"
            "  without PassThrough flag, or exposed FastCGI listener).\n\n"
            "Mitigation:\n"
            "  • Upgrade PHP to fixed version\n"
            "  • Set cgi.fix_pathinfo=0 in php.ini\n"
            "  • Fix web server PATH_INFO mapping\n"
            "  • Restrict FastCGI listener access"
        )
        console.print(Panel(
            pathinfo_info,
            title="[bold]CVE-2026-129538 PATH_INFO OOB[/]",
            border_style="magenta",
        ))
