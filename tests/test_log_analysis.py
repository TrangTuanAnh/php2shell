import json

from click.testing import CliRunner

from php2shell.cli import main
from php2shell.defense.evaluation import evaluate_dataset
from php2shell.defense.log_analyzer import (
    CASE_CONFIG_FILE_PROBE,
    CASE_CVE_2024_4577,
    CASE_CVE_2026_129538,
    LogAnalyzer,
    analyze_access_log,
)


def test_cve_detector_deduplicates_overlapping_best_fit_indicators(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.1 - - [01/Dec/2026:12:00:00 +0000] '
        '"GET /search?q=%C0%AD HTTP/1.1" 200 12\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CVE_2024_4577])

    assert report.skipped_lines == 0
    assert report.findings == ()


def test_cve_detector_reports_distinct_signals_and_query_free_path(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.2 - - [01/Dec/2026:12:00:00 +0000] '
        '"POST /index.php?%C0%ADd=1&auto_prepend_file=php://input HTTP/1.1" 200 12\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CVE_2024_4577])

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.line_number == 1
    assert finding.path == "/index.php"
    assert finding.classification == "suspicious-request"
    assert len(finding.indicators) == len(set(finding.indicators))
    assert len(finding.indicators) == 3


def test_config_file_detector_uses_exact_decoded_path_and_response_status(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.3 - - [01/Dec/2026:12:00:00 +0000] '
        '"GET /.env?download=1 HTTP/1.1" 200 42\n'
        '192.0.2.4 - - [01/Dec/2026:12:00:01 +0000] '
        '"GET /%2Egit/config HTTP/1.1" 403 12\n'
        '192.0.2.5 - - [01/Dec/2026:12:00:02 +0000] '
        '"GET /docs/.env.example HTTP/1.1" 200 12\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CONFIG_FILE_PROBE])

    assert [finding.classification for finding in report.findings] == [
        "possible-exposure",
        "file-probe",
    ]
    assert [finding.path for finding in report.findings] == ["/.env", "/%2Egit/config"]


def test_malformed_lines_are_counted_and_valid_lines_keep_line_numbers(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        "not an Apache access log\n"
        '192.0.2.6 - - [01/Dec/2026:12:00:01 +0000] '
        '"GET /.env HTTP/1.1" 404 12\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CONFIG_FILE_PROBE])

    assert report.skipped_lines == 1
    assert report.findings[0].line_number == 2


def test_legacy_log_analyzer_keeps_original_request_uri(tmp_path):
    log = tmp_path / "access.log"
    request_uri = "/index.php?%ADd=1&auto_prepend_file=php://input"
    log.write_text(
        '192.0.2.6 - - [01/Dec/2026:12:00:01 +0000] '
        f'"POST {request_uri} HTTP/1.1" 200 12\n',
        encoding="utf-8",
    )

    results = LogAnalyzer().analyze_file(log)

    assert results[0].uri == request_uri


def test_evaluation_reports_metrics_per_case():
    report = evaluate_dataset()

    assert report[CASE_CVE_2024_4577].true_positive == 2
    assert report[CASE_CVE_2024_4577].false_positive == 0
    assert report[CASE_CVE_2024_4577].false_negative == 0
    assert report[CASE_CVE_2026_129538].true_positive == 2
    assert report[CASE_CVE_2026_129538].false_positive == 0
    assert report[CASE_CVE_2026_129538].false_negative == 0
    assert report[CASE_CONFIG_FILE_PROBE].true_positive == 2
    assert report[CASE_CONFIG_FILE_PROBE].false_positive == 0
    assert report[CASE_CONFIG_FILE_PROBE].false_negative == 0


def test_analyze_log_jsonl_is_machine_readable_and_reports_skipped_lines(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        "bad line\n"
        '192.0.2.7 - - [01/Dec/2026:12:00:00 +0000] '
        '"GET /.env?token=example-secret HTTP/1.1" 200 42\n',
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        main,
        ["analyze-log", str(log), "--format", "jsonl", "--case", CASE_CONFIG_FILE_PROBE],
    )

    assert result.exit_code == 0, result.output
    finding = json.loads(result.stdout)
    assert finding["schema_version"] == 1
    assert finding["case_id"] == CASE_CONFIG_FILE_PROBE
    assert finding["classification"] == "possible-exposure"
    assert finding["path"] == "/.env"
    assert "example-secret" not in result.output
    assert "Skipped malformed lines: 1" in result.stderr


def test_analyze_log_reports_no_findings_for_clean_input(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.8 - - [01/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 12\n',
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["analyze-log", str(log)])

    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == "No findings."
    assert "Skipped malformed lines: 0" in result.stderr


def test_analyze_log_reports_file_read_failure(tmp_path, monkeypatch):
    log = tmp_path / "access.log"
    log.touch()

    def unreadable_log(log_path, case_ids):
        raise PermissionError("permission denied")

    monkeypatch.setattr("php2shell.defense.log_analyzer.analyze_access_log", unreadable_log)
    result = CliRunner().invoke(main, ["analyze-log", str(log)])

    assert result.exit_code != 0
    assert "Could not read access log: permission denied" in result.stderr


def test_cve_2026_129538_detects_crash_on_pathinfo(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.10 - - [01/Dec/2026:12:00:00 +0000] '
        '"GET /index.php/some/path HTTP/1.1" 500 0\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CVE_2026_129538])

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.case_id == CASE_CVE_2026_129538
    assert finding.classification == "crash-attempt"
    assert any("Server error" in i for i in finding.indicators)


def test_cve_2026_129538_ignores_normal_pathinfo(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.11 - - [01/Dec/2026:12:00:00 +0000] '
        '"GET /index.php/normal/path HTTP/1.1" 200 100\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CVE_2026_129538])

    assert len(report.findings) == 0


def test_cve_2026_129538_detects_long_pathinfo(tmp_path):
    log = tmp_path / "access.log"
    long_path = "/index.php/" + "A" * 300
    log.write_text(
        f'192.0.2.12 - - [01/Dec/2026:12:00:00 +0000] '
        f'"GET {long_path} HTTP/1.1" 200 100\n',
        encoding="utf-8",
    )

    report = analyze_access_log(log, [CASE_CVE_2026_129538])

    assert len(report.findings) == 1
    assert any("long PATH_INFO" in i for i in report.findings[0].indicators)


def test_defend_all_exports_packaged_rule_artifacts(tmp_path):
    result = CliRunner().invoke(main, ["defend", "--type", "all", "-o", str(tmp_path)])

    assert result.exit_code == 0, result.output
    expected = {
        "cve-2024-4577.conf",
        "cve-2024-4577-snort.rules",
        "cve-2024-4577-suricata.rules",
        "cve-2024-4577.yar",
        "cve-2024-4577.yml",
        "cve-2026-129538.conf",
        "cve-2026-129538-snort.rules",
        "cve-2026-129538-suricata.rules",
        "cve-2026-129538.yar",
        "cve-2026-129538.yml",
    }
    assert expected == {path.name for path in tmp_path.iterdir()}


def test_defend_fails_when_requested_packaged_rule_is_missing(tmp_path, monkeypatch):
    missing_resource = tmp_path / "missing.yar"
    monkeypatch.setattr(
        "php2shell.cli.package_data_file",
        lambda package_parts, source_parts: missing_resource,
    )

    result = CliRunner().invoke(
        main,
        ["defend", "--type", "yara", "-o", str(tmp_path / "rules")],
    )

    assert result.exit_code != 0
    assert "Packaged YARA rule is missing" in result.output


def test_evaluation_metrics_match_when_cases_run_individually():
    runner = CliRunner()
    result = runner.invoke(main, ["evaluate", "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert set(report) >= {CASE_CVE_2024_4577, CASE_CONFIG_FILE_PROBE}

    for case_id, metrics in report.items():
        result = runner.invoke(main, ["evaluate", "--case", case_id, "--format", "json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout) == {case_id: metrics}
