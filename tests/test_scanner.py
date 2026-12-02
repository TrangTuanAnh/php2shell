from unittest.mock import MagicMock

from php2shell.core.transport import ExploitResponse


class TestFingerprint:
    def test_extract_php_version_from_header(self):
        from php2shell.scanner.fingerprint import ServerFingerprint

        transport = MagicMock()
        transport.send_get.return_value = ExploitResponse(
            status_code=200,
            headers={"X-Powered-By": "PHP/8.1.28", "Server": "Apache/2.4.57"},
            body="<html>Hello</html>",
            elapsed_ms=20.0,
            success=True,
            output="",
        )
        fp = ServerFingerprint(transport)
        result = fp.fingerprint("http://target/index.php")
        assert result.php_version == "8.1.28"
        assert "Apache" in (result.server or "")

    def test_no_php_version(self):
        from php2shell.scanner.fingerprint import ServerFingerprint

        transport = MagicMock()
        transport.send_get.return_value = ExploitResponse(
            status_code=200,
            headers={"Server": "nginx/1.25"},
            body="<html>Hello</html>",
            elapsed_ms=20.0,
            success=True,
            output="",
        )
        fp = ServerFingerprint(transport)
        result = fp.fingerprint("http://target/index.php")
        assert result.php_version is None


class TestDetector:
    def test_vulnerable_version_detected(self):
        from php2shell.scanner.detector import _is_version_vulnerable, _parse_version

        assert _is_version_vulnerable(_parse_version("8.1.28"))
        assert _is_version_vulnerable(_parse_version("8.2.19"))
        assert _is_version_vulnerable(_parse_version("8.3.7"))
        assert _is_version_vulnerable(_parse_version("7.4.33"))
        assert _is_version_vulnerable(_parse_version("5.6.40"))

    def test_patched_version_not_vulnerable(self):
        from php2shell.scanner.detector import _is_version_vulnerable, _parse_version

        assert not _is_version_vulnerable(_parse_version("8.3.8"))
        assert not _is_version_vulnerable(_parse_version("8.2.20"))
        assert not _is_version_vulnerable(_parse_version("8.1.29"))
        assert not _is_version_vulnerable(_parse_version("8.3.12"))
