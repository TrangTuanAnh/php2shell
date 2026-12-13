from unittest.mock import MagicMock

from php2shell.core.pathinfo import PathInfoExploit
from php2shell.core.transport import ExploitResponse


class TestPathInfoExploit:
    def _make_engine(self, get_response: ExploitResponse) -> PathInfoExploit:
        transport = MagicMock()
        transport.send_get.return_value = get_response
        return PathInfoExploit("http://target/index.php", transport=transport)

    def test_check_crash_detected(self):
        resp = ExploitResponse(
            status_code=500,
            headers={"X-Powered-By": "PHP/8.5.12"},
            body="Internal Server Error",
            elapsed_ms=50.0,
            success=False,
            output="Internal Server Error",
        )
        engine = self._make_engine(resp)
        status = engine.check()
        assert status.vulnerable is True
        assert status.crash_detected is True
        assert status.php_version == "8.5.12"

    def test_check_not_vulnerable(self):
        resp = ExploitResponse(
            status_code=200,
            headers={"X-Powered-By": "PHP/8.5.13"},
            body="<html>Normal page P2S_pathinfo_check</html>",
            elapsed_ms=30.0,
            success=True,
            output="<html>Normal page P2S_pathinfo_check</html>",
        )
        engine = self._make_engine(resp)
        status = engine.check()
        assert status.vulnerable is False
        assert status.php_version == "8.5.13"

    def test_check_connection_error(self):
        resp = ExploitResponse(
            status_code=0,
            headers={},
            body="",
            elapsed_ms=0,
            success=False,
            output="Connection error: timeout",
        )
        engine = self._make_engine(resp)
        status = engine.check()
        assert status.vulnerable is False
        assert "Connection failed" in status.detail

    def test_check_memory_leak(self):
        resp = ExploitResponse(
            status_code=200,
            headers={},
            body="data\x00\x00\x00\x01\x02\x03\x04\x05leaked",
            elapsed_ms=30.0,
            success=True,
            output="data\x00\x00\x00\x01\x02\x03\x04\x05leaked",
        )
        engine = self._make_engine(resp)
        status = engine.check()
        assert status.vulnerable is True
        assert status.memory_leak is not None
        assert len(status.memory_leak) >= 1

    def test_crash_mode_server_error(self):
        resp = ExploitResponse(
            status_code=502,
            headers={"X-Powered-By": "PHP/8.5.12"},
            body="Bad Gateway",
            elapsed_ms=50.0,
            success=False,
            output="Bad Gateway",
        )
        engine = self._make_engine(resp)
        status = engine.crash()
        assert status.vulnerable is True
        assert status.crash_detected is True

    def test_crash_mode_connection_lost(self):
        resp = ExploitResponse(
            status_code=0,
            headers={},
            body="",
            elapsed_ms=0,
            success=False,
            output="Connection error: timeout",
        )
        engine = self._make_engine(resp)
        status = engine.crash()
        assert status.vulnerable is True
        assert status.crash_detected is True

    def test_crash_mode_no_crash(self):
        resp = ExploitResponse(
            status_code=200,
            headers={},
            body="OK",
            elapsed_ms=30.0,
            success=True,
            output="OK",
        )
        engine = self._make_engine(resp)
        status = engine.crash()
        assert status.vulnerable is False

    def test_leak_mode_detects_memory(self):
        resp = ExploitResponse(
            status_code=200,
            headers={},
            body="PATH_INFO: /x\x00\x01\x02\x03leaked",
            elapsed_ms=30.0,
            success=True,
            output="PATH_INFO: /x\x00\x01\x02\x03leaked",
        )
        engine = self._make_engine(resp)
        status = engine.leak()
        assert status.vulnerable is True
        assert status.memory_leak is not None

    def test_leak_mode_no_leak(self):
        resp = ExploitResponse(
            status_code=200,
            headers={},
            body="<html>Normal response</html>",
            elapsed_ms=30.0,
            success=True,
            output="<html>Normal response</html>",
        )
        engine = self._make_engine(resp)
        status = engine.leak()
        assert status.vulnerable is False
