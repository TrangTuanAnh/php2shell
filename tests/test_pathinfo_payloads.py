from php2shell.core.pathinfo_payloads import (
    build_check_path,
    build_crash_path,
    build_leak_path,
    detect_leaked_memory,
)


class TestBuildCheckPath:
    def test_appends_marker_to_url(self):
        payload = build_check_path("http://target/index.php")
        assert payload.url == "http://target/index.php/P2S_pathinfo_check"
        assert payload.method == "GET"

    def test_strips_trailing_slash(self):
        payload = build_check_path("http://target/index.php/")
        assert payload.url == "http://target/index.php/P2S_pathinfo_check"


class TestBuildCrashPath:
    def test_returns_base_url(self):
        payload = build_crash_path("http://target/index.php")
        assert payload.url == "http://target/index.php"
        assert payload.method == "GET"

    def test_strips_trailing_slash(self):
        payload = build_crash_path("http://target/index.php/")
        assert payload.url == "http://target/index.php"


class TestBuildLeakPath:
    def test_adds_short_pathinfo(self):
        payload = build_leak_path("http://target/index.php")
        assert "/x" in payload.url
        assert payload.method == "GET"


class TestDetectLeakedMemory:
    def test_no_leak_in_normal_response(self):
        body = "<html><body>Hello World</body></html>"
        assert detect_leaked_memory(body) == []

    def test_detects_null_bytes(self):
        body = "PATH_INFO: /test\x00\x00\x00data"
        indicators = detect_leaked_memory(body)
        assert len(indicators) >= 1
        assert any("Null bytes" in i for i in indicators)

    def test_detects_non_printable_bytes(self):
        body = "data\x01\x02\x03\x04\x05more"
        indicators = detect_leaked_memory(body)
        assert any("Non-printable" in i for i in indicators)

    def test_detects_elf_magic(self):
        body = "prefix\x7fELFsuffix"
        indicators = detect_leaked_memory(body)
        assert any("ELF" in i for i in indicators)

    def test_detects_memory_in_pathinfo_variable(self):
        body = "PATH_INFO: /test\x01\x02\x03leaked"
        indicators = detect_leaked_memory(body)
        assert any("Memory leak in server variable" in i for i in indicators)
