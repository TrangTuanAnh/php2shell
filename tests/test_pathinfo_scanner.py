from php2shell.scanner.detector import (
    _is_version_pathinfo_vulnerable,
    _parse_version,
)


class TestPathInfoVersionRanges:
    def test_vulnerable_versions(self):
        assert _is_version_pathinfo_vulnerable(_parse_version("8.5.12"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.5.0"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.4.27"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.4.0"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.3.36"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.3.0"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.2.35"))
        assert _is_version_pathinfo_vulnerable(_parse_version("8.1.0"))
        assert _is_version_pathinfo_vulnerable(_parse_version("7.4.33"))
        assert _is_version_pathinfo_vulnerable(_parse_version("5.6.40"))
        assert _is_version_pathinfo_vulnerable(_parse_version("4.3.0"))

    def test_patched_versions(self):
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.5.13"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.5.14"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.4.28"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.4.30"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.3.37"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.3.40"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.2.36"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("8.2.40"))

    def test_too_old_not_affected(self):
        assert not _is_version_pathinfo_vulnerable(_parse_version("4.2.0"))
        assert not _is_version_pathinfo_vulnerable(_parse_version("3.0.0"))
