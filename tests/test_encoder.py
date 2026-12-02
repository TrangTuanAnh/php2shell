from php2shell.core.encoder import (
    BESTFIT_HYPHEN_MAPPINGS,
    BestFitEncoder,
    CodePage,
)


class TestBestFitEncoder:
    def test_default_bypass_char(self, encoder):
        assert encoder.bypass_char == 0xAD

    def test_encode_flag_strips_hyphen(self, encoder):
        result = encoder.encode_flag("-d")
        assert result == "%ADd"

    def test_encode_flag_no_hyphen(self, encoder):
        result = encoder.encode_flag("s")
        assert result == "%ADs"

    def test_encode_query_string(self, encoder):
        flags = ["-d allow_url_include=1", "-d auto_prepend_file=php://input"]
        result = encoder.encode_query_string(flags)
        assert "%AD" in result
        assert "allow_url_include=1" in result
        assert "auto_prepend_file=php://input" in result

    def test_build_exploit_query(self, encoder):
        query = encoder.build_exploit_query()
        assert "%AD" in query
        assert "allow_url_include" in query
        assert "auto_prepend_file" in query
        assert "php://input" in query

    def test_custom_bypass_char(self):
        encoder = BestFitEncoder(bypass_char=0xFF0D)
        result = encoder.encode_flag("-d")
        assert "%FF0Dd" in result

    def test_get_bypass_chars_all(self):
        mappings = BestFitEncoder.get_bypass_chars()
        assert len(mappings) == len(BESTFIT_HYPHEN_MAPPINGS)

    def test_get_bypass_chars_filtered(self):
        mappings = BestFitEncoder.get_bypass_chars(CodePage.SHIFT_JIS)
        assert all(CodePage.SHIFT_JIS in m.code_pages for m in mappings)
        assert len(mappings) > 0

    def test_demonstrate_mapping(self):
        output = BestFitEncoder.demonstrate_mapping()
        assert "SOFT HYPHEN" in output
        assert "0xAD" in output
        assert "CVE-2024-4577" in output

    def test_all_mappings_target_hyphen(self):
        for m in BESTFIT_HYPHEN_MAPPINGS:
            assert m.target == 0x2D
