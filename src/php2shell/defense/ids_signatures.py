"""IDS signature generators for CVE-2024-4577 detection."""


def generate_snort_rules() -> str:
    return IDSSignatureGenerator.generate_snort()


def generate_suricata_rules() -> str:
    return IDSSignatureGenerator.generate_suricata()


class IDSSignatureGenerator:
    @staticmethod
    def generate_snort() -> str:
        return """\
# Snort 3 Rules for CVE-2024-4577

alert http any any -> any any (\\
    msg:"CVE-2024-4577 PHP CGI Best-Fit Bypass with auto_prepend_file";\\
    flow:to_server,established;\\
    http_uri; content:"%AD", nocase;\\
    http_uri; content:"auto_prepend_file", nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:2024001; rev:1;\\
)

alert http any any -> any any (\\
    msg:"CVE-2024-4577 PHP stream wrapper php://input in URI";\\
    flow:to_server,established;\\
    http_uri; content:"php://input", nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:2024002; rev:1;\\
)

alert http any any -> any any (\\
    msg:"CVE-2024-4577 PHP code execution via CGI argument injection";\\
    flow:to_server,established;\\
    http_method; content:"POST";\\
    http_uri; content:"%AD", nocase;\\
    http_client_body; content:"<?php", nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:2024003; rev:1;\\
)
"""

    @staticmethod
    def generate_suricata() -> str:
        return """\
# Suricata Rules for CVE-2024-4577

alert http any any -> any any (\\
    msg:"CVE-2024-4577 PHP CGI Best-Fit Bypass with auto_prepend_file";\\
    flow:established,to_server;\\
    http.uri; content:"%AD"; nocase;\\
    http.uri; content:"auto_prepend_file"; nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:3024001; rev:1;\\
)

alert http any any -> any any (\\
    msg:"CVE-2024-4577 PHP stream wrapper php://input in URI";\\
    flow:established,to_server;\\
    http.uri; content:"php://input"; nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:3024002; rev:1;\\
)

alert http any any -> any any (\\
    msg:"CVE-2024-4577 PHP code execution via CGI argument injection";\\
    flow:established,to_server;\\
    http.method; content:"POST";\\
    http.uri; content:"%AD"; nocase;\\
    http.request_body; content:"<?php"; nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:3024003; rev:1;\\
)

alert http any any -> any any (\\
    msg:"CVE-2024-4577 Overlong UTF-8 Best-Fit Bypass";\\
    flow:established,to_server;\\
    http.uri; content:"%C0%AD"; nocase;\\
    reference:cve,2024-4577;\\
    classtype:web-application-attack;\\
    sid:3024004; rev:1;\\
)
"""
