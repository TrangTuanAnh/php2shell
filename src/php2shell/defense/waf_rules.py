"""WAF rule generators for CVE-2024-4577 mitigation."""


def generate_modsecurity_rules() -> str:
    return WAFRuleGenerator.generate_modsecurity()


def generate_nginx_rules() -> str:
    return WAFRuleGenerator.generate_nginx()


class WAFRuleGenerator:
    @staticmethod
    def generate_modsecurity() -> str:
        return """\
# ModSecurity Rules for CVE-2024-4577
# PHP CGI Argument Injection via Windows Best-Fit Character Mapping

# Detect Best-Fit bypass characters (%AD, %C0%AD) in query string
SecRule QUERY_STRING "@rx %(?:[Aa][Dd]|[Cc]0%[Aa][Dd])" \\
    "id:2024001,\\
    phase:1,\\
    deny,\\
    status:403,\\
    msg:'CVE-2024-4577: Best-Fit character bypass detected',\\
    tag:'CVE-2024-4577',\\
    severity:'CRITICAL'"

# Detect PHP CLI flags injected via Best-Fit or literal hyphen
SecRule QUERY_STRING "@rx (?:%[Aa][Dd]|%2[Dd])[dsnrfvwehicba][\\s+%=]" \\
    "id:2024002,\\
    phase:1,\\
    deny,\\
    status:403,\\
    msg:'CVE-2024-4577: PHP CGI argument injection attempt',\\
    tag:'CVE-2024-4577',\\
    severity:'CRITICAL'"

# Detect auto_prepend_file / auto_append_file in query string
SecRule QUERY_STRING "@rx auto_(?:prepend|append)_file" \\
    "id:2024003,\\
    phase:1,\\
    deny,\\
    status:403,\\
    msg:'CVE-2024-4577: PHP auto_prepend/append_file injection',\\
    tag:'CVE-2024-4577',\\
    severity:'CRITICAL'"

# Detect php:// stream wrappers in query string
SecRule QUERY_STRING "@rx php://(?:input|filter)" \\
    "id:2024004,\\
    phase:1,\\
    deny,\\
    status:403,\\
    msg:'CVE-2024-4577: PHP stream wrapper in query string',\\
    tag:'CVE-2024-4577',\\
    severity:'CRITICAL'"
"""

    @staticmethod
    def generate_nginx() -> str:
        return """\
# Nginx mitigation for CVE-2024-4577
# Add this inside your server { } block

# Block requests with Best-Fit bypass characters in query string
if ($query_string ~* "%[Aa][Dd]") {
    return 403;
}

# Block overlong UTF-8 encoding variant
if ($query_string ~* "%[Cc]0%[Aa][Dd]") {
    return 403;
}

# Block auto_prepend_file / auto_append_file injection
if ($query_string ~* "auto_(prepend|append)_file") {
    return 403;
}

# Block php:// stream wrappers in query string
if ($query_string ~* "php://(input|filter)") {
    return 403;
}
"""
