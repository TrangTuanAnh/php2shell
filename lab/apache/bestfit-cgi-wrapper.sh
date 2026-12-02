#!/bin/bash
# =============================================================================
# Windows Best-Fit Character Mapping Simulator for CVE-2024-4577
# =============================================================================
# Sits between Apache and php-cgi to simulate the character conversion that
# Windows performs via WideCharToMultiByte() when passing the query string
# to php-cgi.exe.
#
# Mappings simulated:
#   %AD  (SOFT HYPHEN U+00AD)         → %2D (HYPHEN-MINUS)
#   %C0%AD (overlong UTF-8 of U+002D) → %2D (HYPHEN-MINUS)
# =============================================================================

if [ -n "$QUERY_STRING" ]; then
    # Replace %AD (case-insensitive) with %2D
    QUERY_STRING=$(echo "$QUERY_STRING" | sed \
        -e 's/%[Cc]0%[Aa][Dd]/%2D/g' \
        -e 's/%[Aa][Dd]/%2D/g')
    export QUERY_STRING
fi

exec /usr/local/bin/php-cgi "$@"
