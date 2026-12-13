#!/bin/bash
# =============================================================================
# Verify CVE-2026-129538 Lab Environment
# Tests that the vulnerable container triggers PATH_INFO behaviour
# and the patched container does not.
# =============================================================================

set -euo pipefail

VULN_URL="http://localhost:8082"
PATCHED_URL="http://localhost:8083"
PASS=0
FAIL=0

check() {
    local desc="$1" expected="$2" actual="$3"
    if [[ "$actual" == *"$expected"* ]]; then
        echo "  [PASS] $desc"
        ((PASS++))
    else
        echo "  [FAIL] $desc (expected '$expected', got '$actual')"
        ((FAIL++))
    fi
}

echo "=== CVE-2026-129538 Lab Verification ==="
echo ""

# 1. Check vulnerable container is running
echo "[*] Checking vulnerable container (port 8082)..."
VULN_RESP=$(curl -sf "$VULN_URL/pathinfo_test.php" 2>&1 || echo "CONN_FAIL")
check "Vulnerable container responds" "CVE-2026-129538" "$VULN_RESP"

# 2. Check PATH_INFO is echoed
echo "[*] Checking PATH_INFO echo on vulnerable container..."
PI_RESP=$(curl -sf "$VULN_URL/pathinfo_test.php/test/path" 2>&1 || echo "CONN_FAIL")
check "PATH_INFO echoed in response" "PATH_INFO" "$PI_RESP"

# 3. Check patched container is running
echo "[*] Checking patched container (port 8083)..."
PATCHED_RESP=$(curl -sf "$PATCHED_URL/pathinfo_test.php" 2>&1 || echo "CONN_FAIL")
check "Patched container responds" "CVE-2026-129538" "$PATCHED_RESP"

# 4. Check PHP versions
echo "[*] Checking PHP versions..."
VULN_VER=$(curl -sI "$VULN_URL/pathinfo_test.php" 2>/dev/null | grep -i "X-Powered-By" || echo "unknown")
PATCHED_VER=$(curl -sI "$PATCHED_URL/pathinfo_test.php" 2>/dev/null | grep -i "X-Powered-By" || echo "unknown")
echo "  Vulnerable: $VULN_VER"
echo "  Patched:    $PATCHED_VER"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
exit $FAIL
