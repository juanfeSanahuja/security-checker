#!/bin/bash
# Tests for pre-commit-security.sh
# Usage: bash tests/test-pre-commit-hook.sh (from security-checker/ root)

PASS=0; FAIL=0

assert_exit() {
  local expected="$1" actual="$2" label="$3"
  if [ "$actual" -eq "$expected" ]; then
    echo "PASS: $label"; ((PASS++))
  else
    echo "FAIL: $label (expected exit $expected, got $actual)"; ((FAIL++))
  fi
}

PROJECT_DIR=$(mktemp -d)
mkdir -p "$PROJECT_DIR/docs/security"

# Test 1: no report file → hook passes (nothing to block)
(cd "$PROJECT_DIR" && bash "$OLDPWD/hooks/pre-commit-security.sh" > /dev/null 2>&1)
assert_exit 0 $? "no report → hook passes"

# Test 2: report with 0 criticals → hook passes
cat > "$PROJECT_DIR/docs/security/2026-04-06-security-report.md" << 'EOF'
# Security Report — 2026-04-06
## Executive Summary
- **CRITICAL:** 0
- **HIGH:** 2
EOF
(cd "$PROJECT_DIR" && bash "$OLDPWD/hooks/pre-commit-security.sh" > /dev/null 2>&1)
assert_exit 0 $? "0 criticals → hook passes"

# Test 3: report with criticals but no fix plan → hook blocks
cat > "$PROJECT_DIR/docs/security/2026-04-06-security-report.md" << 'EOF'
# Security Report — 2026-04-06
## Executive Summary
- **CRITICAL:** 2
- **HIGH:** 1
EOF
(cd "$PROJECT_DIR" && bash "$OLDPWD/hooks/pre-commit-security.sh" > /dev/null 2>&1)
assert_exit 1 $? "criticals + no plan → hook blocks"

# Test 4: criticals present, fix plan with accepted risk for all of them → hook passes
cat > "$PROJECT_DIR/docs/security/2026-04-06-fix-plan.md" << 'EOF'
# Fix Plan — 2026-04-06

## Fixes

## Accepted Risks

### [CRITICAL] SQL Injection — file.php:45
- **Reason:** Will fix in next sprint

### [CRITICAL] RCE — upload.php:112
- **Reason:** Feature disabled in production
EOF
(cd "$PROJECT_DIR" && bash "$OLDPWD/hooks/pre-commit-security.sh" > /dev/null 2>&1)
assert_exit 0 $? "all criticals in accepted risks → hook passes"

rm -rf "$PROJECT_DIR"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
