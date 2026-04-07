#!/bin/bash
# Tests for scan-web.sh using mock tool binaries (nikto + OWASP ZAP via Docker).
# Usage: bash tests/test-scan-web.sh (from security-checker/ root)

PASS=0; FAIL=0

assert_contains() {
  if echo "$1" | grep -qF "$2"; then
    echo "PASS: $3"; ((PASS++))
  else
    echo "FAIL: $3"
    echo "  Expected to contain: $2"
    echo "  Got: $1"
    ((FAIL++))
  fi
}

assert_not_contains() {
  if ! echo "$1" | grep -qF "$2"; then
    echo "PASS: $3"; ((PASS++))
  else
    echo "FAIL: $3 — should not contain '$2'"
    ((FAIL++))
  fi
}

MOCK_BIN=$(mktemp -d)

# Mock nikto
cat > "$MOCK_BIN/nikto" << 'MOCK'
#!/bin/bash
echo '[{"id":"999970","OSVDB":"0","method":"GET","description":"The anti-clickjacking X-Frame-Options header is not present.","url":"/"}]'
MOCK
chmod +x "$MOCK_BIN/nikto"

# Mock docker — simulates ZAP baseline scan output
cat > "$MOCK_BIN/docker" << 'MOCK'
#!/bin/bash
# Find --volume flag to locate output directory
OUTPUT_DIR=""
for arg in "$@"; do
  [[ "$arg" == /tmp/zap-*:/zap/wrk* ]] && OUTPUT_DIR="${arg%%:*}"
done
if [ -n "$OUTPUT_DIR" ]; then
  mkdir -p "$OUTPUT_DIR"
  cat > "$OUTPUT_DIR/zap-report.json" << 'JSON'
{
  "site": [
    {
      "alerts": [
        {
          "pluginid": "10038",
          "alert": "Content Security Policy (CSP) Header Not Set",
          "name": "Content Security Policy (CSP) Header Not Set",
          "riskcode": "2",
          "riskdesc": "Medium (High)",
          "desc": "Content Security Policy header is not set.",
          "solution": "Ensure Content Security Policy is set.",
          "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
          "cweid": "693",
          "wascid": "15",
          "instances": [
            {"uri": "http://localhost/", "method": "GET", "evidence": ""},
            {"uri": "http://localhost/login", "method": "GET", "evidence": ""}
          ]
        },
        {
          "pluginid": "40012",
          "alert": "Cross Site Scripting (Reflected)",
          "name": "Cross Site Scripting (Reflected)",
          "riskcode": "3",
          "riskdesc": "High (Medium)",
          "desc": "Cross-site Scripting (XSS) attack found in search parameter.",
          "solution": "Validate and escape all user input before rendering.",
          "reference": "https://owasp.org/www-community/attacks/xss/",
          "cweid": "79",
          "wascid": "8",
          "instances": [
            {"uri": "http://localhost/search?q=test", "method": "GET", "evidence": "<script>"}
          ]
        }
      ]
    }
  ]
}
JSON
fi
MOCK
chmod +x "$MOCK_BIN/docker"

# Test 1: output has correct stack
result=$(PATH="$MOCK_BIN:$PATH" bash scripts/scan-web.sh "http://localhost")
assert_contains "$result" '"stack": "web"' "output has stack:web"

# Test 2: findings is an array
assert_contains "$result" '"findings": [' "findings is array"

# Test 3: nikto finding present
assert_contains "$result" '"source": "nikto"' "nikto finding included"

# Test 4: ZAP finding present
assert_contains "$result" '"source": "zap"' "zap finding included"

# Test 5: ZAP riskcode 3 (High) → CRITICAL
assert_contains "$result" '"severity": "CRITICAL"' "ZAP High maps to CRITICAL"

# Test 6: ZAP riskcode 2 (Medium) → HIGH
assert_contains "$result" '"severity": "HIGH"' "ZAP Medium maps to HIGH"

# Test 7: ZAP finding contains CWE
assert_contains "$result" '"cwe": "CWE-79"' "ZAP finding has CWE"

# Test 8: ZAP crawled URLs appear in findings (multiple instances)
assert_contains "$result" 'localhost/login' "ZAP found crawled page /login"
assert_contains "$result" 'localhost/search' "ZAP found crawled page /search"

# Test 9: no URL → error JSON
result_nourl=$(bash scripts/scan-web.sh 2>/dev/null || true)
assert_contains "$result_nourl" '"error"' "no URL returns error"

# Test 10: nikto not present but docker is → still works with ZAP only
DOCKER_ONLY_BIN=$(mktemp -d)
cp "$MOCK_BIN/docker" "$DOCKER_ONLY_BIN/docker"
result_nonikto=$(PATH="$DOCKER_ONLY_BIN:$PATH" bash scripts/scan-web.sh "http://localhost")
assert_contains "$result_nonikto" '"source": "zap"' "ZAP works without nikto"
assert_not_contains "$result_nonikto" '"source": "nikto"' "nikto skipped when not present"

rm -rf "$MOCK_BIN" "$DOCKER_ONLY_BIN"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
