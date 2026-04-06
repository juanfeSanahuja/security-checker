#!/bin/bash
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

MOCK_BIN=$(mktemp -d)

cat > "$MOCK_BIN/semgrep" << 'MOCK'
#!/bin/bash
echo '{
  "results": [
    {
      "check_id": "php.lang.security.audit.sqli.mysql-sqli.mysql-sqli",
      "path": "controllers/UserController.php",
      "start": {"line": 45},
      "extra": {
        "message": "SQL injection via string concatenation",
        "severity": "ERROR",
        "metadata": {
          "cwe": ["CWE-89"],
          "owasp": ["A03:2021 - Injection"]
        },
        "lines": "$query = \"SELECT * FROM users WHERE email = 42;\""
      }
    }
  ],
  "errors": []
}'
MOCK
chmod +x "$MOCK_BIN/semgrep"

cat > "$MOCK_BIN/phpcs" << 'MOCK'
#!/bin/bash
echo '{
  "totals": {"errors": 1, "warnings": 0},
  "files": {
    "controllers/UserController.php": {
      "errors": 1,
      "warnings": 0,
      "messages": [
        {
          "message": "All output should be run through an escaping function",
          "source": "Security.BadFunctions.EasyXSS.EasyXSS",
          "severity": 5,
          "type": "ERROR",
          "line": 78,
          "column": 10,
          "fixable": false
        }
      ]
    }
  }
}'
MOCK
chmod +x "$MOCK_BIN/phpcs"

PROJECT_DIR=$(mktemp -d)
touch "$PROJECT_DIR/index.php"

result=$(PATH="$MOCK_BIN:$PATH" bash scripts/scan-php.sh "$PROJECT_DIR")

assert_contains "$result" '"stack": "php"' "output has stack:php"
assert_contains "$result" '"source": "semgrep"' "semgrep finding included"
assert_contains "$result" '"source": "phpcs"' "phpcs finding included"
assert_contains "$result" '"severity": "CRITICAL"' "ERROR maps to CRITICAL"
assert_contains "$result" '"severity": "HIGH"' "phpcs error maps to HIGH"
assert_contains "$result" '"findings": [' "findings is array"

rm -rf "$MOCK_BIN" "$PROJECT_DIR"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
