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
      "check_id": "javascript.lang.security.audit.sqli.knex-sqli.knex-sqli",
      "path": "src/db.js",
      "start": {"line": 42},
      "extra": {
        "message": "SQL injection via string concatenation",
        "severity": "ERROR",
        "metadata": {
          "cwe": ["CWE-89"],
          "owasp": ["A03:2021 - Injection"]
        },
        "lines": "db.raw(\"SELECT * FROM users WHERE id = \" + userId)"
      }
    }
  ],
  "errors": []
}'
MOCK
chmod +x "$MOCK_BIN/semgrep"

cat > "$MOCK_BIN/npm" << 'MOCK'
#!/bin/bash
if [[ "$*" == *"audit"* ]]; then
  echo '{
    "auditReportVersion": 2,
    "vulnerabilities": {
      "lodash": {
        "name": "lodash",
        "severity": "high",
        "via": [{"title": "Prototype Pollution", "cwe": ["CWE-1321"], "url": "https://npmjs.com/advisories/1523"}],
        "fixAvailable": true,
        "range": "<4.17.21"
      }
    },
    "metadata": {"vulnerabilities": {"critical": 0, "high": 1, "moderate": 0, "low": 0, "info": 0, "total": 1}}
  }'
fi
MOCK
chmod +x "$MOCK_BIN/npm"

PROJECT_DIR=$(mktemp -d)
echo '{"name":"test","dependencies":{"lodash":"4.17.15"}}' > "$PROJECT_DIR/package.json"

result=$(PATH="$MOCK_BIN:$PATH" bash scripts/scan-js.sh "$PROJECT_DIR")

assert_contains "$result" '"stack": "js"' "output has stack:js"
assert_contains "$result" '"source": "semgrep"' "semgrep finding included"
assert_contains "$result" '"severity": "CRITICAL"' "ERROR maps to CRITICAL"
assert_contains "$result" '"source": "npm-audit"' "npm-audit finding included"
assert_contains "$result" '"severity": "HIGH"' "npm high maps to HIGH"
assert_contains "$result" '"cwe"' "CWE field present"
assert_contains "$result" '"owasp"' "OWASP field present"
assert_contains "$result" '"findings": [' "findings is an array"

rm -rf "$MOCK_BIN" "$PROJECT_DIR"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
