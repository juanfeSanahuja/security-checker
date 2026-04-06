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
MOCK_HOME=$(mktemp -d)

cat > "$MOCK_BIN/semgrep" << 'MOCK'
#!/bin/bash
echo '{
  "results": [
    {
      "check_id": "java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli",
      "path": "src/UserDao.java",
      "start": {"line": 30},
      "extra": {
        "message": "SQL injection via Statement.execute",
        "severity": "ERROR",
        "metadata": {
          "cwe": ["CWE-89"],
          "owasp": ["A03:2021 - Injection"]
        },
        "lines": "stmt.execute(\"SELECT * FROM users WHERE id=\" + userId)"
      }
    }
  ],
  "errors": []
}'
MOCK
chmod +x "$MOCK_BIN/semgrep"

mkdir -p "$MOCK_HOME/.owasp-dependency-check/bin"
cat > "$MOCK_HOME/.owasp-dependency-check/bin/dependency-check.sh" << 'MOCK'
#!/bin/bash
out_dir=""
while [[ $# -gt 0 ]]; do
  [[ "$1" == "--out" ]] && { out_dir="$2"; shift 2; } || shift
done
mkdir -p "$out_dir"
cat > "$out_dir/dependency-check-report.json" << 'JSON'
{
  "dependencies": [
    {
      "fileName": "log4j-1.2.17.jar",
      "vulnerabilities": [
        {
          "name": "CVE-2019-17571",
          "severity": "CRITICAL",
          "description": "Log4j deserialization of untrusted data",
          "cwes": ["CWE-502"]
        }
      ]
    }
  ]
}
JSON
MOCK
chmod +x "$MOCK_HOME/.owasp-dependency-check/bin/dependency-check.sh"

PROJECT_DIR=$(mktemp -d)
touch "$PROJECT_DIR/pom.xml"

result=$(PATH="$MOCK_BIN:$PATH" HOME="$MOCK_HOME" bash scripts/scan-java.sh "$PROJECT_DIR")

assert_contains "$result" '"stack": "java"' "output has stack:java"
assert_contains "$result" '"source": "semgrep"' "semgrep finding included"
assert_contains "$result" '"severity": "CRITICAL"' "ERROR maps to CRITICAL"
assert_contains "$result" '"source": "owasp-dc"' "OWASP DC finding included"
assert_contains "$result" '"CVE-' "CVE ID in finding"
assert_contains "$result" '"findings": [' "findings is array"

rm -rf "$MOCK_BIN" "$MOCK_HOME" "$PROJECT_DIR"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
