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

cat > "$MOCK_BIN/nikto" << 'MOCK'
#!/bin/bash
echo '[{"id":"999970","OSVDB":"0","method":"GET","description":"The anti-clickjacking X-Frame-Options header is not present.","url":"/"}]'
MOCK
chmod +x "$MOCK_BIN/nikto"

result=$(PATH="$MOCK_BIN:$PATH" bash scripts/scan-web.sh "http://localhost")

assert_contains "$result" '"stack": "web"' "output has stack:web"
assert_contains "$result" '"source": "nikto"' "nikto finding included"
assert_contains "$result" '"severity": "HIGH"' "nikto findings default to HIGH"
assert_contains "$result" '"findings": [' "findings is array"

rm -rf "$MOCK_BIN"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
