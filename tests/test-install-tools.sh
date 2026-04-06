#!/bin/bash
# Tests for install-tools.sh — tests detection logic using mock binaries.
# Does NOT test actual installation (that requires network access).
# Usage: bash tests/test-install-tools.sh (from security-checker/ root)

PASS=0; FAIL=0

assert_contains() {
  if echo "$1" | grep -q "$2"; then
    echo "PASS: $3"; ((PASS++))
  else
    echo "FAIL: $3"
    echo "  Expected to contain: $2"
    echo "  Got: $1"
    ((FAIL++))
  fi
}

SCRIPT="bash scripts/install-tools.sh"

# Setup mock bin directory with fake tools
MOCK_BIN=$(mktemp -d)
for tool in semgrep npm phpcs; do
  printf '#!/bin/bash\necho "mock %s"\n' "$tool" > "$MOCK_BIN/$tool"
  chmod +x "$MOCK_BIN/$tool"
done

# Test 1: all js tools already present → status already_installed
result=$(PATH="$MOCK_BIN:$PATH" $SCRIPT js)
assert_contains "$result" '"already_installed"' "js: semgrep already installed"
assert_contains "$result" '"npm"' "js: npm checked"

# Test 2: all php tools already present → already_installed
result=$(PATH="$MOCK_BIN:$PATH" $SCRIPT php)
assert_contains "$result" '"already_installed"' "php: phpcs already installed"

# Test 3: check npm failure when npm is missing from isolated PATH
CLEAN_BIN=$(mktemp -d)
# Copy bash to our clean directory
cp /bin/bash "$CLEAN_BIN/" 2>/dev/null || cp /usr/bin/bash "$CLEAN_BIN/" 2>/dev/null || true
# Create mock semgrep only
printf '#!/bin/bash\necho "mock semgrep"\n' > "$CLEAN_BIN/semgrep"
chmod +x "$CLEAN_BIN/semgrep"
# Execute with isolated PATH - only our clean bin with bash and semgrep mock
result=$(PATH="$CLEAN_BIN" "$CLEAN_BIN/bash" scripts/install-tools.sh js 2>/dev/null || true)
assert_contains "$result" '"failed"' "js: reports failure when npm is missing"
rm -rf "$CLEAN_BIN"

# Test 4: output is valid JSON array structure
result=$(PATH="$MOCK_BIN:$PATH" $SCRIPT js)
assert_contains "$result" '"tool"' "output contains tool key"
assert_contains "$result" '"status"' "output contains status key"

# Cleanup
rm -rf "$MOCK_BIN" "$EMPTY_BIN"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
