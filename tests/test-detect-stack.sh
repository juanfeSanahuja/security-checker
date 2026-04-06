#!/bin/bash
# Tests for detect-stack.sh
# Usage: bash tests/test-detect-stack.sh (from security-checker/ root)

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

assert_not_contains() {
  if ! echo "$1" | grep -q "$2"; then
    echo "PASS: $3"; ((PASS++))
  else
    echo "FAIL: $3 — should not contain '$2'"
    ((FAIL++))
  fi
}

# Setup
SCRIPT="bash scripts/detect-stack.sh"

# Test 1: detect JS from package.json
tmpdir=$(mktemp -d)
echo '{"name":"my-app","version":"1.0.0"}' > "$tmpdir/package.json"
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"js"' "detects js from package.json"
assert_not_contains "$result" '"java"' "does not detect java when only package.json"
rm -rf "$tmpdir"

# Test 2: detect Java from pom.xml
tmpdir=$(mktemp -d)
touch "$tmpdir/pom.xml"
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"java"' "detects java from pom.xml"
rm -rf "$tmpdir"

# Test 3: detect Java from build.gradle
tmpdir=$(mktemp -d)
touch "$tmpdir/build.gradle"
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"java"' "detects java from build.gradle"
rm -rf "$tmpdir"

# Test 4: detect PHP from composer.json
tmpdir=$(mktemp -d)
echo '{}' > "$tmpdir/composer.json"
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"php"' "detects php from composer.json"
rm -rf "$tmpdir"

# Test 5: detect PHP from .php file
tmpdir=$(mktemp -d)
touch "$tmpdir/index.php"
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"php"' "detects php from .php file"
rm -rf "$tmpdir"

# Test 6: detect multiple stacks
tmpdir=$(mktemp -d)
echo '{"name":"app"}' > "$tmpdir/package.json"
echo '{}' > "$tmpdir/composer.json"
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"js"' "multi-stack: detects js"
assert_contains "$result" '"php"' "multi-stack: detects php"
rm -rf "$tmpdir"

# Test 7: --stack override
tmpdir=$(mktemp -d)
result=$($SCRIPT "$tmpdir" --stack java)
assert_contains "$result" '"java"' "override: --stack java works"
assert_contains "$result" '"override": true' "override: flag is set"
rm -rf "$tmpdir"

# Test 8: empty project returns error
tmpdir=$(mktemp -d)
result=$($SCRIPT "$tmpdir")
assert_contains "$result" '"error"' "empty project returns error"
rm -rf "$tmpdir"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ] || exit 1
