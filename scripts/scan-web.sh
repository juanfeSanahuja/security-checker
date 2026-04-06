#!/bin/bash
# Scans a web server using nikto.
# Usage: ./scan-web.sh <server-url>
# Output: standardized JSON findings

set -uo pipefail

SERVER_URL="${1:-}"
FINDINGS=()

if [ -z "$SERVER_URL" ]; then
  echo '{"stack": "web", "findings": [], "error": "No URL provided. Usage: scan-web.sh <url>"}'
  exit 1
fi

escape_json() {
  printf '%s' "$1" | python3 -c "import sys,json; print(json.dumps(sys.stdin.read()))" 2>/dev/null | sed 's/^"//;s/"$//'
}

if ! command -v nikto &>/dev/null; then
  echo '{"stack": "web", "findings": [], "error": "nikto not found. Run install-tools.sh web first."}'
  exit 1
fi

NIKTO_OUT=$(nikto -h "$SERVER_URL" -Format json -output /dev/stdout 2>/dev/null || echo "[]")

while IFS= read -r finding; do
  id=$(echo "$finding" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('id','nikto-unknown'))" 2>/dev/null || echo "nikto-unknown")
  description=$(echo "$finding" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('description',''))" 2>/dev/null || echo "")
  url=$(echo "$finding" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('url','/'))" 2>/dev/null || echo "/")
  description_esc=$(escape_json "$description")
  url_esc=$(escape_json "$url")
  FINDINGS+=("{\"id\": \"nikto-$id\", \"severity\": \"HIGH\", \"message\": \"$description_esc\", \"file\": \"$url_esc\", \"line\": 0, \"code_snippet\": \"\", \"cwe\": \"\", \"owasp\": \"\", \"source\": \"nikto\"}")
done < <(echo "$NIKTO_OUT" | python3 -c "
import sys, json
data = json.load(sys.stdin)
items = data if isinstance(data, list) else data.get('vulnerabilities', [])
[print(json.dumps(i)) for i in items]
" 2>/dev/null)

FINDINGS_JSON=""
for i in "${!FINDINGS[@]}"; do
  [ $i -gt 0 ] && FINDINGS_JSON+=", "
  FINDINGS_JSON+="${FINDINGS[$i]}"
done

echo "{\"stack\": \"web\", \"findings\": [$FINDINGS_JSON]}"
