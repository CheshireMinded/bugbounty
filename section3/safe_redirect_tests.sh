#!/usr/bin/env bash
#
# safe_redirect_tests.sh
#
# Purpose:
#   Safely test for potential open redirect vulnerabilities
#   using harmless test URLs.
#
#   - NO actual redirects to malicious sites
#   - Uses only safe test domains
#   - Observes redirect behavior
#
# Usage:
#   chmod +x safe_redirect_tests.sh
#   ./safe_redirect_tests.sh \
#       "http://192.168.89.133:3000/login" \
#       "GET" \
#       "redirect" \
#       "your-email@example.com"
#
# Notes:
#   - All requests include: X-Candidate-Email: <your-email>
#   - Safe redirect targets only
#

set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "Usage: $0 <BASE_URL> <METHOD> <PARAM_NAME> <CANDIDATE_EMAIL> [EXTRA_PARAMS]" >&2
  echo "Example: $0 http://192.168.89.133:3000/login GET redirect you@example.com" >&2
  exit 1
fi

BASE_URL="$1"
METHOD_UPPER="$(echo "$2" | tr '[:lower:]' '[:upper:]')"
PARAM_NAME="$3"
CANDIDATE_EMAIL="$4"
EXTRA_PARAMS="${5:-}"

HEADER_NAME="X-Candidate-Email"

OUT_DIR="redirect_results_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "[*] Target URL:        $BASE_URL"
echo "[*] HTTP Method:       $METHOD_UPPER"
echo "[*] Testing parameter: $PARAM_NAME"
echo "[*] Candidate header:  $HEADER_NAME: $CANDIDATE_EMAIL"
echo "[*] Output dir:        $OUT_DIR"
echo

###########################################
# Helper: URL-encode a string
###########################################
urlencode() {
  python3 - << 'EOF'
import sys, urllib.parse
s = sys.stdin.read().strip()
print(urllib.parse.quote(s, safe=""))
EOF
}

###########################################
# Helper: send one test request
###########################################
send_test() {
  local label="$1"
  local payload="$2"

  local encoded
  encoded="$(printf '%s' "$payload" | urlencode)"

  local ts
  ts="$(date +%H%M%S)"
  local safe_name
  safe_name="$(echo "$label"_"$payload" | tr ' /<>"'\''{}[]|&;`$\\' '_' | cut -c1-40)"

  local outfile="${OUT_DIR}/${ts}_${safe_name}.txt"

  echo "  [redirect] payload: '$payload'"
  echo "            encoded: $encoded"
  echo "            -> $outfile"

  if [[ "$METHOD_UPPER" == "GET" ]]; then
    local qs=""
    if [[ -n "$EXTRA_PARAMS" ]]; then
      qs="${EXTRA_PARAMS}&${PARAM_NAME}=${encoded}"
    else
      qs="${PARAM_NAME}=${encoded}"
    fi
    local url="${BASE_URL}?${qs}"

    {
      echo "### REQUEST ###"
      echo "METHOD: GET"
      echo "URL: $url"
      echo "PARAM: $PARAM_NAME=$payload"
      echo
      echo "### RESPONSE ###"
      curl -sS -i -k -L \
        -H "${HEADER_NAME}: ${CANDIDATE_EMAIL}" \
        "$url"
      echo
      echo "### END RESPONSE ###"
    } > "$outfile" || echo "       [!] Request error, see $outfile"

  else
    local body=""
    if [[ -n "$EXTRA_PARAMS" ]]; then
      body="${EXTRA_PARAMS}&${PARAM_NAME}=${encoded}"
    else
      body="${PARAM_NAME}=${encoded}"
    fi

    {
      echo "### REQUEST ###"
      echo "METHOD: $METHOD_UPPER"
      echo "URL: $BASE_URL"
      echo "BODY: $body"
      echo
      echo "### RESPONSE ###"
      curl -sS -i -k -L \
        -X "$METHOD_UPPER" \
        -H "${HEADER_NAME}: ${CANDIDATE_EMAIL}" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        --data "$body" \
        "$BASE_URL"
      echo
      echo "### END RESPONSE ###"
    } > "$outfile" || echo "       [!] Request error, see $outfile"
  fi
}

###########################################
# Open Redirect SAFE payload set
###########################################
redirect_payloads=(
  # Basic test URLs
  "http://example.com"
  "https://example.com"
  "http://test.example.com"
  
  # Relative paths
  "/test"
  "//example.com"
  "///example.com"
  
  # Protocol variations
  "javascript:alert('test')"
  "data:text/html,test"
  "file:///etc/passwd"
  
  # Encoded URLs
  "http%3A%2F%2Fexample.com"
  "%2F%2Fexample.com"
  
  # Double encoding
  "http%253A%252F%252Fexample.com"
  
  # Bypass attempts (safe)
  "http://example.com@evil.com"
  "http://example.com#evil.com"
  "http://example.com?evil=test"
  
  # Localhost variations
  "http://127.0.0.1"
  "http://localhost"
  "http://0.0.0.0"
  
  # Invalid but testable
  "http://invalid-domain-test-12345.com"
  "http://doesnotexist.example"
  
  # Path-based
  "http://example.com/path"
  "http://example.com/path?param=value"
  
  # Fragment-based
  "http://example.com#fragment"
)

###########################################
# Main loop
###########################################
echo "=== Starting open redirect safe tests ==="
for payload in "${redirect_payloads[@]}"; do
  send_test "redirect" "$payload"
done

echo
echo "[*] Done. Review responses in: $OUT_DIR"
echo "    Look for signs like:"
echo "      - HTTP 302/301 redirects to external domains"
echo "      - Location header with untrusted URLs"
echo "      - Redirects without validation"
echo "      - Protocol handlers in redirects (javascript:, data:)"
echo "      - Relative redirects that resolve externally"

