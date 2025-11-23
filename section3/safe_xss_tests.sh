#!/usr/bin/env bash
#
# safe_xss_tests.sh
#
# Purpose:
#   Safely test for potential XSS (Cross-Site Scripting) vulnerabilities
#   using harmless, non-exploitative payloads.
#
#   - NO actual script execution
#   - Uses only safe test strings
#   - Observes reflection/encoding behavior
#
# Usage:
#   chmod +x safe_xss_tests.sh
#   ./safe_xss_tests.sh \
#       "http://192.168.89.133:3000/search" \
#       "GET" \
#       "q" \
#       "your-email@example.com"
#
# Notes:
#   - All requests include: X-Candidate-Email: <your-email>
#   - Safe payloads only - no actual script execution
#

set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "Usage: $0 <BASE_URL> <METHOD> <PARAM_NAME> <CANDIDATE_EMAIL> [EXTRA_PARAMS]" >&2
  echo "Example: $0 http://192.168.89.133:3000/search GET q you@example.com" >&2
  exit 1
fi

BASE_URL="$1"
METHOD_UPPER="$(echo "$2" | tr '[:lower:]' '[:upper:]')"
PARAM_NAME="$3"
CANDIDATE_EMAIL="$4"
EXTRA_PARAMS="${5:-}"

HEADER_NAME="X-Candidate-Email"

OUT_DIR="xss_results_$(date +%Y%m%d_%H%M%S)"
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

  echo "  [xss] payload: '$payload'"
  echo "       encoded: $encoded"
  echo "       -> $outfile"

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
      curl -sS -i -k \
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
      curl -sS -i -k \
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
# XSS SAFE payload set
###########################################
xss_payloads=(
  # Basic test strings
  "test123"
  "abcXYZ"
  
  # HTML tag tests (safe, no execution)
  "<b>test</b>"
  "<i>test</i>"
  "<test>"
  "</test>"
  "<test></test>"
  
  # Script tag tests (safe markers only)
  "<script>test</script>"
  "<script>alert('test')</script>"
  "<script>console.log('test')</script>"
  
  # Event handler tests (safe)
  "test\"onerror=\"test"
  "test'onclick='test"
  "test onmouseover=test"
  
  # Encoding tests
  "&lt;script&gt;"
  "&#60;script&#62;"
  "%3Cscript%3E"
  
  # SVG/Image tests
  "<img src=x onerror=test>"
  "<svg onload=test>"
  
  # Input tag tests
  "<input type=text value=test>"
  "<textarea>test</textarea>"
  
  # JavaScript protocol tests
  "javascript:alert('test')"
  "JAVASCRIPT:alert('test')"
  
  # HTML entity tests
  "&amp;test"
  "&quot;test&quot;"
  "&#39;test&#39;"
  
  # Mixed payloads
  "test<script>test</script>test"
  "test\"onclick=\"alert('test')\"test"
)

###########################################
# Main loop
###########################################
echo "=== Starting XSS safe tests ==="
for payload in "${xss_payloads[@]}"; do
  send_test "xss" "$payload"
done

echo
echo "[*] Done. Review responses in: $OUT_DIR"
echo "    Look for signs like:"
echo "      - Unencoded HTML tags in response"
echo "      - Script tags reflected without encoding"
echo "      - Event handlers in response"
echo "      - JavaScript protocol in links"
echo "      - Differences in encoding/escaping"

