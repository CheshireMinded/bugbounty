#!/usr/bin/env bash
#
# safe_injection_tests.sh
#
# Purpose:
#   Safely probe a single parameter on a target URL with
#   harmless test strings for various injection classes.
#
#   - NO scanners
#   - NO destructive payloads
#   - Uses only safe markers and syntax nudges
#
# Usage:
#   chmod +x safe_injection_tests.sh
#   ./safe_injection_tests.sh \
#       "https://ctf.rsl.host/path/to/page" \
#       "param_name" \
#       "your-email@example.com"
#
# Example:
#   ./safe_injection_tests.sh \
#       "https://ctf.rsl.host/search" \
#       "q" \
#       "lauren@example.com"
#
# Notes:
#   - Always stay within scope and rules of engagement.
#   - This script sends a small, controlled number of requests.

set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 <BASE_URL> <PARAM_NAME> <CANDIDATE_EMAIL>" >&2
  exit 1
fi

BASE_URL="$1"          # e.g. https://ctf.rsl.host/search
PARAM_NAME="$2"        # e.g. q
CANDIDATE_EMAIL="$3"   # your-email@example.com

HEADER_NAME="X-Candidate-Email"

# Directory to store responses
OUT_DIR="responses_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "[*] Target URL:      $BASE_URL"
echo "[*] Testing param:    $PARAM_NAME"
echo "[*] Candidate header: $HEADER_NAME: $CANDIDATE_EMAIL"
echo "[*] Output dir:       $OUT_DIR"
echo

###########################################################
# Helper: URL-encode a string (minimal, safe for our tests)
###########################################################
urlencode() {
  # Uses python3 for simplicity; almost always available
  python3 - << 'EOF'
import sys, urllib.parse
s = sys.stdin.read().strip()
print(urllib.parse.quote(s, safe=""))
EOF
}

#######################################
# Helper: send a single GET test probe
#######################################
send_test() {
  local category="$1"
  local payload="$2"

  # URL-encode the payload
  local encoded
  encoded="$(printf '%s' "$payload" | urlencode)"

  local url="${BASE_URL}?${PARAM_NAME}=${encoded}"
  local ts
  ts="$(date +%H%M%S)"

  local outfile="${OUT_DIR}/${category}_${ts}_$(echo "$payload" | tr ' /<>"'\''{}[]' '_' | cut -c1-30).txt"

  echo "  [${category}] -> $payload"
  echo "    URL: $url"
  echo "    Saving to: $outfile"

  # -i: include headers in output
  # -s: silent, but show errors
  # -D - : dump response headers to file as well
  curl -sS -i -k \
    -H "${HEADER_NAME}: ${CANDIDATE_EMAIL}" \
    "$url" > "$outfile" || echo "    [!] Request failed, see $outfile"
}

##################################################
# Test sets per category (SAFE, non-exploit probes)
##################################################

# 1) XSS / Client-side reflection tests
xss_payloads=(
  "test123"
  "abcXYZ"
  "<b>test</b>"
  "<i>italic</i>"
  "<test>"
  "\""
  "'"
  "<"
  ">"
  "&"
  "</test>"
  "<script>test</script>"
  "\"><test="
)

# 2) SQLi-like syntax disturbance (no exploitation)
sqli_payloads=(
  "1"
  "2"
  "9999"
  "abc"
  "testvalue"
  "'"
  "\""
  ")"
  "("
  "null"
  "true"
  "false"
  "-1"
  "999999999999"
)

# 3) Command injection markers (no commands)
cmdi_payloads=(
  "test"
  "abc123"
  "|"
  "||"
  "&"
  "&&"
  ";"
  "\$"
  "\`"
  "\\"
  ";;;;;;"
  "&&&&&&"
  "||||||"
)

# 4) SSTI markers
ssti_payloads=(
  "{{test}}"
  "{{7*7}}"
  "\${test}"
  "<%= test %>"
  "#{test}"
  "((test))"
  "{{}}}}"
  "{{{{}}"
)

# 5) File inclusion / path traversal style tests
fi_payloads=(
  "notreal"
  "doesnotexist"
  "AAAAAAAA"
  "../"
  "../../"
  "../../../"
  "....//"
  "test."
  "test.."
  "test/.."
  "%2e%2e%2f"
  "..%2f"
  "%2e%2e/"
  "test.php"
  "test.txt"
)

# 6) SSRF-style URL tests (safe, no real attacker infra)
ssrf_payloads=(
  "http://invalid"
  "http://example.invalid"
  "http://localhost.test"
  "http://doesnotexist"
  "http://127.0.0.1"
  "http://127.0.0.1:81"
  "http://127.0.0.1:9999"
  "file://test"
)

# 7) Generic “weird input” tests (parser edge cases)
weird_payloads=(
  "Ω≈ç√∫˜µ≤≥÷"
  "🐉🔥✨"
  "NULL"
  "undefined"
  "Infinity"
  "[]"
  "{}"
  "[1,2,3]"
  "{\"test\":1}"
)


###################################
# Main: run through each test set
###################################
run_category() {
  local category="$1"; shift
  local -n arr="$1"

  echo
  echo "============================================="
  echo "Category: $category"
  echo "============================================="

  for payload in "${arr[@]}"; do
    send_test "$category" "$payload"
  done
}

run_category "xss" xss_payloads
run_category "sqli" sqli_payloads
run_category "cmdi" cmdi_payloads
run_category "ssti" ssti_payloads
run_category "fileincl" fi_payloads
run_category "ssrf" ssrf_payloads
run_category "weird" weird_payloads

echo
echo "[*] Done. Review files in: $OUT_DIR"
echo "    Tip: grep for error messages, stack traces, template errors, etc."
