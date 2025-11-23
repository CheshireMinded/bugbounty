#!/usr/bin/env bash
#
# safe_fileincl_tests.sh
#
# Purpose:
#   Safely probe a single endpoint/parameter for possible
#   Local/Remote File Inclusion (LFI/RFI) or path traversal behavior.
#
#   - NO real sensitive file paths by default
#   - Uses generic/nonexistent filenames and traversal patterns
#   - You look for:
#       - include()/require() warnings
#       - "failed to open stream" errors
#       - path traversal normalization
#       - unusual 500s / stack traces
#
# Usage:
#   chmod +x safe_fileincl_tests.sh
#
#   # Simple GET:
#   ./safe_fileincl_tests.sh \
#       "https://ctf.rsl.host/file" \
#       "GET" \
#       "path" \
#       "your-email@example.com"
#
#   # POST with extra params:
#   ./safe_fileincl_tests.sh \
#       "https://ctf.rsl.host/file" \
#       "POST" \
#       "path" \
#       "your-email@example.com" \
#       "download=1"
#
# Notes:
#   - All requests include: X-Candidate-Email: <your-email>
#   - Optionally set AUTH_COOKIE_FILE for authenticated endpoints:
#       export AUTH_COOKIE_FILE=cookies_user.txt
#

set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "Usage: $0 <BASE_URL> <METHOD> <PARAM_NAME> <CANDIDATE_EMAIL> [EXTRA_PARAMS]" >&2
  echo "Example: $0 https://ctf.rsl.host/file GET path you@example.com" >&2
  echo "Example: $0 https://ctf.rsl.host/file POST path you@example.com \"download=1\"" >&2
  exit 1
fi

BASE_URL="$1"          # e.g. https://ctf.rsl.host/file
METHOD_UPPER="$(echo "$2" | tr '[:lower:]' '[:upper:]')"  # GET or POST
PARAM_NAME="$3"        # e.g. path, page, file
CANDIDATE_EMAIL="$4"   # your-email@example.com
EXTRA_PARAMS="${5:-}"  # e.g. "download=1"

HEADER_NAME="X-Candidate-Email"

# Optional: auth cookie
AUTH_COOKIE_FILE="${AUTH_COOKIE_FILE:-}"  # e.g. export AUTH_COOKIE_FILE=cookies_user.txt

OUT_DIR="fi_results_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "[*] Target URL:        $BASE_URL"
echo "[*] HTTP Method:       $METHOD_UPPER"
echo "[*] Testing parameter: $PARAM_NAME"
echo "[*] Candidate header:  $HEADER_NAME: $CANDIDATE_EMAIL"
echo "[*] Extra params:      ${EXTRA_PARAMS:-<none>}"
echo "[*] Output dir:        $OUT_DIR"
if [[ -n "$AUTH_COOKIE_FILE" && -f "$AUTH_COOKIE_FILE" ]]; then
  echo "[*] Using cookie jar:   $AUTH_COOKIE_FILE"
fi
echo

###########################################
# Helper: URL-encode a string (via python)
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

  local cookie_flag=""
  if [[ -n "$AUTH_COOKIE_FILE" && -f "$AUTH_COOKIE_FILE" ]]; then
    cookie_flag="--cookie $AUTH_COOKIE_FILE"
  fi

  local ts
  ts="$(date +%H%M%S)"
  local safe_name
  safe_name="$(echo "$label"_"$payload" | tr ' /<>"'\''{}[]|&;`$\\' '_' | cut -c1-40)"

  local outfile="${OUT_DIR}/${ts}_${safe_name}.txt"

  echo "  [$label] payload: '$payload'"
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
        $cookie_flag \
        "$url"
      echo
      echo "### END RESPONSE ###"
    } > "$outfile" || echo "       [!] Request error, see $outfile"

  else
    # POST or other: send as x-www-form-urlencoded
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
        $cookie_flag \
        --data "$body" \
        "$BASE_URL"
      echo
      echo "### END RESPONSE ###"
    } > "$outfile" || echo "       [!] Request error, see $outfile"
  fi
}

###########################################
# File Inclusion / Path Traversal SAFE payloads
###########################################
fi_payloads=(
  # Baseline simple names (non-existent)
  "notreal"
  "doesnotexist"
  "AAAAAA"
  "index"
  "home"

  # Paths without traversal
  "templates/page"
  "views/main"
  "static/test"

  # Simple relative path variations
  "./notreal"
  "./templates/page"
  "subdir/../notreal"

  # Traversal patterns (generic, no real targets)
  "../"
  "../../"
  "../../../"
  "....//"
  "..//..//"
  "../notreal"
  "../../notreal"
  "../../../notreal"

  # Extension variations
  "test.php"
  "test.txt"
  "test.html"
  "index.php"
  "index.html"

  # Encoded traversal tests
  "%2e%2e%2f"
  "..%2f"
  "%2e%2e/"
  "..%252f"
)

###########################################
# Main loop
###########################################
echo "=== Starting file inclusion / path traversal safe tests ==="
for payload in "${fi_payloads[@]}"; do
  send_test "fileincl" "$payload"
done

echo
echo "[*] Done. Review responses in: $OUT_DIR"
echo "    Look for signs like:"
echo "      - 'include()' / 'require()' warnings"
echo "      - 'failed to open stream' / 'No such file or directory'"
echo "      - PHP/other stack traces referencing file paths"
echo "      - HTTP 500s when traversal patterns are used"
