#!/usr/bin/env bash
#
# safe_cmdi_tests.sh
#
# Purpose:
#   Safely probe a single endpoint/parameter for *possible* command injection
#   behavior using harmless test strings and shell metacharacters.
#
#   - NO dangerous commands (no `id`, `sleep`, etc.)
#   - Only sends:
#       - normal text
#       - shell metacharacters (| & ; ` $ \ etc.)
#       - nonsense tokens
#   - You inspect responses for:
#       - shell / subprocess error messages
#       - HTTP 500s / stack traces
#       - weird differences in behavior
#
# Usage:
#   chmod +x safe_cmdi_tests.sh
#   ./safe_cmdi_tests.sh \
#       "https://ctf.rsl.host/path/to/endpoint" \
#       "GET" \
#       "param_name" \
#       "your-email@example.com" \
#       "[optional extra params]"
#
# Example (GET):
#   ./safe_cmdi_tests.sh \
#       "https://ctf.rsl.host/ping" \
#       "GET" \
#       "host" \
#       "lauren@example.com"
#
# Example (POST, with extra params):
#   ./safe_cmdi_tests.sh \
#       "https://ctf.rsl.host/ping" \
#       "POST" \
#       "host" \
#       "lauren@example.com" \
#       "mode=icmp&verbose=1"
#
# Notes:
#   - All requests include: X-Candidate-Email: <your-email>
#   - No automated fuzzing; small, controlled set of payloads.
#   - You can add a --cookie flag or AUTH_COOKIE_FILE if needed.
#

set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "Usage: $0 <BASE_URL> <METHOD> <PARAM_NAME> <CANDIDATE_EMAIL> [EXTRA_PARAMS]" >&2
  echo "Example: $0 https://ctf.rsl.host/ping GET host you@example.com" >&2
  echo "Example: $0 https://ctf.rsl.host/ping POST host you@example.com \"mode=icmp&verbose=1\"" >&2
  exit 1
fi

BASE_URL="$1"          # e.g. https://ctf.rsl.host/ping
METHOD_UPPER="$(echo "$2" | tr '[:lower:]' '[:upper:]')"  # GET or POST
PARAM_NAME="$3"        # e.g. host
CANDIDATE_EMAIL="$4"   # your-email@example.com
EXTRA_PARAMS="${5:-}"  # e.g. "mode=icmp&verbose=1"

HEADER_NAME="X-Candidate-Email"

# Optional: set this if you have an auth cookie file
AUTH_COOKIE_FILE="${AUTH_COOKIE_FILE:-}"  # e.g. export AUTH_COOKIE_FILE=cookies_user.txt

OUT_DIR="cmdi_results_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "[*] Target URL:        $BASE_URL"
echo "[*] HTTP Method:       $METHOD_UPPER"
echo "[*] Testing parameter: $PARAM_NAME"
echo "[*] Candidate header:  $HEADER_NAME: $CANDIDATE_EMAIL"
echo "[*] Extra params:      ${EXTRA_PARAMS:-<none>}"
echo "[*] Output dir:        $OUT_DIR"
if [[ -n "$AUTH_COOKIE_FILE" ]]; then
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
    # Build query string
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
    
    # Capture screenshot if vulnerability detected
    if grep -qiE "(sh:|bash:|cmd\.exe|command not found|syntax error|permission denied)" "$outfile" 2>/dev/null; then
      safe_url="${url%%&*}"  # Remove query params for screenshot
      safe_url="${safe_url%%?*}"
      screenshot_path="screenshots/$(basename "$outfile" .txt).png"
      if [ -f "../../capture_screenshot.sh" ]; then
        ../../capture_screenshot.sh "$safe_url" "$screenshot_path" "CMDI: $label" 2>/dev/null || true
        if [ -f "$screenshot_path" ]; then
          echo "SCREENSHOT: $screenshot_path" >> "$outfile"
        fi
      fi
    fi

  else
    # POST (or other) – send as application/x-www-form-urlencoded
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
# Command Injection SAFE payload set
###########################################
cmdi_payloads=(
  # Baseline normal input
  "test"
  "abc123"
  "localhost"
  "127.0.0.1"

  # Single metacharacters
  "|"
  "&"
  ";"
  "'\`'"
  "$"
  "\\"

  # Double metacharacters / combos
  "||"
  "&&"
  ";;"
  "|||"
  "&&&&"
  ";;;;"

  # Mixed text + metacharacters
  "test|"
  "test&&"
  "test;"
  "foo|bar"
  "foo&&bar"
  "foo;bar"

  # Noise sequences that often break shells
  "))))"
  "((((("
  "''''"
  "\"\"\"\""
  ";;;|||&&&"

  # Whitespace encodings (can affect parsing)
  "%20"
  "%0A"
  "%0D"
  "%0A%0A"
)

###########################################
# Main loop
###########################################
echo "=== Starting command injection safe tests ==="
for payload in "${cmdi_payloads[@]}"; do
  send_test "cmdi" "$payload"
done

echo
echo "[*] Done. Review responses in: $OUT_DIR"
echo "    Look for signs like:"
echo "      - 'sh:' / 'bash:' / 'cmd.exe' errors"
echo "      - 'cannot execute' / 'failed to execute'"
echo "      - HTTP 500 or stack traces"
echo "      - Differences in behavior between simple 'test' vs metachar variants"
