#!/usr/bin/env bash
#
# safe_infodisclosure.sh
#
# Purpose:
#   Safely probe a set of endpoints for possible information disclosure:
#   - verbose error messages
#   - stack traces
#   - framework debug pages
#   - excessive server headers
#
#   NO fuzzing, NO scanners. Just one or two controlled requests per endpoint.
#
# Usage:
#   1) Edit the ENDPOINTS array to match your target paths.
#   2) Run:
#        chmod +x safe_infodisclosure.sh
#        ./safe_infodisclosure.sh "https://ctf.rsl.host" "your-email@example.com"
#
# Notes:
#   - All requests include: X-Candidate-Email: <your-email>
#   - Optionally set AUTH_COOKIE_FILE if endpoints require auth.
#

set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <BASE_URL> <CANDIDATE_EMAIL>" >&2
  echo "Example: $0 https://ctf.rsl.host you@example.com" >&2
  exit 1
fi

BASE_URL="$1"
CANDIDATE_EMAIL="$2"
HEADER_NAME="X-Candidate-Email"

# Optional: auth cookies
AUTH_COOKIE_FILE="${AUTH_COOKIE_FILE:-}"  # e.g. export AUTH_COOKIE_FILE=cookies_user.txt

# ---------------------------------------------------------------------------
# Endpoints to test
# ---------------------------------------------------------------------------
# Each line:
#   ID|METHOD|PATH|QUERYSTRING
#
# - PATH: /relative/path
# - QUERYSTRING: e.g. "q=test" (no leading ?), or empty
#
ENDPOINTS=(
  # ID  |METHOD|PATH            |QUERYSTRING
  "I1  |GET   |/               |"
  "I2  |GET   |/login          |"
  "I3  |GET   |/dashboard      |"
  "I4  |GET   |/admin          |"
  "I5  |GET   |/search         |q=test"
  "I6  |GET   |/profile        |id=1"
  "I7  |GET   |/file/download  |path=/user/1/doc"
)

# ---------------------------------------------------------------------------
# Info-disclosure patterns (simple grep)
# ---------------------------------------------------------------------------
PATTERNS=(
  "Exception"
  "Traceback"
  "Stack trace"
  "stacktrace"
  "Warning:"
  "Notice:"
  "Fatal error"
  "SQLSTATE"
  "PDOException"
  "NullReferenceException"
  "ReferenceError"
  "TypeError"
  "at org."
  "at com."
  "System.Web."
  "Symfony"
  "Laravel"
  "Django"
  "Flask"
  "Express"
  "Spring Boot"
  "X-Powered-By:"
)

OUT_DIR="info_results_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "[*] Base URL:        $BASE_URL"
echo "[*] Candidate Email: $CANDIDATE_EMAIL"
echo "[*] Output dir:      $OUT_DIR"
if [[ -n "$AUTH_COOKIE_FILE" && -f "$AUTH_COOKIE_FILE" ]]; then
  echo "[*] Using cookie jar: $AUTH_COOKIE_FILE"
fi
echo

cookie_flag=""
if [[ -n "$AUTH_COOKIE_FILE" && -f "$AUTH_COOKIE_FILE" ]]; then
  cookie_flag="--cookie $AUTH_COOKIE_FILE"
fi

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
printf "| ID | Path | Status | Potential Info Disclosure? |\n"
printf "|----|------|--------|----------------------------|\n"

for ep in "${ENDPOINTS[@]}"; do
  IFS='|' read -r eid emethod epath eqs <<< "$ep"
  eid="$(echo "$eid" | xargs)"
  emethod="$(echo "$emethod" | xargs)"
  epath="$(echo "$epath" | xargs)"
  eqs="$(echo "$eqs" | xargs)"

  url="$BASE_URL$epath"
  if [[ -n "$eqs" ]]; then
    url="${url}?${eqs}"
  fi

  outfile="${OUT_DIR}/${eid}_$(echo "$epath" | tr '/?' '_' | sed 's/^_//').txt"

  echo "[*] [$eid] $emethod $url -> $outfile"

  {
    echo "### REQUEST ###"
    echo "METHOD: $emethod"
    echo "URL: $url"
    echo
    echo "### RESPONSE ###"
    curl -sS -i -k -X "$emethod" \
      -H "${HEADER_NAME}: ${CANDIDATE_EMAIL}" \
      $cookie_flag \
      "$url"
    echo
    echo "### END RESPONSE ###"
  } > "$outfile" || echo "    [!] Request error, see $outfile"

  # Grab status code
  status="$(grep -m1 '^HTTP/' "$outfile" | awk '{print $2}' || echo '?')"

  # Quick pattern check
  leak="no"
  for pat in "${PATTERNS[@]}"; do
    if grep -qi "$pat" "$outfile"; then
      leak="YES"
      break
    fi
  done

  printf "| %s | %s | %s | %s |\n" "$eid" "$epath" "$status" "$leak"
done

echo
echo "[*] Done. Review files in: $OUT_DIR"
echo "    Focus on entries where 'Potential Info Disclosure? = YES'"
echo "    and inspect headers + body for stack traces, debug data, or secrets."

