#!/usr/bin/env bash
#
# safe_acctest.sh
#
# Purpose:
#   Safely test access control behavior on a set of endpoints
#   using different roles (guest, user1, user2, admin).
#
#   - NO fuzzing, NO scanners
#   - Simple, explicit, auditable tests
#   - Uses only GET/POST and basic curl options
#
# Usage:
#   1) Prepare cookie jars for each role (optional but recommended):
#        - guest:     no cookie file
#        - user1:     cookies_user1.txt
#        - user2:     cookies_user2.txt
#        - admin:     cookies_admin.txt
#
#      You can generate these by logging in once with curl or copying
#      cookies from your browser into a Netscape-style cookie file.
#
#   2) Edit the ENDPOINTS array below to match your target.
#
#   3) Run:
#        chmod +x safe_acctest.sh
#        ./safe_acctest.sh "https://ctf.rsl.host" "your-email@example.com"
#
#   4) Review the output and logs in the generated results directory.
#
# Notes:
#   - This script does NOT attempt exploitation.
#   - It only compares responses across roles to detect access control issues.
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

# ---------------------------------------------------------------------------
# Cookie jar files for roles
# ---------------------------------------------------------------------------
# Leave blank if you don't have that role yet.
# Files should be in curl's Netscape cookie format, e.g. from:
#   - curl --cookie-jar cookies_user1.txt ...
#   - or exported from your browser / devtools and converted.
#
COOKIE_USER1="cookies_user1.txt"
COOKIE_USER2="cookies_user2.txt"
COOKIE_ADMIN="cookies_admin.txt"

# If a cookie file doesn't exist, that role will be treated as "not available".
role_has_cookies() {
  local role="$1"
  local file=""
  case "$role" in
    user1) file="$COOKIE_USER1" ;;
    user2) file="$COOKIE_USER2" ;;
    admin) file="$COOKIE_ADMIN" ;;
    *)     return 0 ;; # guest has no cookies file
  esac
  [[ -f "$file" ]]
}

cookie_flag_for_role() {
  local role="$1"
  case "$role" in
    guest) echo "" ;;
    user1) echo "--cookie $COOKIE_USER1" ;;
    user2) echo "--cookie $COOKIE_USER2" ;;
    admin) echo "--cookie $COOKIE_ADMIN" ;;
    *)     echo "" ;;
  esac
}

# ---------------------------------------------------------------------------
# Endpoint definitions
# ---------------------------------------------------------------------------
# Each line is:
#   ID|METHOD|PATH|PARAM_TEMPLATE|EXPECT_PROTECTION|EXPECT_ROLE
#
# Where:
#   ID               = short label (e.g. P1, P2, AC1)
#   METHOD           = GET or POST
#   PATH             = /relative/path (no base URL)
#   PARAM_TEMPLATE   = query or body string, may contain placeholders:
#                        {SELF_ID}     - id of the current user (for user1/user2)
#                        {OTHER_ID}    - id of a different user (to test IDOR)
#                      Use empty string "" for no params.
#   EXPECT_PROTECTION= public | auth | admin
#   EXPECT_ROLE      = what role you believe SHOULD be able to access:
#                      guest|user|admin|owner_only
#
# You must customize this list for your target.
#
# EXAMPLE meanings:
#   - /profile?id=   → owner_only (User1 should only see their own profile)
#   - /admin         → admin only
#   - /search?q=     → public
#
# NOTE:
#   SELF_ID and OTHER_ID are just conceptual placeholders; you'll fill in
#   actual values below in SELF_ID_*/OTHER_ID_* variables.
#

ENDPOINTS=(
  # ID |METHOD|PATH           |PARAM_TEMPLATE             |EXPECT_PROTECTION|EXPECT_ROLE
  "P1|GET   |/                         |                          |public          |guest"
  "P2|GET   |/rest/user/whoami         |                          |auth            |user"
  "P3|GET   |/api/Users                |                          |admin           |admin"
  "P4|GET   |/rest/user/profile        |                          |auth            |owner_only"
  "P5|GET   |/rest/products/{SELF_ID}   |                          |public          |guest"
  "P6|GET   |/rest/products/{OTHER_ID}  |                          |public          |guest"
  "P7|GET   |/rest/basket/{SELF_ID}     |                          |auth            |owner_only"
  "P8|GET   |/rest/basket/{OTHER_ID}    |                          |auth            |owner_only"
  "P9|GET   |/rest/order-history       |                          |auth            |owner_only"
)

# ---------------------------------------------------------------------------
# Identity placeholders (for horizontal tests)
# ---------------------------------------------------------------------------
# In a real system, you’ll need to figure these out from the app:
#   - User1’s own ID (SELF_ID_USER1)
#   - Another user’s ID (OTHER_ID_USER1)
#   - Same for user2 if needed.
#
SELF_ID_USER1="1"
OTHER_ID_USER1="2"

SELF_ID_USER2="2"
OTHER_ID_USER2="1"

# ---------------------------------------------------------------------------
# Output directory
# ---------------------------------------------------------------------------
OUT_DIR="ac_results_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "[*] Base URL:        $BASE_URL"
echo "[*] Candidate Email: $CANDIDATE_EMAIL"
echo "[*] Output dir:      $OUT_DIR"
echo

# ---------------------------------------------------------------------------
# Utility: Build URL or body with params for a given role
# ---------------------------------------------------------------------------
build_params_for_role() {
  local template="$1"
  local role="$2"

  # Choose SELF/OTHER based on role (mostly user1/user2)
  local self_id=""
  local other_id=""

  case "$role" in
    user1)
      self_id="$SELF_ID_USER1"
      other_id="$OTHER_ID_USER1"
      ;;
    user2)
      self_id="$SELF_ID_USER2"
      other_id="$OTHER_ID_USER2"
      ;;
    admin|guest)
      # Admin/guest won't usually use SELF/OTHER, but handle gracefully:
      self_id="$SELF_ID_USER1"
      other_id="$OTHER_ID_USER2"
      ;;
    *)
      self_id="$SELF_ID_USER1"
      other_id="$OTHER_ID_USER1"
      ;;
  esac

  local result="$template"
  result="${result//\{SELF_ID\}/$self_id}"
  result="${result//\{OTHER_ID\}/$other_id}"

  # Trim leading/trailing spaces
  echo "$result" | sed 's/^ *//;s/ *$//'
}

# ---------------------------------------------------------------------------
# Utility: Perform a single test
# ---------------------------------------------------------------------------
do_request() {
  local id="$1"
  local method="$2"
  local path="$3"
  local param_template="$4"
  local expect_protection="$5"
  local expect_role="$6"
  local role="$7"

  # Skip roles you don't have cookies for (except guest)
  if [[ "$role" != "guest" ]] && ! role_has_cookies "$role"; then
    echo "  [$id][$role] Skipping (no cookies for $role)"
    return
  fi

  # Replace placeholders in path (for path parameters like /rest/products/{SELF_ID})
  local processed_path="$path"
  local self_id=""
  local other_id=""
  
  case "$role" in
    user1)
      self_id="$SELF_ID_USER1"
      other_id="$OTHER_ID_USER1"
      ;;
    user2)
      self_id="$SELF_ID_USER2"
      other_id="$OTHER_ID_USER2"
      ;;
    admin|guest)
      self_id="$SELF_ID_USER1"
      other_id="$OTHER_ID_USER2"
      ;;
    *)
      self_id="$SELF_ID_USER1"
      other_id="$OTHER_ID_USER1"
      ;;
  esac
  
  processed_path="${processed_path//\{SELF_ID\}/$self_id}"
  processed_path="${processed_path//\{OTHER_ID\}/$other_id}"
  
  local url="$BASE_URL$processed_path"
  local params
  params="$(build_params_for_role "$param_template" "$role")"

  local curl_method_flag=""
  local full_url="$url"
  local data_flag=""

  if [[ "$method" == "GET" ]]; then
    if [[ -n "$params" ]]; then
      if [[ "$params" == \?* ]]; then
        # If user included leading "?"
        full_url="$url$params"
      else
        full_url="$url?$params"
      fi
    fi
    curl_method_flag="--get"
  else
    # POST or others: send params as body
    curl_method_flag="-X $method"
    if [[ -n "$params" ]]; then
      data_flag="--data $params"
    fi
  fi

  local cookie_flag
  cookie_flag="$(cookie_flag_for_role "$role")"

  local outfile="${OUT_DIR}/${id}_${role}_$(echo "$path" | tr '/?' '_' | sed 's/^_//').txt"

  echo "  [$id][$role] $method $full_url"
  echo "       Expect: protection=$expect_protection role=$expect_role"
  echo "       Params: ${params:-<none>}"
  echo "       Out:    $outfile"

  # Run curl and capture status code + response headers/body
  # -sS = silent but show errors
  # -i  = include headers
  # -w  = append status code line
  {
    echo "### Request ###"
    echo "ROLE: $role"
    echo "METHOD: $method"
    echo "URL: $full_url"
    echo "PARAMS: ${params:-<none>}"
    echo
    echo "### Response ###"
    curl -sS -i -k $curl_method_flag \
      -H "${HEADER_NAME}: ${CANDIDATE_EMAIL}" \
      $cookie_flag \
      $data_flag \
      "$full_url"
    echo
    echo "### END RESPONSE ###"
  } > "$outfile" || echo "       [!] Request error, see $outfile"
}

# ---------------------------------------------------------------------------
# Main: iterate endpoints and roles
# ---------------------------------------------------------------------------
# We will test each endpoint as:
#   - guest (no cookies)
#   - user1 (if cookies exist)
#   - user2 (if cookies exist)
#   - admin (if cookies exist)
#
ROLES=("guest" "user1" "user2" "admin")

for ep in "${ENDPOINTS[@]}"; do
  # Parse the endpoint line
  IFS='|' read -r ep_id ep_method ep_path ep_params ep_expect_prot ep_expect_role <<< "$ep"
  ep_method="$(echo "$ep_method" | xargs)"   # trim spaces
  ep_path="$(echo "$ep_path" | xargs)"
  ep_params="$(echo "$ep_params" | xargs)"
  ep_expect_prot="$(echo "$ep_expect_prot" | xargs)"
  ep_expect_role="$(echo "$ep_expect_role" | xargs)"

  echo
  echo "==================================================================="
  echo "Endpoint $ep_id: $ep_method $ep_path"
  echo "  Params template: ${ep_params:-<none>}"
  echo "  Expect protection: $ep_expect_prot"
  echo "  Expect role:       $ep_expect_role"
  echo "==================================================================="

  for role in "${ROLES[@]}"; do
    do_request "$ep_id" "$ep_method" "$ep_path" "$ep_params" "$ep_expect_prot" "$ep_expect_role" "$role"
  done
done

echo
echo "[*] Done. Review access control behavior in: $OUT_DIR"
echo "    Compare responses for guest vs user vs admin vs user1/user2."
echo "    Look for:"
echo "      - guest seeing authenticated content"
echo "      - user seeing admin-only pages"
echo "      - user1 seeing user2's data (IDOR/horizontal issues)"
