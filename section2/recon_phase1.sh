#!/bin/bash
#
# recon_phase1.sh
# 
# Phase 1: Reconnaissance (Manual, Non-Aggressive)
# This MUST run FIRST before any exploitation testing
#
# Usage:
#   ./recon_phase1.sh <BASE_URL> <EMAIL>
#
# Compliance: 100% manual, no scanners

set -e

BASE_URL="$1"
EMAIL="$2"

if [ -z "$BASE_URL" ] || [ -z "$EMAIL" ]; then
    echo "Usage: $0 <BASE_URL> <EMAIL>"
    exit 1
fi

# Extract hostname and protocol
if [[ "$BASE_URL" =~ ^https?://([^/]+) ]]; then
    HOST="${BASH_REMATCH[1]}"
    PROTO="${BASE_URL%%://*}"
else
    HOST="$BASE_URL"
    PROTO="http"
fi

# Remove port from hostname for ping
HOST_NO_PORT=$(echo "$HOST" | cut -d: -f1)

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RESULTS_DIR="recon_phase1_results_${TIMESTAMP}"
mkdir -p "$RESULTS_DIR"

echo "=========================================="
echo "Phase 1: Reconnaissance"
echo "=========================================="
echo "Target: $BASE_URL"
echo "Host: $HOST"
echo "Results: $RESULTS_DIR"
echo ""

# 1.1 Check if host is alive
echo "[1.1] Host Alive Check"
echo "----------------------"

# Ping check (if allowed)
if command -v ping &> /dev/null; then
    echo "  → Testing host connectivity (ping)..."
    ping -c 2 "$HOST_NO_PORT" > "$RESULTS_DIR/ping.txt" 2>&1 || true
    if [ -s "$RESULTS_DIR/ping.txt" ]; then
        echo "    ✓ Host is reachable"
    else
        echo "    [!] Host ping failed (may be filtered)"
    fi
fi

# HTTP HEAD request
echo "  → Testing HTTP response (HEAD)..."
curl -I -k -H "X-Candidate-Email: $EMAIL" "$BASE_URL" > "$RESULTS_DIR/head_response.txt" 2>&1 || true
if [ -s "$RESULTS_DIR/head_response.txt" ]; then
    echo "    ✓ HTTP HEAD successful"
    # Extract status code
    STATUS=$(head -1 "$RESULTS_DIR/head_response.txt" | grep -oE '[0-9]{3}' | head -1)
    echo "    Status: $STATUS"
fi

# Verbose curl for detailed info
echo "  → Testing HTTP response (verbose)..."
curl -v -k -H "X-Candidate-Email: $EMAIL" "$BASE_URL" > "$RESULTS_DIR/verbose_response.txt" 2>&1 || true

# Analyze responses
echo ""
echo "  Analyzing responses for:"
echo "    - Redirects"
echo "    - Status codes"
echo "    - Server headers"
echo "    - WAF/CDN fingerprints (Cloudflare, Akamai)"

# Check for WAF/CDN
if grep -qi "cloudflare" "$RESULTS_DIR/head_response.txt" "$RESULTS_DIR/verbose_response.txt" 2>/dev/null; then
    echo "    [!] Cloudflare detected"
fi
if grep -qi "akamai" "$RESULTS_DIR/head_response.txt" "$RESULTS_DIR/verbose_response.txt" 2>/dev/null; then
    echo "    [!] Akamai detected"
fi

echo ""

# 1.2 Port & Service Discovery (Manual, Single-Port)
# COMMENTED OUT: Port scanning is potentially out of scope for "web application only" testing
# This tests infrastructure (ports 80, 443, 8080, 8443, 3000, 8000, 8888) and TLS configuration
# which may be considered infrastructure testing rather than web application testing.
#
# echo "[1.2] Port & Service Discovery (Manual)"
# echo "----------------------------------------"
# echo "  → Testing common ports individually..."
#
# PORTS=(80 443 8080 8443 3000 8000 8888)
#
# for port in "${PORTS[@]}"; do
#     if [ "$PROTO" = "https" ] && [ "$port" = "443" ]; then
#         # HTTPS test
#         echo "    Testing port $port (HTTPS)..."
#         curl -I -k "https://$HOST_NO_PORT:$port" -H "X-Candidate-Email: $EMAIL" > "$RESULTS_DIR/port_${port}.txt" 2>&1 || true
#         
#         # TLS test
#         if command -v openssl &> /dev/null; then
#             echo "    Testing TLS on port $port..."
#             echo | openssl s_client -connect "$HOST_NO_PORT:$port" -servername "$HOST_NO_PORT" > "$RESULTS_DIR/tls_${port}.txt" 2>&1 || true
#         fi
#     else
#         # HTTP test
#         echo "    Testing port $port (HTTP)..."
#         curl -I -k "http://$HOST_NO_PORT:$port" -H "X-Candidate-Email: $EMAIL" > "$RESULTS_DIR/port_${port}.txt" 2>&1 || true
#     fi
#     
#     if [ -s "$RESULTS_DIR/port_${port}.txt" ]; then
#         STATUS=$(head -1 "$RESULTS_DIR/port_${port}.txt" | grep -oE '[0-9]{3}' | head -1)
#         if [ -n "$STATUS" ]; then
#             echo "      ✓ Port $port responds (Status: $STATUS)"
#         fi
#     fi
# done
#
# echo ""

echo "[1.2] Port & Service Discovery - SKIPPED (out of scope for web application only)"
echo "----------------------------------------"
echo "  → Port scanning and TLS analysis skipped (infrastructure testing, not web app)"
echo ""

# 1.3 Manual Tech Fingerprinting
echo "[1.3] Tech Fingerprinting (Passive)"
echo "------------------------------------"

# Get full HTML
echo "  → Fetching homepage for analysis..."
curl -s -k -H "X-Candidate-Email: $EMAIL" "$BASE_URL" > "$RESULTS_DIR/homepage.html" 2>&1 || true

# Check HTML comments for version info
echo "  → Checking HTML comments for version info..."
grep -i "version\|powered by\|framework\|cms" "$RESULTS_DIR/homepage.html" > "$RESULTS_DIR/html_comments.txt" 2>&1 || true
if [ -s "$RESULTS_DIR/html_comments.txt" ]; then
    echo "    ✓ Found version/framework hints:"
    head -5 "$RESULTS_DIR/html_comments.txt" | sed 's/^/      /'
fi

# Check cookies
echo "  → Checking cookies..."
grep -i "set-cookie" "$RESULTS_DIR/head_response.txt" "$RESULTS_DIR/verbose_response.txt" > "$RESULTS_DIR/cookies.txt" 2>&1 || true
if [ -s "$RESULTS_DIR/cookies.txt" ]; then
    echo "    ✓ Cookies found:"
    head -5 "$RESULTS_DIR/cookies.txt" | sed 's/^/      /'
fi

# Check server headers
echo "  → Analyzing server headers..."
grep -iE "server:|x-powered-by:|x-aspnet-version:" "$RESULTS_DIR/head_response.txt" "$RESULTS_DIR/verbose_response.txt" > "$RESULTS_DIR/server_headers.txt" 2>&1 || true
if [ -s "$RESULTS_DIR/server_headers.txt" ]; then
    echo "    ✓ Server headers:"
    cat "$RESULTS_DIR/server_headers.txt" | sed 's/^/      /'
fi

# Extract JS files for analysis
echo "  → Extracting JavaScript file references..."
grep -oE 'src=["'\'']([^"'\'']*\.js[^"'\'']*)["'\'']' "$RESULTS_DIR/homepage.html" | sed 's/.*["'\'']\(.*\)["'\''].*/\1/' > "$RESULTS_DIR/js_files.txt" 2>&1 || true
if [ -s "$RESULTS_DIR/js_files.txt" ]; then
    JS_COUNT=$(wc -l < "$RESULTS_DIR/js_files.txt")
    echo "    ✓ Found $JS_COUNT JavaScript file(s)"
    echo "    Files will be analyzed in Phase 1.4"
fi

echo ""

# 1.4 Parameter Mapping (via existing modules)
echo "[1.4] Parameter & Endpoint Mapping"
echo "-----------------------------------"
echo "  → This will be done via parameter extraction and JS recon modules"
echo "  → Results will inform Phase 2 testing"
echo ""

# Save summary
cat > "$RESULTS_DIR/recon_summary.json" << EOF
{
  "timestamp": "$TIMESTAMP",
  "base_url": "$BASE_URL",
  "host": "$HOST",
  "protocol": "$PROTO",
  "phase": "Phase 1: Reconnaissance",
  "status": "completed",
  "files": {
    "ping": "ping.txt",
    "head_response": "head_response.txt",
    "verbose_response": "verbose_response.txt",
    "homepage": "homepage.html",
    "html_comments": "html_comments.txt",
    "cookies": "cookies.txt",
    "server_headers": "server_headers.txt",
    "js_files": "js_files.txt"
  }
}
EOF

echo "✓ Phase 1 Reconnaissance complete"
echo "  Results saved to: $RESULTS_DIR"
echo ""


