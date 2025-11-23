#!/bin/bash
# take_screenshot.sh
#
# Enhanced manual screenshot capture for bug bounty testing
# Uses headless Chromium with improved rendering and wait times
#
# Usage:
#   ./take_screenshot.sh "http://target/url" output.png
#   ./take_screenshot.sh "http://target/url" output.png --wait 3000
#   ./take_screenshot.sh "http://target/url" output.png --full-page
#
# Compliance: Manual testing only - no automated scanners
#
set -e

URL="$1"
OUT="$2"
WAIT_TIME="${3:-2000}"  # Default 2 seconds wait
FULL_PAGE="${4:-false}"

if [ -z "$URL" ] || [ -z "$OUT" ]; then
  echo "Usage: $0 <url> <output.png> [--wait <ms>] [--full-page]"
  echo "Example: $0 http://target.com/page output.png"
  echo "Example: $0 http://target.com/page output.png --wait 5000"
  echo "Example: $0 http://target.com/page output.png --full-page"
  exit 1
fi

# Parse optional arguments
if [ "$3" = "--wait" ] && [ -n "$4" ]; then
    WAIT_TIME="$4"
    shift 2
fi

if [ "$3" = "--full-page" ] || [ "$4" = "--full-page" ]; then
    FULL_PAGE="true"
fi

# Ensure dir exists
DIRNAME=$(dirname "$OUT")
mkdir -p "$DIRNAME"

# Try chromium-browser first, fallback to chromium
if command -v chromium-browser &> /dev/null; then
    CHROMIUM="chromium-browser"
elif command -v chromium &> /dev/null; then
    CHROMIUM="chromium"
else
    echo "Error: chromium-browser or chromium not found" >&2
    echo "Install with: sudo apt install chromium-browser" >&2
    exit 1
fi

# Enhanced screenshot options for better quality and rendering
SCREENSHOT_OPTS=(
    --headless
    --disable-gpu
    --no-sandbox
    --disable-dev-shm-usage
    --window-size=1920,1080
    --hide-scrollbars
    --disable-web-security
    --disable-features=IsolateOrigins,site-per-process
    --run-all-compositor-stages-before-draw
    --virtual-time-budget="$WAIT_TIME"
    --screenshot="$OUT"
)

# Add full-page option if requested
if [ "$FULL_PAGE" = "true" ]; then
    # For full page, we need to use a different approach
    # Chromium doesn't have native full-page, so we'll use a large viewport
    SCREENSHOT_OPTS[4]="--window-size=1920,10000"
fi

# Take screenshot with enhanced options
$CHROMIUM "${SCREENSHOT_OPTS[@]}" "$URL" 2>/dev/null || {
    # Fallback to simpler options if enhanced fails
    echo "    [!] Enhanced screenshot failed, trying basic mode..." >&2
    $CHROMIUM \
        --headless \
        --disable-gpu \
        --no-sandbox \
        --window-size=1920,1080 \
        --screenshot="$OUT" \
        "$URL" \
        2>/dev/null || {
            echo "[!] Screenshot failed for $URL" >&2
            exit 1
        }
}

# Verify screenshot was created and has content
if [ -f "$OUT" ]; then
    # Check if file has content (not empty)
    if [ -s "$OUT" ]; then
        # Get file size for verification
        SIZE=$(stat -f%z "$OUT" 2>/dev/null || stat -c%s "$OUT" 2>/dev/null || echo "0")
        if [ "$SIZE" -gt 1000 ]; then
            echo "    Screenshot saved: $OUT (${SIZE} bytes)"
        else
            echo "    [!] Screenshot file is very small (${SIZE} bytes), may be invalid" >&2
        fi
    else
        echo "[!] Screenshot file is empty: $OUT" >&2
        exit 1
    fi
else
    echo "[!] Screenshot file not created: $OUT" >&2
    exit 1
fi


