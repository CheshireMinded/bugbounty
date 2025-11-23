#!/bin/bash
#
# capture_screenshot.sh
# 
# Helper script to capture screenshots during test execution
# Called by test scripts when vulnerabilities are detected
#
# Usage:
#   ./capture_screenshot.sh <url> <output_path> [description]
#
# Example:
#   ./capture_screenshot.sh "http://target.com/search?q=test" "screenshots/cmdi_F1.png" "Command injection test"
#

set -e

URL="$1"
OUTPUT="$2"
DESC="${3:-}"

if [ -z "$URL" ] || [ -z "$OUTPUT" ]; then
    echo "Usage: $0 <url> <output_path> [description]" >&2
    exit 1
fi

# Ensure screenshot directory exists
mkdir -p "$(dirname "$OUTPUT")"

# Use the main screenshot script
if [ -f "./take_screenshot.sh" ]; then
    ./take_screenshot.sh "$URL" "$OUTPUT" --wait 2000
    if [ -f "$OUTPUT" ] && [ -s "$OUTPUT" ]; then
        if [ -n "$DESC" ]; then
            echo "  [screenshot] $DESC -> $OUTPUT"
        else
            echo "  [screenshot] $OUTPUT"
        fi
        exit 0
    fi
fi

echo "  [!] Screenshot capture failed for $URL" >&2
exit 1


