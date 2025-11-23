#!/bin/bash
# safe_rfi_tests.sh
#
# Remote File Inclusion (RFI) Testing Module
# Integrates all RFI testing phases into a single safe workflow
#
# Based on Bug Bounty Bootcamp principles:
# - Manual testing only
# - No automated scanners
# - Safe, controlled exploitation
# - Professional reporting

set -e

BASE_URL="${1:-${BASE_URL}}"
EMAIL="${2:-${EMAIL}}"

if [ -z "$BASE_URL" ]; then
    echo "Usage: $0 <BASE_URL> [EMAIL]"
    echo "Or set BASE_URL and EMAIL environment variables"
    exit 1
fi

# Strip fragment from URL if present
BASE_URL="${BASE_URL%#*}"

echo "============================================================"
echo "RFI Testing Module"
echo "============================================================"
echo "Target: $BASE_URL"
echo "Email: $EMAIL"
echo ""

cd "$(dirname "$0")"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RFI_DIR="rfi"

# Phase 1: Detection
if [ -d "rfi" ] && [ -f "rfi/rfi_detect.py" ]; then
    echo "[*] Phase 1: RFI Parameter Discovery"
    cd rfi
    python3 rfi_detect.py "$BASE_URL" 2>&1 | head -30
    cd ..
    echo ""
fi

# Phase 2: Covert Probing
if [ -d "rfi" ] && [ -f "rfi/rfi_probing.py" ]; then
    echo "[*] Phase 2: Covert RFI Probing"
    cd rfi
    
    # Find latest discovery results
    DISCOVERY_FILE=$(ls -t ../rfi_detect_results_*/rfi_discovery.json 2>/dev/null | head -1)
    if [ -n "$DISCOVERY_FILE" ]; then
        python3 rfi_probing.py "$BASE_URL" "$DISCOVERY_FILE" 2>&1 | head -30
    else
        python3 rfi_probing.py "$BASE_URL" 2>&1 | head -30
    fi
    
    cd ..
    echo ""
fi

# Phase 3: Safe Validation (optional - requires network setup)
# Uncomment if you want to run external file-fetch validation
# if [ -d "rfi" ] && [ -f "rfi/safe_rfi_validation.py" ]; then
#     echo "[*] Phase 3: Safe RFI Validation (External File-Fetch)"
#     cd rfi
#     
#     PROBE_FILE=$(ls -t ../rfi_probe_results_*/rfi_probe_summary.json 2>/dev/null | head -1)
#     if [ -n "$PROBE_FILE" ]; then
#         python3 safe_rfi_validation.py "$BASE_URL" "$PROBE_FILE" 2>&1 | head -30
#     fi
#     
#     cd ..
#     echo ""
# fi

# Phase 4: Interpreter Profiling
if [ -d "rfi" ] && [ -f "rfi/interpreter_profile.py" ]; then
    echo "[*] Phase 4: Interpreter Behavior Profiling"
    cd rfi
    
    PROBE_FILE=$(ls -t ../rfi_probe_results_*/rfi_probe_summary.json 2>/dev/null | head -1)
    if [ -n "$PROBE_FILE" ]; then
        python3 interpreter_profile.py "$BASE_URL" "$PROBE_FILE" 2>&1 | head -30
    else
        python3 interpreter_profile.py "$BASE_URL" 2>&1 | head -30
    fi
    
    cd ..
    echo ""
fi

echo "[✓] RFI testing complete"
echo ""
echo "Results saved in:"
echo "  - rfi_detect_results_*"
echo "  - rfi_probe_results_*"
echo "  - interpreter_profile_results_*"
echo ""

