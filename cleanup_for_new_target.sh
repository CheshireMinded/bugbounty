#!/bin/bash
#
# cleanup_for_new_target.sh
#
# Cleans all data from previous target to prepare for testing a new target.
# This ensures no old target URLs or findings appear in the new report.
#
# Usage:
#   ./cleanup_for_new_target.sh
#

set -e

echo "=========================================="
echo "Cleaning Up for New Target"
echo "=========================================="
echo ""
echo "This will remove:"
echo "  - All test result directories"
echo "  - All screenshots"
echo "  - Old LaTeX auxiliary files"
echo "  - Generated PDFs"
echo ""
echo "WARNING: This will delete all test results and screenshots!"
read -p "Continue? (yes/no): " confirm

if [ "$confirm" != "yes" ]; then
    echo "Cancelled."
    exit 0
fi

cd "$(dirname "$0")"

# 1. Remove all test result directories
echo ""
echo "[1] Removing test result directories..."
find . -type d \( -name "*_results_*" -o -name "responses_*" \) ! -path "./venv/*" -exec rm -rf {} + 2>/dev/null || true
echo "  ✓ Removed all test result directories"

# 2. Remove all screenshots
echo ""
echo "[2] Removing screenshots..."
if [ -d "screenshots" ]; then
    rm -rf screenshots/*
    echo "  ✓ Cleared screenshots directory"
else
    mkdir -p screenshots
    echo "  ✓ Created empty screenshots directory"
fi

# 3. Remove LaTeX auxiliary files
echo ""
echo "[3] Removing LaTeX auxiliary files..."
rm -f *.aux *.log *.out *.toc 2>/dev/null || true
echo "  ✓ Removed LaTeX auxiliary files"

# 4. Remove generated PDFs
echo ""
echo "[4] Removing generated PDFs..."
rm -f Report_clean.pdf Report.pdf 2>/dev/null || true
echo "  ✓ Removed generated PDFs"

# 5. Check .env file
echo ""
echo "[5] Checking .env file..."
if [ -f ".env" ]; then
    echo "  Current .env contents:"
    echo "  --------------------"
    grep -E "^BASE_URL=|^EMAIL=" .env 2>/dev/null | sed 's/^/  /' || echo "  (no BASE_URL or EMAIL found)"
    echo ""
    echo "  Remember to update .env with your new target:"
    echo "    BASE_URL=http://new-target.com:3000"
    echo "    EMAIL=your-email@example.com"
else
    echo "  [!] .env file not found!"
    echo "  Create it from .env.example:"
    echo "    cp .env.example .env"
    echo "  Then edit .env with your new target URL and email"
fi

echo ""
echo "=========================================="
echo "Cleanup Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "  1. Update .env file with new target URL and email"
echo "  2. Run: ./run_tests_and_update.sh"
echo ""


