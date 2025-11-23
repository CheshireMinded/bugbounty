#!/bin/bash
#
# cleanup_and_review.sh
# 
# Comprehensive cleanup and review script
# - Removes unused/redundant files
# - Organizes documentation
# - Checks for errors
# - Validates structure
#

set -e

echo "=========================================="
echo "Comprehensive Cleanup and Review"
echo "=========================================="
echo ""

cd "$(dirname "$0")"

# ============================================================================
# PHASE 1: IDENTIFY UNUSED FILES
# ============================================================================
echo "[Phase 1] Identifying unused/redundant files..."
echo ""

# Check for redundant cleanup scripts
echo "Cleanup scripts found:"
ls -1 cleanup*.sh 2>/dev/null | while read script; do
    echo "  - $script"
done
echo ""

# Check for empty directories
echo "Empty directories found:"
find . -type d -empty | grep -v venv | grep -v __pycache__ | grep -v ".git" | while read dir; do
    echo "  - $dir"
done
echo ""

# Check for old result directories
echo "Old result directories (will be cleaned by cleanup_old_results.sh):"
find . -type d -name "*_results_*" | wc -l | xargs echo "  Total:"
echo ""

# ============================================================================
# PHASE 2: VALIDATE STRUCTURE
# ============================================================================
echo "[Phase 2] Validating structure..."
echo ""

# Check for required files
REQUIRED_FILES=(
    "run_tests_and_update.sh"
    "update_latex_from_tests.py"
    "compile_report.sh"
    "compile_report_auto.sh"
    "Report_clean.tex"
    ".env.example"
)

missing=0
for file in "${REQUIRED_FILES[@]}"; do
    if [ -f "$file" ]; then
        echo "  ✓ $file"
    else
        echo "  ✗ MISSING: $file"
        missing=$((missing + 1))
    fi
done

if [ $missing -gt 0 ]; then
    echo ""
    echo "  [!] Warning: $missing required file(s) missing!"
else
    echo ""
    echo "  ✓ All required files present"
fi
echo ""

# ============================================================================
# PHASE 3: CHECK .env FILE
# ============================================================================
echo "[Phase 3] Checking .env configuration..."
echo ""

if [ -f ".env" ]; then
    echo "  ✓ .env file exists"
    
    # Check for required variables
    if grep -q "^BASE_URL=" .env; then
        BASE_URL=$(grep "^BASE_URL=" .env | cut -d'=' -f2)
        echo "  ✓ BASE_URL is set: $BASE_URL"
    else
        echo "  ✗ BASE_URL not found in .env"
    fi
    
    if grep -q "^EMAIL=" .env; then
        EMAIL=$(grep "^EMAIL=" .env | cut -d'=' -f2)
        echo "  ✓ EMAIL is set: $EMAIL"
    else
        echo "  ✗ EMAIL not found in .env"
    fi
else
    echo "  ✗ .env file not found"
    echo "     Create it from .env.example: cp .env.example .env"
fi
echo ""

# ============================================================================
# PHASE 4: CHECK DEPENDENCIES
# ============================================================================
echo "[Phase 4] Checking dependencies..."
echo ""

# Check for required commands
REQUIRED_CMDS=(
    "python3"
    "pdflatex"
    "curl"
    "chromium-browser:chromium"
)

for cmd in "${REQUIRED_CMDS[@]}"; do
    if [[ "$cmd" == *":"* ]]; then
        # Multiple options (e.g., chromium-browser:chromium)
        IFS=':' read -ra OPTIONS <<< "$cmd"
        found=0
        for opt in "${OPTIONS[@]}"; do
            if command -v "$opt" &> /dev/null; then
                echo "  ✓ $opt (found)"
                found=1
                break
            fi
        done
        if [ $found -eq 0 ]; then
            echo "  ✗ Missing: ${OPTIONS[0]} or ${OPTIONS[1]}"
        fi
    else
        if command -v "$cmd" &> /dev/null; then
            echo "  ✓ $cmd"
        else
            echo "  ✗ Missing: $cmd"
        fi
    fi
done
echo ""

# ============================================================================
# PHASE 5: CHECK SCRIPT ERRORS
# ============================================================================
echo "[Phase 5] Checking scripts for common errors..."
echo ""

# Check shell scripts for common issues
for script in *.sh section*/*.sh section*/*/*.sh; do
    if [ -f "$script" ] && [ -x "$script" ]; then
        # Check for shebang
        if ! head -1 "$script" | grep -q "^#!/"; then
            echo "  [!] $script: Missing shebang"
        fi
        
        # Check for set -e (error handling)
        if ! grep -q "set -e" "$script" 2>/dev/null; then
            echo "  [!] $script: Missing 'set -e' (error handling)"
        fi
    fi
done
echo ""

# ============================================================================
# PHASE 6: SUMMARY
# ============================================================================
echo "[Phase 6] Summary"
echo "=========================================="
echo ""
echo "Next steps:"
echo "  1. Review unused files listed above"
echo "  2. Run: ./cleanup_old_results.sh (to clean old test results)"
echo "  3. Fix any missing dependencies"
echo "  4. Fix any script errors"
echo ""
echo "To remove unused files, run with --clean flag:"
echo "  ./cleanup_and_review.sh --clean"
echo ""

# ============================================================================
# OPTIONAL CLEANUP
# ============================================================================
if [ "$1" == "--clean" ]; then
    echo "[Cleanup Mode] Removing unused files..."
    echo ""
    
    read -p "Remove empty directories? (y/N): " confirm
    if [ "$confirm" == "y" ] || [ "$confirm" == "Y" ]; then
        find . -type d -empty | grep -v venv | grep -v __pycache__ | grep -v ".git" | while read dir; do
            echo "  Removing: $dir"
            rmdir "$dir" 2>/dev/null || true
        done
    fi
    
    read -p "Remove old Report.odt? (y/N): " confirm
    if [ "$confirm" == "y" ] || [ "$confirm" == "Y" ]; then
        if [ -f "Report.odt" ]; then
            rm "Report.odt"
            echo "  ✓ Removed Report.odt"
        fi
    fi
    
    echo ""
    echo "✓ Cleanup complete"
fi

