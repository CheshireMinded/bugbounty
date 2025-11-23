#!/bin/bash
# Cleanup script - removes temporary and unnecessary files

set -e

echo "Cleaning up unnecessary files..."
echo ""

# LaTeX auxiliary files (can be regenerated)
echo "Removing LaTeX auxiliary files..."
rm -f *.aux *.log *.out *.toc 2>/dev/null
echo "  ✓ Removed .aux, .log, .out, .toc files"

# Lock files
echo "Removing lock files..."
rm -f .~lock* 2>/dev/null
echo "  ✓ Removed lock files"

# Generated PDFs (can be regenerated)
echo "Removing generated PDFs (can be regenerated)..."
rm -f Report.pdf Report_clean.pdf 2>/dev/null
echo "  ✓ Removed PDF files"

# Old/direct pandoc conversion (we have Report_clean.tex)
echo "Removing old LaTeX conversion..."
rm -f Report.tex 2>/dev/null
echo "  ✓ Removed Report.tex (using Report_clean.tex instead)"

# Replaced scripts
echo "Removing replaced scripts..."
rm -f generate_findings_for_odt.py 2>/dev/null
echo "  ✓ Removed generate_findings_for_odt.py (replaced by update_latex_from_tests.py)"

# Optional: Review/feedback docs (keep for now, but can remove)
# Uncomment if you want to remove review docs:
# rm -f REVIEW_FEEDBACK.md REPORT_ODT_REVIEW.md TESTING_STATUS.md 2>/dev/null

echo ""
echo "Cleanup complete!"
echo ""
echo "Remaining essential files:"
echo "  - Report.odt (original)"
echo "  - Report_clean.tex (main LaTeX report)"
echo "  - update_latex_from_tests.py (update script)"
echo "  - compile_report.sh (compilation script)"
echo "  - run_tests_and_update.sh (workflow script)"
echo "  - section3/ (test scripts)"
echo "  - Documentation files (*.md)"
