#!/bin/bash
#
# compile_report_auto.sh
# Automatically compiles LaTeX to PDF and cleans up (non-interactive)
#
# Usage:
#   ./compile_report_auto.sh              # Compiles Report_clean.tex
#   ./compile_report_auto.sh Report.tex  # Compiles specific file
#

set -e

# Determine which file to compile
LATEX_FILE="${1:-Report_clean.tex}"

# Check if file exists
if [ ! -f "$LATEX_FILE" ]; then
    echo "Error: File '$LATEX_FILE' not found!" >&2
    exit 1
fi

# Get base name
BASENAME=$(basename "$LATEX_FILE" .tex)
PDF_FILE="${BASENAME}.pdf"

echo "Compiling $LATEX_FILE to PDF..."

# Compile (run twice for references)
pdflatex -interaction=nonstopmode "$LATEX_FILE" > /dev/null 2>&1 || true
pdflatex -interaction=nonstopmode "$LATEX_FILE" > /dev/null 2>&1 || true

# Clean up auxiliary files
rm -f "${BASENAME}.aux" "${BASENAME}.log" "${BASENAME}.out" "${BASENAME}.toc" 2>/dev/null

# Check result
if [ -f "$PDF_FILE" ]; then
    echo "✓ PDF created: $PDF_FILE"
    exit 0
else
    echo "✗ Error: PDF not created. Check ${BASENAME}.log"
    exit 1
fi

