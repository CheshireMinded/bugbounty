#!/bin/bash
#
# compile_report.sh
# Compiles LaTeX report to PDF
#
# Usage:
#   ./compile_report.sh              # Compiles Report_clean.tex (default)
#   ./compile_report.sh Report.tex   # Compiles specific file
#

set -e  # Exit on error

# Determine which file to compile
if [ "$#" -eq 0 ]; then
    # Default to clean version
    LATEX_FILE="Report_clean.tex"
else
    LATEX_FILE="$1"
fi

# Check if file exists
if [ ! -f "$LATEX_FILE" ]; then
    echo "Error: File '$LATEX_FILE' not found!" >&2
    echo "Available LaTeX files:" >&2
    ls -1 *.tex 2>/dev/null || echo "  (none found)" >&2
    exit 1
fi

# Get base name without extension
BASENAME=$(basename "$LATEX_FILE" .tex)
PDF_FILE="${BASENAME}.pdf"

echo "=========================================="
echo "Compiling LaTeX Report to PDF"
echo "=========================================="
echo "Input file:  $LATEX_FILE"
echo "Output file: $PDF_FILE"
echo ""

# Check if pdflatex is available
if ! command -v pdflatex &> /dev/null; then
    echo "Error: pdflatex not found!" >&2
    echo "Install with: sudo apt-get install texlive-latex-base texlive-latex-extra" >&2
    exit 1
fi

# First compilation
echo "[1/2] Running pdflatex (first pass)..."
if pdflatex -interaction=nonstopmode "$LATEX_FILE" > /dev/null 2>&1; then
    echo "       ✓ First pass completed"
else
    echo "       [!] First pass had warnings (check ${BASENAME}.log)"
fi

# Second compilation (for references, TOC, etc.)
echo "[2/2] Running pdflatex (second pass for references)..."
if pdflatex -interaction=nonstopmode "$LATEX_FILE" > /dev/null 2>&1; then
    echo "       ✓ Second pass completed"
else
    echo "       [!] Second pass had warnings (check ${BASENAME}.log)"
fi

# Check if PDF was created
if [ -f "$PDF_FILE" ]; then
    PDF_SIZE=$(du -h "$PDF_FILE" | cut -f1)
    echo ""
    echo "=========================================="
    echo "✓ Success! PDF created: $PDF_FILE"
    echo "  File size: $PDF_SIZE"
    echo "=========================================="
    
    # Ask about cleaning auxiliary files
    echo ""
    read -p "Clean up auxiliary files (.aux, .log, .out)? [Y/n] " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]] || [[ -z $REPLY ]]; then
        rm -f "${BASENAME}.aux" "${BASENAME}.log" "${BASENAME}.out" "${BASENAME}.toc" 2>/dev/null
        echo "✓ Auxiliary files cleaned"
    fi
else
    echo ""
    echo "=========================================="
    echo "✗ Error: PDF was not created!"
    echo "=========================================="
    echo "Check ${BASENAME}.log for error messages"
    exit 1
fi

