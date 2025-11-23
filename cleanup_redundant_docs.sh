#!/bin/bash
# Remove redundant/outdated documentation files

set -e

echo "Removing redundant documentation files..."

# List of files to remove
FILES=(
    "AUTO_UPDATE_GUIDE.md"
    "COMPILE_INSTRUCTIONS.md"
    "HOW_TO_UPDATE_ODT.md"
    "LATEX_CONVERSION_GUIDE.md"
    "CLEANUP_SUMMARY.md"
    "REVIEW_FEEDBACK.md"
    "REPORT_ODT_REVIEW.md"
    "FINDING_TEMPLATE.md"
    "HOW_TO_REVIEW_REPORT.md"
    "SCREENSHOT_INTEGRATION.md"
    "TECHNIQUE_FIXES_SUMMARY.md"
    "TECHNIQUE_COVERAGE_ANALYSIS.md"
    "TESTING_STATUS.md"
    "OWASP_TOP10_COVERAGE.md"
    "section3/Professional_Testing_Evident.MD"
    "section3/access_control_matrix.MD"
    "section3/endpoint_inv_matrix.MD"
    "section3/fileinclusion.MD"
    "section3/Master_Vulnerability_Matrix.MD"
    "section4/generate_section4.MD"
    "section4/Professional_Testing_Evidence.MD"
)

for file in "${FILES[@]}"; do
    if [ -f "$file" ]; then
        echo "  Removing: $file"
        rm "$file"
    fi
done

echo "✓ Cleanup complete"
