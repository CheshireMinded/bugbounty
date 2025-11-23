#!/bin/bash
#
# cleanup_old_results.sh
# 
# Removes old test result directories to keep the workspace clean
# Keeps only the most recent result directory for each test type
#

set -e

echo "=========================================="
echo "Cleaning Old Test Results"
echo "=========================================="
echo ""

cd "$(dirname "$0")"

# Find all result directories
RESULT_DIRS=$(find . -type d -name "*_results_*" | grep -v venv | sort)

if [ -z "$RESULT_DIRS" ]; then
    echo "No result directories found."
    exit 0
fi

# Group by prefix (e.g., "cmdi_results_", "fi_results_")
declare -A latest_dirs

for dir in $RESULT_DIRS; do
    # Extract prefix (e.g., "cmdi_results_" from "cmdi_results_20251122_122743")
    prefix=$(echo "$dir" | sed 's|.*/\([^/]*_results_\).*|\1|')
    
    # Keep track of latest directory for each prefix
    if [ -z "${latest_dirs[$prefix]}" ] || [ "$dir" -nt "${latest_dirs[$prefix]}" ]; then
        latest_dirs[$prefix]="$dir"
    fi
done

# Count directories to delete
total_dirs=0
to_delete=0

for dir in $RESULT_DIRS; do
    total_dirs=$((total_dirs + 1))
    prefix=$(echo "$dir" | sed 's|.*/\([^/]*_results_\).*|\1|')
    
    if [ "$dir" != "${latest_dirs[$prefix]}" ]; then
        to_delete=$((to_delete + 1))
    fi
done

if [ $to_delete -eq 0 ]; then
    echo "No old result directories to clean (only latest results exist)."
    exit 0
fi

echo "Found $total_dirs result directories"
echo "Will keep latest directory for each test type"
echo "Will delete $to_delete old directories"
echo ""
read -p "Continue? (y/N): " confirm

if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
    echo "Cancelled."
    exit 0
fi

echo ""
echo "Deleting old result directories..."

deleted=0
for dir in $RESULT_DIRS; do
    prefix=$(echo "$dir" | sed 's|.*/\([^/]*_results_\).*|\1|')
    
    if [ "$dir" != "${latest_dirs[$prefix]}" ]; then
        echo "  Deleting: $dir"
        rm -rf "$dir"
        deleted=$((deleted + 1))
    else
        echo "  Keeping:  $dir (latest)"
    fi
done

echo ""
echo "✓ Deleted $deleted old result directories"
echo "✓ Kept latest directories for each test type"




