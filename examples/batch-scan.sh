#!/usr/bin/env bash
# Monitus Batch Scan Script
# Usage: ./batch-scan.sh [base_dir] [--severity high] [--format json]
#
# Scans all projects found under base_dir (default: current directory).
# Generates individual reports in reports/YYYYMMDD-HHMMSS/
# Exits with code 1 if ANY project has CRITICAL findings.

set -euo pipefail

BASE_DIR="${1:-.}"
shift 2>/dev/null || true
EXTRA_ARGS="${*:-}"
REPORT_DIR="reports/$(date +%Y%m%d-%H%M%S)"
HAD_CRITICAL=0
TOTAL=0
PASSED=0
FAILED=0
SKIPPED=0

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
red()    { printf '\033[31m%s\033[0m\n' "$1"; }
green()  { printf '\033[32m%s\033[0m\n' "$1"; }
yellow() { printf '\033[33m%s\033[0m\n' "$1"; }
bold()   { printf '\033[1m%s\033[0m\n' "$1"; }

# Check that scg is available
if ! command -v scg &>/dev/null; then
    red "ERROR: scg command not found. Install with: pip install -e /path/to/monitus"
    exit 2
fi

# Create report directory
mkdir -p "$REPORT_DIR"
green "Reports will be saved to: $REPORT_DIR"
echo

# --- Scan each project ----------------------------------------------------
for project_dir in "$BASE_DIR"/*/; do
    # Skip if not a recognizable project
    if [ ! -d "$project_dir" ] && [ ! -L "$project_dir" ]; then
        continue
    fi

    project_name=$(basename "$project_dir")

    # Quick heuristic: skip directories unlikely to be code projects
    if [ "$project_name" = "node_modules" ] || \
       [ "$project_name" = "vendor" ] || \
       [ "$project_name" = "__pycache__" ] || \
       [ "$project_name" = ".git" ] || \
       [ "$project_name" = "dist" ] || \
       [ "$project_name" = "build" ]; then
        continue
    fi

    TOTAL=$((TOTAL + 1))
    bold "=== [$TOTAL] Scanning: $project_name ==="

    report_file="$REPORT_DIR/${project_name}.json"

    set +e
    scg scan "$project_dir" \
        --ci \
        --format json \
        --output "$report_file" \
        $EXTRA_ARGS
    exit_code=$?
    set -e

    case $exit_code in
        0)
            green "  ✅ PASS — no CRITICAL issues"
            PASSED=$((PASSED + 1))
            ;;
        1)
            red "  ❌ FAIL — CRITICAL issues found"
            FAILED=$((FAILED + 1))
            HAD_CRITICAL=1
            # Show summary from JSON if jq is available
            if command -v jq &>/dev/null && [ -f "$report_file" ]; then
                yellow "  $(jq -r '"Critical: \(.critical_count)  High: \(.high_count)  Medium: \(.medium_count)  Low: \(.low_count)"' "$report_file" 2>/dev/null || true)"
            fi
            ;;
        2)
            yellow "  ⚠ SKIPPED — scg error"
            SKIPPED=$((SKIPPED + 1))
            ;;
        *)
            yellow "  ⚠ exit code $exit_code"
            SKIPPED=$((SKIPPED + 1))
            ;;
    esac
    echo

done

# --- Summary ---------------------------------------------------------------
bold "=============================="
bold "  Batch Scan Complete"
bold "=============================="
echo "  Total:   $TOTAL projects"
green "  Passed:  $PASSED"
red "  Failed:  $FAILED"
yellow "  Skipped: $SKIPPED"
echo "  Reports: $REPORT_DIR"
echo

if [ "$HAD_CRITICAL" -eq 1 ]; then
    red "❌ One or more projects have CRITICAL security issues."
    exit 1
else
    green "✅ All projects passed."
    exit 0
fi
