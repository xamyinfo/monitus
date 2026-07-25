#!/usr/bin/env bash
# Monitus Pre-Commit Hook
# ==================================
#
# Blocks commits that introduce CRITICAL security findings.
# HIGH findings produce a warning but do not block.
#
# Installation:
#   cp examples/pre-commit-hook.sh .git/hooks/pre-commit
#   chmod +x .git/hooks/pre-commit
#
# Or via the pre-commit framework (.pre-commit-config.yaml):
#   repos:
#     - repo: local
#       hooks:
#         - id: scg-scan
#           name: Monitus Scan
#           entry: examples/pre-commit-hook.sh
#           language: script
#           pass_filenames: false

set -euo pipefail

SCG=$(command -v scg 2>/dev/null || true)

if [ -z "$SCG" ]; then
    echo "⚠  scg not found in PATH — skipping security scan"
    exit 0
fi

red()    { printf '\033[31m%s\033[0m\n' "$1" >&2; }
green()  { printf '\033[32m%s\033[0m\n' "$1" >&2; }
yellow() { printf '\033[33m%s\033[0m\n' "$1" >&2; }

TEMP_REPORT=$(mktemp /tmp/scg-precommit-XXXXXX.json)
trap 'rm -f "$TEMP_REPORT"' EXIT

echo ""
green "🔒 Monitus — pre-commit security scan"
echo ""

set +e
scg scan . \
    --ci \
    --no-ai \
    --format json \
    --severity high \
    --output "$TEMP_REPORT"
EXIT_CODE=$?
set -e

if [ $EXIT_CODE -eq 1 ]; then
    echo ""
    red "❌ CRITICAL security issues found!"
    red "   Commit blocked. Fix the issues or run:"
    red "   scg scan . --severity critical"
    echo ""
    if command -v jq &>/dev/null && [ -s "$TEMP_REPORT" ]; then
        jq -r '
            .findings[]? |
            select(.severity == "critical") |
            "   [CRITICAL] \(.title)\n     File: \(.file_path):\(.line_start)\n     \(.recommendation)\n"
        ' "$TEMP_REPORT" 2>/dev/null || true
    fi
    exit 1
elif [ $EXIT_CODE -eq 0 ]; then
    green "✅ No CRITICAL or HIGH issues — commit allowed."
else
    yellow "⚠  scg exited with code $EXIT_CODE — allowing commit (scan may have failed)"
fi

exit 0
