#!/usr/bin/env bash
# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
#
# fire-line-audit.sh — verify no forbidden identifiers appear in source files.
# Scans src/ and examples/ only (not governance docs or this script itself).
# Run this before every commit and push.
# Usage: bash scripts/fire-line-audit.sh [repo-root]
#   repo-root defaults to the parent directory of this script.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

FORBIDDEN=(
  "progressLevel"
  "promoteLevel"
  "computeTrustScore"
  "behavioralScore"
  "adaptiveBudget"
  "optimizeBudget"
  "predictSpending"
  "detectAnomaly"
  "generateCounterfactual"
  "PersonalWorldModel"
  "MissionAlignment"
  "SocialTrust"
  "CognitiveLoop"
  "AttentionFilter"
  "GOVERNANCE_PIPELINE"
)

# Scan source and example code only — not governance docs or this script.
SEARCH_DIRS=(
  "${REPO_ROOT}/src"
  "${REPO_ROOT}/examples"
)

violations=0

echo "=== anomaly-sentinel fire-line audit ==="
echo "Repository root: ${REPO_ROOT}"
echo ""

for dir in "${SEARCH_DIRS[@]}"; do
  if [ ! -d "${dir}" ]; then
    continue
  fi
  for term in "${FORBIDDEN[@]}"; do
    matches=$(grep -r \
      --include="*.py" \
      --include="*.toml" \
      --include="*.md" \
      -l "${term}" "${dir}" 2>/dev/null || true)
    if [ -n "${matches}" ]; then
      echo "FIRE LINE VIOLATION: '${term}' found in:"
      echo "${matches}" | sed 's/^/  /'
      violations=$((violations + 1))
    fi
  done
done

echo "Scanned: ${SEARCH_DIRS[*]}"
echo ""

if [ "${violations}" -gt 0 ]; then
  echo "FAILED: ${violations} fire line violation(s) detected."
  exit 1
else
  echo "PASSED: No fire line violations found."
  exit 0
fi
