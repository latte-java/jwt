#!/usr/bin/env bash

#
# Copyright (c) 2026 The Latte Project
# SPDX-License-Identifier: MIT
#

# Use case: Publishing a labelled run highlights Latte and saves the source alongside the reports.
set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/benchmarks"
cp update-benchmarks.sh BENCHMARKS.md "$work/benchmarks/"
cp ../README.md "$work/"
cp results/latest.json "$work/benchmarks/run.json"
cp results/latest.conditions.json "$work/benchmarks/run.conditions.json"
cd "$work/benchmarks"
mkdir results
echo "{}" > results/latest.json
cp run.conditions.json results/latest.conditions.json
cp run.json missing.json
if ./update-benchmarks.sh missing.json; then
  exit 1
fi
echo "{}" > results/latest.conditions.json
./update-benchmarks.sh run.json
cmp run.conditions.json results/latest.conditions.json
for report in BENCHMARKS.md ../README.md; do
  grep -Eq '^\| \*\*[0-9]+\*\* \| \*\*latte-jwt\*\* \| .*\*\*100.0 %\*\* \|' "$report"
  if grep -F '| latte-jwt |' "$report"; then exit 1; fi
done
cmp run.json results/latest.json
./update-benchmarks.sh
cmp run.json results/latest.json
