#!/usr/bin/env bash

#
# Copyright (c) 2026 The Latte Project
# SPDX-License-Identifier: MIT
#

# Use case: Publishing a labelled run keeps Latte in plain text and leaves no copy of the results behind.
set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/benchmarks"
cp update-benchmarks.sh run-conditions.jq BENCHMARKS.md "$work/benchmarks/"
cp ../README.md "$work/"
run="results/2026-12-18T20-20-26Z"
cp "$run.json" "$work/benchmarks/run.json"
jq 'del(.command)' "$run.conditions.json" > "$work/benchmarks/run.conditions.json"
cd "$work/benchmarks"
cp run.json missing.json
if ./update-benchmarks.sh missing.json; then
  exit 1
fi
./update-benchmarks.sh run.json
for report in BENCHMARKS.md ../README.md; do
  grep -Eq '^\| [0-9]+ \| latte-jwt \| .*100.0 % \|' "$report"
done

# A results file is required, and publishing leaves no copy of it behind.
if ./update-benchmarks.sh; then exit 1; fi
if [[ -e results ]]; then exit 1; fi

# The overall leaderboard compares with the leader and Latte like every other table.
grep -Fx '| # | Library | mean ops/sec | vs leader | vs latte-jwt |' BENCHMARKS.md

# Old results must distinguish a suggested command from a recorded invocation.
grep -Fx '| Setting | Value |' BENCHMARKS.md
grep -Fx 'The original command was not recorded. This example uses the available run settings.' BENCHMARKS.md
if grep -E '^\| .*\*\*(latte|Latte http|latte-jwt)\*\*' BENCHMARKS.md ../README.md; then exit 1; fi

# The machine, versions and cooldown read the same in the report and the root README.
for report in BENCHMARKS.md ../README.md; do
  grep -F 'MacBook Air, Apple M4, 10 cores, 24 GB RAM' "$report"
  grep -F 'waited for 57.6 °C or below before each library' "$report"
done
cp run.json paused.json
jq '.cooldown = {pauseS: 60}' run.conditions.json > paused.conditions.json
./update-benchmarks.sh paused.json
grep -Fx '| Cooldown | 60 s pause before each library |' BENCHMARKS.md
cp run.json uncooled.json
jq '.cooldown = null' run.conditions.json > uncooled.conditions.json
./update-benchmarks.sh uncooled.json
grep -Fx '| Cooldown | off |' BENCHMARKS.md
grep -F 'This run had no cooldown' BENCHMARKS.md ../README.md

# Preserve the exact command, including a shell-escaped argument.
command='./run-benchmarks.sh --label test\ run'
jq --arg cmd "$command" '.command = $cmd' run.conditions.json > recorded.json
mv recorded.json run.conditions.json
./update-benchmarks.sh run.json
grep -Fx "$command" BENCHMARKS.md
grep -Fx "$command" ../README.md
if grep -F 'original command was not recorded' BENCHMARKS.md; then exit 1; fi
