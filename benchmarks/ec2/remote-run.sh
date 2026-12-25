#!/usr/bin/env bash

#
# Copyright (c) 2026 The Latte Project
# SPDX-License-Identifier: MIT
#
# Runs on the EC2 instance, started by bench.sh. Unpacks the commit bench.sh sent as a git bundle, installs Latte and
# JDKs 21 and 25, runs run-benchmarks.sh (which builds the harness and each adapter), and leaves the results in
# ~/bench/export. Exits non-zero if a library failed.
#
# Usage: remote-run.sh <commit> [run-benchmarks.sh options]
#
# Files in ~/bench that bench.sh reads:
#   pid         this script's process id, while it runs
#   exit-code   this script's exit code, written when it ends
#   export/     the results JSON and its run conditions
#

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <commit> [run-benchmarks.sh options]" >&2
  exit 1
fi

COMMIT="$1"
shift

WORK="${HOME}/bench"
REPO="${WORK}/jwt"
EXPORT="${WORK}/export"

echo $$ >"${WORK}/pid"
trap 'echo $? >"${WORK}/exit-code"; rm -f "${WORK}/pid"' EXIT

step() {
  echo ""
  echo "=== [$(date -u +%H:%M:%S)] $* ==="
}

# --- Tools from first boot ---

step "Waiting for the first-boot package install"
# The exit code says how cloud-init as a whole went. What matters here is whether the tools are present.
cloud-init status --wait >/dev/null 2>&1 || true
for cmd in curl git jq; do
  command -v "${cmd}" >/dev/null || {
    echo "ERROR: [${cmd}] is not installed. See /var/log/cloud-init-output.log." >&2
    exit 1
  }
done

# --- Source ---

step "Unpacking commit [${COMMIT}]"
rm -rf "${REPO}" "${EXPORT}"
mkdir -p "${EXPORT}"
git init --quiet "${REPO}"
git -C "${REPO}" fetch --quiet "${WORK}/repo.bundle" HEAD
git -C "${REPO}" checkout --quiet --detach FETCH_HEAD

ACTUAL="$(git -C "${REPO}" rev-parse HEAD)"
if [[ "${ACTUAL}" != "${COMMIT}" ]]; then
  echo "ERROR: The bundle holds commit [${ACTUAL}], expected [${COMMIT}]." >&2
  exit 1
fi

# --- JDK and Latte ---
# The same steps as .github/workflows/test.yml.

step "Installing javaenv, Latte and JDKs 21 and 25"
export PATH="${HOME}/.local/bin:${PATH}"
curl -fsSL https://lattejava.org/javaenv/install | bash
curl -fsSL https://lattejava.org/cli/install | bash

# JDK 21 compiles the harness and most adapters. JDK 25 runs Latte and every benchmark.
javaenv install 21
javaenv install 25
JAVA_HOME="$(JAVAENV_VERSION=25 javaenv home)"
export JAVA_HOME
export PATH="${JAVA_HOME}/bin:${PATH}"
java -version

# The CI workflow writes this placeholder file before it builds. Nothing is published from here.
mkdir -p "${HOME}/.config/latte"
if [[ ! -f "${HOME}/.config/latte/config.properties" ]]; then
  cat >"${HOME}/.config/latte/config.properties" <<'CONFIG'
latteRepositoryS3AccessKeyID=unused
latteRepositoryS3SecretAccessKey=unused
latteRepositoryS3URL=https://unused.r2.cloudflarestorage.com
CONFIG
fi

# --- Benchmarks ---
# run-benchmarks.sh builds the harness and the adapters before it runs them.

step "Running the benchmarks: run-benchmarks.sh $*"
cd "${REPO}/benchmarks"
./run-benchmarks.sh "$@" 2>&1 | tee "${WORK}/suite.log"

# --- Export ---

step "Collecting the results"
FOUND=0
for file in results/*.json; do
  # The latest files are copies of the run's own files.
  if [[ -e "${file}" && "$(basename "${file}")" != latest.* ]]; then
    cp "${file}" "${EXPORT}/"
    echo "  ${file}"
    FOUND=1
  fi
done

if [[ "${FOUND}" -eq 0 ]]; then
  echo "ERROR: run-benchmarks.sh wrote no results file." >&2
  exit 1
fi

# run-benchmarks.sh carries on past a library whose measurement fails, and still exits 0. The results above are
# exported either way, but a run with gaps must not pass as a complete one.
if grep -E "measurement FAILED" "${WORK}/suite.log"; then
  echo "ERROR: The libraries above failed, so the results are incomplete." >&2
  exit 1
fi

step "Done"
