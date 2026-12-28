#!/usr/bin/env bash
# Copyright (c) 2026, The Latte Project. License: MIT.
set -euo pipefail

# ── locate repo + benchmarks dir
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
REPO_ROOT="$( cd "${SCRIPT_DIR}/.." && pwd )"
BENCH_DIR="${SCRIPT_DIR}"
RESULTS_DIR="${BENCH_DIR}/results"
FIXTURES_DIR="${BENCH_DIR}/fixtures"
mkdir -p "${RESULTS_DIR}"

# ── defaults (override via CLI)
LIBRARIES=""
ALGORITHMS=""
OPERATIONS=""
LABEL=""
DURATION=""
QUICK=0
NO_BUILD=0
DO_UPDATE=0
PROFILES=()
INCLUDE=""
COOLDOWN=0
COOLDOWN_PAUSE_S=60

usage() {
  cat <<'EOF'
Usage: run-benchmarks.sh [options]

  --libraries  <list>   Subset of libraries (comma-separated)
  --algorithms <list>   Subset of algorithms (comma-separated)
  --operations <list>   Subset of operations (comma-separated)
  --label      <name>   Appended to results filename
  --duration   <time>   Shortcut: sets warmup-time AND measurement-time (e.g. 5s)
  --quick               Preset: 5s warmup, 5s measurement, 1 fork
  --no-build            Skip 'latte int' and the adapter builds, reuse existing JARs
  --cooldown            Before each library, wait until the CPU is back within 2°C of its
                        temperature before the build, so run order gives no library an edge.
                        On Linux it pauses 60s before each one instead.
                        Strongly recommended for any run you compare or publish.
  --cooldown-pause <s>  Seconds --cooldown pauses on Linux (default: 60)
  --update              Run update-benchmarks.sh after the run completes
  --profile    <name>   Enable a JMH profiler. Repeatable: --profile gc --profile stack.
                        Common choices: gc (allocation rate / B-per-op), stack (sampled
                        stack profiling), safepoints, perf (Linux), async-profiler
                        (Linux/macOS, requires async-profiler installed).
  --include    <regex>  Restrict to benchmarks matching this JMH include pattern (e.g.
                        'hs256_decode_verify_validate$'). Useful when profiling a single op.
  -h, --help            This message
EOF
}

# Prints the version a library's project.latte pins. For latte-jwt that is the version of the current tree, from the
# root project.latte. Args: $1=library
library_version() {
  local file="${BENCH_DIR}/vendors/$1/project.latte" variable
  case "$1" in
    auth0-java-jwt)  variable=auth0Version ;;
    fusionauth-jwt)  variable=fusionAuthVersion ;;
    jjwt)            variable=jjwtVersion ;;
    jose4j)          variable=jose4jVersion ;;
    nimbus-jose-jwt) variable=nimbusVersion ;;
    vertx-auth-jwt)  variable=vertxVersion ;;
    latte-jwt)       sed -n 's/.*name: "jwt", version: "\([^"]*\)".*/\1/p' "${REPO_ROOT}/project.latte"; return ;;
    *)               return ;;
  esac
  sed -n "s/^${variable} *= *\"\([^\"]*\)\".*/\1/p" "${file}"
}

# Writes the run-conditions sidecar. Its fields match the http and json results files, so run-conditions.jq reads all
# three. Args: $1=output file
capture_run_conditions() {
  local os arch cores cpu ram model os_version thermal="" governor="" versions="{}" version dirty=false lib
  os="$(uname -s)"
  arch="$(uname -m)"
  cores="$(getconf _NPROCESSORS_ONLN)"
  if [[ "${os}" == "Darwin" ]]; then
    cpu="$(sysctl -n machdep.cpu.brand_string)"
    ram="$(( $(sysctl -n hw.memsize) / 1073741824 ))"
    model="$(system_profiler SPHardwareDataType 2>/dev/null | sed -n 's/.*Model Name: *//p')"
    os_version="$(sw_vers -productName) $(sw_vers -productVersion)"
    thermal="$(pmset -g therm 2>/dev/null || true)"
  else
    cpu="$(lscpu | sed -n 's/^Model name: *//p' | head -1)"
    ram="$(( $(awk '/MemTotal/ { print $2 }' /proc/meminfo) / 1048576 ))"
    model="$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || echo unknown)"
    os_version="$(. /etc/os-release && echo "${PRETTY_NAME}")"
    governor="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || true)"
  fi
  for lib in "${LIBS_ARRAY[@]}"; do
    version="$(library_version "${lib}")"
    [[ -z "${version}" ]] || versions="$(jq -c --arg l "${lib}" --arg v "${version}" '.[$l] = $v' <<< "${versions}")"
  done
  if [[ -n "$(git -C "${REPO_ROOT}" status --porcelain --untracked-files=no 2>/dev/null)" ]]; then
    dirty=true
  fi

  jq -n \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg command "${RUN_COMMAND}" \
    --arg os "${os}" --arg arch "${arch}" --arg osVersion "${os_version}" \
    --arg machineModel "${model}" --arg cpuModel "${cpu}" --argjson cpuCores "${cores}" --argjson ramGB "${ram}" \
    --arg javaVersion "$(java -version 2>&1 | head -1)" \
    --arg thermal "${thermal}" --arg governor "${governor}" \
    --arg jmhVersion "$(jq -r '.[0].jmhVersion' "${MERGED}")" --arg jmhArgs "${JMH_ARGS[*]}" \
    --argjson libraryVersions "${versions}" \
    --arg gitCommit "$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)" --argjson gitDirty "${dirty}" \
    --argjson cooldown "${COOLDOWN}" --argjson cooldownPause "${COOLDOWN_PAUSE_S}" \
    --arg cooldownLimit "${COOLDOWN_LIMIT_C}" --argjson cooldownLibraries "${COOLDOWN_JSON}" \
    '{
      timestamp: $timestamp,
      command: $command,
      system: ({
        os: $os, arch: $arch, osVersion: $osVersion, machineModel: $machineModel,
        cpuModel: $cpuModel, cpuCores: $cpuCores, ramGB: $ramGB, javaVersion: $javaVersion
      } + (if $thermal == "" then {} else { thermal: $thermal } end)
        + (if $governor == "" then {} else { cpufreqGovernor: $governor } end)),
      tools: { jmhVersion: $jmhVersion, jmhArgs: $jmhArgs, libraryVersions: $libraryVersions },
      git: { commit: $gitCommit, dirty: $gitDirty },
      cooldown: (if $cooldown == 0 then null
                 elif $cooldownLimit == "" then { pauseS: $cooldownPause }
                 else { limitC: ($cooldownLimit | tonumber), libraries: $cooldownLibraries } end)
    }' > "$1"
}

# Prints the hottest CPU die temperature in °C, or nothing when it can't be read. macOS on Apple Silicon only: it runs
# thermal/cpu-temp.swift, compiled into thermal/build/ when the source is newer than the binary.
cpu_temp() {
  local src="${BENCH_DIR}/thermal/cpu-temp.swift" tool="${BENCH_DIR}/thermal/build/cpu-temp"
  if [[ ! "${tool}" -nt "${src}" ]]; then
    mkdir -p "$(dirname "${tool}")"
    swiftc -O -o "${tool}" "${src}" >/dev/null 2>&1 || return 0
  fi
  "${tool}" 2>/dev/null || true
}

# On macOS, waits until the CPU is back at or below COOLDOWN_LIMIT_C, for at most COOLDOWN_MAX_S, and records the
# temperature the library starts at in COOLDOWN_JSON. Elsewhere, pauses for COOLDOWN_PAUSE_S.
cooldown() {
  local lib="$1" start="${SECONDS}" temp
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "    cooldown: pausing ${COOLDOWN_PAUSE_S}s"
    sleep "${COOLDOWN_PAUSE_S}"
    return
  fi
  temp="$(cpu_temp)"
  while awk -v t="${temp}" -v limit="${COOLDOWN_LIMIT_C}" 'BEGIN { exit !(t > limit) }'; do
    if (( SECONDS - start >= COOLDOWN_MAX_S )); then
      echo "    cooldown: still ${temp}°C after $(( SECONDS - start ))s, starting anyway" >&2
      break
    fi
    sleep 15
    temp="$(cpu_temp)"
  done
  echo "    cooldown: ${temp}°C after $(( SECONDS - start ))s"
  COOLDOWN_JSON="$(jq -c --arg l "${lib}" --arg t "${temp}" --argjson w "$(( SECONDS - start ))" \
    '. + [{library: $l, startC: ($t | if . == "" then null else tonumber end), waitedS: $w}]' <<< "${COOLDOWN_JSON}")"
}

# ── arg parsing
# The options this run was started with, recorded in the results so the report can show how to reproduce it.
RUN_COMMAND="./run-benchmarks.sh"
for arg in "$@"; do
  # Quote only what the shell would change. %q alone also escapes the commas in a list.
  [[ "${arg}" =~ ^[A-Za-z0-9_,./:=-]+$ ]] || printf -v arg '%q' "${arg}"
  RUN_COMMAND+=" ${arg}"
done
while [[ $# -gt 0 ]]; do
  case "$1" in
    --libraries)  LIBRARIES="$2";  shift 2 ;;
    --algorithms) ALGORITHMS="$2"; shift 2 ;;
    --operations) OPERATIONS="$2"; shift 2 ;;
    --label)      LABEL="$2";      shift 2 ;;
    --duration)   DURATION="$2";   shift 2 ;;
    --quick)      QUICK=1;         shift   ;;
    --no-build)   NO_BUILD=1;      shift   ;;
    --cooldown)   COOLDOWN=1;      shift   ;;
    --cooldown-pause) COOLDOWN_PAUSE_S="$2"; shift 2 ;;
    --update)     DO_UPDATE=1;     shift   ;;
    --profile)    PROFILES+=("$2"); shift 2 ;;
    --include)    INCLUDE="$2";    shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ ! "${COOLDOWN_PAUSE_S}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --cooldown-pause takes a whole number of seconds, not [${COOLDOWN_PAUSE_S}]." >&2
  exit 1
fi
if [[ "${COOLDOWN}" -eq 0 && "${QUICK}" -eq 0 ]]; then
  echo "WARNING: Running without --cooldown. Each library starts on a CPU the ones before it heated, so run order" >&2
  echo "can change the ranking. Use --cooldown for any run you compare or publish." >&2
fi

# ── load YAML (parse a few keys via grep/sed)
yaml_libraries() { sed -n '/^libraries:/,/^[a-zA-Z]/p' "${BENCH_DIR}/benchmarks.yaml" | sed -n 's/^  - //p'; }
yaml_jmh()       { grep -E "^[[:space:]]+$1:" "${BENCH_DIR}/benchmarks.yaml" | head -1 | awk '{print $2}'; }

# ── library directory layout
# Every library being measured (including the JCA baseline and our own latte-jwt projects)
# lives under benchmarks/vendors/ so the suite gives no preferential treatment to any
# vendor. The framework code (harness, fixtures, scripts) stays at the top level.
lib_dir_for() { echo "${BENCH_DIR}/vendors/$1"; }

DEFAULT_LIBS="$(yaml_libraries | paste -sd ',' -)"
LIBS_TO_RUN="${LIBRARIES:-${DEFAULT_LIBS}}"
WARMUP_ITERS="$(yaml_jmh warmup-iterations)"
WARMUP_TIME="$(yaml_jmh warmup-time)"
MEASURE_ITERS="$(yaml_jmh measurement-iterations)"
MEASURE_TIME="$(yaml_jmh measurement-time)"
FORKS="$(yaml_jmh forks)"
THREADS="$(yaml_jmh threads)"

if (( QUICK == 1 )); then
  WARMUP_TIME="5s"; MEASURE_TIME="5s"; FORKS=1
fi
if [[ -n "${DURATION}" ]]; then
  WARMUP_TIME="${DURATION}"; MEASURE_TIME="${DURATION}"
fi

# ── sanity check
echo "→ sanity check"
command -v latte >/dev/null || { echo "latte not on PATH" >&2; exit 1; }
java -version 2>&1 | head -1 | grep -qE 'version "(2[5-9]|[3-9][0-9])' || {
  echo "Java 25+ required (latte-jwt targets Java 25)" >&2
  java -version >&2
  exit 1
}
[[ -d "${FIXTURES_DIR}" ]] || { echo "fixtures missing: ${FIXTURES_DIR}" >&2; exit 1; }
[[ -f "${FIXTURES_DIR}/claims.json" ]] || { echo "fixtures incomplete (no claims.json)" >&2; exit 1; }
IFS=',' read -ra LIBS_ARRAY <<< "${LIBS_TO_RUN}"
for lib in "${LIBS_ARRAY[@]}"; do
  [[ -d "$(lib_dir_for "${lib}")" ]] || { echo "library dir missing: $(lib_dir_for "${lib}")" >&2; exit 1; }
done
echo "  ok"

# ── cooldown limit
# Libraries run one after another, and a fanless laptop slows down as it heats, so without a pause each library would
# start on a machine the ones before it had heated. With --cooldown, before each library the run waits until the
# hottest CPU die sensor is back within COOLDOWN_TOLERANCE_C of its reading here, before the build. Every library
# then starts from the same temperature, and the order gives none of them an edge.
COOLDOWN_TOLERANCE_C=2
COOLDOWN_MAX_S=1800
COOLDOWN_LIMIT_C=""
COOLDOWN_JSON="[]"
if (( COOLDOWN == 1 )) && [[ "$(uname -s)" == "Darwin" ]]; then
  # The first call can compile the reader, so let that heat pass before the reference reading.
  cpu_temp >/dev/null
  sleep 15
  start_temp="$(cpu_temp)"
  if [[ -n "${start_temp}" ]]; then
    COOLDOWN_LIMIT_C="$(awk -v t="${start_temp}" -v d="${COOLDOWN_TOLERANCE_C}" 'BEGIN { printf "%.1f", t + d }')"
    echo "→ cooldown: CPU at ${start_temp}°C, so each library starts at or below ${COOLDOWN_LIMIT_C}°C"
  else
    echo "--cooldown couldn't read the CPU temperature. It needs macOS on Apple Silicon, and swiftc from the Xcode" >&2
    echo "Command Line Tools to build thermal/cpu-temp.swift. Run without --cooldown." >&2
    exit 1
  fi
fi

# ── build
if (( NO_BUILD == 0 )); then
  echo "→ build"
  # The latte-jwt adapter depends on the integration build of the current tree, so publish that first.
  for lib in "${LIBS_ARRAY[@]}"; do
    if [[ "${lib}" == "latte-jwt" ]]; then
      echo "  publishing the current library tree (latte int at repo root)…"
      ( cd "${REPO_ROOT}" && latte int ) >"${RESULTS_DIR}/jwt.build.log" 2>&1 || {
        echo "latte int failed at the repo root — see ${RESULTS_DIR}/jwt.build.log" >&2
        exit 1
      }
    fi
  done
  echo "  building harness…"
  ( cd "${BENCH_DIR}/harness" && latte clean int ) >"${RESULTS_DIR}/harness.build.log" 2>&1 || {
    echo "build failed for the harness — see ${RESULTS_DIR}/harness.build.log" >&2
    exit 1
  }
  for lib in "${LIBS_ARRAY[@]}"; do
    echo "  building ${lib}…"
    ( cd "$(lib_dir_for "${lib}")" && latte clean build ) >"${RESULTS_DIR}/${lib}.build.log" 2>&1 || {
      echo "build failed for ${lib} — see ${RESULTS_DIR}/${lib}.build.log" >&2
      exit 1
    }
  done
fi

# ── classpath assembly
#
# Each adapter's `latte build` copies its compile and runtime dependencies, transitives included, into
# build/lib. The classpath is the adapter JAR plus that directory, so a version bump in an adapter's
# project.latte is the only change needed to benchmark a new release.

# Return the per-library JAR path. Latte names it <artifact>-<version>.jar inside build/jars/.
# The project name (from project.latte) may differ from the directory name (e.g. latte-jwt dir
# uses artifact "latte-jwt-bench"), so we glob for the primary (non-test, non-src) JAR.
lib_jar_for() {
  local lib="$1"
  local lib_dir
  lib_dir="$(lib_dir_for "${lib}")"
  local jar
  jar="$(find "${lib_dir}/build/jars" -maxdepth 1 -name '*.jar' \
         ! -name '*-test-*' ! -name '*-src*' 2>/dev/null | head -1)"
  if [[ -z "${jar}" ]]; then
    echo "cannot find built JAR for ${lib} under ${lib_dir}/build/jars/" >&2
    exit 1
  fi
  echo "${jar}"
}

classpath_for_library() {
  local lib="$1"
  echo "$(lib_jar_for "${lib}"):$(lib_dir_for "${lib}")/build/lib/*"
}

# ── main class mapping
#
# The package suffix was chosen when the adapter was authored. The pattern of stripping dashes
# from the directory name (latte-jwt → lattejwt) works for today's two libraries but does NOT
# generalise — auth0-java-jwt was specified as package suffix "auth0" in the plan, for instance.
# Add a case entry here when each new library adapter is implemented (Tasks 13-19).
main_class_for_library() {
  local lib="$1"
  case "${lib}" in
    auth0-java-jwt)  echo "org.lattejava.jwt.benchmarks.auth0.Main" ;;
    baseline)        echo "org.lattejava.jwt.benchmarks.baseline.Main" ;;
    fusionauth-jwt)  echo "org.lattejava.jwt.benchmarks.fusionauth.Main" ;;
    jjwt)            echo "org.lattejava.jwt.benchmarks.jjwt.Main" ;;
    jose4j)          echo "org.lattejava.jwt.benchmarks.jose4j.Main" ;;
    latte-jwt)       echo "org.lattejava.jwt.benchmarks.lattejwt.Main" ;;
    nimbus-jose-jwt) echo "org.lattejava.jwt.benchmarks.nimbus.Main" ;;
    vertx-auth-jwt)  echo "org.lattejava.jwt.benchmarks.vertx.Main" ;;
    *) echo "unknown library: ${lib}" >&2; exit 1 ;;
  esac
}

# ── validate each adapter's dependency directory exists before running anything
for lib in "${LIBS_ARRAY[@]}"; do
  [[ -d "$(lib_dir_for "${lib}")/build/lib" ]] || {
    echo "dependencies not found for ${lib}: run without --no-build" >&2
    exit 1
  }
done

# ── parity check
echo "→ parity check"
for lib in "${LIBS_ARRAY[@]}"; do
  cp="$(classpath_for_library "${lib}")"
  main_class="$(main_class_for_library "${lib}")"
  echo "  ${lib}…"
  BENCHMARK_FIXTURES="${FIXTURES_DIR}" java -cp "${cp}" "${main_class}" --parity-check || {
    echo "parity FAILED for ${lib}" >&2
    exit 1
  }
done
echo "  ok"

# ── measurement
TS="$(date -u +%Y-%m-%dT%H-%M-%SZ)"
SUFFIX=""
[[ -n "${LABEL}" ]] && SUFFIX="-${LABEL}"
MERGED="${RESULTS_DIR}/${TS}${SUFFIX}.json"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

JMH_ARGS=(
  -wi "${WARMUP_ITERS}" -w "${WARMUP_TIME}"
  -i  "${MEASURE_ITERS}" -r  "${MEASURE_TIME}"
  -f  "${FORKS}" -t  "${THREADS}"
  -rf json
)

# Append --profile flags as JMH -prof entries. Repeatable: each profiler
# specified via --profile becomes one '-prof <name>' pair, which JMH parses
# additively (multiple profilers can run on the same trial). The length guard
# keeps macOS's bash 3.2 happy under `set -u` when no profilers are supplied.
if [[ ${#PROFILES[@]} -gt 0 ]]; then
  for profiler in "${PROFILES[@]}"; do
    JMH_ARGS+=("-prof" "${profiler}")
  done
fi

declare -a SUCCESS=()
declare -a FAILED=()

echo "→ measurement"
for lib in "${LIBS_ARRAY[@]}"; do
  cp="$(classpath_for_library "${lib}")"
  out="${TMP_DIR}/${lib}.json"
  echo "  ${lib} → ${out}"
  if (( COOLDOWN == 1 )); then
    cooldown "${lib}"
  fi
  # When --include is set, bypass the harness BenchmarkRunner and call JMH's main
  # directly with the user-supplied regex as a positional arg. The harness wrapper
  # adds a class-level include that JMH ORs (rather than ANDs) with any other
  # include, so going through the wrapper would defeat the user's filter. Direct
  # JMH invocation works because each per-library JAR is its own classpath island
  # — META-INF/BenchmarkList contains only that library's @Benchmark methods.
  run_status=0
  if [[ -n "${INCLUDE}" ]]; then
    BENCHMARK_FIXTURES="${FIXTURES_DIR}" java -cp "${cp}" org.openjdk.jmh.Main \
      "${JMH_ARGS[@]}" -rff "${out}" "${INCLUDE}" || run_status=$?
  else
    main_class="$(main_class_for_library "${lib}")"
    BENCHMARK_FIXTURES="${FIXTURES_DIR}" java -cp "${cp}" "${main_class}" \
      "${JMH_ARGS[@]}" -rff "${out}" || run_status=$?
  fi
  if [[ ${run_status} -eq 0 ]]; then
    SUCCESS+=("${lib}")
  else
    echo "    ${lib} measurement FAILED — continuing" >&2
    FAILED+=("${lib}")
  fi
done

# ── merge JSON arrays
echo "→ merge"
# Each per-library JSON file is a top-level JSON array of JMH benchmark records.
# `jq -s 'add'` slurps them and concatenates the arrays.
shopt -s nullglob
result_files=("${TMP_DIR}"/*.json)
shopt -u nullglob
if [[ ${#result_files[@]} -gt 0 ]]; then
  jq -s 'add' "${result_files[@]}" > "${MERGED}"
  capture_run_conditions "${MERGED%.json}.conditions.json"
else
  echo "  no result files produced — skipping merge" >&2
fi

echo
echo "  results: ${MERGED}"
echo "  succeeded: ${SUCCESS[*]:-(none)}"
[[ ${#FAILED[@]} -gt 0 ]] && echo "  failed:    ${FAILED[*]}"

# ── update report
if (( DO_UPDATE == 1 )); then
  if [[ -x "${BENCH_DIR}/update-benchmarks.sh" ]]; then
    "${BENCH_DIR}/update-benchmarks.sh" "${MERGED}"
  else
    echo "  --update requested but update-benchmarks.sh not found yet (built in Task 21)" >&2
  fi
fi
