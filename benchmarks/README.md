# Benchmarks

JMH-based benchmark suite comparing `latte-jwt` against seven other Java JWT libraries:
`auth0/java-jwt`, `jose4j`, `nimbus-jose-jwt`, `jjwt`, `fusionauth-jwt`, `vertx-auth-jwt` —
plus a hand-rolled JCA baseline as a theoretical floor.

The full design is in [`../specs/benchmark-framework.md`](../specs/benchmark-framework.md).
The latest committed results are in [`BENCHMARKS.md`](BENCHMARKS.md).

## Quick Start

```bash
# The standard run: all libraries, 2 forks × 3×5s measurement (~1h20m plus the cooldown before each library).
# Use it for results you publish or compare; see "Running on EC2" for the same run there.
./run-benchmarks.sh --cooldown

# Subset of libraries
./run-benchmarks.sh --libraries baseline,latte-jwt

# Quick dev loop (~10 min — 1 fork, shorter iterations)
./run-benchmarks.sh --quick

# Even faster smoke (~1-2 min, single library)
./run-benchmarks.sh --libraries baseline --quick --duration 2s

# Regenerate BENCHMARKS.md and the README's RS256 leaderboard from the latest result
./update-benchmarks.sh

# Compare two result files
./compare-results.sh results/A.json results/B.json --threshold 5
```

Each run writes `results/<YYYY-MM-DDTHH-MM-SSZ>[-label].json` and its `.conditions.json` sidecar, then copies
them to `results/latest.json` and `results/latest.conditions.json`, the only results files that are committed.

## Workflow for a performance change

1. On `main`, run a baseline: `./run-benchmarks.sh --cooldown --label before`.
2. Make the change.
3. Run again: `./run-benchmarks.sh --cooldown --label after`.
4. Compare: `./compare-results.sh results/<...>-before.json results/<...>-after.json`. Rows that moved by 5 %
   or more are flagged (`--threshold` changes that) and the script exits 1 if any got worse.
5. When the change ships, publish with `./update-benchmarks.sh results/<...>-after.json` and commit
   `results/latest.json`, `results/latest.conditions.json`, `BENCHMARKS.md` and `README.md`.

## Publishing

Each scenario ranks competitors best first and shows both the leader and Latte comparisons to one decimal place.
Use plain text for every row. The machine, versions, settings, cooldown and command come from `run-conditions.jq`,
in the report and in the root `README.md`. The http, json and jwt repositories hold identical copies of that file, so
change all three together. A run from before the command was recorded shows a suggested command, labelled as one.
Run `bash test-update-benchmarks.sh` after changing the generator.

After `./ec2/bench.sh all` or `./ec2/bench.sh fetch`, use the publish command printed for the selected full run.
Publish a labelled run with its matching `.conditions.json` file. The generator copies both files to
`results/latest.json` and `results/latest.conditions.json`. From the repository root, stage
the source and both reports together and commit them on the same branch.

```bash
git add README.md benchmarks/BENCHMARKS.md benchmarks/results/latest.json benchmarks/results/latest.conditions.json
```

Use `--cooldown` for runs you publish. On a fanless laptop heat builds up over a long run and later libraries
run slower, so narrow both runs to the same `--libraries` and `--include`, or alternate short runs of each
side, before trusting a few-percent difference.

## Profiling

JMH ships a few built-in profilers; the orchestrator surfaces them via `--profile`
(repeatable). Most useful for digging into perf concerns:

```bash
# Allocation rate / B-per-op for one specific benchmark, on one library
./run-benchmarks.sh --libraries latte-jwt --profile gc --include 'hs256_decode_verify_validate$' --quick

# Sampled stack profiling — see where wall-clock time is going
./run-benchmarks.sh --libraries latte-jwt --profile stack --include 'hs256_encode$' --quick

# Multiple profilers in one trial
./run-benchmarks.sh --libraries latte-jwt --profile gc --profile safepoints --quick
```

Profiler choices: `gc` (allocation rate, the most useful for hunting heap churn),
`stack` (sampled stack frames), `safepoints` (safepoint pauses), `perf` (Linux only),
`async-profiler` (Linux/macOS, requires the `async-profiler` binary on `$ASYNC_PROFILER_HOME`
or system path). Run `java -cp <classpath> org.openjdk.jmh.Main -lprof` for the
full list available in the running JMH version.

The `--include <regex>` flag scopes the trial to a single benchmark method (matched
against the full `Class.method` name as a JMH regex). Without it, every method runs
under the requested profiler — useful for sweeping, slow for targeted investigation.

## Running on EC2

`ec2/bench.sh` runs the suite on a bare metal EC2 instance made with OpenTofu, copies the results into `results/`,
and removes the instance. It needs `tofu`, `ssh`, `jq`, `curl` and AWS credentials in the environment
(`AWS_PROFILE`, or `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`).

```bash
# The standard run: create the instance, run the full suite on the HEAD commit, fetch the results, destroy the instance
./ec2/bench.sh all

# A short run that checks the whole path; don't publish it
./ec2/bench.sh all -- --libraries baseline,latte-jwt --quick

# One step at a time
./ec2/bench.sh up
./ec2/bench.sh start
./ec2/bench.sh wait
./ec2/bench.sh fetch
./ec2/bench.sh down
```

This is the same run as `./run-benchmarks.sh --cooldown` locally: `bench.sh` adds `--cooldown` itself. Keep the options
the same in both places so the results can be compared. Ops/sec from two different machines measures the hardware, so
between a local and an EC2 run compare the `vs leader` and `vs latte-jwt` percentages. Use `compare-results.sh` for runs on
the same kind of machine.

The run uses the HEAD commit, sent as a git bundle, so commit tracked changes first; the commit does not have to be
pushed. Results files are labelled `ec2-<instance-type>`. If a step fails, the instance stays up for
`./ec2/bench.sh ssh`, and it terminates itself 8 hours after boot. The region, instance type and lifetime limit are at
the top of `ec2/main.tf`. To publish the results, see [Publishing](#publishing).

As in a local run, the `latte-jwt` it measures is the release `vendors/latte-jwt/project.latte` names.

## Cooldown

Use `--cooldown` for every run you compare or publish. Libraries run one after another, and a machine slows down as it
heats, so without a pause the run order favors the ones that go first. `run-benchmarks.sh` warns when a full run leaves
it out, and the report says so.

On macOS on Apple Silicon, the script waits before each library until the hottest CPU die sensor is back within 2°C of
its reading before the build, for up to 30 minutes. It reads the sensors with `thermal/cpu-temp.swift`, compiled on
first use with `swiftc` from the Xcode Command Line Tools; no root is needed. If the sensors can't be read, the run
stops before the build and says why. The starting temperatures are in the run-conditions sidecar JSON and in `BENCHMARKS.md`.

On Linux the script doesn't read a temperature. It pauses 60 seconds before each library instead, on bare metal and
virtual machines alike. The length is an estimate, not a measurement: virtual machines don't normally expose the
host's sensors. `--cooldown-pause <seconds>` changes it, for example to see whether it affects the results.

`ec2/bench.sh` always passes `--cooldown`, because everything it compares runs on one instance. The only runs that
don't need it are ones that give each library a brand new instance.

## Quiet-machine guidance

JMH numbers depend on what else the CPU is doing. For results worth quoting:

- **macOS:** connect AC power, disable Low Power Mode, close other applications. The
  orchestrator runs `pmset -g therm` and writes the result into the run-conditions sidecar JSON.
  If `CPU_Speed_Limit` is below 100, your CPU was throttled and absolute numbers are unreliable.
- **Cooldown:** use `--cooldown`; see [Cooldown](#cooldown).
- **Linux:** set the `cpufreq` governor to `performance` and consider disabling Turbo Boost:

  ```bash
  echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
  echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo  # if Intel
  ```

- **All:** relative numbers between libraries remain meaningful even on a noisy machine;
  absolute ops/sec do not. Always re-run on your own hardware before quoting absolutes.

## Vert.x async caveat

`vertx-auth-jwt` exposes only async (`Future`-based) APIs. The adapter unwraps `Future`s
synchronously via `.toCompletionStage().toCompletableFuture().get()`. The unwrap overhead
is included in the reported result and should be considered when comparing absolute throughput.

## Adapter coverage of `unsafe_decode`

The `unsafe_decode` benchmark measures decoding a signed token *without* verifying the
signature — a real OAuth/OIDC pattern (read `kid`/`iss` to choose a key, verify in a second
pass). Library coverage:

| Library | unsafe_decode |
|---------|:---:|
| baseline | ✓ |
| latte-jwt | ✓ |
| auth0/java-jwt | ✓ (`JWT.decode`) |
| jose4j | ✓ (`JwtConsumerBuilder.setSkipSignatureVerification`) |
| nimbus-jose-jwt | ✓ (`SignedJWT.parse`) |
| fusionauth-jwt | ✓ (`JWTUtils.decodePayload`) |
| jjwt | N/A — 0.12+ has no public no-verify-signature API |
| vertx-auth-jwt | N/A — no public unsafe-decode API |

Libraries marked N/A are simply absent from the unsafe_decode leaderboard.

## Adding a library

1. Create `benchmarks/vendors/<lib>/project.latte` depending on `org.lattejava.jwt.benchmarks:harness:0.1.0-{integration}`,
   the new library, and JMH (core + annprocess). Copy its `build` target from an existing adapter: it also copies
   the dependencies into `build/lib`, which is the classpath `run-benchmarks.sh` runs it with.
2. Implement `org.lattejava.jwt.benchmarks.<lib>.<Lib>Adapter` against `JwtBenchmarkAdapter`.
3. Add a one-line `<Lib>Benchmark extends AbstractJwtBenchmark` and a `Main` that calls
   `BenchmarkRunner.run(...)`.
4. Add the library ID to `benchmarks.yaml`.
5. Pin the version in [`library-versions.md`](library-versions.md).
6. Update `main_class_for_library()` in `run-benchmarks.sh`.
7. Update `prettyname()` in `compare-results.sh` and the awk libname mapping in
   `update-benchmarks.sh`.

The framework deliberately requires touching three scripts when adding a library — that
keeps the wiring explicit and discoverable rather than pretending to be reflective.

## Reproducibility

Fixtures in [`fixtures/`](fixtures/) are checked in: HMAC key (32 random bytes), RSA-2048
and EC P-256 key pairs (PKCS#8 / SPKI), and the canonical 10-claim payload. They are test
fixtures only — do not use in production.

The canonical claims have a fixed `iat = 1761408000` (a historical timestamp). The decoder's
notion of "now" is overridden to `iat + 30 minutes` for libraries that allow it. For
libraries that don't (Vert.x, auth0), the adapter regenerates `iat`/`exp` per `prepare()`
relative to wall-clock time so the token is fresh at trial start.

## Files in this directory

- `run-benchmarks.sh` — orchestrator (sanity → build → parity → measurement → merge → conditions sidecar)
- `update-benchmarks.sh` — regenerates `BENCHMARKS.md` and the README's RS256 leaderboard from the latest result
- `run-conditions.jq` — renders the run conditions and command for both reports
- `compare-results.sh` — diffs two merged result files
- `ec2/` — OpenTofu definition and scripts that run the suite on an EC2 instance
- `benchmarks.yaml` — library list, algorithms, JMH config
- `library-versions.md` — pinned versions per library (working notes)
- `fixtures/` — keys + canonical claims
- `harness/` — shared adapter contract + JMH abstract class + parity checker
- `vendors/<library-name>/` — per-library Latte project + adapter implementation. Every
  library being measured (including the JCA baseline and our own latte-jwt projects)
  lives here so the suite gives no preferential treatment to any vendor.
- `results/` — JSON outputs (only `latest.json` and `latest.conditions.json` are committed)
