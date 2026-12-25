# JWT Library Benchmarks

This is the auto-generated benchmark report. The methodology is documented in
[the benchmark framework spec](../specs/benchmark-framework.md). To run benchmarks yourself,
see [`benchmarks/README.md`](README.md).

The numbers below come from a single run on a single machine. Relative ranking between libraries
is what matters; absolute ops/sec depend on hardware and JVM. Always re-run on your own
hardware before quoting absolute numbers.

If a Java JWT library is missing from this comparison, open an issue and we'll add it. The
only restriction is that this suite covers Java libraries only — JVM-language ports (Kotlin,
Scala, etc.) that wrap a Java library are already represented by their underlying Java
dependency, and non-JVM libraries are out of scope.

The `baseline` row in the overall leaderboard and the throughput-by-algorithm tables
represents the performance of a hand-rolled JCA encode/verify path with no JWT library
code — the RPS ceiling a library can approach. It is omitted from the unsafe-decode tables
because those operations don't invoke any JCA crypto.

<!-- BENCHMARKS:START -->

## Overall leaderboard — decode-verify-validate (the headline op)

Mean ops/sec across HS256, RS256, ES256 decode-verify-validate (Throughput mode):

| # | Library | mean ops/sec | vs leader | vs latte-jwt |
|--:|---------|-------------:|----------:|-------------:|
| 1 | latte-jwt | 469,923 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 280,346 | 59.7 % | 59.7 % |
| 3 | vertx-auth-jwt | 276,945 | 58.9 % | 58.9 % |
| 4 | auth0-java-jwt | 256,083 | 54.5 % | 54.5 % |
| 5 | nimbus-jose-jwt | 99,077 | 21.1 % | 21.1 % |
| 6 | jjwt | 69,946 | 14.9 % | 14.9 % |
| 7 | jose4j | 66,197 | 14.1 % | 14.1 % |
| | _baseline (JCA)_ | _447,629_ | _95.3 %_ | _95.3 %_ |

## Throughput by algorithm (ops/sec, higher is better)

### HS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 1,644,679 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 1,213,939 | 73.8 % | 73.8 % |
| 3 | fusionauth-jwt | 900,493 | 54.8 % | 54.8 % |
| 4 | auth0-java-jwt | 849,964 | 51.7 % | 51.7 % |
| 5 | nimbus-jose-jwt | 512,286 | 31.1 % | 31.1 % |
| 6 | jjwt | 255,858 | 15.6 % | 15.6 % |
| 7 | jose4j | 196,624 | 12.0 % | 12.0 % |
| | _baseline (JCA)_ | _2,327,209_ | _141.5 %_ | _141.5 %_ |

### HS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 1,364,348 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 796,523 | 58.4 % | 58.4 % |
| 3 | vertx-auth-jwt | 787,321 | 57.7 % | 57.7 % |
| 4 | auth0-java-jwt | 723,877 | 53.1 % | 53.1 % |
| 5 | nimbus-jose-jwt | 258,326 | 18.9 % | 18.9 % |
| 6 | jjwt | 173,464 | 12.7 % | 12.7 % |
| 7 | jose4j | 161,830 | 11.9 % | 11.9 % |
| | _baseline (JCA)_ | _1,297,492_ | _95.1 %_ | _95.1 %_ |

### RS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 1,694 | 100.0 % | 100.0 % |
| 2 | auth0-java-jwt | 1,687 | 99.6 % | 99.6 % |
| 3 | fusionauth-jwt | 1,685 | 99.5 % | 99.5 % |
| 4 | jose4j | 1,677 | 99.0 % | 99.0 % |
| 5 | nimbus-jose-jwt | 1,663 | 98.2 % | 98.2 % |
| 6 | jjwt | 1,655 | 97.7 % | 97.7 % |
| 7 | vertx-auth-jwt | 1,621 | 95.7 % | 95.7 % |
| | _baseline (JCA)_ | _1,696_ | _100.1 %_ | _100.1 %_ |

### RS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 42,053 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 41,158 | 97.9 % | 97.9 % |
| 3 | auth0-java-jwt | 41,010 | 97.5 % | 97.5 % |
| 4 | vertx-auth-jwt | 40,149 | 95.5 % | 95.5 % |
| 5 | nimbus-jose-jwt | 35,573 | 84.6 % | 84.6 % |
| 6 | jose4j | 33,451 | 79.5 % | 79.5 % |
| 7 | jjwt | 33,073 | 78.6 % | 78.6 % |
| | _baseline (JCA)_ | _42,023_ | _99.9 %_ | _99.9 %_ |

### ES256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 11,039 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 10,953 | 99.2 % | 99.2 % |
| 3 | auth0-java-jwt | 10,951 | 99.2 % | 99.2 % |
| 4 | fusionauth-jwt | 10,916 | 98.9 % | 98.9 % |
| 5 | nimbus-jose-jwt | 10,853 | 98.3 % | 98.3 % |
| 6 | jose4j | 10,500 | 95.1 % | 95.1 % |
| 7 | jjwt | 10,448 | 94.6 % | 94.6 % |
| | _baseline (JCA)_ | _11,054_ | _100.1 %_ | _100.1 %_ |

### ES256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 3,369 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 3,364 | 99.8 % | 99.8 % |
| 3 | auth0-java-jwt | 3,361 | 99.8 % | 99.8 % |
| 4 | fusionauth-jwt | 3,356 | 99.6 % | 99.6 % |
| 5 | nimbus-jose-jwt | 3,332 | 98.9 % | 98.9 % |
| 6 | jose4j | 3,309 | 98.2 % | 98.2 % |
| 7 | jjwt | 3,299 | 97.9 % | 97.9 % |
| | _baseline (JCA)_ | _3,372_ | _100.1 %_ | _100.1 %_ |

## Supporting operations

### Unsafe decode — claims only (base64 + JSON parse of payload, no signature verification, no header parse)

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 2,572,975 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 1,830,552 | 71.1 % | 71.1 % |
| 3 | nimbus-jose-jwt | 310,852 | 12.1 % | 12.1 % |

### Unsafe decode — full (header + claims, no signature verification)

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 2,313,345 | 100.0 % | 100.0 % |
| 2 | nimbus-jose-jwt | 1,729,986 | 74.8 % | 74.8 % |
| 3 | auth0-java-jwt | 1,279,215 | 55.3 % | 55.3 % |
| 4 | jose4j | 179,949 | 7.8 % | 7.8 % |

## Run conditions

| Setting | Value |
|:--|:--|
| Date | 2026-12-18T20:20:26Z |
| Machine | MacBook Air, Apple M4, 10 cores, 24 GB RAM |
| OS | macOS 27.2.1 (arm64) |
| Java | openjdk version "25.0.4" 2026-07-21 LTS |
| Versions | latte-jwt 0.3.0, auth0-java-jwt 4.6.2, jose4j 0.9.7, nimbus-jose-jwt 10.11.1, jjwt 0.13.0, fusionauth-jwt 7.0.0, vertx-auth-jwt 5.2.5, JMH 1.37 |
| Settings | JMH `-wi 2 -w 5s -i 3 -r 5s -f 2 -t 1 -rf json` |
| Cooldown | waited for 57.6 °C or below before each library (started at: baseline 57.2 °C after 33 s, latte-jwt 57.2 °C after 65 s, auth0-java-jwt 56.9 °C after 64 s, jose4j 56.8 °C after 81 s, nimbus-jose-jwt 57.6 °C after 49 s, jjwt 57.2 °C after 129 s, fusionauth-jwt 56.8 °C after 64 s, vertx-auth-jwt 57.3 °C after 64 s) |
| Commit | not recorded |

### Benchmark command

The original command was not recorded. This example uses the available run settings.

```bash
cd benchmarks
./run-benchmarks.sh --cooldown
./update-benchmarks.sh
```

<!-- BENCHMARKS:END -->

