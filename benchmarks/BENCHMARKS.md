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
| 1 | latte-jwt | 150,183 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 82,382 | 54.9 % | 54.9 % |
| 3 | fusionauth-jwt | 76,757 | 51.1 % | 51.1 % |
| 4 | auth0-java-jwt | 69,893 | 46.5 % | 46.5 % |
| 5 | nimbus-jose-jwt | 27,246 | 18.1 % | 18.1 % |
| 6 | jose4j | 24,785 | 16.5 % | 16.5 % |
| 7 | jjwt | 19,956 | 13.3 % | 13.3 % |
| | _baseline (JCA)_ | _146,808_ | _97.8 %_ | _97.8 %_ |

## Throughput by algorithm (ops/sec, higher is better)

### HS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 547,282 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 429,525 | 78.5 % | 78.5 % |
| 3 | fusionauth-jwt | 257,855 | 47.1 % | 47.1 % |
| 4 | auth0-java-jwt | 236,897 | 43.3 % | 43.3 % |
| 5 | nimbus-jose-jwt | 134,222 | 24.5 % | 24.5 % |
| 6 | jjwt | 84,743 | 15.5 % | 15.5 % |
| 7 | jose4j | 81,014 | 14.8 % | 14.8 % |
| | _baseline (JCA)_ | _787,523_ | _143.9 %_ | _143.9 %_ |

### HS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 442,330 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 239,020 | 54.0 % | 54.0 % |
| 3 | fusionauth-jwt | 222,164 | 50.2 % | 50.2 % |
| 4 | auth0-java-jwt | 201,575 | 45.6 % | 45.6 % |
| 5 | nimbus-jose-jwt | 74,267 | 16.8 % | 16.8 % |
| 6 | jose4j | 66,782 | 15.1 % | 15.1 % |
| 7 | jjwt | 52,601 | 11.9 % | 11.9 % |
| | _baseline (JCA)_ | _432,145_ | _97.7 %_ | _97.7 %_ |

### RS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 257 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 257 | 100.0 % | 100.0 % |
| 3 | auth0-java-jwt | 256 | 99.7 % | 99.7 % |
| 4 | fusionauth-jwt | 256 | 99.7 % | 99.7 % |
| 5 | nimbus-jose-jwt | 256 | 99.4 % | 99.4 % |
| 6 | jose4j | 255 | 99.1 % | 99.1 % |
| 7 | jjwt | 254 | 98.7 % | 98.7 % |
| | _baseline (JCA)_ | _257_ | _100.0 %_ | _100.0 %_ |

### RS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 7,452 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 7,360 | 98.8 % | 98.8 % |
| 3 | fusionauth-jwt | 7,343 | 98.5 % | 98.5 % |
| 4 | auth0-java-jwt | 7,335 | 98.4 % | 98.4 % |
| 5 | jose4j | 6,812 | 91.4 % | 91.4 % |
| 6 | nimbus-jose-jwt | 6,709 | 90.0 % | 90.0 % |
| 7 | jjwt | 6,512 | 87.4 % | 87.4 % |
| | _baseline (JCA)_ | _7,510_ | _100.8 %_ | _100.8 %_ |

### PS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 257 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 256 | 99.7 % | 99.7 % |
| 3 | auth0-java-jwt | 256 | 99.7 % | 99.7 % |
| 4 | fusionauth-jwt | 256 | 99.7 % | 99.7 % |
| 5 | nimbus-jose-jwt | 255 | 99.4 % | 99.4 % |
| 6 | jose4j | 255 | 99.1 % | 99.1 % |
| 7 | jjwt | 254 | 98.8 % | 98.8 % |
| | _baseline (JCA)_ | _257_ | _100.1 %_ | _100.1 %_ |

### PS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 7,481 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 7,342 | 98.1 % | 98.1 % |
| 3 | vertx-auth-jwt | 7,342 | 98.1 % | 98.1 % |
| 4 | auth0-java-jwt | 7,300 | 97.6 % | 97.6 % |
| 5 | jose4j | 6,814 | 91.1 % | 91.1 % |
| 6 | nimbus-jose-jwt | 6,702 | 89.6 % | 89.6 % |
| 7 | jjwt | 6,497 | 86.8 % | 86.8 % |
| | _baseline (JCA)_ | _7,520_ | _100.5 %_ | _100.5 %_ |

### ES256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | auth0-java-jwt | 2,598 | 100.0 % | 100.7 % |
| 2 | vertx-auth-jwt | 2,585 | 99.5 % | 100.2 % |
| 3 | latte-jwt | 2,580 | 99.3 % | 100.0 % |
| 4 | nimbus-jose-jwt | 2,565 | 98.7 % | 99.4 % |
| 5 | fusionauth-jwt | 2,541 | 97.8 % | 98.5 % |
| 6 | jjwt | 2,533 | 97.5 % | 98.2 % |
| 7 | jose4j | 2,531 | 97.4 % | 98.1 % |
| | _baseline (JCA)_ | _2,593_ | _99.8 %_ | _100.5 %_ |

### ES256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | auth0-java-jwt | 770 | 100.0 % | 100.4 % |
| 2 | latte-jwt | 767 | 99.6 % | 100.0 % |
| 3 | vertx-auth-jwt | 766 | 99.5 % | 99.9 % |
| 4 | fusionauth-jwt | 764 | 99.2 % | 99.6 % |
| 5 | nimbus-jose-jwt | 762 | 99.0 % | 99.4 % |
| 6 | jose4j | 761 | 98.8 % | 99.2 % |
| 7 | jjwt | 755 | 98.1 % | 98.4 % |
| | _baseline (JCA)_ | _769_ | _99.9 %_ | _100.2 %_ |

### Ed25519 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | nimbus-jose-jwt | 6,307 | 100.0 % | 1023.7 % |
| 2 | fusionauth-jwt | 616 | 9.8 % | 100.0 % |
| 3 | latte-jwt | 616 | 9.8 % | 100.0 % |
| 4 | vertx-auth-jwt | 615 | 9.8 % | 99.8 % |
| 5 | jose4j | 606 | 9.6 % | 98.4 % |
| 6 | jjwt | 605 | 9.6 % | 98.3 % |
| | _baseline (JCA)_ | _616_ | _9.8 %_ | _100.1 %_ |

### Ed25519 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | nimbus-jose-jwt | 2,064 | 100.0 % | 344.6 % |
| 2 | fusionauth-jwt | 613 | 29.7 % | 102.4 % |
| 3 | vertx-auth-jwt | 611 | 29.6 % | 102.1 % |
| 4 | jose4j | 611 | 29.6 % | 102.0 % |
| 5 | jjwt | 607 | 29.5 % | 101.5 % |
| 6 | latte-jwt | 599 | 29.0 % | 100.0 % |
| | _baseline (JCA)_ | _599_ | _29.0 %_ | _100.1 %_ |

## Supporting operations

### Unsafe decode — claims only (base64 + JSON parse of payload, no signature verification, no header parse)

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 740,086 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 498,828 | 67.4 % | 67.4 % |
| 3 | nimbus-jose-jwt | 89,514 | 12.1 % | 12.1 % |

### Unsafe decode — full (header + claims, no signature verification)

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 751,535 | 100.0 % | 100.0 % |
| 2 | nimbus-jose-jwt | 648,030 | 86.2 % | 86.2 % |
| 3 | auth0-java-jwt | 348,766 | 46.4 % | 46.4 % |
| 4 | jose4j | 80,522 | 10.7 % | 10.7 % |

## Run conditions

| Setting | Value |
|:--|:--|
| Date | 2026-12-28T03:21:48Z |
| Machine | c6g.metal, Neoverse-N1, 64 cores, 125 GB RAM |
| OS | Ubuntu 24.04.5 LTS (aarch64) |
| Java | openjdk version "25.0.5.1" 2026-11-17 LTS |
| Versions | latte-jwt 0.3.1, auth0-java-jwt 4.6.2, jose4j 0.9.7, nimbus-jose-jwt 10.11.1, jjwt 0.13.0, fusionauth-jwt 7.0.0, vertx-auth-jwt 5.2.5, JMH 1.37 |
| Settings | JMH `-wi 2 -w 5s -i 3 -r 5s -f 2 -t 1 -rf json` |
| Cooldown | 60 s pause before each library |
| Commit | c555048 |

### Benchmark command

```bash
cd benchmarks
./run-benchmarks.sh --label ec2-c6g-metal --cooldown
./update-benchmarks.sh
```

<!-- BENCHMARKS:END -->

