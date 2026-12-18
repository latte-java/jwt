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

| # | Library | mean ops/sec |
|--:|---------|-------------:|
| 1 | latte-jwt | 478,605 |
| 2 | vertx-auth-jwt | 292,179 |
| 3 | fusionauth-jwt | 283,895 |
| 4 | auth0-java-jwt | 248,914 |
| 5 | nimbus-jose-jwt | 101,723 |
| 6 | jjwt | 70,587 |
| 7 | jose4j | 66,994 |
| | _baseline (JCA)_ | _448,652_ |

## Throughput by algorithm (ops/sec, higher is better)

### HS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 1,604,043 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 1,237,754 | 77.2 % | 77.2 % |
| 3 | fusionauth-jwt | 920,210 | 57.4 % | 57.4 % |
| 4 | auth0-java-jwt | 838,938 | 52.3 % | 52.3 % |
| 5 | nimbus-jose-jwt | 481,368 | 30.0 % | 30.0 % |
| 6 | jjwt | 257,512 | 16.1 % | 16.1 % |
| 7 | jose4j | 198,217 | 12.4 % | 12.4 % |
| | _baseline (JCA)_ | _2,279,570_ | _142.1 %_ | _142.1 %_ |

### HS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 1,390,299 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 831,847 | 59.8 % | 59.8 % |
| 3 | fusionauth-jwt | 807,444 | 58.1 % | 58.1 % |
| 4 | auth0-java-jwt | 702,133 | 50.5 % | 50.5 % |
| 5 | nimbus-jose-jwt | 265,941 | 19.1 % | 19.1 % |
| 6 | jjwt | 175,349 | 12.6 % | 12.6 % |
| 7 | jose4j | 164,064 | 11.8 % | 11.8 % |
| | _baseline (JCA)_ | _1,300,497_ | _93.5 %_ | _93.5 %_ |

### RS256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | vertx-auth-jwt | 1,701 | 100.0 % | 100.2 % |
| 2 | fusionauth-jwt | 1,700 | 99.9 % | 100.1 % |
| 3 | latte-jwt | 1,698 | 99.8 % | 100.0 % |
| 4 | auth0-java-jwt | 1,697 | 99.7 % | 99.9 % |
| 5 | nimbus-jose-jwt | 1,695 | 99.6 % | 99.8 % |
| 6 | jose4j | 1,687 | 99.1 % | 99.3 % |
| 7 | jjwt | 1,685 | 99.0 % | 99.2 % |
| | _baseline (JCA)_ | _1,698_ | _99.8 %_ | _100.0 %_ |

### RS256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 42,144 | 100.0 % | 100.0 % |
| 2 | vertx-auth-jwt | 41,318 | 98.0 % | 98.0 % |
| 3 | auth0-java-jwt | 41,266 | 97.9 % | 97.9 % |
| 4 | fusionauth-jwt | 40,876 | 97.0 % | 97.0 % |
| 5 | nimbus-jose-jwt | 35,888 | 85.2 % | 85.2 % |
| 6 | jose4j | 33,608 | 79.7 % | 79.7 % |
| 7 | jjwt | 33,101 | 78.5 % | 78.5 % |
| | _baseline (JCA)_ | _42,096_ | _99.9 %_ | _99.9 %_ |

### ES256 — encode

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | vertx-auth-jwt | 11,054 | 100.0 % | 100.4 % |
| 2 | latte-jwt | 11,010 | 99.6 % | 100.0 % |
| 3 | fusionauth-jwt | 10,940 | 99.0 % | 99.4 % |
| 4 | auth0-java-jwt | 10,927 | 98.9 % | 99.2 % |
| 5 | nimbus-jose-jwt | 10,851 | 98.2 % | 98.6 % |
| 6 | jjwt | 10,545 | 95.4 % | 95.8 % |
| 7 | jose4j | 10,544 | 95.4 % | 95.8 % |
| | _baseline (JCA)_ | _11,105_ | _100.5 %_ | _100.9 %_ |

### ES256 — decode + verify + validate

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | vertx-auth-jwt | 3,371 | 100.0 % | 100.0 % |
| 2 | latte-jwt | 3,371 | 100.0 % | 100.0 % |
| 3 | fusionauth-jwt | 3,365 | 99.8 % | 99.8 % |
| 4 | auth0-java-jwt | 3,344 | 99.2 % | 99.2 % |
| 5 | nimbus-jose-jwt | 3,342 | 99.1 % | 99.1 % |
| 6 | jjwt | 3,312 | 98.2 % | 98.3 % |
| 7 | jose4j | 3,309 | 98.1 % | 98.2 % |
| | _baseline (JCA)_ | _3,362_ | _99.7 %_ | _99.7 %_ |

## Supporting operations

### Unsafe decode — claims only (base64 + JSON parse of payload, no signature verification, no header parse)

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 2,591,563 | 100.0 % | 100.0 % |
| 2 | fusionauth-jwt | 1,904,169 | 73.5 % | 73.5 % |
| 3 | nimbus-jose-jwt | 322,036 | 12.4 % | 12.4 % |

### Unsafe decode — full (header + claims, no signature verification)

| # | Library | ops/sec | vs leader | vs latte-jwt |
|--:|---------|--------:|----------:|-------------:|
| 1 | latte-jwt | 2,313,158 | 100.0 % | 100.0 % |
| 2 | nimbus-jose-jwt | 1,758,871 | 76.0 % | 76.0 % |
| 3 | auth0-java-jwt | 1,246,665 | 53.9 % | 53.9 % |
| 4 | jose4j | 181,917 | 7.9 % | 7.9 % |

## Run conditions

```json
{
  "uname": "Darwin 27.2.0 arm64\n",
  "hardware": "      Model Name: MacBook Air\n      Chip: Apple M4\n      Total Number of Cores: 10 (4 Performance and 6 Efficiency)\n      Memory: 24 GB\n",
  "thermal": "Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\nNote: No CPU power status has been recorded\n",
  "cooldown": "limit 60.0°C\nbaseline: started at 59.7°C after 17s\nlatte-jwt: started at 59.5°C after 17s\nauth0-java-jwt: started at 58.5°C after 17s\njose4j: started at 58.5°C after 17s\nnimbus-jose-jwt: started at 58.3°C after 17s\njjwt: started at 58.3°C after 17s\nfusionauth-jwt: started at 58.3°C after 17s\nvertx-auth-jwt: started at 58.4°C after 17s\n",
  "java": "    java.version = 25.0.4\n    java.version.date = 2026-07-21\n    java.vm.compressedOopsMode = Non-zero disjoint base\n    java.vm.info = mixed mode, sharing\n    java.vm.name = OpenJDK 64-Bit Server VM\n    java.vm.specification.name = Java Virtual Machine Specification\n    java.vm.specification.vendor = Oracle Corporation\n    java.vm.specification.version = 25\n    java.vm.vendor = Eclipse Adoptium\n    java.vm.version = 25.0.4+7-LTS\n    os.arch = aarch64\n    os.name = Mac OS X\n    os.version = 27.2.1\n    sun.arch.data.model = 64\n",
  "jmh_args": "-wi 2 -w 5s -i 3 -r 10s -f 3 -t 1 -rf json",
  "captured_at": "2026-12-18T05:48:53Z"
}
```

<!-- BENCHMARKS:END -->

