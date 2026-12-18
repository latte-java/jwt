/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */
package org.lattejava.jwt.benchmarks.harness;

import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * Shared JMH @Benchmark surface. Per-library subclasses supply an adapter via
 * {@link #createAdapter()} — JMH's annotation processor walks the class hierarchy and
 * materializes the @Benchmark methods on each subclass.
 *
 * Every method runs in throughput mode only. On one thread, average time is the reciprocal of
 * throughput, so measuring it as well would add run time without adding information.
 *
 * @return values are returned to JMH so the framework suppresses dead-code elimination.
 */
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public abstract class AbstractJwtBenchmark {

  protected JwtBenchmarkAdapter adapter;
  protected String hs256Token;
  protected String rs256Token;
  protected String ps256Token;
  protected String es256Token;
  protected String ed25519Token;

  protected abstract JwtBenchmarkAdapter createAdapter();

  @Setup
  public void setup() throws Exception {
    Fixtures fixtures = Fixtures.loadDefault();
    adapter = createAdapter();
    adapter.prepare(fixtures);
    hs256Token = adapter.encode(BenchmarkAlgorithm.HS256);
    rs256Token = adapter.encode(BenchmarkAlgorithm.RS256);
    ps256Token = encodeIfSupported(BenchmarkAlgorithm.PS256);
    es256Token = adapter.encode(BenchmarkAlgorithm.ES256);
    ed25519Token = encodeIfSupported(BenchmarkAlgorithm.ED25519);
  }

  // A library without the algorithm leaves its token null. Its benchmarks for that algorithm then throw
  // UnsupportedOperationException, so JMH records no result and the report shows the library as absent.
  private String encodeIfSupported(BenchmarkAlgorithm alg) throws Exception {
    try {
      return adapter.encode(alg);
    } catch (UnsupportedOperationException e) {
      return null;
    }
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public String hs256_encode() throws Exception {
    return adapter.encode(BenchmarkAlgorithm.HS256);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object hs256_decode_verify_validate() throws Exception {
    return adapter.decodeVerifyValidate(BenchmarkAlgorithm.HS256, hs256Token);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public String rs256_encode() throws Exception {
    return adapter.encode(BenchmarkAlgorithm.RS256);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object rs256_decode_verify_validate() throws Exception {
    return adapter.decodeVerifyValidate(BenchmarkAlgorithm.RS256, rs256Token);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public String ps256_encode() throws Exception {
    return adapter.encode(BenchmarkAlgorithm.PS256);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object ps256_decode_verify_validate() throws Exception {
    return adapter.decodeVerifyValidate(BenchmarkAlgorithm.PS256, ps256Token);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public String es256_encode() throws Exception {
    return adapter.encode(BenchmarkAlgorithm.ES256);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object es256_decode_verify_validate() throws Exception {
    return adapter.decodeVerifyValidate(BenchmarkAlgorithm.ES256, es256Token);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public String ed25519_encode() throws Exception {
    return adapter.encode(BenchmarkAlgorithm.ED25519);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object ed25519_decode_verify_validate() throws Exception {
    return adapter.decodeVerifyValidate(BenchmarkAlgorithm.ED25519, ed25519Token);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object unsafe_decode_claims() throws Exception {
    return adapter.unsafeDecodeClaims(hs256Token);
  }

  @Benchmark
  @BenchmarkMode(Mode.Throughput)
  public Object unsafe_decode_full() throws Exception {
    return adapter.unsafeDecodeFull(hs256Token);
  }
}
