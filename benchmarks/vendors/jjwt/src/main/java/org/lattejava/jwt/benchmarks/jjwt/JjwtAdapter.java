/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */
package org.lattejava.jwt.benchmarks.jjwt;

import java.security.Key;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;

import javax.crypto.spec.SecretKeySpec;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;

import org.lattejava.jwt.benchmarks.harness.BenchmarkAlgorithm;
import org.lattejava.jwt.benchmarks.harness.Fixtures;
import org.lattejava.jwt.benchmarks.harness.JwtBenchmarkAdapter;

public final class JjwtAdapter implements JwtBenchmarkAdapter {

  private JwtParser ed25519Parser;
  private Key edPrivate;
  private Key ecPrivate;
  private Key ecPublic;
  private JwtParser es256Parser;
  private final long expMs = 1761411600_000L;
  private final Clock fixedClock = Clock.fixed(
      Instant.ofEpochSecond(1761408000L + 1800L), ZoneOffset.UTC);
  private Key hmacKey;
  private JwtParser hs256Parser;
  private final long iatMs = 1761408000_000L;
  private JwtParser ps256Parser;
  private Key rsaPrivate;
  private Key rsaPublic;
  private JwtParser rs256Parser;

  @Override
  public void prepare(Fixtures fixtures) {
    hmacKey    = new SecretKeySpec(fixtures.hmacKey, "HmacSHA256");
    rsaPrivate = fixtures.rsaPrivate;
    rsaPublic  = fixtures.rsaPublic;
    ecPrivate  = fixtures.ecPrivate;
    ecPublic   = fixtures.ecPublic;
    edPrivate  = fixtures.edPrivate;

    hs256Parser = parserFor((javax.crypto.SecretKey) hmacKey);
    rs256Parser = parserFor((java.security.PublicKey) rsaPublic);
    es256Parser = parserFor((java.security.PublicKey) ecPublic);
    ps256Parser = parserFor((java.security.PublicKey) rsaPublic);
    ed25519Parser = parserFor(fixtures.edPublic);
  }

  private JwtParser parserFor(javax.crypto.SecretKey key) {
    return Jwts.parser()
        .verifyWith(key)
        .clock(() -> Date.from(fixedClock.instant()))
        .requireIssuer("https://benchmarks.lattejava.org")
        .requireAudience("benchmark-audience")
        .build();
  }

  private JwtParser parserFor(java.security.PublicKey key) {
    return Jwts.parser()
        .verifyWith(key)
        .clock(() -> Date.from(fixedClock.instant()))
        .requireIssuer("https://benchmarks.lattejava.org")
        .requireAudience("benchmark-audience")
        .build();
  }

  @Override
  public String encode(BenchmarkAlgorithm alg) {
    JwtBuilder builder = Jwts.builder()
        .issuer("https://benchmarks.lattejava.org")
        .subject("5d4f7c8e-3b2a-4d1c-8e9f-1a2b3c4d5e6f")
        .audience().add("benchmark-audience").and()
        .issuedAt(new Date(iatMs))
        .notBefore(new Date(iatMs))
        .expiration(new Date(expMs))
        .id("01JK6V2N5W3YE4XJ5Y7Z8A9BC0")
        .claim("scope", "openid profile email")
        .claim("email", "test@example.com")
        .claim("email_verified", true);
    // signWith(key) picks RS256 for an RSA key, so PS256 names its algorithm.
    JwtBuilder signed = switch (alg) {
      case ED25519 -> builder.signWith(edPrivate);
      case ES256 -> builder.signWith(ecPrivate);
      case HS256 -> builder.signWith(hmacKey);
      case PS256 -> builder.signWith((java.security.PrivateKey) rsaPrivate, Jwts.SIG.PS256);
      case RS256 -> builder.signWith(rsaPrivate);
    };
    return signed.compact();
  }

  @Override
  public Object decodeVerifyValidate(BenchmarkAlgorithm alg, String token) {
    Jws<Claims> jws = switch (alg) {
      case ED25519 -> ed25519Parser.parseSignedClaims(token);
      case ES256 -> es256Parser.parseSignedClaims(token);
      case HS256 -> hs256Parser.parseSignedClaims(token);
      case PS256 -> ps256Parser.parseSignedClaims(token);
      case RS256 -> rs256Parser.parseSignedClaims(token);
    };
    return jws;
  }

  @Override
  public Object unsafeDecodeClaims(String token) {
    // jjwt 0.12+ does not expose a clean public API for parsing a signed token without
    // verifying the signature. The unsecured() builder method only accepts alg=none tokens.
    throw new UnsupportedOperationException("jjwt 0.12+ has no public API for parse-signed-without-verify");
  }

  @Override
  public Object unsafeDecodeFull(String token) {
    throw new UnsupportedOperationException("jjwt 0.12+ has no public API for parse-signed-without-verify");
  }
}
