/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;

import org.lattejava.jwt.algorithm.hmac.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * {@code crit} understood-parameters check. Structural shape validation of the {@code crit} array itself is covered in
 * {@link HeaderTest}; this class tests the decoder's runtime understanding set.
 *
 * @author Daniel DeGroff
 */
public class CritHeaderTest {
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";

  @Test
  public void crit_emptyArray_accepted() {
    // Use case: A token whose critical parameter list is empty decodes with a decoder that understands no critical
    // parameters.
    String token = encodeWithCrit(Collections.emptyList());
    JWT jwt = new JWTDecoder().decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET)));
    assertEquals(jwt.subject(), "abc");
  }

  @Test
  public void crit_listedInCriticalHeaders_accepted() {
    // Use case: A token whose critical parameters are all understood by the decoder decodes.
    String token = encodeWithCrit(Collections.singletonList("b64"));
    JWTDecoder decoder = JWTDecoder.builder()
                                   .criticalHeaders(new HashSet<>(Collections.singletonList("b64")))
                                   .build();
    JWT jwt = decoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET)));
    assertEquals(jwt.subject(), "abc");
  }

  @Test
  public void crit_multipleNames_partialUnknown_rejected() {
    // Use case: A token that lists one critical parameter the decoder understands and one it does not is rejected,
    // naming the one it does not understand.
    String token = encodeWithCrit(Arrays.asList("b64", "unknown-ext"));
    JWTDecoder decoder = JWTDecoder.builder()
                                   .criticalHeaders(new HashSet<>(Collections.singletonList("b64")))
                                   .build();
    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> decoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET))));
    assertEquals(e.getMessage(), "Header [crit] lists unrecognized critical parameter [unknown-ext]");
  }

  @Test
  public void crit_noCriticalHeadersConfigured_rejected() {
    // Use case: A decoder that was told of no critical parameters rejects a token that lists one.
    String token = encodeWithCrit(Collections.singletonList("b64"));
    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> new JWTDecoder().decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET))));
    assertEquals(e.getMessage(), "Header [crit] lists unrecognized critical parameter [b64]");
  }

  @Test
  public void crit_unrecognized_rejected() {
    // Use case: A token that lists a critical parameter the decoder does not understand is rejected, naming the
    // parameter.
    String token = encodeWithCrit(Collections.singletonList("unknown-ext"));
    JWTDecoder decoder = JWTDecoder.builder()
                                   .criticalHeaders(new HashSet<>(Collections.singletonList("b64")))
                                   .build();
    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> decoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET))));
    assertEquals(e.getMessage(), "Header [crit] lists unrecognized critical parameter [unknown-ext]");
  }

  private String encodeWithCrit(Object critValue) {
    JWT jwt = JWT.builder().subject("abc").build();
    return new JWTEncoder().encode(jwt,
        HMACSigner.newSHA256Signer(SECRET),
        b -> b.parameter("crit", critValue).parameter("b64", Boolean.FALSE));
  }
}
