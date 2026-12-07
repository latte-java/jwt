/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.nio.charset.*;
import java.time.*;
import java.util.*;

import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.json.JSONParserConfig;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Validates which defenses still run on {@link JWTDecoder#decodeUnsecured(String)}. For every defense we assert either
 * that it fires (when applicable to unsecured) or that it does NOT fire (when explicitly skipped because the token is
 * not authenticated).
 *
 * @author Daniel DeGroff
 */
public class DecodeUnsecuredTest {
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";

  private static String b64(String raw) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
  }

  @Test
  public void base64UrlStrictness_fires() {
    // Use case: A segment with a character outside the Base64URL alphabet is rejected by the unsecured decode.
    String header = b64("""
        {"alg":"none"}""") + "+";
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeUnsecured(token));
    assertEquals(e.getMessage(), "JWT [header] segment is not valid base64URL");
    assertTrue(e.getCause() instanceof IllegalArgumentException);
  }

  @Test
  public void crit_doesNotRun() {
    // Use case: The unsecured decode returns the token even when its critical parameter list names a parameter the
    // decoder does not understand.
    String header = b64("""
        {
          "alg": "none",
          "crit": ["unknown-ext"],
          "unknown-ext": 1
        }""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";

    JWT jwt = new JWTDecoder().decodeUnsecured(token);
    assertEquals(jwt.subject(), "abc");
    assertEquals(jwt.header().get("crit"), List.of("unknown-ext"));
  }

  @Test
  public void duplicateJsonKeys_defaultRejection_fires() {
    // Use case: The unsecured decode rejects a repeated claim under the default parse configuration.
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {
          "sub": "abc",
          "sub": "def"
        }""");
    String token = header + "." + payload + ".";
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decodeUnsecured(token));
    assertNotNull(e.getCause());
  }

  @Test
  public void expectedAlgorithms_doesNotRun() {
    // Use case: The unsecured decode returns a token whose algorithm is outside the decoder's expected algorithms.
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";

    JWTDecoder decoder = JWTDecoder.builder()
                                   .expectedAlgorithms(new HashSet<>(Collections.singletonList(Algorithm.RS256)))
                                   .build();
    JWT jwt = decoder.decodeUnsecured(token);
    assertEquals(jwt.subject(), "abc");
    assertEquals(jwt.header().alg().name(), "none");
  }

  @Test
  public void expectedType_notEnforcedOnUnsecured() {
    // Use case: The unsecured decode returns a token whose type differs from the decoder's expected type, with the
    // header type as sent.
    String header = b64("""
        {
          "alg": "none",
          "typ": "JWT"
        }""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";

    JWTDecoder decoder = JWTDecoder.builder().expectedType("at+jwt").build();
    JWT jwt = decoder.decodeUnsecured(token);
    assertEquals(jwt.subject(), "abc");
    assertEquals(jwt.header().typ(), "JWT");
  }

  @Test
  public void headerShapeValidation_fires() {
    // Use case: The unsecured decode rejects a header whose registered parameter has the wrong shape.
    String header = b64("""
        {
          "alg": "none",
          "crit": "notAnArray"
        }""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeUnsecured(token));
    assertEquals(e.getMessage(), "Header [crit] must be a JSON array of strings");
  }

  @Test
  public void maxInputBytes_fires() {
    // Use case: The unsecured decode rejects a token longer than the decoder's input size limit.
    String header = b64("""
        {"alg":"none"}""");
    StringBuilder big = new StringBuilder();
    while (big.length() < 1024) big.append("aaaaaaaaaa");
    String payload = b64("""
        {"sub":"{{big}}"}""".replace("{{big}}", big));
    String token = header + "." + payload + ".";

    JWTDecoder decoder = JWTDecoder.builder().maxInputBytes(64).build();
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> decoder.decodeUnsecured(token));
    assertEquals(e.getMessage(), "Encoded JWT exceeds maxInputBytes [64]");
  }

  @Test
  public void maxNestingDepth_fires() {
    // Use case: The unsecured decode rejects claims nested deeper than the decoder's configured depth.
    StringBuilder nested = new StringBuilder();
    for (int i = 0; i < 30; i++) nested.append("""
        {"a":""");
    nested.append("1");
    for (int i = 0; i < 30; i++) nested.append("}");

    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {
          "sub": "abc",
          "deep": {{nested}}
        }""".replace("{{nested}}", nested));
    String token = header + "." + payload + ".";

    JWTDecoder decoder = JWTDecoder.builder().jsonParserConfig(c -> c.maxNestingDepth(8)).build();
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> decoder.decodeUnsecured(token));
    assertNotNull(e.getCause());
  }

  @Test
  public void maxNumberLength_fires() {
    // Use case: The unsecured decode rejects a number longer than the decoder's configured number length.
    StringBuilder digits = new StringBuilder();
    for (int i = 0; i < 1500; i++) digits.append('1');
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {
          "sub": "abc",
          "big": {{digits}}
        }""".replace("{{digits}}", digits));
    String token = header + "." + payload + ".";

    JWTDecoder decoder = JWTDecoder.builder().jsonParserConfig(c -> c.maxNumberLength(100)).build();
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> decoder.decodeUnsecured(token));
    assertNotNull(e.getCause());
  }

  @Test
  public void segmentCount_emptyThirdSegment_accepted() {
    // Use case: A token with an empty signature segment is accepted by the unsecured decode and its claims are
    // returned.
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";
    JWT jwt = new JWTDecoder().decodeUnsecured(token);
    assertEquals(jwt.subject(), "abc");
  }

  @Test
  public void segmentCount_fourSegments_invalid() {
    // Use case: A token with more than three segments is rejected by the unsecured decode.
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".s.x";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeUnsecured(token));
    assertEquals(e.getMessage(), "Encoded JWT has more than three segments; expected exactly two [.] separators. Note, JWE compact serialization is not supported");
  }

  @Test
  public void segmentCount_twoSegments_missingSignature() {
    // Use case: A token with no signature segment is rejected by the unsecured decode as missing its signature.
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload;
    MissingSignatureException e = expectThrows(MissingSignatureException.class, () -> new JWTDecoder().decodeUnsecured(token));
    assertEquals(e.getMessage(), "Encoded JWT is missing a signature; expected three dot-separated segments");
  }

  @Test
  public void signatureVerification_doesNotRun() {
    // Use case: The unsecured decode returns the claims of a signed token whose signature has been replaced.
    JWT jwt = JWT.builder().subject("abc").build();
    String real = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));
    String tampered = real.substring(0, real.lastIndexOf('.') + 1) + "Zm9vYmFy";

    JWT decoded = new JWTDecoder().decodeUnsecured(tampered);
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void timeValidation_doesNotRun() {
    // Use case: The unsecured decode returns an expired token with its expiration intact.
    long pastEpoch = Instant.parse("2000-01-01T00:00:00Z").getEpochSecond();
    String header = b64("""
        {"alg":"none"}""");
    String payload = b64("""
        {
          "sub": "abc",
          "exp": {{pastEpoch}}
        }""".replace("{{pastEpoch}}", String.valueOf(pastEpoch)));
    String token = header + "." + payload + ".";

    JWT jwt = new JWTDecoder().decodeUnsecured(token);
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(pastEpoch));
  }

  @Test
  public void verifierResolution_doesNotRun() {
    // Use case: The unsecured decode needs no verifier and returns the header and claims of a signed token.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));
    JWT decoded = new JWTDecoder().decodeUnsecured(token);
    assertSame(decoded.header().alg(), Algorithm.HS256);
    assertNull(decoded.header().kid());
    assertEquals(decoded.subject(), "abc");
  }
}
