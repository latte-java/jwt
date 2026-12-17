/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.nio.charset.*;
import java.util.*;

import org.lattejava.jwt.algorithm.hmac.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Segment-count matrix: confirms how the decoder treats every structural segment-count permutation.
 *
 * @author Daniel DeGroff
 */
public class SegmentCountTest {
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";
  private static final String TOO_MANY_SEGMENTS = "Encoded JWT has more than three segments; expected exactly two [.] separators. Note, JWE compact serialization is not supported";

  private static String b64(String raw) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
  }

  /** The Base64URL header and payload segments of a well-formed token. */
  private static String[] validHeaderAndPayload() {
    String header = b64("""
        {"alg":"HS256","typ":"JWT"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    return new String[]{header, payload};
  }

  /** Token, then the exception type and message the authenticated decode rejects it with. */
  @DataProvider(name = "segmentCases")
  public Object[][] segmentCases() {
    String[] hp = validHeaderAndPayload();
    String header = hp[0];
    String payload = hp[1];
    return new Object[][]{
        // Two segments with no trailing separator
        {header + "." + payload, MissingSignatureException.class, "Encoded JWT is missing a signature; expected three dot-separated segments"},
        // Three segments with an empty signature, which the verifier rejects
        {header + "." + payload + ".", InvalidJWTSignatureException.class, null},
        // Three segments with a signature that does not match, which the verifier rejects
        {header + "." + payload + ".badbutvalidb64", InvalidJWTSignatureException.class, null},
        // Four segments
        {header + "." + payload + ".sig.extra", InvalidJWTException.class, TOO_MANY_SEGMENTS},
        // Five segments, the JWE compact shape
        {header + "." + payload + ".sig.extra.more", InvalidJWTException.class, TOO_MANY_SEGMENTS},
        // Empty first segment
        {"." + payload + ".sig", InvalidJWTException.class, "Encoded JWT header segment is empty"},
        // Empty middle segment
        {header + ".." + "sig", InvalidJWTException.class, "Encoded JWT payload segment is empty"},
    };
  }

  @Test(dataProvider = "segmentCases")
  public void segmentCounts(String input, Class<? extends Exception> expected, String message) {
    // Use case: A token with the wrong number of segments, an empty segment or a signature that does not verify is
    // rejected by the authenticated decode with the error for that defect.
    Verifier verifier = HMACVerifier.newVerifier(Algorithm.HS256, SECRET);

    Exception e = expectThrows(expected, () -> new JWTDecoder().decode(input, VerifierResolver.of(verifier)));
    assertSame(e.getClass(), expected);
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void threeSegmentsEmptySig_decodeUnsecured_succeeds() {
    // Use case: A token whose signature segment is empty is structurally valid, so the unsecured decode returns its
    // claims.
    String[] hp = validHeaderAndPayload();
    String token = hp[0] + "." + hp[1] + ".";
    JWT decoded = new JWTDecoder().decodeUnsecured(token);
    assertEquals(decoded.subject(), "abc");
    assertSame(decoded.header().alg(), Algorithm.HS256);
  }

  @Test
  public void threeSegments_realToken_succeeds() {
    // Use case: A signed three-segment token passes verification and returns its claims.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));
    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET)));
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void decodeClaimsUnsecured_fiveSegments_jweShape_rejected() {
    // Use case: A token in the JWE compact shape is rejected by the unsecured claims helper as an invalid token, so an
    // encrypted key is never fed to the JSON parser.
    String[] hp = validHeaderAndPayload();
    String token = hp[0] + "." + hp[1] + ".iv.ciphertext.tag";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeClaimsUnsecured(token));
    assertEquals(e.getMessage(), TOO_MANY_SEGMENTS);
  }

  @Test
  public void decodeClaimsUnsecured_fourSegments_rejected() {
    // Use case: A token with one segment too many is rejected by the unsecured claims helper.
    String[] hp = validHeaderAndPayload();
    String token = hp[0] + "." + hp[1] + ".sig.extra";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeClaimsUnsecured(token));
    assertEquals(e.getMessage(), TOO_MANY_SEGMENTS);
  }

  @Test
  public void decodeClaimsUnsecured_threeSegments_succeeds() {
    // Use case: The unsecured claims helper returns the claims of a well-formed signed token.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));
    Map<String, Object> claims = new JWTDecoder().decodeClaimsUnsecured(encoded);
    assertEquals(claims, Map.of("sub", "abc"));
  }

  @Test
  public void decodeHeaderUnsecured_fiveSegments_jweShape_rejected() {
    // Use case: A token in the JWE compact shape is rejected by the unsecured header helper, so a JWE protected header
    // is never returned as a JWS header.
    String[] hp = validHeaderAndPayload();
    String token = hp[0] + "." + hp[1] + ".iv.ciphertext.tag";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeHeaderUnsecured(token));
    assertEquals(e.getMessage(), TOO_MANY_SEGMENTS);
  }

  @Test
  public void decodeHeaderUnsecured_fourSegments_rejected() {
    // Use case: A token with one segment too many is rejected by the unsecured header helper.
    String[] hp = validHeaderAndPayload();
    String token = hp[0] + "." + hp[1] + ".sig.extra";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeHeaderUnsecured(token));
    assertEquals(e.getMessage(), TOO_MANY_SEGMENTS);
  }

  @Test
  public void decodeHeaderUnsecured_threeSegments_succeeds() {
    // Use case: The unsecured header helper returns the header of a well-formed signed token.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));
    Header header = new JWTDecoder().decodeHeaderUnsecured(encoded);
    assertSame(header.alg(), Algorithm.HS256);
    assertEquals(header.typ(), "JWT");
  }
}
