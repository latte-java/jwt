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
 * Confirms that methods producing a fully-formed {@link JWT} reject inputs whose header carries the JWE-only [enc]
 * parameter (RFC 8725 §3.10 JOSE token classification), and that the inspection-only helpers remain liberal so callers
 * can examine such inputs themselves.
 *
 * @author Daniel DeGroff
 */
public class JWSClassificationTest {
  private static final String JWE_NOT_SUPPORTED = "Header [enc] is present; input appears to be JWE. Note, JWE is not supported";
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";

  private static String b64(String raw) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * A three-segment token whose header carries the JWE-only encryption parameter. The signature is bogus because the
   * classification check runs before signature verification.
   */
  private static String tokenWithEncHeader() {
    String header = b64("""
        {"alg":"HS256","enc":"A256GCM"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    return header + "." + payload + ".bogusbutvalidb64";
  }

  @Test
  public void decode_rejectsHeaderWithEnc() {
    // Use case: A three-segment token whose header marks it as encrypted is rejected before signature verification,
    // so a JWE is never treated as a JWS.
    Verifier verifier = HMACVerifier.newVerifier(Algorithm.HS256, SECRET);
    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> new JWTDecoder().decode(tokenWithEncHeader(), VerifierResolver.of(verifier)));
    assertEquals(e.getMessage(), JWE_NOT_SUPPORTED);
  }

  @Test
  public void decodeClaimsUnsecured_acceptsHeaderWithEnc_doesNotInspectHeader() {
    // Use case: The unsecured claims helper does not parse the header, so it returns the claims of a token whose
    // header marks it as encrypted.
    Map<String, Object> claims = new JWTDecoder().decodeClaimsUnsecured(tokenWithEncHeader());
    assertEquals(claims, Map.of("sub", "abc"));
  }

  @Test
  public void decodeHeaderUnsecured_acceptsHeaderWithEnc_inspectionMethod() {
    // Use case: The unsecured header helper is an inspection tool, so it returns a header that marks the token as
    // encrypted and leaves the decision to the caller.
    Header header = new JWTDecoder().decodeHeaderUnsecured(tokenWithEncHeader());
    assertSame(header.alg(), Algorithm.HS256);
    assertEquals(header.get("enc"), "A256GCM");
  }

  @Test
  public void decodeUnsecured_rejectsHeaderWithEnc() {
    // Use case: The unsecured decode returns a complete token, so it rejects a header that marks the token as
    // encrypted even though it skips signature verification.
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decodeUnsecured(tokenWithEncHeader()));
    assertEquals(e.getMessage(), JWE_NOT_SUPPORTED);
  }
}
