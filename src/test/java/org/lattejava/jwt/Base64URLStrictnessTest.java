/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.internal.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Base64URL strictness: any non-URL-safe-alphabet character ({@code +}, {@code /}, whitespace) injected into any
 * segment causes the token to be rejected. Header- and signature-side corruption surfaces as
 * {@link InvalidJWTException} via {@link Base64URL#decode}; payload-side corruption surfaces as
 * {@link InvalidJWTSignatureException} because payload base64URL decoding runs after signature verification, and a
 * tampered signing-input byte produces an HMAC mismatch first. Either way the token is rejected. Trailing {@code =}
 * padding is accepted by the JDK URL decoder when the resulting segment length is mod 4 = 0; we accept that on decode
 * (RFC 7515 §2's no-padding rule applies to emit, not receive).
 *
 * @author Daniel DeGroff
 */
public class Base64URLStrictnessTest {
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";

  /** A signed three-segment token. */
  private static String buildValidToken() {
    JWT jwt = JWT.builder().subject("abc").build();
    return new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));
  }

  /** Appends a character to one segment, counting the header as zero. */
  private static String corrupt(String token, int segmentIndex, char badChar) {
    String[] parts = token.split("\\.", -1);
    parts[segmentIndex] = parts[segmentIndex] + badChar;
    return parts[0] + "." + parts[1] + "." + parts[2];
  }

  @Test(dataProvider = "strictnessViolations")
  public void strictBase64url_rejects(int segmentIndex, char badChar, Class<? extends JWTException> expected, String message) {
    // Use case: A character outside the URL-safe alphabet in the header or signature is rejected as an invalid token
    // that names the segment, and one in the payload fails signature verification before the payload is decoded.
    String token = corrupt(buildValidToken(), segmentIndex, badChar);
    Verifier verifier = HMACVerifier.newVerifier(Algorithm.HS256, SECRET);

    JWTException e = expectThrows(expected, () -> new JWTDecoder().decode(token, VerifierResolver.of(verifier)));
    assertSame(e.getClass(), expected);
    assertEquals(e.getMessage(), message);
    if (expected == InvalidJWTException.class) {
      assertTrue(e.getCause() instanceof IllegalArgumentException);
    }
  }

  /** Segment index, the character appended to it, and the exception type and message the decode fails with. */
  @DataProvider(name = "strictnessViolations")
  public Object[][] strictnessViolations() {
    // A trailing padding character on the signature is not listed. The JDK decoder accepts it as optional padding when
    // the padded length is a multiple of four, the signature decodes to the same bytes, and the token still verifies.
    // RFC 7515 section 2 forbids padding on emit; a decoder may be liberal on receive.
    String header = "JWT [header] segment is not valid base64URL";
    String signature = "JWT [signature] segment is not valid base64URL";
    return new Object[][]{
        // Padding
        {0, '=', InvalidJWTException.class, header},
        {1, '=', InvalidJWTSignatureException.class, null},
        // Whitespace
        {0, ' ', InvalidJWTException.class, header},
        {1, ' ', InvalidJWTSignatureException.class, null},
        {2, ' ', InvalidJWTException.class, signature},
        {0, '\t', InvalidJWTException.class, header},
        {0, '\n', InvalidJWTException.class, header},
        // Standard-alphabet characters that are not URL-safe
        {0, '+', InvalidJWTException.class, header},
        {1, '+', InvalidJWTSignatureException.class, null},
        {2, '+', InvalidJWTException.class, signature},
        {0, '/', InvalidJWTException.class, header},
        {1, '/', InvalidJWTSignatureException.class, null},
        {2, '/', InvalidJWTException.class, signature},
    };
  }
}
