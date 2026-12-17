/*
 * Copyright (c) 2026, the latte-java project authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific
 * language governing permissions and limitations under the License.
 */

package org.lattejava.jwt.algorithm.hmac;

import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;

import org.lattejava.jwt.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class HMACVerifierTest extends BaseJWTTest {
  /** An algorithm and the shortest secret it accepts in bytes. */
  @DataProvider(name = "minimumSecretLengths")
  public Object[][] minimumSecretLengths() {
    return new Object[][]{
        {Algorithm.HS256, 32},
        {Algorithm.HS384, 48},
        {Algorithm.HS512, 64}
    };
  }

  @Test
  public void canVerify() {
    // Use case: A verifier accepts only the algorithm it was bound to, and rejects the other hash sizes and every
    // other algorithm family.
    String secret = "super-secret-key-that-is-at-least-64-bytes-long-for-sha512-algorithm-compat-requirement!!";
    Verifier hs256 = HMACVerifier.newVerifier(Algorithm.HS256, secret);
    Verifier hs384 = HMACVerifier.newVerifier(Algorithm.HS384, secret);
    Verifier hs512 = HMACVerifier.newVerifier(Algorithm.HS512, secret);

    assertTrue(hs256.canVerify(Algorithm.HS256));
    assertFalse(hs256.canVerify(Algorithm.HS384));
    assertFalse(hs256.canVerify(Algorithm.HS512));

    assertFalse(hs384.canVerify(Algorithm.HS256));
    assertTrue(hs384.canVerify(Algorithm.HS384));
    assertFalse(hs384.canVerify(Algorithm.HS512));

    assertFalse(hs512.canVerify(Algorithm.HS256));
    assertFalse(hs512.canVerify(Algorithm.HS384));
    assertTrue(hs512.canVerify(Algorithm.HS512));

    // Algorithms from other families are rejected by every verifier.
    for (Verifier v : new Verifier[]{hs256, hs384, hs512}) {
      assertFalse(v.canVerify(Algorithm.ES256));
      assertFalse(v.canVerify(Algorithm.ES384));
      assertFalse(v.canVerify(Algorithm.ES512));
      assertFalse(v.canVerify(Algorithm.PS256));
      assertFalse(v.canVerify(Algorithm.PS384));
      assertFalse(v.canVerify(Algorithm.PS512));
      assertFalse(v.canVerify(Algorithm.RS256));
      assertFalse(v.canVerify(Algorithm.RS384));
      assertFalse(v.canVerify(Algorithm.RS512));
      assertFalse(v.canVerify(null));
    }
  }

  @Test
  public void test_missing_path_rejected() {
    // Use case: A path that cannot be read fails with the verifier exception naming the path and chaining the I/O
    // failure.
    JWTVerifierException e = expectThrows(JWTVerifierException.class,
        () -> HMACVerifier.newVerifier(Algorithm.HS256, getPath("does_not_exist.txt")));
    assertEquals(e.getMessage(), "Unable to read file from path [" + getPath("does_not_exist.txt") + "]");
    assertTrue(e.getCause() instanceof IOException);
  }

  @Test
  public void test_nullSecret_throwsNpe() {
    // Use case: A null secret, given as a string or as bytes, is rejected when the verifier is built.
    NullPointerException string = expectThrows(NullPointerException.class, () -> HMACVerifier.newVerifier(Algorithm.HS256, (String) null));
    assertEquals(string.getMessage(), "secret");

    NullPointerException bytes = expectThrows(NullPointerException.class, () -> HMACVerifier.newVerifier(Algorithm.HS256, (byte[]) null));
    assertEquals(bytes.getMessage(), "secret");
  }

  @Test
  public void test_secretFromPath() throws IOException {
    // Use case: A verifier built from a file holding the secret accepts a token signed with that secret.
    String secret = "super-secret-key-that-is-at-least-32-bytes-long!!";
    Path path = Files.createTempFile("hmac-secret", ".txt");
    try {
      Files.writeString(path, secret);
      String encoded = new JWTEncoder().encode(JWT.builder().subject("abc").build(), HMACSigner.newSHA256Signer(secret));

      JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, path)));
      assertEquals(decoded.subject(), "abc");
    } finally {
      Files.deleteIfExists(path);
    }
  }

  @Test
  public void test_secretIsDefensivelyCopied() {
    // Use case: Changing the caller's secret array after the verifier is built does not change which signatures it
    // accepts.
    String secretString = "super-secret-key-that-is-at-least-32-bytes-long!!";
    byte[] original = secretString.getBytes(StandardCharsets.UTF_8);
    Verifier verifier = HMACVerifier.newVerifier(Algorithm.HS256, original);

    // Sign a token with the original secret.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(secretString));

    // Overwrite the caller's array.
    for (int i = 0; i < original.length; i++) {
      original[i] = 0;
    }

    // The verifier still validates against the original secret.
    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(verifier));
    assertEquals(decoded.subject(), "abc");
  }

  @Test(dataProvider = "minimumSecretLengths")
  public void test_secretLengthBoundary(Algorithm algorithm, int minimumLength) {
    // Use case: A secret exactly as long as the hash output is accepted, and one byte shorter is rejected with a
    // message stating both lengths and the algorithm.
    assertTrue(HMACVerifier.newVerifier(algorithm, new byte[minimumLength]).canVerify(algorithm));

    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class,
        () -> HMACVerifier.newVerifier(algorithm, new byte[minimumLength - 1]));
    assertEquals(e.getMessage(), "Secret length [" + (minimumLength - 1) + "] bytes is less than required [" + minimumLength
        + "] bytes for algorithm [" + algorithm.name() + "]");
  }

  @Test
  public void test_tamperedSignature() {
    // Use case: A token whose signature was altered after signing is rejected as having an invalid signature.
    JWT jwt = JWT.builder().subject("123456789").build();
    Signer signer = HMACSigner.newSHA256Signer("super-secret-key-that-is-at-least-32-bytes-long!!");
    String encodedJWT = new JWTEncoder().encode(jwt, signer);

    // Change the first character of the signature.
    int signatureStart = encodedJWT.lastIndexOf('.') + 1;
    char flipped = encodedJWT.charAt(signatureStart) == 'A' ? 'B' : 'A';
    String tampered = encodedJWT.substring(0, signatureStart) + flipped + encodedJWT.substring(signatureStart + 1);

    expectThrows(InvalidJWTSignatureException.class, () ->
        new JWTDecoder().decode(tampered, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, "super-secret-key-that-is-at-least-32-bytes-long!!"))));
  }

  @Test
  public void test_wrong_algorithm_family_rejected() {
    // Use case: An algorithm from another family is rejected when the verifier is built, with a message naming it.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> HMACVerifier.newVerifier(Algorithm.RS256, "super-secret-key-that-is-at-least-32-bytes-long!!"));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [RS256]");
  }

  @Test
  public void test_wrongSecret() {
    // Use case: A token verified with a different secret than it was signed with is rejected as having an invalid
    // signature.
    JWT jwt = JWT.builder().subject("123456789").build();
    Signer signer = HMACSigner.newSHA256Signer("super-secret-key-that-is-at-least-32-bytes-long!!");
    String encodedJWT = new JWTEncoder().encode(jwt, signer);

    expectThrows(InvalidJWTSignatureException.class, () ->
        new JWTDecoder().decode(encodedJWT, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, "wrong-secret-key-that-is-at-least-32-bytes-long!!"))));
  }
}
