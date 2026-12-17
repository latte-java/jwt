/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.security;

import java.nio.charset.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.algorithm.ec.*;
import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.algorithm.rsa.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Algorithm confusion and {@code none}: security suite that proves the decoder rejects every documented
 * algorithm-confusion path.
 *
 * @author Daniel DeGroff
 */
public class AlgorithmConfusionTest extends BaseJWTTest {
  private static final String HMAC_SECRET_32 = "super-secret-key-that-is-at-least-32-bytes-long!!";
  private static final String HMAC_SECRET_64 = "super-secret-key-that-is-at-least-64-bytes-long-for-sha512-algorithm-compat-requirement!!";

  private static String b64(String raw) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
  }

  /** A token with a header that names the given algorithm, a fixed payload and an arbitrary signature. */
  private static String tokenWithAlg(String alg) {
    String header = b64("""
        {"alg":"{{alg}}","typ":"JWT"}""".replace("{{alg}}", alg));
    String payload = b64("""
        {"sub":"abc"}""");
    return header + "." + payload + "." + b64("anything");
  }

  @Test
  public void crossAlgorithm_ecToken_rsaVerifier_rejected() {
    // Use case: A token signed with an elliptic curve key is rejected for a missing verifier when only an RSA
    // verifier is offered.
    JWT jwt = JWT.builder().subject("123").build();
    String encoded = new JWTEncoder().encode(jwt, ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")));

    Verifier rsaVerifier = RSAVerifier.newVerifier(Algorithm.RS256, readFile("rsa_public_key_2048.pem"));
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(encoded, VerifierResolver.of(rsaVerifier)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [ES256]");
  }

  @Test
  public void crossAlgorithm_rsaToken_ecVerifier_rejected() {
    // Use case: A token signed with an RSA key is rejected for a missing verifier when only an elliptic curve
    // verifier is offered.
    JWT jwt = JWT.builder().subject("123").build();
    String encoded = new JWTEncoder().encode(jwt, RSASigner.newSHA256Signer(readFile("rsa_private_key_2048.pem")));

    Verifier ecVerifier = ECVerifier.newVerifier(readFile("ec_public_key_p_256.pem"));
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(encoded, VerifierResolver.of(ecVerifier)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [RS256]");
  }

  @Test
  public void headerAlgMismatch_hs512HeaderOverHs256Signature_rejected() {
    // Use case: A token whose header claims a stronger HMAC algorithm than the one that produced its signature fails
    // verification, so the shorter signature is never accepted.
    JWT jwt = JWT.builder().subject("123").build();

    // Sign with the weaker algorithm.
    String hs256Encoded = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_64));

    // Present the same payload and signature under a header that names the stronger algorithm.
    String payload = hs256Encoded.split("\\.")[1];
    String sig256 = hs256Encoded.split("\\.")[2];
    String fakeHeader = b64("""
        {"alg":"HS512","typ":"JWT"}""");
    String forged = fakeHeader + "." + payload + "." + sig256;

    // Decode with a verifier for the stronger algorithm and the same secret.
    Verifier hs512 = HMACVerifier.newVerifier(Algorithm.HS512, HMAC_SECRET_64);
    expectThrows(InvalidJWTSignatureException.class, () -> new JWTDecoder().decode(forged, VerifierResolver.of(hs512)));
  }

  @Test
  public void hmacForgeryWithRsaPublicKey_singleRsaVerifierRejects() {
    // Use case: A token forged by using an RSA public key as an HMAC secret is rejected for a missing verifier when
    // decoded with the RSA verifier.
    JWT jwt = JWT.builder().subject("123456789").build();
    String rsaPub = readFile("rsa_public_key_2048.pem");

    // Forge an HMAC-signed token with the public key text as the shared secret.
    String forged = new JWTEncoder().encode(jwt, HMACSigner.newSHA512Signer(rsaPub), b -> b.kid("abc"));

    Verifier rsaVerifier = RSAVerifier.newVerifier(Algorithm.RS256, rsaPub);
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(forged, VerifierResolver.of(rsaVerifier)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [HS512]");
  }

  @Test
  public void hmacForgery_kidMap_realSecretVerifier_rejects() {
    // Use case: A token forged by using an RSA public key as an HMAC secret fails verification when its key ID
    // selects an HMAC verifier that holds the real secret.
    JWT jwt = JWT.builder().subject("123456789").build();
    String forged = new JWTEncoder().encode(jwt, HMACSigner.newSHA512Signer(readFile("rsa_public_key_2048.pem")), b -> b.kid("hmac"));

    Map<String, Verifier> verifiers = new HashMap<>();
    verifiers.put("hmac", HMACVerifier.newVerifier(Algorithm.HS512, HMAC_SECRET_64));

    expectThrows(InvalidJWTSignatureException.class, () -> new JWTDecoder().decode(forged, VerifierResolver.byKid(verifiers)));
  }

  @Test
  public void missingAlgHeader_rejected() {
    // Use case: A token whose header names no algorithm is rejected as invalid before any verifier is selected.
    String header = b64("""
        {"typ":"JWT"}""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + "." + b64("anything");

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32);
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(hmac)));
    assertEquals(e.getMessage(), "Header [alg] is missing");
  }

  @Test(dataProvider = "noneCaseVariants")
  public void noneAlgorithm_alwaysRejected(String alg) {
    // Use case: A token that names the unsecured algorithm, in any letter case, is rejected for a missing verifier.
    String token = tokenWithAlg(alg);

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32);
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(hmac)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [" + alg + "]");
  }

  @DataProvider(name = "noneCaseVariants")
  public Object[][] noneCaseVariants() {
    return new Object[][]{
        {"none"},
        {"None"},
        {"NONE"},
        {"nOnE"},
    };
  }

  @Test(dataProvider = "tamperedAlgNames")
  public void tamperedAlgName_rejected(String alg) {
    // Use case: A header algorithm that differs from a standard name in any way is never matched to that algorithm's
    // verifier, and the token is rejected for a missing verifier.
    String token = tokenWithAlg(alg);

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32);
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(hmac)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [" + alg + "]");
  }

  @DataProvider(name = "tamperedAlgNames")
  public Object[][] tamperedAlgNames() {
    // Each variant mutates the JWA name so the decoder must NOT resolve it
    // to the HS256 constant (exact string match per RFC 7515 §4.1.1).
    return new Object[][]{
        {""},                 // empty string
        {" HS256"},           // leading whitespace
        {"HS256 "},           // trailing whitespace
        {"HS257"},            // typo - not a real JWA name
        {"hs256"},            // wrong case (JWA names are case-sensitive)
        {"HS256\u200B"},      // trailing zero-width space
    };
  }
}
