/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

// HeaderCustomizer compiles without .alg() -- type-system enforcement that
// the encoded header's algorithm always matches the Signer's algorithm.

import java.nio.charset.*;
import java.nio.file.*;
import java.time.*;
import java.time.temporal.*;
import java.util.*;
import java.util.function.*;

import org.lattejava.jwt.algorithm.ec.*;
import org.lattejava.jwt.algorithm.ed.*;
import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.algorithm.rsa.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Round-trip {@link JWTEncoder} coverage. Sweeps every algorithm family via a DataProvider over (algorithm,
 * signer-supplier, verifier-supplier) and exercises the {@link HeaderCustomizer} surface.
 *
 * @author Daniel DeGroff
 */
public class JWTEncoderTest {
  private static final String HMAC_SECRET_32 = "super-secret-key-that-is-at-least-32-bytes-long!!";
  private static final String HMAC_SECRET_64 =
      "super-secret-key-that-is-at-least-64-bytes-long-for-sha512-algorithm-compat-requirement!!";

  private static Path getPath(String name) {
    return Paths.get("src/test/resources/" + name);
  }

  private static String readFile(String name) {
    try {
      return new String(Files.readAllBytes(Paths.get("src/test/resources/" + name)));
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  @DataProvider(name = "algorithms")
  public Object[][] algorithms() {
    return new Object[][]{
        {Algorithm.HS256,
            (Supplier<Signer>) () -> HMACSigner.newSHA256Signer(HMAC_SECRET_32),
            (Supplier<Verifier>) () -> HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)},
        {Algorithm.HS384,
            (Supplier<Signer>) () -> HMACSigner.newSHA384Signer(HMAC_SECRET_64),
            (Supplier<Verifier>) () -> HMACVerifier.newVerifier(Algorithm.HS384, HMAC_SECRET_64)},
        {Algorithm.HS512,
            (Supplier<Signer>) () -> HMACSigner.newSHA512Signer(HMAC_SECRET_64),
            (Supplier<Verifier>) () -> HMACVerifier.newVerifier(Algorithm.HS512, HMAC_SECRET_64)},
        {Algorithm.RS256,
            (Supplier<Signer>) () -> RSASigner.newSHA256Signer(readFile("rsa_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAVerifier.newVerifier(Algorithm.RS256, readFile("rsa_public_key_2048.pem"))},
        {Algorithm.RS384,
            (Supplier<Signer>) () -> RSASigner.newSHA384Signer(readFile("rsa_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAVerifier.newVerifier(Algorithm.RS384, readFile("rsa_public_key_2048.pem"))},
        {Algorithm.RS512,
            (Supplier<Signer>) () -> RSASigner.newSHA512Signer(readFile("rsa_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAVerifier.newVerifier(Algorithm.RS512, readFile("rsa_public_key_2048.pem"))},
        {Algorithm.PS256,
            (Supplier<Signer>) () -> RSAPSSSigner.newSHA256Signer(readFile("rsa_pss_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAPSSVerifier.newVerifier(Algorithm.PS256, readFile("rsa_pss_public_key_2048.pem"))},
        {Algorithm.ES256,
            (Supplier<Signer>) () -> ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")),
            (Supplier<Verifier>) () -> ECVerifier.newVerifier(readFile("ec_public_key_p_256.pem"))},
        {Algorithm.ES384,
            (Supplier<Signer>) () -> ECSigner.newSHA384Signer(readFile("ec_private_key_p_384.pem")),
            (Supplier<Verifier>) () -> ECVerifier.newVerifier(readFile("ec_public_key_p_384.pem"))},
        {Algorithm.ES512,
            (Supplier<Signer>) () -> ECSigner.newSHA512Signer(readFile("ec_private_key_p_521.pem")),
            (Supplier<Verifier>) () -> ECVerifier.newVerifier(readFile("ec_public_key_p_521.pem"))},
        {Algorithm.Ed25519,
            (Supplier<Signer>) () -> EdDSASigner.newSigner(readFile("ed_dsa_ed25519_private_key.pem")),
            (Supplier<Verifier>) () -> EdDSAVerifier.newVerifier(getPath("ed_dsa_ed25519_public_key.pem"))},
        {Algorithm.Ed448,
            (Supplier<Signer>) () -> EdDSASigner.newSigner(readFile("ed_dsa_ed448_private_key.pem")),
            (Supplier<Verifier>) () -> EdDSAVerifier.newVerifier(getPath("ed_dsa_ed448_public_key.pem"))},
    };
  }

  @Test
  public void customizer_kidNull_clears() {
    // Use case: A customizer that sets a null key ID removes the one the signer supplied from the encoded header.
    JWT jwt = JWT.builder().subject("abc").build();
    Signer signer = HMACSigner.newSHA256Signer(HMAC_SECRET_32.getBytes(), "key-1");
    String encoded = new JWTEncoder().encode(jwt, signer, b -> b.kid(null));

    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    assertNull(decoded.header().kid());
  }

  @Test
  public void customizer_kidOverride() {
    // Use case: A key ID set by the customizer replaces the one the signer supplied.
    JWT jwt = JWT.builder().subject("abc").build();
    Signer signer = HMACSigner.newSHA256Signer(HMAC_SECRET_32.getBytes(), "key-1");
    String encoded = new JWTEncoder().encode(jwt, signer, b -> b.kid("override"));

    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    assertEquals(decoded.header().kid(), "override");
  }

  @Test
  public void customizer_parameterAlg_rejected() {
    // Use case: A customizer that tries to set the algorithm through the generic setter is rejected, so the header
    // always carries the signer's algorithm.
    JWT jwt = JWT.builder().subject("abc").build();
    Signer signer = HMACSigner.newSHA256Signer(HMAC_SECRET_32);
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> new JWTEncoder().encode(jwt, signer, b -> b.parameter("alg", "none")));
    assertEquals(e.getMessage(), "HeaderCustomizer cannot set [alg] -- the algorithm is determined by the Signer");
  }

  @Test
  public void customizer_setsTypAndParameter_butNotAlg() {
    // Use case: A type and a custom parameter set by the customizer appear in the encoded header, and the algorithm
    // is still the signer's.
    JWT jwt = JWT.builder().subject("abc").build();
    Signer signer = HMACSigner.newSHA256Signer(HMAC_SECRET_32);

    String encoded = new JWTEncoder().encode(jwt, signer, b -> {
      b.typ("at+jwt");
      b.parameter("cty", "application/json");
    });

    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    Header h = decoded.header();
    assertEquals(h.typ(), "at+jwt");
    assertEquals(h.get("cty"), "application/json");
    assertSame(h.alg(), signer.algorithm());
  }

  @Test
  public void encoded_threeSegments() {
    // Use case: An encoded token is the Base64URL header JSON, the Base64URL claims JSON and a signature the
    // signer's key verifies, joined by separators.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));

    // Split into segments, keeping any empty ones.
    String[] parts = encoded.split("\\.", -1);
    assertEquals(parts.length, 3);

    // The first two segments are the header and claims JSON.
    Base64.Decoder decoder = Base64.getUrlDecoder();
    assertEquals(new String(decoder.decode(parts[0]), StandardCharsets.UTF_8), """
        {"alg":"HS256","typ":"JWT"}""");
    assertEquals(new String(decoder.decode(parts[1]), StandardCharsets.UTF_8), """
        {"sub":"abc"}""");

    // The third segment verifies over the first two.
    byte[] message = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8);
    HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32).verify(message, decoder.decode(parts[2]));
  }

  @Test
  public void encode_rejects_null_arguments() {
    // Use case: Encoding without a token or without a signer fails with a null pointer error that names the argument.
    JWT jwt = JWT.builder().subject("abc").build();
    Signer signer = HMACSigner.newSHA256Signer(HMAC_SECRET_32);

    NullPointerException noJWT = expectThrows(NullPointerException.class, () -> new JWTEncoder().encode(null, signer));
    assertEquals(noJWT.getMessage(), "jwt");

    NullPointerException noSigner = expectThrows(NullPointerException.class, () -> new JWTEncoder().encode(jwt, null));
    assertEquals(noSigner.getMessage(), "signer");
  }

  @Test
  public void encode_rejects_a_signer_with_no_algorithm() {
    // Use case: Encoding with a signer that reports no algorithm fails with a null pointer error that names it, before
    // anything is signed.
    List<byte[]> signed = new ArrayList<>();
    Signer signer = new Signer() {
      @Override
      public Algorithm algorithm() {
        return null;
      }

      @Override
      public byte[] sign(byte[]... segments) {
        signed.add(segments[0]);
        return new byte[0];
      }
    };

    NullPointerException e = expectThrows(NullPointerException.class,
        () -> new JWTEncoder().encode(JWT.builder().subject("abc").build(), signer));
    assertEquals(e.getMessage(), "signer.algorithm()");
    assertEquals(signed, List.of());
  }

  @Test
  public void encoder_preserves_signerKid() {
    // Use case: A signer's key ID is written to the encoded header when no customizer changes it.
    JWT jwt = JWT.builder().subject("abc").build();
    Signer signer = HMACSigner.newSHA256Signer(HMAC_SECRET_32.getBytes(), "key-1");
    String encoded = new JWTEncoder().encode(jwt, signer);

    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    assertEquals(decoded.header().kid(), "key-1");
  }

  @Test(dataProvider = "algorithms")
  public void roundTrip(Algorithm alg, Supplier<Signer> signerFactory, Supplier<Verifier> verifierFactory) {
    // Use case: A token signed with each supported algorithm decodes with the matching verifier to the same claims
    // and names the signer's algorithm in its header.
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    JWT original = JWT.builder()
                      .subject("subject-" + alg.name())
                      .issuer("issuer")
                      .audience("aud-1")
                      .issuedAt(now)
                      .expiresAt(now.plus(1, ChronoUnit.HOURS))
                      .id("jwt-id")
                      .claim("custom", "value")
                      .build();

    String encoded = new JWTEncoder().encode(original, signerFactory.get());
    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(verifierFactory.get()));

    assertSame(decoded.header().alg(), alg);
    assertTrue(original.claimsEquals(decoded),
        "round-trip claims should match: original=" + original + " decoded=" + decoded);
  }
}
