/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.security;

import java.lang.reflect.*;
import java.math.*;
import java.nio.charset.*;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.*;
import java.util.function.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.algorithm.ec.*;
import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.algorithm.rsa.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * RFC 8725 (BCP 225) compliance suite. Each test documents the BCP item it validates with a
 * {@code // RFC 8725 §X.Y - <item>} comment.
 *
 * @author Daniel DeGroff
 */
public class RFC8725ComplianceTest extends BaseJWTTest {
  private static final String HMAC_SECRET_32 = "super-secret-key-that-is-at-least-32-bytes-long!!";

  private static String b64(String raw) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Synthesize an RSA public key with a modulus of exactly {@code bits} bits and the given exponent. The modulus is not
   * cryptographically valid (not a product of two primes) but is accepted by {@link KeyFactory} and exercises the
   * boundary-length checks in {@code RSAFamily}.
   */
  private static RSAPublicKey syntheticRsa(int bits, BigInteger exponent) throws Exception {
    BigInteger modulus = BigInteger.ONE.shiftLeft(bits - 1).setBit(0);
    return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent));
  }

  // RFC 8017 §3 - RSA public exponent e must satisfy 2 < e < n and be odd
  // FIPS 186-5 §A.1.1 - and e < 2^256
  @Test(dataProvider = "rsaPublicExponents")
  public void rfc8017_section_3_rsaPublicExponentBounds(BigInteger exponent, String message) throws Exception {
    // Use case: An RSA key whose public exponent is broken or oversized is rejected, and one with a sound exponent is
    // accepted. Depends on the provider, which may refuse a broken exponent before this library sees the key.
    RSAPublicKey key;
    try {
      key = syntheticRsa(2048, exponent);
    } catch (InvalidKeySpecException | IllegalArgumentException e) {
      // The provider refused to build the key, which is a rejection too.
      assertNotNull(message, "The provider rejected exponent [" + exponent + "], which must be accepted");
      return;
    }

    if (message == null) {
      assertNotNull(RSAVerifier.newVerifier(Algorithm.RS256, key));
    } else {
      InvalidKeyTypeException e = expectThrows(InvalidKeyTypeException.class, () -> RSAVerifier.newVerifier(Algorithm.RS256, key));
      assertEquals(e.getMessage(), message);
    }
  }

  @DataProvider(name = "rsaPublicExponents")
  public Object[][] rsaPublicExponents() {
    return new Object[][]{
        // (exponent, rejection message or null when accepted)
        // Maps everything to 1.
        {BigInteger.ZERO, "RSA public exponent [0] is less than the minimum acceptable value [3]"},
        // RSA becomes the identity function.
        {BigInteger.ONE, "RSA public exponent [1] is less than the minimum acceptable value [3]"},
        // Below the minimum, and even.
        {BigInteger.TWO, "RSA public exponent [2] is less than the minimum acceptable value [3]"},
        // Even.
        {BigInteger.valueOf(4), "RSA public exponent [4] is even; must be odd per PKCS#1"},
        // The smallest and the largest accepted exponents.
        {BigInteger.valueOf(3), null},
        {BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE), null},
        // Above the FIPS 186-5 ceiling.
        {BigInteger.ONE.shiftLeft(256).setBit(0), "RSA public exponent bit length [257] exceeds the maximum of [256] bits"},
        // The standard exponent.
        {BigInteger.valueOf(65537), null}
    };
  }

  // RFC 8725 §2.1 - HMAC-with-RSA-public-key (cross-algorithm) attack rejected
  @Test
  public void rfc8725_section_2_1_hmacWithRsaPublicKeyAttackRejected() {
    // Use case: A token forged by using an RSA public key as an HMAC secret is rejected for a missing verifier when
    // decoded with the RSA verifier.
    JWT jwt = JWT.builder().subject("abc").build();
    String rsaPub = readFile("rsa_public_key_2048.pem");
    String forged = new JWTEncoder().encode(jwt, HMACSigner.newSHA512Signer(rsaPub));

    Verifier rsaVerifier = RSAVerifier.newVerifier(Algorithm.RS256, rsaPub);
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(forged, VerifierResolver.of(rsaVerifier)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [HS512]");
  }

  // RFC 8725 §2.1 - "none" alg attack rejected
  @Test
  public void rfc8725_section_2_1_noneAlgAttackRejected() {
    // Use case: An unsigned token is rejected when the decoder is given a verifier for a signing algorithm.
    String header = b64("""
        {
          "alg": "none",
          "typ": "JWT"
        }""");
    String payload = b64("""
        {"sub":"abc"}""");
    String token = header + "." + payload + ".";
    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32);
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(hmac)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [none]");
  }

  // RFC 8725 §2.1 - signature stripping rejected (MissingSignatureException)
  @Test
  public void rfc8725_section_2_1_signatureStrippingRejected() {
    // Use case: A signed token with its signature segment and separator cut off is rejected for a missing signature.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));
    String stripped = token.substring(0, token.lastIndexOf('.'));

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32);
    MissingSignatureException e = expectThrows(MissingSignatureException.class, () -> new JWTDecoder().decode(stripped, VerifierResolver.of(hmac)));
    assertEquals(e.getMessage(), "Encoded JWT is missing a signature; expected three dot-separated segments");
  }

  // RFC 8725 §2.2 - HS256 with 31-byte secret rejected (InvalidKeyLengthException) -- weak symmetric key
  @Test
  public void rfc8725_section_2_2_weakSymmetricKeyRejected() {
    // Use case: A secret one byte shorter than the algorithm's minimum is rejected when the verifier is built.
    byte[] tooShort = new byte[31];
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class, () -> HMACVerifier.newVerifier(Algorithm.HS256, tooShort));
    assertEquals(e.getMessage(), "Secret length [31] bytes is less than required [32] bytes for algorithm [HS256]");
  }

  // RFC 8725 §2.6 - Multiplicity of JSON encodings (base64URL strictness)
  @Test
  public void rfc8725_section_2_6_base64UrlStrictDecoding() {
    // Use case: A token whose header segment carries a character outside the Base64URL alphabet is rejected.
    String token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9+." + b64("""
        {"sub":"abc"}""") + ".sig";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32))));
    assertEquals(e.getMessage(), "JWT [header] segment is not valid base64URL");
    assertNotNull(e.getCause());
  }

  // RFC 8725 §2.6 - duplicate JSON keys are rejected by default, in the header and in the claims
  @Test
  public void rfc8725_section_2_6_duplicateJsonKeysRejected() {
    // Use case: A repeated member is rejected by default in the claims, including a registered claim and a null
    // occurrence, and in the header.
    // A custom claim.
    byte[] dup = """
        {
          "a": 1,
          "a": 2
        }""".getBytes(StandardCharsets.UTF_8);
    assertNotNull(expectThrows(JSONProcessingException.class, () -> JWT.fromJSON(dup, null)).getCause());

    // A registered claim.
    assertNotNull(expectThrows(JSONProcessingException.class, () -> JWT.fromJSON("""
        {
          "exp": 1,
          "exp": 2
        }""".getBytes(StandardCharsets.UTF_8), null)).getCause());

    // A null occurrence.
    assertNotNull(expectThrows(JSONProcessingException.class, () -> JWT.fromJSON("""
        {
          "a": null,
          "a": 2
        }""".getBytes(StandardCharsets.UTF_8), null)).getCause());

    // A header parameter.
    assertNotNull(expectThrows(JSONProcessingException.class, () -> Header.fromJSON("""
        {
          "alg": "HS256",
          "alg": "none"
        }""".getBytes(StandardCharsets.UTF_8))).getCause());
  }

  // RFC 8725 §2.8 - Cross-JWT confusion -- expectedType + expectedAlgorithms enforce mutual exclusivity
  @Test
  public void rfc8725_section_2_8_crossJwtConfusionViaTypAndAlg() {
    // Use case: A decoder configured for one token type rejects a validly signed token of another type, naming both
    // types.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt,
        HMACSigner.newSHA256Signer(HMAC_SECRET_32),
        b -> b.typ("at+jwt"));

    // A decoder that expects a different type rejects the token.
    JWTDecoder idTokenDecoder = JWTDecoder.builder()
                                          .expectedType("id+jwt")
                                          .expectedAlgorithms(new HashSet<>(Collections.singletonList(Algorithm.HS256)))
                                          .build();
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> idTokenDecoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32))));
    assertEquals(e.getMessage(), "Header [typ] [at+jwt] does not match expectedType [id+jwt]");
  }

  // RFC 8725 §3.10 - Do not trust received claims: signature verified BEFORE payload parsing.
  @Test
  public void rfc8725_section_3_10_signatureVerifiedBeforePayloadParse() {
    // Use case: A token whose payload was swapped for JSON that is not an object fails signature verification, so
    // the unauthenticated payload is never parsed.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));
    String[] parts = token.split("\\.");

    // Swap the payload and keep the original signature.
    String tampered = parts[0] + "." + b64("""
        "not-an-object\"""") + "." + parts[2];
    expectThrows(InvalidJWTSignatureException.class, () -> new JWTDecoder().decode(tampered, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32))));
  }

  // RFC 8725 §3.10 - Caller-supplied Consumer<JWT> validator runs AFTER signature/time validation.
  @Test
  public void rfc8725_section_3_10_validatorHookSignatureExists() throws Exception {
    // Use case: The decoder exposes a decode method that takes a caller-supplied claims validator.
    Method m = JWTDecoder.class.getMethod("decode", String.class, VerifierResolver.class, Consumer.class);
    assertNotNull(m, "JWTDecoder.decode(String, VerifierResolver, Consumer<JWT>) must exist");
  }

  // RFC 8725 §3.11 - expectedType accepts matching typ
  @Test
  public void rfc8725_section_3_11_expectedTypeAcceptsMatchingTyp() {
    // Use case: A decoder that expects a token type decodes a token whose header declares that type.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt,
        HMACSigner.newSHA256Signer(HMAC_SECRET_32),
        b -> b.typ("at+jwt"));

    JWTDecoder decoder = JWTDecoder.builder().expectedType("at+jwt").build();
    JWT decoded = decoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    assertEquals(decoded.subject(), "abc");
  }

  // RFC 8725 §3.11 - expectedType rejects mismatched typ
  @Test
  public void rfc8725_section_3_11_expectedTypeRejectsMismatchedTyp() {
    // Use case: A decoder that expects a token type rejects a token whose header declares a different one, naming
    // both types.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt,
        HMACSigner.newSHA256Signer(HMAC_SECRET_32),
        b -> b.typ("dpop+jwt"));

    JWTDecoder decoder = JWTDecoder.builder().expectedType("at+jwt").build();
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> decoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32))));
    assertEquals(e.getMessage(), "Header [typ] [dpop+jwt] does not match expectedType [at+jwt]");
  }

  // RFC 8725 §3.12 - verifier per algorithm family (binding enforced via canVerify)
  @Test
  public void rfc8725_section_3_12_verifierPerAlgorithmFamilyBoundViaCanVerify() {
    // Use case: An HMAC-signed token is rejected for a missing verifier when the only verifier offered belongs to
    // the RSA family.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));

    Verifier rsaVerifier = RSAVerifier.newVerifier(Algorithm.RS256, readFile("rsa_public_key_2048.pem"));
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(rsaVerifier)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [HS256]");
  }

  // RFC 8725 §3.1 - algorithm verification: header alg must match verifier's canVerify
  @Test
  public void rfc8725_section_3_1_algorithmVerificationViaCanVerify() {
    // Use case: A token is rejected for a missing verifier when the resolved verifier does not support the algorithm
    // in the token's header.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")));

    Verifier rsaVerifier = RSAVerifier.newVerifier(Algorithm.RS256, readFile("rsa_public_key_2048.pem"));
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(rsaVerifier)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [ES256]");
  }

  // RFC 8725 §3.1 - expectedAlgorithms whitelist rejects out-of-set alg before verifier selection
  @Test
  public void rfc8725_section_3_1_expectedAlgorithmsWhitelistRejectsOutOfSet() {
    // Use case: A decoder restricted to a set of algorithms rejects a token signed with an algorithm outside the
    // set, even when a working verifier for it is offered.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));

    JWTDecoder decoder = JWTDecoder.builder()
                                   .expectedAlgorithms(new HashSet<>(Collections.singletonList(Algorithm.RS256)))
                                   .build();
    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32);
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> decoder.decode(token, VerifierResolver.of(hmac)));
    assertEquals(e.getMessage(), "Header [alg] [HS256] is not in the expectedAlgorithms whitelist");
  }

  // RFC 8725 §3.2 - Use appropriate algorithms (no Algorithm.NONE constant)
  @Test
  public void rfc8725_section_3_2_noNoneAlgorithmConstant() throws Exception {
    // Use case: No public algorithm constant names the unsecured algorithm, in any letter case.
    for (java.lang.reflect.Field f : Algorithm.class.getFields()) {
      if (Modifier.isStatic(f.getModifiers()) && f.getType() == Algorithm.class) {
        Algorithm a = (Algorithm) f.get(null);
        if (a == null) continue;
        assertFalse("none".equalsIgnoreCase(a.name()), "Library must not expose a public 'none' Algorithm constant; found " + f.getName());
      }
    }
  }

  // RFC 8725 §3.3 - Validate all cryptographic operations: verifier failure throws
  @Test
  public void rfc8725_section_3_3_verifierFailureThrows() {
    // Use case: A token whose signature was altered fails verification instead of being returned.
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));
    char last = token.charAt(token.length() - 1);
    String tampered = token.substring(0, token.length() - 1) + (last == 'A' ? 'B' : 'A');

    expectThrows(InvalidJWTSignatureException.class, () -> new JWTDecoder().decode(tampered, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32))));
  }

  // RFC 8725 §3.4 - Validate cryptographic inputs (maxInputBytes / maxNestingDepth)
  @Test
  public void rfc8725_section_3_4_inputSizeCapped() {
    // Use case: A token longer than the decoder's input size limit is rejected before it is parsed.
    JWTDecoder decoder = JWTDecoder.builder().maxInputBytes(100).build();
    String header = b64("""
        {"alg":"HS256"}""");
    String payload = b64("""
        {"sub":"{{sub}}"}""".replace("{{sub}}", "a".repeat(200)));
    String token = header + "." + payload + ".sig";
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> decoder.decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32))));
    assertEquals(e.getMessage(), "Encoded JWT exceeds maxInputBytes [100]");
  }

  // RFC 8725 §3.5 - RSA 1024-bit key rejected (InvalidKeyLengthException) -- insufficient entropy
  @Test
  public void rfc8725_section_3_5_rsa1024BitKeyRejected() {
    // Use case: An RSA key well below the minimum modulus size is rejected when the verifier is built.
    String pem = readFile("rsa_public_key_1024.pem");
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class, () -> RSAVerifier.newVerifier(Algorithm.RS256, pem));
    assertEquals(e.getMessage(), "Key length [1024] bits is less than required 2048 bits");
  }

  // RFC 8725 §3.5 - 2046-bit modulus is below the documented minimum (2047)
  @Test
  public void rfc8725_section_3_5_rsa2046BitModulusRejected() throws Exception {
    // Use case: An RSA modulus one bit below the smallest size the library tolerates is rejected.
    RSAPublicKey key = syntheticRsa(2046, BigInteger.valueOf(65537));
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class, () -> RSAVerifier.newVerifier(Algorithm.RS256, key));
    assertEquals(e.getMessage(), "Key length [2046] bits is less than required 2048 bits");
  }

  // RFC 8725 §3.5 - 2047-bit modulus is accepted (documented deviation; see SECURITY.md)
  @Test
  public void rfc8725_section_3_5_rsa2047BitModulusAccepted() throws Exception {
    // Use case: An RSA modulus one bit short of the nominal minimum is accepted, since key generators occasionally
    // emit one.
    RSAPublicKey key = syntheticRsa(2047, BigInteger.valueOf(65537));
    assertNotNull(RSAVerifier.newVerifier(Algorithm.RS256, key));
  }

  // RFC 8725 §3.5 - 2048-bit modulus is accepted (the nominal RFC 8725 floor)
  @Test
  public void rfc8725_section_3_5_rsa2048BitModulusAccepted() throws Exception {
    // Use case: An RSA modulus of exactly the nominal minimum size is accepted.
    RSAPublicKey key = syntheticRsa(2048, BigInteger.valueOf(65537));
    assertNotNull(RSAVerifier.newVerifier(Algorithm.RS256, key));
  }

  // RFC 8725 §3.7 - UTF-8 used for all JSON and base64URL decoding (round-trip non-ASCII)
  @Test
  public void rfc8725_section_3_7_utf8UsedThroughout() {
    // Use case: A claim holding non-ASCII text survives an encode and a verified decode unchanged.
    JWT jwt = JWT.builder().subject("résumé—\u00e9").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));
    JWT decoded = new JWTDecoder().decode(token,
        VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    assertEquals(decoded.subject(), "résumé—\u00e9");
  }

  // RFC 8725 §3.8 - Validate issuer and subject (Caller responsibility)
  @Test
  public void rfc8725_section_3_8_validatorHookPropagatesIssuerCheck() {
    // Use case: An exception thrown by the caller's claims validator for an unwanted issuer reaches the caller of
    // decode unchanged.
    JWT jwt = JWT.builder().subject("abc").issuer("evil-issuer").build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));

    Consumer<JWT> issuerCheck = decoded -> {
      if (!"good-issuer".equals(decoded.issuer())) {
        throw new InvalidJWTException("issuer not allowed: [" + decoded.issuer() + "]");
      }
    };
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)), issuerCheck));
    assertEquals(e.getMessage(), "issuer not allowed: [evil-issuer]");
  }

  // RFC 8725 §3.9 - Use and validate audience (Caller responsibility)
  @Test
  public void rfc8725_section_3_9_audienceListAndHasAudienceHelper() {
    // Use case: A decoded token returns its audiences as a list and reports membership for each audience it carries
    // and for none it does not.
    JWT jwt = JWT.builder().subject("abc")
                 .audience(java.util.Arrays.asList("svc-a", "svc-b")).build();
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(HMAC_SECRET_32));
    JWT decoded = new JWTDecoder().decode(token,
        VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, HMAC_SECRET_32)));
    assertEquals(decoded.audience(), List.of("svc-a", "svc-b"));
    assertTrue(decoded.hasAudience("svc-a"));
    assertTrue(decoded.hasAudience("svc-b"));
    assertFalse(decoded.hasAudience("svc-c"));
  }
}
