/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.jwks.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class VerifiersFromJWKTest extends BaseTest {
  private static Map<String, Object> rsaJWKBase() {
    Map<String, Object> m = new HashMap<>();
    m.put("kty", "RSA");
    m.put("kid", "k1");
    m.put("alg", "RS256");
    m.put("use", "sig");
    m.put("n", "sXch9_uEVyZw4d4XNjUMl7-DnbBwfXz9V_DwiHCNL5KNg6oHEcF7T7zJDSsBmWxAOKtc6vK4Ek5oN_R5kxdovfBdRRiClNxrRwmExZGMC8oBROHFEJiOFdDmqNJZbJ-w_e8KE2j_yWctgxX9LowhOWy0VEArLjr5tLqhwAtFm6gK_DfXXyZjU2DBBL_3Iaiu0YQz-jRR4lA1IAKVLA98m_4cP3pUvP6m9Eds3qpf0CzrI4DT9byOPQQX-FQOPaWTBcOJG6L9_kg7XYmbgrUKf6JhPYiTEVNvSXpHlxF6PoJiLvCNpyhGzFtOZf3GkmwNRbAdyOJ2HyjgNtuKnHcPlw");
    m.put("e", "AQAB");
    return m;
  }

  /** Key type, algorithm, curve and coordinates of a key whose algorithm does not fit its key type and curve. */
  @DataProvider(name = "algCrvMismatches")
  public Object[][] algCrvMismatches() {
    return new Object[][]{
        {"EC", "ES256", "P-384", "AAAA", "AAAA"},
        {"EC", "ES384", "P-256", "AAAA", "AAAA"},
        {"EC", "ES512", "P-256", "AAAA", "AAAA"},
        {"EC", "ES256K", "P-256", "AAAA", "AAAA"},
        {"EC", "RS256", "P-256", "AAAA", "AAAA"},
        {"EC", "ES256", null, "AAAA", "AAAA"},
        {"OKP", "Ed25519", "Ed448", "AAAA", null},
        {"OKP", "Ed448", "Ed25519", "AAAA", null},
        {"OKP", "Ed25519", "X25519", "AAAA", null},
        {"OKP", "Ed25519", null, "AAAA", null},
        {"RSA", "ES256", null, null, null},
        {"unknown", "RS256", null, null, null},
    };
  }

  @Test
  public void fromJWK_ECAlgCrvMismatch_throwsALG_CRV_MISMATCH() {
    // Use case: An elliptic curve key whose algorithm belongs to a different curve is rejected as inconsistent.
    Map<String, Object> m = new HashMap<>();
    m.put("kty", "EC");
    m.put("kid", "k1");
    m.put("alg", "ES256");
    m.put("crv", "P-384");
    m.put("x", "AAAA");
    m.put("y", "AAAA");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);
    assertEquals(ex.getMessage(), "JWK [k1] has inconsistent [alg=ES256], [kty=EC], [crv=P-384]");
  }

  @Test
  public void fromJWK_ES256K_usableOrRejectedNamingTheCurve() {
    // Use case: Where the provider supports the curve the key yields a verifier bound to its one algorithm, and where
    // it does not, construction fails naming the curve. This test depends on the provider.
    Map<String, Object> m = new HashMap<>();
    m.put("kty", "EC");
    m.put("kid", "k1");
    m.put("alg", "ES256K");
    m.put("use", "sig");
    m.put("crv", "secp256k1");
    m.put("x", "eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5g");
    m.put("y", "SDradyajxGVdpPv8DhEIqP0XtEimhVQZnEfQj_sQ1Lg");
    try {
      Verifier v = Verifiers.fromJWK(JSONWebKey.fromMap(m));
      assertTrue(v.canVerify(Algorithm.ES256K));
      assertFalse(v.canVerify(Algorithm.ES256));
    } catch (InvalidJWKException e) {
      assertEquals(e.reason(), InvalidJWKException.Reason.PARSE_FAILURE);
      assertTrue(e.getCause().getMessage().contains("secp256k1"), e.getCause().getMessage());
    }
  }

  @Test(dataProvider = "controlCharacterJWKs")
  public void fromJWK_controlCharactersAreSanitized(Map<String, Object> jwk, InvalidJWKException.Reason reason, String message) {
    // Use case: A key member carrying control characters is rejected with a message that keeps the value but replaces
    // the control characters.
    InvalidJWKException e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(JSONWebKey.fromMap(jwk)));
    assertEquals(e.reason(), reason);
    assertEquals(e.getMessage(), message);
  }

  /** A key with control characters in one member, the reason it is rejected for, and the sanitized message. */
  @DataProvider(name = "controlCharacterJWKs")
  public Object[][] controlCharacterJWKs() {
    Map<String, Object> kid = rsaJWKBase();
    kid.put("kid", "k1\r\nforged");
    kid.put("use", "enc");

    Map<String, Object> use = rsaJWKBase();
    use.put("use", "enc\r\nforged");

    Map<String, Object> alg = rsaJWKBase();
    alg.put("alg", "RS256\r\nforged");

    Map<String, Object> crv = new HashMap<>();
    crv.put("kty", "EC");
    crv.put("kid", "k1");
    crv.put("alg", "ES256");
    crv.put("crv", "P-256\r\nforged");

    // An unrecognized kty is carried by a KeyType whose name is the raw wire value, so it reaches the message too.
    Map<String, Object> kty = rsaJWKBase();
    kty.put("kty", "RSA\r\nforged");

    return new Object[][]{
        {kid, InvalidJWKException.Reason.USE_ENC, "JWK [k1??forged] has [use=enc]; only [sig] is usable for signature verification"},
        {use, InvalidJWKException.Reason.USE_ENC, "JWK [k1] has [use=enc??forged]; only [sig] is usable for signature verification"},
        {alg, InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [k1] has inconsistent [alg=RS256??forged], [kty=RSA], [crv=null]"},
        {crv, InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [k1] has inconsistent [alg=ES256], [kty=EC], [crv=P-256??forged]"},
        {kty, InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [k1] has inconsistent [alg=RS256], [kty=RSA??forged], [crv=null]"}
    };
  }

  @Test
  public void fromJWK_HMACAlg_throwsHMAC_ALG() {
    // Use case: A key that names a symmetric algorithm is rejected, since such keys do not belong in a public key set.
    Map<String, Object> m = new HashMap<>();
    m.put("kty", "oct");
    m.put("kid", "k1");
    m.put("alg", "HS256");
    m.put("k", "AAAA");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.HMAC_ALG);
    assertEquals(ex.getMessage(), "JWK [k1] uses HMAC alg [HS256]; not usable for signature verification on a public JWKS");
  }

  @Test
  public void fromJWK_OKPAlgCrvMismatch_throwsALG_CRV_MISMATCH() {
    // Use case: An octet key pair whose algorithm names a different curve is rejected as inconsistent.
    Map<String, Object> m = new HashMap<>();
    m.put("kty", "OKP");
    m.put("kid", "k1");
    m.put("alg", "Ed25519");
    m.put("crv", "Ed448");
    m.put("x", "AAAA");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);
    assertEquals(ex.getMessage(), "JWK [k1] has inconsistent [alg=Ed25519], [kty=OKP], [crv=Ed448]");
  }

  @Test
  public void fromJWK_RSA_happyPath_returnsVerifier() {
    // Use case: A well-formed RSA key with a key ID and an algorithm yields a verifier bound to that algorithm alone.
    JSONWebKey jwk = JSONWebKey.fromMap(rsaJWKBase());
    Verifier v = Verifiers.fromJWK(jwk);
    assertNotNull(v);
    assertTrue(v.canVerify(Algorithm.RS256));
    assertFalse(v.canVerify(Algorithm.RS384));
    assertFalse(v.canVerify(Algorithm.PS256));
  }

  @Test(dataProvider = "algCrvMismatches")
  public void fromJWK_algCrvMismatch_throwsALG_CRV_MISMATCH(String kty, String alg, String crv, String x, String y) {
    // Use case: A key whose algorithm does not fit its key type and curve is rejected as inconsistent, with a message
    // naming all three.
    Map<String, Object> m = new HashMap<>();
    m.put("kty", kty);
    m.put("kid", "k1");
    m.put("alg", alg);
    if (crv != null) m.put("crv", crv);
    if (x != null) m.put("x", x);
    if (y != null) m.put("y", y);
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH,
        "[" + alg + "/" + crv + "] should be ALG_CRV_MISMATCH");
    assertEquals(ex.getMessage(), "JWK [k1] has inconsistent [alg=" + alg + "], [kty=" + kty + "], [crv=" + crv + "]");
  }

  @Test
  public void fromJWK_keyBelowMinimumSize_throwsPARSE_FAILURE() throws IOException {
    // Use case: A key that parses but is too small for a verifier is reported as a parse failure that chains the key
    // length error.
    java.security.interfaces.RSAPublicKey small = PEM.decode(Files.readString(Paths.get("src/test/resources/rsa_public_key_1024.pem"))).getPublicKey();
    byte[] modulus = small.getModulus().toByteArray();
    if (modulus[0] == 0) {
      modulus = Arrays.copyOfRange(modulus, 1, modulus.length);
    }
    Map<String, Object> m = rsaJWKBase();
    m.put("n", Base64.getUrlEncoder().withoutPadding().encodeToString(modulus));

    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.PARSE_FAILURE);
    assertEquals(ex.getMessage(), "JWK [k1] verifier construction failed");
    assertTrue(ex.getCause() instanceof InvalidKeyLengthException);
    assertEquals(ex.getCause().getMessage(), "Key length [1024] bits is less than required 2048 bits");
  }

  @Test
  public void fromJWK_missingAlg_throwsMISSING_ALG() {
    // Use case: A key with no algorithm is rejected, since a verifier is bound to exactly one algorithm.
    Map<String, Object> m = rsaJWKBase();
    m.remove("alg");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.MISSING_ALG);
    assertEquals(ex.getMessage(), "JWK [k1] is missing required member [alg]");
  }

  @Test
  public void fromJWK_missingKid_throwsMISSING_KID() {
    // Use case: A key with no key ID is rejected, since verifiers are resolved by key ID.
    Map<String, Object> m = rsaJWKBase();
    m.remove("kid");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.MISSING_KID);
    assertEquals(ex.getMessage(), "JWK is missing required member [kid]");
  }

  @Test
  public void fromJWK_missingKty_throwsPARSE_FAILURE() {
    // Use case: A key with no key type is rejected as a parse failure that names the missing member.
    Map<String, Object> m = rsaJWKBase();
    m.remove("kty");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.PARSE_FAILURE);
    assertEquals(ex.getMessage(), "JWK [k1] is missing required member [kty]");
  }

  @Test
  public void fromJWK_null_throwsNpe() {
    // Use case: A null key is rejected.
    NullPointerException e = expectThrows(NullPointerException.class, () -> Verifiers.fromJWK(null));
    assertEquals(e.getMessage(), "jwk");
  }

  @Test
  public void fromJWK_octKty_throwsKTY_OCT() {
    // Use case: A symmetric key is rejected even when it names an asymmetric algorithm, since secrets do not belong in
    // a public key set.
    Map<String, Object> m = new HashMap<>();
    m.put("kty", "oct");
    m.put("kid", "k1");
    m.put("alg", "RS256");
    m.put("k", "AAAA");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.KTY_OCT);
    assertEquals(ex.getMessage(), "JWK [k1] has [kty=oct]; symmetric secrets do not belong on a public JWKS");
  }

  @Test
  public void fromJWK_parseFailure_throwsPARSE_FAILURE() {
    // Use case: Key material that cannot be decoded is reported as a parse failure that chains the underlying error.
    Map<String, Object> m = rsaJWKBase();
    m.put("n", "***not-base64URL***");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.PARSE_FAILURE);
    assertEquals(ex.getMessage(), "JWK [k1] key material failed to parse");
    assertNotNull(ex.getCause());
  }

  @Test
  public void fromJWK_useEnc_throwsUSE_ENC() {
    // Use case: A key marked for encryption is rejected, since only signature keys build verifiers.
    Map<String, Object> m = rsaJWKBase();
    m.put("use", "enc");
    InvalidJWKException ex = expectThrows(InvalidJWKException.class,
        () -> Verifiers.fromJWK(JSONWebKey.fromMap(m)));
    assertEquals(ex.reason(), InvalidJWKException.Reason.USE_ENC);
    assertEquals(ex.getMessage(), "JWK [k1] has [use=enc]; only [sig] is usable for signature verification");
  }

  @Test
  public void fromJWK_useNullIsAllowed() {
    // Use case: A key that does not state its use yields a verifier, since the member is optional.
    Map<String, Object> m = rsaJWKBase();
    m.remove("use");
    assertTrue(Verifiers.fromJWK(JSONWebKey.fromMap(m)).canVerify(Algorithm.RS256));
  }

  @Test(dataProvider = "validAlgCrvPairs")
  public void fromJWK_validAlgCrvPair_producesUsableVerifier(String fixturePath, Algorithm expectedAlg) throws IOException {
    // Use case: Each valid pairing of algorithm, key type and curve produces a verifier bound to the expected
    // algorithm.
    @SuppressWarnings("unchecked")
    Map<String, Object> m = org.lattejava.jwt.internal.JSONBridge.parse(Files.readAllBytes(Paths.get(fixturePath)));
    m.put("kid", "k1");

    Verifier v = Verifiers.fromJWK(JSONWebKey.fromMap(m));
    assertNotNull(v, "fromJWK returned null for [" + expectedAlg + "]");
    assertTrue(v.canVerify(expectedAlg), "verifier did not accept [" + expectedAlg + "]");
  }

  @Test
  public void toPublicKey_RSA_returns_RSAPublicKey() {
    // Use case: An RSA key converts to a public key of the RSA type.
    JSONWebKey jwk = JSONWebKey.fromMap(rsaJWKBase());
    PublicKey publicKey = jwk.toPublicKey();
    assertNotNull(publicKey);
    assertTrue(publicKey instanceof RSAPublicKey);
  }

  @DataProvider(name = "validAlgCrvPairs")
  public Object[][] validAlgCrvPairs() {
    return new Object[][]{
        {"src/test/resources/jwk/ec_public_key_p_256.json", Algorithm.ES256},
        {"src/test/resources/jwk/ec_public_key_p_384.json", Algorithm.ES384},
        {"src/test/resources/jwk/ec_public_key_p_521.json", Algorithm.ES512},
        {"src/test/resources/jwk/ed_dsa_ed25519_public_key.json", Algorithm.Ed25519},
        {"src/test/resources/jwk/ed_dsa_ed448_public_key.json", Algorithm.Ed448},
    };
  }
}
