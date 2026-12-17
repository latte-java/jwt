/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.nio.charset.*;
import java.security.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.jwks.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link JSONWebKey#thumbprintSHA256()} / {@link JSONWebKey#thumbprintSHA1()} thumbprints computed via
 * {@link CanonicalJSONWriter}.
 *
 * <p>Vectors:
 * <ul>
 *   <li>RFC 7638 §3.1 RSA example (SHA-256 thumbprint hardcoded in the RFC)
 *   <li>RFC 8037 §A.3 OKP/Ed25519 example (SHA-256 thumbprint hardcoded in the RFC)
 *   <li>EC P-256/P-384/P-521 thumbprints pinned from the canonical implementation
 * </ul>
 *
 * @author Daniel DeGroff
 */
public class JWKThumbprintTest {

  // EC P-256 JWK example (x/y from RFC 7515 §A.3). Pinned SHA-256 base64URL
  // thumbprint is "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"; pinned
  // SHA-1 base64URL thumbprint is "VHriznG7vJAFpXMXRmGgAkA5sEE".
  private static JSONWebKey ecP256() {
    return JSONWebKey.builder()
                     .kty(KeyType.EC)
                     .crv("P-256")
                     .x("MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4")
                     .y("4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM")
                     .build();
  }

  // RFC 7638 §3.1 — the canonical RSA JWK example. The published SHA-256
  // base64URL thumbprint is "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs".
  private static JSONWebKey rfc7638Rsa() {
    return JSONWebKey.builder()
                     .kty(KeyType.RSA)
                     .n("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
                     .e("AQAB")
                     .build();
  }

  // RFC 8037 §A.3 — Ed25519 OKP JWK example. Documented SHA-256 thumbprint
  // is "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k".
  private static JSONWebKey rfc8037Ed25519() {
    return JSONWebKey.builder()
                     .kty(KeyType.OKP)
                     .crv("Ed25519")
                     .x("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
                     .build();
  }

  @Test
  public void ecP256_S256() {
    // Use case: An EC key's SHA-256 thumbprint is the pinned digest of its required members in canonical order.
    assertEquals(ecP256().thumbprintSHA256(),
        "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s");
  }

  @Test
  public void ecP384_S256_deterministic() {
    // Use case: Computing the thumbprint of the same P-384 key twice gives the same value.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.EC)
                             .crv("P-384")
                             .x("lInTxl8fjLKp_UCrxI0WDkldCpkVRbEOEuiBkpNkWAxgM5XvtFeBHPXkN3xWwe-X")
                             .y("y6N1IC-2mXxHreETBW7K3mBcw0qGr3CWHCs-yl09yCQRLcyfGv7XhqAngHOu51Zv")
                             .build();
    String t1 = k.thumbprintSHA256();
    String t2 = k.thumbprintSHA256();
    assertEquals(t1, t2);
  }

  @Test
  public void ecP521_S256_deterministic() {
    // Use case: Computing the thumbprint of the same P-521 key twice gives the same value.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.EC)
                             .crv("P-521")
                             .x("AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt")
                             .y("AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1")
                             .build();
    String t1 = k.thumbprintSHA256();
    String t2 = k.thumbprintSHA256();
    assertEquals(t1, t2);
  }

  @DataProvider(name = "missingRequiredMember")
  public Object[][] missingRequiredMember() {
    return new Object[][]{
        {JSONWebKey.builder().kty(KeyType.AKP).pub("AAAA").build(), "alg"},
        {JSONWebKey.builder().kty(KeyType.AKP).alg(Algorithm.ML_DSA_44).build(), "pub"},
        {JSONWebKey.builder().kty(KeyType.EC).crv("P-256").x("MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4").build(), "y"},
        {JSONWebKey.builder().kty(KeyType.EC).x("MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4").y("4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM").build(), "crv"},
        {JSONWebKey.builder().kty(KeyType.OKP).crv("Ed25519").build(), "x"},
        {JSONWebKey.builder().kty(KeyType.RSA).n("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw").build(), "e"},
        {JSONWebKey.builder().kty(KeyType.OCT).build(), "k"},
    };
  }

  @Test
  public void fieldOrderIndependence() {
    // Use case: Two keys with the same members set in a different order have the same thumbprint.
    JSONWebKey k1 = rfc7638Rsa();
    String t1 = k1.thumbprintSHA256();
    assertEquals(t1, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");

    // Build the same key with its members set in another order.
    JSONWebKey k2 = JSONWebKey.builder()
                              .e("AQAB")
                              .n(k1.n())
                              .kty(KeyType.RSA)
                              .build();
    String t2 = k2.thumbprintSHA256();
    assertEquals(t2, t1, "thumbprint must be insensitive to JSONWebKey field-set order");
  }

  @Test(dataProvider = "missingRequiredMember")
  public void missingRequiredMember_rejected(JSONWebKey key, String member) {
    // Use case: a key missing a member its type's RFC 7638 thumbprint requires has no thumbprint; hashing a null in its
    // place would give every such key of that type the same, non-standard thumbprint
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, key::thumbprintSHA256);
    assertTrue(e.getMessage().contains("[" + member + "]"), e.getMessage());
    expectThrows(IllegalArgumentException.class, key::thumbprintSHA1);
  }

  @Test
  public void rfc7638RSA_S256() {
    // Use case: The RFC 7638 RSA example key has the SHA-256 thumbprint the RFC documents.
    String thumbprint = rfc7638Rsa().thumbprintSHA256();
    assertEquals(thumbprint, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
  }

  @Test
  public void rfc8037Ed25519_S256() {
    // Use case: The RFC 8037 Ed25519 example key has the SHA-256 thumbprint the RFC documents.
    String thumbprint = rfc8037Ed25519().thumbprintSHA256();
    assertEquals(thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
  }

  @Test
  public void sha1Thumbprints() {
    // Use case: The SHA-1 thumbprint of each key type matches its pinned value and differs from the SHA-256 one.
    JSONWebKey rsa = rfc7638Rsa();
    assertNotEquals(rsa.thumbprintSHA1(), rsa.thumbprintSHA256());
    assertEquals(rsa.thumbprintSHA1(), "nMGlFRw9Y5POaSOaIaRBc9P2nfA");
    assertEquals(ecP256().thumbprintSHA1(), "VHriznG7vJAFpXMXRmGgAkA5sEE");
    assertEquals(rfc8037Ed25519().thumbprintSHA1(), "VmxEWEmFxGLRPOX30HXyts0yJOE");
  }

  @Test
  public void compute_rejectsMissingArguments() {
    // Use case: A null digest algorithm, a null key, and a digest algorithm no provider offers are each rejected.
    IllegalArgumentException nullAlgorithm = expectThrows(IllegalArgumentException.class, () -> JWKThumbprint.compute(null, ecP256()));
    assertEquals(nullAlgorithm.getMessage(), "Algorithm is null");

    IllegalArgumentException nullKey = expectThrows(IllegalArgumentException.class, () -> JWKThumbprint.compute("SHA-256", null));
    assertEquals(nullKey.getMessage(), "Key is null");

    IllegalArgumentException unknown = expectThrows(IllegalArgumentException.class, () -> JWKThumbprint.compute("NOPE-1", ecP256()));
    assertEquals(unknown.getMessage(), "No such algorithm [NOPE-1]");
    assertTrue(unknown.getCause() instanceof NoSuchAlgorithmException);
  }

  @Test
  public void oct_S256() throws Exception {
    // Use case: A symmetric key's thumbprint is the digest of its key value and key type in canonical order.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.OCT)
                             .k("GawgguFyGrWKav7AX4VKUg")
                             .build();

    byte[] canonical = """
        {"k":"GawgguFyGrWKav7AX4VKUg","kty":"oct"}""".getBytes(StandardCharsets.UTF_8);
    String expected = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(canonical));
    assertEquals(k.thumbprintSHA256(), expected);
  }

  @Test
  public void unsupportedKty() {
    // Use case: A key with no key type, or one this library has no thumbprint members for, is rejected.
    IllegalArgumentException missing = expectThrows(IllegalArgumentException.class, () -> JSONWebKey.builder().build().thumbprintSHA256());
    assertEquals(missing.getMessage(), "JWK [kty] is null");

    JSONWebKey custom = JSONWebKey.builder().kty(KeyType.of("custom")).build();
    IllegalArgumentException unsupported = expectThrows(IllegalArgumentException.class, custom::thumbprintSHA256);
    assertEquals(unsupported.getMessage(), "Unsupported key type [custom]");
  }
}
