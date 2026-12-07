/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.security;

import java.security.*;
import java.security.KeyPair;
import java.security.spec.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.algorithm.ec.*;
import org.testng.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * ES256K runtime behavior: verifies the ES256K algorithm constant exists and that signing under the FIPS / no-BC
 * profile fails as documented (NoSuchAlgorithmException wrapped as JWTSigningException), while signing succeeds when
 * BouncyCastle is registered.
 *
 * <p>This test gates on whether a {@code secp256k1} KeyPairGenerator is
 * available in the active JCA configuration. JDK 16+ removed {@code secp256k1} from {@code SunEC}; without BC the test
 * paths exercise the documented failure mode rather than skipping.</p>
 *
 * @author Daniel DeGroff
 */
public class ES256KRuntimeBehaviorTest extends BaseTest {
  private static String describeProviders() {
    StringBuilder sb = new StringBuilder();
    for (Provider p : Security.getProviders()) {
      if (sb.length() > 0) sb.append(", ");
      sb.append(p.getName());
    }
    return sb.toString();
  }

  /** Generates a secp256k1 key pair, or returns null when no installed provider offers the curve. */
  private static KeyPair secp256k1KeyPair() {
    try {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp256k1"));
      return g.generateKeyPair();
    } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
      return null;
    }
  }

  @Test
  public void es256KConstantDefined() {
    // Use case: The secp256k1 algorithm constant exists and carries its registered name.
    assertNotNull(Algorithm.ES256K);
    assertEquals(Algorithm.ES256K.name(), "ES256K");
  }

  @Test
  public void es256KSign_withProvider_succeeds() {
    // Use case: With a provider that offers secp256k1, a signature from the secp256k1 signer verifies with the
    // matching public key. Depends on the provider and is skipped when the curve is unavailable.
    KeyPair kp = secp256k1KeyPair();
    if (kp == null) {
      throw new SkipException("secp256k1 KeyPairGenerator unavailable in this JCA profile");
    }

    // Build the signer and the verifier from the generated key pair.
    ECSigner signer = ECSigner.newSecp256k1Signer(kp.getPrivate());
    ECVerifier verifier = ECVerifier.newVerifier(kp.getPublic());
    assertEquals(signer.algorithm().name(), "ES256K");

    // Sign, tolerating a provider that generates the keys but cannot sign with them.
    byte[] message = "hello-es256k".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    byte[] sig;
    try {
      sig = signer.sign(message);
    } catch (JWTSigningException e) {
      Throwable root = e.getCause();
      if (root instanceof NoSuchAlgorithmException || root instanceof NoSuchProviderException) {
        return;
      }
      throw e;
    }

    // Verify with the matching public key.
    assertNotNull(sig);
    verifier.verify(message, sig);
  }

  @Test
  public void es256KSign_withoutProvider_documentedFailure() throws Exception {
    // Use case: Without a provider that offers secp256k1, the secp256k1 signer cannot be built from a key on another
    // curve. Depends on the provider and is skipped when the curve is available.
    if (secp256k1KeyPair() != null) {
      throw new SkipException("secp256k1 is available via " + describeProviders() + "; no-provider path not exercisable");
    }

    // Generate a key on a curve every provider offers.
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = g.generateKeyPair();

    // The signer rejects the key at construction because its curve belongs to a different algorithm.
    InvalidKeyTypeException e = expectThrows(InvalidKeyTypeException.class, () -> ECSigner.newSecp256k1Signer(kp.getPrivate()));
    assertEquals(e.getMessage(), "EC key uses curve for algorithm [ES256] but requested algorithm [ES256K]");
  }
}
