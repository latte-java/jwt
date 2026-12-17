/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.ec;

import java.security.*;
import java.security.KeyPair;

import org.lattejava.jwt.*;
import org.testng.annotations.*;

/**
 * Sign-then-verify fuzz for each supported ECDSA curve. These rapidly exercise r/s integers with random high-bit
 * patterns and small values so that the DER↔JOSE conversion is repeatedly round-tripped against the JCE implementation.
 * Catches regressions in {@link org.lattejava.jwt.internal.JOSEConverter} that unit tests would miss (e.g., off-by-one
 * padding).
 *
 * @author Daniel DeGroff
 */
public class ECDSASignatureFuzzTest extends BaseJWTTest {
  private static final SecureRandom RNG = new SecureRandom();
  private String openssl521Pem;
  private KeyPair p256;
  private KeyPair p384;
  private KeyPair p521;

  private static KeyPair generate(String curve) throws Exception {
    java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("EC");
    kpg.initialize(new java.security.spec.ECGenParameterSpec(curve));
    return kpg.generateKeyPair();
  }

  @Test(invocationCount = 2_000)
  public void fuzz_ES256_P256() throws Exception {
    // Use case: A random message signed with a generated key on the curve verifies, so the signature conversion holds
    // for every integer shape the provider produces.
    ECSigner signer = ECSigner.newSHA256Signer(p256.getPrivate());
    ECVerifier verifier = ECVerifier.newVerifier(p256.getPublic());
    signThenVerify(signer, verifier);
  }

  @Test(invocationCount = 2_000)
  public void fuzz_ES384_P384() throws Exception {
    // Use case: A random message signed with a generated key on the curve verifies, so the signature conversion holds
    // for every integer shape the provider produces.
    ECSigner signer = ECSigner.newSHA384Signer(p384.getPrivate());
    ECVerifier verifier = ECVerifier.newVerifier(p384.getPublic());
    signThenVerify(signer, verifier);
  }

  @Test(invocationCount = 2_000)
  public void fuzz_ES512_OpensslKey() throws Exception {
    // Use case: A random message signed with an OpenSSL-generated key verifies with the public key carried in the
    // same PEM.
    ECSigner signer = ECSigner.newSHA512Signer(openssl521Pem);
    ECVerifier verifier = ECVerifier.newVerifier(openssl521Pem);
    signThenVerify(signer, verifier);
  }

  @Test(invocationCount = 2_000)
  public void fuzz_ES512_P521() throws Exception {
    // Use case: A random message signed with a generated key on the curve verifies, so the signature conversion holds
    // for every integer shape the provider produces.
    ECSigner signer = ECSigner.newSHA512Signer(p521.getPrivate());
    ECVerifier verifier = ECVerifier.newVerifier(p521.getPublic());
    signThenVerify(signer, verifier);
  }

  @BeforeClass
  public void setupKeys() throws Exception {
    p256 = generate("secp256r1");
    p384 = generate("secp384r1");
    p521 = generate("secp521r1");
    // An OpenSSL-generated PEM that carries both the private key and its public key, so one file feeds the signer and
    // the verifier and the widest curve is exercised with a key the JCE did not generate.
    openssl521Pem = readFile("ec_private_secp521r1_p_512_openssl_pkcs8.pem");
  }

  private void signThenVerify(ECSigner signer, ECVerifier verifier) {
    byte[] message = new byte[64];
    RNG.nextBytes(message);
    byte[] signature = signer.sign(message);
    verifier.verify(message, signature);
  }
}
