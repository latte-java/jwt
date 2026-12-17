/*
 * Copyright (c) 2025, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.algorithm.ed;

import java.io.*;
import java.nio.file.*;
import java.security.PublicKey;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class EdDSAVerifierTest extends BaseJWTTest {
  @Test
  public void canVerify() {
    // Use case: A verifier accepts only the algorithm for its key's curve, whether built from a path or a key object.
    Verifier verifier = EdDSAVerifier.newVerifier(getPath("ed_dsa_ed25519_public_key_2.pem"));
    assertTrue(verifier.canVerify(Algorithm.Ed25519));
    PEM pem = PEM.decode(getPath("ed_dsa_ed25519_public_key_2.pem"));
    Verifier fromKey = EdDSAVerifier.newVerifier(pem.publicKey);
    assertTrue(fromKey.canVerify(Algorithm.Ed25519));
    assertFalse(fromKey.canVerify(Algorithm.Ed448));

    Verifier verifier25519 = EdDSAVerifier.newVerifier(getPath("ed_dsa_ed25519_public_key.pem"));
    assertTrue(verifier25519.canVerify(Algorithm.Ed25519));
    assertFalse(verifier25519.canVerify(Algorithm.Ed448));

    Verifier verifier448 = EdDSAVerifier.newVerifier(getPath("ed_dsa_ed448_public_key.pem"));
    assertFalse(verifier448.canVerify(Algorithm.Ed25519));
    assertTrue(verifier448.canVerify(Algorithm.Ed448));
  }

  @Test(dataProvider = "privateKeys")
  public void decodePrivateKey(String fileName) throws Exception {
    // Use case: A private key in PEM that carries no public key decodes to both keys, and the derived public key
    // encodes to the published public key. The key algorithm name depends on the provider.
    String message = "For file [" + fileName + "] Fips enabled [" + FipsEnabled + "]";
    String encodedPEM = new String(Files.readAllBytes(Paths.get("src/test/resources/" + fileName)));
    assertTrue(encodedPEM.contains(PEM.PKCS_8_PRIVATE_KEY_PREFIX), message);

    // Decode the private key and the public key derived from it.
    PEM pem = PEM.decode(encodedPEM);
    assertNotNull(pem.privateKey, message);
    assertEquals(pem.privateKey.getFormat(), "PKCS#8", message);
    assertNotNull(pem.publicKey, message);
    assertEquals(pem.publicKey.getFormat(), "X.509", message);
    String expectedAlgorithm = FipsEnabled ? (fileName.contains("ed448") ? "Ed448" : "Ed25519") : "EdDSA";
    assertEquals(pem.publicKey.getAlgorithm(), expectedAlgorithm, message);

    // Compare the derived public key with the published one.
    String publicKeyFile = fileName.replace("_private_", "_public_");
    String actualPublicPEM = new String(Files.readAllBytes(Paths.get("src/test/resources/" + publicKeyFile))).trim();
    assertEquals(actualPublicPEM, PEM.encode(pem.publicKey), message);
  }

  @Test(dataProvider = "publicKeys")
  public void decodePublicKey(String fileName) throws Exception {
    // Use case: A public key in PEM decodes to a key in the standard public key encoding.
    String message = "For file [" + fileName + "]";
    String encodedPEM = new String(Files.readAllBytes(Paths.get("src/test/resources/" + fileName)));
    assertTrue(encodedPEM.contains(PEM.X509_PUBLIC_KEY_PREFIX), message);
    assertTrue(encodedPEM.contains(PEM.X509_PUBLIC_KEY_SUFFIX), message);

    PEM pem = PEM.decode(encodedPEM);
    assertNotNull(pem.publicKey, message);
    assertEquals(pem.publicKey.getFormat(), "X.509", message);
  }

  @DataProvider(name = "privateKeys")
  public Object[][] privateKeys() {
    return new Object[][]{
        {"ed_dsa_ed448_private_key.pem"},
        {"ed_dsa_ed448_private_key_2.pem"},
        {"ed_dsa_ed25519_private_key.pem"},
        {"ed_dsa_ed25519_private_key_2.pem"}
    };
  }

  @DataProvider(name = "publicKeys")
  public Object[][] publicKeys() {
    return new Object[][]{
        {"ed_dsa_ed25519_public_key.pem"},
        {"ed_dsa_ed448_public_key.pem"},
        {"ed_dsa_ed25519_public_key_2.pem"},
        {"ed_dsa_ed448_public_key_2.pem"}
    };
  }

  @Test
  public void test_missing_path_rejected() {
    // Use case: A path that cannot be read fails with the verifier exception naming the path and chaining the I/O
    // failure.
    JWTVerifierException e = expectThrows(JWTVerifierException.class, () -> EdDSAVerifier.newVerifier(getPath("does_not_exist.pem")));
    assertEquals(e.getMessage(), "Unable to read file from path [" + getPath("does_not_exist.pem") + "]");
    assertTrue(e.getCause() instanceof IOException);
  }

  @Test
  public void test_wrong_key_family_rejected() {
    // Use case: A public key from another key family is rejected, given as PEM bytes or as a key object, with a
    // message naming the expected and actual key types.
    PublicKey rsa = PEM.decode(readFile("rsa_public_key_2048.pem")).publicKey;
    String message = "Expected public key of type [EdECPublicKey] but found [" + rsa.getClass().getSimpleName() + "]";

    InvalidKeyTypeException pem = expectThrows(InvalidKeyTypeException.class,
        () -> EdDSAVerifier.newVerifier(readFile("rsa_public_key_2048.pem").getBytes()));
    assertEquals(pem.getMessage(), message);

    InvalidKeyTypeException key = expectThrows(InvalidKeyTypeException.class, () -> EdDSAVerifier.newVerifier(rsa));
    assertEquals(key.getMessage(), message);
  }
}
