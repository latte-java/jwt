/*
 * Copyright (c) 2018-2025, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.algorithm.ec;

import java.io.*;
import java.nio.charset.*;
import java.security.*;
import java.security.interfaces.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class ECVerifierTest extends BaseJWTTest {
  /** Private keys in PEM that do not carry their public key. */
  @DataProvider(name = "privateKeysWithoutPublicKey")
  public Object[][] privateKeysWithoutPublicKey() {
    return new Object[][]{
        {"ec_private_key_p_256.pem"},
        {"ec_private_key_p_384.pem"},
        {"ec_private_key_p_521.pem"}
    };
  }

  /** A PEM file holding a public key, alone or inside a private key, and the algorithm for its curve. */
  @DataProvider(name = "publicKeys")
  public Object[][] publicKeys() {
    return new Object[][]{
        {"ec_public_key_p_256.pem", Algorithm.ES256},
        {"ec_public_key_p_384.pem", Algorithm.ES384},
        {"ec_public_key_p_521.pem", Algorithm.ES512},
        {"ec_private_prime256v1_p_256_openssl.pem", Algorithm.ES256},
        {"ec_private_prime256v1_p_256_openssl_pkcs8.pem", Algorithm.ES256},
        {"ec_private_secp384r1_p_384_openssl.pem", Algorithm.ES384},
        {"ec_private_secp384r1_p_384_openssl_pkcs8.pem", Algorithm.ES384},
        {"ec_private_secp521r1_p_512_openssl.pem", Algorithm.ES512},
        {"ec_private_secp521r1_p_512_openssl_pkcs8.pem", Algorithm.ES512}
    };
  }

  @Test
  public void test_missing_path_rejected() {
    // Use case: A path that cannot be read fails with the verifier exception naming the path and chaining the I/O
    // failure.
    JWTVerifierException e = expectThrows(JWTVerifierException.class, () -> ECVerifier.newVerifier(getPath("does_not_exist.pem")));
    assertEquals(e.getMessage(), "Unable to read file from path [" + getPath("does_not_exist.pem") + "]");
    assertTrue(e.getCause() instanceof IOException);
  }

  @Test(dataProvider = "privateKeysWithoutPublicKey")
  public void test_private_pem_without_public_key_rejected(String fileName) {
    // Use case: A private key in PEM that does not carry its public key cannot build a verifier and is rejected as
    // missing the public key.
    MissingPublicKeyException e = expectThrows(MissingPublicKeyException.class, () -> ECVerifier.newVerifier(readFile(fileName)));
    assertEquals(e.getMessage(), "PEM did not contain a public key; expected [ECPublicKey]");
  }

  @Test(dataProvider = "publicKeys")
  public void test_public_pem_parsing(String fileName, Algorithm expectedAlgorithm) {
    // Use case: A public key given as a path, a PEM string, PEM bytes or a key object builds a verifier that accepts
    // only the algorithm for its curve, including when the public key is carried inside a private key.
    assertECVerifier(ECVerifier.newVerifier(getPath(fileName)), expectedAlgorithm);
    assertECVerifier(ECVerifier.newVerifier(readFile(fileName)), expectedAlgorithm);
    assertECVerifier(ECVerifier.newVerifier(readFile(fileName).getBytes(StandardCharsets.UTF_8)), expectedAlgorithm);
    assertECVerifier(ECVerifier.newVerifier((ECPublicKey) PEM.decode(readFile(fileName)).getPublicKey()), expectedAlgorithm);
  }

  @Test
  public void test_wrong_key_family_rejected() {
    // Use case: A public key from another key family is rejected, given as PEM or as a key object, with a message
    // naming the expected and actual key types.
    PublicKey rsa = PEM.decode(readFile("rsa_public_key_2048.pem")).publicKey;
    String message = "Expected public key of type [ECPublicKey] but found [" + rsa.getClass().getSimpleName() + "]";

    InvalidKeyTypeException pem = expectThrows(InvalidKeyTypeException.class,
        () -> ECVerifier.newVerifier(readFile("rsa_public_key_2048.pem")));
    assertEquals(pem.getMessage(), message);

    InvalidKeyTypeException key = expectThrows(InvalidKeyTypeException.class, () -> ECVerifier.newVerifier(rsa));
    assertEquals(key.getMessage(), message);
  }

  private void assertECVerifier(Verifier verifier, Algorithm expectedAlgorithm) {
    // Only the curve-matching algorithm should return true
    for (Algorithm alg : Algorithm.standardValues()) {
      if (alg == expectedAlgorithm) {
        assertTrue(verifier.canVerify(alg), "Expected canVerify(" + alg + ") to be true");
      } else {
        assertFalse(verifier.canVerify(alg), "Expected canVerify(" + alg + ") to be false");
      }
    }
  }
}
