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

import java.nio.file.*;
import java.security.PrivateKey;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class EdDSASignerTest extends BaseJWTTest {
  /** A private key file and the algorithm for its curve. */
  @DataProvider(name = "privateKeys")
  public Object[][] privateKeys() {
    return new Object[][]{
        {"ed_dsa_ed25519_private_key.pem", Algorithm.Ed25519},
        {"ed_dsa_ed448_private_key.pem", Algorithm.Ed448}
    };
  }

  @Test
  public void signAndVerify() throws Exception {
    // Use case: A token signed with a private key decodes with the matching public key, and a verifier for the other
    // curve is not offered the token at all.
    JWT jwt = JWT.builder().subject("1234567890").build();

    // Sign the token.
    Signer signer = EdDSASigner.newSigner(new String(Files.readAllBytes(Paths.get("src/test/resources/ed_dsa_ed25519_private_key_2.pem"))));
    String encodedJWT = new JWTEncoder().encode(jwt, signer);

    // Decode with the matching public key.
    Verifier verifier = EdDSAVerifier.newVerifier(Paths.get("src/test/resources/ed_dsa_ed25519_public_key_2.pem"));
    JWT actual = new JWTDecoder().decode(encodedJWT, VerifierResolver.of(verifier));

    assertEquals(actual.subject(), jwt.subject());
    assertEquals(actual.header().alg().name(), "Ed25519");

    // Decode with a verifier for the other curve.
    Verifier verifier448 = EdDSAVerifier.newVerifier(getPath("ed_dsa_ed448_public_key.pem"));
    MissingVerifierException e = expectThrows(MissingVerifierException.class,
        () -> new JWTDecoder().decode(encodedJWT, VerifierResolver.of(verifier448)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [Ed25519]");
  }

  @Test
  public void test_invalidKey() {
    // Use case: A private key from another key family is rejected, given as PEM or as a key object, with a message
    // naming the expected and actual key types.
    PrivateKey rsa = PEM.decode(readFile("rsa_private_key_2048.pem")).privateKey;
    String message = "Expected private key of type [EdECPrivateKey] but found [" + rsa.getClass().getSimpleName() + "]";

    InvalidKeyTypeException pem = expectThrows(InvalidKeyTypeException.class,
        () -> EdDSASigner.newSigner(readFile("rsa_private_key_2048.pem")));
    assertEquals(pem.getMessage(), message);

    InvalidKeyTypeException key = expectThrows(InvalidKeyTypeException.class, () -> EdDSASigner.newSigner(rsa));
    assertEquals(key.getMessage(), message);
  }

  @Test(dataProvider = "privateKeys")
  public void test_private_pem_parsing(String fileName, Algorithm expectedAlgorithm) {
    // Use case: A private key given as PEM or as a key object builds a signer bound to the algorithm for its curve,
    // carrying the key ID it was given or none.
    PrivateKey privateKey = PEM.decode(getPath(fileName)).privateKey;

    // Build from the PEM string.
    assertEquals(EdDSASigner.newSigner(readFile(fileName)).algorithm(), expectedAlgorithm);
    assertNull(EdDSASigner.newSigner(readFile(fileName)).kid());
    assertEquals(EdDSASigner.newSigner(readFile(fileName), "abc").kid(), "abc");

    // Build from the key object.
    assertEquals(EdDSASigner.newSigner(privateKey).algorithm(), expectedAlgorithm);
    assertNull(EdDSASigner.newSigner(privateKey).kid());
    assertEquals(EdDSASigner.newSigner(privateKey, "abc").kid(), "abc");
  }
}
