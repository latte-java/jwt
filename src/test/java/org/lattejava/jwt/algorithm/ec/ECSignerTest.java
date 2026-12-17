/*
 * Copyright (c) 2017-2019, FusionAuth, All Rights Reserved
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

import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.security.KeyPair;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.function.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class ECSignerTest extends BaseJWTTest {
  /** A signer factory, the key file for a different curve, and the algorithms the key and the factory belong to. */
  @DataProvider(name = "mismatchedCurves")
  public Object[][] mismatchedCurves() {
    Function<String, ECSigner> sha256 = ECSigner::newSHA256Signer;
    Function<String, ECSigner> sha384 = ECSigner::newSHA384Signer;
    Function<String, ECSigner> sha512 = ECSigner::newSHA512Signer;
    return new Object[][]{
        {sha256, "ec_private_key_p_384.pem", "ES384", "ES256"},
        {sha256, "ec_private_key_p_521.pem", "ES512", "ES256"},
        {sha384, "ec_private_key_p_256.pem", "ES256", "ES384"},
        {sha384, "ec_private_key_p_521.pem", "ES512", "ES384"},
        {sha512, "ec_private_key_p_256.pem", "ES256", "ES512"},
        {sha512, "ec_private_key_p_384.pem", "ES384", "ES512"}
    };
  }

  @Test
  public void round_trip_raw1() throws Exception {
    // Use case: A signature the provider produces with a generated key verifies with the paired public key.
    // Generate a key pair.
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    ECGenParameterSpec parameterSpec = new ECGenParameterSpec("secp256r1");
    g.initialize(parameterSpec);
    KeyPair pair = g.generateKeyPair();

    // Sign a message.
    Signature signature = Signature.getInstance("SHA256withECDSA");
    signature.initSign(pair.getPrivate());
    String message = "text ecdsa with sha256";
    signature.update((message).getBytes(StandardCharsets.UTF_8));
    byte[] signatureBytes = signature.sign();

    // Verify the signature.
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(pair.getPublic());
    verifier.update(message.getBytes(StandardCharsets.UTF_8));
    assertTrue(verifier.verify(signatureBytes));
  }

  @Test
  public void round_trip_raw2() throws Exception {
    // Use case: A signature the provider produces with a private key decoded from PEM verifies with the public key
    // decoded from PEM.
    // Decode the key pair.
    ECPublicKey publicKey = PEM.decode(new String(Files.readAllBytes(Paths.get("src/test/resources/ec_public_key_p_256.pem")))).getPublicKey();
    ECPrivateKey privateKey = PEM.decode(new String(Files.readAllBytes(Paths.get("src/test/resources/ec_private_key_p_256.pem")))).getPrivateKey();

    // Sign a message.
    Signature signature = Signature.getInstance("SHA256withECDSA");
    signature.initSign(privateKey);
    String message = "text ecdsa with sha256";
    signature.update((message).getBytes(StandardCharsets.UTF_8));
    byte[] signatureBytes = signature.sign();

    // Verify the signature.
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(publicKey);
    verifier.update(message.getBytes(StandardCharsets.UTF_8));
    assertTrue(verifier.verify(signatureBytes));
  }

  @Test
  public void test_invalidKey() {
    // Use case: A private key from another key family is rejected, given as PEM or as a key object, with a message
    // naming the expected and actual key types.
    PrivateKey rsa = PEM.decode(readFile("rsa_private_key_2048.pem")).privateKey;
    String message = "Expected private key of type [ECPrivateKey] but found [" + rsa.getClass().getSimpleName() + "]";

    InvalidKeyTypeException pem = expectThrows(InvalidKeyTypeException.class,
        () -> ECSigner.newSHA256Signer(readFile("rsa_private_key_2048.pem")));
    assertEquals(pem.getMessage(), message);

    InvalidKeyTypeException key = expectThrows(InvalidKeyTypeException.class, () -> ECSigner.newSHA256Signer(rsa));
    assertEquals(key.getMessage(), message);
  }

  @Test(dataProvider = "mismatchedCurves")
  public void test_private_pem_curve_mismatch(Function<String, ECSigner> factory, String fileName, String keyAlgorithm, String requestedAlgorithm) {
    // Use case: A private key on a curve that does not belong to the requested algorithm is rejected with a message
    // naming both algorithms.
    InvalidKeyTypeException e = expectThrows(InvalidKeyTypeException.class, () -> factory.apply(readFile(fileName)));
    assertEquals(e.getMessage(), "EC key uses curve for algorithm [" + keyAlgorithm + "] but requested algorithm [" + requestedAlgorithm + "]");
  }

  @Test
  public void test_private_pem_parsing() {
    // Use case: A private key in PEM builds a signer for the algorithm that matches its curve, bound to that algorithm
    // and carrying the key ID it was given.
    assertEquals(ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")).algorithm(), Algorithm.ES256);
    assertEquals(ECSigner.newSHA384Signer(readFile("ec_private_key_p_384.pem")).algorithm(), Algorithm.ES384);
    assertEquals(ECSigner.newSHA512Signer(readFile("ec_private_key_p_521.pem")).algorithm(), Algorithm.ES512);

    // A signer built without a key ID has none.
    assertNull(ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")).kid());

    // A signer built with a key ID returns it.
    assertEquals(ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem"), "abc").kid(), "abc");
    assertEquals(ECSigner.newSHA384Signer(readFile("ec_private_key_p_384.pem"), "abc").kid(), "abc");
    assertEquals(ECSigner.newSHA512Signer(readFile("ec_private_key_p_521.pem"), "abc").kid(), "abc");
  }
}
