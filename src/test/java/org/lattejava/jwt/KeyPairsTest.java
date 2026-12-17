/*
 * Copyright (c) 2016-2026, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt;

import java.security.interfaces.*;
import java.util.function.*;

import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.lattejava.jwt.internal.pem.PEM.*;
import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class KeyPairsTest extends BaseTest {
  /** Generator and the field size of the curve it must produce. */
  @DataProvider(name = "ecGenerators")
  public Object[][] ecGenerators() {
    return new Object[][]{
        {(Supplier<KeyPair>) KeyPairs::generateEC_256, 256},
        {(Supplier<KeyPair>) KeyPairs::generateEC_384, 384},
        {(Supplier<KeyPair>) KeyPairs::generateEC_521, 521}
    };
  }

  @Test(dataProvider = "ecGenerators")
  public void generateECKey(Supplier<KeyPair> generator, int fieldSize) {
    // Use case: A generated elliptic curve key pair is on the requested curve, is PEM encoded in the standard
    // private and public formats, and re-encodes to the same PEM text.
    KeyPair keyPair = generator.get();

    // Decode both PEM documents.
    ECPrivateKey privateKey = PEM.decode(keyPair.privateKey()).getPrivateKey();
    ECPublicKey publicKey = PEM.decode(keyPair.publicKey()).getPublicKey();

    assertEquals(privateKey.getAlgorithm(), "EC");
    assertEquals(privateKey.getFormat(), "PKCS#8");
    assertEquals(privateKey.getParams().getCurve().getField().getFieldSize(), fieldSize);

    assertEquals(publicKey.getAlgorithm(), "EC");
    assertEquals(publicKey.getFormat(), "X.509");
    assertEquals(publicKey.getParams().getCurve().getField().getFieldSize(), fieldSize);

    // Check the PEM armor.
    assertPrefix(keyPair.privateKey(), PKCS_8_PRIVATE_KEY_PREFIX);
    assertSuffix(keyPair.privateKey(), PKCS_8_PRIVATE_KEY_SUFFIX);
    assertPrefix(keyPair.publicKey(), X509_PUBLIC_KEY_PREFIX);
    assertSuffix(keyPair.publicKey(), X509_PUBLIC_KEY_SUFFIX);

    // Re-encode, passing the public key too because some providers omit it from the private key encoding.
    assertEquals(PEM.encode(privateKey, publicKey), keyPair.privateKey());
    assertEquals(PEM.encode(publicKey), keyPair.publicKey());
  }

  @Test
  public void generateEd25519() {
    // Use case: A generated Ed25519 key pair decodes from PEM to keys on that curve with a private key of the
    // curve's size. The JCA algorithm name depends on the provider.
    KeyPair keyPair = KeyPairs.generateEd25519();
    EdECPrivateKey privateKey = PEM.decode(keyPair.privateKey()).getPrivateKey();
    EdECPublicKey publicKey = PEM.decode(keyPair.publicKey()).getPublicKey();

    assertEquals(privateKey.getAlgorithm(), FipsEnabled ? "Ed25519" : "EdDSA");
    assertEquals(privateKey.getFormat(), "PKCS#8");
    assertEquals(privateKey.getParams().getName(), "Ed25519");
    assertEquals(privateKey.getBytes().orElseThrow().length, 32);

    assertEquals(publicKey.getAlgorithm(), FipsEnabled ? "Ed25519" : "EdDSA");
    assertEquals(publicKey.getFormat(), "X.509");
  }

  @Test
  public void generateEd448() {
    // Use case: A generated Ed448 key pair decodes from PEM to keys on that curve with a private key of the curve's
    // size. The JCA algorithm name depends on the provider.
    KeyPair keyPair = KeyPairs.generateEd448();
    EdECPrivateKey privateKey = PEM.decode(keyPair.privateKey()).getPrivateKey();
    EdECPublicKey publicKey = PEM.decode(keyPair.publicKey()).getPublicKey();

    assertEquals(privateKey.getAlgorithm(), FipsEnabled ? "Ed448" : "EdDSA");
    assertEquals(privateKey.getFormat(), "PKCS#8");
    assertEquals(privateKey.getParams().getName(), "Ed448");
    assertEquals(privateKey.getBytes().orElseThrow().length, 57);

    assertEquals(publicKey.getAlgorithm(), FipsEnabled ? "Ed448" : "EdDSA");
    assertEquals(publicKey.getFormat(), "X.509");
  }

  @Test(dataProvider = "rsaGenerators")
  public void generateRSAKey(Supplier<KeyPair> generator, int bits) {
    // Use case: A generated RSA key pair has the requested modulus size, is PEM encoded in the standard private and
    // public formats, and re-encodes to the same PEM text.
    assertRSAKeyPair(generator.get(), bits, "RSA");
  }

  @Test(dataProvider = "rsaPSSGenerators")
  public void generateRSAPSSKey(Supplier<KeyPair> generator, int bits) {
    // Use case: A generated RSA-PSS key pair has the requested modulus size and the PSS key algorithm, is PEM encoded
    // in the standard private and public formats, and re-encodes to the same PEM text.
    assertRSAKeyPair(generator.get(), bits, "RSASSA-PSS");
  }

  /** Generator and the modulus size it must produce. */
  @DataProvider(name = "rsaGenerators")
  public Object[][] rsaGenerators() {
    return new Object[][]{
        {(Supplier<KeyPair>) KeyPairs::generateRSA_2048, 2048},
        {(Supplier<KeyPair>) KeyPairs::generateRSA_3072, 3072},
        {(Supplier<KeyPair>) KeyPairs::generateRSA_4096, 4096}
    };
  }

  /** Generator and the modulus size it must produce. */
  @DataProvider(name = "rsaPSSGenerators")
  public Object[][] rsaPSSGenerators() {
    return new Object[][]{
        {(Supplier<KeyPair>) KeyPairs::generateRSAPSS_2048, 2048},
        {(Supplier<KeyPair>) KeyPairs::generateRSAPSS_3072, 3072},
        {(Supplier<KeyPair>) KeyPairs::generateRSAPSS_4096, 4096}
    };
  }

  private void assertPrefix(String key, String prefix) {
    assertTrue(key.startsWith(prefix));
  }

  private void assertRSAKeyPair(KeyPair keyPair, int bits, String algorithm) {
    // Decode both PEM documents.
    RSAPrivateKey privateKey = PEM.decode(keyPair.privateKey()).getPrivateKey();
    RSAPublicKey publicKey = PEM.decode(keyPair.publicKey()).getPublicKey();

    assertEquals(privateKey.getModulus().bitLength(), bits);
    assertEquals(privateKey.getAlgorithm(), algorithm);
    assertEquals(privateKey.getFormat(), "PKCS#8");

    assertEquals(publicKey.getModulus().bitLength(), bits);
    assertEquals(publicKey.getAlgorithm(), algorithm);
    assertEquals(publicKey.getFormat(), "X.509");

    // Check the PEM armor.
    assertPrefix(keyPair.privateKey(), PKCS_8_PRIVATE_KEY_PREFIX);
    assertSuffix(keyPair.privateKey(), PKCS_8_PRIVATE_KEY_SUFFIX);
    assertPrefix(keyPair.publicKey(), X509_PUBLIC_KEY_PREFIX);
    assertSuffix(keyPair.publicKey(), X509_PUBLIC_KEY_SUFFIX);

    // Re-encode the keys and compare with the generated PEM text.
    assertEquals(PEM.encode(privateKey), keyPair.privateKey());
    assertEquals(PEM.encode(publicKey), keyPair.publicKey());
  }

  private void assertSuffix(String key, String suffix) {
    String trimmed = key.trim();
    assertTrue(trimmed.endsWith(suffix));
  }
}
