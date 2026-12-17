/*
 * Copyright (c) 2020-2025, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.internal;

import java.math.*;
import java.security.*;
import java.security.KeyPair;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.*;

import javax.crypto.spec.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Note that the higher invocationCount parameters are helpful to indentify incorrect assumptions in key parsing.
 * <p>
 * Key lengths can differ, and when encoding larger integers in DER encode sequences, or parsing them in and out of JWK
 * formats, we want to be certain we are not making incorrect assumptions. During development, you may wish to run some
 * of these with 5-10k invocation counts to ensure these types of anomalies are un-covered and addressed.
 * <p>
 * It may be reasonable to reduce the invocation counts if tests take too long to run - once we know that the tests will
 * pass with a high number of invocations. However, the time is not yet that significant, and there is value to ensuring
 * that the same result can be expected regardless of the number of times we run the same test.
 *
 * @author Daniel DeGroff
 */
public class KeyUtilsTest {
  @DataProvider(name = "ecKeyLengths")
  public Object[][] ecKeyLengths() {
    return new Object[][]{
        {"EC", 256, 256, 256},
        {"EC", 384, 384, 384},
        {"EC", 521, 521, 521}
    };
  }

  // Running 1_000 times to ensure consistency. EC public-key X/Y coordinates have a ~1/256 chance per byte of starting
  // with 0x00 (which exposes BigInteger encoding-length edge cases). With two coordinates per iteration that is ~0.78%
  // per iteration, so 1_000 iterations yields ~99.6% probability of triggering a leading-zero bug if one exists. Bump
  // this locally to 10_000+ when investigating a specific encoding regression.
  @Test(dataProvider = "ecKeyLengths", invocationCount = 1_000)
  public void ec_getKeyLength(String algorithm, int keySize, int privateKeySize, int publicKeySize) throws Exception {
    // Use case: A freshly generated EC key pair reports its curve size for both keys, however many leading zero
    // bytes the key values happen to have.
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(algorithm);
    keyPairGenerator.initialize(keySize);
    KeyPair keyPair = keyPairGenerator.generateKeyPair();

    assertEquals(KeyUtils.getKeyLength(keyPair.getPrivate()), privateKeySize);
    assertEquals(KeyUtils.getKeyLength(keyPair.getPublic()), publicKeySize);
  }

  @DataProvider(name = "ecShortPrivateValues")
  public Object[][] ecShortPrivateValues() {
    return new Object[][]{
        {256, "DNB60oX+xWMTHlJ7SIb+iF82+Z63d+8eCIT/fMlD"},
        {256, "TWe6inYp+73PCZoTuqhsorCUhnI2aAlbJ0OSMCqF"},
        {256, "TYiB2RgMiKmZWSIhigZUhkH8jhpZfH0/6iyMH2V2"},
        {256, "UGg/Zd/jzBEs+B0eMcye0Pe9sKijJKwIBfXCQ3F"},
        {384, "a/GTpNnarc1oMRnsjo9UTCrQpK1hNGNvbSbu+t3TJXksngWwt0URBgBYZCBn6A=="},
        {384, "F7jFw1gM0lg+PIKMpexZe97PfUHJ+BI0CBksNVOYNp9udXMf6HmkFuPTqm3l1Q=="},
        {384, "bqVtyl7NwwmUkAk0GCHeQCFhiF4m7rzfYrkIp5BDPECwOMkJjgbAbBrJkqZwXA=="}
    };
  }

  @Test(dataProvider = "ecShortPrivateValues")
  public void ec_getKeyLength_edgeCases(int keySize, String privateValue) throws Exception {
    // Use case: An EC private key whose value is shorter than its curve by a byte or two still reports the curve
    // size.
    // Borrow the curve parameters from a generated key.
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
    keyPairGenerator.initialize(keySize);
    ECParameterSpec parameters = ((ECPublicKey) keyPairGenerator.generateKeyPair().getPublic()).getParams();

    // Build a private key on that curve from the short value.
    BigInteger s = new BigInteger(1, Base64.getDecoder().decode(privateValue));
    PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(s, parameters));

    assertEquals(KeyUtils.getKeyLength(key), keySize);
  }

  @Test
  public void eddsa_derivePublicKey_rejectsInvalidInput() {
    // Use case: Deriving an EdDSA public key is refused for a private key of the wrong length and for an algorithm
    // that is not an Edwards curve.
    IllegalArgumentException wrongLength = expectThrows(IllegalArgumentException.class,
        () -> KeyUtils.deriveEdDSAPublicKeyFromPrivate(new byte[31], "Ed25519"));
    assertEquals(wrongLength.getMessage(), "Expected private key length [32] but found [31]");

    IllegalArgumentException unsupported = expectThrows(IllegalArgumentException.class,
        () -> KeyUtils.deriveEdDSAPublicKeyFromPrivate(new byte[32], "EC"));
    assertEquals(unsupported.getMessage(), "Unsupported algorithm [EC]");
  }

  @Test
  public void eddsa_25519_keyLength() throws Exception {
    // Use case: An Ed25519 key reports the curve's key length in bytes, for a provider-generated pair and for a pair
    // decoded from PEM.
    // Generate a pair with the provider.
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("Ed25519");
    KeyPair keyPair = keyPairGenerator.generateKeyPair();

    assertEquals(KeyUtils.getKeyLength(keyPair.getPrivate()), 32);
    assertEquals(KeyUtils.getKeyLength(keyPair.getPublic()), 32);

    // Generate a PEM pair with the library and decode it.
    org.lattejava.jwt.KeyPair keyPair2 = KeyPairs.generateEd25519();
    PEM pem = PEM.decode(keyPair2.privateKey());
    assertEquals(KeyUtils.getKeyLength(pem.privateKey), 32);
    assertEquals(KeyUtils.getKeyLength(pem.publicKey), 32);
  }

  @Test
  public void eddsa_448_keyLength() throws Exception {
    // Use case: An Ed448 key reports the curve's key length in bytes, for a provider-generated pair and for a pair
    // decoded from PEM.
    // Generate a pair with the provider.
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("Ed448");
    KeyPair keyPair = keyPairGenerator.generateKeyPair();

    assertEquals(KeyUtils.getKeyLength(keyPair.getPrivate()), 57);
    assertEquals(KeyUtils.getKeyLength(keyPair.getPublic()), 57);

    // Generate a PEM pair with the library and decode it.
    org.lattejava.jwt.KeyPair keyPair2 = KeyPairs.generateEd448();
    PEM pem = PEM.decode(keyPair2.privateKey());
    assertEquals(KeyUtils.getKeyLength(pem.privateKey), 57);
    assertEquals(KeyUtils.getKeyLength(pem.publicKey), 57);
  }

  @Test
  public void getKeyLength_rejectsUnsupportedKey() {
    // Use case: A key that is not an EC, RSA or Edwards curve key has no key length and is rejected.
    expectThrows(IllegalArgumentException.class, () -> KeyUtils.getKeyLength(new SecretKeySpec(new byte[32], "HmacSHA256")));
  }

  @Test
  public void problematicKey() {
    // Use case: An EC public key whose coordinate is not a whole multiple of eight bytes still reports its curve size.
    PublicKey key = PEM.decode(
        "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEABGGbHRp5Rv+sm86OfuPqnkYCmUzuUDW\nfJPXIgZUeqo7JY5mTALqdMYYi93rh0xpkLzFrwZGSYv8gGwR9t5d3901L0CZuX6X\nHob0RbKzwdAEdykcBPxpar7k8jVGCo8m\n-----END PUBLIC KEY-----")
        .publicKey;
    assertEquals(KeyUtils.getKeyLength(key), 384);
  }

  @DataProvider(name = "rsaKeyLengths")
  public Object[][] rsaKeyLengths() {
    return new Object[][]{
        {"RSA", 2048, 2048, 2048},
        {"RSA", 3072, 3072, 3072},
        {"RSA", 4096, 4096, 4096}
    };
  }

  // Only run this test once, the RSA key lengths are predictable based upon the size of the modulus.
  @Test(dataProvider = "rsaKeyLengths")
  public void rsa_getKeyLength(String algorithm, int keySize, int privateKeySize, int publicKeySize) throws Exception {
    // Use case: A freshly generated RSA key pair reports its modulus size for both keys.
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(algorithm);
    keyPairGenerator.initialize(keySize);
    KeyPair keyPair = keyPairGenerator.generateKeyPair();

    assertEquals(KeyUtils.getKeyLength(keyPair.getPrivate()), privateKeySize);
    assertEquals(KeyUtils.getKeyLength(keyPair.getPublic()), publicKeySize);
  }
}
