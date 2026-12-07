/*
 * Copyright (c) 2017-2026, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.algorithm.rsa;

import java.nio.charset.*;
import java.security.PrivateKey;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class RSASignerTest extends BaseJWTTest {
  @DataProvider(name = "privateKeys")
  public Object[][] privateKeys() {
    return new Object[][]{
        {"rsa_private_key_2048.pem"},
        {"rsa_private_key_2048_with_meta.pem"},
        {"rsa_private_key_3072.pem"},
        {"rsa_private_key_4096.pem"}
    };
  }

  @Test
  public void test_invalidKey() {
    // Use case: A private key from another key family is rejected, given as PEM or as a key object, with a message
    // naming the expected and actual key types.
    PrivateKey ec = PEM.decode(readFile("ec_private_key_p_256.pem")).privateKey;
    String message = "Expected private key of type [RSAPrivateKey] but found [" + ec.getClass().getSimpleName() + "]";

    InvalidKeyTypeException pem = expectThrows(InvalidKeyTypeException.class,
        () -> RSASigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")));
    assertEquals(pem.getMessage(), message);

    InvalidKeyTypeException key = expectThrows(InvalidKeyTypeException.class, () -> RSASigner.newSHA256Signer(ec));
    assertEquals(key.getMessage(), message);
  }

  @Test(dataProvider = "privateKeys")
  public void test_privateKey_object(String fileName) {
    // Use case: A private key object builds a signer for each hash size, bound to the matching algorithm and carrying
    // the key ID it was given or none.
    PrivateKey privateKey = PEM.decode(readFile(fileName)).privateKey;

    // Build without a key ID.
    assertEquals(RSASigner.newSHA256Signer(privateKey).algorithm(), Algorithm.RS256);
    assertEquals(RSASigner.newSHA384Signer(privateKey).algorithm(), Algorithm.RS384);
    assertEquals(RSASigner.newSHA512Signer(privateKey).algorithm(), Algorithm.RS512);
    assertNull(RSASigner.newSHA256Signer(privateKey).kid());

    // Build with a key ID.
    assertEquals(RSASigner.newSHA256Signer(privateKey, "abc").kid(), "abc");
    assertEquals(RSASigner.newSHA384Signer(privateKey, "abc").kid(), "abc");
    assertEquals(RSASigner.newSHA512Signer(privateKey, "abc").kid(), "abc");
  }

  @Test(dataProvider = "privateKeys")
  public void test_private_pem_parsing(String fileName) {
    // Use case: A private key in PEM builds a signer for each hash size, bound to the matching algorithm and carrying
    // the key ID it was given or none.
    String pem = readFile(fileName);

    // Build without a key ID.
    assertEquals(RSASigner.newSHA256Signer(pem).algorithm(), Algorithm.RS256);
    assertEquals(RSASigner.newSHA384Signer(pem).algorithm(), Algorithm.RS384);
    assertEquals(RSASigner.newSHA512Signer(pem).algorithm(), Algorithm.RS512);
    assertNull(RSASigner.newSHA256Signer(pem).kid());

    // Build with a key ID.
    assertEquals(RSASigner.newSHA256Signer(pem, "abc").kid(), "abc");
    assertEquals(RSASigner.newSHA384Signer(pem, "abc").kid(), "abc");
    assertEquals(RSASigner.newSHA512Signer(pem, "abc").kid(), "abc");
  }

  @Test
  public void test_rsa_1024_pem() {
    // Use case: A private key below the minimum modulus size is rejected with a message stating its length.
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class,
        () -> RSASigner.newSHA256Signer(readFile("rsa_private_key_1024.pem")));
    assertEquals(e.getMessage(), "Key length [1024] bits is less than required 2048 bits");
  }

  @Test
  public void test_varargsSign_multiSegmentMatchesConcatenation() {
    // Use case: Signing a message in segments produces the same signature as signing the joined bytes, since the
    // signature is deterministic.
    RSASigner signer = RSASigner.newSHA256Signer(readFile("rsa_private_key_2048.pem"));

    byte[] header = "eyJhbGciOiJSUzI1NiJ9".getBytes(StandardCharsets.UTF_8);
    byte[] dot = {(byte) '.'};
    byte[] payload = "eyJzdWIiOiJ4In0".getBytes(StandardCharsets.UTF_8);
    byte[] combined = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0".getBytes(StandardCharsets.UTF_8);

    assertEquals(signer.sign(header, dot, payload), signer.sign(combined));
  }
}
