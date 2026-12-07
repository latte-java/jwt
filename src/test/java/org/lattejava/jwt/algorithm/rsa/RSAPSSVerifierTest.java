/*
 * Copyright (c) 2017-2025, FusionAuth, All Rights Reserved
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

import java.io.*;
import java.nio.charset.*;
import java.security.PublicKey;
import java.security.interfaces.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class RSAPSSVerifierTest extends BaseJWTTest {
  @Test
  public void control() {
    // Use case: A token signed by another implementation decodes with the matching public key and yields its claims.
    String encodedJWT = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.hZnl5amPk_I3tb4O-Otci_5XZdVWhPlFyVRvcqSwnDo_srcysDvhhKOD01DigPK1lJvTSTolyUgKGtpLqMfRDXQlekRsF4XhAjYZTmcynf-C-6wO5EI4wYewLNKFGGJzHAknMgotJFjDi_NCVSjHsW3a10nTao1lB82FRS305T226Q0VqNVJVWhE4G0JQvi2TssRtCxYTqzXVt22iDKkXeZJARZ1paXHGV5Kd1CljcZtkNZYIGcwnj65gvuCwohbkIxAnhZMJXCLaVvHqv9l-AAUV7esZvkQR1IpwBAiDQJh4qxPjFGylyXrHMqh5NlT_pWL2ZoULWTg_TJjMO9TuQ";
    String publicKeyPEM = "-----BEGIN PUBLIC KEY-----\n" +
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnzyis1ZjfNB0bBgKFMSv\n" +
        "vkTtwlvBsaJq7S5wA+kzeVOVpVWwkWdVha4s38XM/pa/yr47av7+z3VTmvDRyAHc\n" +
        "aT92whREFpLv9cj5lTeJSibyr/Mrm/YtjCZVWgaOYIhwrXwKLqPr/11inWsAkfIy\n" +
        "tvHWTxZYEcXLgAXFuUuaS3uF9gEiNQwzGTU1v0FqkqTBr4B8nW3HCN47XUu0t8Y0\n" +
        "e+lf4s4OxQawWD79J9/5d3Ry0vbV3Am1FtGJiJvOwRsIfVChDpYStTcHTCMqtvWb\n" +
        "V6L11BWkpzGXSW4Hv43qa+GSYOD2QU68Mb59oSk2OB+BtOLpJofmbGEGgvmwyCI9\n" +
        "MwIDAQAB\n" +
        "-----END PUBLIC KEY-----";

    // Decode the token with a verifier built from the public key.
    Verifier verifier = RSAPSSVerifier.newVerifier(Algorithm.PS256, publicKeyPEM);
    JWT jwt = new JWTDecoder().decode(encodedJWT, VerifierResolver.of(verifier));
    assertNotNull(jwt);
    assertEquals(jwt.subject(), "1234567890");
    assertEquals(jwt.getString("name"), "John Doe");
    assertEquals(jwt.getBoolean("admin"), Boolean.TRUE);
  }

  /** Every supported algorithm paired with every PEM file that holds a public key, alone or inside a private key. */
  @DataProvider(name = "publicKeys")
  public Object[][] publicKeys() {
    List<String> fileNames = List.of(
        "rsa_certificate_2048.pem",
        "rsa_public_key_2047.pem",
        "rsa_public_key_2048.pem",
        "rsa_public_key_2048_with_meta.pem",
        "rsa_public_key_3072.pem",
        "rsa_public_key_4096.pem",
        "rsa_pss_public_key_2048.pem",
        "rsa_pss_public_key_3072.pem",
        "rsa_pss_public_key_4096.pem",
        "rsa_private_key_2048.pem",
        "rsa_private_key_2048_with_meta.pem",
        "rsa_private_key_3072.pem",
        "rsa_private_key_4096.pem",
        "rsa_pss_private_key_2048.pem",
        "rsa_pss_private_key_3072.pem",
        "rsa_pss_private_key_4096.pem");

    List<Object[]> rows = new ArrayList<>();
    for (String fileName : fileNames) {
      for (Algorithm algorithm : new Algorithm[]{Algorithm.PS256, Algorithm.PS384, Algorithm.PS512}) {
        rows.add(new Object[]{fileName, algorithm});
      }
    }
    return rows.toArray(new Object[0][]);
  }

  @Test
  public void test_missing_path_rejected() {
    // Use case: A path that cannot be read fails with the verifier exception naming the path and chaining the I/O
    // failure.
    JWTVerifierException e = expectThrows(JWTVerifierException.class,
        () -> RSAPSSVerifier.newVerifier(Algorithm.PS256, getPath("does_not_exist.pem")));
    assertEquals(e.getMessage(), "Unable to read file from path [" + getPath("does_not_exist.pem") + "]");
    assertTrue(e.getCause() instanceof IOException);
  }

  @Test(dataProvider = "publicKeys")
  public void test_public_pem_parsing(String fileName, Algorithm algorithm) {
    // Use case: A public key given as a path, a PEM string, PEM bytes or a key object builds a verifier that accepts
    // only the algorithm it was bound to, including when the public key is carried inside a private key.
    assertRSAPSSVerifier(RSAPSSVerifier.newVerifier(algorithm, getPath(fileName)), algorithm);
    assertRSAPSSVerifier(RSAPSSVerifier.newVerifier(algorithm, readFile(fileName)), algorithm);
    assertRSAPSSVerifier(RSAPSSVerifier.newVerifier(algorithm, readFile(fileName).getBytes(StandardCharsets.UTF_8)), algorithm);
    assertRSAPSSVerifier(RSAPSSVerifier.newVerifier(algorithm, (RSAPublicKey) PEM.decode(readFile(fileName)).getPublicKey()), algorithm);
  }

  @Test
  public void test_rsa_1024_pem() {
    // Use case: A public key below the minimum modulus size is rejected with a message stating its length.
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class,
        () -> RSAPSSVerifier.newVerifier(Algorithm.PS256, readFile("rsa_public_key_1024.pem")));
    assertEquals(e.getMessage(), "Key length [1024] bits is less than required 2048 bits");
  }

  @Test
  public void test_wrong_algorithm_family_rejected() {
    // Use case: An algorithm from another family is rejected before the key is read, with a message naming it.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> RSAPSSVerifier.newVerifier(Algorithm.RS256, readFile("rsa_public_key_2048.pem")));
    assertEquals(e.getMessage(), "Expected RSASSA-PSS algorithm but found [RS256]");
  }

  @Test
  public void test_wrong_key_family_rejected() {
    // Use case: A public key from another key family is rejected, given as PEM or as a key object, with a message
    // naming the expected and actual key types.
    PublicKey ec = PEM.decode(readFile("ec_public_key_p_256.pem")).publicKey;
    String message = "Expected public key of type [RSAPublicKey] but found [" + ec.getClass().getSimpleName() + "]";

    InvalidKeyTypeException pem = expectThrows(InvalidKeyTypeException.class,
        () -> RSAPSSVerifier.newVerifier(Algorithm.PS256, readFile("ec_public_key_p_256.pem")));
    assertEquals(pem.getMessage(), message);

    InvalidKeyTypeException key = expectThrows(InvalidKeyTypeException.class, () -> RSAPSSVerifier.newVerifier(Algorithm.PS256, ec));
    assertEquals(key.getMessage(), message);
  }

  /** Asserts that the verifier accepts its bound algorithm and no other. */
  private void assertRSAPSSVerifier(Verifier verifier, Algorithm bound) {
    assertFalse(verifier.canVerify(Algorithm.ES256));
    assertFalse(verifier.canVerify(Algorithm.ES384));
    assertFalse(verifier.canVerify(Algorithm.ES512));

    assertFalse(verifier.canVerify(Algorithm.HS256));
    assertFalse(verifier.canVerify(Algorithm.HS384));
    assertFalse(verifier.canVerify(Algorithm.HS512));

    assertEquals(verifier.canVerify(Algorithm.PS256), bound == Algorithm.PS256);
    assertEquals(verifier.canVerify(Algorithm.PS384), bound == Algorithm.PS384);
    assertEquals(verifier.canVerify(Algorithm.PS512), bound == Algorithm.PS512);

    assertFalse(verifier.canVerify(Algorithm.RS256));
    assertFalse(verifier.canVerify(Algorithm.RS384));
    assertFalse(verifier.canVerify(Algorithm.RS512));
  }
}
