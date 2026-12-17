/*
 * Copyright (c) 2016-2025, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.algorithm;

import java.io.*;
import java.nio.file.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.algorithm.ec.*;
import org.lattejava.jwt.algorithm.ed.*;
import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.algorithm.rsa.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class VerifierTest {
  private static String read(String fileName) throws IOException {
    return new String(Files.readAllBytes(Paths.get("src/test/resources/" + fileName)));
  }

  @Test(dataProvider = "verifiers")
  public void verify(Verifier verifier, String token) {
    // Use case: A token signed by each algorithm family decodes with the matching verifier and yields its claims.
    JWT jwt = new JWTDecoder().decode(token, VerifierResolver.of(verifier));
    assertEquals(jwt.subject(), "123456789");
  }

  /** A verifier for each algorithm family, and a token signed with the matching key. */
  @DataProvider(name = "verifiers")
  public Object[][] verifiers() throws IOException {
    String hmacSecret = "super-secret-key-that-is-at-least-32-bytes-long!!";
    JWT jwt = JWT.builder().subject("123456789").build();
    JWTEncoder encoder = new JWTEncoder();

    String rsaPrivateKey = read("rsa_private_key_4096.pem");
    String rsaPublicKey = read("rsa_public_key_4096.pem");
    String ecPrivateKey = read("ec_private_key_p_256.pem");
    String ecPublicKey = read("ec_public_key_p_256.pem");
    String ed25519PrivateKey = read("ed_dsa_ed25519_private_key.pem");

    return new Object[][]{
        {HMACVerifier.newVerifier(Algorithm.HS256, hmacSecret), encoder.encode(jwt, HMACSigner.newSHA256Signer(hmacSecret))},
        {RSAVerifier.newVerifier(Algorithm.RS256, rsaPublicKey), encoder.encode(jwt, RSASigner.newSHA256Signer(rsaPrivateKey))},
        {RSAPSSVerifier.newVerifier(Algorithm.PS256, rsaPublicKey), encoder.encode(jwt, RSAPSSSigner.newSHA256Signer(rsaPrivateKey))},
        {ECVerifier.newVerifier(ecPublicKey), encoder.encode(jwt, ECSigner.newSHA256Signer(ecPrivateKey))},
        {EdDSAVerifier.newVerifier(Paths.get("src/test/resources/ed_dsa_ed25519_public_key.pem")), encoder.encode(jwt, EdDSASigner.newSigner(ed25519PrivateKey))}
    };
  }
}
