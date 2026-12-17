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

import java.nio.charset.*;
import java.util.*;
import java.util.function.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class HMACSecretsTest extends BaseTest {
  /** Generator, the length of the encoded secret and the number of random bytes it must carry. */
  @DataProvider(name = "generators")
  public Object[][] generators() {
    return new Object[][]{
        {(Supplier<String>) HMACSecrets::generateSHA256, 43, 32},
        {(Supplier<String>) HMACSecrets::generateSHA384, 64, 48},
        {(Supplier<String>) HMACSecrets::generateSHA512, 86, 64}
    };
  }

  @Test(dataProvider = "generators")
  public void hmacSecretLengths(Supplier<String> generator, int encodedLength, int byteLength) {
    // Use case: A generated secret is unpadded Base64URL text that decodes to as many random bytes as its algorithm's
    // hash output, and two generated secrets differ.
    String secret = generator.get();
    assertEquals(secret.length(), encodedLength);
    assertEquals(Base64.getUrlDecoder().decode(secret.getBytes(StandardCharsets.UTF_8)).length, byteLength);
    assertNotEquals(generator.get(), secret);
  }
}
