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

package org.lattejava.jwt;

import java.util.*;

import org.testng.annotations.*;

import static org.lattejava.jwt.OpenIDConnect.*;
import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class OpenIdConnectTest extends BaseTest {
  private static final String ED448_HASH = "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM";
  private static final String SHA256_HASH = "wfgvmE9VxjAudsl9lc6TqA";
  private static final String SHA384_HASH = "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz";
  private static final String SHA512_HASH = "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog";
  private static final String VALUE = "dNZX1hEZ9wBCzNL40Upu646bdzQA";

  /** One value hashed under every supported algorithm: the value, the algorithm and the expected hash. */
  private static List<Object[]> everyAlgorithm() {
    return new ArrayList<>(List.of(
        new Object[]{VALUE, Algorithm.ES256, SHA256_HASH},
        new Object[]{VALUE, Algorithm.ES256K, SHA256_HASH},
        new Object[]{VALUE, Algorithm.ES384, SHA384_HASH},
        new Object[]{VALUE, Algorithm.ES512, SHA512_HASH},
        new Object[]{VALUE, Algorithm.HS256, SHA256_HASH},
        new Object[]{VALUE, Algorithm.HS384, SHA384_HASH},
        new Object[]{VALUE, Algorithm.HS512, SHA512_HASH},
        new Object[]{VALUE, Algorithm.PS256, SHA256_HASH},
        new Object[]{VALUE, Algorithm.PS384, SHA384_HASH},
        new Object[]{VALUE, Algorithm.PS512, SHA512_HASH},
        new Object[]{VALUE, Algorithm.RS256, SHA256_HASH},
        new Object[]{VALUE, Algorithm.RS384, SHA384_HASH},
        new Object[]{VALUE, Algorithm.RS512, SHA512_HASH},
        new Object[]{VALUE, Algorithm.Ed25519, SHA512_HASH},
        // SHAKE256 is bundled, so this needs no extra provider.
        new Object[]{VALUE, Algorithm.Ed448, ED448_HASH}
    ));
  }

  /** Access token, algorithm and expected hash. */
  @DataProvider(name = "accessTokenHashes")
  public Object[][] accessTokenHashes() {
    List<Object[]> rows = everyAlgorithm();
    // Controls
    rows.add(new Object[]{"1940a308-d492-3660-a9f8-46723cc582e9", Algorithm.RS256, "JrZY9MtYVEIIJUx-DDBmww"});
    rows.add(new Object[]{"jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y", Algorithm.RS256, "77QmUPtjPfzWtF2AnpK9RQ"});
    // https://bitbucket.org/openid/connect/issues/1125
    rows.add(new Object[]{"YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL", Algorithm.Ed448, "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3LAL7REi9JYutRW_s1yE4lD8cOfMZf83gi4"});
    return rows.toArray(new Object[0][]);
  }

  /** Authorization code, algorithm and expected hash. */
  @DataProvider(name = "authorizationCodeHashes")
  public Object[][] authorizationCodeHashes() {
    List<Object[]> rows = everyAlgorithm();
    // Controls
    rows.add(new Object[]{"16fd899f-5f0c-3114-875e-2547b629cd05", Algorithm.HS256, "S5UOXRNNyYsI6Z0G3xxdpw"});
    rows.add(new Object[]{"Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk", Algorithm.HS256, "LDktKdoQak3Pk0cnXxCltA"});
    return rows.toArray(new Object[0][]);
  }

  @Test
  public void hash_rejects_a_null_argument() {
    // Use case: A null value or a null algorithm is rejected by both hash helpers.
    expectThrows(NullPointerException.class, () -> at_hash(null, Algorithm.RS256));
    expectThrows(NullPointerException.class, () -> at_hash(VALUE, null));
    expectThrows(NullPointerException.class, () -> c_hash(null, Algorithm.RS256));
    expectThrows(NullPointerException.class, () -> c_hash(VALUE, null));
  }

  @Test
  public void hash_rejects_an_algorithm_with_no_defined_hash() {
    // Use case: An algorithm the hash helpers define no digest for is rejected by name.
    Algorithm unknown = Algorithm.of("XS999");

    IllegalArgumentException at = expectThrows(IllegalArgumentException.class, () -> at_hash(VALUE, unknown));
    assertEquals(at.getMessage(), "Unsupported algorithm [XS999]");

    IllegalArgumentException c = expectThrows(IllegalArgumentException.class, () -> c_hash(VALUE, unknown));
    assertEquals(c.getMessage(), "Unsupported algorithm [XS999]");
  }

  @Test(dataProvider = "accessTokenHashes")
  public void test_at_hash(String accessToken, Algorithm algorithm, String expected) {
    // Use case: The access token hash is the left half of the digest the signing algorithm implies, Base64URL
    // encoded.
    assertEquals(at_hash(accessToken, algorithm), expected);
  }

  @Test(dataProvider = "authorizationCodeHashes")
  public void test_c_hash(String authorizationCode, Algorithm algorithm, String expected) {
    // Use case: The authorization code hash is the left half of the digest the signing algorithm implies, Base64URL
    // encoded.
    assertEquals(c_hash(authorizationCode, algorithm), expected);
  }
}
