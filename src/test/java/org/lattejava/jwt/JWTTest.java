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

import java.math.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link JWT}.
 *
 * @author Daniel DeGroff
 */
public class JWTTest {
  // -------------------- Builder --------------------

  private static final String DECODE_SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";

  private static String encodeFreshJWT() {
    JWT jwt = JWT.builder()
                 .subject("decode-helpers")
                 .issuedAt(Instant.now())
                 .expiresAt(Instant.now().plusSeconds(3600))
                 .build();
    return new JWTEncoder().encode(jwt, Signers.forHMAC(Algorithm.HS256, DECODE_SECRET));
  }

  @Test
  public void accessor_for_missing_claim_returns_null() {
    // Use case: A typed accessor returns null for a claim the token does not carry.
    JWT jwt = JWT.builder().build();
    assertNull(jwt.getString("nope"));
    assertNull(jwt.getInteger("nope"));
    assertNull(jwt.getList("nope"));
    assertNull(jwt.getList("nope", String.class));
    assertNull(jwt.getObject("nope"));
  }

  @Test
  public void audience_returns_unmodifiable_list() {
    // Use case: The audience list cannot be modified.
    JWT jwt = JWT.builder().audience(Arrays.asList("a", "b")).build();
    expectThrows(UnsupportedOperationException.class, () -> jwt.audience().add("x"));
  }

  @Test
  public void builder_audience_list_defaults_to_always_array() {
    // Use case: An audience set as a list is kept in order and is serialized as an array by default.
    JWT jwt = JWT.builder().audience(Arrays.asList("a", "b")).build();
    assertEquals(jwt.audience(), Arrays.asList("a", "b"));
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
  }

  @Test
  public void builder_audience_serialization_opt_in_string_when_single() {
    // Use case: A single audience is serialized as a bare string when the caller opts in to that form.
    JWT jwt = JWT.builder()
                 .audience("svc")
                 .audienceSerialization(AudienceSerialization.STRING_WHEN_SINGLE)
                 .build();
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.STRING_WHEN_SINGLE);
    assertEquals(jwt.toSerializableMap().get("aud"), "svc");
  }

  @Test
  public void builder_audience_serialization_string_when_single_falls_back_to_array_for_many() {
    // Use case: Several audiences are serialized as an array even when the caller opts in to the bare string form.
    JWT jwt = JWT.builder()
                 .audience(Arrays.asList("a", "b"))
                 .audienceSerialization(AudienceSerialization.STRING_WHEN_SINGLE)
                 .build();
    assertEquals(jwt.toSerializableMap().get("aud"), Arrays.asList("a", "b"));
  }

  @Test
  public void builder_audience_string_defaults_to_always_array() {
    // Use case: A single audience set as a string is serialized as an array by default, so the wire form does not
    // depend on which setter was used.
    JWT jwt = JWT.builder().audience("svc").build();
    assertEquals(jwt.audience(), Collections.singletonList("svc"));
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
    assertEquals(jwt.toSerializableMap().get("aud"), Collections.singletonList("svc"));
  }

  @Test
  public void builder_claim_aud_invalid_type_throws_iae() {
    // Use case: Setting the audience through the generic setter with a value that is neither a string nor a list is
    // rejected.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWT.builder().claim("aud", 42));
    assertEquals(e.getMessage(), "Claim [aud] must be a String or List<String>");
  }

  @Test
  public void builder_claim_aud_list_defaults_to_always_array() {
    // Use case: An audience list set through the generic setter is kept in order and serialized as an array by default.
    JWT jwt = JWT.builder().claim("aud", Arrays.asList("a", "b")).build();
    assertEquals(jwt.audience(), Arrays.asList("a", "b"));
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
  }

  @Test
  public void builder_claim_aud_list_with_non_string_element_throws_iae() {
    // Use case: An audience list holding an element that is not a string is rejected by the generic setter.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> JWT.builder().claim("aud", Arrays.asList("a", 42)));
    assertEquals(e.getMessage(), "Claim [aud] list elements must be Strings");
  }

  @Test
  public void builder_claim_aud_string_defaults_to_always_array() {
    // Use case: A single audience set through the generic setter is serialized as an array by default.
    JWT jwt = JWT.builder().claim("aud", "svc").build();
    assertEquals(jwt.audience(), Collections.singletonList("svc"));
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
    assertEquals(jwt.toSerializableMap().get("aud"), Collections.singletonList("svc"));
  }

  @Test
  public void builder_claim_custom_stored_in_custom_claims() {
    // Use case: A claim with no registered meaning is kept as a custom claim and is readable by name.
    JWT jwt = JWT.builder().claim("foo", "bar").build();
    assertEquals(jwt.getObject("foo"), "bar");
    assertEquals(jwt.customClaims(), Map.of("foo", "bar"));
  }

  /** A time claim name and a numeric value in seconds that no Instant can represent. */
  @DataProvider(name = "timeClaimsOutOfRange")
  public Object[][] timeClaimsOutOfRange() {
    BigInteger max = BigInteger.valueOf(Instant.MAX.getEpochSecond());
    BigInteger min = BigInteger.valueOf(Instant.MIN.getEpochSecond());
    List<Object[]> rows = new ArrayList<>();
    for (String name : List.of("exp", "iat", "nbf")) {
      rows.add(new Object[]{name, max.add(BigInteger.ONE)});
      rows.add(new Object[]{name, min.subtract(BigInteger.ONE)});
      rows.add(new Object[]{name, Long.MAX_VALUE});
      rows.add(new Object[]{name, Long.MIN_VALUE});
      rows.add(new Object[]{name, BigInteger.TWO.pow(64).add(BigInteger.TEN)});
      rows.add(new Object[]{name, new BigDecimal("1e30")});
      rows.add(new Object[]{name, 1e30d});
    }
    return rows.toArray(new Object[0][]);
  }

  @Test(dataProvider = "timeClaimNames")
  public void builder_claim_time_accepts_the_instant_bounds(String name) {
    // Use case: Setting a time claim through the generic setter accepts the earliest and latest second an Instant can
    // represent.
    long max = Instant.MAX.getEpochSecond();
    long min = Instant.MIN.getEpochSecond();
    assertEquals(JWT.builder().claim(name, max).build().getObject(name), Instant.ofEpochSecond(max));
    assertEquals(JWT.builder().claim(name, BigInteger.valueOf(min)).build().getObject(name), Instant.ofEpochSecond(min));
  }

  @Test(dataProvider = "timeClaimsOutOfRange")
  public void builder_claim_time_rejects_a_value_outside_the_instant_range(String name, Number value) {
    // Use case: Setting a time claim through the generic setter with a number of seconds no Instant can represent is
    // rejected by name, and never wraps to another time.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWT.builder().claim(name, value));
    assertEquals(e.getMessage(), "Claim [" + name + "] numeric value is outside the supported Instant range");
  }

  @Test(dataProvider = "timeClaimNames")
  public void builder_claim_exp_string_throws_iae(String name) {
    // Use case: Setting a time claim through the generic setter with a value that has no time form is rejected with the
    // claim and the value type named.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWT.builder().claim(name, "not-a-number"));
    assertEquals(e.getMessage(), "Claim [" + name + "] cannot be coerced to Instant from value of type [java.lang.String]");
  }

  @Test(dataProvider = "stringClaimNames")
  public void builder_claim_iss_non_string_throws_iae(String name) {
    // Use case: Setting a string claim through the generic setter with a value that is not a string is rejected by
    // name.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWT.builder().claim(name, 42));
    assertEquals(e.getMessage(), "Claim [" + name + "] must be a String");
  }

  @Test
  public void builder_claim_rejects_a_null_name() {
    // Use case: The generic setter fails with a null pointer error when the claim name is null.
    NullPointerException e = expectThrows(NullPointerException.class, () -> JWT.builder().claim(null, "value"));
    assertEquals(e.getMessage(), "name");
  }

  @Test
  public void builder_claim_routes_every_registered_claim_to_its_typed_accessor() {
    // Use case: Every registered claim set through the generic setter is returned by its typed accessor and none
    // becomes a custom claim.
    JWT jwt = JWT.builder()
                 .claim("aud", "a")
                 .claim("exp", 30L)
                 .claim("iat", 20L)
                 .claim("iss", "i")
                 .claim("jti", "j")
                 .claim("nbf", 10L)
                 .claim("sub", "s")
                 .build();
    assertEquals(jwt.audience(), List.of("a"));
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(30));
    assertEquals(jwt.issuedAt(), Instant.ofEpochSecond(20));
    assertEquals(jwt.issuer(), "i");
    assertEquals(jwt.id(), "j");
    assertEquals(jwt.notBefore(), Instant.ofEpochSecond(10));
    assertEquals(jwt.subject(), "s");
    assertEquals(jwt.customClaims(), Map.of());
  }

  @Test
  public void builder_claim_iss_routes_to_iss_field() {
    // Use case: An issuer set through the generic setter is returned by the typed accessor.
    JWT jwt = JWT.builder().claim("iss", "alice").build();
    assertEquals(jwt.issuer(), "alice");
  }

  // -------------------- fromMap shape validation --------------------

  @Test
  public void builder_claim_routes_exp_instant_directly() {
    // Use case: An expiration set through the generic setter as an Instant is returned unchanged.
    Instant inst = Instant.ofEpochSecond(1_700_000_000L);
    JWT jwt = JWT.builder().claim("exp", inst).build();
    assertEquals(jwt.expiresAt(), inst);
  }

  @Test
  public void builder_claim_routes_exp_long_to_instant() {
    // Use case: An expiration set through the generic setter as epoch seconds is returned as the matching Instant.
    JWT jwt = JWT.builder().claim("exp", 1_700_000_000L).build();
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(1_700_000_000L));
  }

  @Test
  public void builder_claim_routes_exp_zoned_date_time() {
    // Use case: An expiration set through the generic setter as a zoned date-time is returned as the matching Instant.
    ZonedDateTime z = ZonedDateTime.of(2030, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC);
    JWT jwt = JWT.builder().claim("exp", z).build();
    assertEquals(jwt.expiresAt(), z.toInstant());
  }

  @Test
  public void builder_null_claim_value_omitted() {
    // Use case: A claim set to null through the generic setter is absent from the built token, whether registered or
    // custom.
    JWT jwt = JWT.builder().claim("foo", null).claim("sub", null).build();
    assertNull(jwt.getObject("foo"));
    assertEquals(jwt.claims(), Map.of());
  }

  @Test
  public void builder_reusable_produces_independent_instances() {
    // Use case: A builder changed after a build produces a second token without altering the first.
    JWT.Builder b = JWT.builder();
    JWT a = b.subject("a").build();
    JWT bee = b.subject("b").build();
    assertEquals(a.subject(), "a");
    assertEquals(bee.subject(), "b");
    assertNotEquals(a, bee);
  }

  @Test
  public void claimsEquals_false_when_claim_differs() {
    // Use case: Tokens whose claims differ are not claims-equal.
    JWT a = JWT.builder().subject("a").build();
    JWT b = JWT.builder().subject("b").build();
    assertFalse(a.claimsEquals(b));
  }

  @Test
  public void claimsEquals_ignores_audience_serialization() {
    // Use case: Tokens that differ only in how the audience is serialized are claims-equal but not equal.
    JWT stringForm = JWT.builder()
                        .audience("foo")
                        .audienceSerialization(AudienceSerialization.STRING_WHEN_SINGLE)
                        .build();
    JWT arrayForm = JWT.builder().audience("foo").build();
    assertTrue(stringForm.claimsEquals(arrayForm));
    assertNotEquals(stringForm, arrayForm);
  }

  @Test
  public void claimsEquals_ignores_header() {
    // Use case: Tokens with the same claims are claims-equal whether or not they carry a header.
    Header h = Header.builder().alg(Algorithm.HS256).build();
    JWT a = JWT.builder().subject("s").build();
    JWT b = new JWTBuilderHack().subject("s").header(h).build();
    assertTrue(a.claimsEquals(b));
  }

  @Test
  public void claims_carries_audience_as_list_regardless_of_wire_form() {
    // Use case: The merged claims view carries a single audience as a list.
    JWT jwt = JWT.builder().audience("svc").build();
    assertEquals(jwt.claims(), Map.of("aud", List.of("svc")));
  }

  @Test
  public void claims_returns_unmodifiable_map() {
    // Use case: The merged claims view cannot be modified.
    JWT jwt = JWT.builder().subject("s").build();
    expectThrows(UnsupportedOperationException.class, () -> jwt.claims().put("x", "y"));
  }

  @Test
  public void decode_null_validator_is_accepted() {
    // Use case: The static decode helpers accept a null validator, with and without a supplied decoder, and return the
    // verified token.
    String encoded = encodeFreshJWT();
    Verifier verifier = Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET);

    assertEquals(JWT.decode(encoded, VerifierResolver.of(verifier), null).subject(), "decode-helpers");
    assertEquals(JWT.decode(encoded, JWTDecoder.getDefault(), VerifierResolver.of(verifier), null).subject(), "decode-helpers");
  }

  @Test
  public void decode_single_verifier_shortcut_default_decoder() {
    // Use case: The static decode helper that takes a single verifier returns the verified token.
    String encoded = encodeFreshJWT();
    Verifier verifier = Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET);

    JWT decoded = JWT.decode(encoded, verifier);
    assertEquals(decoded.subject(), "decode-helpers");
  }

  // -------------------- toSerializableMap --------------------

  @Test
  public void decode_single_verifier_shortcut_rejects_null_verifier() {
    // Use case: The static decode helper fails with a null pointer error that names the argument when the verifier is
    // null.
    String encoded = encodeFreshJWT();
    NullPointerException e = expectThrows(NullPointerException.class, () -> JWT.decode(encoded, (Verifier) null));
    assertEquals(e.getMessage(), "verifier");
  }

  @Test
  public void decode_single_verifier_shortcut_supplied_decoder() {
    // Use case: The static decode helper that takes a decoder and a single verifier returns the verified token.
    String encoded = encodeFreshJWT();
    JWTDecoder decoder = JWTDecoder.builder().clockSkew(Duration.ofSeconds(30)).build();
    Verifier verifier = Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET);

    JWT decoded = JWT.decode(encoded, decoder, verifier);
    assertEquals(decoded.subject(), "decode-helpers");
  }

  @Test
  public void decode_single_verifier_shortcut_with_supplied_decoder_and_validator() {
    // Use case: The static decode helper that takes a decoder, a single verifier and a validator hands the validator
    // the token it returns.
    String encoded = encodeFreshJWT();
    JWTDecoder decoder = JWTDecoder.builder().clockSkew(Duration.ofSeconds(30)).build();
    Verifier verifier = Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET);
    AtomicReference<JWT> seen = new AtomicReference<>();

    JWT decoded = JWT.decode(encoded, decoder, verifier, seen::set);
    assertSame(seen.get(), decoded);
  }

  @Test
  public void decode_single_verifier_shortcut_with_validator() {
    // Use case: The static decode helper that takes a single verifier and a validator hands the validator the token it
    // returns.
    String encoded = encodeFreshJWT();
    Verifier verifier = Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET);
    AtomicReference<JWT> seen = new AtomicReference<>();

    JWT decoded = JWT.decode(encoded, verifier, seen::set);
    assertSame(seen.get(), decoded);
  }

  // -------------------- accessors --------------------

  @Test
  public void decode_uses_supplied_decoder() {
    // Use case: The static decode helper uses the decoder it is given, so a token past its expiration is returned by a
    // decoder whose clock skew covers it and rejected by the default decoder.
    JWT jwt = JWT.builder()
                 .subject("supplied-decoder")
                 .expiresAt(Instant.parse("2026-04-26T12:00:00Z"))
                 .build();
    String encoded = new JWTEncoder().encode(jwt, Signers.forHMAC(Algorithm.HS256, DECODE_SECRET));

    // Build a decoder whose clock is past the expiration and whose skew covers the gap.
    Instant fakeNow = Instant.parse("2026-04-26T13:00:00Z");
    JWTDecoder decoder = JWTDecoder.builder()
                                   .clock(Clock.fixed(fakeNow, ZoneOffset.UTC))
                                   .clockSkew(Duration.ofHours(2))
                                   .build();

    // The supplied decoder accepts the token within its skew.
    JWT decoded = JWT.decode(encoded, decoder, VerifierResolver.of(Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET)));
    assertEquals(decoded.subject(), "supplied-decoder");

    // The default decoder rejects the same token as expired.
    expectThrows(JWTExpiredException.class, () ->
        JWT.decode(encoded, VerifierResolver.of(Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET))));
  }

  @Test
  public void decode_validator_exception_propagates() {
    // Use case: An exception thrown by the validator reaches the caller unchanged.
    String encoded = encodeFreshJWT();
    InvalidJWTException rejection = new InvalidJWTException("rejected by validator");
    InvalidJWTException thrown = expectThrows(InvalidJWTException.class, () ->
        JWT.decode(
            encoded,
            VerifierResolver.of(Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET)),
            j -> {
              throw rejection;
            }));
    assertSame(thrown, rejection);
  }

  @Test
  public void decode_validator_runs_with_decoded_jwt() {
    // Use case: The static decode helper that takes a resolver and a validator hands the validator the token it
    // returns.
    String encoded = encodeFreshJWT();
    AtomicReference<JWT> seen = new AtomicReference<>();

    JWT decoded = JWT.decode(
        encoded,
        VerifierResolver.of(Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET)),
        seen::set);

    assertSame(seen.get(), decoded);
  }

  @Test
  public void decode_with_default_decoder_happy_path() {
    // Use case: The static decode helper that takes a resolver verifies the token with the default decoder and returns
    // its header and claims.
    String encoded = encodeFreshJWT();
    Verifier verifier = Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET);

    JWT decoded = JWT.decode(encoded, VerifierResolver.of(verifier));
    assertEquals(decoded.subject(), "decode-helpers");
    assertSame(decoded.header().alg(), Algorithm.HS256);
  }

  @Test
  public void decode_with_supplied_decoder_and_validator() {
    // Use case: The static decode helper that takes a decoder, a resolver and a validator hands the validator the token
    // it returns.
    String encoded = encodeFreshJWT();
    JWTDecoder decoder = JWTDecoder.builder().clockSkew(Duration.ofSeconds(30)).build();
    AtomicReference<JWT> seen = new AtomicReference<>();

    JWT decoded = JWT.decode(
        encoded,
        decoder,
        VerifierResolver.of(Verifiers.forHMAC(Algorithm.HS256, DECODE_SECRET)),
        seen::set);

    assertSame(seen.get(), decoded);
  }

  @Test
  public void equals_builder_no_header_vs_decoded_with_header_NOT_equal() {
    // Use case: A token with a header is not equal to one with the same claims and no header.
    Header h = Header.builder().alg(Algorithm.HS256).build();
    JWT a = JWT.builder().subject("s").build();
    JWT b = new JWTBuilderHack().subject("s").header(h).build();
    assertNotEquals(a, b);
  }

  @Test
  public void equals_same_claims_different_header_NOT_equal() {
    // Use case: Tokens with the same claims and different headers are not equal.
    Header h1 = Header.builder().alg(Algorithm.HS256).build();
    Header h2 = Header.builder().alg(Algorithm.RS256).build();
    JWT a = new JWTBuilderHack().subject("s").header(h1).build();
    JWT b = new JWTBuilderHack().subject("s").header(h2).build();
    assertNotEquals(a, b);
  }

  @Test
  public void equals_same_claims_same_header_equal() {
    // Use case: Tokens with the same claims and the same header are equal and share a hash code.
    Header h = Header.builder().alg(Algorithm.HS256).kid("k").build();
    JWT a = new JWTBuilderHack().subject("s").header(h).build();
    JWT b = new JWTBuilderHack().subject("s").header(h).build();
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
  }

  // -------------------- audience helpers --------------------

  /** Claim name, a value of the wrong type, and the message it is rejected with. */
  @DataProvider(name = "fromMapMalformed")
  public Object[][] fromMapMalformed() {
    List<Object[]> rows = new ArrayList<>();
    for (String name : List.of("iss", "jti", "sub")) {
      String message = "Claim [" + name + "] must be a String";
      rows.add(new Object[]{name, 42, message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, List.of("x"), message});
      rows.add(new Object[]{name, Map.of("a", "b"), message});
    }

    for (String name : List.of("exp", "iat", "nbf")) {
      String message = "Claim [" + name + "] must be a numeric value (NumericDate)";
      rows.add(new Object[]{name, "1700000000", message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, List.of(1), message});
      rows.add(new Object[]{name, Map.of("a", "b"), message});
    }

    String aud = "Claim [aud] must be a string or an array of strings";
    rows.add(new Object[]{"aud", 42, aud});
    rows.add(new Object[]{"aud", true, aud});
    rows.add(new Object[]{"aud", Map.of("foo", 1), aud});
    rows.add(new Object[]{"aud", Arrays.asList("a", 42), aud});
    rows.add(new Object[]{"aud", Arrays.asList("a", null), aud});
    return rows.toArray(new Object[0][]);
  }

  @Test
  public void fromMap_associates_header() {
    // Use case: A token built from a map carries the header it was given.
    Header header = Header.builder().alg(Algorithm.HS256).build();
    JWT jwt = JWT.fromMap(new LinkedHashMap<>(), header);
    assertSame(jwt.header(), header);
  }

  @Test
  public void fromMap_aud_array_records_always_array() {
    // Use case: An audience read from a list is kept in order and serialized back as an array.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("aud", Arrays.asList("foo", "bar"));
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.audience(), Arrays.asList("foo", "bar"));
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
    assertEquals(jwt.toSerializableMap().get("aud"), Arrays.asList("foo", "bar"));
  }

  @Test
  public void fromMap_aud_string_preserves_wire_form() {
    // Use case: An audience read from a bare string is serialized back as a bare string.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("aud", "foo");
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.audience(), Collections.singletonList("foo"));
    assertEquals(jwt.audienceSerialization(), AudienceSerialization.STRING_WHEN_SINGLE);
    assertEquals(jwt.toSerializableMap().get("aud"), "foo");
  }

  @Test(dataProvider = "fromMapMalformed")
  public void fromMap_malformed_shape_throws(String claim, Object value, String message) {
    // Use case: A registered claim of the wrong type in a map is rejected as an invalid token that names the claim.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put(claim, value);
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> JWT.fromMap(map, null));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "registeredClaimNames")
  public void fromMap_null_registered_claim_is_absent(String name) {
    // Use case: A registered or custom claim mapped to null is absent from the token, and the claims beside it are
    // kept.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put(name, null);
    map.put("custom", null);
    map.put("kept", 1);
    JWT jwt = JWT.fromMap(map, null);
    assertNull(jwt.getObject(name));
    assertEquals(jwt.claims(), Map.of("kept", 1));
  }

  @Test
  public void fromMap_rejects_a_null_map() {
    // Use case: Building a token from a null map fails with a null pointer error that names the argument.
    NullPointerException e = expectThrows(NullPointerException.class, () -> JWT.fromMap(null, null));
    assertEquals(e.getMessage(), "map");
  }

  // -------------------- claims map --------------------

  @Test
  public void fromMap_time_claim_at_instant_max_boundary_accepted() {
    // Use case: A time claim at the largest second an Instant can hold is accepted, as an arbitrary-precision integer
    // and as a long.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("exp", BigInteger.valueOf(Instant.MAX.getEpochSecond()));
    map.put("iat", Instant.MAX.getEpochSecond());
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.expiresAt().getEpochSecond(), Instant.MAX.getEpochSecond());
    assertEquals(jwt.issuedAt().getEpochSecond(), Instant.MAX.getEpochSecond());
  }

  @Test
  public void fromMap_time_claim_at_instant_min_boundary_accepted() {
    // Use case: A time claim at the smallest second an Instant can hold is accepted, as an arbitrary-precision integer
    // and as a long.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("exp", BigInteger.valueOf(Instant.MIN.getEpochSecond()));
    map.put("iat", Instant.MIN.getEpochSecond());
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.expiresAt().getEpochSecond(), Instant.MIN.getEpochSecond());
    assertEquals(jwt.issuedAt().getEpochSecond(), Instant.MIN.getEpochSecond());
  }

  @Test
  public void fromMap_time_claim_bigdecimal_truncates_fractional() {
    // Use case: A fractional time claim is truncated to whole seconds.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("exp", new BigDecimal("1700000000.5"));
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(1_700_000_000L));
  }

  // -------------------- equals / claimsEquals --------------------

  @Test
  public void fromMap_time_claim_integer_accepted() {
    // Use case: A time claim given as an int is read as epoch seconds.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("exp", 1_700_000_000);
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(1_700_000_000L));
  }

  @Test
  public void fromMap_time_claim_long_accepted() {
    // Use case: A time claim given as a long is read as epoch seconds.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("exp", 1_700_000_000L);
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(1_700_000_000L));
  }

  @Test(dataProvider = "timeClaimBoundsRejected")
  public void fromMap_time_claim_outside_instant_bounds_rejected(Number value) {
    // Use case: A time claim outside the range an Instant can hold is rejected by name.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("exp", value);
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> JWT.fromMap(map, null));
    assertEquals(e.getMessage(), "Claim [exp] numeric value is outside the supported Instant range");
  }

  @Test
  public void fromMap_unknown_claims_pass_through() {
    // Use case: A claim with no registered meaning in a map is kept as a custom claim.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("nonce", "xyz");
    JWT jwt = JWT.fromMap(map, null);
    assertEquals(jwt.getString("nonce"), "xyz");
  }

  @Test
  public void getDefault_returns_shared_singleton() {
    // Use case: The default decoder is one shared instance.
    assertSame(JWTDecoder.getDefault(), JWTDecoder.getDefault());
  }

  @Test
  public void getFloat_from_bigdecimal_narrows() {
    // Use case: A decimal claim is narrowed to a float.
    JWT jwt = JWT.builder().claim("n", new BigDecimal("1.5")).build();
    assertEquals(jwt.getFloat("n"), Float.valueOf(1.5f));
  }

  // -------------------- toString --------------------

  @Test
  public void getInteger_from_biginteger_narrows() {
    // Use case: An arbitrary-precision integer claim is narrowed to an int.
    JWT jwt = JWT.builder().claim("n", BigInteger.valueOf(42)).build();
    assertEquals(jwt.getInteger("n"), Integer.valueOf(42));
  }

  // -------------------- isExpired / isUnavailableForProcessing --------------------

  @Test
  public void getList_typed_returns_typed_list_when_homogeneous() {
    // Use case: A list claim whose elements all have the requested type is returned as a typed list.
    JWT jwt = JWT.builder().claim("items", Arrays.asList("a", "b")).build();
    List<String> typed = jwt.getList("items", String.class);
    assertEquals(typed, Arrays.asList("a", "b"));
  }

  @Test
  public void getList_typed_throws_on_mixed_types() {
    // Use case: A list claim holding an element of another type fails the typed read with a class cast error that names
    // the claim and the type.
    JWT jwt = JWT.builder().claim("items", Arrays.asList("a", 42)).build();
    ClassCastException e = expectThrows(ClassCastException.class, () -> jwt.getList("items", String.class));
    assertEquals(e.getMessage(), "Claim [items] element is not of type [java.lang.String]");
  }

  @Test
  public void getList_untyped_returns_list_object() {
    // Use case: The untyped read returns a list claim with mixed element types as it was set.
    JWT jwt = JWT.builder().claim("items", Arrays.asList("a", 42)).build();
    assertEquals(jwt.getList("items"), Arrays.asList("a", 42));
  }

  @Test
  public void getNumber_returns_underlying_biginteger() {
    // Use case: A numeric claim is returned as the number instance it was set with.
    BigInteger big = BigInteger.valueOf(42);
    JWT jwt = JWT.builder().claim("n", big).build();
    assertSame(jwt.getNumber("n"), big);
  }

  @Test
  public void getObject_returns_raw_value() {
    // Use case: The untyped read returns the instance the claim was set with.
    Object payload = new ArrayList<>();
    JWT jwt = JWT.builder().claim("data", payload).build();
    assertSame(jwt.getObject("data"), payload);
  }

  // -------------------- static decode helpers --------------------

  @Test
  public void getters_return_claims_of_the_requested_type() {
    // Use case: Each typed accessor returns a claim of its type, and the numeric accessors convert between number
    // types.
    Map<String, Object> nested = Map.of("k", "v");
    JWT jwt = JWT.builder()
                 .claim("flag", true)
                 .claim("map", nested)
                 .claim("n", 42L)
                 .claim("text", "value")
                 .build();
    assertEquals(jwt.getBoolean("flag"), Boolean.TRUE);
    assertEquals(jwt.getMap("map"), nested);
    assertEquals(jwt.getString("text"), "value");

    // Every numeric accessor reads the same number.
    assertEquals(jwt.getBigDecimal("n"), new BigDecimal("42.0"));
    assertEquals(jwt.getBigInteger("n"), BigInteger.valueOf(42));
    assertEquals(jwt.getDouble("n"), Double.valueOf(42));
    assertEquals(jwt.getFloat("n"), Float.valueOf(42));
    assertEquals(jwt.getInteger("n"), Integer.valueOf(42));
    assertEquals(jwt.getLong("n"), Long.valueOf(42));
    assertEquals(jwt.getNumber("n"), 42L);

    // Arbitrary-precision values convert between the two big number types.
    JWT big = JWT.builder().claim("d", new BigDecimal("7.9")).claim("i", BigInteger.TEN).build();
    assertEquals(big.getBigInteger("d"), BigInteger.valueOf(7));
    assertEquals(big.getBigDecimal("d"), new BigDecimal("7.9"));
    assertEquals(big.getBigDecimal("i"), BigDecimal.TEN);
    assertEquals(big.getBigInteger("i"), BigInteger.TEN);
  }

  @Test(dataProvider = "mistypedReads")
  public void getters_reject_a_claim_of_another_type(String accessor, String message) {
    // Use case: A typed accessor asked for a claim of another type fails as an invalid token that names the claim.
    JWT jwt = JWT.builder().claim("n", 42L).claim("text", "value").build();
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> {
      switch (accessor) {
        case "getBigDecimal" -> jwt.getBigDecimal("text");
        case "getBigInteger" -> jwt.getBigInteger("text");
        case "getBoolean" -> jwt.getBoolean("text");
        case "getDouble" -> jwt.getDouble("text");
        case "getFloat" -> jwt.getFloat("text");
        case "getInteger" -> jwt.getInteger("text");
        case "getList" -> jwt.getList("text");
        case "getLong" -> jwt.getLong("text");
        case "getMap" -> jwt.getMap("text");
        case "getNumber" -> jwt.getNumber("text");
        case "getString" -> jwt.getString("n");
        default -> throw new AssertionError(accessor);
      }
    });
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void hasAudience_false_when_absent() {
    // Use case: An audience the token does not list is not matched.
    JWT jwt = JWT.builder().audience(Arrays.asList("a", "b")).build();
    assertFalse(jwt.hasAudience("c"));
  }

  @Test
  public void hasAudience_false_when_audience_empty() {
    // Use case: A token with no audience matches none.
    JWT jwt = JWT.builder().build();
    assertFalse(jwt.hasAudience("a"));
  }

  @Test
  public void hasAudience_null_input_returns_false() {
    // Use case: A null audience is never matched.
    JWT jwt = JWT.builder().audience("a").build();
    assertFalse(jwt.hasAudience(null));
  }

  @Test
  public void hasAudience_true_when_present() {
    // Use case: An audience the token lists is matched.
    JWT jwt = JWT.builder().audience(Arrays.asList("a", "b")).build();
    assertTrue(jwt.hasAudience("a"));
  }

  @Test
  public void isExpired_false_when_no_exp() {
    // Use case: A token with no expiration is never expired.
    JWT jwt = JWT.builder().build();
    assertFalse(jwt.isExpired());
  }

  @Test
  public void isExpired_false_when_now_before_exp() {
    // Use case: A token is not expired before its expiration.
    JWT jwt = JWT.builder().expiresAt(Instant.ofEpochSecond(2_000)).build();
    assertFalse(jwt.isExpired(Instant.ofEpochSecond(1_000)));
  }

  @Test
  public void isExpired_true_when_exp_before_now() {
    // Use case: A token is expired after its expiration.
    JWT jwt = JWT.builder().expiresAt(Instant.ofEpochSecond(1_000)).build();
    assertTrue(jwt.isExpired(Instant.ofEpochSecond(2_000)));
  }

  @Test
  public void isExpired_true_when_exp_equals_now() {
    // Use case: A token is expired at the instant of its expiration, as RFC 7519 requires.
    JWT jwt = JWT.builder().expiresAt(Instant.ofEpochSecond(1_000)).build();
    assertTrue(jwt.isExpired(Instant.ofEpochSecond(1_000)));
  }

  @Test
  public void isUnavailableForProcessing_false_when_nbf_at_or_before_now_or_absent() {
    // Use case: A token is available at and after its not-before time, and always when it has none.
    JWT jwt = JWT.builder().notBefore(Instant.ofEpochSecond(1_000)).build();
    assertFalse(jwt.isUnavailableForProcessing(Instant.ofEpochSecond(1_000)));
    assertFalse(jwt.isUnavailableForProcessing(Instant.ofEpochSecond(2_000)));
    assertFalse(JWT.builder().build().isUnavailableForProcessing());
  }

  @Test
  public void isUnavailableForProcessing_true_when_nbf_after_now() {
    // Use case: A token is unavailable before its not-before time.
    JWT jwt = JWT.builder().notBefore(Instant.ofEpochSecond(2_000)).build();
    assertTrue(jwt.isUnavailableForProcessing(Instant.ofEpochSecond(1_000)));
  }

  /** Every registered claim name. */
  @DataProvider(name = "registeredClaimNames")
  public Object[][] registeredClaimNames() {
    return new Object[][]{{"aud"}, {"exp"}, {"iat"}, {"iss"}, {"jti"}, {"nbf"}, {"sub"}};
  }

  /** The registered claims that hold a string. */
  @DataProvider(name = "stringClaimNames")
  public Object[][] stringClaimNames() {
    return new Object[][]{{"iss"}, {"jti"}, {"sub"}};
  }

  /** The registered claims that hold a time. */
  @DataProvider(name = "timeClaimNames")
  public Object[][] timeClaimNames() {
    return new Object[][]{{"exp"}, {"iat"}, {"nbf"}};
  }

  @DataProvider(name = "timeClaimBoundsRejected")
  public Object[][] timeClaimBoundsRejected() {
    BigInteger overMax = BigInteger.valueOf(Instant.MAX.getEpochSecond()).add(BigInteger.ONE);
    BigInteger underMin = BigInteger.valueOf(Instant.MIN.getEpochSecond()).subtract(BigInteger.ONE);
    BigDecimal huge = new BigDecimal("1e30");
    return new Object[][]{
        // One second past either bound, as an arbitrary-precision integer and as a long
        {overMax},
        {underMin},
        {overMax.longValueExact()},
        {underMin.longValueExact()},
        // Far past either bound
        {huge},
        {new BigDecimal("-1e30")},
        {Long.MAX_VALUE},
        {Long.MIN_VALUE},
    };
  }

  @Test
  public void static_unsecured_helpers_read_the_header_and_claims() {
    // Use case: The static unsecured helpers return the header and the claims of a signed token without a verifier.
    String encoded = new JWTEncoder().encode(JWT.builder().subject("s").build(), Signers.forHMAC(Algorithm.HS256, DECODE_SECRET));

    Header header = JWT.decodeHeaderUnsecured(encoded);
    assertSame(header.alg(), Algorithm.HS256);
    assertEquals(header.typ(), "JWT");

    assertEquals(JWT.decodeClaimsUnsecured(encoded), Map.of("sub", "s"));
  }

  /** Typed accessor, and the message it fails with when the claim holds another type. */
  @DataProvider(name = "mistypedReads")
  public Object[][] mistypedReads() {
    return new Object[][]{
        {"getBigDecimal", "Claim [text] is not a numeric value"},
        {"getBigInteger", "Claim [text] is not a numeric value"},
        {"getBoolean", "Claim [text] is not a Boolean"},
        {"getDouble", "Claim [text] is not a Number"},
        {"getFloat", "Claim [text] is not a Number"},
        {"getInteger", "Claim [text] is not a Number"},
        {"getList", "Claim [text] is not a List"},
        {"getLong", "Claim [text] is not a Number"},
        {"getMap", "Claim [text] is not a Map"},
        {"getNumber", "Claim [text] is not a Number"},
        {"getString", "Claim [n] is not a String"}
    };
  }

  @Test
  public void toSerializableMap_drops_null_claims() {
    // Use case: The serializable map holds only the claims that are set.
    JWT jwt = JWT.builder().subject("sub-only").build();
    assertEquals(jwt.toSerializableMap(), Map.of("sub", "sub-only"));
  }

  @Test
  public void toSerializableMap_emits_registered_then_custom() {
    // Use case: The serializable map lists registered claims ahead of custom claims, whatever order they were set in.
    JWT jwt = JWT.builder()
                 .issuer("iss-x")
                 .claim("custom", "v")
                 .subject("sub-x")
                 .build();
    assertEquals(new ArrayList<>(jwt.toSerializableMap().keySet()), List.of("iss", "sub", "custom"));
  }

  @Test
  public void toSerializableMap_returns_fresh_mutable_map_per_call() {
    // Use case: Each call returns a new map, so changing one changes neither the token nor a later map.
    JWT jwt = JWT.builder().subject("a").build();
    Map<String, Object> first = jwt.toSerializableMap();
    first.put("x", "y");
    Map<String, Object> second = jwt.toSerializableMap();
    assertNotSame(first, second);
    assertNull(second.get("x"));
    assertEquals(jwt.subject(), "a");
  }

  @Test
  public void toSerializableMap_writes_instants_as_epoch_seconds() {
    // Use case: A time claim is written to the serializable map as epoch seconds.
    JWT jwt = JWT.builder().expiresAt(Instant.ofEpochSecond(1_700_000_000L)).build();
    Object exp = jwt.toSerializableMap().get("exp");
    assertEquals(exp, 1_700_000_000L);
  }

  // -------------------- helper for header injection in tests --------------------

  @Test
  public void toString_produces_json_via_latte_processor() {
    // Use case: The string form of a token is its claims JSON.
    JWT jwt = JWT.builder().subject("alice").issuer("iss-x").build();
    assertEquals(jwt.toString(), """
        {"iss":"iss-x","sub":"alice"}""");
    assertEquals(jwt.toString(), jwt.toJSON());
  }

  /**
   * The public Builder does not expose a header() setter (header is populated by the decoder). For equality tests we go
   * through {@link JWT#fromMap} to obtain a JWT with a populated header.
   */
  private static final class JWTBuilderHack {
    private final Map<String, Object> claims = new LinkedHashMap<>();

    private Header header;

    JWT build() {
      return JWT.fromMap(claims, header);
    }

    JWTBuilderHack header(Header h) {
      this.header = h;
      return this;
    }

    JWTBuilderHack subject(String s) {
      claims.put("sub", s);
      return this;
    }
  }
}
