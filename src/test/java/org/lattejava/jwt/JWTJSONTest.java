/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.math.*;
import java.nio.charset.*;
import java.time.*;
import java.util.*;

import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.internal.JSONBridge;
import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.lattejava.jwt.json.JSONParserConfig;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for the JSON form of {@link JWT} claims and the parse-time hardening the encoder and decoder inherit from it.
 *
 * @author Daniel DeGroff
 */
public class JWTJSONTest {
  private static final long MAX_INSTANT_SECOND = Instant.MAX.getEpochSecond();
  private static final long MIN_INSTANT_SECOND = Instant.MIN.getEpochSecond();
  private static final byte[] SECRET = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

  private static byte[] bytes(String json) {
    return json.getBytes(StandardCharsets.UTF_8);
  }

  private static JWT parse(String json) {
    return JWT.fromJSON(bytes(json), null);
  }

  /** Builds a compact HS256 token from raw header and payload JSON, so a test controls the exact bytes. */
  private static String sign(String header, String payload) {
    Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
    String signingInput = encoder.encodeToString(bytes(header)) + "." + encoder.encodeToString(bytes(payload));
    return signingInput + "." + encoder.encodeToString(HMACSigner.newSHA256Signer(SECRET).sign(bytes(signingInput)));
  }

  @Test
  public void decoder_applies_its_jsonParserConfig_to_the_claims() {
    // Use case: A repeated claim is rejected by default and resolves to its last value when the decoder allows it.
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "sub": "a",
          "sub": "b"
        }""");
    VerifierResolver resolver = VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET));

    // The default decoder rejects the token.
    assertNotNull(expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decode(token, resolver)).getCause());

    // A decoder configured to keep the last value accepts it.
    JWTDecoder lenient = JWTDecoder.builder()
                                   .jsonParserConfig(c -> c.duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST))
                                   .build();
    assertEquals(lenient.decode(token, resolver).subject(), "b");
  }

  @Test
  public void decoder_applies_its_jsonParserConfig_to_the_header() {
    // Use case: A repeated header parameter is rejected by default and resolves to its last value when the decoder
    // allows it.
    String token = sign("""
        {
          "alg": "HS256",
          "kid": "first",
          "kid": "second"
        }""", """
        {"sub":"a"}""");
    VerifierResolver resolver = VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET));

    // The default decoder rejects the token.
    assertNotNull(expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decode(token, resolver)).getCause());

    // A decoder configured to keep the last value accepts it.
    JWTDecoder lenient = JWTDecoder.builder()
                                   .jsonParserConfig(c -> c.duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST))
                                   .build();
    assertEquals(lenient.decode(token, resolver).header().kid(), "second");
  }

  @Test
  public void decoder_applies_its_jsonParserConfig_to_the_unsecured_helpers() {
    // Use case: The unsecured decode helpers reject a repeated claim by default and return its last value when the
    // decoder allows it.
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "sub": "a",
          "sub": "b"
        }""");

    // The default decoder rejects the token.
    assertNotNull(expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decodeClaimsUnsecured(token)).getCause());

    // A decoder configured to keep the last value accepts it.
    JWTDecoder lenient = JWTDecoder.builder()
                                   .jsonParserConfig(c -> c.duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST))
                                   .build();
    assertEquals(lenient.decodeClaimsUnsecured(token).get("sub"), "b");
  }

  @Test
  public void decoder_customizer_keeps_the_hardened_defaults() {
    // Use case: A decoder that changes one parse cap still rejects a repeated claim, because the caps it did not
    // touch stay at the library defaults.
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "sub": "a",
          "sub": "b"
        }""");
    VerifierResolver resolver = VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET));
    JWTDecoder decoder = JWTDecoder.builder().jsonParserConfig(c -> c.maxNumberLength(2000)).build();
    assertNotNull(expectThrows(JSONProcessingException.class, () -> decoder.decode(token, resolver)).getCause());
  }

  @Test
  public void decoder_rejects_a_null_or_invalid_jsonParserConfig_customizer() {
    // Use case: A null customizer, and one that sets an invalid cap, are rejected when the builder method is called.
    NullPointerException e = expectThrows(NullPointerException.class, () -> JWTDecoder.builder().jsonParserConfig(null));
    assertEquals(e.getMessage(), "customizer");
    expectThrows(IllegalArgumentException.class, () -> JWTDecoder.builder().jsonParserConfig(c -> c.maxNestingDepth(0)));
  }

  @Test
  public void fromJSON_a_later_null_clears_a_claim_when_the_last_value_is_kept() {
    // Use case: When the last occurrence of a repeated claim wins and that occurrence is null, the claim is absent,
    // for registered and custom claims alike.
    JSONParserConfig keepLast = JSONParserConfig.builder().duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST).build();
    JWT jwt = JWT.fromJSON(bytes("""
        {
          "aud": "a",
          "c": 1,
          "exp": 10,
          "iat": 10,
          "iss": "i",
          "jti": "j",
          "nbf": 10,
          "sub": "s",
          "aud": null,
          "c": null,
          "exp": null,
          "iat": null,
          "iss": null,
          "jti": null,
          "nbf": null,
          "sub": null
        }"""), null, keepLast);
    assertEquals(jwt.toJSON(), "{}");

    // A value after the null wins again.
    JWT restored = JWT.fromJSON(bytes("""
        {
          "c": 1,
          "sub": "s",
          "c": null,
          "sub": null,
          "c": 2,
          "sub": "t"
        }"""), null, keepLast);
    assertEquals(restored.subject(), "t");
    assertEquals(restored.customClaims(), Map.of("c", 2L));
  }

  @Test(dataProvider = "nullDuplicates")
  public void fromJSON_a_null_claim_still_counts_as_a_duplicate(String json) {
    // Use case: A claim repeated with a null as either occurrence is rejected by default, for registered and custom
    // claims alike.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> parse(json));
    assertNotNull(e.getCause());
  }

  @Test(dataProvider = "registeredClaims")
  public void fromJSON_a_null_registered_claim_is_absent(String name) {
    // Use case: A registered claim whose value is null is absent from the parsed claims and is not written back.
    JWT jwt = parse("""
        {
          "{{name}}": null,
          "kept": 1
        }""".replace("{{name}}", name));
    assertNull(jwt.getObject(name));
    assertEquals(jwt.audience(), List.of());
    assertEquals(jwt.customClaims(), Map.of("kept", 1L));
    assertEquals(jwt.toJSON(), """
        {"kept":1}""");
  }

  @Test
  public void fromJSON_a_null_custom_claim_is_absent() {
    // Use case: A custom claim whose value is null is dropped, and the claims beside it are kept.
    JWT jwt = parse("""
        {
          "custom": null,
          "kept": 1
        }""");
    assertEquals(jwt.customClaims(), Map.of("kept", 1L));
  }

  @Test
  public void fromJSON_an_escaped_registered_name_is_still_the_registered_claim() {
    // Use case: A registered claim name written with an escape binds the registered claim and collides with the
    // plain spelling, so a token cannot carry the claim twice.
    assertEquals(parse("""
        {"\\u0069ss":"a"}""").issuer(), "a");
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> parse("""
        {
          "iss": "a",
          "\\u0069ss": "b"
        }"""));
    assertNotNull(e.getCause());
  }

  @Test
  public void fromJSON_audience_keeps_its_wire_form() {
    // Use case: An audience read as a bare string is written back as a string, and one read as an array is written
    // back as an array, whatever its size.
    JWT single = parse("""
        {"aud":"a"}""");
    assertEquals(single.audience(), List.of("a"));
    assertEquals(single.audienceSerialization(), AudienceSerialization.STRING_WHEN_SINGLE);
    assertEquals(single.toJSON(), """
        {"aud":"a"}""");

    // An array of one stays an array.
    JWT array = parse("""
        {"aud":["a"]}""");
    assertEquals(array.audience(), List.of("a"));
    assertEquals(array.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
    assertEquals(array.toJSON(), """
        {"aud":["a"]}""");

    // An array of several round-trips.
    assertEquals(parse("""
        {"aud":["a","b"]}""").toJSON(), """
        {"aud":["a","b"]}""");
  }

  @Test
  public void fromJSON_enforces_the_default_nesting_depth() {
    // Use case: Claims nested to this library's default depth parse, and one level deeper is rejected.
    assertNotNull(parse("""
        {"a":{{nested}}}""".replace("{{nested}}", "[".repeat(15) + "]".repeat(15))));

    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> parse("""
        {"a":{{nested}}}""".replace("{{nested}}", "[".repeat(16) + "]".repeat(16))));
    assertNotNull(e.getCause());
  }

  @Test(dataProvider = "notJSONObjects")
  public void fromJSON_rejects_bytes_that_are_not_a_JSON_object(String json) {
    // Use case: Input that is not one well-formed JSON object fails with the public JSON exception and its cause.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> parse(json));
    assertNotNull(e.getCause());
  }

  @Test
  public void fromJSON_keeps_the_first_value_when_the_first_value_is_kept() {
    // Use case: When the first occurrence of a repeated claim wins, later values are ignored, and a first occurrence
    // of null leaves the claim absent.
    JSONParserConfig keepFirst = JSONParserConfig.builder().duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_FIRST).build();
    JWT jwt = JWT.fromJSON(bytes("""
        {
          "c": 1,
          "n": null,
          "sub": "a",
          "c": 2,
          "n": 3,
          "sub": "b"
        }"""), null, keepFirst);
    assertEquals(jwt.subject(), "a");
    assertEquals(jwt.customClaims(), Map.of("c", 1L));
  }

  @Test(dataProvider = "numericDates")
  public void fromJSON_numericDate_accepts_integers_fractions_and_the_Instant_bounds(String number, long seconds) {
    // Use case: Each time claim accepts an integer, a fraction truncated to whole seconds, an exponent form, and the
    // smallest and largest second an Instant can hold.
    JWT jwt = parse("""
        {
          "exp": {{number}},
          "iat": {{number}},
          "nbf": {{number}}
        }""".replace("{{number}}", number));
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(seconds));
    assertEquals(jwt.issuedAt(), Instant.ofEpochSecond(seconds));
    assertEquals(jwt.notBefore(), Instant.ofEpochSecond(seconds));
  }

  @Test(dataProvider = "numericDatesOutOfRange")
  public void fromJSON_numericDate_rejects_values_outside_Instant(String name, String number) {
    // Use case: A time claim one second past either Instant bound, or far beyond it in any number form, is rejected
    // by name.
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> parse("""
        {"{{name}}":{{number}}}""".replace("{{name}}", name).replace("{{number}}", number)));
    assertEquals(e.getMessage(), "Claim [" + name + "] numeric value is outside the supported Instant range");
  }

  @Test
  public void fromJSON_reads_registered_and_custom_claims() {
    // Use case: Registered claims land on their typed accessors and every other member becomes a custom claim in its
    // natural Java type and document order, behind unmodifiable views.
    JWT jwt = parse("""
        {
          "iss": "i",
          "sub": "s",
          "aud": ["a", "b"],
          "exp": 30,
          "nbf": 10,
          "iat": 20,
          "jti": "j",
          "s": "x",
          "n": 42,
          "big": 123456789012345678901234567890,
          "d": 1.5,
          "b": true,
          "o": {
            "k": [1, "two"]
          },
          "l": []
        }""");

    // Registered claims.
    assertEquals(jwt.issuer(), "i");
    assertEquals(jwt.subject(), "s");
    assertEquals(jwt.audience(), List.of("a", "b"));
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(30));
    assertEquals(jwt.notBefore(), Instant.ofEpochSecond(10));
    assertEquals(jwt.issuedAt(), Instant.ofEpochSecond(20));
    assertEquals(jwt.id(), "j");

    // Custom claims, in document order.
    Map<String, Object> expected = new LinkedHashMap<>();
    expected.put("s", "x");
    expected.put("n", 42L);
    expected.put("big", new BigInteger("123456789012345678901234567890"));
    expected.put("d", new BigDecimal("1.5"));
    expected.put("b", true);
    expected.put("o", Map.of("k", List.of(1L, "two")));
    expected.put("l", List.of());
    assertEquals(jwt.customClaims(), expected);
    assertEquals(new ArrayList<>(jwt.customClaims().keySet()), new ArrayList<>(expected.keySet()));

    // The views cannot be modified.
    assertThrows(UnsupportedOperationException.class, () -> jwt.customClaims().put("x", "y"));
    assertThrows(UnsupportedOperationException.class, () -> jwt.audience().add("x"));
  }

  @Test(dataProvider = "wrongTypedClaims")
  public void fromJSON_rejects_a_wrong_typed_registered_claim(String name, Object value, String message) {
    // Use case: A registered claim of the wrong JSON type is rejected as an invalid token that names the claim.
    byte[] json = bytes(JSONBridge.write(Map.of(name, value)));

    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> JWT.fromJSON(json, null));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void toJSON_of_a_header_key_or_configuration_rejects_a_value_that_is_not_JSON() {
    // Use case: A custom value that cannot be written as JSON fails with the public exception and its cause, from
    // every type's toJSON and from the encoder.
    // A header.
    Header header = Header.builder().alg(Algorithm.HS256).parameter("x", new Object()).build();
    assertNotNull(expectThrows(JSONProcessingException.class, header::toJSON).getCause());

    // A key.
    var jwk = org.lattejava.jwt.jwks.JSONWebKey.builder().kty(KeyType.OCT).parameter("custom", Double.NaN).build();
    assertNotNull(expectThrows(JSONProcessingException.class, jwk::toJSON).getCause());

    // A discovery document.
    OpenIDConnectConfiguration configuration = OpenIDConnectConfiguration.builder().metadata("x", new Object()).build();
    assertNotNull(expectThrows(JSONProcessingException.class, configuration::toJSON).getCause());

    // The encoder writes the header through the same path.
    Signer signer = HMACSigner.newSHA256Signer(SECRET);
    JWT jwt = JWT.builder().subject("s").build();
    assertNotNull(expectThrows(JSONProcessingException.class,
        () -> new JWTEncoder().encode(jwt, signer, h -> h.parameter("x", new Object()))).getCause());
  }

  @Test
  public void toJSON_rejects_a_claim_that_is_not_JSON() {
    // Use case: A claim value with no JSON form fails the write with the public exception and its cause, and the
    // next write on the same thread still succeeds.
    JWT bad = JWT.builder().claim("o", new Object()).build();
    assertNotNull(expectThrows(JSONProcessingException.class, bad::toJSON).getCause());

    // A number JSON cannot express fails the same way.
    JWT notANumber = JWT.builder().claim("n", Double.NaN).build();
    assertNotNull(expectThrows(JSONProcessingException.class, notANumber::toJSON).getCause());

    // A later write is unaffected.
    assertEquals(JWT.builder().subject("s").build().toJSON(), """
        {"sub":"s"}""");
  }

  @Test
  public void toJSON_writes_claims_in_a_fixed_order_and_round_trips() {
    // Use case: Registered claims are written in a fixed order ahead of custom claims in insertion order, strings
    // are escaped, and the JSON parses back to claims that write the same text.
    Map<String, Object> nested = new LinkedHashMap<>();
    nested.put("k", List.of(1, "two"));
    JWT jwt = JWT.builder()
                 .claim("z", "last \"quoted\" \u00e9\n")
                 .id("j")
                 .issuedAt(Instant.ofEpochSecond(20))
                 .notBefore(Instant.ofEpochSecond(10))
                 .expiresAt(Instant.ofEpochSecond(30))
                 .audience("a")
                 .subject("s")
                 .issuer("i")
                 .claim("o", nested)
                 .build();

    // Write the claims.
    String json = jwt.toJSON();
    assertEquals(json, """
        {"iss":"i","sub":"s","aud":["a"],"exp":30,"nbf":10,"iat":20,"jti":"j","z":"last \\"quoted\\" \u00e9\\n","o":{"k":[1,"two"]}}""");
    assertEquals(jwt.toString(), json);

    // Parse them back.
    JWT back = JWT.fromJSON(bytes(json), null);
    assertEquals(back.toJSON(), json);
    assertEquals(back.customClaims().get("z"), "last \"quoted\" \u00e9\n");
  }

  @Test
  public void toJSON_of_empty_claims_is_an_empty_object() {
    // Use case: A token with no claims writes an empty JSON object.
    assertEquals(JWT.builder().build().toJSON(), "{}");
  }

  @Test
  public void encode_then_decode_round_trips_large_numbers_and_non_ASCII_strings() {
    // Use case: Numbers too large for a long, high-precision decimals and non-ASCII text survive an encode and a
    // verified decode unchanged.
    BigInteger big = new BigInteger("123456789012345678901234567890");
    BigDecimal precise = new BigDecimal("1234567890.123456789012345678901234567890");
    JWT jwt = JWT.builder()
                 .subject("\u00fc\u00f1\u00ee\u00e7\u00f8d\u00e9 \u65e5\u672c\u8a9e \ud83d\ude00")
                 .claim("big", big)
                 .claim("precise", precise)
                 .build();

    // Sign the token.
    String token = new JWTEncoder().encode(jwt, HMACSigner.newSHA256Signer(SECRET));

    // Verify and decode it.
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET)));
    assertEquals(decoded.subject(), jwt.subject());
    assertEquals(decoded.customClaims().get("big"), big);
    assertEquals(decoded.customClaims().get("precise"), precise);
    assertEquals(decoded.toJSON(), jwt.toJSON());
  }

  /** Documents that are not exactly one well-formed JSON object. */
  @DataProvider
  public Object[][] notJSONObjects() {
    return new Object[][]{
        {""},
        {"[1]"},
        {"""
            {"a":1} x"""},
        {"""
            {"a":tru}"""}
    };
  }

  /** Documents that repeat a claim with a null as one of the occurrences. */
  @DataProvider
  public Object[][] nullDuplicates() {
    return new Object[][]{
        {"""
            {
              "custom": null,
              "custom": 1
            }"""},
        {"""
            {
              "custom": 1,
              "custom": null
            }"""},
        {"""
            {
              "iss": null,
              "iss": "a"
            }"""},
        {"""
            {
              "iss": "a",
              "iss": null
            }"""}
    };
  }

  /** A NumericDate as written in the document, and the epoch second it is read as. */
  @DataProvider
  public Object[][] numericDates() {
    return new Object[][]{
        {"1761411600", 1761411600L},
        {"1761411600.75", 1761411600L},
        {"1.7614116E9", 1761411600L},
        {"0", 0L},
        {"-1", -1L},
        {String.valueOf(MAX_INSTANT_SECOND), MAX_INSTANT_SECOND},
        {String.valueOf(MIN_INSTANT_SECOND), MIN_INSTANT_SECOND}
    };
  }

  /** Time claim name, and a number outside the range an Instant can hold. */
  @DataProvider
  public Object[][] numericDatesOutOfRange() {
    List<Object[]> rows = new ArrayList<>();
    for (String name : List.of("exp", "iat", "nbf")) {
      rows.add(new Object[]{name, BigInteger.valueOf(MAX_INSTANT_SECOND).add(BigInteger.ONE).toString()});
      rows.add(new Object[]{name, BigInteger.valueOf(MIN_INSTANT_SECOND).subtract(BigInteger.ONE).toString()});
      rows.add(new Object[]{name, "99999999999999999999999"});
      rows.add(new Object[]{name, "-99999999999999999999999"});
      rows.add(new Object[]{name, "1e30"});
      rows.add(new Object[]{name, "99999999999999999.5"});
    }
    return rows.toArray(new Object[0][]);
  }

  @DataProvider
  public Object[][] registeredClaims() {
    return new Object[][]{{"aud"}, {"exp"}, {"iat"}, {"iss"}, {"jti"}, {"nbf"}, {"sub"}};
  }

  /** Registered claim name, a value of the wrong JSON type, and the message it is rejected with. */
  @DataProvider
  public Object[][] wrongTypedClaims() {
    List<Object[]> rows = new ArrayList<>();
    for (String name : List.of("iss", "jti", "sub")) {
      String message = "Claim [" + name + "] must be a String";
      rows.add(new Object[]{name, 1L, message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, List.of("a"), message});
      rows.add(new Object[]{name, Map.of("a", "b"), message});
    }
    for (String name : List.of("exp", "iat", "nbf")) {
      String message = "Claim [" + name + "] must be a numeric value (NumericDate)";
      rows.add(new Object[]{name, "1", message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, List.of(1L), message});
      rows.add(new Object[]{name, Map.of("a", 1L), message});
    }

    String aud = "Claim [aud] must be a string or an array of strings";
    rows.add(new Object[]{"aud", 1L, aud});
    rows.add(new Object[]{"aud", true, aud});
    rows.add(new Object[]{"aud", Map.of("a", "b"), aud});
    rows.add(new Object[]{"aud", List.of("a", 1L), aud});
    rows.add(new Object[]{"aud", List.of("a", true), aud});
    rows.add(new Object[]{"aud", List.of("a", List.of("b")), aud});
    rows.add(new Object[]{"aud", List.of("a", Map.of("b", "c")), aud});
    rows.add(new Object[]{"aud", Collections.singletonList(null), aud});
    return rows.toArray(new Object[0][]);
  }
}
