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
    String header = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes("""
        {"alg":"HS256"}"""));
    String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes("""
        {
          "sub": "a",
          "sub": "b"
        }"""));
    String signingInput = header + "." + payload;
    byte[] signature = HMACSigner.newSHA256Signer(SECRET).sign(bytes(signingInput));
    String token = signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
    VerifierResolver resolver = VerifierResolver.of(HMACVerifier.newVerifier(Algorithm.HS256, SECRET));

    expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decode(token, resolver));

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
    expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decode(token, resolver));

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

    expectThrows(JSONProcessingException.class, () -> new JWTDecoder().decodeClaimsUnsecured(token));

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
    expectThrows(JSONProcessingException.class, () -> decoder.decode(token, resolver));
  }

  @Test
  public void decoder_rejects_a_null_or_invalid_jsonParserConfig_customizer() {
    // Use case: A null customizer, and one that sets a cap to zero, are rejected when the builder method is called.
    expectThrows(NullPointerException.class, () -> JWTDecoder.builder().jsonParserConfig(null));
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

  @Test
  public void fromJSON_a_null_claim_is_absent_but_still_counts_as_a_duplicate() {
    JWT jwt = parse("""
        {
          "iss": null,
          "exp": null,
          "aud": null,
          "custom": null,
          "kept": 1
        }""");
    assertNull(jwt.issuer());
    assertNull(jwt.expiresAt());
    assertEquals(jwt.audience(), List.of());
    assertEquals(jwt.customClaims(), Map.of("kept", 1L));

    // Use case: a dropped null must not let a second occurrence of the same name through unnoticed.
    expectThrows(JSONProcessingException.class, () -> parse("""
        {
          "custom": null,
          "custom": 1
        }"""));
    expectThrows(JSONProcessingException.class, () -> parse("""
        {
          "custom": 1,
          "custom": null
        }"""));
    expectThrows(JSONProcessingException.class, () -> parse("""
        {
          "iss": null,
          "iss": "a"
        }"""));
  }

  @Test
  public void fromJSON_an_escaped_registered_name_is_still_the_registered_claim() {
    // Use case: \u0069ss spells iss. It must bind the typed claim and collide with a plain iss, or a token could carry
    // two issuers that different parsers resolve differently.
    assertEquals(parse("""
        {"\\u0069ss":"a"}""").issuer(), "a");
    expectThrows(JSONProcessingException.class, () -> parse("""
        {
          "iss": "a",
          "\\u0069ss": "b"
        }"""));
  }

  @Test
  public void fromJSON_audience_keeps_its_wire_form() {
    JWT single = parse("""
        {"aud":"a"}""");
    assertEquals(single.audience(), List.of("a"));
    assertEquals(single.audienceSerialization(), AudienceSerialization.STRING_WHEN_SINGLE);
    assertEquals(single.toJSON(), """
        {"aud":"a"}""");

    JWT array = parse("""
        {"aud":["a"]}""");
    assertEquals(array.audience(), List.of("a"));
    assertEquals(array.audienceSerialization(), AudienceSerialization.ALWAYS_ARRAY);
    assertEquals(array.toJSON(), """
        {"aud":["a"]}""");

    assertEquals(parse("""
        {"aud":["a","b"]}""").toJSON(), """
        {"aud":["a","b"]}""");
  }

  @Test
  public void fromJSON_enforces_the_default_parse_caps() {
    // Use case: depth 16 is this library's default, well under the JSON library's 64.
    String deep = """
        {"a":{{nested}}}""".replace("{{nested}}", "[".repeat(16) + "]".repeat(16));
    expectThrows(JSONProcessingException.class, () -> parse(deep));
    assertNotNull(parse("""
        {"a":{{nested}}}""".replace("{{nested}}", "[".repeat(15) + "]".repeat(15))));

    expectThrows(JSONProcessingException.class, () -> parse("[1]"));
    expectThrows(JSONProcessingException.class, () -> parse("""
        {"a":1} x"""));
    expectThrows(JSONProcessingException.class, () -> parse("""
        {"a":tru}"""));
    expectThrows(JSONProcessingException.class, () -> parse(""));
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

  @Test
  public void fromJSON_numericDate_accepts_fractions_and_rejects_values_outside_Instant() {
    assertEquals(parse("""
        {"exp":1761411600}""").expiresAt(), Instant.ofEpochSecond(1761411600L));
    assertEquals(parse("""
        {"exp":1761411600.75}""").expiresAt(), Instant.ofEpochSecond(1761411600L));
    assertEquals(parse("""
        {"nbf":1.7614116E9}""").notBefore(), Instant.ofEpochSecond(1761411600L));

    for (String name : List.of("exp", "nbf", "iat")) {
      InvalidJWTException tooBig = expectThrows(InvalidJWTException.class, () -> parse("""
          {"{{name}}":99999999999999999}""".replace("{{name}}", name)));
      assertEquals(tooBig.getMessage(), "Claim [" + name + "] numeric value is outside the supported Instant range");
      expectThrows(InvalidJWTException.class, () -> parse("""
          {"{{name}}":99999999999999999999999}""".replace("{{name}}", name)));
      expectThrows(InvalidJWTException.class, () -> parse("""
          {"{{name}}":1e30}""".replace("{{name}}", name)));
    }
  }

  @Test
  public void fromJSON_reads_registered_and_custom_claims() {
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

    assertEquals(jwt.issuer(), "i");
    assertEquals(jwt.subject(), "s");
    assertEquals(jwt.audience(), List.of("a", "b"));
    assertEquals(jwt.expiresAt(), Instant.ofEpochSecond(30));
    assertEquals(jwt.notBefore(), Instant.ofEpochSecond(10));
    assertEquals(jwt.issuedAt(), Instant.ofEpochSecond(20));
    assertEquals(jwt.id(), "j");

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
    assertThrows(UnsupportedOperationException.class, () -> jwt.customClaims().put("x", "y"));
    assertThrows(UnsupportedOperationException.class, () -> jwt.audience().add("x"));
  }

  @DataProvider
  public Object[][] wrongTypedClaims() {
    return new Object[][]{
        {"""
            {"iss":1}""", "Claim [iss] must be a String"},
        {"""
            {"sub":true}""", "Claim [sub] must be a String"},
        {"""
            {
              "jti": {}
            }""", "Claim [jti] must be a String"},
        {"""
            {
              "jti": ["a"]
            }""", "Claim [jti] must be a String"},
        {"""
            {"exp":"1"}""", "Claim [exp] must be a numeric value (NumericDate)"},
        {"""
            {"nbf":false}""", "Claim [nbf] must be a numeric value (NumericDate)"},
        {"""
            {
              "iat": [1]
            }""", "Claim [iat] must be a numeric value (NumericDate)"},
        {"""
            {
              "iat": {"a": 1}
            }""", "Claim [iat] must be a numeric value (NumericDate)"},
        {"""
            {"aud":1}""", "Claim [aud] must be a string or an array of strings"},
        {"""
            {"aud":true}""", "Claim [aud] must be a string or an array of strings"},
        {"""
            {
              "aud": {}
            }""", "Claim [aud] must be a string or an array of strings"},
        {"""
            {
              "aud": ["a", 1]
            }""", "Claim [aud] must be a string or an array of strings"},
        {"""
            {
              "aud": [null]
            }""", "Claim [aud] must be a string or an array of strings"}
    };
  }

  @Test(dataProvider = "wrongTypedClaims")
  public void fromJSON_rejects_a_wrong_typed_registered_claim(String json, String message) {
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> parse(json));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void header_fromJSON_applies_the_RFC_7515_structural_rules() {
    assertEquals(Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "kid": "k",
          "cty": "JWT"
        }""")).get("cty"), "JWT");
    assertNull(Header.fromJSON(bytes("""
        {"alg":"HS256"}""")).typ());

    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {"typ":"JWT"}""")));
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {"alg":null}""")));
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "cty": 1
        }""")));
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "x5c": [1]
        }""")));
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "crit": ["a", "a"]
        }""")));
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "crit": ["alg"]
        }""")));

    // Use case: a wrong-typed parameter is a bad header and names the parameter; only bytes that are not JSON are a
    // JSON failure.
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {"alg":1}""")));
    assertEquals(e.getMessage(), "Header [alg] must be a String");
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "kid": 1
        }""")));
    expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "typ": []
        }""")));
    expectThrows(JSONProcessingException.class, () -> Header.fromJSON(bytes("""
        {"alg":"HS256\"""")));
    expectThrows(JSONProcessingException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "alg": "none"
        }""")));
  }

  @Test
  public void toJSON_of_a_header_key_or_configuration_rejects_a_value_that_is_not_JSON() {
    // Use case: A custom value that cannot be written as JSON fails with the public exception and its cause, from
    // every type's toJSON and from the encoder.
    Header header = Header.builder().alg(Algorithm.HS256).parameter("x", new Object()).build();
    assertNotNull(expectThrows(JSONProcessingException.class, header::toJSON).getCause());

    var jwk = org.lattejava.jwt.jwks.JSONWebKey.builder().kty(KeyType.OCT).parameter("custom", Double.NaN).build();
    assertNotNull(expectThrows(JSONProcessingException.class, jwk::toJSON).getCause());

    OpenIDConnectConfiguration configuration = OpenIDConnectConfiguration.builder().metadata("x", new Object()).build();
    assertNotNull(expectThrows(JSONProcessingException.class, configuration::toJSON).getCause());

    // The encoder writes the header through the same path.
    Signer signer = HMACSigner.newSHA256Signer(SECRET);
    JWT jwt = JWT.builder().subject("s").build();
    expectThrows(JSONProcessingException.class, () -> new JWTEncoder().encode(jwt, signer, h -> h.parameter("x", new Object())));
  }

  @Test
  public void toJSON_rejects_a_claim_that_is_not_JSON() {
    // Use case: the failure must be the public exception, and one failed write must not poison the next.
    JWT bad = JWT.builder().claim("o", new Object()).build();
    expectThrows(JSONProcessingException.class, bad::toJSON);
    expectThrows(JSONProcessingException.class, () -> JWT.builder().claim("n", Double.NaN).build().toJSON());
    assertEquals(JWT.builder().subject("s").build().toJSON(), """
        {"sub":"s"}""");
  }

  @Test
  public void toJSON_writes_claims_in_a_fixed_order_and_round_trips() {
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

    String json = jwt.toJSON();
    assertEquals(json, """
        {"iss":"i","sub":"s","aud":["a"],"exp":30,"nbf":10,"iat":20,"jti":"j","z":"last \\"quoted\\" \u00e9\\n","o":{"k":[1,"two"]}}""");
    assertEquals(jwt.toString(), json);

    JWT back = JWT.fromJSON(bytes(json), null);
    assertEquals(back.toJSON(), json);
    assertEquals(back.customClaims().get("z"), "last \"quoted\" \u00e9\n");

    assertEquals(JWT.builder().build().toJSON(), "{}");
  }
}
