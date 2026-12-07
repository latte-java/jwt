/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.nio.charset.*;
import java.util.*;

import org.lattejava.jwt.internal.JSONBridge;
import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.lattejava.jwt.json.JSONParserConfig;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link Header}.
 *
 * @author Daniel DeGroff
 */
public class HeaderTest {
  private static final List<String> STRING_PARAMETER_NAMES = List.of("alg", "cty", "jku", "kid", "typ", "x5t", "x5t#S256", "x5u");

  private static byte[] bytes(String json) {
    return json.getBytes(StandardCharsets.UTF_8);
  }

  /** A header map with a valid algorithm and one more parameter, which replaces the algorithm when it is named so. */
  private static Map<String, Object> headerWith(String name, Object value) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put(name, value);
    return map;
  }

  // -------------------- Builder --------------------

  @Test
  public void fromJSON_rejects_a_duplicate_alg() {
    // Use case: A header that names its algorithm twice is rejected under the default parse configuration, so two
    // parsers can never resolve it to different algorithms.
    byte[] json = """
        {
          "alg": "HS256",
          "alg": "none"
        }""".getBytes(StandardCharsets.UTF_8);

    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> Header.fromJSON(json));
    assertNotNull(e.getCause());
  }

  @Test
  public void fromJSON_caps_nesting_depth_below_the_JSON_library_default() {
    // Use case: A header nested deeper than this library's default is rejected, and the same header parses when the
    // caller supplies a configuration that allows the depth.
    byte[] deep = bytes("""
        {"alg":"HS256","x":{{nested}}}""".replace("{{nested}}", "[".repeat(40) + "]".repeat(40)));

    // The default configuration rejects it.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> Header.fromJSON(deep));
    assertNotNull(e.getCause());

    // A configuration that allows the depth accepts it.
    assertNotNull(Header.fromJSON(deep, JSONParserConfig.builder().maxNestingDepth(64).build()));
  }

  @Test
  public void fromJSON_honors_a_caller_supplied_policy() {
    // Use case: A caller-supplied configuration that keeps the last value resolves a repeated algorithm to its last
    // occurrence, and a null configuration is rejected.
    byte[] json = """
        {
          "alg": "HS256",
          "alg": "RS256"
        }""".getBytes(StandardCharsets.UTF_8);
    JSONParserConfig lenient = JSONParserConfig.builder().duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST).build();

    assertSame(Header.fromJSON(json, lenient).alg(), Algorithm.RS256);
    expectThrows(NullPointerException.class, () -> Header.fromJSON(json, null));
  }

  @Test
  public void toJSON_fromJSON_round_trip() {
    // Use case: A header written to JSON and parsed back equals the original and keeps the interned algorithm.
    Header header = Header.builder()
                          .alg(Algorithm.RS256)
                          .kid("kid-1")
                          .typ("JWT")
                          .parameter("cty", "JWT")
                          .build();

    Header parsed = Header.fromJSON(bytes(header.toJSON()));

    assertSame(parsed.alg(), Algorithm.RS256);
    assertEquals(parsed.kid(), "kid-1");
    assertEquals(parsed.typ(), "JWT");
    assertEquals(parsed.get("cty"), "JWT");
    assertEquals(parsed, header);
  }

  @Test
  public void builder_custom_parameter_accessible_via_get_and_parameters() {
    // Use case: A custom parameter set on the builder is readable by name and appears in the merged parameter view.
    Header h = Header.builder().alg(Algorithm.HS256).parameter("custom", "value").build();
    assertEquals(h.get("custom"), "value");
    assertEquals(h.parameters().get("custom"), "value");
  }

  @Test
  public void builder_default_typ_is_JWT() {
    // Use case: A header built without a type declares the JWT type.
    Header h = Header.builder().alg(Algorithm.HS256).build();
    assertEquals(h.typ(), "JWT");
  }

  @Test
  public void builder_parameter_alg_non_algorithm_throws_iae() {
    // Use case: Setting the algorithm through the generic setter with a value that is not an algorithm is rejected.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Header.builder().parameter("alg", "RS256"));
    assertEquals(e.getMessage(), "Header [alg] must be an Algorithm instance");
  }

  @Test
  public void builder_parameter_alg_routes_to_typed_setter() {
    // Use case: An algorithm set through the generic setter is returned by the typed accessor.
    Header h = Header.builder().parameter("alg", Algorithm.RS256).build();
    assertEquals(h.alg(), Algorithm.RS256);
  }

  @Test
  public void builder_parameter_kid_routes_to_typed_setter() {
    // Use case: A key ID set through the generic setter is returned by the typed accessor.
    Header h = Header.builder().alg(Algorithm.HS256).parameter("kid", "k").build();
    assertEquals(h.kid(), "k");
  }

  @Test
  public void builder_parameter_typ_non_string_throws_iae() {
    // Use case: Setting the type or the key ID through the generic setter with a value that is not a string is
    // rejected.
    IllegalArgumentException typ = expectThrows(IllegalArgumentException.class, () -> Header.builder().parameter("typ", 42));
    assertEquals(typ.getMessage(), "Header [typ] must be a String");

    IllegalArgumentException kid = expectThrows(IllegalArgumentException.class, () -> Header.builder().parameter("kid", 42));
    assertEquals(kid.getMessage(), "Header [kid] must be a String");
  }

  @Test
  public void builder_parameter_typ_routes_to_typed_setter() {
    // Use case: A type set through the generic setter is returned by the typed accessor.
    Header h = Header.builder().alg(Algorithm.HS256).parameter("typ", "at+JWT").build();
    assertEquals(h.typ(), "at+JWT");
  }

  @Test
  public void builder_reusable() {
    // Use case: A builder changed after a build produces a second header without altering the first.
    Header.Builder b = Header.builder().alg(Algorithm.HS256);
    Header h1 = b.kid("k1").build();
    Header h2 = b.kid("k2").build();
    assertEquals(h1.kid(), "k1");
    assertEquals(h2.kid(), "k2");
    assertNotEquals(h1, h2);
  }

  @Test
  public void builder_typed_setters() {
    // Use case: Values set through the typed setters are returned by the typed accessors.
    Header h = Header.builder().alg(Algorithm.HS256).typ("JWT").kid("k1").build();
    assertEquals(h.alg(), Algorithm.HS256);
    assertEquals(h.typ(), "JWT");
    assertEquals(h.kid(), "k1");
  }

  /** A malformed critical parameter list, and the message it is rejected with. */
  @DataProvider(name = "critMalformed")
  public Object[][] critMalformed() {
    String notAnArray = "Header [crit] must be a JSON array of strings";
    String notStrings = "Header [crit] elements must be strings";
    String empty = "Header [crit] elements must be non-empty strings";
    List<Object[]> rows = new ArrayList<>(List.of(
        // Not an array
        new Object[]{"not-an-array", notAnArray},
        new Object[]{42, notAnArray},
        new Object[]{new LinkedHashMap<>(), notAnArray},
        // Non-string element
        new Object[]{Arrays.asList("ok", 42), notStrings},
        new Object[]{Collections.singletonList((Object) null), notStrings},
        // Empty-string element
        new Object[]{Arrays.asList("ok", ""), empty},
        new Object[]{Collections.singletonList(""), empty},
        // Duplicate entry
        new Object[]{Arrays.asList("ext.foo", "ext.foo"), "Header [crit] contains duplicate entry [ext.foo]"}
    ));

    // Registered RFC 7515 header parameter names
    for (String name : List.of("alg", "typ", "kid", "x5c", "crit", "jku", "jwk", "x5u", "x5t", "x5t#S256", "cty")) {
      rows.add(new Object[]{Collections.singletonList(name),
          "Header [crit] must not list the registered RFC 7515 parameter [" + name + "]"});
    }
    return rows.toArray(new Object[0][]);
  }

  /** Policy, then the key ID and the custom parameter value a header repeating both resolves to. */
  @DataProvider(name = "duplicateResolutions")
  public Object[][] duplicateResolutions() {
    return new Object[][]{
        {DuplicateKeyPolicy.KEEP_FIRST, "first", "first"},
        {DuplicateKeyPolicy.KEEP_LAST, "second", "second"}
    };
  }

  /** Every registered parameter other than the algorithm, which is required. */
  @DataProvider(name = "nullableParameters")
  public Object[][] nullableParameters() {
    return new Object[][]{
        {"crit"}, {"cty"}, {"jku"}, {"jwk"}, {"kid"}, {"typ"}, {"x5c"}, {"x5t"}, {"x5t#S256"}, {"x5u"}
    };
  }

  /** Parameter name, a value of the wrong type or shape, and the message it is rejected with. */
  @DataProvider(name = "wrongTypedParameters")
  public Object[][] wrongTypedParameters() {
    List<Object[]> rows = new ArrayList<>();
    for (String name : STRING_PARAMETER_NAMES) {
      String message = "Header [" + name + "] must be a String";
      rows.add(new Object[]{name, 42L, message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, List.of("a"), message});
      rows.add(new Object[]{name, Map.of("a", "b"), message});
    }

    String jwk = "Header [jwk] must be a JSON object";
    rows.add(new Object[]{"jwk", "a", jwk});
    rows.add(new Object[]{"jwk", 42L, jwk});
    rows.add(new Object[]{"jwk", true, jwk});
    rows.add(new Object[]{"jwk", List.of("a"), jwk});

    String x5c = "Header [x5c] must be an array of strings";
    rows.add(new Object[]{"x5c", "a", x5c});
    rows.add(new Object[]{"x5c", 42L, x5c});
    rows.add(new Object[]{"x5c", true, x5c});
    rows.add(new Object[]{"x5c", Map.of("a", "b"), x5c});
    rows.add(new Object[]{"x5c", List.of("a", 42L), x5c});
    rows.add(new Object[]{"x5c", Collections.singletonList(null), x5c});

    String crit = "Header [crit] must be a JSON array of strings";
    rows.add(new Object[]{"crit", "a", crit});
    rows.add(new Object[]{"crit", 42L, crit});
    rows.add(new Object[]{"crit", true, crit});
    rows.add(new Object[]{"crit", Map.of("a", "b"), crit});
    rows.add(new Object[]{"crit", List.of("a", 42L), "Header [crit] elements must be strings"});
    rows.add(new Object[]{"crit", Collections.singletonList(null), "Header [crit] elements must be strings"});
    rows.add(new Object[]{"crit", List.of("a", ""), "Header [crit] elements must be non-empty strings"});
    rows.add(new Object[]{"crit", List.of("a", "a"), "Header [crit] contains duplicate entry [a]"});
    rows.add(new Object[]{"crit", List.of("alg"), "Header [crit] must not list the registered RFC 7515 parameter [alg]"});
    return rows.toArray(new Object[0][]);
  }

  // -------------------- fromMap --------------------

  @Test
  public void equals_differs_when_custom_parameter_differs() {
    // Use case: Headers that differ only in a custom parameter value are not equal.
    Header a = Header.builder().alg(Algorithm.HS256).parameter("x", "1").build();
    Header b = Header.builder().alg(Algorithm.HS256).parameter("x", "2").build();
    assertNotEquals(a, b);
  }

  @Test
  public void equals_includes_all_parameters() {
    // Use case: Headers with the same typed and custom parameters are equal and share a hash code.
    Header a = Header.builder().alg(Algorithm.HS256).kid("k").parameter("x", "y").build();
    Header b = Header.builder().alg(Algorithm.HS256).kid("k").parameter("x", "y").build();
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
  }

  @Test
  public void fromMap_basic_alg_typ_kid() {
    // Use case: The algorithm, type and key ID in a map are returned by the typed accessors.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("typ", "JWT");
    map.put("kid", "k1");
    Header h = Header.fromMap(map);
    assertEquals(h.alg(), Algorithm.HS256);
    assertEquals(h.typ(), "JWT");
    assertEquals(h.kid(), "k1");
  }

  @Test
  public void fromMap_crit_empty_array_accepted() {
    // Use case: An empty critical parameter list is accepted and kept.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("crit", Collections.emptyList());
    Header h = Header.fromMap(map);
    assertEquals(h.get("crit"), Collections.emptyList());
  }

  @Test(dataProvider = "critMalformed")
  public void fromMap_crit_malformed_rejected(Object critValue, String message) {
    // Use case: A critical parameter list with the wrong shape, an empty or repeated entry, or a registered name is
    // rejected as an invalid header that says what is wrong with it.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("crit", critValue);
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void fromMap_crit_with_extension_names_accepted_structurally() {
    // Use case: A critical parameter list of extension names is accepted and kept, since only the decoder checks
    // whether the names are understood.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("crit", Arrays.asList("http://example.com/ext", "exp.foo"));
    Header h = Header.fromMap(map);
    assertEquals(h.get("crit"), Arrays.asList("http://example.com/ext", "exp.foo"));
  }

  // -------------------- crit structural validation --------------------

  @Test
  public void fromJSON_and_fromMap_read_typed_and_custom_parameters() {
    // Use case: A header with typed, registered and custom parameters is read identically from JSON and from a map,
    // and a header that carries no type has none.
    byte[] json = bytes("""
        {
          "alg": "RS256",
          "crit": ["urn:example:ext"],
          "cty": "JWT",
          "jku": "https://example.test/jwks.json",
          "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "public-x"
          },
          "kid": "k1",
          "urn:example:ext": true,
          "x5c": ["cert-1"],
          "x5t": "thumb",
          "x5t#S256": "thumb-256",
          "x5u": "https://example.test/cert"
        }""");

    // Parse through the generated companion.
    Header header = Header.fromJSON(json);
    assertSame(header.alg(), Algorithm.RS256);
    assertEquals(header.kid(), "k1");
    assertNull(header.typ());
    assertEquals(header.get("crit"), List.of("urn:example:ext"));
    assertEquals(header.get("cty"), "JWT");
    assertEquals(header.get("jku"), "https://example.test/jwks.json");
    assertEquals(header.get("jwk"), Map.of("kty", "OKP", "crv", "Ed25519", "x", "public-x"));
    assertEquals(header.get("urn:example:ext"), true);
    assertEquals(header.get("x5c"), List.of("cert-1"));
    assertEquals(header.get("x5t"), "thumb");
    assertEquals(header.get("x5t#S256"), "thumb-256");
    assertEquals(header.get("x5u"), "https://example.test/cert");

    // Parse through the map and compare.
    assertEquals(Header.fromMap(JSONBridge.parse(json)), header);
  }

  @Test
  public void fromJSON_an_escaped_registered_name_is_still_the_registered_parameter() {
    // Use case: A registered parameter name written with an escape binds the typed parameter and collides with the
    // plain spelling, so a header cannot carry the parameter twice.
    assertSame(Header.fromJSON(bytes("""
        {"\\u0061lg":"HS256"}""")).alg(), Algorithm.HS256);

    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "\\u0061lg": "none"
        }""")));
    assertNotNull(e.getCause());
  }

  @Test(dataProvider = "duplicateResolutions")
  public void fromJSON_resolves_repeated_parameters_by_the_configured_policy(DuplicateKeyPolicy policy, String kid, String custom) {
    // Use case: Under a policy that keeps one occurrence, a repeated typed parameter and a repeated custom parameter
    // both resolve to the occurrence the policy names.
    JSONParserConfig config = JSONParserConfig.builder().duplicateKeyPolicy(policy).build();
    Header header = Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "kid": "first",
          "x": "first",
          "kid": "second",
          "x": "second"
        }"""), config);
    assertEquals(header.kid(), kid);
    assertEquals(header.get("x"), custom);
  }

  @Test
  public void fromJSON_a_repeated_custom_parameter_is_rejected_by_default() {
    // Use case: A header that repeats a custom parameter is rejected under the default parse configuration.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "x": "first",
          "x": "second"
        }""")));
    assertNotNull(e.getCause());
  }

  @Test
  public void fromJSON_a_later_null_clears_a_parameter_when_the_last_value_is_kept() {
    // Use case: When the last occurrence of a repeated parameter wins and it is null, the parameter is absent, for
    // typed and custom parameters alike.
    JSONParserConfig keepLast = JSONParserConfig.builder().duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST).build();
    Header header = Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "kid": "k",
          "x": "v",
          "kid": null,
          "x": null
        }"""), keepLast);
    assertEquals(header.parameters(), Map.of("alg", Algorithm.HS256));
  }

  @Test
  public void fromJSON_rejects_a_missing_or_null_alg() {
    // Use case: A header with no algorithm, or a null one, is rejected as invalid.
    InvalidJWTException missing = expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {"typ":"JWT"}""")));
    assertEquals(missing.getMessage(), "Header [alg] is missing");

    InvalidJWTException nullAlg = expectThrows(InvalidJWTException.class, () -> Header.fromJSON(bytes("""
        {"alg":null}""")));
    assertEquals(nullAlg.getMessage(), "Header [alg] is missing");
  }

  @Test
  public void fromJSON_rejects_bytes_that_are_not_JSON() {
    // Use case: Malformed JSON fails as a JSON error with its cause, and is never reported as an invalid header.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> Header.fromJSON(bytes("""
        {"alg":"HS256""")));
    assertNotNull(e.getCause());
  }

  @Test(dataProvider = "wrongTypedParameters")
  public void fromJSON_rejects_a_wrong_typed_registered_parameter(String name, Object value, String message) {
    // Use case: A registered parameter with the wrong JSON type or shape is rejected as an invalid header that names
    // the parameter.
    byte[] json = bytes(JSONBridge.write(headerWith(name, value)));

    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> Header.fromJSON(json));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "nullableParameters")
  public void fromJSON_treats_a_null_registered_parameter_as_absent(String name) {
    // Use case: A registered parameter whose value is null is absent from the parsed header.
    Header header = Header.fromJSON(bytes("""
        {
          "alg": "HS256",
          "{{name}}": null
        }""".replace("{{name}}", name)));
    assertNull(header.get(name));
    assertEquals(header.parameters(), Map.of("alg", Algorithm.HS256));
  }

  @Test
  public void fromMap_missing_alg_throws() {
    // Use case: A map with no algorithm, or a null one, is rejected as an invalid header.
    InvalidJWTException missing = expectThrows(InvalidJWTException.class, () -> Header.fromMap(new LinkedHashMap<>()));
    assertEquals(missing.getMessage(), "Header [alg] is missing");

    InvalidJWTException nullAlg = expectThrows(InvalidJWTException.class, () -> Header.fromMap(headerWith("alg", null)));
    assertEquals(nullAlg.getMessage(), "Header [alg] is missing");
  }

  @Test(dataProvider = "wrongTypedParameters")
  public void fromMap_rejects_a_wrong_typed_registered_parameter(String name, Object value, String message) {
    // Use case: A registered parameter with the wrong type or shape is rejected as an invalid header that names the
    // parameter.
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> Header.fromMap(headerWith(name, value)));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "nullableParameters")
  public void fromMap_treats_a_null_registered_parameter_as_absent(String name) {
    // Use case: A registered parameter mapped to null is absent from the header.
    Header header = Header.fromMap(headerWith(name, null));
    assertNull(header.get(name));
    assertEquals(header.parameters(), Map.of("alg", Algorithm.HS256));
  }

  @Test
  public void fromMap_unknown_parameter_passes_through() {
    // Use case: A parameter with no registered meaning is kept as a custom parameter.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("foo", "bar");
    Header h = Header.fromMap(map);
    assertEquals(h.get("foo"), "bar");
  }

  // -------------------- equals / hashCode / toString --------------------

  @Test
  public void getString_on_missing_returns_null() {
    // Use case: Reading a parameter the header does not carry returns null.
    Header h = Header.builder().alg(Algorithm.HS256).build();
    assertNull(h.getString("missing"));
  }

  @Test
  public void parameters_returns_unmodifiable_view() {
    // Use case: The merged parameter view cannot be modified.
    Header h = Header.builder().alg(Algorithm.HS256).build();
    expectThrows(UnsupportedOperationException.class, () -> h.parameters().put("x", "y"));
  }

  @Test
  public void toSerializableMap_emits_alg_as_string() {
    // Use case: The serializable map carries the algorithm as its name.
    Header h = Header.builder().alg(Algorithm.HS256).build();
    assertEquals(h.toSerializableMap().get("alg"), "HS256");
  }

  @Test
  public void toString_produces_json_via_latte_processor() {
    // Use case: The string form of a header is its JSON.
    Header h = Header.builder().alg(Algorithm.HS256).kid("k").build();
    assertEquals(h.toString(), h.toJSON());
    assertEquals(JSONBridge.parse(bytes(h.toString())), Map.of("alg", "HS256", "kid", "k", "typ", "JWT"));
  }
}
