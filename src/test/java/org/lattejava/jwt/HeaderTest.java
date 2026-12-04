/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.nio.charset.*;
import java.util.*;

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
  // -------------------- Builder --------------------

  @Test
  public void fromJSON_rejects_a_duplicate_alg() {
    // Use case: this is the whole reason fromJSON does not take the JSON library's defaults. Under KEEP_LAST a
    // header naming alg twice parses to the *second* value, so a token could carry a signed-looking alg alongside
    // the one a verifier actually reads. Rejecting is the only resolution two implementations cannot disagree on.
    byte[] json = """
        {
          "alg": "HS256",
          "alg": "none"
        }""".getBytes(StandardCharsets.UTF_8);

    expectThrows(JSONProcessingException.class, () -> Header.fromJSON(json));
  }

  @Test
  public void fromJSON_caps_nesting_depth_below_the_JSON_library_default() {
    // Use case: the JSON library allows depth 64; JOSE headers are shallow, so this library caps at 16.
    StringBuilder sb = new StringBuilder("""
        {"alg":"HS256","x":""");
    sb.append("[".repeat(40)).append("]".repeat(40)).append("}");
    byte[] deep = sb.toString().getBytes(StandardCharsets.UTF_8);

    expectThrows(JSONProcessingException.class, () -> Header.fromJSON(deep));

    // The overload exists so a caller who genuinely needs a deeper document can say so.
    assertNotNull(Header.fromJSON(deep, JSONParserConfig.builder().maxNestingDepth(64).build()));
  }

  @Test
  public void fromJSON_honors_a_caller_supplied_policy() {
    // Use case: the caps are a default, not a mandate -- a caller parsing a document it already trusts can opt into
    // the library-standard resolution.
    byte[] json = """
        {
          "alg": "HS256",
          "alg": "RS256"
        }""".getBytes(StandardCharsets.UTF_8);
    JSONParserConfig lenient = JSONParserConfig.builder().duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST).build();

    assertSame(Header.fromJSON(json, lenient).alg(), Algorithm.RS256);
    assertThrows(NullPointerException.class, () -> Header.fromJSON(json, null));
  }

  @Test
  public void toJSON_fromJSON_round_trip() {
    // Use case: the @JSON-generated pair round-trips a header, including the interned Algorithm identity, which is
    // only preserved because deserialization reads alg through Algorithm.of() rather than a constructor.
    Header header = Header.builder()
                          .alg(Algorithm.RS256)
                          .kid("kid-1")
                          .typ("JWT")
                          .parameter("cty", "JWT")
                          .build();

    Header parsed = Header.fromJSON(header.toJSON().getBytes(java.nio.charset.StandardCharsets.UTF_8));

    assertSame(parsed.alg(), Algorithm.RS256);
    assertEquals(parsed.kid(), "kid-1");
    assertEquals(parsed.typ(), "JWT");
    assertEquals(parsed.get("cty"), "JWT");
    assertEquals(parsed, header);
  }

  @Test
  public void builder_custom_parameter_accessible_via_get_and_parameters() {
    // Use case: Custom parameters accessible via get() and parameters()
    Header h = Header.builder().alg(Algorithm.HS256).parameter("custom", "value").build();
    assertEquals(h.get("custom"), "value");
    assertEquals(h.parameters().get("custom"), "value");
  }

  @Test
  public void builder_default_typ_is_JWT() {
    Header h = Header.builder().alg(Algorithm.HS256).build();
    assertEquals(h.typ(), "JWT");
  }

  @Test
  public void builder_parameter_alg_non_algorithm_throws_iae() {
    expectThrows(IllegalArgumentException.class,
        () -> Header.builder().parameter("alg", "RS256"));
  }

  @Test
  public void builder_parameter_alg_routes_to_typed_setter() {
    Header h = Header.builder().parameter("alg", Algorithm.RS256).build();
    assertEquals(h.alg(), Algorithm.RS256);
  }

  @Test
  public void builder_parameter_kid_routes_to_typed_setter() {
    Header h = Header.builder().alg(Algorithm.HS256).parameter("kid", "k").build();
    assertEquals(h.kid(), "k");
  }

  @Test
  public void builder_parameter_typ_non_string_throws_iae() {
    expectThrows(IllegalArgumentException.class,
        () -> Header.builder().alg(Algorithm.HS256).parameter("typ", 42));
  }

  @Test
  public void builder_parameter_typ_routes_to_typed_setter() {
    Header h = Header.builder().alg(Algorithm.HS256).parameter("typ", "at+JWT").build();
    assertEquals(h.typ(), "at+JWT");
  }

  @Test
  public void builder_reusable() {
    Header.Builder b = Header.builder().alg(Algorithm.HS256);
    Header h1 = b.kid("k1").build();
    Header h2 = b.kid("k2").build();
    assertEquals(h1.kid(), "k1");
    assertEquals(h2.kid(), "k2");
    assertNotEquals(h1, h2);
  }

  @Test
  public void builder_typed_setters() {
    Header h = Header.builder().alg(Algorithm.HS256).typ("JWT").kid("k1").build();
    assertEquals(h.alg(), Algorithm.HS256);
    assertEquals(h.typ(), "JWT");
    assertEquals(h.kid(), "k1");
  }

  @DataProvider(name = "critMalformed")
  public Object[][] critMalformed() {
    return new Object[][]{
        // Not an array
        {"not-an-array"},
        {42},
        {new LinkedHashMap<>()},
        // Non-string element
        {Arrays.asList("ok", 42)},
        {Collections.singletonList((Object) null)},
        // Empty-string element
        {Arrays.asList("ok", "")},
        {Collections.singletonList("")},
        // Duplicate entry
        {Arrays.asList("ext.foo", "ext.foo")},
        // Registered RFC 7515 header parameter names
        {Collections.singletonList("alg")},
        {Collections.singletonList("typ")},
        {Collections.singletonList("kid")},
        {Collections.singletonList("x5c")},
        {Collections.singletonList("crit")},
        {Collections.singletonList("jku")},
        {Collections.singletonList("jwk")},
        {Collections.singletonList("x5u")},
        {Collections.singletonList("x5t")},
        {Collections.singletonList("x5t#S256")},
        {Collections.singletonList("cty")},
    };
  }

  // -------------------- fromMap --------------------

  @Test
  public void equals_differs_when_custom_parameter_differs() {
    Header a = Header.builder().alg(Algorithm.HS256).parameter("x", "1").build();
    Header b = Header.builder().alg(Algorithm.HS256).parameter("x", "2").build();
    assertNotEquals(a, b);
  }

  @Test
  public void equals_includes_all_parameters() {
    Header a = Header.builder().alg(Algorithm.HS256).kid("k").parameter("x", "y").build();
    Header b = Header.builder().alg(Algorithm.HS256).kid("k").parameter("x", "y").build();
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
  }

  @Test
  public void fromMap_alg_non_string_throws() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", 42);
    expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
  }

  @Test
  public void fromMap_basic_alg_typ_kid() {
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
    // Empty crit accepted.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("crit", Collections.emptyList());
    Header h = Header.fromMap(map);
    assertEquals(h.get("crit"), Collections.emptyList());
  }

  @Test(dataProvider = "critMalformed")
  public void fromMap_crit_malformed_rejected(Object critValue) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("crit", critValue);
    expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
  }

  @Test
  public void fromMap_crit_with_extension_names_accepted_structurally() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("crit", Arrays.asList("http://example.com/ext", "exp.foo"));
    Header h = Header.fromMap(map);
    assertEquals(h.get("crit"), Arrays.asList("http://example.com/ext", "exp.foo"));
  }

  // -------------------- crit structural validation --------------------

  @Test
  public void fromMap_missing_alg_throws() {
    Map<String, Object> map = new LinkedHashMap<>();
    expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
  }

  @Test
  public void fromMap_typ_non_string_throws() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("typ", 42);
    expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
  }

  @Test
  public void fromMap_unknown_parameter_passes_through() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("foo", "bar");
    Header h = Header.fromMap(map);
    assertEquals(h.get("foo"), "bar");
  }

  @Test
  public void fromMap_x5c_non_array_throws() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("x5c", "not-an-array");
    expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
  }

  // -------------------- equals / hashCode / toString --------------------

  @Test
  public void fromMap_x5c_with_non_string_element_throws() {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("alg", "HS256");
    map.put("x5c", Arrays.asList("cert1", 42));
    expectThrows(InvalidJWTException.class, () -> Header.fromMap(map));
  }

  @Test
  public void getString_on_missing_returns_null() {
    Header h = Header.builder().alg(Algorithm.HS256).build();
    assertNull(h.getString("missing"));
  }

  @Test
  public void parameters_returns_unmodifiable_view() {
    Header h = Header.builder().alg(Algorithm.HS256).build();
    expectThrows(UnsupportedOperationException.class, () -> h.parameters().put("x", "y"));
  }

  @Test
  public void toSerializableMap_emits_alg_as_string() {
    Header h = Header.builder().alg(Algorithm.HS256).build();
    assertEquals(h.toSerializableMap().get("alg"), "HS256");
  }

  @Test
  public void toString_produces_json_via_latte_processor() {
    Header h = Header.builder().alg(Algorithm.HS256).kid("k").build();
    String s = h.toString();
    assertNotNull(s);
    assertTrue(s.contains("\"alg\""));
    assertTrue(s.contains("\"HS256\""));
    assertTrue(s.contains("\"kid\""));
  }
}
