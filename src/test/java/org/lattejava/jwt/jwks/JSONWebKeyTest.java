/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.jwks;

import java.nio.charset.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.JSONBridge;
import org.testng.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Direct contract tests for {@link JSONWebKey}:
 *
 * <ul>
 *   <li>{@link JSONWebKey#toString()} <em>always</em> redacts d/dp/dq/k/p/q/qi.</li>
 *   <li>{@link JSONWebKey#toPublicJSONWebKey()} returns a brand-new instance
 *       with private key material removed.</li>
 *   <li>The Java field {@code x5tS256} maps to/from the wire-form key
 *       {@code "x5t#S256"} (RFC 7517 §4.9).</li>
 *   <li>{@code fromMap} understands {@code key_ops} (array of strings) and
 *       {@code x5u} as typed parameters.</li>
 *   <li>{@code Builder.parameter(name, value)} routes a registered parameter name to its typed field.</li>
 *   <li>JWKS-style mixed-type lists round-trip through {@code fromMap}.</li>
 * </ul>
 *
 * @author Daniel DeGroff
 */
public class JSONWebKeyTest {
  private static final List<String> ARRAY_PARAMETER_NAMES = List.of("key_ops", "x5c");
  private static final List<String> STRING_PARAMETER_NAMES = List.of(
      "alg", "crv", "d", "dp", "dq", "e", "k", "kid", "kty", "n", "p", "q", "qi", "use", "x", "x5t", "x5t#S256", "x5u", "y");

  // ---------- toString redaction ----------

  private static void assertNotSame(Object a, Object b) {
    Assert.assertNotSame(a, b, "expected distinct instances");
  }

  @DataProvider(name = "arrayParameterNames")
  public Object[][] arrayParameterNames() {
    return ARRAY_PARAMETER_NAMES.stream().map(name -> new Object[]{name}).toArray(Object[][]::new);
  }

  @Test
  public void toJSON_fromJSON_round_trip() {
    // Use case: A key written to JSON and parsed back equals the original, with the interned algorithm and key type
    // and the certificate thumbprint under its wire name.
    JSONWebKey key = JSONWebKey.builder()
                               .alg(Algorithm.RS256)
                               .kty(KeyType.RSA)
                               .kid("kid-1")
                               .use("sig")
                               .keyOps(List.of("verify"))
                               .e("AQAB")
                               .n("modulus")
                               .x5tS256("thumb")
                               .parameter("acme_param", "v")
                               .build();

    // Write the key and check the wire names.
    String json = key.toJSON();
    Map<String, Object> wire = JSONBridge.parse(json.getBytes(StandardCharsets.UTF_8));
    assertEquals(wire.get("x5t#S256"), "thumb");
    assertEquals(wire.get("alg"), "RS256");
    assertEquals(wire.get("kty"), "RSA");

    // Parse it back.
    JSONWebKey parsed = JSONWebKey.fromJSON(json.getBytes(StandardCharsets.UTF_8));

    assertSame(parsed.alg(), Algorithm.RS256);
    assertSame(parsed.kty(), KeyType.RSA);
    assertEquals(parsed.x5tS256(), "thumb");
    assertEquals(parsed.keyOps(), List.of("verify"));
    assertEquals(parsed.customParameters().get("acme_param"), "v");
    assertEquals(parsed, key);
  }

  @Test
  public void fromJSON_rejects_a_duplicate_member() {
    // Use case: A key that repeats a member is rejected under the default parse configuration, with the cause chained.
    byte[] json = """
        {
          "kty": "RSA",
          "kty": "oct",
          "kid": "k1"
        }""".getBytes(StandardCharsets.UTF_8);
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONWebKey.fromJSON(json));
    assertNotNull(e.getCause());
  }

  @Test
  public void builder_build_returns_distinct_instance_each_call() {
    // Use case: Each build call on the same builder returns a separate, equal key.
    JSONWebKey.Builder b = JSONWebKey.builder().kty(KeyType.RSA).n("AQAB").e("AQAB");
    JSONWebKey a = b.build();
    JSONWebKey c = b.build();
    assertNotSame(a, c);
    assertEquals(a, c);
  }

  @Test
  public void builder_parameter_accepts_custom_parameter_and_round_trips() {
    // Use case: A custom parameter set on the builder is readable from the key and survives a write and a parse.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .n("AQAB")
                             .e("AQAB")
                             .parameter("custom_field", "custom-value")
                             .build();

    assertEquals(k.get("custom_field"), "custom-value");

    // Write the key, parse the JSON and rebuild the key from the parsed map.
    Map<String, Object> back = JSONBridge.parse(k.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(back.get("custom_field"), "custom-value");
    JSONWebKey k2 = JSONWebKey.fromMap(back);
    assertEquals(k2.get("custom_field"), "custom-value");
  }

  // ---------- toPublicJSONWebKey ----------

  @Test(dataProvider = "registeredParamNames")
  public void builder_parameter_clears_a_registered_parameter_set_to_null(String name) {
    // Use case: Setting a registered parameter by name to null clears a value set earlier.
    Object value = ARRAY_PARAMETER_NAMES.contains(name) ? List.of("a", "b") : "value";

    JSONWebKey key = JSONWebKey.builder().parameter(name, value).parameter(name, null).build();
    assertNull(key.get(name));
    assertEquals(key, JSONWebKey.builder().build());
  }

  @Test(dataProvider = "wrongTypedParameters")
  public void builder_parameter_rejects_a_wrong_typed_registered_parameter(String name, Object value, String message) {
    // Use case: Setting a registered parameter by name with a value of the wrong type is rejected by name.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JSONWebKey.builder().parameter(name, value));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "registeredParamNames")
  public void builder_parameter_sets_a_registered_parameter(String name) {
    // Use case: Setting a registered parameter by name stores it in its typed field, where the typed accessor and the
    // serialized form both see it, and not among the custom parameters.
    Object value = ARRAY_PARAMETER_NAMES.contains(name) ? List.of("a", "b") : "value";

    JSONWebKey key = JSONWebKey.builder().parameter(name, value).build();
    assertNotNull(key.get(name));
    assertEquals(key.customParameters(), Map.of());
    assertEquals(key.toSerializableMap(), Map.of(name, value));
  }

  @Test
  public void builder_parameter_sets_typed_algorithm_and_key_type() {
    // Use case: The algorithm and key type set by name are accepted as their typed values or as their names, and read
    // back as the typed values either way.
    JSONWebKey typed = JSONWebKey.builder().parameter("alg", Algorithm.ES256).parameter("kty", KeyType.EC).build();
    JSONWebKey named = JSONWebKey.builder().parameter("alg", "ES256").parameter("kty", "EC").build();

    assertSame(typed.alg(), Algorithm.ES256);
    assertSame(typed.kty(), KeyType.EC);
    assertEquals(named, typed);
  }

  @Test
  public void builder_produces_new_instance_with_fields() {
    // Use case: Values set through the typed builder methods are returned by the typed accessors.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.EC)
                             .alg(Algorithm.ES256)
                             .crv("P-256")
                             .x("X")
                             .y("Y")
                             .kid("ec-1")
                             .x5tS256("thumb")
                             .build();

    assertEquals(k.kty(), KeyType.EC);
    assertEquals(k.alg(), Algorithm.ES256);
    assertEquals(k.crv(), "P-256");
    assertEquals(k.x(), "X");
    assertEquals(k.y(), "Y");
    assertEquals(k.kid(), "ec-1");
    assertEquals(k.x5tS256(), "thumb");
  }

  @Test
  public void equals_compares_alg_and_kty_by_name() {
    // Use case: Keys built with the same algorithm and key type are equal and share a hash code.
    JSONWebKey a = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .alg(Algorithm.RS256)
                             .build();

    JSONWebKey b = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .alg(Algorithm.RS256)
                             .build();

    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
  }

  @Test
  public void equals_distinguishes_on_private_field_diff() {
    // Use case: Keys that differ only in private key material are not equal.
    JSONWebKey a = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .d("AAA")
                             .build();

    JSONWebKey b = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .d("BBB")
                             .build();

    assertNotEquals(a, b);
  }

  @Test
  public void fromMap_parses_key_ops_as_typed_list() {
    // Use case: A key operations array in the map lands on the typed accessor and not in the custom parameters.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put("kty", "RSA");
    wire.put("n", "AQAB");
    wire.put("e", "AQAB");
    wire.put("key_ops", Arrays.asList("sign", "verify"));

    JSONWebKey k = JSONWebKey.fromMap(wire);
    assertEquals(k.keyOps(), Arrays.asList("sign", "verify"));
    assertFalse(k.customParameters().containsKey("key_ops"));
  }

  @Test
  public void fromJSON_and_fromMap_read_every_registered_parameter() {
    // Use case: A document carrying every registered parameter populates every typed accessor, identically through
    // the typed parse and through the map, and nothing lands in the custom parameters.
    byte[] json = """
        {
          "alg": "RS256",
          "crv": "P-256",
          "d": "d-value",
          "dp": "dp-value",
          "dq": "dq-value",
          "e": "e-value",
          "k": "k-value",
          "key_ops": ["sign", "verify"],
          "kid": "kid-value",
          "kty": "RSA",
          "n": "n-value",
          "p": "p-value",
          "q": "q-value",
          "qi": "qi-value",
          "use": "sig",
          "x": "x-value",
          "x5c": ["cert-1", "cert-2"],
          "x5t": "x5t-value",
          "x5t#S256": "x5t-s256-value",
          "x5u": "https://example.test/cert",
          "y": "y-value"
        }""".getBytes(StandardCharsets.UTF_8);

    // Parse through the generated companion.
    JSONWebKey key = JSONWebKey.fromJSON(json);
    assertSame(key.alg(), Algorithm.RS256);
    assertEquals(key.crv(), "P-256");
    assertEquals(key.d(), "d-value");
    assertEquals(key.dp(), "dp-value");
    assertEquals(key.dq(), "dq-value");
    assertEquals(key.e(), "e-value");
    assertEquals(key.k(), "k-value");
    assertEquals(key.keyOps(), List.of("sign", "verify"));
    assertEquals(key.kid(), "kid-value");
    assertSame(key.kty(), KeyType.RSA);
    assertEquals(key.n(), "n-value");
    assertEquals(key.p(), "p-value");
    assertEquals(key.q(), "q-value");
    assertEquals(key.qi(), "qi-value");
    assertEquals(key.use(), "sig");
    assertEquals(key.x(), "x-value");
    assertEquals(key.x5c(), List.of("cert-1", "cert-2"));
    assertEquals(key.x5t(), "x5t-value");
    assertEquals(key.x5tS256(), "x5t-s256-value");
    assertEquals(key.x5u(), "https://example.test/cert");
    assertEquals(key.y(), "y-value");
    assertEquals(key.customParameters(), Map.of());

    // Parse through the map and compare.
    assertEquals(JSONWebKey.fromMap(JSONBridge.parse(json)), key);

    // Write it back and parse again.
    assertEquals(JSONWebKey.fromJSON(key.toJSON().getBytes(StandardCharsets.UTF_8)), key);
  }

  @Test(dataProvider = "arrayParameterNames")
  public void builder_rejects_a_null_element_in_an_array_parameter(String name) {
    // Use case: A key built with an array parameter holding a null element is rejected by name.
    JSONWebKey.Builder builder = JSONWebKey.builder();
    List<String> values = Arrays.asList("a", null);
    if (name.equals("key_ops")) {
      builder.keyOps(values);
    } else {
      builder.x5c(values);
    }

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, builder::build);
    assertEquals(e.getMessage(), "JWK [" + name + "] must be an array of strings");
  }

  @Test(dataProvider = "arrayParameterNames")
  public void fromJSON_rejects_a_null_element_in_an_array_parameter(String name) {
    // Use case: An array parameter holding a null element is rejected by name with the public parse exception, as
    // the map path rejects it.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> JSONWebKey.fromJSON("""
            {
              "{{name}}": ["a", null]
            }""".replace("{{name}}", name).getBytes(StandardCharsets.UTF_8)));
    assertEquals(e.getMessage(), "JWK [" + name + "] must be an array of strings");
    assertEquals(e.getCause().getClass(), IllegalArgumentException.class);
  }

  @Test(dataProvider = "wrongTypedParameters")
  public void fromJSON_rejects_a_wrong_typed_registered_parameter(String name, Object value, String message) {
    // Use case: A registered parameter of the wrong JSON type fails the typed parse with the public exception and
    // the runtime's exception as its cause.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put(name, value);
    byte[] json = JSONBridge.write(wire).getBytes(StandardCharsets.UTF_8);

    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONWebKey.fromJSON(json));
    assertNotNull(e.getCause());
  }

  @Test(dataProvider = "registeredParamNames")
  public void fromJSON_treats_a_null_registered_parameter_as_absent(String name) {
    // Use case: A registered parameter whose value is null parses to a key that leaves it unset.
    JSONWebKey key = JSONWebKey.fromJSON("""
        {"{{name}}":null}""".replace("{{name}}", name).getBytes(StandardCharsets.UTF_8));
    assertNull(key.get(name));
    assertEquals(key, JSONWebKey.builder().build());
  }

  @Test
  public void fromMap_accepts_typed_alg_and_kty_values() {
    // Use case: A map that already holds the typed algorithm and key type, as a serializable map does, is accepted.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put("alg", Algorithm.ES256);
    wire.put("kty", KeyType.EC);

    JSONWebKey key = JSONWebKey.fromMap(wire);
    assertSame(key.alg(), Algorithm.ES256);
    assertSame(key.kty(), KeyType.EC);
  }

  @Test(dataProvider = "wrongTypedParameters")
  public void fromMap_rejects_a_wrong_typed_registered_parameter(String name, Object value, String message) {
    // Use case: A registered parameter of the wrong JSON type is rejected by name and never coerced to a string.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put(name, value);

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JSONWebKey.fromMap(wire));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "arrayParameterNames")
  public void fromMap_rejects_a_null_element_in_an_array_parameter(String name) {
    // Use case: An array parameter holding a null element is rejected by name.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put(name, Collections.singletonList(null));

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JSONWebKey.fromMap(wire));
    assertEquals(e.getMessage(), "JWK [" + name + "] must be an array of strings");
  }

  @Test(dataProvider = "registeredParamNames")
  public void fromMap_treats_a_null_registered_parameter_as_absent(String name) {
    // Use case: A registered parameter mapped to null builds a key that leaves it unset.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put(name, null);

    JSONWebKey key = JSONWebKey.fromMap(wire);
    assertNull(key.get(name));
    assertEquals(key, JSONWebKey.builder().build());
  }

  // ---------- x5t#S256 wire-form mapping ----------

  @Test
  public void fromMap_parses_x5u_as_typed_field() {
    // Use case: A certificate URL in the map lands on the typed accessor and not in the custom parameters.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put("kty", "RSA");
    wire.put("x5u", "https://example.test/keys");

    JSONWebKey k = JSONWebKey.fromMap(wire);
    assertEquals(k.x5u(), "https://example.test/keys");
    assertFalse(k.customParameters().containsKey("x5u"));
  }

  @Test
  public void fromMap_reads_x5t_S256_wire_key() {
    // Use case: The SHA-256 certificate thumbprint is read from its wire name into the typed accessor.
    Map<String, Object> wire = new LinkedHashMap<>();
    wire.put("kty", "RSA");
    wire.put("n", "AQAB");
    wire.put("e", "AQAB");
    wire.put("x5t#S256", "abc123");

    JSONWebKey k = JSONWebKey.fromMap(wire);
    assertEquals(k.x5tS256(), "abc123");
    assertFalse(k.customParameters().containsKey("x5t#S256"));
  }

  // ---------- key_ops / x5u typed parsing ----------

  @Test
  @SuppressWarnings("unchecked")
  public void jwks_keys_array_mixed_kty_round_trips_via_fromMap() {
    // Use case: Each object in a key set with mixed key types builds a key with that type's parameters, and a
    // parameter with no typed accessor lands in the custom parameters.
    String json = """
        {
          "keys": [
            {
              "kty": "RSA",
              "kid": "r1",
              "n": "AQAB",
              "e": "AQAB"
            },
            {
              "kty": "EC",
              "kid": "e1",
              "crv": "P-256",
              "x": "X",
              "y": "Y"
            },
            {
              "kty": "OKP",
              "kid": "o1",
              "crv": "Ed25519",
              "x": "OKPX"
            },
            {
              "kty": "oct",
              "kid": "oct1",
              "k": "SOMEKEY"
            }
          ]
        }""";

    // Parse the key set.
    Map<String, Object> wire = JSONBridge.parse(json.getBytes(StandardCharsets.UTF_8));
    List<Object> keys = (List<Object>) wire.get("keys");
    assertNotNull(keys);
    assertEquals(keys.size(), 4);

    // Build a key from each element.
    JSONWebKey rsa = JSONWebKey.fromMap((Map<String, Object>) keys.get(0));
    JSONWebKey ec = JSONWebKey.fromMap((Map<String, Object>) keys.get(1));
    JSONWebKey okp = JSONWebKey.fromMap((Map<String, Object>) keys.get(2));
    JSONWebKey oct = JSONWebKey.fromMap((Map<String, Object>) keys.get(3));

    // Verify each key by type.
    assertEquals(rsa.kty(), KeyType.RSA);
    assertEquals(rsa.kid(), "r1");
    assertEquals(rsa.n(), "AQAB");

    assertEquals(ec.kty(), KeyType.EC);
    assertEquals(ec.kid(), "e1");
    assertEquals(ec.crv(), "P-256");

    assertEquals(okp.kty(), KeyType.OKP);
    assertEquals(okp.crv(), "Ed25519");
    assertEquals(okp.x(), "OKPX");

    // OCT does not have a typed "k" field; it lands in the custom-parameters bag.
    assertEquals(oct.kty(), KeyType.OCT);
    assertEquals(oct.get("k"), "SOMEKEY");
  }

  @DataProvider(name = "registeredParamNames")
  public Object[][] registeredParamNames() {
    return new Object[][]{
        {"alg"}, {"crv"}, {"kid"}, {"kty"}, {"use"}, {"key_ops"}, {"x5u"},
        {"d"}, {"dp"}, {"dq"}, {"e"}, {"k"}, {"n"}, {"p"}, {"q"}, {"qi"},
        {"x"}, {"y"}, {"x5c"}, {"x5t"}, {"x5t#S256"}
    };
  }

  @Test
  public void toJSON_does_not_redact_private_fields() {
    // Use case: The JSON form of a key carries its private parameters unredacted.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .n("AQAB")
                             .e("AQAB")
                             .d("PRIVATE-D")
                             .p("PRIVATE-P")
                             .build();

    Map<String, Object> wire = JSONBridge.parse(k.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(wire, Map.of("kty", "RSA", "n", "AQAB", "e", "AQAB", "d", "PRIVATE-D", "p", "PRIVATE-P"));
  }

  // ---------- Custom parameter handling ----------

  @Test
  public void toJSON_emits_x5t_S256_wire_key() {
    // Use case: The SHA-256 certificate thumbprint is written under its wire name and no other.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .n("AQAB")
                             .e("AQAB")
                             .x5tS256("thumb")
                             .build();

    Map<String, Object> wire = JSONBridge.parse(k.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(wire, Map.of("kty", "RSA", "n", "AQAB", "e", "AQAB", "x5t#S256", "thumb"));
  }

  @Test
  public void toPublicJSONWebKey_ec_strips_d_keeps_xy() {
    // Use case: The public copy of an elliptic curve key drops the private value and keeps the curve and coordinates.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.EC)
                             .alg(Algorithm.ES256)
                             .crv("P-256")
                             .x("X-COORD")
                             .y("Y-COORD")
                             .d("EC-PRIVATE")
                             .build();

    JSONWebKey pub = k.toPublicJSONWebKey();
    assertNull(pub.d());
    assertEquals(pub.x(), "X-COORD");
    assertEquals(pub.y(), "Y-COORD");
    assertEquals(pub.crv(), "P-256");
    assertEquals(pub.kty(), KeyType.EC);
  }

  @Test
  public void toPublicJSONWebKey_oct_strips_the_secret() {
    // Use case: The public form of a symmetric key keeps its metadata and custom parameters and drops the secret,
    // whether the key was built or parsed.
    JSONWebKey built = JSONWebKey.builder()
                                 .kty(KeyType.OCT)
                                 .kid("oct-1")
                                 .alg(Algorithm.HS256)
                                 .k("c2VjcmV0")
                                 .parameter("vendor", "v")
                                 .build();
    JSONWebKey parsed = JSONWebKey.fromJSON("""
        {
          "kty": "oct",
          "kid": "oct-1",
          "alg": "HS256",
          "k": "c2VjcmV0",
          "vendor": "v"
        }""".getBytes(StandardCharsets.UTF_8));
    assertEquals(parsed, built);

    // Neither public form carries the secret anywhere.
    for (JSONWebKey key : List.of(built, parsed)) {
      JSONWebKey pub = key.toPublicJSONWebKey();
      assertNull(pub.k());
      assertNull(pub.get("k"));
      assertEquals(pub.customParameters(), Map.of("vendor", "v"));
      assertEquals(pub.toJSON(), """
          {"alg":"HS256","kid":"oct-1","kty":"oct","vendor":"v"}""");
    }
  }

  @Test
  public void toPublicJSONWebKey_okp_strips_d_keeps_x() {
    // Use case: The public copy of an octet key pair drops the private value and keeps the curve and public value.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.OKP)
                             .alg(Algorithm.Ed25519)
                             .crv("Ed25519")
                             .x("OKP-X")
                             .d("OKP-PRIVATE")
                             .build();

    JSONWebKey pub = k.toPublicJSONWebKey();
    assertNull(pub.d());
    assertEquals(pub.x(), "OKP-X");
    assertEquals(pub.crv(), "Ed25519");
    assertEquals(pub.kty(), KeyType.OKP);
  }

  /** Parameter name, a value of the wrong JSON type, and the message {@code fromMap} gives for it. */
  @DataProvider(name = "wrongTypedParameters")
  public Object[][] wrongTypedParameters() {
    List<Object[]> rows = new ArrayList<>();
    for (String name : STRING_PARAMETER_NAMES) {
      String message = "JWK [" + name + "] must be a string";
      rows.add(new Object[]{name, 123L, message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, List.of("a"), message});
      rows.add(new Object[]{name, Map.of("a", "b"), message});
    }
    for (String name : ARRAY_PARAMETER_NAMES) {
      String message = "JWK [" + name + "] must be an array of strings";
      rows.add(new Object[]{name, "a", message});
      rows.add(new Object[]{name, 123L, message});
      rows.add(new Object[]{name, true, message});
      rows.add(new Object[]{name, Map.of("a", "b"), message});
      rows.add(new Object[]{name, List.of("a", 123L), message});
    }
    return rows.toArray(new Object[0][]);
  }

  // ---------- Builder ----------

  @Test
  public void toPublicJSONWebKey_preserves_metadata_fields() {
    // Use case: The public copy of a key keeps its use, key operations and certificate parameters.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .n("AQAB")
                             .e("AQAB")
                             .use("sig")
                             .keyOps(List.of("verify"))
                             .x5u("https://example.test/cert")
                             .x5c(List.of("MIIB..."))
                             .x5t("thumb-sha1")
                             .x5tS256("thumb-sha256")
                             .build();

    JSONWebKey pub = k.toPublicJSONWebKey();
    assertEquals(pub.use(), "sig");
    assertEquals(pub.keyOps(), List.of("verify"));
    assertEquals(pub.x5u(), "https://example.test/cert");
    assertEquals(pub.x5c(), List.of("MIIB..."));
    assertEquals(pub.x5t(), "thumb-sha1");
    assertEquals(pub.x5tS256(), "thumb-sha256");
  }

  @Test
  public void toPublicJSONWebKey_public_only_returns_distinct_copy() {
    // Use case: The public copy of a key with no private material is a separate, equal key.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .n("AQAB")
                             .e("AQAB")
                             .build();

    JSONWebKey pub = k.toPublicJSONWebKey();
    assertNotSame(pub, k);
    assertEquals(pub, k);
  }

  // ---------- JWKS-style mixed-type list ----------

  @Test
  public void toPublicJSONWebKey_rsa_strips_private_material() {
    // Use case: The public copy of an RSA key drops every private parameter, keeps the public ones and leaves the
    // original untouched.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .alg(Algorithm.RS256)
                             .kid("rsa-1")
                             .use("sig")
                             .n("AQAB")
                             .e("AQAB")
                             .d("D")
                             .dp("DP")
                             .dq("DQ")
                             .p("P")
                             .q("Q")
                             .qi("QI")
                             .build();

    // Private material is dropped from the copy.
    JSONWebKey pub = k.toPublicJSONWebKey();
    assertNotSame(pub, k);
    assertNull(pub.d());
    assertNull(pub.dp());
    assertNull(pub.dq());
    assertNull(pub.p());
    assertNull(pub.q());
    assertNull(pub.qi());

    // Public material is kept.
    assertEquals(pub.kty(), KeyType.RSA);
    assertEquals(pub.alg(), Algorithm.RS256);
    assertEquals(pub.kid(), "rsa-1");
    assertEquals(pub.use(), "sig");
    assertEquals(pub.n(), "AQAB");
    assertEquals(pub.e(), "AQAB");

    // The original key still holds its private material.
    assertEquals(k.d(), "D");
    assertEquals(k.p(), "P");
  }

  // ---------- equals / hashCode ----------

  @Test
  public void toString_does_not_materialize_absent_private_fields() {
    // Use case: The string form of a key with no private parameters shows none, neither as values nor as redaction
    // markers.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .n("AQAB")
                             .e("AQAB")
                             .build();

    assertEquals(k.toString(), """
        {"kty":"RSA","e":"AQAB","n":"AQAB"}""");
  }

  @Test
  public void toString_redacts_populated_private_fields() {
    // Use case: The string form of a key replaces each private parameter with a redaction marker and shows the public
    // parameters as they are.
    JSONWebKey k = JSONWebKey.builder()
                             .kty(KeyType.RSA)
                             .kid("rsa-1")
                             .n("AQAB")
                             .e("AQAB")
                             .d("SECRET-D")
                             .dp("SECRET-DP")
                             .dq("SECRET-DQ")
                             .p("SECRET-P")
                             .q("SECRET-Q")
                             .qi("SECRET-QI")
                             .build();

    assertEquals(k.toString(), """
        {"kid":"rsa-1","kty":"RSA","d":"***","dp":"***","dq":"***","e":"AQAB","n":"AQAB","p":"***","q":"***","qi":"***"}""");
  }

  @Test
  public void toString_redacts_the_symmetric_secret() {
    // Use case: The string form of a symmetric key replaces the secret with a redaction marker, and the JSON form
    // still carries it.
    JSONWebKey key = JSONWebKey.fromJSON("""
        {
          "kty": "oct",
          "kid": "oct-1",
          "k": "c2VjcmV0"
        }""".getBytes(StandardCharsets.UTF_8));

    assertEquals(key.toString(), """
        {"kid":"oct-1","kty":"oct","k":"***"}""");
    assertEquals(key.toJSON(), """
        {"k":"c2VjcmV0","kid":"oct-1","kty":"oct"}""");
  }

  // ---------- Local helpers ----------

  @Test
  public void x5t_S256_round_trips() {
    // Use case: A SHA-256 certificate thumbprint read from a map is written back under its wire name.
    String json = """
        {
          "kty": "EC",
          "crv": "P-256",
          "x": "X",
          "y": "Y",
          "x5t#S256": "thumb"
        }""";
    Map<String, Object> map = JSONBridge.parse(json.getBytes(StandardCharsets.UTF_8));
    JSONWebKey k = JSONWebKey.fromMap(map);
    assertEquals(k.x5tS256(), "thumb");
    assertEquals(JSONBridge.parse(k.toJSON().getBytes(StandardCharsets.UTF_8)), map);
  }
}
