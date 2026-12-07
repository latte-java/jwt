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

public class OpenIDConnectConfigurationTest extends BaseTest {
  private static final List<String> ARRAY_FIELDS = List.of(
      "acr_values_supported",
      "claims_supported",
      "code_challenge_methods_supported",
      "grant_types_supported",
      "id_token_signing_alg_values_supported",
      "response_modes_supported",
      "response_types_supported",
      "scopes_supported",
      "subject_types_supported",
      "token_endpoint_auth_methods_supported",
      "token_endpoint_auth_signing_alg_values_supported");
  private static final List<String> BOOLEAN_FIELDS = List.of(
      "request_parameter_supported",
      "request_uri_parameter_supported",
      "require_request_uri_registration");
  private static final List<String> STRING_FIELDS = List.of(
      "authorization_endpoint",
      "end_session_endpoint",
      "introspection_endpoint",
      "issuer",
      "jwks_uri",
      "registration_endpoint",
      "revocation_endpoint",
      "token_endpoint",
      "userinfo_endpoint");

  /** A configuration with every typed field set. */
  private static OpenIDConnectConfiguration complete() {
    return OpenIDConnectConfiguration.builder()
                                     .acrValuesSupported(List.of("0"))
                                     .authorizationEndpoint("https://example.com/auth")
                                     .claimsSupported(List.of("sub"))
                                     .codeChallengeMethodsSupported(List.of("S256"))
                                     .endSessionEndpoint("https://example.com/logout")
                                     .grantTypesSupported(List.of("authorization_code"))
                                     .idTokenSigningAlgValuesSupported(List.of("RS256"))
                                     .introspectionEndpoint("https://example.com/introspect")
                                     .issuer("https://example.com")
                                     .jwksURI("https://example.com/jwks")
                                     .registrationEndpoint("https://example.com/register")
                                     .requestParameterSupported(false)
                                     .requestURIParameterSupported(true)
                                     .requireRequestURIRegistration(false)
                                     .responseModesSupported(List.of("query"))
                                     .responseTypesSupported(List.of("code"))
                                     .revocationEndpoint("https://example.com/revoke")
                                     .scopesSupported(List.of("openid"))
                                     .subjectTypesSupported(List.of("public"))
                                     .tokenEndpoint("https://example.com/token")
                                     .tokenEndpointAuthMethodsSupported(List.of("client_secret_basic"))
                                     .tokenEndpointAuthSigningAlgValuesSupported(List.of("RS256"))
                                     .userinfoEndpoint("https://example.com/userinfo")
                                     .build();
  }

  @Test
  public void builder_is_reusable_independent_collections() {
    // Use case: Changing a list passed to the builder, or a field on the builder, after a build does not change the
    // configuration already built, and the next build sees the change.
    List<String> scopes = new ArrayList<>(List.of("openid"));
    OpenIDConnectConfiguration.Builder b = OpenIDConnectConfiguration.builder()
                                                                     .issuer("a")
                                                                     .scopesSupported(scopes);
    OpenIDConnectConfiguration first = b.build();

    // Change the list and the builder after the first build.
    scopes.add("profile");
    OpenIDConnectConfiguration second = b.issuer("b").build();

    assertEquals(first.issuer(), "a");
    assertEquals(second.issuer(), "b");
    assertEquals(first.scopesSupported(), List.of("openid"));
    assertEquals(second.scopesSupported(), List.of("openid", "profile"));
  }

  /** A value of the right type for the registered field. */
  private static Object valueFor(String name) {
    if (ARRAY_FIELDS.contains(name)) {
      return List.of("a", "b");
    }

    return BOOLEAN_FIELDS.contains(name) ? (Object) Boolean.TRUE : "value";
  }

  @Test(dataProvider = "registeredFields")
  public void metadata_clears_a_registered_field_set_to_null(String name) {
    // Use case: Setting a registered field by name to null clears a value set earlier.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .metadata(name, valueFor(name))
                                                               .metadata(name, null)
                                                               .build();
    assertEquals(cfg, OpenIDConnectConfiguration.builder().build());
  }

  @Test(dataProvider = "wrongTypedMetadata")
  public void metadata_rejects_a_wrong_typed_registered_field(String name, Object value, String kind) {
    // Use case: Setting a registered field by name with a value of the wrong type is rejected by name.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> OpenIDConnectConfiguration.builder().metadata(name, value));
    assertEquals(e.getMessage(), "OpenID Connect metadata [" + name + "] must be " + kind);
  }

  @Test(dataProvider = "registeredFields")
  public void metadata_sets_a_registered_field(String name) {
    // Use case: Setting a registered field by name stores it in its typed field, where the serialized form sees it,
    // and not among the custom metadata.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().metadata(name, valueFor(name)).build();
    assertEquals(cfg.customMetadata(), Map.of());
    assertEquals(cfg.toSerializableMap(), Map.of(name, valueFor(name)));
  }

  /** Registered field name, a value of the wrong type, and the type the message asks for. */
  @DataProvider(name = "wrongTypedMetadata")
  public Object[][] wrongTypedMetadata() {
    List<Object[]> rows = new ArrayList<>();
    for (String name : ARRAY_FIELDS) {
      rows.add(new Object[]{name, "a", "an array of strings"});
      rows.add(new Object[]{name, List.of("a", 42L), "an array of strings"});
      rows.add(new Object[]{name, Collections.singletonList(null), "an array of strings"});
    }
    for (String name : BOOLEAN_FIELDS) {
      rows.add(new Object[]{name, "true", "a boolean"});
      rows.add(new Object[]{name, 1L, "a boolean"});
    }
    for (String name : STRING_FIELDS) {
      rows.add(new Object[]{name, 42L, "a string"});
      rows.add(new Object[]{name, true, "a string"});
      rows.add(new Object[]{name, List.of("a"), "a string"});
    }
    return rows.toArray(new Object[0][]);
  }

  @Test
  public void metadata_rejects_a_null_name() {
    // Use case: Custom metadata with a null name is rejected when it is set.
    NullPointerException e = expectThrows(NullPointerException.class,
        () -> OpenIDConnectConfiguration.builder().metadata(null, "x"));
    assertEquals(e.getMessage(), "name");
  }

  @Test
  public void equals_and_hashCode() {
    // Use case: Configurations with the same fields are equal and share a hash code, and one that differs is not
    // equal.
    OpenIDConnectConfiguration a = OpenIDConnectConfiguration.builder().issuer("x").build();
    OpenIDConnectConfiguration b = OpenIDConnectConfiguration.builder().issuer("x").build();
    OpenIDConnectConfiguration c = OpenIDConnectConfiguration.builder().issuer("y").build();
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(c, a);
  }

  @DataProvider(name = "arrayFields")
  public Object[][] arrayFields() {
    return ARRAY_FIELDS.stream().map(name -> new Object[]{name}).toArray(Object[][]::new);
  }

  @Test(dataProvider = "arrayFields")
  public void fromJSON_rejects_a_null_element_inside_a_string_array(String name) {
    // Use case: A string array field holding a null element is rejected by name with the public parse exception.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> OpenIDConnectConfiguration.fromJSON("""
            {
              "{{name}}": ["a", null]
            }""".replace("{{name}}", name).getBytes(StandardCharsets.UTF_8)));
    assertEquals(e.getMessage(), "OpenID Connect metadata [" + name + "] must be an array of strings");
  }

  @Test
  public void fromJSON_rejects_a_wrong_typed_element_inside_a_string_array() {
    // Use case: A string array field holding an element that is not a string is rejected.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> OpenIDConnectConfiguration.fromJSON("""
            {
              "response_types_supported": ["code", 42]
            }""".getBytes(StandardCharsets.UTF_8)));
    assertNotNull(e.getCause());
  }

  @Test
  public void fromJSON_reads_every_registered_field_and_round_trips() {
    // Use case: A document carrying every registered field populates every typed accessor, and writing a complete
    // configuration and parsing it back gives an equal one.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.fromJSON("""
        {
          "acr_values_supported": ["0"],
          "authorization_endpoint": "https://example.com/auth",
          "claims_supported": ["sub"],
          "code_challenge_methods_supported": ["S256"],
          "end_session_endpoint": "https://example.com/logout",
          "grant_types_supported": ["authorization_code"],
          "id_token_signing_alg_values_supported": ["RS256"],
          "introspection_endpoint": "https://example.com/introspect",
          "issuer": "https://example.com",
          "jwks_uri": "https://example.com/jwks",
          "registration_endpoint": "https://example.com/register",
          "request_parameter_supported": false,
          "request_uri_parameter_supported": true,
          "require_request_uri_registration": false,
          "response_modes_supported": ["query"],
          "response_types_supported": ["code"],
          "revocation_endpoint": "https://example.com/revoke",
          "scopes_supported": ["openid"],
          "subject_types_supported": ["public"],
          "token_endpoint": "https://example.com/token",
          "token_endpoint_auth_methods_supported": ["client_secret_basic"],
          "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
          "userinfo_endpoint": "https://example.com/userinfo"
        }""".getBytes(StandardCharsets.UTF_8));
    assertEquals(cfg, complete());
    assertEquals(cfg.customMetadata(), Map.of());

    // Write it back and parse again.
    assertEquals(OpenIDConnectConfiguration.fromJSON(cfg.toJSON().getBytes(StandardCharsets.UTF_8)), cfg);
  }

  @Test(dataProvider = "wrongTypedRegisteredFields")
  public void fromJSON_rejects_a_wrong_typed_registered_field(String name, Object value) {
    // Use case: A registered field of the wrong JSON type fails the parse with the public exception and its cause,
    // and never lands in the custom metadata.
    byte[] json = JSONBridge.write(Map.of(name, value)).getBytes(StandardCharsets.UTF_8);

    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> OpenIDConnectConfiguration.fromJSON(json));
    assertNotNull(e.getCause());
  }

  @Test(dataProvider = "registeredFields")
  public void fromJSON_treats_a_null_registered_field_as_absent(String name) {
    // Use case: A registered field whose value is null is left unset and does not land in the custom metadata.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.fromJSON("""
        {"{{name}}":null}""".replace("{{name}}", name).getBytes(StandardCharsets.UTF_8));
    assertEquals(cfg, OpenIDConnectConfiguration.builder().build());
    assertEquals(cfg.toSerializableMap(), Map.of());
  }

  @DataProvider(name = "registeredFields")
  public Object[][] registeredFields() {
    List<Object[]> rows = new ArrayList<>();
    for (List<String> names : List.of(ARRAY_FIELDS, BOOLEAN_FIELDS, STRING_FIELDS)) {
      names.forEach(name -> rows.add(new Object[]{name}));
    }
    return rows.toArray(new Object[0][]);
  }

  /** Registered field name, and a value of the wrong JSON type for it. */
  @DataProvider(name = "wrongTypedRegisteredFields")
  public Object[][] wrongTypedRegisteredFields() {
    List<Object[]> rows = new ArrayList<>();
    ARRAY_FIELDS.forEach(name -> rows.add(new Object[]{name, "code"}));
    BOOLEAN_FIELDS.forEach(name -> rows.add(new Object[]{name, "true"}));
    STRING_FIELDS.forEach(name -> rows.add(new Object[]{name, 42L}));
    return rows.toArray(new Object[0][]);
  }

  @Test
  public void fromJSON_rejects_a_duplicate_member() {
    // Use case: A discovery document that repeats a member is rejected under the default parse configuration.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> OpenIDConnectConfiguration.fromJSON(
            """
                {
                  "issuer": "https://a.example",
                  "issuer": "https://b.example"
                }""".getBytes(StandardCharsets.UTF_8)));
    assertNotNull(e.getCause());
  }

  @Test
  public void fromJSON_honors_a_caller_supplied_policy() {
    // Use case: A caller-supplied configuration that keeps the last value resolves a repeated member to its last
    // occurrence, and a null configuration is rejected.
    byte[] json = """
        {
          "issuer": "https://a.example",
          "issuer": "https://b.example"
        }""".getBytes(StandardCharsets.UTF_8);
    JSONParserConfig lenient = JSONParserConfig.builder().duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST).build();

    assertEquals(OpenIDConnectConfiguration.fromJSON(json, lenient).issuer(), "https://b.example");

    NullPointerException e = expectThrows(NullPointerException.class, () -> OpenIDConnectConfiguration.fromJSON(json, null));
    assertEquals(e.getMessage(), "config");
  }

  @Test
  public void list_accessors_return_unmodifiable_views() {
    // Use case: A list field cannot be modified through its accessor.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .scopesSupported(List.of("openid", "profile"))
                                                               .build();
    assertThrows(UnsupportedOperationException.class, () -> cfg.scopesSupported().add("email"));
  }

  @Test
  public void customMetadata_returns_unmodifiable_view() {
    // Use case: The custom metadata map cannot be modified through its accessor.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .metadata("mfa_challenge_endpoint", "https://example.com/mfa")
                                                               .build();
    assertThrows(UnsupportedOperationException.class, () -> cfg.customMetadata().put("x", "y"));
  }

  @Test
  public void toJSON_round_trip_through_a_map() throws Exception {
    // Use case: The JSON written for a configuration carries typed fields under their wire names beside the custom
    // metadata, and omits fields that are unset.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .issuer("https://example.com")
                                                               .jwksURI("https://example.com/.well-known/jwks.json")
                                                               .responseTypesSupported(List.of("code", "id_token"))
                                                               .requireRequestURIRegistration(true)
                                                               .metadata("mfa_challenge_endpoint", "https://example.com/mfa")
                                                               .build();
    String json = cfg.toJSON();
    Map<String, Object> expected = new LinkedHashMap<>();
    expected.put("issuer", "https://example.com");
    expected.put("jwks_uri", "https://example.com/.well-known/jwks.json");
    expected.put("require_request_uri_registration", true);
    expected.put("response_types_supported", List.of("code", "id_token"));
    expected.put("mfa_challenge_endpoint", "https://example.com/mfa");
    assertEquals(JSONBridge.parse(json.getBytes(StandardCharsets.UTF_8)), expected);
  }

  @Test
  public void toSerializableMap_flattens_customMetadata_to_top_level() {
    // Use case: Custom metadata appears at the top level of the serializable map beside the typed fields.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .issuer("x")
                                                               .metadata("vendor_extension", 42)
                                                               .build();
    assertEquals(cfg.toSerializableMap(), Map.of("issuer", "x", "vendor_extension", 42));
  }

  @Test
  public void toSerializableMap_omits_null_typed_fields() {
    // Use case: The serializable map holds only the fields that are set.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().issuer("x").build();
    assertEquals(cfg.toSerializableMap(), Map.of("issuer", "x"));
  }

  @Test
  public void toString_equals_toJSON() {
    // Use case: The string form of a configuration is its JSON.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().issuer("x").build();
    assertEquals(cfg.toString(), cfg.toJSON());
    assertEquals(cfg.toString(), """
        {"issuer":"x"}""");
  }

  @Test
  public void fromJSON_returns_an_immutable_instance() {
    // Use case: The lists and the custom metadata of a parsed configuration cannot be modified.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.fromJSON(
        """
            {
              "issuer": "https://example.com",
              "scopes_supported": ["openid"],
              "acme_field": "v"
            }"""
            .getBytes(StandardCharsets.UTF_8));

    assertEquals(cfg.scopesSupported(), List.of("openid"));
    assertThrows(UnsupportedOperationException.class, () -> cfg.scopesSupported().add("x"));
    assertThrows(UnsupportedOperationException.class, () -> cfg.customMetadata().put("x", "y"));
  }

  @Test
  public void typedFromJSON_uses_snake_case_wire_format_and_flattens_customMetadata() {
    // Use case: Typed fields are read from their wire names, an unknown member lands in the custom metadata, and the
    // configuration round-trips to an equal one.
    byte[] json = ("""
        {
          "issuer": "https://example.com",
          "jwks_uri": "https://example.com/.well-known/jwks.json",
          "scopes_supported": ["openid", "profile"],
          "request_parameter_supported": true,
          "acme_custom_field": "vendor-extension"
        }""").getBytes(StandardCharsets.UTF_8);

    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.fromJSON(json);

    assertEquals(cfg.issuer(), "https://example.com");
    assertEquals(cfg.jwksURI(), "https://example.com/.well-known/jwks.json");
    assertEquals(cfg.scopesSupported(), List.of("openid", "profile"));
    assertEquals(cfg.requestParameterSupported(), Boolean.TRUE);
    assertEquals(cfg.customMetadata(), Map.of("acme_custom_field", "vendor-extension"));

    // Write it back and parse again.
    OpenIDConnectConfiguration roundTrip = OpenIDConnectConfiguration.fromJSON(cfg.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(roundTrip, cfg);
  }

  @Test
  public void typed_accessors_round_trip_through_builder() {
    // Use case: Every typed accessor returns the value set on the builder.
    OpenIDConnectConfiguration cfg = complete();
    assertEquals(cfg.acrValuesSupported(), List.of("0"));
    assertEquals(cfg.authorizationEndpoint(), "https://example.com/auth");
    assertEquals(cfg.claimsSupported(), List.of("sub"));
    assertEquals(cfg.codeChallengeMethodsSupported(), List.of("S256"));
    assertEquals(cfg.endSessionEndpoint(), "https://example.com/logout");
    assertEquals(cfg.grantTypesSupported(), List.of("authorization_code"));
    assertEquals(cfg.idTokenSigningAlgValuesSupported(), List.of("RS256"));
    assertEquals(cfg.introspectionEndpoint(), "https://example.com/introspect");
    assertEquals(cfg.issuer(), "https://example.com");
    assertEquals(cfg.jwksURI(), "https://example.com/jwks");
    assertEquals(cfg.registrationEndpoint(), "https://example.com/register");
    assertEquals(cfg.requestParameterSupported(), Boolean.FALSE);
    assertEquals(cfg.requestURIParameterSupported(), Boolean.TRUE);
    assertEquals(cfg.requireRequestURIRegistration(), Boolean.FALSE);
    assertEquals(cfg.responseModesSupported(), List.of("query"));
    assertEquals(cfg.responseTypesSupported(), List.of("code"));
    assertEquals(cfg.revocationEndpoint(), "https://example.com/revoke");
    assertEquals(cfg.scopesSupported(), List.of("openid"));
    assertEquals(cfg.subjectTypesSupported(), List.of("public"));
    assertEquals(cfg.tokenEndpoint(), "https://example.com/token");
    assertEquals(cfg.tokenEndpointAuthMethodsSupported(), List.of("client_secret_basic"));
    assertEquals(cfg.tokenEndpointAuthSigningAlgValuesSupported(), List.of("RS256"));
    assertEquals(cfg.userinfoEndpoint(), "https://example.com/userinfo");
  }

  @Test
  public void unset_typed_accessors_return_null() {
    // Use case: Fields that were never set read as null, and the custom metadata is empty rather than null.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().build();
    assertNull(cfg.issuer());
    assertNull(cfg.jwksURI());
    assertNull(cfg.scopesSupported());
    assertNull(cfg.requestParameterSupported());
    assertNotNull(cfg.customMetadata());
    assertTrue(cfg.customMetadata().isEmpty());
  }
}
