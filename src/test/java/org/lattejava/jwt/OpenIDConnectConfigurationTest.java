/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.nio.charset.*;
import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

public class OpenIDConnectConfigurationTest extends BaseTest {
  @Test
  public void builder_is_reusable_independent_collections() {
    // Use case: mutating a list passed to a setter after build() must not affect the built instance.
    java.util.List<String> scopes = new java.util.ArrayList<>(List.of("openid"));
    OpenIDConnectConfiguration.Builder b = OpenIDConnectConfiguration.builder()
                                                                     .issuer("a")
                                                                     .scopesSupported(scopes);
    OpenIDConnectConfiguration first = b.build();
    scopes.add("profile");  // mutate the original list AFTER build()
    OpenIDConnectConfiguration second = b.issuer("b").build();
    assertEquals(first.issuer(), "a");
    assertEquals(second.issuer(), "b");
    assertEquals(first.scopesSupported(), List.of("openid"));  // unaffected by post-build mutation
    assertEquals(second.scopesSupported(), List.of("openid", "profile"));  // sees current builder state
  }

  @Test
  public void metadata_rejects_typed_field_keys() {
    // Use case: metadata() must reject snake_case keys that are typed fields to prevent misuse
    OpenIDConnectConfiguration.Builder b = OpenIDConnectConfiguration.builder();
    assertThrows(IllegalArgumentException.class, () -> b.metadata("issuer", "x"));
    assertThrows(IllegalArgumentException.class, () -> b.metadata("jwks_uri", "x"));
    assertThrows(IllegalArgumentException.class, () -> b.metadata("token_endpoint", "x"));
  }

  @Test
  public void equals_and_hashCode() {
    // Use case: two configurations with the same typed fields are equal and share the same hash code
    OpenIDConnectConfiguration a = OpenIDConnectConfiguration.builder().issuer("x").build();
    OpenIDConnectConfiguration b = OpenIDConnectConfiguration.builder().issuer("x").build();
    OpenIDConnectConfiguration c = OpenIDConnectConfiguration.builder().issuer("y").build();
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(c, a);
  }

  @Test
  public void fromJSON_rejects_a_wrong_typed_element_inside_a_string_array() {
    // Use case: a numeric element inside a string-array field is rejected.
    assertThrows(JSONProcessingException.class,
        () -> OpenIDConnectConfiguration.fromJSON("""
            {
              "response_types_supported": ["code", 42]
            }""".getBytes(StandardCharsets.UTF_8)));
  }

  @Test(dataProvider = "wrongTypedRegisteredFields")
  public void fromJSON_rejects_a_wrong_typed_registered_field(String json, String key) {
    // Use case: a registered key carrying the wrong JSON type is refused. It must not land in customMetadata, which
    // would leave the typed accessor null beside a same-named entry, a state Builder.metadata() refuses to create.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> OpenIDConnectConfiguration.fromJSON(json.getBytes(StandardCharsets.UTF_8)));
    assertTrue(e.getMessage().contains("Key [" + key + "]"), e.getMessage());
  }

  @DataProvider(name = "wrongTypedRegisteredFields")
  public Object[][] wrongTypedRegisteredFields() {
    return new Object[][]{
        // (document, the registered key whose value has the wrong type)
        {"""
            {"request_parameter_supported":"true"}""", "request_parameter_supported"},  // string, not boolean
        {"""
            {"response_types_supported":"code"}""", "response_types_supported"},        // bare string, not array
        {"""
            {"issuer":42}""", "issuer"}                                                   // number, not string
    };
  }

  @Test
  public void fromJSON_rejects_a_document_whose_issuer_has_the_wrong_type() {
    // Use case: a non-string issuer must never reach the §4.3 equality check as a null to be reasoned about.
    assertThrows(JSONProcessingException.class, () -> OpenIDConnectConfiguration.fromJSON(
        """
            {
              "issuer": 42,
              "jwks_uri": "https://example.com/jwks"
            }""".getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  public void fromJSON_treats_JSON_null_as_absent() {
    // Use case: a provider emitting "jwks_uri": null must leave the typed accessor null rather than failing.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.fromJSON(
        """
            {
              "issuer": "https://example.com",
              "jwks_uri": null
            }""".getBytes(StandardCharsets.UTF_8));
    assertEquals(cfg.issuer(), "https://example.com");
    assertNull(cfg.jwksURI());
  }

  @Test
  public void fromJSON_rejects_a_duplicate_member() {
    // Use case: the default caps are this library's hardened ones, so a document naming issuer twice is refused
    // rather than silently resolved to one of the two.
    assertThrows(JSONProcessingException.class,
        () -> OpenIDConnectConfiguration.fromJSON(
            """
                {
                  "issuer": "https://a.example",
                  "issuer": "https://b.example"
                }""".getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  public void list_accessors_return_unmodifiable_views() {
    // Use case: callers cannot mutate list-typed fields through the accessor
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .scopesSupported(List.of("openid", "profile"))
                                                               .build();
    assertThrows(UnsupportedOperationException.class, () -> cfg.scopesSupported().add("email"));
  }

  @Test
  public void customMetadata_returns_unmodifiable_view() {
    // Use case: callers cannot mutate the customMetadata map through the accessor
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .metadata("mfa_challenge_endpoint", "https://example.com/mfa")
                                                               .build();
    assertThrows(UnsupportedOperationException.class, () -> cfg.customMetadata().put("x", "y"));
  }

  @Test
  public void toJSON_round_trip_through_a_map() throws Exception {
    // Use case: toJSON produces valid JSON that round-trips through a generic parse with correct wire names
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .issuer("https://example.com")
                                                               .jwksURI("https://example.com/.well-known/jwks.json")
                                                               .responseTypesSupported(List.of("code", "id_token"))
                                                               .requireRequestURIRegistration(true)
                                                               .metadata("mfa_challenge_endpoint", "https://example.com/mfa")
                                                               .build();
    String json = cfg.toJSON();
    Map<String, Object> reparsed = org.lattejava.jwt.internal.JSONBridge.parse(json.getBytes());
    assertEquals(reparsed.get("issuer"), "https://example.com");
    assertEquals(reparsed.get("jwks_uri"), "https://example.com/.well-known/jwks.json");
    assertEquals(reparsed.get("require_request_uri_registration"), true);
    assertEquals(reparsed.get("mfa_challenge_endpoint"), "https://example.com/mfa");
    assertFalse(reparsed.containsKey("token_endpoint"));
  }

  @Test
  public void toSerializableMap_flattens_customMetadata_to_top_level() {
    // Use case: customMetadata entries appear at the top level of the serializable map alongside typed fields
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .issuer("x")
                                                               .metadata("vendor_extension", 42)
                                                               .build();
    Map<String, Object> map = cfg.toSerializableMap();
    assertEquals(map.get("issuer"), "x");
    assertEquals(map.get("vendor_extension"), 42);
  }

  @Test
  public void toSerializableMap_omits_null_typed_fields() {
    // Use case: null-valued typed fields are omitted from the serializable map
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().issuer("x").build();
    Map<String, Object> map = cfg.toSerializableMap();
    assertTrue(map.containsKey("issuer"));
    assertFalse(map.containsKey("token_endpoint"));
    assertFalse(map.containsKey("jwks_uri"));
  }

  @Test
  public void toString_equals_toJSON() {
    // Use case: toString() is a stable alias for toJSON()
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().issuer("x").build();
    assertEquals(cfg.toString(), cfg.toJSON());
  }

  @Test
  public void fromJSON_returns_an_immutable_instance() {
    // Use case: deserialization routes through the builder, so the parsed collections must not remain
    // writable through the returned object.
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
    // Use case: the @JSON-generated fromJSON/toJSON pair must use OIDC's snake_case wire format and flatten unknown
    // keys into customMetadata, then round-trip back to an equal object.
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
    assertEquals(cfg.customMetadata().get("acme_custom_field"), "vendor-extension");

    OpenIDConnectConfiguration roundTrip = OpenIDConnectConfiguration.fromJSON(cfg.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(roundTrip, cfg);
  }

  @Test
  public void typed_accessors_round_trip_through_builder() {
    // Use case: every typed accessor returns the value set on the builder
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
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
    // Use case: unset typed fields return null, and customMetadata() returns an empty non-null map
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().build();
    assertNull(cfg.issuer());
    assertNull(cfg.jwksURI());
    assertNull(cfg.scopesSupported());
    assertNull(cfg.requestParameterSupported());
    assertNotNull(cfg.customMetadata());
    assertTrue(cfg.customMetadata().isEmpty());
  }
}
