/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;

import org.lattejava.json.*;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.json.JSONParserConfig;

/**
 * Models the commonly-deployed subset of OpenID Connect Discovery 1.0 Provider Metadata and RFC 8414 Authorization
 * Server Metadata. Every typed field is nullable — a pure-OAuth response will have null OIDC-specific fields, and an
 * OIDC response without RFC 8414 extras will have null introspection / revocation fields.
 *
 * <p>The typed surface is deliberately a subset, not a superset, of the full
 * metadata. Promoting an {@link #customMetadata()} key to a typed accessor in a future 7.x release is a non-breaking
 * addition. Construct via {@link #builder()}; the only network entry point is {@code OpenIDConnect.discover(String)} /
 * {@code OpenIDConnect.discoverFromWellKnown(String)}.</p>
 *
 * <p>Instances are immutable. List-typed accessors and {@link #customMetadata()}
 * return unmodifiable views.</p>
 */
@JSON(naming = NamingStrategy.SNAKE_CASE)
public final class OpenIDConnectConfiguration {
  private final List<String> acrValuesSupported;
  private final String authorizationEndpoint;
  private final List<String> claimsSupported;
  private final List<String> codeChallengeMethodsSupported;
  private final Map<String, Object> customMetadata;
  private final String endSessionEndpoint;
  private final List<String> grantTypesSupported;
  private final List<String> idTokenSigningAlgValuesSupported;
  private final String introspectionEndpoint;
  private final String issuer;
  private final String jwksURI;
  private final String registrationEndpoint;
  private final Boolean requestParameterSupported;
  private final Boolean requestURIParameterSupported;
  private final Boolean requireRequestURIRegistration;
  private final List<String> responseModesSupported;
  private final List<String> responseTypesSupported;
  private final String revocationEndpoint;
  private final List<String> scopesSupported;
  private final List<String> subjectTypesSupported;
  private final String tokenEndpoint;
  private final List<String> tokenEndpointAuthMethodsSupported;
  private final List<String> tokenEndpointAuthSigningAlgValuesSupported;
  private final String userinfoEndpoint;

  private OpenIDConnectConfiguration(Builder b) {
    this.acrValuesSupported = immutableCopy("acr_values_supported", b.acrValuesSupported);
    this.authorizationEndpoint = b.authorizationEndpoint;
    this.claimsSupported = immutableCopy("claims_supported", b.claimsSupported);
    this.codeChallengeMethodsSupported = immutableCopy("code_challenge_methods_supported", b.codeChallengeMethodsSupported);
    this.endSessionEndpoint = b.endSessionEndpoint;
    this.grantTypesSupported = immutableCopy("grant_types_supported", b.grantTypesSupported);
    this.idTokenSigningAlgValuesSupported = immutableCopy("id_token_signing_alg_values_supported", b.idTokenSigningAlgValuesSupported);
    this.introspectionEndpoint = b.introspectionEndpoint;
    this.issuer = b.issuer;
    this.jwksURI = b.jwksURI;
    this.customMetadata = Collections.unmodifiableMap(new LinkedHashMap<>(b.customMetadata));
    this.registrationEndpoint = b.registrationEndpoint;
    this.requestParameterSupported = b.requestParameterSupported;
    this.requestURIParameterSupported = b.requestURIParameterSupported;
    this.requireRequestURIRegistration = b.requireRequestURIRegistration;
    this.responseModesSupported = immutableCopy("response_modes_supported", b.responseModesSupported);
    this.responseTypesSupported = immutableCopy("response_types_supported", b.responseTypesSupported);
    this.revocationEndpoint = b.revocationEndpoint;
    this.scopesSupported = immutableCopy("scopes_supported", b.scopesSupported);
    this.subjectTypesSupported = immutableCopy("subject_types_supported", b.subjectTypesSupported);
    this.tokenEndpoint = b.tokenEndpoint;
    this.tokenEndpointAuthMethodsSupported = immutableCopy("token_endpoint_auth_methods_supported", b.tokenEndpointAuthMethodsSupported);
    this.tokenEndpointAuthSigningAlgValuesSupported = immutableCopy("token_endpoint_auth_signing_alg_values_supported", b.tokenEndpointAuthSigningAlgValuesSupported);
    this.userinfoEndpoint = b.userinfoEndpoint;
  }

  @JSONBuilder
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Parses provider metadata from JSON bytes under this library's default parse caps
   * ({@link JSONHardening#CONFIG}), which reject a repeated member name outright -- a document carrying
   * {@code issuer} or {@code jwks_uri} twice is refused rather than resolved to one of the two.
   */
  public static OpenIDConnectConfiguration fromJSON(byte[] json) {
    return fromJSON(json, JSONHardening.CONFIG);
  }

  /**
   * Parses provider metadata from JSON bytes under caller-supplied parse caps. {@code OpenIDConnect.discover} uses
   * this overload to apply the caps from its {@link FetchLimits}.
   *
   * @param config the caps to enforce; must not be {@code null}.
   * @throws JSONProcessingException if the bytes are not a JSON object, exceed a cap, carry a registered member with
   *                                 the wrong JSON type, or carry a null element in a string array.
   */
  public static OpenIDConnectConfiguration fromJSON(byte[] json, JSONParserConfig config) {
    Objects.requireNonNull(config, "config");
    try {
      return JSONBridge.parse(json, config, new OpenIDConnectConfigurationJSON());
    } catch (IllegalArgumentException e) {
      // The builder rejected a value the typed parse accepted, so report it as the parse failure it is.
      throw new JSONProcessingException(e.getMessage(), e);
    }
  }

  private static List<String> immutableCopy(String name, List<String> list) {
    if (list == null) {
      return null;
    }

    // Immutable lists throw on contains(null), so look at each element instead.
    if (list.stream().anyMatch(Objects::isNull)) {
      throw new IllegalArgumentException("OpenID Connect metadata [" + name + "] must be an array of strings");
    }

    return List.copyOf(list);
  }

  private static void putIfPresent(Map<String, Object> out, String key, Object value) {
    if (value != null) out.put(key, value);
  }

  public List<String> acrValuesSupported() {
    return acrValuesSupported;
  }

  public String authorizationEndpoint() {
    return authorizationEndpoint;
  }

  public List<String> claimsSupported() {
    return claimsSupported;
  }

  public List<String> codeChallengeMethodsSupported() {
    return codeChallengeMethodsSupported;
  }

  public String endSessionEndpoint() {
    return endSessionEndpoint;
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof OpenIDConnectConfiguration that)) return false;
    return Objects.equals(acrValuesSupported, that.acrValuesSupported)
        && Objects.equals(authorizationEndpoint, that.authorizationEndpoint)
        && Objects.equals(claimsSupported, that.claimsSupported)
        && Objects.equals(codeChallengeMethodsSupported, that.codeChallengeMethodsSupported)
        && Objects.equals(endSessionEndpoint, that.endSessionEndpoint)
        && Objects.equals(grantTypesSupported, that.grantTypesSupported)
        && Objects.equals(idTokenSigningAlgValuesSupported, that.idTokenSigningAlgValuesSupported)
        && Objects.equals(introspectionEndpoint, that.introspectionEndpoint)
        && Objects.equals(issuer, that.issuer)
        && Objects.equals(jwksURI, that.jwksURI)
        && Objects.equals(customMetadata, that.customMetadata)
        && Objects.equals(registrationEndpoint, that.registrationEndpoint)
        && Objects.equals(requestParameterSupported, that.requestParameterSupported)
        && Objects.equals(requestURIParameterSupported, that.requestURIParameterSupported)
        && Objects.equals(requireRequestURIRegistration, that.requireRequestURIRegistration)
        && Objects.equals(responseModesSupported, that.responseModesSupported)
        && Objects.equals(responseTypesSupported, that.responseTypesSupported)
        && Objects.equals(revocationEndpoint, that.revocationEndpoint)
        && Objects.equals(scopesSupported, that.scopesSupported)
        && Objects.equals(subjectTypesSupported, that.subjectTypesSupported)
        && Objects.equals(tokenEndpoint, that.tokenEndpoint)
        && Objects.equals(tokenEndpointAuthMethodsSupported, that.tokenEndpointAuthMethodsSupported)
        && Objects.equals(tokenEndpointAuthSigningAlgValuesSupported, that.tokenEndpointAuthSigningAlgValuesSupported)
        && Objects.equals(userinfoEndpoint, that.userinfoEndpoint);
  }

  public List<String> grantTypesSupported() {
    return grantTypesSupported;
  }

  @Override
  public int hashCode() {
    return Objects.hash(acrValuesSupported, authorizationEndpoint, claimsSupported,
        codeChallengeMethodsSupported, endSessionEndpoint, grantTypesSupported,
        idTokenSigningAlgValuesSupported, introspectionEndpoint, issuer, jwksURI,
        customMetadata, registrationEndpoint, requestParameterSupported,
        requestURIParameterSupported, requireRequestURIRegistration,
        responseModesSupported, responseTypesSupported, revocationEndpoint,
        scopesSupported, subjectTypesSupported, tokenEndpoint,
        tokenEndpointAuthMethodsSupported, tokenEndpointAuthSigningAlgValuesSupported,
        userinfoEndpoint);
  }

  public List<String> idTokenSigningAlgValuesSupported() {
    return idTokenSigningAlgValuesSupported;
  }

  public String introspectionEndpoint() {
    return introspectionEndpoint;
  }

  public String issuer() {
    return issuer;
  }

  public String jwksURI() {
    return jwksURI;
  }

  public Map<String, Object> customMetadata() {
    return customMetadata;
  }

  public String registrationEndpoint() {
    return registrationEndpoint;
  }

  public Boolean requestParameterSupported() {
    return requestParameterSupported;
  }

  public Boolean requestURIParameterSupported() {
    return requestURIParameterSupported;
  }

  public Boolean requireRequestURIRegistration() {
    return requireRequestURIRegistration;
  }

  public List<String> responseModesSupported() {
    return responseModesSupported;
  }

  public List<String> responseTypesSupported() {
    return responseTypesSupported;
  }

  public String revocationEndpoint() {
    return revocationEndpoint;
  }

  public List<String> scopesSupported() {
    return scopesSupported;
  }

  public List<String> subjectTypesSupported() {
    return subjectTypesSupported;
  }

  /**
   * Serializes this configuration to JSON via the {@code @JSON}-generated companion, matching {@link Header} and
   * {@link org.lattejava.jwt.jwks.JSONWebKey}. Typed fields are written under their snake_case names and
   * {@link #customMetadata()} entries are flattened alongside them, which is also what {@link #toSerializableMap()}
   * produces -- that method remains for callers handing a {@code Map} to their own serializer.
   */
  public String toJSON() {
    return JSONBridge.write(() -> OpenIDConnectConfigurationJSON.toJSON(this));
  }

  /**
   * Map suitable for JSON serialization. Typed fields with non-null values appear under their snake_case names; entries
   * from {@link #customMetadata()} are flattened to top-level alongside the typed fields.
   *
   * @apiNote The returned map is mutable and not shared with the {@code OpenIDConnectConfiguration} instance.
   *     Callers MUST NOT retain or mutate it — the contract is that each call returns a fresh map intended for
   *     immediate handoff to a JSON serializer. List values reference the configuration's internal unmodifiable lists
   *     directly; the JSON serializer only iterates them.
   */
  public Map<String, Object> toSerializableMap() {
    Map<String, Object> out = new LinkedHashMap<>();
    putIfPresent(out, "acr_values_supported", acrValuesSupported);
    putIfPresent(out, "authorization_endpoint", authorizationEndpoint);
    putIfPresent(out, "claims_supported", claimsSupported);
    putIfPresent(out, "code_challenge_methods_supported", codeChallengeMethodsSupported);
    putIfPresent(out, "end_session_endpoint", endSessionEndpoint);
    putIfPresent(out, "grant_types_supported", grantTypesSupported);
    putIfPresent(out, "id_token_signing_alg_values_supported", idTokenSigningAlgValuesSupported);
    putIfPresent(out, "introspection_endpoint", introspectionEndpoint);
    putIfPresent(out, "issuer", issuer);
    putIfPresent(out, "jwks_uri", jwksURI);
    putIfPresent(out, "registration_endpoint", registrationEndpoint);
    putIfPresent(out, "request_parameter_supported", requestParameterSupported);
    putIfPresent(out, "request_uri_parameter_supported", requestURIParameterSupported);
    putIfPresent(out, "require_request_uri_registration", requireRequestURIRegistration);
    putIfPresent(out, "response_modes_supported", responseModesSupported);
    putIfPresent(out, "response_types_supported", responseTypesSupported);
    putIfPresent(out, "revocation_endpoint", revocationEndpoint);
    putIfPresent(out, "scopes_supported", scopesSupported);
    putIfPresent(out, "subject_types_supported", subjectTypesSupported);
    putIfPresent(out, "token_endpoint", tokenEndpoint);
    putIfPresent(out, "token_endpoint_auth_methods_supported", tokenEndpointAuthMethodsSupported);
    putIfPresent(out, "token_endpoint_auth_signing_alg_values_supported", tokenEndpointAuthSigningAlgValuesSupported);
    putIfPresent(out, "userinfo_endpoint", userinfoEndpoint);
    for (Map.Entry<String, Object> e : customMetadata.entrySet()) {
      if (e.getValue() != null) {
        out.put(e.getKey(), e.getValue());
      }
    }
    return out;
  }

  @Override
  public String toString() {
    return toJSON();
  }

  public String tokenEndpoint() {
    return tokenEndpoint;
  }

  public List<String> tokenEndpointAuthMethodsSupported() {
    return tokenEndpointAuthMethodsSupported;
  }

  public List<String> tokenEndpointAuthSigningAlgValuesSupported() {
    return tokenEndpointAuthSigningAlgValuesSupported;
  }

  public String userinfoEndpoint() {
    return userinfoEndpoint;
  }

  /**
   * Reusable, mutable builder. Each {@link #build()} returns a fresh immutable {@link OpenIDConnectConfiguration} with
   * independent collection copies.
   */
  public static final class Builder {
    final Map<String, Object> customMetadata = new LinkedHashMap<>();
    List<String> acrValuesSupported;
    String authorizationEndpoint;
    List<String> claimsSupported;
    List<String> codeChallengeMethodsSupported;
    String endSessionEndpoint;
    List<String> grantTypesSupported;
    List<String> idTokenSigningAlgValuesSupported;
    String introspectionEndpoint;
    String issuer;
    String jwksURI;
    String registrationEndpoint;
    Boolean requestParameterSupported;
    Boolean requestURIParameterSupported;
    Boolean requireRequestURIRegistration;
    List<String> responseModesSupported;
    List<String> responseTypesSupported;
    String revocationEndpoint;
    List<String> scopesSupported;
    List<String> subjectTypesSupported;
    String tokenEndpoint;
    List<String> tokenEndpointAuthMethodsSupported;
    List<String> tokenEndpointAuthSigningAlgValuesSupported;
    String userinfoEndpoint;

    private Builder() {
    }

    public Builder acrValuesSupported(List<String> v) {
      this.acrValuesSupported = v;
      return this;
    }

    public Builder authorizationEndpoint(String v) {
      this.authorizationEndpoint = v;
      return this;
    }

    public OpenIDConnectConfiguration build() {
      return new OpenIDConnectConfiguration(this);
    }

    /**
     * Adds every entry of {@code customMetadata} through {@link #metadata(String, Object)}, so each one is validated the same way.
     */
    @JSONCatchAll
    public Builder customMetadata(Map<String, Object> customMetadata) {
      customMetadata.forEach(this::metadata);
      return this;
    }

    /**
     * Sets a metadata field by name. A registered field is type-checked and stored in its typed field, exactly as its
     * typed builder method would store it: endpoint fields and {@code issuer} take a {@code String}, the
     * {@code *_supported} lists take a {@code List} of strings, and the three flags take a {@code Boolean}. Any other
     * name is stored as custom metadata. A {@code null} value clears a registered field.
     *
     * @throws IllegalArgumentException if a registered field has the wrong type.
     */
    public Builder metadata(String name, Object value) {
      Objects.requireNonNull(name, "name");
      switch (name) {
        case "acr_values_supported" -> acrValuesSupported = strings(name, value);
        case "authorization_endpoint" -> authorizationEndpoint = string(name, value);
        case "claims_supported" -> claimsSupported = strings(name, value);
        case "code_challenge_methods_supported" -> codeChallengeMethodsSupported = strings(name, value);
        case "end_session_endpoint" -> endSessionEndpoint = string(name, value);
        case "grant_types_supported" -> grantTypesSupported = strings(name, value);
        case "id_token_signing_alg_values_supported" -> idTokenSigningAlgValuesSupported = strings(name, value);
        case "introspection_endpoint" -> introspectionEndpoint = string(name, value);
        case "issuer" -> issuer = string(name, value);
        case "jwks_uri" -> jwksURI = string(name, value);
        case "registration_endpoint" -> registrationEndpoint = string(name, value);
        case "request_parameter_supported" -> requestParameterSupported = bool(name, value);
        case "request_uri_parameter_supported" -> requestURIParameterSupported = bool(name, value);
        case "require_request_uri_registration" -> requireRequestURIRegistration = bool(name, value);
        case "response_modes_supported" -> responseModesSupported = strings(name, value);
        case "response_types_supported" -> responseTypesSupported = strings(name, value);
        case "revocation_endpoint" -> revocationEndpoint = string(name, value);
        case "scopes_supported" -> scopesSupported = strings(name, value);
        case "subject_types_supported" -> subjectTypesSupported = strings(name, value);
        case "token_endpoint" -> tokenEndpoint = string(name, value);
        case "token_endpoint_auth_methods_supported" -> tokenEndpointAuthMethodsSupported = strings(name, value);
        case "token_endpoint_auth_signing_alg_values_supported" -> tokenEndpointAuthSigningAlgValuesSupported = strings(name, value);
        case "userinfo_endpoint" -> userinfoEndpoint = string(name, value);
        default -> customMetadata.put(name, value);
      }

      return this;
    }

    public Builder claimsSupported(List<String> v) {
      this.claimsSupported = v;
      return this;
    }

    public Builder codeChallengeMethodsSupported(List<String> v) {
      this.codeChallengeMethodsSupported = v;
      return this;
    }

    public Builder endSessionEndpoint(String v) {
      this.endSessionEndpoint = v;
      return this;
    }

    public Builder grantTypesSupported(List<String> v) {
      this.grantTypesSupported = v;
      return this;
    }

    public Builder idTokenSigningAlgValuesSupported(List<String> v) {
      this.idTokenSigningAlgValuesSupported = v;
      return this;
    }

    public Builder introspectionEndpoint(String v) {
      this.introspectionEndpoint = v;
      return this;
    }

    public Builder issuer(String v) {
      this.issuer = v;
      return this;
    }

    public Builder jwksURI(String v) {
      this.jwksURI = v;
      return this;
    }

    public Builder registrationEndpoint(String v) {
      this.registrationEndpoint = v;
      return this;
    }

    public Builder requestParameterSupported(Boolean v) {
      this.requestParameterSupported = v;
      return this;
    }

    public Builder requestURIParameterSupported(Boolean v) {
      this.requestURIParameterSupported = v;
      return this;
    }

    public Builder requireRequestURIRegistration(Boolean v) {
      this.requireRequestURIRegistration = v;
      return this;
    }

    public Builder responseModesSupported(List<String> v) {
      this.responseModesSupported = v;
      return this;
    }

    public Builder responseTypesSupported(List<String> v) {
      this.responseTypesSupported = v;
      return this;
    }

    public Builder revocationEndpoint(String v) {
      this.revocationEndpoint = v;
      return this;
    }

    public Builder scopesSupported(List<String> v) {
      this.scopesSupported = v;
      return this;
    }

    public Builder subjectTypesSupported(List<String> v) {
      this.subjectTypesSupported = v;
      return this;
    }

    public Builder tokenEndpoint(String v) {
      this.tokenEndpoint = v;
      return this;
    }

    public Builder tokenEndpointAuthMethodsSupported(List<String> v) {
      this.tokenEndpointAuthMethodsSupported = v;
      return this;
    }

    public Builder tokenEndpointAuthSigningAlgValuesSupported(List<String> v) {
      this.tokenEndpointAuthSigningAlgValuesSupported = v;
      return this;
    }

    public Builder userinfoEndpoint(String v) {
      this.userinfoEndpoint = v;
      return this;
    }

    private static Boolean bool(String name, Object value) {
      if (value == null || value instanceof Boolean) {
        return (Boolean) value;
      }

      throw new IllegalArgumentException("OpenID Connect metadata [" + name + "] must be a boolean");
    }

    private static String string(String name, Object value) {
      if (value == null || value instanceof String) {
        return (String) value;
      }

      throw new IllegalArgumentException("OpenID Connect metadata [" + name + "] must be a string");
    }

    private static List<String> strings(String name, Object value) {
      if (value == null) {
        return null;
      }

      if (!(value instanceof List<?> list)) {
        throw new IllegalArgumentException("OpenID Connect metadata [" + name + "] must be an array of strings");
      }

      List<String> result = new ArrayList<>(list.size());
      for (Object element : list) {
        if (!(element instanceof String s)) {
          throw new IllegalArgumentException("OpenID Connect metadata [" + name + "] must be an array of strings");
        }

        result.add(s);
      }

      return result;
    }
  }
}
