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

import java.util.*;

import org.lattejava.json.*;
import org.lattejava.jwt.internal.JSONBridge;
import org.lattejava.jwt.internal.HeaderJSON;
import org.lattejava.jwt.internal.JSONHardening;
import org.lattejava.jwt.json.JSONParserConfig;

/**
 * JOSE Header (RFC 7515 §4) for a signed JWT (JWS). Immutable; create via {@link #builder()} or {@link #fromMap(Map)}.
 *
 * @author Daniel DeGroff
 */
@JSON
public final class Header {
  /**
   * RFC 7515 registered header parameter names.
   */
  static final Set<String> REGISTERED_PARAMETER_NAMES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
      "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit"
  )));

  private final Algorithm alg;
  private final Map<String, Object> customParameters;
  private final String kid;
  private final String typ;

  private Header(Builder b) {
    this(b, false);
  }

  // Internal constructor reachable only via {@link #adoptingFromLocalBuilder(Builder)} (adopt=true) and the
  // single-arg {@code Header(Builder)} delegator (adopt=false). When adopt=true the constructor wraps the Builder's
  // customParameters map in an unmodifiable view directly instead of copying it. The adopting path is correct only
  // when the supplied Builder is unreachable from any caller after this constructor returns; see
  // adoptingFromLocalBuilder for the invariant.
  private Header(Builder b, boolean adopt) {
    this.alg = b.alg;
    this.typ = b.typ;
    this.kid = b.kid;
    this.customParameters = b.customParameters == null || b.customParameters.isEmpty()
        ? Collections.emptyMap()
        : (adopt
           ? Collections.unmodifiableMap(b.customParameters)
           : Collections.unmodifiableMap(new LinkedHashMap<>(b.customParameters)));
  }

  // ---------- Fluent getters ----------

  /**
   * Returns a new, empty {@link Builder}.
   *
   * @return a new builder.
   */
  @JSONBuilder
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Parses a JOSE header from JSON bytes under this library's default parse caps ({@link JSONHardening#CONFIG}),
   * which reject a repeated member name outright -- a header carrying {@code alg} twice is refused rather than
   * resolved to one of the two.
   *
   * <p>Enforces the same RFC 7515 structural rules on registered parameters as {@link #fromMap(Map)}.
   *
   * @param json the UTF-8 header JSON; must be a JSON object.
   * @return the parsed header.
   * @throws JSONProcessingException if the bytes are not a JSON object or exceed a cap.
   * @throws InvalidJWTException     if {@code alg} is missing or a registered parameter has the wrong shape.
   */
  public static Header fromJSON(byte[] json) {
    return fromJSON(json, JSONHardening.CONFIG);
  }

  /**
   * Parses a JOSE header from JSON bytes under the caps a {@link JWTDecoder} was configured with. See
   * {@link #fromJSON(byte[])} for the defaults.
   *
   * @param config the caps to enforce; must not be {@code null}.
   * @throws JSONProcessingException if the bytes are not a JSON object or exceed a cap.
   * @throws InvalidJWTException     if {@code alg} is missing or a registered parameter has the wrong shape.
   */
  static Header fromJSON(byte[] json, JSONParserConfig config) {
    Objects.requireNonNull(config, "config");
    Header header;
    try {
      header = JSONBridge.parse(json, config, new HeaderJSON());
    } catch (JSONProcessingException e) {
      // Failure path only. Well-formed JSON that the typed parse rejected carries a wrong-typed parameter, which
      // fromMap names in an InvalidJWTException. Malformed JSON fails this second parse the same way it failed the first.
      fromMap(JSONBridge.parse(json, config));
      throw e;
    }

    if (header.alg == null) {
      throw new InvalidJWTException("Header [alg] is missing");
    }

    for (Map.Entry<String, Object> entry : header.customParameters.entrySet()) {
      validateRegistered(entry.getKey(), entry.getValue());
    }

    return header;
  }

  /**
   * Build a {@link Header} from a parsed JSON object map. Enforces the RFC 7515 structural rules on registered
   * parameters: {@code alg} is required and must be a string; {@code typ}, {@code kid}, {@code cty}, {@code jku},
   * {@code x5t}, {@code x5t#S256}, and {@code x5u} must be strings; {@code jwk} must be a JSON object; {@code x5c} must
   * be an array of strings; {@code crit} must be an
   * array of distinct, non-empty strings that do not name any RFC 7515 registered parameter.
   *
   * <p><strong>Aliasing note.</strong> Collection values supplied via the
   * input map (notably {@code x5c}, {@code crit}, and any custom-parameter {@code List} or {@code Map}) are stored by
   * reference rather than deep-copied. Callers that retain a mutable alias to such a value can observe their later
   * mutations through {@link #get(String)} on the returned {@link Header}. To preserve full immutability, callers must
   * not mutate the input map's collection values after this method returns. The same caveat applies to
   * {@code Builder.parameter}.</p>
   *
   * @param map the parsed header object; must not be {@code null}.
   * @return the header.
   * @throws InvalidJWTException if {@code alg} is missing or a registered parameter has the wrong shape.
   */
  public static Header fromMap(Map<String, Object> map) {
    Objects.requireNonNull(map, "map");
    Builder b = new Builder();
    // The builder defaults typ for headers being authored. A parsed header has only what the map carries.
    b.typ = null;

    Object algRaw = map.get("alg");
    if (algRaw == null) {
      throw new InvalidJWTException("Header [alg] is missing");
    }
    if (!(algRaw instanceof String algName)) {
      throw new InvalidJWTException("Header [alg] must be a String");
    }
    b.alg = Algorithm.of(algName);

    for (Map.Entry<String, Object> entry : map.entrySet()) {
      String name = entry.getKey();
      Object value = entry.getValue();
      if (value == null || "alg".equals(name)) {
        continue;
      }
      switch (name) {
        case "typ":
          if (!(value instanceof String typ)) {
            throw new InvalidJWTException("Header [typ] must be a String");
          }
          b.typ = typ;
          break;
        case "kid":
          if (!(value instanceof String kid)) {
            throw new InvalidJWTException("Header [kid] must be a String");
          }
          b.kid = kid;
          break;
        default:
          validateRegistered(name, value);
          b.customParametersForWrite().put(name, value);
          break;
      }
    }

    return adoptingFromLocalBuilder(b);
  }

  /**
   * Constructs a {@link Header} that adopts the supplied {@link Builder}'s {@code customParameters} map by reference
   * (no defensive copy), trading a {@code LinkedHashMap} allocation for an aliasing invariant the caller MUST honor.
   *
   * <p><strong>Invariant.</strong> The supplied Builder MUST be local to the caller and unreachable from any other
   * code after this method returns. Adopting a Builder that anyone else can still mutate would silently break the
   * immutability contract on the returned {@link Header} — its {@code get(String)} view would surface those
   * mutations.</p>
   *
   * <p>Today this is reachable only from {@link #fromMap(Map)}, which constructs a fresh Builder, populates it from
   * the input map, and never exposes it. New callers MUST preserve the same shape.</p>
   */
  private static Header adoptingFromLocalBuilder(Builder b) {
    return new Header(b, true);
  }

  /**
   * Structural validation of a registered parameter that this class carries as a custom parameter rather than a typed
   * field. A name that is not registered, and a {@code null} value, pass.
   */
  private static void validateRegistered(String name, Object value) {
    if (value == null) {
      return;
    }

    switch (name) {
      case "cty", "jku", "x5t", "x5t#S256", "x5u" -> {
        if (!(value instanceof String)) {
          throw new InvalidJWTException("Header [" + name + "] must be a String");
        }
      }
      case "jwk" -> {
        if (!(value instanceof Map<?, ?>)) {
          throw new InvalidJWTException("Header [jwk] must be a JSON object");
        }
      }
      case "x5c" -> {
        if (!(value instanceof List<?> x5c)) {
          throw new InvalidJWTException("Header [x5c] must be an array of strings");
        }
        for (Object element : x5c) {
          if (!(element instanceof String)) {
            throw new InvalidJWTException("Header [x5c] must be an array of strings");
          }
        }
      }
      case "crit" -> validateCrit(value);
      default -> {
      }
    }
  }

  /**
   * Structural validation of the {@code crit} header parameter. The understood-parameters check is performed by
   * {@code JWTDecoder}, not here.
   */
  private static void validateCrit(Object value) {
    if (!(value instanceof List<?> raw)) {
      throw new InvalidJWTException("Header [crit] must be a JSON array of strings");
    }
    Set<String> seen = new LinkedHashSet<>();
    for (Object element : raw) {
      if (!(element instanceof String s)) {
        throw new InvalidJWTException("Header [crit] elements must be strings");
      }
      if (s.isEmpty()) {
        throw new InvalidJWTException("Header [crit] elements must be non-empty strings");
      }
      if (!seen.add(s)) {
        throw new InvalidJWTException("Header [crit] contains duplicate entry [" + s + "]");
      }
      if (REGISTERED_PARAMETER_NAMES.contains(s)) {
        throw new InvalidJWTException("Header [crit] must not list the registered RFC 7515 parameter [" + s + "]");
      }
    }
  }

  // ---------- Custom-parameter access ----------

  /**
   * The signing algorithm declared in the {@code alg} header (RFC 7515 §4.1.1). Never null for a parsed header.
   *
   * @return the {@code alg} value.
   */
  public Algorithm alg() {
    return alg;
  }

  /**
   * The unmodifiable map of custom (non-registered) header parameters -- everything except {@code alg}, {@code typ},
   * and {@code kid}, which have typed accessors. Use {@link #parameters()} for a merged view of all parameters.
   *
   * @return the custom parameters; empty when there are none.
   */
  public Map<String, Object> customParameters() {
    return customParameters;
  }

  // ---------- equals / hashCode / toString ----------
  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof Header other)) return false;
    return Objects.equals(alg, other.alg)
        && Objects.equals(typ, other.typ)
        && Objects.equals(kid, other.kid)
        && Objects.equals(customParameters, other.customParameters);
  }

  // ---------- Maps ----------

  /**
   * Look up a header parameter by name. Standard parameters ({@code alg}, {@code typ}, {@code kid}) return the typed
   * field; any other name reads from the custom-parameters map.
   *
   * @param name the parameter name; {@code null} returns {@code null}
   * @return the parameter value, or {@code null} if absent
   */
  public Object get(String name) {
    if (name == null) {
      return null;
    }
    return switch (name) {
      case "alg" -> alg;
      case "typ" -> typ;
      case "kid" -> kid;
      default -> customParameters.get(name);
    };
  }

  /**
   * Convenience accessor that returns {@link #get(String)} coerced via {@link Object#toString()}; returns {@code null}
   * when the parameter is absent.
   *
   * @param name the parameter name; {@code null} returns {@code null}.
   * @return the parameter value as a string, or {@code null} if absent.
   */
  public String getString(String name) {
    Object value = get(name);
    return value == null ? null : value.toString();
  }

  // ---------- Factory ----------

  @Override
  public int hashCode() {
    return Objects.hash(alg, typ, kid, customParameters);
  }

  /**
   * The key identifier declared in {@code kid} (RFC 7515 §4.1.4), or null when unset.
   *
   * @return the {@code kid} value, or {@code null} when unset.
   */
  public String kid() {
    return kid;
  }

  /**
   * Return all header parameters as an unmodifiable map. Standard parameters appear with their typed values (e.g.
   * {@code alg} is an {@link Algorithm}); use {@link #toSerializableMap()} if you need JSON-ready values.
   *
   * @return an unmodifiable map of all header parameters.
   */
  public Map<String, Object> parameters() {
    Map<String, Object> merged = new LinkedHashMap<>();
    if (alg != null) merged.put("alg", alg);
    if (typ != null) merged.put("typ", typ);
    if (kid != null) merged.put("kid", kid);
    merged.putAll(customParameters);
    return Collections.unmodifiableMap(merged);
  }

  /**
   * Return a freshly allocated map suitable for JSON serialization. {@code alg} is serialized by
   * {@link Algorithm#name()}; {@code null}-valued custom parameters are omitted.
   *
   * <p>The returned map is mutable and not shared with the {@code Header} instance. Callers MUST NOT retain or mutate
   * it -- the contract is that each call returns a fresh map intended for immediate handoff to a JSON serializer.</p>
   *
   * @return a new map of the header parameters with JSON-ready values.
   */
  public Map<String, Object> toSerializableMap() {
    Map<String, Object> out = new LinkedHashMap<>();
    if (alg != null) out.put("alg", alg.name());
    if (typ != null) out.put("typ", typ);
    if (kid != null) out.put("kid", kid);
    for (Map.Entry<String, Object> e : customParameters.entrySet()) {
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

  /**
   * Serializes this header to JSON. {@code alg} is written via {@link Algorithm#toString()}, which the interface
   * requires to be the JWA name.
   *
   * @return the header as a JSON object string.
   */
  public String toJSON() {
    return JSONBridge.write(() -> HeaderJSON.toJSON(this));
  }

  byte[] toJSONBytes() {
    return JSONBridge.write(() -> HeaderJSON.toJSONBytes(this));
  }

  /**
   * The media type of the token declared in {@code typ} (RFC 7515 §4.1.9). Defaults to {@code "JWT"} on the builder
   * side; may be null on a parsed header.
   *
   * @return the {@code typ} value, or {@code null} when unset.
   */
  public String typ() {
    return typ;
  }

  /**
   * Mutable, reusable builder for {@link Header}. After {@link #build()} is called, the builder retains its state and
   * may be further modified to produce additional independent {@link Header} instances; each {@code build()} call
   * produces a fresh immutable instance with an independent copy of any collection fields.
   */
  public static final class Builder {
    private Algorithm alg;
    private Map<String, Object> customParameters;
    private String kid;
    private String typ = "JWT";

    private Builder() {
    }

    /**
     * The signing algorithm declared in the {@code alg} header (RFC 7515 §4.1.1). Never null for a parsed header;
     * required before {@link #build()} for signed JWTs.
     *
     * @param algorithm the signing algorithm.
     * @return this builder.
     */
    @JSONField(asString = true)
    public Builder alg(Algorithm algorithm) {
      this.alg = algorithm;
      return this;
    }

    /**
     * Produce an immutable {@link Header} from the builder's current state.
     *
     * @return a new header.
     */
    public Header build() {
      return new Header(this);
    }

    /**
     * The key identifier declared in {@code kid} (RFC 7515 §4.1.4), or null when unset. Passing {@code null} clears
     * it.
     *
     * @param keyId the key identifier, or {@code null} to clear it.
     * @return this builder.
     */
    public Builder kid(String keyId) {
      this.kid = keyId;
      return this;
    }

    /**
     * Adds every entry of {@code customParameters} through {@link #parameter(String, Object)}, so each one is
     * validated the same way.
     *
     * @param customParameters the parameters to add; must not be {@code null}.
     * @return this builder.
     * @throws IllegalArgumentException if a value for {@code alg}, {@code typ} or {@code kid} has the wrong type.
     */
    @JSONCatchAll
    public Builder customParameters(Map<String, Object> customParameters) {
      customParameters.forEach(this::parameter);
      return this;
    }

    /**
     * Add a custom header parameter. If {@code name} is {@code "alg"}, {@code "typ"}, or {@code "kid"}, the call is
     * routed to the corresponding typed setter:
     *
     * <ul>
     *   <li>{@code "alg"}: value must be an {@link Algorithm} or
     *       {@link IllegalArgumentException} is thrown.</li>
     *   <li>{@code "typ"} / {@code "kid"}: value must be a {@link String} or
     *       {@link IllegalArgumentException} is thrown.</li>
     * </ul>
     * <p>
     * Other names are stored in the custom-parameters map. Passing a
     * {@code null} value clears the parameter.
     *
     * @param name  the parameter name; must not be {@code null}.
     * @param value the parameter value, or {@code null} to clear the parameter.
     * @return this builder.
     * @throws IllegalArgumentException if a value for {@code alg}, {@code typ} or {@code kid} has the wrong type.
     */
    public Builder parameter(String name, Object value) {
      Objects.requireNonNull(name, "name");

      switch (name) {
        case "alg" -> {
          if (value == null) {
            this.alg = null;
            return this;
          }
          if (!(value instanceof Algorithm a)) {
            throw new IllegalArgumentException("Header [alg] must be an Algorithm instance");
          }
          this.alg = a;
          return this;
        }
        case "typ" -> {
          if (value == null) {
            this.typ = null;
            return this;
          }
          if (!(value instanceof String s)) {
            throw new IllegalArgumentException("Header [typ] must be a String");
          }
          this.typ = s;
          return this;
        }
        case "kid" -> {
          if (value == null) {
            this.kid = null;
            return this;
          }
          if (!(value instanceof String s)) {
            throw new IllegalArgumentException("Header [kid] must be a String");
          }
          this.kid = s;
          return this;
        }
      }

      if (value == null) {
        // No need to lazy-init for a remove against a still-empty map.
        if (this.customParameters != null) {
          this.customParameters.remove(name);
        }
      } else {
        customParametersForWrite().put(name, value);
      }

      return this;
    }

    /**
     * The media type of the token declared in {@code typ} (RFC 7515 §4.1.9). Defaults to {@code "JWT"} on the builder
     * side; may be null on a parsed header. Passing {@code null} clears it.
     *
     * @param type the media type, or {@code null} to clear it.
     * @return this builder.
     */
    public Builder typ(String type) {
      this.typ = type;
      return this;
    }

    private Map<String, Object> customParametersForWrite() {
      if (customParameters == null) {
        customParameters = new LinkedHashMap<>();
      }
      return customParameters;
    }
  }
}
