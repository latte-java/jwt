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
import java.nio.charset.*;
import java.time.*;
import java.util.*;
import java.util.function.*;

import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.json.JSONParserConfig;

/**
 * JSON Web Token (JWT) as defined by RFC 7519.
 *
 * <p>This type is immutable. Instances are created via the {@link #builder()}
 * fluent API or hydrated from a JSON map via {@link #fromMap(Map, Header)}.</p>
 *
 * @author Daniel DeGroff
 */
public final class JWT {
  private static final long MAX_INSTANT_SECOND_LONG = Instant.MAX.getEpochSecond();
  private static final BigInteger MAX_INSTANT_SECOND = BigInteger.valueOf(MAX_INSTANT_SECOND_LONG);
  private static final long MIN_INSTANT_SECOND_LONG = Instant.MIN.getEpochSecond();
  private static final BigInteger MIN_INSTANT_SECOND = BigInteger.valueOf(MIN_INSTANT_SECOND_LONG);
  private static final Set<String> REGISTERED_CLAIM_NAMES = new HashSet<>(Arrays.asList(
      "iss", "sub", "aud", "exp", "nbf", "iat", "jti"
  ));
  private final List<String> audience;
  private final AudienceSerialization audienceSerialization;
  private final Map<String, Object> customClaims;
  private final Instant expiresAt;
  private final Header header;
  private final String id;
  private final Instant issuedAt;
  private final String issuer;
  private final Instant notBefore;
  private final String subject;

  private JWT(Builder b) {
    this(b, false);
  }

  // Internal constructor reachable only via {@link #adoptingFromLocalBuilder(Builder)} (adopt=true) and the
  // single-arg {@code JWT(Builder)} delegator (adopt=false). When adopt=true the constructor wraps the Builder's
  // collections in unmodifiable views directly instead of copying them — saves a LinkedHashMap and an ArrayList
  // allocation per decode while preserving the public immutability contract on the resulting JWT. The adopting path
  // is correct only when the supplied Builder is unreachable from any caller after this constructor returns; see
  // adoptingFromLocalBuilder for the invariant.
  private JWT(Builder b, boolean adopt) {
    this.issuer = b.issuer;
    this.subject = b.subject;
    if (b.audience == null) {
      this.audience = Collections.emptyList();
      this.audienceSerialization = null;
    } else {
      // Defensive copy is null-permissive (preserves any null elements) by going
      // through ArrayList rather than List.copyOf, which rejects nulls.
      this.audience = adopt
          ? Collections.unmodifiableList(b.audience)
          : Collections.unmodifiableList(new ArrayList<>(b.audience));
      this.audienceSerialization = b.audienceSerialization == null
          ? AudienceSerialization.ALWAYS_ARRAY
          : b.audienceSerialization;
    }
    this.expiresAt = b.expiresAt;
    this.notBefore = b.notBefore;
    this.issuedAt = b.issuedAt;
    this.id = b.id;
    this.customClaims = b.customClaims == null || b.customClaims.isEmpty()
        ? Collections.emptyMap()
        : (adopt
           ? Collections.unmodifiableMap(b.customClaims)
           : Collections.unmodifiableMap(new LinkedHashMap<>(b.customClaims)));
    this.header = b.header;
  }

  /**
   * Returns a fresh {@link Builder} for assembling a {@link JWT} via the fluent API.
   *
   * @return a new builder.
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Decodes a JWT using the shared default {@link JWTDecoder}, resolving the {@link Verifier} via the supplied
   * {@link VerifierResolver}. Signature verification runs BEFORE payload deserialization so a malformed payload cannot
   * be observed until the signature has been validated.
   *
   * <p>Build your own decoder with {@link JWTDecoder#builder()} when you need non-default settings
   * ({@code clockSkew}, allowed algorithms, custom {@link java.time.Clock}, etc.).</p>
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param resolver   the verifier resolver; must be non-null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, VerifierResolver resolver) {
    return JWTDecoder.getDefault().decode(encodedJWT, resolver);
  }

  /**
   * Single-verifier convenience overload. Equivalent to {@code decode(encodedJWT, VerifierResolver.of(verifier))}.
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param verifier   the verifier; must be non-null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, Verifier verifier) {
    return JWTDecoder.getDefault().decode(encodedJWT, VerifierResolver.of(verifier));
  }

  /**
   * Decodes a JWT using the supplied {@link JWTDecoder} and {@link VerifierResolver}. Signature verification runs
   * BEFORE payload deserialization so a malformed payload cannot be observed until the signature has been validated.
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param decoder    the JWT decoder; must be non-null
   * @param resolver   the verifier resolver; must be non-null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, JWTDecoder decoder, VerifierResolver resolver) {
    return decoder.decode(encodedJWT, resolver);
  }

  /**
   * Single-verifier convenience overload. Equivalent to
   * {@code decode(encodedJWT, decoder, VerifierResolver.of(verifier))}.
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param decoder    the JWT decoder; must be non-null
   * @param verifier   the verifier; must be non-null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, JWTDecoder decoder, Verifier verifier) {
    return decoder.decode(encodedJWT, VerifierResolver.of(verifier));
  }

  /**
   * Decodes a JWT using the shared default {@link JWTDecoder}, with an optional post-decode validator. The validator
   * runs after signature verification and built-in time validation; implementations throw any {@link JWTException}
   * subclass to reject the token.
   *
   * <p>Build your own decoder with {@link JWTDecoder#builder()} when you need non-default settings
   * ({@code clockSkew}, allowed algorithms, custom {@link java.time.Clock}, etc.).</p>
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param resolver   the verifier resolver; must be non-null
   * @param validator  optional post-decode validator; may be null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, VerifierResolver resolver, Consumer<JWT> validator) {
    return JWTDecoder.getDefault().decode(encodedJWT, resolver, validator);
  }

  /**
   * Single-verifier convenience overload. Equivalent to
   * {@code decode(encodedJWT, VerifierResolver.of(verifier), validator)}.
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param verifier   the verifier; must be non-null
   * @param validator  optional post-decode validator; may be null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, Verifier verifier, Consumer<JWT> validator) {
    return JWTDecoder.getDefault().decode(encodedJWT, VerifierResolver.of(verifier), validator);
  }

  /**
   * Decodes a JWT using the supplied {@link JWTDecoder} and {@link VerifierResolver}, with an optional post-decode
   * validator. The validator runs after signature verification and built-in time validation; implementations throw any
   * {@link JWTException} subclass to reject the token.
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param decoder    the JWT decoder; must be non-null
   * @param resolver   the verifier resolver; must be non-null
   * @param validator  optional post-decode validator; may be null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, JWTDecoder decoder, VerifierResolver resolver, Consumer<JWT> validator) {
    return decoder.decode(encodedJWT, resolver, validator);
  }

  /**
   * Single-verifier convenience overload. Equivalent to
   * {@code decode(encodedJWT, decoder, VerifierResolver.of(verifier), validator)}.
   *
   * @param encodedJWT the compact JWS string; must be non-null
   * @param decoder    the JWT decoder; must be non-null
   * @param verifier   the verifier; must be non-null
   * @param validator  optional post-decode validator; may be null
   * @return the decoded {@link JWT}
   */
  public static JWT decode(String encodedJWT, JWTDecoder decoder, Verifier verifier, Consumer<JWT> validator) {
    return decoder.decode(encodedJWT, VerifierResolver.of(verifier), validator);
  }

  /**
   * <strong>WARNING: This method does NOT verify the JWT signature.</strong>
   * Decode only the payload claims of {@code encodedJWT} via the shared default {@link JWTDecoder}, returning the
   * parsed JSON object as a {@link Map}. See {@link JWTDecoder#decodeClaimsUnsecured(String)} for the full contract.
   *
   * @param encodedJWT the compact JWS string; must be non-null.
   * @return the unverified claims as a map.
   */
  public static Map<String, Object> decodeClaimsUnsecured(String encodedJWT) {
    return JWTDecoder.getDefault().decodeClaimsUnsecured(encodedJWT);
  }

  /**
   * <strong>WARNING: This method does NOT verify the JWT signature.</strong>
   * Decode only the header of {@code encodedJWT} via the shared default {@link JWTDecoder}. See
   * {@link JWTDecoder#decodeHeaderUnsecured(String)} for the full contract.
   *
   * @param encodedJWT the compact JWS string; must be non-null.
   * @return the unverified header.
   */
  public static Header decodeHeaderUnsecured(String encodedJWT) {
    return JWTDecoder.getDefault().decodeHeaderUnsecured(encodedJWT);
  }

  /**
   * Build a {@link JWT} from a parsed JSON object map and an already-parsed {@link Header}. Registered claims
   * ({@code iss}, {@code sub}, {@code aud}, {@code exp}, {@code nbf}, {@code iat}, {@code jti}) are validated for type;
   * all other entries are stored as custom claims.
   *
   * <p><strong>Aliasing note.</strong> Custom-claim values that are
   * {@code List} or {@code Map} instances are stored by reference rather than deep-copied. Callers that retain a
   * mutable alias to such a value can observe their later mutations through {@link #getObject(String)},
   * {@link #getMap(String)}, or {@link #getList(String)} on the returned {@link JWT}. To preserve full immutability,
   * callers must not mutate the input map's collection values after this method returns. The same caveat applies to
   * {@code Builder.claim}.</p>
   *
   * @param map    the parsed claims object; must not be {@code null}.
   * @param header the header to attach, or {@code null}.
   * @return the JWT.
   * @throws InvalidJWTException if a registered claim has the wrong type or a NumericDate is outside the range of
   *                             {@link Instant}.
   */
  public static JWT fromMap(Map<String, Object> map, Header header) {
    Objects.requireNonNull(map, "map");
    Builder b = new Builder();
    b.header = header;

    for (Map.Entry<String, Object> entry : map.entrySet()) {
      String name = entry.getKey();
      Object value = entry.getValue();
      if (value == null) {
        continue;
      }
      switch (name) {
        case "iss":
          b.issuer = expectString(name, value);
          break;
        case "sub":
          b.subject = expectString(name, value);
          break;
        case "jti":
          b.id = expectString(name, value);
          break;
        case "exp":
          b.expiresAt = expectInstant(name, value);
          break;
        case "nbf":
          b.notBefore = expectInstant(name, value);
          break;
        case "iat":
          b.issuedAt = expectInstant(name, value);
          break;
        case "aud":
          if (value instanceof String s) {
            b.audience = List.of(s);
            b.audienceSerialization = AudienceSerialization.STRING_WHEN_SINGLE;
          } else if (value instanceof List<?> raw) {
            List<String> strs = new ArrayList<>(raw.size());
            for (Object element : raw) {
              if (!(element instanceof String str)) {
                throw new InvalidJWTException("Claim [aud] must be a string or an array of strings");
              }
              strs.add(str);
            }
            b.audience = strs;
            b.audienceSerialization = AudienceSerialization.ALWAYS_ARRAY;
          } else {
            throw new InvalidJWTException("Claim [aud] must be a string or an array of strings");
          }
          break;
        default:
          b.customClaimsForWrite().put(name, value);
          break;
      }
    }

    return adoptingFromLocalBuilder(b);
  }

  /**
   * Constructs a {@link JWT} that adopts the supplied {@link Builder}'s collections by reference (no defensive copy),
   * trading a {@code LinkedHashMap} and {@code ArrayList} allocation for an aliasing invariant the caller MUST honor.
   *
   * <p><strong>Invariant.</strong> The supplied Builder MUST be local to the caller and unreachable from any other
   * code after this method returns. Adopting a Builder that anyone else can still mutate would silently break the
   * immutability contract on the returned {@link JWT} — its {@code audience()} and {@code customClaims()} views would
   * surface those mutations.</p>
   *
   * <p>Today this is reachable only from {@link #fromMap(Map, Header)}, which constructs a fresh Builder, populates
   * it from the input map, and never exposes it. New callers MUST preserve the same shape.</p>
   */
  private static JWT adoptingFromLocalBuilder(Builder b) {
    return new JWT(b, true);
  }

  private static Instant expectInstant(String name, Object value) {
    if (!(value instanceof Number n)) {
      throw new InvalidJWTException("Claim [" + name + "] must be a numeric value (NumericDate)");
    }
    // Long fast-path: NumericDate values that fit in a long arrive here as Long from a parsed
    // map; skip BigInteger materialization for them. Long.MIN/MAX are
    // wider than Instant.MIN/MAX, so the range check is still required.
    if (n instanceof Long l) {
      return expectInstant(name, l.longValue());
    }
    BigInteger asInt;
    if (n instanceof BigInteger bi) {
      asInt = bi;
    } else if (n instanceof BigDecimal bd) {
      asInt = bd.toBigInteger();
    } else {
      asInt = BigInteger.valueOf(n.longValue());
    }
    if (asInt.compareTo(MAX_INSTANT_SECOND) > 0 || asInt.compareTo(MIN_INSTANT_SECOND) < 0) {
      throw new InvalidJWTException("Claim [" + name + "] numeric value is outside the supported Instant range");
    }
    // The Instant bounds checked above fit in a long, so the conversion is exact.
    return Instant.ofEpochSecond(asInt.longValueExact());
  }

  private static Instant expectInstant(String name, long seconds) {
    if (seconds > MAX_INSTANT_SECOND_LONG || seconds < MIN_INSTANT_SECOND_LONG) {
      throw new InvalidJWTException("Claim [" + name + "] numeric value is outside the supported Instant range");
    }
    return Instant.ofEpochSecond(seconds);
  }

  private static String expectString(String name, Object value) {
    if (!(value instanceof String s)) {
      throw new InvalidJWTException("Claim [" + name + "] must be a String");
    }
    return s;
  }

  /**
   * Registered Claim {@code aud} as defined by RFC 7519 §4.1.3. Use of this claim is OPTIONAL.
   * <p>
   * The audience claim identifies the recipients that the JWT is intended for. On the wire this may be an array of
   * strings or a single string; any string values containing a {@code :} must be URIs. This accessor always returns a
   * list (empty if the claim is absent); the {@link AudienceSerialization} mode selects the serialized form and is
   * available via {@link #audienceSerialization()}.
   *
   * @return the {@code aud} values as an unmodifiable list; empty when the claim is absent.
   */
  public List<String> audience() {
    return audience;
  }

  /**
   * The {@link AudienceSerialization} mode for this JWT, or {@code null} when {@code aud} is absent.
   *
   * @return the serialization mode of {@code aud}, or {@code null} when the claim is absent.
   */
  public AudienceSerialization audienceSerialization() {
    return audienceSerialization;
  }

  /**
   * Returns all claims (registered + custom) as Java-typed values — timestamps are returned as {@link Instant}, not as
   * epoch-seconds. Suitable for callers reading claim state; for JSON serialization use {@link #toSerializableMap()}
   * which emits timestamps as NumericDate.
   *
   * @return an unmodifiable map of all claims.
   */
  public Map<String, Object> claims() {
    Map<String, Object> merged = new LinkedHashMap<>();
    if (issuer != null) merged.put("iss", issuer);
    if (subject != null) merged.put("sub", subject);
    if (!audience.isEmpty()) merged.put("aud", audience);
    if (expiresAt != null) merged.put("exp", expiresAt);
    if (notBefore != null) merged.put("nbf", notBefore);
    if (issuedAt != null) merged.put("iat", issuedAt);
    if (id != null) merged.put("jti", id);
    for (Map.Entry<String, Object> e : customClaims.entrySet()) {
      if (e.getValue() != null) {
        merged.put(e.getKey(), e.getValue());
      }
    }
    return Collections.unmodifiableMap(merged);
  }

  // ---------- Audience ----------

  /**
   * Returns true if the claim fields of this JWT equal the claim fields of the other JWT. The {@link Header} is
   * intentionally not consulted, and the {@link AudienceSerialization} mode is intentionally ignored - audience is
   * compared by list contents.
   *
   * @param other the JWT to compare with; {@code null} returns {@code false}.
   * @return {@code true} if the claims are equal.
   */
  public boolean claimsEquals(JWT other) {
    if (this == other) return true;
    if (other == null) return false;
    return Objects.equals(issuer, other.issuer)
        && Objects.equals(subject, other.subject)
        && Objects.equals(audience, other.audience)
        && Objects.equals(expiresAt, other.expiresAt)
        && Objects.equals(notBefore, other.notBefore)
        && Objects.equals(issuedAt, other.issuedAt)
        && Objects.equals(id, other.id)
        && Objects.equals(customClaims, other.customClaims);
  }

  /**
   * The unmodifiable map of custom (non-registered) claims -- everything except {@code iss}, {@code sub},
   * {@code aud}, {@code exp}, {@code nbf}, {@code iat}, and {@code jti}, which have typed accessors. Use
   * {@link #claims()} for a merged view of all claims.
   *
   * @return the custom claims; empty when there are none.
   */
  public Map<String, Object> customClaims() {
    return customClaims;
  }

  // ---------- equals / hashCode / claimsEquals / toString ----------
  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof JWT other)) return false;
    return Objects.equals(issuer, other.issuer)
        && Objects.equals(subject, other.subject)
        && Objects.equals(audience, other.audience)
        && audienceSerialization == other.audienceSerialization
        && Objects.equals(expiresAt, other.expiresAt)
        && Objects.equals(notBefore, other.notBefore)
        && Objects.equals(issuedAt, other.issuedAt)
        && Objects.equals(id, other.id)
        && Objects.equals(customClaims, other.customClaims)
        && Objects.equals(header, other.header);
  }

  /**
   * Registered Claim {@code exp} as defined by RFC 7519 §4.1.4. Use of this claim is OPTIONAL.
   * <p>
   * The expiration time claim identifies the expiration time on or after which the JWT MUST NOT be accepted for
   * processing. Serialized as NumericDate (seconds since Epoch).
   *
   * @return the {@code exp} value, or {@code null} when the claim is absent.
   */
  public Instant expiresAt() {
    return expiresAt;
  }

  // ---------- Custom-claim accessors ----------

  /*
   * The get* family looks up a claim by name (registered or custom) and
   * coerces to the requested Java type. Absent claims return null; present
   * claims of the wrong JSON type throw InvalidJWTException (or
   * ClassCastException for typed list elements).
   */

  /**
   * Look up a numeric claim as a {@link BigDecimal}. Accepts values already of type {@code BigDecimal},
   * {@code BigInteger}, or any {@link Number} (narrowed via {@code doubleValue()}). Returns {@code null} if absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public BigDecimal getBigDecimal(String name) {
    Object value = lookup(name);
    return switch (value) {
      case null -> null;
      case BigDecimal bd -> bd;
      case BigInteger bi -> new BigDecimal(bi);
      case Number n -> BigDecimal.valueOf(n.doubleValue());
      default -> throw new InvalidJWTException("Claim [" + name + "] is not a numeric value");
    };
  }

  /**
   * Look up a numeric claim as a {@link BigInteger}. Accepts values already of type {@code BigInteger},
   * {@code BigDecimal} (truncated), or any {@link Number} (narrowed via {@code longValue()}). Returns {@code null} if
   * absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public BigInteger getBigInteger(String name) {
    Object value = lookup(name);
    return switch (value) {
      case null -> null;
      case BigInteger bi -> bi;
      case BigDecimal bd -> bd.toBigInteger();
      case Number n -> BigInteger.valueOf(n.longValue());
      default -> throw new InvalidJWTException("Claim [" + name + "] is not a numeric value");
    };
  }

  /**
   * Look up a boolean claim. Returns {@code null} if absent; throws if the claim is not a JSON boolean.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON boolean.
   */
  public Boolean getBoolean(String name) {
    Object value = lookup(name);
    if (value == null) {
      return null;
    }
    if (value instanceof Boolean b) {
      return b;
    }
    throw new InvalidJWTException("Claim [" + name + "] is not a Boolean");
  }

  /**
   * Look up a numeric claim and narrow to {@code double} via {@link Number#doubleValue()}; returns {@code null} if
   * absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public Double getDouble(String name) {
    Number n = getNumber(name);
    return n == null ? null : n.doubleValue();
  }

  /**
   * Look up a numeric claim and narrow to {@code float} via {@link Number#floatValue()}; returns {@code null} if
   * absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public Float getFloat(String name) {
    Number n = getNumber(name);
    return n == null ? null : n.floatValue();
  }

  /**
   * Look up a numeric claim and narrow to {@code int} via {@link Number#intValue()}; returns {@code null} if absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public Integer getInteger(String name) {
    Number n = getNumber(name);
    return n == null ? null : n.intValue();
  }

  /**
   * Look up a claim as a raw {@link List}. Returns {@code null} if absent; throws if the claim is not a JSON array.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON array.
   */
  @SuppressWarnings("unchecked")
  public List<Object> getList(String name) {
    Object value = lookup(name);
    if (value == null) {
      return null;
    }
    if (value instanceof List) {
      return (List<Object>) value;
    }
    throw new InvalidJWTException("Claim [" + name + "] is not a List");
  }

  /**
   * Look up a claim as a list of a specific element type. Returns {@code null} if absent; throws
   * {@link ClassCastException} on the first element that is not an instance of {@code elementType}. Null elements are
   * permitted.
   *
   * @param <T>         the element type.
   * @param name        the claim name.
   * @param elementType the class every non-null element must be an instance of.
   * @return a new list of the elements, or {@code null} if the claim is absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON array.
   * @throws ClassCastException  if an element is not an instance of {@code elementType}.
   */
  public <T> List<T> getList(String name, Class<T> elementType) {
    List<Object> raw = getList(name);
    if (raw == null) {
      return null;
    }
    List<T> result = new ArrayList<>(raw.size());
    for (Object element : raw) {
      if (element != null && !elementType.isInstance(element)) {
        throw new ClassCastException("Claim [" + name + "] element is not of type [" + elementType.getName() + "]");
      }
      result.add(elementType.cast(element));
    }
    return result;
  }

  /**
   * Look up a numeric claim and narrow to {@code long} via {@link Number#longValue()}; returns {@code null} if absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public Long getLong(String name) {
    Number n = getNumber(name);
    return n == null ? null : n.longValue();
  }

  /**
   * Look up a claim as a {@link Map}. Returns {@code null} if absent; throws if the claim is not a JSON object.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON object.
   */
  @SuppressWarnings("unchecked")
  public Map<String, Object> getMap(String name) {
    Object value = lookup(name);
    if (value == null) {
      return null;
    }
    if (value instanceof Map) {
      return (Map<String, Object>) value;
    }
    throw new InvalidJWTException("Claim [" + name + "] is not a Map");
  }

  /**
   * Look up a numeric claim as a raw {@link Number}. Returns {@code null} if absent; throws if the claim is not a JSON
   * number.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON number.
   */
  public Number getNumber(String name) {
    Object value = lookup(name);
    if (value == null) {
      return null;
    }
    if (value instanceof Number n) {
      return n;
    }
    throw new InvalidJWTException("Claim [" + name + "] is not a Number");
  }

  /**
   * Look up a claim as its raw Java value (no type check). Returns {@code null} if absent.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   */
  public Object getObject(String name) {
    return lookup(name);
  }

  /**
   * Look up a claim as a {@link String}. Returns {@code null} if absent; throws if the claim is not a JSON string.
   *
   * @param name the claim name.
   * @return the claim value, or {@code null} if absent.
   * @throws InvalidJWTException if the claim is present and is not a JSON string.
   */
  public String getString(String name) {
    Object value = lookup(name);
    if (value == null) {
      return null;
    }
    if (value instanceof String s) {
      return s;
    }
    throw new InvalidJWTException("Claim [" + name + "] is not a String");
  }

  // ---------- Maps ----------

  /**
   * Returns {@code true} if {@code value} appears in the {@code aud} claim. {@code null} input returns {@code false}.
   *
   * @param value the audience to look for.
   * @return {@code true} if {@code aud} contains {@code value}.
   */
  public boolean hasAudience(String value) {
    return value != null && audience.contains(value);
  }

  @Override
  public int hashCode() {
    return Objects.hash(issuer, subject, audience, audienceSerialization, expiresAt,
        notBefore, issuedAt, id, customClaims, header);
  }

  /**
   * The decoded JWT header. This is not considered part of the JWT payload, but is attached here for caller
   * convenience.
   *
   * @return the header, or {@code null} if none was attached.
   */
  public Header header() {
    return header;
  }

  /**
   * Registered Claim {@code jti} as defined by RFC 7519 §4.1.7. Use of this claim is OPTIONAL.
   * <p>
   * The JWT ID claim provides a unique identifier for the JWT.
   *
   * @return the {@code jti} value, or {@code null} when the claim is absent.
   */
  public String id() {
    return id;
  }

  // ---------- Convenience ----------
  /**
   * Checks the {@code exp} claim against the current system time. See {@link #isExpired(Instant)}.
   *
   * @return {@code true} if this JWT has expired.
   */
  public boolean isExpired() {
    return isExpired(Instant.now(Clock.systemUTC()));
  }

  /**
   * Checks the {@code exp} claim against {@code now}. A JWT is expired when {@code now} is at or after {@code exp}
   * (RFC 7519 §4.1.4). A JWT with no {@code exp} never expires.
   *
   * @param now the instant to compare against; must be non-null when {@code exp} is present.
   * @return {@code true} if this JWT has expired.
   */
  public boolean isExpired(Instant now) {
    // RFC 7519 §4.1.4: "the expiration time on or after which the JWT MUST
    // NOT be accepted". The boundary (now == exp) is expired.
    return expiresAt != null && !expiresAt.isAfter(now);
  }

  // ---------- Factory ----------

  /**
   * Checks the {@code nbf} claim against the current system time. See {@link #isUnavailableForProcessing(Instant)}.
   *
   * @return {@code true} if this JWT is not yet valid.
   */
  public boolean isUnavailableForProcessing() {
    return isUnavailableForProcessing(Instant.now(Clock.systemUTC()));
  }

  /**
   * Checks the {@code nbf} claim against {@code now}. A JWT is unavailable for processing when {@code now} is before
   * {@code nbf} (RFC 7519 §4.1.5). A JWT with no {@code nbf} is always available.
   *
   * @param now the instant to compare against; must be non-null when {@code nbf} is present.
   * @return {@code true} if this JWT is not yet valid.
   */
  public boolean isUnavailableForProcessing(Instant now) {
    return notBefore != null && notBefore.isAfter(now);
  }

  /**
   * Registered Claim {@code iat} as defined by RFC 7519 §4.1.6. Use of this claim is OPTIONAL.
   * <p>
   * The issued at claim identifies the time at which the JWT was issued. Serialized as NumericDate (seconds since
   * Epoch).
   *
   * @return the {@code iat} value, or {@code null} when the claim is absent.
   */
  public Instant issuedAt() {
    return issuedAt;
  }

  /**
   * Registered Claim {@code iss} as defined by RFC 7519 §4.1.1. Use of this claim is OPTIONAL.
   * <p>
   * The issuer claim identifies the principal that issued the JWT. If the value contains a {@code :} it must be a URI.
   *
   * @return the {@code iss} value, or {@code null} when the claim is absent.
   */
  public String issuer() {
    return issuer;
  }

  /**
   * Registered Claim {@code nbf} as defined by RFC 7519 §4.1.5. Use of this claim is OPTIONAL.
   * <p>
   * This claim identifies the time before which the JWT MUST NOT be accepted for processing. Serialized as NumericDate
   * (seconds since Epoch).
   *
   * @return the {@code nbf} value, or {@code null} when the claim is absent.
   */
  public Instant notBefore() {
    return notBefore;
  }

  /**
   * Registered Claim {@code sub} as defined by RFC 7519 §4.1.2. Use of this claim is OPTIONAL.
   * <p>
   * The subject claim identifies the principal that is the subject of the JWT. If the value contains a {@code :} it
   * must be a URI.
   *
   * @return the {@code sub} value, or {@code null} when the claim is absent.
   */
  public String subject() {
    return subject;
  }

  /**
   * Returns a JSON-serializable view of the claims. Timestamps ({@code exp}, {@code nbf}, {@code iat}) are emitted as
   * NumericDate (epoch seconds) per RFC 7519 §2, and {@code aud} is emitted as either a single string or an array to
   * match the recorded {@link AudienceSerialization} mode.
   *
   * <p>The returned map is mutable and not shared with the {@code JWT} instance. Callers MUST NOT retain or mutate it
   * -- the contract is that each call returns a fresh map intended for immediate handoff to a JSON serializer. The
   * {@code aud} value, when present as an array, references the JWT's internal unmodifiable list directly; the JSON
   * serializer only iterates it.</p>
   *
   * @return a new map of the claims with JSON-ready values.
   */
  public Map<String, Object> toSerializableMap() {
    Map<String, Object> out = new LinkedHashMap<>();
    if (issuer != null) out.put("iss", issuer);
    if (subject != null) out.put("sub", subject);
    if (!audience.isEmpty()) {
      if (audienceSerialization == AudienceSerialization.STRING_WHEN_SINGLE && audience.size() == 1) {
        out.put("aud", audience.getFirst());
      } else {
        out.put("aud", audience);
      }
    }
    if (expiresAt != null) out.put("exp", expiresAt.getEpochSecond());
    if (notBefore != null) out.put("nbf", notBefore.getEpochSecond());
    if (issuedAt != null) out.put("iat", issuedAt.getEpochSecond());
    if (id != null) out.put("jti", id);
    for (Map.Entry<String, Object> e : customClaims.entrySet()) {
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
   * Serializes this JWT's claims to JSON, following the same {@code toJSON}/{@code fromJSON} convention as the other
   * types in this library. The {@link Header} is not part of the payload and is not written.
   *
   * <p>Timestamps ({@code exp}, {@code nbf}, {@code iat}) are written as NumericDate (epoch seconds) per RFC 7519 §2,
   * and {@code aud} as either a single string or an array to match the recorded {@link AudienceSerialization} mode.
   * That per-instance choice is why this class writes its own JSON instead of being {@code @JSON} annotated like
   * {@link Header}: a compile-time schema cannot express a value whose shape depends on runtime state.
   *
   * @return the claims as a JSON object string.
   * @throws JSONProcessingException if a custom claim holds a value that is not a JSON-natural type.
   */
  public String toJSON() {
    return new String(toJSONBytes(), StandardCharsets.UTF_8);
  }

  /**
   * Parses JWT claims from JSON bytes under this library's default parse caps, attaching {@code header} to the
   * result. The header is a separate argument because it travels in its own segment of the compact JWS, not in the
   * claims JSON.
   *
   * <p><strong>This performs no signature verification.</strong> Use {@link #decode(String, Verifier)} for a token
   * off the wire; this entry point is for claims JSON obtained by other means.
   *
   * @param json   the UTF-8 claims JSON; must be a JSON object.
   * @param header the header to attach, or {@code null}.
   * @return the JWT.
   * @throws JSONProcessingException if the bytes are not a JSON object or exceed a cap.
   * @throws InvalidJWTException     if a registered claim has the wrong JSON type.
   */
  public static JWT fromJSON(byte[] json, Header header) {
    return fromJSON(json, header, JSONHardening.CONFIG);
  }

  static JWT fromJSON(byte[] json, Header header, JSONParserConfig config) {
    return JSONBridge.parse(json, config, new ClaimsObserver(header));
  }

  byte[] toJSONBytes() {
    JSONWriter w = JSONWriter.acquire(true);
    try {
      w.beginObject();
      w.string("iss", issuer);
      w.string("sub", subject);
      if (!audience.isEmpty()) {
        if (audienceSerialization == AudienceSerialization.STRING_WHEN_SINGLE && audience.size() == 1) {
          w.string("aud", audience.getFirst());
        } else {
          w.key("aud").beginArray();
          for (String value : audience) {
            w.stringElement(value);
          }
          w.endArray();
        }
      }
      if (expiresAt != null) {
        w.integer("exp", expiresAt.getEpochSecond());
      }
      if (notBefore != null) {
        w.integer("nbf", notBefore.getEpochSecond());
      }
      if (issuedAt != null) {
        w.integer("iat", issuedAt.getEpochSecond());
      }
      w.string("jti", id);
      for (Map.Entry<String, Object> e : customClaims.entrySet()) {
        w.any(e.getKey(), e.getValue());
      }
      w.endObject();
      return w.finishBytes();
    } catch (org.lattejava.jwt.internal.JSONProcessingException e) {
      throw JSONBridge.translate(e);
    } finally {
      w.release();
    }
  }

  private Object lookup(String name) {
    if (name == null) {
      return null;
    }
    return switch (name) {
      case "iss" -> issuer;
      case "sub" -> subject;
      case "aud" -> audience.isEmpty() ? null : audience;
      case "exp" -> expiresAt;
      case "nbf" -> notBefore;
      case "iat" -> issuedAt;
      case "jti" -> id;
      default -> customClaims.get(name);
    };
  }

  /**
   * Reads a claims object from the parser straight into a {@link Builder}, with no intermediate {@code Map}. The seven
   * registered claims are matched on the raw key bytes and delivered through the int-keyed callbacks, so they cost no
   * key {@code String}; everything else is a custom claim and arrives through the {@code String}-keyed callbacks.
   *
   * <p>A JSON {@code null} is treated as an absent claim, registered or custom.</p>
   */
  private static final class ClaimsObserver implements JSONObserver<JWT> {
    private static final int AUD = 0;
    private static final int EXP = 1;
    private static final int IAT = 2;
    private static final int ISS = 3;
    private static final int JTI = 4;
    private static final int NBF = 5;
    private static final String[] NAMES = {"aud", "exp", "iat", "iss", "jti", "nbf", "sub"};
    private static final int SUB = 6;
    private final Builder b = new Builder();
    // Custom claims that arrived as JSON null. They are dropped, yet still count as seen for duplicate detection.
    private Set<String> nullClaims;

    private ClaimsObserver(Header header) {
      b.header = header;
    }

    /** The failure for a registered claim that arrived as a JSON type it cannot be read from. */
    private static InvalidJWTException mismatch(int field) {
      return switch (field) {
        case AUD -> new InvalidJWTException("Claim [aud] must be a string or an array of strings");
        case EXP, IAT, NBF -> new InvalidJWTException("Claim [" + NAMES[field] + "] must be a numeric value (NumericDate)");
        default -> new InvalidJWTException("Claim [" + NAMES[field] + "] must be a String");
      };
    }

    @Override
    public void array(int field, Object value) {
      // Only [aud] opens an array, so nothing else reaches here.
      List<?> raw = (List<?>) value;
      List<String> audience = new ArrayList<>(raw.size());
      for (Object element : raw) {
        if (!(element instanceof String s)) {
          throw mismatch(AUD);
        }
        audience.add(s);
      }
      b.audience = audience;
      b.audienceSerialization = AudienceSerialization.ALWAYS_ARRAY;
    }

    @Override
    public void array(String key, Object value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public JSONArrayObserver<?> beginArray(int field) {
      if (field != AUD) {
        throw mismatch(field);
      }
      return new AnyArrayObserver();
    }

    @Override
    public JSONArrayObserver<?> beginArray(String key) {
      return new AnyArrayObserver();
    }

    @Override
    public JSONObjectHandler beginObject(int field) {
      throw mismatch(field);
    }

    @Override
    public JSONObjectHandler beginObject(String key) {
      return new AnyObjectObserver();
    }

    @Override
    public void bigInteger(int field, BigInteger value) {
      instant(field, value);
    }

    @Override
    public void bigInteger(String key, BigInteger value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public void bool(int field, boolean value) {
      throw mismatch(field);
    }

    @Override
    public void bool(String key, boolean value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public void decimal(int field, BigDecimal value) {
      instant(field, value);
    }

    @Override
    public void decimal(String key, BigDecimal value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public int field(byte[] src, int offset, int length) {
      // Every registered claim name is three ASCII bytes.
      if (length != 3) {
        return -1;
      }
      byte second = src[offset + 1];
      byte third = src[offset + 2];
      return switch (src[offset]) {
        case 'a' -> second == 'u' && third == 'd' ? AUD : -1;
        case 'e' -> second == 'x' && third == 'p' ? EXP : -1;
        case 'i' -> second == 'a' && third == 't' ? IAT : second == 's' && third == 's' ? ISS : -1;
        case 'j' -> second == 't' && third == 'i' ? JTI : -1;
        case 'n' -> second == 'b' && third == 'f' ? NBF : -1;
        case 's' -> second == 'u' && third == 'b' ? SUB : -1;
        default -> -1;
      };
    }

    @Override
    public int fieldOf(String key) {
      return switch (key) {
        case "aud" -> AUD;
        case "exp" -> EXP;
        case "iat" -> IAT;
        case "iss" -> ISS;
        case "jti" -> JTI;
        case "nbf" -> NBF;
        case "sub" -> SUB;
        default -> -1;
      };
    }

    @Override
    public JWT finish() {
      return adoptingFromLocalBuilder(b);
    }

    @Override
    public boolean hasUnknownKey(String key) {
      return (b.customClaims != null && b.customClaims.containsKey(key)) || (nullClaims != null && nullClaims.contains(key));
    }

    @Override
    public void integer(int field, long value) {
      // Kept apart from instant(int, Object) so the common NumericDate never boxes.
      switch (field) {
        case EXP -> b.expiresAt = expectInstant("exp", value);
        case IAT -> b.issuedAt = expectInstant("iat", value);
        case NBF -> b.notBefore = expectInstant("nbf", value);
        default -> throw mismatch(field);
      }
    }

    @Override
    public void integer(String key, long value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public void nullValue(int field) {
      // A null claim is absent, and the builder starts with every claim absent. Duplicate keys are always rejected,
      // so no earlier occurrence can have set it.
    }

    @Override
    public void nullValue(String key) {
      // A null claim is absent, but the key is remembered so hasUnknownKey still sees a repeat of it.
      if (nullClaims == null) {
        nullClaims = new HashSet<>();
      }
      nullClaims.add(key);
    }

    @Override
    public void object(int field, Object value) {
      throw mismatch(field);
    }

    @Override
    public void object(String key, Object value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public void string(int field, String value) {
      switch (field) {
        case AUD -> {
          b.audience = List.of(value);
          b.audienceSerialization = AudienceSerialization.STRING_WHEN_SINGLE;
        }
        case ISS -> b.issuer = value;
        case JTI -> b.id = value;
        case SUB -> b.subject = value;
        default -> throw mismatch(field);
      }
    }

    @Override
    public void string(String key, String value) {
      b.customClaimsForWrite().put(key, value);
    }

    @Override
    public boolean tracksUnknownKeys() {
      return true;
    }

    private void instant(int field, Object value) {
      switch (field) {
        case EXP -> b.expiresAt = expectInstant("exp", value);
        case IAT -> b.issuedAt = expectInstant("iat", value);
        case NBF -> b.notBefore = expectInstant("nbf", value);
        default -> throw mismatch(field);
      }
    }
  }

  /**
   * Mutable, reusable builder for {@link JWT}. After {@link #build()} is called, the builder retains its state and may
   * be further modified to produce additional independent {@link JWT} instances; each {@code build()} call produces a
   * fresh immutable instance with an independent copy of any collection fields.
   */
  public static final class Builder {
    private List<String> audience;
    private AudienceSerialization audienceSerialization;
    private Map<String, Object> customClaims;
    private Instant expiresAt;
    private Header header;
    private String id;
    private Instant issuedAt;
    private String issuer;
    private Instant notBefore;
    private String subject;

    private Builder() {
    }

    private static Instant coerceToInstant(String name, Object value) {
      if (value instanceof Instant instant) {
        return instant;
      }
      if (value instanceof ZonedDateTime zdt) {
        return zdt.toInstant();
      }
      if (value instanceof Number n) {
        // Reduce to whole seconds without narrowing, so a value too large for a long is rejected and never wraps.
        BigInteger seconds = switch (n) {
          case BigInteger bi -> bi;
          case BigDecimal bd -> bd.toBigInteger();
          case Double d when Double.isFinite(d) -> new BigDecimal(d).toBigInteger();
          case Float f when Float.isFinite(f) -> new BigDecimal(f).toBigInteger();
          case Double d -> null;
          case Float f -> null;
          default -> BigInteger.valueOf(n.longValue());
        };

        if (seconds == null || seconds.compareTo(MAX_INSTANT_SECOND) > 0 || seconds.compareTo(MIN_INSTANT_SECOND) < 0) {
          throw new IllegalArgumentException("Claim [" + name + "] numeric value is outside the supported Instant range");
        }

        return Instant.ofEpochSecond(seconds.longValueExact());
      }
      throw new IllegalArgumentException("Claim [" + name + "] cannot be coerced to Instant from value of type [" + value.getClass().getName() + "]");
    }

    /**
     * Registered Claim {@code aud} as defined by RFC 7519 §4.1.3. Use of this claim is OPTIONAL.
     * <p>
     * The audience claim identifies the recipients that the JWT is intended for. On the wire this may be an array of
     * strings or a single string; any string values containing a {@code :} must be URIs.
     * <p>
     * This overload sets a single-element audience. Serialization defaults to
     * {@link AudienceSerialization#ALWAYS_ARRAY}; call {@link #audienceSerialization(AudienceSerialization)} to opt in
     * to {@link AudienceSerialization#STRING_WHEN_SINGLE}.
     *
     * @param audience the single audience value, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder audience(String audience) {
      this.audience = audience == null ? null : List.of(audience);
      return this;
    }

    /**
     * Registered Claim {@code aud} as defined by RFC 7519 §4.1.3. Use of this claim is OPTIONAL.
     * <p>
     * The audience claim identifies the recipients that the JWT is intended for. On the wire this may be an array of
     * strings or a single string; any string values containing a {@code :} must be URIs.
     * <p>
     * This overload sets the audience from a list. Serialization defaults to
     * {@link AudienceSerialization#ALWAYS_ARRAY}.
     *
     * @param audiences the audience values, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder audience(List<String> audiences) {
      if (audiences == null) {
        this.audience = null;
      } else {
        this.audience = new ArrayList<>(audiences);
      }
      return this;
    }

    /**
     * Override the serialization form of the {@code aud} claim. Passing {@code null} restores the builder default
     * ({@link AudienceSerialization#ALWAYS_ARRAY}). Has no effect when the audience is absent.
     *
     * @param mode the serialization mode, or {@code null} for the default.
     * @return this builder.
     */
    public Builder audienceSerialization(AudienceSerialization mode) {
      this.audienceSerialization = mode;
      return this;
    }

    /**
     * Produce an immutable {@link JWT} from the builder's current state.
     *
     * @return a new JWT.
     */
    public JWT build() {
      return new JWT(this);
    }

    /**
     * Add a claim. If the name matches a registered claim (iss, sub, aud, exp, nbf, iat, jti), the value is routed to
     * the corresponding typed setter with type coercion. A value that cannot be coerced throws
     * {@link IllegalArgumentException}. Unrecognized names are stored in {@code customClaims}.
     *
     * @param name  the claim name; must not be {@code null}.
     * @param value the claim value; a {@code null} value is ignored.
     * @return this builder.
     * @throws IllegalArgumentException if the value of a registered claim cannot be coerced to the type of that claim.
     */
    public Builder claim(String name, Object value) {
      Objects.requireNonNull(name, "name");
      if (value == null) {
        return this;
      }
      switch (name) {
        case "iss":
          if (!(value instanceof String s)) {
            throw new IllegalArgumentException("Claim [iss] must be a String");
          }
          this.issuer = s;
          return this;
        case "sub":
          if (!(value instanceof String s)) {
            throw new IllegalArgumentException("Claim [sub] must be a String");
          }
          this.subject = s;
          return this;
        case "jti":
          if (!(value instanceof String s)) {
            throw new IllegalArgumentException("Claim [jti] must be a String");
          }
          this.id = s;
          return this;
        case "exp":
          this.expiresAt = coerceToInstant("exp", value);
          return this;
        case "nbf":
          this.notBefore = coerceToInstant("nbf", value);
          return this;
        case "iat":
          this.issuedAt = coerceToInstant("iat", value);
          return this;
        case "aud":
          if (value instanceof String s) {
            return audience(s);
          }
          if (value instanceof List<?> raw) {
            List<String> strs = new ArrayList<>(raw.size());
            for (Object element : raw) {
              if (!(element instanceof String es)) {
                throw new IllegalArgumentException("Claim [aud] list elements must be Strings");
              }
              strs.add(es);
            }
            return audience(strs);
          }
          throw new IllegalArgumentException("Claim [aud] must be a String or List<String>");
        default:
          if (REGISTERED_CLAIM_NAMES.contains(name)) {
            // defensive (should not happen given the switch above)
            throw new IllegalArgumentException("Registered claim [" + name + "] not handled by Builder.claim()");
          }
          customClaimsForWrite().put(name, value);
          return this;
      }
    }

    /**
     * Registered Claim {@code exp} as defined by RFC 7519 §4.1.4. Use of this claim is OPTIONAL.
     * <p>
     * The expiration time claim identifies the expiration time on or after which the JWT MUST NOT be accepted for
     * processing. Serialized as NumericDate (seconds since Epoch).
     *
     * @param expiration the expiration time, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder expiresAt(Instant expiration) {
      this.expiresAt = expiration;
      return this;
    }

    /**
     * Registered Claim {@code exp} as defined by RFC 7519 §4.1.4. Use of this claim is OPTIONAL.
     * <p>
     * The expiration time claim identifies the expiration time on or after which the JWT MUST NOT be accepted for
     * processing. Serialized as NumericDate (seconds since Epoch).
     *
     * @param epochSeconds the expiration time in seconds since the Epoch.
     * @return this builder.
     */
    public Builder expiresAt(long epochSeconds) {
      this.expiresAt = Instant.ofEpochSecond(epochSeconds);
      return this;
    }

    /**
     * Registered Claim {@code jti} as defined by RFC 7519 §4.1.7. Use of this claim is OPTIONAL.
     * <p>
     * The JWT ID claim provides a unique identifier for the JWT.
     *
     * @param jwtId the JWT ID, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder id(String jwtId) {
      this.id = jwtId;
      return this;
    }

    /**
     * Registered Claim {@code iat} as defined by RFC 7519 §4.1.6. Use of this claim is OPTIONAL.
     * <p>
     * The issued at claim identifies the time at which the JWT was issued. Serialized as NumericDate (seconds since
     * Epoch).
     *
     * @param issuedAt the time the JWT was issued, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder issuedAt(Instant issuedAt) {
      this.issuedAt = issuedAt;
      return this;
    }

    /**
     * Registered Claim {@code iat} as defined by RFC 7519 §4.1.6. Use of this claim is OPTIONAL.
     * <p>
     * The issued at claim identifies the time at which the JWT was issued. Serialized as NumericDate (seconds since
     * Epoch).
     *
     * @param epochSeconds the time the JWT was issued in seconds since the Epoch.
     * @return this builder.
     */
    public Builder issuedAt(long epochSeconds) {
      this.issuedAt = Instant.ofEpochSecond(epochSeconds);
      return this;
    }

    /**
     * Registered Claim {@code iss} as defined by RFC 7519 §4.1.1. Use of this claim is OPTIONAL.
     * <p>
     * The issuer claim identifies the principal that issued the JWT. If the value contains a {@code :} it must be a
     * URI.
     *
     * @param issuer the issuer, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder issuer(String issuer) {
      this.issuer = issuer;
      return this;
    }

    /**
     * Registered Claim {@code nbf} as defined by RFC 7519 §4.1.5. Use of this claim is OPTIONAL.
     * <p>
     * This claim identifies the time before which the JWT MUST NOT be accepted for processing. Serialized as
     * NumericDate (seconds since Epoch).
     *
     * @param notBefore the time before which the JWT is not valid, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder notBefore(Instant notBefore) {
      this.notBefore = notBefore;
      return this;
    }

    /**
     * Registered Claim {@code nbf} as defined by RFC 7519 §4.1.5. Use of this claim is OPTIONAL.
     * <p>
     * This claim identifies the time before which the JWT MUST NOT be accepted for processing. Serialized as
     * NumericDate (seconds since Epoch).
     *
     * @param epochSeconds the time before which the JWT is not valid in seconds since the Epoch.
     * @return this builder.
     */
    public Builder notBefore(long epochSeconds) {
      this.notBefore = Instant.ofEpochSecond(epochSeconds);
      return this;
    }

    /**
     * Registered Claim {@code sub} as defined by RFC 7519 §4.1.2. Use of this claim is OPTIONAL.
     * <p>
     * The subject claim identifies the principal that is the subject of the JWT. If the value contains a {@code :} it
     * must be a URI.
     *
     * @param subject the subject, or {@code null} to clear the claim.
     * @return this builder.
     */
    public Builder subject(String subject) {
      this.subject = subject;
      return this;
    }

    private Map<String, Object> customClaimsForWrite() {
      if (customClaims == null) {
        customClaims = new LinkedHashMap<>();
      }
      return customClaims;
    }
  }
}
