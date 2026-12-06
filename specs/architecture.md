# JWT Library Architecture

**Date:** 2026-04-10
**Updated:** 2026-04-22 (fold durable house rules from the exception-hygiene and builder-pattern plans into this spec -- new §11 subsections for message style, cause chaining, CCE-vs-InvalidJWTException, MessageSanitizer, semantic exceptions; new §16 for builder pattern conventions, `from(X)` naming, JWK wire-form mapping, license headers, and test comment placement)
**Updated:** 2026-04-21 (review pass 4 -- explicit ECDSA DER↔JOSE conversion contract in §6; explicit RSASSA-PSS `PSSParameterSpec` contract in §6; EC public-key on-curve validation contract in §6; Signer/Verifier thread-safety contract in §6; JDK 17+ baseline note closes CVE-2022-21449 "psychic signature" question; segment-count rule rewritten to match RFC 7519 §6.1 unsecured wire form; `maxNumberLength=1000` added to decoder config to cap parse-time BigInteger/BigDecimal DoS per Jackson 2.15+ convention; `expectedAlgorithms` internally keyed by `name()` to tolerate custom `Algorithm` implementations that don't honor the equals/hashCode contract; `claimsEquals` is now audience-wire-form insensitive; numeric `exp`/`nbf`/`iat` outside `Instant` bounds rejected with `InvalidJWTException`; `jku`/`x5u`/`jwk` never dereferenced by the library; `JSONWebKeySetHelper` gains `maxResponseBytes=1 MiB` and `maxRedirects=3` defaults; `b64` dropped as `crit` example in favor of the existing Open Banking URN)
**Updated:** 2026-04-21 (review pass 3 -- accept empty `crit: []` to match jjwt/jose4j/nimbus/auth0; RFC 8259 §4 citation for duplicate-key rule; JDK 16 correction for secp256k1 removal; RFC 7515 §4.1.9 + RFC 2045 §5.1 citation for `typ` case-insensitivity; `maxInputBytes` / `maxNestingDepth` / `allowDuplicateJSONKeys` aligned with Jackson convention; `decodeUnsecured` pre-parsing defenses made explicit; split `Signers`/`Verifiers` factories into `forHMAC` / `forAsymmetric`; added `hasAudience(String)` helper and `claimsEquals()`; `VerifierResolver.byKid` no-kid behavior documented; clock builder javadoc strengthened)
**Scope:** Full library -- JWT core, JWK, OAuth2 metadata, PEM/DER enhancements. JWE (JSON Web Encryption, RFC 7516) is out of scope.
**License:** All new files use the MIT license.

## Design Goals

1. **Zero required dependencies.** Ship a built-in JSON parser. No Jackson, no Gson, nothing.
2. **Bring your own JSON.** A `JSONProcessor` strategy interface lets users plug in Jackson/Gson/etc.
3. **Spec-aligned types.** Time claims (`exp`, `nbf`, `iat`) use `Instant` instead of `ZonedDateTime`. No custom serializers needed.
4. **Performance.** The Map-based serialization path avoids reflection overhead. The built-in parser targets competitive performance with Jackson for small payloads (JWT-sized).
5. **Extensibility.** Algorithm as an interface (not enum). Strategy pattern for JSON. Clean builder APIs.
6. **Immutable models.** JWT and Header are immutable, built via builders. Built instances are thread-safe by construction. Builders are reusable -- calling `build()` produces an independent instance, and the builder remains valid for further modification and rebuilding -- but builders themselves are not thread-safe and should not be shared across threads.
7. **No private JDK classes.** Eliminate all use of `sun.*`, `com.sun.*`, and `jdk.internal.*` in production code. X.509 certificate parsing and generation uses our own DER encoder/decoder.

## Architecture Overview

```
┌──────────────────────────────────────────────────┐
│                   User Code                      │
│  JWT.builder().subject("u").expiresAt(i).build() │
│  encoder.encode(jwt, signer)                     │
│  decoder.decode(token, verifier)                 │
└──────────┬──────────────────────┬────────────────┘
           │                      │
     ┌─────▼─────┐         ┌─────▼─────┐
     │ JWTEncoder│         │ JWTDecoder│
     └─────┬─────┘         └─────┬─────┘
           │                      │
     ┌─────▼──────────────────────▼─────┐
     │         JSONProcessor            │
     │  serialize(Map) / deserialize()  │
     └─────┬──────────────────────┬─────┘
           │                      │
  ┌────────▼────────┐   ┌────────▼────────┐
  │ LatteJSONProc.  │   │ User-provided   │
  │ (built-in,      │   │ (Jackson, Gson, │
  │  zero-dep)      │   │  etc.)          │
  └─────────────────┘   └─────────────────┘
```

## 1. Algorithm (Interface)

Replaces the current `Algorithm` enum. Extensible for custom algorithms.

```java
public interface Algorithm {
    /**
     * The JWA (JSON Web Algorithm) identifier as registered in the
     * IANA "JSON Web Signature and Encryption Algorithms" registry.
     * This is the value used in the JWT header "alg" parameter.
     *
     * <p>Examples: {@code "RS256"}, {@code "ES384"}, {@code "Ed25519"}</p>
     *
     * <p>This is <em>not</em> the JCA (Java Cryptography Architecture) algorithm
     * string (e.g., {@code "SHA256withRSA"}). JCA strings are internal to each
     * Signer/Verifier implementation and are not exposed by this interface.</p>
     *
     * @return the JWA algorithm name
     */
    String name();

    // Standard constants
    Algorithm HS256 = new StandardAlgorithm("HS256");
    Algorithm HS384 = new StandardAlgorithm("HS384");
    Algorithm HS512 = new StandardAlgorithm("HS512");
    Algorithm RS256 = new StandardAlgorithm("RS256");
    Algorithm RS384 = new StandardAlgorithm("RS384");
    Algorithm RS512 = new StandardAlgorithm("RS512");
    Algorithm PS256 = new StandardAlgorithm("PS256");
    Algorithm PS384 = new StandardAlgorithm("PS384");
    Algorithm PS512 = new StandardAlgorithm("PS512");
    Algorithm ES256 = new StandardAlgorithm("ES256");
    Algorithm ES384 = new StandardAlgorithm("ES384");
    Algorithm ES512 = new StandardAlgorithm("ES512");
    Algorithm Ed25519 = new StandardAlgorithm("Ed25519");
    Algorithm Ed448  = new StandardAlgorithm("Ed448");
    Algorithm ES256K = new StandardAlgorithm("ES256K");
    Algorithm ML_DSA_44 = new StandardAlgorithm("ML-DSA-44");
    Algorithm ML_DSA_65 = new StandardAlgorithm("ML-DSA-65");
    Algorithm ML_DSA_87 = new StandardAlgorithm("ML-DSA-87");

    /**
     * Look up by JWA name. Returns the pre-built standard constant if the name matches
     * one of the 18 standard algorithms (enabling {@code ==} comparison for standard
     * algorithms). Returns a new instance for unrecognized names.
     */
    static Algorithm of(String name) { ... }
}
```

`StandardAlgorithm` is a package-private class with `equals`/`hashCode` based on `name()`.

The `Algorithm` interface is purely the JWA identifier for the header -- it carries no crypto configuration. Each Signer/Verifier implementation internally maps the JWA name to the appropriate JCA algorithm string (e.g., `RS256` → `"SHA256withRSA"`, `HS256` → `"HmacSHA256"`). This separation is intentional: the JCA string is a Java platform implementation detail, while the JWA name is the wire-format identifier that appears in JWT headers. Users interact with JWA names; the JCA mapping is an internal concern.

Custom algorithms: `Algorithm.of("MY_ALG")` or implement the interface directly.

### Algorithm Identity

`Algorithm.of(name)` returns the pre-built constant for standard algorithms, so `==` works:

```java
Algorithm.of("RS256") == Algorithm.RS256  // true -- same reference
Algorithm.of("MY_ALG") == Algorithm.of("MY_ALG")  // false -- different instances
Algorithm.of("MY_ALG").equals(Algorithm.of("MY_ALG"))  // true -- equals uses name()
```

For non-standard algorithms, use `.equals()`. Since `Algorithm` is no longer an enum, `switch` statements require `algorithm.name()`:

```java
switch (algorithm.name()) {
    case "RS256": ...
    case "ES256": ...
}
```

### Case Sensitivity

`Algorithm.of()` performs an exact-case lookup against the standard constants. `Algorithm.of("rs256")` produces a non-standard instance with `name() == "rs256"` -- it does **not** match `Algorithm.RS256`. No built-in verifier's `canVerify()` returns true for mis-cased variants, so tokens with lowercase/mixed-case `alg` values are rejected with `MissingVerifierException`. This matches RFC 7515 §4.1.1's case-sensitive treatment of registered header parameter values.

The same rule applies to `KeyType.of()`.

### Security: the "none" algorithm

No special `Algorithm.NONE` constant is defined. `Algorithm.of("none")` creates a normal instance. This is safe by design: the decoder always requires a verifier where `canVerify(algorithm)` returns true. Since no built-in verifier handles "none", the decoder throws `MissingVerifierException`. An attacker cannot exploit `alg: none` unless the application explicitly creates a verifier for it.

For decoding unsigned JWTs (e.g., inspecting claims without verification), see `JWTDecoder.decodeUnsecured()` in [Section 5](#5-encoder--decoder).

### EdDSA: Fully-Specified Algorithm Identifiers (RFC 9864)

Per [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) (October 2025), the polymorphic `"EdDSA"` algorithm identifier is **deprecated** in the IANA JOSE registry. The fully-specified replacements are `"Ed25519"` and `"Ed448"`, which this library uses as the standard constants.

No `Algorithm.EdDSA` constant is defined. If a token arrives with `"alg": "EdDSA"` in the header, `Algorithm.of("EdDSA")` creates a non-standard instance. No built-in verifier's `canVerify()` will match it, and the decoder throws `MissingVerifierException`. Users who need to handle legacy `"EdDSA"` tokens can build a custom verifier that accepts it -- that is an application-level decision, not a library concern.

The signers always emit the fully-specified identifier (`"Ed25519"` or `"Ed448"`) in the JWT header.

**Handling legacy `"EdDSA"` tokens:** The library architecture supports this without any built-in changes. A user who receives tokens with `"alg": "EdDSA"` can wrap their Ed25519 verifier to accept the legacy identifier:

```java
Verifier legacyEdDSA = new Verifier() {
    private final EdDSAVerifier delegate = new EdDSAVerifier(publicKey);

    public boolean canVerify(Algorithm algorithm) {
        return "EdDSA".equals(algorithm.name()) || delegate.canVerify(algorithm);
    }

    public void verify(byte[] message, byte[] signature) {
        delegate.verify(message, signature);
    }
};
```

This is an application-level decision because the old `"EdDSA"` identifier is polymorphic -- it could mean Ed25519 or Ed448. The application knows which curve to expect; the library does not.

### Algorithms with Runtime JCE Provider Requirements

Several standard algorithms depend on JCE provider support that may not be present in every JDK:

| Algorithm | Requirement | Failure mode if unsupported |
|-----------|-------------|-----------------------------|
| `Ed25519` | JDK 15+ `SunEC` (JEP 339), or BouncyCastle on JDK 8/11 | `NoSuchAlgorithmException` at sign/verify time |
| `Ed448` | JDK 15+ `SunEC` (JEP 339) — SHAKE256 is used internally by `SunEC`'s Ed448 implementation and does not need separate registration. BouncyCastle required on JDK 8/11. | `NoSuchAlgorithmException` at sign/verify time |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | JDK 24+ `SUN` (JEP 497) or another FIPS 204 provider. BC-FIPS 2.1.2 does not provide ML-DSA, so the FIPS test pass still runs it on `SUN`. | `NoSuchAlgorithmException` at sign/verify time, and at JWK/PEM key construction through `KeyFactory` |
| `ES256K` | BouncyCastle on JDK 16+ (Oracle [removed `secp256k1`](https://bugs.openjdk.org/browse/JDK-8251547) from `SunEC` in JDK 16; JDK 15 disabled it by default but it was still reachable via configuration) | `NoSuchAlgorithmException` or `InvalidAlgorithmParameterException` at sign/verify time |

The library does not probe for provider availability at construction time. Signers and verifiers for these algorithms are constructable on any JDK; the first sign/verify call fails with a clear `NoSuchAlgorithmException` (propagated as `JWTSigningException` / `JWTVerifierException`) if the required provider is missing. This matches the standard JCE failure pattern and keeps the library dependency-free.

**Note on OIDC `at_hash`/`c_hash` for Ed448:** OIDC `at_hash`/`c_hash` for Ed448 requires SHAKE256, which stock `SunEC` does *not* register as a public `MessageDigest` service (even on JDK 15+, where Ed448 sign/verify works out of the box because `SunEC` uses its internal package-private SHAKE256). The library ships a bundled FIPS 202 SHAKE256 implementation for zero-dependency operation but **prefers a JCE-registered SHAKE256 provider when one is available** (e.g., BouncyCastle or BC-FIPS) so that FIPS-mode deployments keep `at_hash`/`c_hash` inside the validated cryptographic module. See §10 "Internal SHAKE256 Implementation" for the provider-preference probe, caching, and self-test rules. `OpenIDConnect.generate_hash` calls the internal helper for the Ed448 branch and continues to use `MessageDigest.getInstance` for the SHA-2 branches.

`ES256K` is included as a standard constant because:
- It is registered in the IANA JOSE algorithm registry (RFC 8812).
- It is actively used in decentralized identity (DID), verifiable credentials, and cryptocurrency/web3 contexts.
- Omitting it would force users to implement a redundant `Signer`/`Verifier` that duplicates the existing `ECSigner`/`ECVerifier` logic — the only difference is the curve encoded in the key.
- The failure mode for users without provider support is clean and actionable.

## 2. JWT (Immutable + Builder)

```java
public class JWT {
    // Registered claims -- long English names, spec-aligned types
    private final String issuer;          // "iss"
    private final String subject;         // "sub"
    private final List<String> audience;  // "aud": always stored as List, serialization mode preserved via audienceSerialization
    private final AudienceSerialization audienceSerialization;  // ALWAYS_ARRAY (default) or STRING_WHEN_SINGLE
    private final Instant expiresAt;      // "exp"
    private final Instant notBefore;      // "nbf"
    private final Instant issuedAt;       // "iat"
    private final String id;              // "jti"
    private final Map<String, Object> customClaims;

    // Header -- populated on decode, not serialized with claims
    private final Header header;

    // --- Fluent getters (no "get" prefix, long English names) ---
    public String issuer() { ... }
    public String subject() { ... }
    public Instant expiresAt() { ... }
    public Instant notBefore() { ... }
    public Instant issuedAt() { ... }
    public String id() { ... }
    public Header header() { ... }

    // --- Audience accessors ---
    /**
     * Returns the audience claim as a list. If the JWT was built or decoded with
     * a single-string audience, returns a single-element list. If the JWT had no
     * audience, returns an empty list (never null).
     *
     * <p>On serialization, the form follows the {@link AudienceSerialization}
     * mode recorded on the JWT (default {@code ALWAYS_ARRAY}). For decoded
     * JWTs the mode mirrors the parsed wire shape so a re-encode round-trips
     * the original JSON form.</p>
     */
    public List<String> audience() { ... }

    /**
     * The {@link AudienceSerialization} mode used by {@link #toSerializableMap()}
     * for this JWT (or {@code null} if the audience is absent).
     */
    public AudienceSerialization audienceSerialization() { ... }

    /**
     * Returns {@code true} if the given value appears in the audience list.
     * Equivalent to {@code audience().contains(value)}, but reads as a
     * single-line authorization check at the call site:
     *
     * <pre>{@code
     *   if (!jwt.hasAudience("my-service")) {
     *       throw new InvalidJWTException("Token not for this service");
     *   }
     * }</pre>
     *
     * <p>This helper is novel to this library -- none of jjwt, nimbus-jose-jwt,
     * auth0 java-jwt, or jose4j expose a membership test on audience. jose4j
     * has {@code hasAudience()} but it is a presence test, not a membership
     * test. We believe the membership check is the dominant real-world use
     * case and deserves a direct API.</p>
     *
     * @param value the expected audience value; a {@code null} value returns {@code false}
     */
    public boolean hasAudience(String value) { ... }

    // --- Custom claim accessors ---
    // These look up by name, checking registered claims first, then customClaims.
    // Typed accessors convert from the underlying BigInteger/BigDecimal
    // representation as needed. If the value cannot be cast or converted to the
    // requested type, a ClassCastException is thrown.
    public String getString(String name) { ... }
    public Integer getInteger(String name) { ... }
    public Long getLong(String name) { ... }
    public Float getFloat(String name) { ... }
    public Double getDouble(String name) { ... }
    public Boolean getBoolean(String name) { ... }
    public BigDecimal getBigDecimal(String name) { ... }
    public BigInteger getBigInteger(String name) { ... }
    public Number getNumber(String name) { ... }
    public Object getObject(String name) { ... }
    public Map<String, Object> getMap(String name) { ... }

    // --- List accessors ---
    /** Returns the list value for the given claim name, or null. Elements are untyped. */
    public List<Object> getList(String name) { ... }
    /**
     * Returns the list value for the given claim name with element type checking.
     * Each element is cast to the specified type; throws ClassCastException if any
     * element does not match.
     */
    public <T> List<T> getList(String name, Class<T> elementType) { ... }

    // --- Maps ---
    /** All claims (registered + custom) merged, with raw Java types (Instant, etc.). */
    public Map<String, Object> claims() { ... }

    /** All claims with JSON-safe values (Instant -> epoch seconds). Ready for serialization. */
    public Map<String, Object> toSerializableMap() { ... }

    // --- Convenience ---
    public boolean isExpired() { ... }
    public boolean isExpired(Instant now) { ... }
    public boolean isUnavailableForProcessing() { ... }
    public boolean isUnavailableForProcessing(Instant now) { ... }

    // --- Factory ---
    /** Hydrate a JWT from a deserialized map (used by decoder). */
    public static JWT fromMap(Map<String, Object> map, Header header) { ... }

    // --- equals / hashCode / claimsEquals / toString ---
    // equals/hashCode include BOTH the claim fields AND the header. A JWT built
    // via the Builder (header is null or has no signing metadata) is NOT equal
    // to a decoded JWT (which has a populated header) even if the claim fields
    // match. This is the strict interpretation and matches caller intuition
    // ("if I decoded a signed JWT, equality should include what I know about
    // how it was signed"). For claim-only comparison, use claimsEquals().
    //
    // Rationale for the choice: none of jjwt, nimbus-jose-jwt, auth0 java-jwt,
    // or jose4j override equals() on their JWT/claims types meaningfully
    // (jjwt's DefaultClaims inherits Map.equals, the others use Object identity).
    // So there is no prior art to align with -- we make the most defensible
    // choice and expose the other shape via a named method.
    //
    // toString() uses the built-in LatteJSONProcessor for JSON pretty-print.
    // This output is for debugging/logging; use JWTEncoder for wire-format serialization.
    // toString() does not depend on JWTConfig or any user-provided JSONProcessor.

    /**
     * Returns true if the claim fields of this JWT equal the claim fields of
     * the other JWT. The Header is intentionally NOT consulted -- this is the
     * claims-only comparison.
     *
     * <p>Audience is compared by list contents (order-sensitive). The
     * {@link AudienceSerialization} mode is <strong>not</strong> consulted: a
     * JWT decoded from {@code aud: "foo"} (STRING_WHEN_SINGLE) and a JWT
     * built with {@code aud: ["foo"]} (ALWAYS_ARRAY) are {@code claimsEquals}-equal.
     * This matches caller intuition that "same claims" should not care about
     * the JSON framing of a semantically-identical value. {@link #equals(Object)}
     * remains strict and considers both Header and serialization mode -- use it
     * when byte-level round-trip fidelity matters.</p>
     *
     * <p>Useful when comparing a Builder-constructed JWT (no signing metadata)
     * against a decoded JWT (with Header populated) to assert that the claim
     * set round-tripped through encoding / decoding unchanged. This is the
     * shape used in most library-internal tests.</p>
     */
    public boolean claimsEquals(JWT other) { ... }

    public static Builder builder() { return new Builder(); }

    public static class Builder {
        public Builder issuer(String issuer) { ... }
        public Builder subject(String subject) { ... }
        public Builder audience(String audience) { ... }
        public Builder audience(List<String> audiences) { ... }
        public Builder expiresAt(Instant expiration) { ... }
        public Builder expiresAt(long epochSeconds) { ... }
        public Builder notBefore(Instant notBefore) { ... }
        public Builder notBefore(long epochSeconds) { ... }
        public Builder issuedAt(Instant issuedAt) { ... }
        public Builder issuedAt(long epochSeconds) { ... }
        public Builder id(String jwtId) { ... }

        /**
         * Add a claim. If the name matches a registered claim (iss, sub, aud, exp,
         * nbf, iat, jti), the value is routed to the corresponding typed field with
         * type coercion (see table below). Throws IllegalArgumentException if the
         * value cannot be coerced to the registered claim's type. Unrecognized names
         * are stored in customClaims. A registered claim name can never collide with
         * customClaims.
         */
        public Builder claim(String name, Object value) { ... }

        public JWT build() { ... }
    }
}
```

### Builder.claim() Coercion Rules

When `claim(name, value)` is called with a registered claim name, the value is coerced to the target type:

| Claim name | Target type | Accepted value types | Coercion |
|------------|------------|---------------------|----------|
| `iss`, `sub`, `jti` | `String` | `String` | Direct assignment |
| `iss`, `sub`, `jti` | `String` | Any other type | `IllegalArgumentException` |
| `exp`, `nbf`, `iat` | `Instant` | `Instant` | Direct assignment |
| `exp`, `nbf`, `iat` | `Instant` | `Number` (Long, Integer, BigInteger, BigDecimal, Double) | `Instant.ofEpochSecond(value.longValue())` |
| `exp`, `nbf`, `iat` | `Instant` | `ZonedDateTime` | `value.toInstant()` |
| `exp`, `nbf`, `iat` | `Instant` | Any other type | `IllegalArgumentException` |
| `aud` | `List<String>` | `String` | Stored as single-element `List`. Serialization defaults to `ALWAYS_ARRAY`; opt in to `STRING_WHEN_SINGLE` via `audienceSerialization(...)`. |
| `aud` | `List<String>` | `List<String>` | Stored as `List`. Serialization defaults to `ALWAYS_ARRAY`. |
| `aud` | `List<String>` | Any other type | `IllegalArgumentException` |

Unrecognized claim names are stored as-is in `customClaims` with no type coercion.

```java
// These are equivalent:
JWT.builder().expiresAt(Instant.ofEpochSecond(1700000000)).build();
JWT.builder().claim("exp", 1700000000L).build();
JWT.builder().claim("exp", Instant.ofEpochSecond(1700000000)).build();
```

### Audience Handling

The `aud` claim is always exposed to callers as `List<String>`. The public enum `AudienceSerialization` controls which JSON shape `toSerializableMap()` emits:

- `ALWAYS_ARRAY` (builder default) -> always serialized as a JSON array, even for a single-element audience.
- `STRING_WHEN_SINGLE` -> serialized as a single JSON string when the audience list has exactly one element; as a JSON array otherwise.

Builder behavior:

- `builder.audience("single")` -> stored as `["single"]`; default `ALWAYS_ARRAY` serializes as `"aud": ["single"]`.
- `builder.audience("single").audienceSerialization(STRING_WHEN_SINGLE)` -> serializes as `"aud": "single"`.
- `builder.audience(List.of("single"))` -> stored as `["single"]`; default `ALWAYS_ARRAY` serializes as `"aud": ["single"]`.
- `builder.audience(List.of("a", "b"))` -> stored as `["a", "b"]`; `ALWAYS_ARRAY` and `STRING_WHEN_SINGLE` both serialize as `"aud": ["a", "b"]` (multi-element always serializes as array).

The `ALWAYS_ARRAY` default is deliberate: if the serialized shape depended on how the caller supplied the value (`audience("x")` vs `audience(List.of("x"))`), downstream consumers could see the wire form flip at runtime based on call paths the author did not think about. A single-element JSON array is accepted by every spec-compliant peer; callers with a specific interop requirement opt in to `STRING_WHEN_SINGLE` explicitly.

On deserialization, `fromMap()` infers the serialization mode from the parsed JSON shape so a decode/encode round-trip preserves the original form: a JSON string input sets the mode to `STRING_WHEN_SINGLE`, a JSON array input sets the mode to `ALWAYS_ARRAY`.

RFC 7519 §4.1.3 permits either form on the wire, and the audience list does not require unique values (the RFC does not mandate uniqueness). We preserve duplicates and order.

Rationale for always returning `List<String>`: matches auth0 java-jwt and Nimbus, eliminates the caller-side "is it a string or a list?" branching, and makes the common case (checking for membership) a one-liner: `jwt.audience().contains("my-service")`.

The map returned by `claims()` always carries `aud` as a `List<String>` (consistent with the `audience()` accessor) whenever present. The `AudienceSerialization` mode is only consulted by `toSerializableMap()` to pick the serialized shape -- it is not surfaced through `claims()`.

### fromMap() Shape Validation

`JWT.fromMap()` validates the JSON shape of every registered claim. Mismatches throw `InvalidJWTException` -- the library does not attempt silent coercion (matches the behavior of jjwt, nimbus-jose-jwt, and auth0 java-jwt, all of which reject wrong-shape registered claims):

| Claim | Required JSON shape | Notes |
|-------|--------------------|-------|
| `iss`, `sub`, `jti` | string | Non-string throws `InvalidJWTException` |
| `exp`, `nbf`, `iat` | number (any `Number` subtype: Long, Integer, BigInteger, BigDecimal, Double) | Converted to `Instant` via `longValue()`. Non-numeric throws `InvalidJWTException`. Values outside `[Instant.MIN.getEpochSecond(), Instant.MAX.getEpochSecond()]` (±31556889864403199 seconds, roughly ±1 billion years) throw `InvalidJWTException` -- rejects nonsensical magnitudes before `longValue()` silently truncates. `BigInteger` / `BigDecimal` values whose integer part exceeds `Long.MAX_VALUE` are detected via `BigInteger.compareTo(BigInteger.valueOf(Long.MAX_VALUE))` before any narrowing conversion. |
| `aud` | string OR array of strings | Any other shape (object, number, boolean, mixed-type array) throws `InvalidJWTException` |
| Custom / unknown | any | Passed through as-is from the JSON processor into `customClaims` |

`Header.fromMap()` applies the same rule to header parameters: `alg`, `typ`, `kid`, `cty`, `x5t`, `x5t#S256`, `x5u` must be strings if present; `x5c` must be an array of strings; `crit` must be an array of strings (see §3 "Critical Header Parameter" for full `crit` structural rules). Custom parameters pass through unchanged.

### NumericDate Fractional Seconds

RFC 7519 §2 defines NumericDate as "a JSON numeric value representing the number of seconds from 1970-01-01T00:00:00Z UTC until the specified UTC date/time, ignoring leap seconds," and explicitly permits non-integer (fractional) values.

This library **truncates fractional seconds** when converting to `Instant`:

- `fromMap()` calls `Number.longValue()` on time-claim values, discarding the fractional component.
- `toSerializableMap()` writes `Instant.getEpochSecond()` (integer seconds) on output.

A token with `"exp": 1700000000.5` is parsed as `Instant.ofEpochSecond(1700000000)` and re-serialized as `"exp": 1700000000`. Fractional precision is lost silently; this is intentional and matches the behavior of jjwt, auth0 java-jwt, and nimbus-jose-jwt (all of which use `java.util.Date` and truncate similarly).

Tokens with fractional `exp`/`nbf`/`iat` values are essentially never seen in the wild. Callers who require sub-second precision can access the raw value via `getBigDecimal("exp")` before the typed getter is invoked.

### Immutability of Returned Collections

All map and list accessors return unmodifiable views. Callers cannot mutate the JWT's internal state through returned references:

- `claims()` returns `Collections.unmodifiableMap(...)` (shallow copy)
- `toSerializableMap()` returns an unmodifiable map (new map, not a view of internals)
- `audience()` returns `Collections.unmodifiableList(...)`
- `Header.parameters()` and `Header.toSerializableMap()` same pattern
- `JSONWebKey.parameters()`, `JSONWebKey.x5c()` same pattern

This is a shallow guarantee -- map values that are mutable objects (e.g., nested `Map` or `List` from custom claims) are not defensively copied. For JWT-sized payloads with standard JSON types this is sufficient.

### toSerializableMap() Behavior

Registered claims are written first (using `LinkedHashMap` to preserve insertion order), then custom claims. Since `Builder.claim()` routes registered names to their typed fields (never to `customClaims`), no collision between registered and custom claims is possible in `toSerializableMap()`. Null-valued claims are omitted.

## 3. Header (Immutable + Builder)

```java
public class Header {
    private final Algorithm alg;
    private final String typ;       // default "JWT"
    private final String kid;
    private final Map<String, Object> customParameters;

    // Fluent getters
    public Algorithm alg() { ... }
    public String typ() { ... }
    public String kid() { ... }

    // Custom parameter access
    public Object get(String name) { ... }
    public String getString(String name) { ... }

    // Maps
    /** All parameters (alg, typ, kid, custom) merged. */
    public Map<String, Object> parameters() { ... }
    public Map<String, Object> toSerializableMap() { ... }

    // Factory
    public static Header fromMap(Map<String, Object> map) { ... }

    // equals / hashCode / toString (toString uses built-in LatteJSONProcessor)

    public static Builder builder() { ... }

    public static class Builder {
        public Builder alg(Algorithm algorithm) { ... }
        public Builder typ(String type) { ... }
        public Builder kid(String keyId) { ... }
        public Builder parameter(String name, Object value) { ... }
        public Header build() { ... }
    }
}
```

Header uses RFC 7515 terminology: "parameters" (not "claims"). Custom parameter storage is `customParameters` internally, accessed via `get(name)` and `parameters()` (which merges all parameters into a single map).

### Header.fromMap() Behavior

`Header.fromMap()` converts the `"alg"` string value to an `Algorithm` instance via `Algorithm.of()`. If `"alg"` is missing from the map, `fromMap()` throws `InvalidJWTException` -- the `alg` parameter is REQUIRED per RFC 7515 Section 4.1.1.

### Critical Header Parameter (`crit`) — RFC 7515 Section 4.1.11

Per RFC 7515, if a JWT header contains a `"crit"` array, the recipient MUST understand and process every header parameter name listed, or reject the JWS. Failing to enforce this is an active CVE category (CVE-2026-32597, CVE-2026-35042, GHSA-9ggr-2464-2j32) -- libraries that silently accept tokens with unrecognized `crit` entries enable split-brain verification in heterogeneous systems.

**Behavior:** The decoder checks for `"crit"` in the parsed header. If present and non-empty, every name in the array must appear in the decoder's set of understood critical parameters. If any name is unrecognized, the decoder throws `InvalidJWTException`. Since this library does not natively process any extension header parameters, the default set is empty -- meaning any token with a non-empty `crit` array is rejected unless the caller explicitly opts in.

**Configuration:** `JWTDecoder` accepts an optional `Set<String>` of understood critical header parameter names:

```java
// Default -- rejects any token with crit (safe default)
JWTDecoder decoder = new JWTDecoder();

// Opt in to specific critical headers
JWTDecoder decoder = new JWTDecoder.Builder()
    .criticalHeaders(Set.of("http://openbanking.org.uk/iat"))
    .build();
```

The decoder validates that the listed names are present; the application is responsible for actually processing the extension semantics. This follows the same pattern as JJWT's `critical().add(...)` API.

**Structural validation.** Beyond the understood-parameters check, the decoder validates the structure of the `crit` value itself. All of the following throw `InvalidJWTException`:

- `crit` is present but is not a JSON array
- Any element of `crit` is not a JSON string (or is an empty string)
- `crit` contains a duplicate entry (case-sensitive comparison per RFC 8259 object-member-name handling)
- `crit` contains the name of any registered RFC 7515 header parameter (`alg`, `jku`, `jwk`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `typ`, `cty`, `crit`) -- RFC 7515 §4.1.11 prohibits producers from including these; we reject on the consumer side as well since no valid producer would emit such a token

**Empty `crit` array (`"crit": []`).** Accepted. RFC 7515 §4.1.11 forbids *producers* from emitting empty `crit` but is silent on recipient behavior, and all four major Java JWT libraries (jjwt `DefaultJwtParser`, jose4j `JsonWebStructure.checkCrit`, nimbus-jose-jwt `CriticalHeaderParamsDeferral`, auth0 java-jwt) accept empty `crit` without error. Rejecting would break interop with tokens produced by those libraries for no real security benefit — an empty list has no unrecognized parameters to guard against, which is the entire point of the §4.1.11 rule.

### Network-addressed Header Parameters (`jku`, `x5u`, `jwk`)

RFC 7515 defines three header parameters that can reference or embed key material retrievable over the network:

- `jku` -- a URL pointing to a JWK Set
- `x5u` -- a URL pointing to an X.509 certificate or chain
- `jwk` -- an inline embedded JWK

The library exposes all three as-is on the `Header` (via `get(name)` and `parameters()`) but **never issues a DNS lookup, HTTP request, or any other network operation** on their values. Fetching key material is exclusively the application's responsibility, and the URL passed to `JSONWebKeySetHelper` (or any equivalent) MUST be a URL the application trusts -- never a URL read from a token header.

Auto-dereferencing a token-supplied URL is a classic SSRF primitive (the attacker controls the URL, the server makes the request) and a key-substitution primitive (the attacker controls the returned JWKS, the server trusts the resulting verifier). A library that honors `jku`/`x5u` automatically shifts the trust boundary from "I decide which signing keys are valid" to "the issuer decides," which is the inverse of what JWT verification is supposed to provide. The library forecloses both by never touching the network on behalf of a decode.

The `jwk` header (inline key) is parsed into `Header.parameters()` as a nested `Map<String, Object>` but is likewise never used for verification. Callers who need "trust on first use" or `jwk`-based verification wire a custom `VerifierResolver` that inspects `header.get("jwk")` -- an explicit opt-in by the application.

## 4. JSONProcessor (Strategy Interface)

```java
public interface JSONProcessor {
    /**
     * Serialize a map to UTF-8 JSON bytes.
     *
     * @throws JSONProcessingException on serialization failure
     */
    byte[] serialize(Map<String, Object> object) throws JSONProcessingException;

    /**
     * Deserialize UTF-8 JSON bytes into a Map. The top-level JSON value MUST
     * be an object; top-level arrays, strings, numbers, booleans, or null MUST
     * cause JSONProcessingException. JWT payloads and headers are always JSON
     * objects per RFC 7519 §7.2, so this constraint imposes no real-world
     * limitation on the decoder.
     *
     * @throws JSONProcessingException on malformed JSON or non-object top-level value
     */
    Map<String, Object> deserialize(byte[] json) throws JSONProcessingException;
}
```

`JSONProcessingException` extends `JWTException` (unchecked). The `throws` clause is documentary -- it tells implementors what to throw. The encoder/decoder catch and propagate these directly.

Implementations MUST be stateless and thread-safe: the encoder/decoder may invoke `serialize()` / `deserialize()` concurrently on a single `JSONProcessor` instance.

### Configuration

Two configuration tiers, no global mutable state:

1. **Constructor injection**: `new JWTEncoder(myProcessor)` — caller supplies a `JSONProcessor`.
2. **Built-in default**: `new JWTEncoder()` — uses `LatteJSONProcessor`, always available, zero dependencies.

```java
// Simplest usage -- built-in parser, zero config
JWTEncoder encoder = new JWTEncoder();
JWTDecoder decoder = new JWTDecoder();

// Explicit override per instance
JWTEncoder encoder = new JWTEncoder(new JacksonJSONProcessor());
```

**No global config.** Earlier drafts proposed a `JWTConfig.setDefaultJSONProcessor()` global. It was removed because:
- Constructor injection already handles every legitimate use case.
- Global mutable state introduces race conditions on startup/reconfiguration and "was this set before my code ran?" debugging.
- Applications with DI containers (Spring, Guice, Dagger) prefer to wire encoders/decoders themselves; a library global competes with that.
- Users who want Jackson everywhere can build `JWTEncoder` / `JWTDecoder` once and share them (they are thread-safe per §5).

**No SPI / ServiceLoader.** Explicit construction covers all use cases without the debugging pain and classpath ambiguity that ServiceLoader introduces. JJWT uses ServiceLoader and has documented issues with fat JARs and runtime performance. We avoid this.

### Internal Canonical JSON Writer

The `JSONProcessor` interface is intentionally permissive -- implementations may produce any valid JSON for a given input. For computations that require **deterministic, canonical** JSON output (notably RFC 7638 JWK thumbprints), the library uses a separate internal `CanonicalJSONWriter` that is not pluggable:

- Lexicographically sorted object keys
- No whitespace
- UTF-8 byte output
- Only the primitive types needed for RFC 7638 (strings, numbers, booleans, null)

This writer is ~40 LOC, lives under `org.lattejava.jwt.internal`, and is never exposed via public API. It exists to prevent thumbprint computation from being silently broken by a user-supplied `JSONProcessor` that reorders keys, adds whitespace, or otherwise alters serialization. See [Section 10](#10-jwtutils) for details.

### Built-in Implementation

`LatteJSONProcessor` -- a hand-rolled JSON reader + writer.

**Writer:** Iterates map entries, writes JSON with proper string escaping, handles nested maps/lists recursively. No intermediate allocations beyond the output buffer.

**Reader:** Recursive descent parser. Dispatches on first character: `{` (object), `[` (array), `"` (string), digit/`-` (number), `t`/`f` (boolean), `n` (null).

**Number handling:** Integer values whose digit run is at most 18 characters (always within `Long` range) are returned as `Long`; longer integer values are returned as `BigInteger`. Decimal values are always returned as `BigDecimal`. The `Long` fast-path covers the overwhelming majority of JWT integer claims (epoch-second timestamps, version numbers, etc.) without paying the `BigInteger` allocation cost, while still preserving full precision for arbitrarily large values. The typed accessors on JWT (`getLong()`, `getInteger()`) handle conversion from either representation. This is consistent with the standard Java JSON convention used by Jackson, jjwt, auth0-java-jwt, and Nimbus.

**JSON type mapping:**

| JSON | Java |
|------|------|
| object | `LinkedHashMap<String, Object>` |
| array | `ArrayList<Object>` |
| string | `String` |
| integer number | `Long` (digit run ≤18) or `BigInteger` (digit run >18) |
| decimal number | `BigDecimal` |
| boolean | `Boolean` |
| null | `null` |

The implementation is expected to be small and efficient. Since the JSON layer is not the bottleneck (crypto dominates, see §12), the priority is correctness, strict input handling (depth limit, duplicate-key rejection), and stability over raw throughput.

### User-provided Example (Jackson)

```java
public class JacksonJSONProcessor implements JSONProcessor {
    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public byte[] serialize(Map<String, Object> object) {
        try {
            return mapper.writeValueAsBytes(object);
        } catch (JsonProcessingException e) {
            throw new JSONProcessingException("JSON serialization failed", e);
        }
    }

    @Override
    public Map<String, Object> deserialize(byte[] json) {
        try {
            return mapper.readValue(json, new TypeReference<>() {});
        } catch (IOException e) {
            throw new JSONProcessingException("JSON deserialization failed", e);
        }
    }
}
```

## 5. Encoder / Decoder

```java
public class JWTEncoder {
    private final JSONProcessor jsonProcessor;

    public JWTEncoder() { /* uses LatteJSONProcessor */ }
    public JWTEncoder(JSONProcessor jsonProcessor) { ... }

    public String encode(JWT jwt, Signer signer) { ... }
    public String encode(JWT jwt, Signer signer, Consumer<HeaderCustomizer> customizer) { ... }
}

public class JWTDecoder {
    private final JSONProcessor jsonProcessor;
    private final Clock clock;                  // default: Clock.systemUTC()
    private final Duration clockSkew;           // default: Duration.ZERO (applied symmetrically to exp and nbf)
    private final Set<String> criticalHeaders;  // default: empty
    private final String expectedType;          // default: null (no enforcement)
    private final Set<Algorithm> expectedAlgorithms; // default: null (no enforcement)
    private final int maxInputBytes;            // default: 262144 (256 KiB)
    private final int maxNestingDepth;             // default: 16
    private final int maxNumberLength;          // default: 1000 (digit-run length of any single JSON number)
    private final int maxObjectMembers;         // default: 1000 (members in any single JSON object)
    private final int maxArrayElements;         // default: 10000 (elements in any single JSON array)
    private final boolean allowDuplicateJSONKeys; // default: false (strict)

    public JWTDecoder() { ... }
    public JWTDecoder(JSONProcessor jsonProcessor) { ... }
    public JWTDecoder(Duration clockSkew) { ... }
    public JWTDecoder(JSONProcessor jsonProcessor, Duration clockSkew) { ... }

    /** Decode with a verifier resolver. See VerifierResolver for factories. */
    public JWT decode(String encodedJWT, VerifierResolver resolver) { ... }

    /** Decode with a verifier resolver and an optional post-decode validator. */
    public JWT decode(String encodedJWT, VerifierResolver resolver,
                      Consumer<JWT> validator) { ... }

    // --- Unsecured decode (no signature verification) ---
    /**
     * <strong>WARNING: This method does NOT verify the JWT signature.</strong>
     * The returned JWT has its header populated and all claims parsed, but
     * the token's authenticity has not been validated in any way.
     *
     * <p>This method exists ONLY for debugging, logging, and inspection
     * scenarios where the caller either (a) has already verified the token
     * through another means, or (b) needs to peek at claims (e.g., to read
     * {@code iss} or {@code kid}) before deciding which verifier to apply.</p>
     *
     * <p><strong>Never use the returned JWT for authentication or authorization
     * decisions.</strong> Doing so is equivalent to trusting user input directly
     * and enables trivial forgery attacks.</p>
     *
     * @param encodedJWT the encoded JWT
     * @return a JWT with claims and header populated; signature is NOT verified
     */
    public JWT decodeUnsecured(String encodedJWT) { ... }
}
```

### VerifierResolver

Decouples verifier *selection* from the decoder. Replaces the three separate decode overloads (single `Verifier`, `Map<String, Verifier>`, `Function<Header, Verifier>`) that existed in earlier drafts of this spec.

```java
/**
 * Resolves a Verifier for a given JWT header. Returning null means "no verifier
 * for this header" -- the decoder then throws MissingVerifierException.
 *
 * <p>Regardless of which resolver is used, the decoder re-checks
 * {@code verifier.canVerify(header.alg())} on the returned verifier as
 * defense-in-depth. A verifier whose {@code canVerify} returns false for the
 * header's algorithm is treated the same as a null resolver result
 * ({@code MissingVerifierException}).</p>
 */
public interface VerifierResolver {
    /** Return the verifier for this header, or null if none applies. */
    Verifier resolve(Header header);

    /** Always return the given verifier (after canVerify check). */
    static VerifierResolver of(Verifier v) {
        return header -> v.canVerify(header.alg()) ? v : null;
    }

    /**
     * Look up a verifier by the header's {@code kid}.
     *
     * <p>Returns null if {@code kid} is absent from the header OR if the
     * header's {@code kid} is not a key in the map. This is intentional:
     * {@code byKid} is for applications that identify keys by {@code kid},
     * and a token without a {@code kid} is not verifiable under this strategy.
     * If a caller wants a "try-by-kid-then-fall-back" strategy, they should
     * compose resolvers explicitly or use {@link #from(Function)}.</p>
     */
    static VerifierResolver byKid(Map<String, Verifier> map) {
        return header -> header.kid() == null ? null : map.get(header.kid());
    }

    /**
     * Arbitrary resolver, for cases where {@code kid}-based lookup is insufficient
     * (e.g., resolution by {@code iss}, by {@code x5t}, or via an out-of-band
     * registry).
     *
     * <p>A resolver returned here may return any Verifier it chooses, but the
     * decoder will still invoke {@code canVerify(header.alg())} on the returned
     * verifier. A verifier that returns false from {@code canVerify} for the
     * header's algorithm is rejected with {@code MissingVerifierException} --
     * this guards against misbehaving resolvers that hand out a verifier for
     * the wrong algorithm family.</p>
     */
    static VerifierResolver from(Function<Header, Verifier> fn) {
        return fn::apply;
    }
}
```

Usage:

```java
// Single verifier
decoder.decode(token, VerifierResolver.of(verifier));

// Kid-keyed map (common for JWKS-backed verification)
decoder.decode(token, VerifierResolver.byKid(verifiersByKid));

// Arbitrary resolution
decoder.decode(token, VerifierResolver.from(header ->
    myRegistry.lookupByIssuer(header.kid(), header.alg())));

// With post-decode validator
decoder.decode(token, VerifierResolver.of(verifier), jwt -> {
    if (!"expected-issuer".equals(jwt.issuer()))
        throw new InvalidJWTException("Unexpected issuer");
});
```

There is no varargs `decoder.decode(token, verifier1, verifier2, ...)` form. Callers use `VerifierResolver.of(...)` for a single verifier, `VerifierResolver.byKid(...)` for kid-keyed lookup over a verifier map, or `VerifierResolver.from(...)` for a custom resolver. There is no multi-verifier composite helper -- the library deliberately promotes explicit resolution over the token's `kid` (or another header parameter) rather than letting algorithm alone drive delegate selection.

`JWTDecoder` and `JWTEncoder` are lightweight objects intended to be instantiated per-use. All fields are `final`. The decoder is not designed for shared/long-lived use, but its immutability means there is no thread-safety hazard if it is shared.

For advanced configuration, use the builder:

```java
JWTDecoder decoder = new JWTDecoder.Builder()
    .jsonProcessor(myProcessor)
    .clock(Clock.fixed(Instant.parse("2020-01-01T00:00:00Z"), ZoneOffset.UTC))
    .clockSkew(Duration.ofSeconds(30))
    .criticalHeaders(Set.of("b64"))
    .expectedType("at+jwt")
    .expectedAlgorithms(Set.of(Algorithm.RS256, Algorithm.ES256))
    .maxInputBytes(131072)
    .maxNestingDepth(24)
    .maxNumberLength(1000)
    .maxObjectMembers(1000)
    .maxArrayElements(10000)
    .allowDuplicateJSONKeys(false)
    .build();
```

The builder exposes a setter per field; `build()` returns an immutable `JWTDecoder`. The constructors remain for the common cases; the builder adds access to the full configuration surface.

**Clock / time source.** Two options are provided:

```java
public static class Builder {
    /**
     * Override the clock used for time-claim validation.
     *
     * <p><strong>Intended only for tests and time travelers.</strong> Production
     * code must leave the default ({@code Clock.systemUTC()}) in place --
     * overriding with a fixed, offset, or tick-controlled clock in a production
     * decoder makes {@code exp}/{@code nbf} validation lie about the actual
     * wall-clock time, which is an authentication correctness failure.</p>
     *
     * <p>Test use: construct a {@code Clock.fixed(...)}, {@code Clock.offset(...)},
     * or {@code Clock.tick(...)} to exercise time-dependent validation
     * ({@code exp}, {@code nbf}, clock-skew interactions) deterministically.
     * Composes cleanly with every other builder option.</p>
     */
    public Builder clock(Clock clock) { ... }

    /**
     * Convenience for {@code clock(Clock.fixed(instant, ZoneOffset.UTC))}.
     * Same <strong>"tests and time travelers only"</strong> guidance as
     * {@link #clock(Clock)}.
     */
    public Builder fixedTime(Instant instant) { ... }
}
```

Default is `Clock.systemUTC()`. Both options are test-only; production decoders must not set either.

### Decoder Configuration Defaults

| Field | Default | Rationale |
|-------|---------|-----------|
| `jsonProcessor` | `LatteJSONProcessor` | Zero-dependency default |
| `clock` | `Clock.systemUTC()` | Production default. Test/time-travel uses `Clock.fixed(...)`. |
| `clockSkew` | `Duration.ZERO` | Strict by default; matches jjwt and auth0 java-jwt. Nimbus defaults to 60s — no industry consensus. Callers enable skew explicitly. Applied symmetrically to `exp` and `nbf` when > 0. |
| `criticalHeaders` | empty set | RFC 7515 §4.1.11 requires rejecting unknown `crit` entries; empty set means any non-empty `crit` array is rejected unless opted in. |
| `expectedType` | `null` | No `typ` enforcement by default. When set, header `typ` must equal this value (case-insensitive -- RFC 7515 §4.1.9 notes "Per [RFC2045], all media type values, subtype values, and parameter names are case insensitive", incorporating RFC 2045 §5.1). |
| `expectedAlgorithms` | `null` | No algorithm whitelist by default. When set, header `alg` must be in this set; rejection occurs before verifier selection. Defense-in-depth per RFC 8725 §3.1. **Implementation note:** the decoder internally keys the check by `Algorithm.name()` (string), not by `Algorithm.equals`. This tolerates caller-supplied custom `Algorithm` implementations that do not honor the `equals`/`hashCode` contract keyed on `name()` -- those implementations would otherwise silently fail the set membership test even for matching JWA names. Built-in `StandardAlgorithm` instances behave identically under both strategies; the name-keyed strategy is purely defense-in-depth for third-party implementations. |
| `maxInputBytes` | `262144` (256 KiB) | Generous enough for any realistic JWT (including OIDC tokens with embedded claims); rejects pathological inputs before base64 decoding. Measures the encoded JWT string length in bytes (post-trim, pre-parse). |
| `maxNestingDepth` | `16` | Real-world JWTs rarely exceed depth 6; 16 gives 2× headroom. Prevents stack-exhaustion DoS from deeply nested custom claims. Name aligned with Jackson `StreamReadConstraints.maxNestingDepth`. |
| `maxNumberLength` | `1000` | Caps the digit-run length of any single JSON number in the parsed header or payload. `BigInteger` and `BigDecimal` string-to-value parsing is O(n²) in JDK 17, so a multi-hundred-KB digit string in the header parses in multi-second CPU time *before* signature verification -- a pre-auth CPU-DoS primitive. 1000 digits is vastly more than any legitimate claim needs (`exp` is 10 digits; the widest realistic numeric claim is a few tens of digits) and matches Jackson 2.15+ `StreamReadConstraints.maxNumberLength`. |
| `maxObjectMembers` | `1000` | Caps the number of members in any single JSON object inside the parsed header or payload. Bounds the wide-object fan-out cost so a hostile claim cannot make the parser allocate an arbitrarily wide map and force every downstream walker to traverse it. 1000 members is far above any realistic JWT (the widest standard payloads carry a few dozen claims). |
| `maxArrayElements` | `10000` | Caps the number of elements in any single JSON array inside the parsed header or payload. Bounds the cost of building wide arrays (e.g. inflated `aud`, `roles`, `scope` claims) at parse time. 10000 is generous enough for legitimate enrichment claims without enabling multi-hundred-KB array bodies that can stall iteration downstream. |
| `allowDuplicateJSONKeys` | `false` | RFC 8259 §4 says object member names SHOULD be unique; duplicate-key smuggling is a known attack vector (implementations differ on last-wins vs. first-wins vs. error). Opt-in `true` exists for wire-compatibility emergencies. |

No maximum is imposed on `clockSkew` -- callers are responsible for choosing reasonable values. RFC 8725 does not specify a clock-skew recommendation; common practice is "a few seconds to a minute" for real deployments.

### HeaderCustomizer (Encoder Consumer)

```java
/**
 * Subset of Header.Builder exposed to JWTEncoder.encode() callers. Intentionally
 * omits alg() -- the algorithm is always determined by the Signer and cannot be
 * overridden by the caller, preventing accidental mismatch between the header's
 * declared algorithm and the actual signing algorithm.
 *
 * <p>kid() can be called to override or clear (pass null) the kid inherited from
 * the signer. Other parameters (typ, cty, x5t, etc.) can be set freely.</p>
 */
public interface HeaderCustomizer {
    HeaderCustomizer typ(String type);
    HeaderCustomizer kid(String keyId);
    HeaderCustomizer parameter(String name, Object value);
}
```

The encoder constructs an internal `Header.Builder`, pre-populates `alg` from `signer.algorithm()` and `kid` from `signer.kid()`, passes a `HeaderCustomizer` view to the user's consumer, then completes the build. The type system enforces that `alg` is encoder-controlled -- there is no call available on `HeaderCustomizer` that could alter it. Callers who need a non-signer-driven `alg` in the header must construct a custom `Signer` whose `algorithm()` returns the desired value (see the RFC 9864 legacy EdDSA example in [Section 1](#1-algorithm-interface)).

### Base64URL Strictness

All three base64url segments in the encoded JWT are decoded in strict mode:

- **Alphabet:** only `A-Z a-z 0-9 - _` permitted. Any other character (including `+`, `/`, `=`) throws `InvalidJWTException`.
- **No padding:** trailing `=` characters are rejected. RFC 7515 §2 requires "no trailing '=' characters."
- **No whitespace:** spaces, tabs, newlines, or any other whitespace inside any segment throws `InvalidJWTException`.

Lenient base64url decoding is a known source of token ambiguity (two encodings producing the same decoded value) and has enabled smuggling attacks in other libraries. Strict decoding eliminates this class of issue and matches real-world issuer behavior — tokens surviving HTTP header framing cannot contain whitespace or non-URL-safe characters.

### Input Size, Depth, and Number-Length Enforcement

- **Token length:** before any parsing, the encoded JWT length is checked against `maxInputBytes`. Exceeds → `InvalidJWTException` (not `ResponseTooLargeException`, which is reserved for HTTP response size enforcement in `JSONWebKeySetHelper`).
- **JSON depth:** `LatteJSONProcessor` tracks recursion depth during parsing; exceeds `maxNestingDepth` → `JSONProcessingException`. User-supplied `JSONProcessor` implementations are expected to impose their own limits; the decoder does not double-check.
- **Number length:** `LatteJSONProcessor` counts the digit-run length of every JSON number token (integer and decimal parts combined, exponent digits included) during parsing; exceeds `maxNumberLength` → `JSONProcessingException`, thrown *before* the `BigInteger`/`BigDecimal` constructor is invoked. This closes a pre-auth CPU-DoS vector where a multi-hundred-KB digit string in the header would be parsed by O(n²) `BigInteger` string-to-value conversion before signature verification runs. User-supplied `JSONProcessor` implementations are expected to impose their own equivalent limits (Jackson 2.15+ does so by default via `StreamReadConstraints`); the decoder does not double-check.
- **Duplicate JSON keys:** `LatteJSONProcessor` rejects duplicates by default. User-supplied processors are expected to honor the same contract when `allowDuplicateJSONKeys` is `false`; the decoder cannot enforce this for external processors.

### Unsecured JWT Decoding

Unsecured decoding lives on three sibling methods on `JWTDecoder`:

- `decodeUnsecured(String)` -- parses both header and payload, returns a populated `JWT`.
- `decodeHeaderUnsecured(String)` -- parses only the header. Useful for the kid-lookup pattern: read `kid`/`alg`, select a verifier, then call the authenticated `decode(...)`.
- `decodeClaimsUnsecured(String)` -- parses only the payload claims as a `Map<String, Object>`. Useful when the caller needs to peek at `iss`/`sub`/etc. before performing an authenticated decode.

```java
JWT claims = new JWTDecoder().decodeUnsecured(token);
```

The methods are explicitly named to make the security implications clear: they perform Base64URL decode + JSON parse + structural shape validation, and nothing else. No signature verification, no semantic policy enforcement.

**What runs and what does not.** `decodeUnsecured` is a *parsing* operation, not an *authentication* operation. Structural and resource defenses still apply so the "debug path" cannot be turned into a DoS amplifier; configured policy checks (`expectedType`, `expectedAlgorithms`, `criticalHeaders`, time validation) do **not** apply, because by definition the caller has opted out of authenticated decoding and is responsible for whatever inspection or downstream verification follows.

| Defense | Runs in `decodeUnsecured`? |
|---------|----------------------------|
| `maxInputBytes` size check | Yes -- before any parsing |
| Base64URL decode validity (`Base64URL.decode` rejects non-alphabet chars) | Yes |
| Three-segment split check | Yes -- a token with exactly two `.` separators (three segments) is required, matching the authenticated decode path. A trailing dot with an empty third segment (`"header.payload."`) is accepted as RFC 7519 §6.1 unsecured wire form. Fewer separators throws `MissingSignatureException`; more throws `InvalidJWTException`. |
| `maxNestingDepth` JSON parse limit | Yes |
| `maxNumberLength` JSON parse limit | Yes -- the BigInteger/BigDecimal parse-DoS is a structural concern, independent of whether the signature is checked |
| Duplicate JSON key rejection | Yes (controlled by `allowDuplicateJSONKeys`) |
| `Header.fromMap` shape validation | Yes -- a malformed header is still a malformed header |
| `JWT.fromMap` shape validation | Yes |
| `expectedType` check | **No** -- `typ` enforcement is a configured policy, not a structural defense; the unsecured path returns raw claims and lets the caller apply policy after their own inspection |
| `expectedAlgorithms` whitelist | **No** -- configured policy, skipped with the rest of authentication-path enforcement |
| `crit` understood-parameters check | **No** -- `crit` is a signing contract, skipped with the rest of signature handling |
| Verifier resolution | **No** -- unsecured by definition |
| Signature verification | **No** |
| `exp` / `nbf` time validation | **No** -- the unsecured path returns raw claims; callers decide what to do with them |

### Encode Flow

1. Build `Header` -- the encoder pre-populates `alg` from `signer.algorithm()` and `kid` from `signer.kid()` (null if the signer has no kid):
   - `encode(jwt, signer)`: uses signer defaults directly
   - `encode(jwt, signer, customizer)`: passes a `HeaderCustomizer` view (no `.alg()` method) to the consumer. The consumer can set `typ`, `kid`, or arbitrary `parameter(name, value)` entries. Because `HeaderCustomizer` has no `.alg()`, the `alg` parameter cannot be modified by the customizer -- the type system enforces that the header `alg` matches the actual signing algorithm.
2. `header.toSerializableMap()` -> `jsonProcessor.serialize()` -> Base64URL encode (no padding, per RFC 7515 Section 2)
3. `jwt.toSerializableMap()` -> `jsonProcessor.serialize()` -> Base64URL encode (no padding)
4. Concatenate `encodedHeader.encodedPayload`
5. Convert the concatenated string to `byte[]` via `getBytes(UTF_8)`, then `signer.sign(bytes)` -> Base64URL encode
6. Return `encodedHeader.encodedPayload.encodedSignature`

### Decode Flow

1. **Size check.** Encoded JWT length > `maxInputBytes` → `InvalidJWTException`. Runs before any parsing.
2. **Structural check.** Each segment must be valid base64url; this is enforced when `Base64URL.decode` runs on the segment, which rejects non-alphabet characters with `IllegalArgumentException` (wrapped as `InvalidJWTException`).
3. **Split on `.`** -- the encoded JWT MUST contain exactly two `.` separators (three segments, counted by separator position). Fewer separators throws `MissingSignatureException` (e.g., `"a.b"` -- two segments, no signature). More separators throws `InvalidJWTException` (e.g., a JWE compact serialization with four `.` separators and five segments). The third segment MAY be empty: `"a.b."` (trailing dot, empty third segment) is the RFC 7519 §6.1 unsecured-JWT wire form and is structurally valid under this rule. `decodeUnsecured` accepts it without inspection. The authenticated `decode` path passes the empty bytes through to `verifier.verify(...)` -- no built-in verifier handles `alg: none`, so the empty signature is rejected as `MissingVerifierException` unless the caller has explicitly wired a verifier for `"none"` (see §1 "Security: the `none` algorithm").
4. **Decode header.** Base64URL decode header -> `jsonProcessor.deserialize()` -> `Header.fromMap()`. Missing `alg` throws `InvalidJWTException`.
5. **Algorithm whitelist check.** If `expectedAlgorithms` is set and `header.alg()` is not in the set → `InvalidJWTException`. Runs before verifier selection as defense-in-depth.
6. **Type check.** If `expectedType` is set and `header.typ()` does not match (case-insensitive) → `InvalidJWTException`.
7. **`crit` check.** If `crit` is present in the header, validate all listed parameter names against the decoder's `criticalHeaders` set. Unrecognized names throw `InvalidJWTException`.
8. **Resolve verifier.** Call `resolver.resolve(header)`.
   - If the resolver returns null, throw `MissingVerifierException`.
   - If the resolver returns a non-null verifier but `verifier.canVerify(header.alg())` returns false, throw `MissingVerifierException` (defense-in-depth -- catches misbehaving custom resolvers that return a verifier for the wrong algorithm family).
9. **Verify signature** against `headerB64.payloadB64`.
10. **Decode payload.** Base64URL decode payload -> `jsonProcessor.deserialize()` -> `JWT.fromMap()`. `fromMap()` converts `Number` values in `exp`/`nbf`/`iat` to `Instant`.
11. **Time validation.** Validate `exp`/`nbf` with clock skew.
12. **Custom validator.** If a `validator` was provided, call `validator.accept(jwt)` -- the validator throws any `JWTException` subclass to reject the token.
13. **Return `JWT`.**

Signature verification (step 9) runs before payload deserialization (step 10). This ordering is intentional: it ensures that an unauthenticated payload is never parsed into a JWT object that a caller might accidentally trust.

### Post-decode Validation

The optional `Consumer<JWT> validator` parameter runs after signature verification and built-in time validation. The contract: throw any `JWTException` subclass to reject the token. The decoder does not wrap or catch these -- they propagate directly to the caller.

```java
decoder.decode(token, VerifierResolver.of(verifier), jwt -> {
    if (!"expected-issuer".equals(jwt.issuer()))
        throw new InvalidJWTException("Unexpected issuer: " + jwt.issuer());
    if (!jwt.audience().contains("my-service"))
        throw new InvalidJWTException("Token not intended for this service");
});
```

This is optional. The existing single-argument decode methods work without it.

## 6. Signer / Verifier

```java
public interface Signer {
    /**
     * Returns the JWA algorithm for this signer.
     *
     * @return the algorithm
     */
    Algorithm algorithm();

    /**
     * Sign the provided message and return the signature.
     *
     * @param message The message bytes to sign (header.payload encoded as UTF-8).
     * @return The signature bytes.
     * @throws InvalidKeyLengthException if the signer's key is too short for its algorithm
     * @throws InvalidKeyTypeException if the signer's key is not compatible with its algorithm
     * @throws JWTSigningException if an underlying JCE operation fails (e.g., NoSuchAlgorithmException
     *         from a missing JCE provider for Ed25519 / Ed448 / ES256K on an unsupported JDK)
     */
    byte[] sign(byte[] message);

    /**
     * Returns the key ID for this signer, or null if no key ID is set.
     * The encoder uses this to populate the "kid" header parameter.
     *
     * @return the kid, or null
     */
    default String kid() {
        return null;
    }
}

public interface Verifier {
    /**
     * Does this verifier handle the given algorithm? Answers the algorithm
     * question only -- it does NOT validate a specific signature.
     *
     * <p>Each {@code Verifier} is bound 1:1 to a single JWA algorithm at
     * construction time; {@code canVerify} returns true only for that
     * exact algorithm. This structural binding prevents algorithm-confusion
     * attacks at the API layer (RFC 8725 §3.1) and must be preserved by
     * custom implementations.</p>
     */
    boolean canVerify(Algorithm algorithm);

    /**
     * Verify the signature against the message using this verifier's bound
     * algorithm and key. Returns normally on success.
     *
     * <p>Callers (including {@code JWTDecoder}) MUST first gate this call
     * with {@link #canVerify(Algorithm)} using the token's declared
     * {@code alg}; verification is performed with the algorithm bound at
     * construction time.</p>
     *
     * <p>Implementors MUST use a constant-time comparison for any
     * secret-dependent signature comparison (e.g., HMAC). See "HMAC
     * Constant-Time Comparison (Contract)" below.</p>
     *
     * @throws InvalidJWTSignatureException if the signature does not match the message
     * @throws InvalidKeyLengthException if the verifier's key is too short for the algorithm
     * @throws InvalidKeyTypeException if the key type is not compatible with the algorithm
     * @throws JWTVerifierException if an underlying JCE operation fails (e.g., NoSuchAlgorithmException)
     */
    void verify(byte[] message, byte[] signature);
}
```

Implementations keep the same factory method patterns:

```java
HMACSigner.newSHA256Signer(String secret)
HMACSigner.newSHA256Signer(String secret, String kid)
RSASigner.newSHA256Signer(String pemPrivateKey)
// etc.
```

### Signers / Verifiers Utility Classes

A `Signers` utility class provides dynamic algorithm-to-signer lookup for the built-in algorithms. This eliminates the switch statement users currently need when they have an `Algorithm` value at runtime (e.g., from a JWK or config file).

```java
public final class Signers {
    /**
     * Create an HMAC signer for the given algorithm. Algorithm MUST be HS256, HS384, or
     * HS512. Throws IllegalArgumentException for any other algorithm (including asymmetric
     * algorithms) so that a caller cannot accidentally pass a PEM string here and have
     * it interpreted as an HMAC secret.
     */
    public static Signer forHMAC(Algorithm algorithm, byte[] secret) { ... }
    public static Signer forHMAC(Algorithm algorithm, byte[] secret, String kid) { ... }
    /** Convenience overload. The string is treated as raw UTF-8 bytes (not decoded). */
    public static Signer forHMAC(Algorithm algorithm, String secret) { ... }
    public static Signer forHMAC(Algorithm algorithm, String secret, String kid) { ... }

    /**
     * Create an asymmetric signer for RS*/PS*/ES*/Ed* algorithms using a PEM-encoded
     * private key. Throws IllegalArgumentException if algorithm is an HS* variant.
     */
    public static Signer forAsymmetric(Algorithm algorithm, String pemPrivateKey) { ... }
    public static Signer forAsymmetric(Algorithm algorithm, String pemPrivateKey, String kid) { ... }

    /**
     * Create an asymmetric signer for RS*/PS*/ES*/Ed* algorithms using a PrivateKey.
     * Throws IllegalArgumentException if algorithm is an HS* variant.
     */
    public static Signer forAsymmetric(Algorithm algorithm, PrivateKey key) { ... }
    public static Signer forAsymmetric(Algorithm algorithm, PrivateKey key, String kid) { ... }
}

public final class Verifiers {
    /** Create an HMAC verifier. Algorithm MUST be HS256, HS384, or HS512. */
    public static Verifier forHMAC(Algorithm algorithm, byte[] secret) { ... }
    public static Verifier forHMAC(Algorithm algorithm, String secret) { ... }

    /** Create an asymmetric verifier from a PEM-encoded public key. */
    public static Verifier forAsymmetric(Algorithm algorithm, String pemPublicKey) { ... }
    /** Create an asymmetric verifier from a PublicKey. */
    public static Verifier forAsymmetric(Algorithm algorithm, PublicKey key) { ... }
}
```

These cover the 14 standard algorithms only. Custom algorithm implementors construct their `Signer`/`Verifier` directly -- no registry or extension mechanism is provided at this time. The existing type-safe factory methods on each class (e.g., `HMACSigner.newSHA256Signer()`) are preserved for discoverability and compile-time safety.

**Why split instead of a single `forAlgorithm(Algorithm, String)`?** An earlier draft of this spec had one string-keyed factory that reinterpreted the `String` argument as either a PEM or an HMAC secret depending on the algorithm. That design has a real safety hazard: if an HMAC algorithm is configured but a PEM is accidentally passed (e.g., config file typo, copy-paste from a different environment), the PEM bytes become the HMAC secret and the library silently signs with a caller-unknown key. The resulting signatures don't match anything legitimate, but from the library's point of view the operation succeeds. Splitting `forHMAC` and `forAsymmetric` forces the caller to pick the right API for the right key shape, and an algorithm/argument mismatch becomes an immediate `IllegalArgumentException` instead of a silent key swap.

Failure modes with the split APIs:

- **`forHMAC(RS256, secret)`** -> `IllegalArgumentException` at call time. Caller sees the mistake immediately.
- **`forAsymmetric(HS256, pemString)`** -> `IllegalArgumentException` at call time.
- **`forAsymmetric(RS256, nonPemString)`** -> `PEMDecoderException` at call time.
- **`forHMAC(HS256, pemString)`** -> still accepts the string as bytes (this API is honest about treating the string as raw bytes), but the algorithm check is now redundant and the caller has clearly opted in to HMAC semantics.

### Key Length and Strength Enforcement

All built-in `Signer` and `Verifier` implementations enforce minimum key sizes at construction time. Tokens signed or verified with undersized keys are rejected with `InvalidKeyLengthException` before any signature operation is attempted.

| Algorithm | Minimum key size | Source |
|-----------|------------------|--------|
| `HS256` | 256-bit (32-byte) HMAC secret | RFC 7518 §3.2 |
| `HS384` | 384-bit (48-byte) HMAC secret | RFC 7518 §3.2 |
| `HS512` | 512-bit (64-byte) HMAC secret | RFC 7518 §3.2 |
| `RS256`, `RS384`, `RS512` | 2048-bit RSA modulus | RFC 8725 §3.5; library accepts 2047-bit to handle edge-case key generation |
| `PS256`, `PS384`, `PS512` | 2048-bit RSA modulus | RFC 8725 §3.5 |
| `ES256` | P-256 curve (256-bit) | RFC 7518 §3.4 |
| `ES384` | P-384 curve (384-bit) | RFC 7518 §3.4 |
| `ES512` | P-521 curve (521-bit) | RFC 7518 §3.4 |
| `ES256K` | secp256k1 curve (256-bit) | RFC 8812 |
| `Ed25519` | Ed25519 curve | RFC 8037 / RFC 9864 |
| `Ed448` | Ed448 curve | RFC 8037 / RFC 9864 |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | Key of the same FIPS 204 parameter set; signature length must equal the parameter set's fixed length before the JCA verify call | RFC 9964 |

EC and EdDSA signers/verifiers additionally validate that the key's curve matches the algorithm (e.g., `ES256` with a P-384 key is rejected as `InvalidKeyTypeException`). ML-DSA signers/verifiers do the same for the parameter set, and an ML-DSA verifier's `canVerify` returns true only for the one algorithm its key belongs to.

ML-DSA signs with pure ML-DSA and an empty context string (RFC 9964 §2); HashML-DSA and non-empty contexts are not supported.

This enforcement cannot detect low-entropy keys. A 32-byte HMAC secret of all zeros passes the length check; callers are responsible for generating keys with sufficient entropy (use `HMACSecrets.generateSHA256()` or equivalent).

### HMAC Constant-Time Comparison (Contract)

Any `Verifier` implementation performing HMAC (or any secret-dependent) signature comparison MUST use a constant-time comparison function. The built-in `HMACVerifier` uses `java.security.MessageDigest.isEqual()`, which has been specified as constant-time since JDK 7u40 (JDK-8006276); earlier JDKs contained a short-circuiting implementation and are not supported.

Using `Arrays.equals()`, `byte[].equals()`, or any short-circuiting comparison is a timing-attack vulnerability and is prohibited by this contract. This requirement is documented here rather than enforced because `Verifier` is a public interface and implementors must take responsibility for this property. **Callers who do not want to take on this responsibility should stick to the built-in `HMACVerifier` and `Verifiers.forHMAC(...)` rather than writing a custom HMAC verifier.**

### ECDSA Signature Format (RFC 7518 §3.4)

JWS carries ECDSA signatures as the fixed-length concatenation `R || S`, where `R` and `S` are the curve-order-length big-endian unsigned integers:

| Algorithm | Curve | Integer length | Total signature length |
|-----------|-------|----------------|------------------------|
| `ES256` | P-256 | 32 bytes | 64 bytes |
| `ES384` | P-384 | 48 bytes | 96 bytes |
| `ES512` | P-521 | **66 bytes** (note: the curve order is 521 bits, rounded up to 66 bytes -- not 64) | 132 bytes |
| `ES256K` | secp256k1 | 32 bytes | 64 bytes |

JCA's `java.security.Signature` class produces and consumes ASN.1 DER-encoded `SEQUENCE { INTEGER r, INTEGER s }`. Every `ECSigner` and `ECVerifier` implementation MUST convert between JOSE concatenation format and JCA DER:

- **Sign path.** Call `Signature.sign()` to obtain DER. Parse the DER `SEQUENCE`, extract the two `INTEGER` values (stripping any leading zero that DER adds to keep the integer non-negative), left-zero-pad each to the curve's integer length, concatenate. Throw `JWTSigningException` if the DER is malformed or if either integer exceeds the curve length (should be unreachable with a correctly constructed signer).
- **Verify path.** Before calling `Signature.verify()`, validate the input length equals `2 * curveIntLength` -- any other length throws `InvalidJWTException`. Split at the integer boundary, re-encode as DER `SEQUENCE { INTEGER, INTEGER }`, adding the leading zero byte any time the high bit of the integer is set (DER requires non-negative encoding). The resulting DER is passed to `Signature.verify()`.

The JOSE↔DER conversion is a known source of CVEs in JWT libraries (Auth0 Node.js 2015, nimbus historical). The contract above exists so that implementations agree on these rules and so tests can target them specifically.

**ECDSA zero/range checks.** Baseline JDK is 17+; `SunEC`'s `ECDSASignature.verify` rejects `r=0`, `s=0`, `r>=n`, `s>=n` since the fix for CVE-2022-21449 (JDK-8284212). The library relies on this behavior and does not re-implement the checks. Deployments running JDK 15/16/17-pre-17.0.3 are unsupported.

### RSASSA-PSS Parameters (RFC 7518 §3.5)

`PSSSigner` and `PSSVerifier` MUST use an explicit `PSSParameterSpec` matching RFC 7518 §3.5 exactly:

| Algorithm | Hash | MGF | MGF1 hash | Salt length | Trailer |
|-----------|------|-----|-----------|-------------|---------|
| `PS256` | SHA-256 | MGF1 | SHA-256 | 32 | 1 |
| `PS384` | SHA-384 | MGF1 | SHA-384 | 48 | 1 |
| `PS512` | SHA-512 | MGF1 | SHA-512 | 64 | 1 |

Example construction for PS256:

```java
Signature sig = Signature.getInstance("RSASSA-PSS");
sig.setParameter(new PSSParameterSpec("SHA-256", "MGF1",
    MGF1ParameterSpec.SHA256, 32, 1));
```

JCA provider defaults for `RSASSA-PSS` vary across the JDK stdlib and BouncyCastle; relying on defaults is undefined behavior and MUST NOT be used. A verifier configured without an explicit parameter spec may accept signatures produced with a non-compliant salt length, breaking interop with every other JWT library.

Tests:

- `// Use case: PS256 signature round-trips through sign/verify with explicit PSSParameterSpec`
- `// Use case: PS256 verifier rejects a signature forged with 20-byte salt (non-RFC parameter)`
- `// Use case: PS256/384/512 DataProvider: each uses its matched hash and salt length`

### EC Public-Key On-Curve Validation

The library relies on `java.security.KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec)` -- the JDK 17+ `SunEC` path validates that the decoded `{x, y}` point lies on the claimed curve and is not the point at infinity. This is the correct defense against the "invalid curve attack" class of issues.

When a caller supplies a pre-built `ECPublicKey` directly (e.g., `Verifiers.forAsymmetric(Algorithm.ES256, myECPublicKey)`), the construction path may have bypassed JCA validation (hand-built `ECPublicKeySpec`, third-party provider, etc.). In this case `ECVerifier` re-runs the key through `KeyFactory`:

```java
byte[] encoded = providedKey.getEncoded();
PublicKey validated = KeyFactory.getInstance("EC")
    .generatePublic(new X509EncodedKeySpec(encoded));
// Use `validated` for Signature.verify(...)
```

This forces SunEC's on-curve + not-infinity checks to fire regardless of how the caller obtained the `ECPublicKey`. The overhead is one `KeyFactory` allocation per verifier construction (not per verify) and is negligible.

Surveying other JWT libraries: nimbus-jose-jwt performs an explicit on-curve check in `ECChecks.isPointOnCurve`; jjwt and auth0 java-jwt rely on JCA. The re-validation approach above matches nimbus's posture in effect (on-curve is checked) while keeping the code path inside the standard JDK APIs we already depend on.

Test: `// Use case: ES256 verifier constructed from a hand-built ECPublicKey with off-curve coordinates is rejected at construction time`.

### Signer / Verifier Thread-Safety

`JWTEncoder` and `JWTDecoder` are thread-safe by construction (immutable final fields, no mutable internal state). For this to be a real guarantee, every `Signer` and `Verifier` implementation -- built-in or caller-supplied -- MUST be safe to share across threads.

**The strategy used to achieve thread safety is an implementation detail.** Acceptable approaches include per-call JCA primitive allocation (`Mac.getInstance(...).init(key)` inside `sign()`), a single cached primitive guarded by an internal lock, a `ThreadLocal` per primitive, or any equivalent. Callers should treat each `Signer`/`Verifier` as a thread-safe black box and not depend on the strategy.

Rationale: `javax.crypto.Mac`, `java.security.Signature`, and `java.security.MessageDigest` are explicitly documented as **not thread-safe**. A naive shared-instance implementation under concurrent `sign()` produces corrupted output (intermingled state from two input streams) with no exception -- a silent correctness failure. Implementations are responsible for ensuring this cannot happen.

The built-in signers/verifiers in this library use the following strategies:

- `HMACSigner` / `HMACVerifier` cache the `Mac` at construction and `synchronized` on it inside `sign()`/`verify()`. The lock is uncontended at low/medium concurrency; under extreme contention on a single shared instance, callers can construct one signer per thread or per partition.
- `RSASigner` / `ECSigner` / `RSAPSSSigner` / `EdDSASigner` and their verifier counterparts allocate a fresh `Signature` per call. The allocation is noise relative to the asymmetric crypto cost (hundreds of microseconds to milliseconds).

Either strategy satisfies the thread-safety contract. The choice is driven by the relative cost of allocation vs. crypto: HMAC's per-call HMAC computation on a 500-byte JWT is in the low microseconds, and the `Mac.getInstance(...) + init(...)` cost is meaningful at that scale; for the asymmetric primitives it is not.

This means `JWTEncoder` and `JWTDecoder` can and should be constructed once and shared across threads (typical: one instance per DI container, per application lifetime). Per-request instantiation is wasteful and not expected.

Tests (in §13):

- `// Use case: 32 threads concurrently sign with one HMAC256Signer; all outputs verify (no shared-Mac corruption)`
- Same across RSA, PSS, EC, Ed25519 signers -- DataProvider per algorithm family.

### Signer / Verifier / `kid` Binding

A `Signer` or `Verifier` instance represents a tight binding between a specific **key**, a specific **algorithm**, and an optional **`kid`**. Callers MUST treat these as coupled:

- Never reuse a `Verifier` instance across different key material.
- Never construct a `Signer` whose `algorithm()` and `kid()` are associated with different underlying keys.
- When indexing verifiers by `kid` (the `Map<String, Verifier>` decode path), each `kid` in the map must correspond to a verifier whose `canVerify()` returns true for exactly one algorithm family -- never wire a `kid` to a verifier that accepts multiple algorithm families (e.g., a custom `anyOf`-style verifier).

Mixing these bindings is a common source of algorithm-confusion vulnerabilities and produces undefined behavior. RFC 8725 §3.1 covers this class of issue; the library's defense (algorithm check via `canVerify`) catches most cases, but a misconfigured `Verifier` implementation can defeat it. Implementor discipline is required.

## 7. KeyType (Interface)

Same pattern as Algorithm -- replaces the current `KeyType` enum with an interface for extensibility.

```java
public interface KeyType {
    /** JWK "kty" parameter value. */
    String name();

    KeyType RSA = new StandardKeyType("RSA");
    KeyType EC  = new StandardKeyType("EC");
    KeyType OKP = new StandardKeyType("OKP");
    KeyType OCT = new StandardKeyType("oct");
    KeyType AKP = new StandardKeyType("AKP");

    /** Look up by name. Returns a standard constant if matched, otherwise a new instance. */
    static KeyType of(String name) { ... }
}
```

`StandardKeyType` is a package-private class with `equals`/`hashCode` based on `name()`, same pattern as `StandardAlgorithm`. `KeyType.of()` interns standard constants the same way `Algorithm.of()` does.

`KeyType.AKP` (Algorithm Key Pair, RFC 9964 §3) carries ML-DSA keys. The `alg` member is required and selects the parameter set; there is no `crv`. `pub` is the raw FIPS 204 public key and `priv` is the 32-byte seed only (the expanded private key is not a legal JWK form). A private key that has no seed, such as a PKCS#8 `expandedKey`-only key, cannot be exported to a JWK and the converter throws `JSONWebKeyException`. PEM decoding accepts all three RFC 9881 private key encodings (`seed`, `expandedKey`, `both`); a `both` key with an inconsistent seed is rejected by the JDK `KeyFactory` (RFC 9881 makes the check a SHOULD, so the library does not repeat it), and the embedded v2 `publicKey` field is ignored. The public key is derived from the seed by feeding it to the provider's ML-DSA `KeyPairGenerator` through a `SecureRandom` whose SPI allows exactly one 32-byte read and throws on any other use, so FIPS 204 KeyGen is the provider's; before a provider is first used for derivation it must reproduce the all-zero-seed public keys for ML-DSA-44, ML-DSA-65, and ML-DSA-87, and the result is cached per provider name. A JWK `priv` must be exactly 32 bytes and must derive the `pub` it is paired with. The RFC 9964 and RFC 9881 examples are pinned as known-answer tests.

`KeyType.OCT` represents symmetric keys per RFC 7517 Section 6.4. This ensures the JWK parser does not choke on `"kty": "oct"` entries in a JWKS response. Full symmetric JWK support (building/parsing `oct` keys) may be added in a future release, but the `KeyType` constant is defined now for forward compatibility.

**RSA-PSS keys:** No separate `KeyType.RSA_PSS` is defined. The IANA "JSON Web Key Types" registry does not include `"RSASSA-PSS"` as a `kty` value -- RSA-PSS keys use `"kty": "RSA"` on the wire, the same as PKCS#1 v1.5 keys. The algorithm distinction is in the `"alg"` parameter (e.g., `"PS256"`), not in `kty`. Internally, Java's `KeyFactory` uses `"RSASSA-PSS"` as an algorithm identifier for PSS-specific keys -- the `JSONWebKeyBuilder` and `JSONWebKeyParser` handle this distinction without exposing it through `KeyType`.

## 8. JWK / OAuth2

Same pattern as JWT -- remove Jackson annotations, use `Map<String, Object>` + `JSONProcessor`.

### JSONWebKey

```java
public class JSONWebKey {
    private final Algorithm alg;
    private final String crv;
    private final String kid;
    private final KeyType kty;
    private final String use;
    private final List<String> key_ops;     // RFC 7517 §4.3
    private final String x5u;               // RFC 7517 §4.6
    private final String d, dp, dq, e, n, p, q, qi;
    private final String x, y;
    private final List<String> x5c;
    private final String x5t;
    private final String x5t_256;
    private final Map<String, Object> customParameters;

    // Fluent getters for all fields
    public Algorithm alg() { ... }
    public String crv() { ... }
    public String kid() { ... }
    public KeyType kty() { ... }
    public String use() { ... }
    public List<String> keyOps() { ... }     // "key_ops"
    public String x5u() { ... }              // "x5u"
    public String d() { ... }
    // ... etc. for all key material fields
    public List<String> x5c() { ... }
    public String x5t() { ... }
    public String x5t_256() { ... }

    // Custom parameter access
    public Object get(String name) { ... }
    public String getString(String name) { ... }
    /** All parameters (known + custom) merged. */
    public Map<String, Object> parameters() { ... }

    // --- Serialization ---
    /**
     * toSerializableMap() handles the x5t#S256 mapping explicitly:
     * the Java field is x5t_256, but the serialized map key is "x5t#S256"
     * per the JWK spec (RFC 7517 Section 4.9).
     */
    public Map<String, Object> toSerializableMap() { ... }

    /**
     * fromMap() reads "x5t#S256" from the map and stores it in x5t_256.
     * Also reads "key_ops" and "x5u" into their typed fields (not customParameters).
     */
    public static JSONWebKey fromMap(Map<String, Object> map) { ... }

    public String toJSON() { ... }

    /**
     * Returns a new JSONWebKey with all private key material removed
     * ({@code d}, {@code dp}, {@code dq}, {@code p}, {@code q}, {@code qi}
     * set to null). Safe to serve from a public JWKS endpoint.
     *
     * <p>If this key has no private components, returns an instance equal to
     * this one.</p>
     */
    public JSONWebKey toPublicJSONWebKey() { ... }

    // --- Static convenience methods ---
    /** Build a JSON Web Key from an encoded PEM. */
    public static JSONWebKey build(String encodedPEM) { ... }
    /** Build a JSON Web Key from a certificate. */
    public static JSONWebKey build(Certificate certificate) { ... }
    /** Build a JSON Web Key from a private key. */
    public static JSONWebKey build(PrivateKey privateKey) { ... }
    /** Build a JSON Web Key from a public key. */
    public static JSONWebKey build(PublicKey publicKey) { ... }
    /** Parse a JSON Web Key to extract the public key. */
    public static PublicKey parse(JSONWebKey key) { ... }

    /**
     * Debug-friendly representation. Private key material fields (d, dp, dq, p,
     * q, qi) are replaced with "***" regardless of whether they are populated.
     * For the full content (public use), call {@link #toJSON()} explicitly or
     * access fields directly.
     */
    @Override
    public String toString() { ... }

    // equals / hashCode based on all fields (including private material)

    public static Builder builder() { ... }

    public static class Builder {
        public Builder alg(Algorithm algorithm) { ... }
        public Builder crv(String curve) { ... }
        public Builder kid(String keyId) { ... }
        public Builder kty(KeyType keyType) { ... }
        public Builder use(String use) { ... }
        public Builder keyOps(List<String> operations) { ... }
        public Builder x5u(String url) { ... }
        public Builder d(String d) { ... }
        public Builder dp(String dp) { ... }
        public Builder dq(String dq) { ... }
        public Builder e(String e) { ... }
        public Builder n(String n) { ... }
        public Builder p(String p) { ... }
        public Builder q(String q) { ... }
        public Builder qi(String qi) { ... }
        public Builder x(String x) { ... }
        public Builder y(String y) { ... }
        public Builder x5c(List<String> x5c) { ... }
        public Builder x5t(String x5t) { ... }
        public Builder x5t_256(String x5t_256) { ... }
        public Builder parameter(String name, Object value) { ... }
        public JSONWebKey build() { ... }
    }
}
```

### Private Key Material Handling

`JSONWebKey` can hold private key material (`d`, `dp`, `dq`, `p`, `q`, `qi` for RSA; `d` for EC/OKP; `priv` for AKP). Two defensive measures:

**1. Redacted `toString()`.** `toString()` replaces all private-material fields with `"***"`, so that a careless `log.debug("key={}", jwk)` or a Java debugger variables panel does not accidentally surface private key bytes. This is not security-critical (callers with JWK access can inspect fields directly), but it closes the most common foot-gun.

The current code uses `toString()` extensively in test failure messages and logs -- migrating it to always-redact prevents regressions where new debug logging inadvertently leaks private material.

**2. `toPublicJSONWebKey()`.** Returns a copy with all private fields nulled. Intended for serving a JWKS endpoint from a private key without manually filtering fields:

```java
// Build keypair, serve the public half on /.well-known/jwks.json
JSONWebKey privateKey = JSONWebKey.build(privateKeyPem);
JSONWebKey publicKey = privateKey.toPublicJSONWebKey();
// publicKey.d() is null, publicKey.n() and publicKey.e() are preserved
```

Note: `x5c` (certificate chain) is not treated as private material -- certificates are inherently public. `key_ops` is not filtered; callers who want to remove sign-specific ops (`sign`, `decrypt`, `unwrapKey`, `deriveKey`, `deriveBits`) from the public copy can do so manually via the builder.

### JSONWebKeyBuilder / JSONWebKeyParser

Currently use Jackson for JSON operations. Updated to use `JSONProcessor` via `JWTConfig.resolve()`, same pattern as encoder/decoder.

### JSONWebKeySetHelper

> Superseded by `discovery-and-jwks-simplification.md` — `JSONWebKeySetHelper` is deleted; the response-hardening defaults below are preserved on `FetchLimits`.

JWKS response parsing uses `JSONProcessor.deserialize()` returning `Map<String, Object>`, then navigates with standard map operations:

```java
Map<String, Object> response = jsonProcessor.deserialize(bytes);
String jwksUri = (String) response.get("jwks_uri");
```

#### Response Hardening Defaults

| Setting | Default | Rationale |
|---------|---------|-----------|
| `maxResponseBytes` | `1048576` (1 MiB) | Sized for realistic JWKS: 100 RSA-2048 keys with 3-cert `x5c` chains lands at ~400 KB; 100 RSA-4096 keys with `x5c` lands near 500 KB. 1 MiB gives headroom without enabling multi-GB response-body DoS. Survey: nimbus defaults to 50 KB, Google Tink to 500 KB -- 1 MiB is more permissive on the assumption that the caller picked the URL. Read is aborted mid-stream once the cap is exceeded; the library does not buffer past the limit. Exceeds → `ResponseTooLargeException`. |
| `maxRedirects` | `3` | Covers realistic "vendor URL changed" / "HTTP→HTTPS migration" / "domain consolidation" scenarios without enabling redirect-chain abuse. Matches the conservative end of library conventions (Apache HttpClient: 50, OkHttp: 20, Go `net/http`: 10, Python `requests`: 30). `HttpURLConnection`'s automatic redirect following is disabled (`setInstanceFollowRedirects(false)`); the library counts and follows redirects manually so the `maxResponseBytes` cap applies independently to each hop's body. Exceeds → `TooManyRedirectsException` (or equivalent). |
| `maxNestingDepth` | `16` | JSON object/array nesting depth applied at parse time. Mirrors the `JWTDecoder` default. A malicious JWKS response cannot stack-blow the parser. Exceeds → `JSONProcessingException` wrapped as `JSONWebKeySetException`. |
| `maxNumberLength` | `1000` | Digit-run length of a single JSON number applied at parse time. Mirrors the `JWTDecoder` default. Bounds the cost of `BigInteger`/`BigDecimal` construction so a pathological digit stream cannot pin a thread. Exceeds → `JSONProcessingException` wrapped as `JSONWebKeySetException`. |
| `maxObjectMembers` | `1000` | Number of members accepted in any single JSON object at parse time. Mirrors the `LatteJSONProcessor` default. Bounds the wide-object fan-out cost so a malicious response cannot make the parser allocate an arbitrarily wide map. Exceeds → `JSONProcessingException` wrapped as `JSONWebKeySetException`. |
| `maxArrayElements` | `10000` | Number of elements accepted in any single JSON array at parse time. Mirrors the `LatteJSONProcessor` default. Bounds the cost of building a wide `keys` array (and any other arrays in the response). Exceeds → `JSONProcessingException` wrapped as `JSONWebKeySetException`. |
| `allowDuplicateJSONKeys` | `false` | Duplicate object member names raise `JSONProcessingException` at parse time. Mirrors the `JWTDecoder` default. A response cannot smuggle a second `keys`/`kid` past the parser unless the caller explicitly opts in. |
| `connectTimeout` | (existing default) | Existing configuration retained. |
| `readTimeout` | (existing default) | Existing configuration retained. |

**Scheme restriction.** None. The library accepts `http://`, `https://`, or anything else that `HttpURLConnection` understands. Restricting to `https://` would complicate local testing (mock JWKS endpoints on `http://localhost`) with no real security benefit -- the caller chose the URL.

Tests (in §13):

- `// Use case: JWKS response of exactly maxResponseBytes accepted`
- `// Use case: JWKS response of maxResponseBytes + 1 rejected with ResponseTooLargeException (read aborted mid-stream)`
- `// Use case: 3 sequential 301 redirects succeed on the 4th fetch`
- `// Use case: 4 sequential redirects rejected (default maxRedirects=3)`
- `// Use case: Redirect chain where the final body exceeds maxResponseBytes rejected cleanly`
- `// Use case: Slow-body response aborted after readTimeout`

#### Future Work: Replace `HttpURLConnection`

> **TODO (deferred):** revisit the HTTP client choice. `java.net.HttpURLConnection` is the zero-dependency baseline but has well-known rough edges: connection pooling is JVM-wide and opaque; timeouts are coarse; redirect handling is either "fully automatic" or "do it yourself"; modern TLS configuration (SNI, ALPN, session reuse) is at the mercy of `sun.net.www.protocol.https` internals. The JDK 11+ `java.net.http.HttpClient` is a cleaner API but has its own issues (no fine-grained DNS-resolution control, known memory-retention behavior in certain response-body paths, no built-in response-size cap that plays nicely with our `maxResponseBytes`). Adopting it would require either (a) buffering the full body and then length-checking -- unacceptable, we want to abort mid-stream -- or (b) a `BodyHandler` that wraps the `Publisher<List<ByteBuffer>>` in a length-aware subscriber, which is workable but non-trivial. The decision is deferred. If and when this changes, the only public API surface affected is the set of exception types callers may see; the `maxResponseBytes` / `maxRedirects` / timeout fields persist across either implementation.

### AuthorizationServerMetaData / OpenIDConnect

Same pattern -- builder, `fromMap()`, `toSerializableMap()`, no annotations.

## 9. PEM/DER Enhancements: X.509 Without Private Classes

### Goal

Parse and generate X.509 certificates using our own DER encoder/decoder, eliminating the dependency on `java.security.cert.CertificateFactory` where possible. This gives us full control over the certificate structure and removes reliance on JDK internals.

### Current State

- The DER infrastructure (`DerInputStream`, `DerOutputStream`, `DerValue`, `Tag`, `ObjectIdentifier`) is mature and handles key encoding/decoding well.
- `PEMDecoder` handles X.509 certificate PEM blocks but delegates to `CertificateFactory.getInstance("X.509")` for the actual parsing.
- `PEMEncoder` can encode certificates in PEM format.
- `ObjectIdentifier` already defines OIDs for common algorithms (RSA, EC, EdDSA).

### DER infrastructure additions

Pieces required to support full X.509 certificate generation:

**DerValue factory methods:**
```java
DerValue.newBitString(byte[] bytes)        // wraps with 0x00 padding byte
DerValue.newGeneralizedTime(Date date)     // "yyyyMMddHHmmss'Z'" format
DerValue.newUTCTime(Date date)             // "yyMMddHHmmss'Z'" format
DerValue.newNull()                         // Tag.Null with empty body
DerValue.newASCIIString(String s)          // Tag.PrintableString
DerValue.newUTF8String(String s)           // Tag.UTFString (0x0C)
DerValue.getBitStringBytes()               // strips padding byte, returns raw bytes
```

**Tag constants** (need adding):
```java
Tag.UTFString = 12          // UTF-8 string
Tag.GeneralizedTime = 24    // GeneralizedTime (dates >= 2050)
// Set and Sequence already exist but need constructed-form bit set:
Tag.Set = 17 | 0b00100000      // always constructed
Tag.Sequence = 16 | 0b00100000 // always constructed
```

**ObjectIdentifier.encode(String)** -- converts dot-notation OID string to DER byte array. Handles the first two components (40*a + b encoding) and multi-byte encoding for components >= 128. Needs review for components >= 16384 (three-byte encoding).

**New OIDs needed:**
```java
ObjectIdentifier.X_520_DN_COMMON_NAME = "2.5.4.3"  // CN
// Plus for broader DN support:
// 2.5.4.6   (C - Country)
// 2.5.4.7   (L - Locality)
// 2.5.4.8   (ST - State)
// 2.5.4.10  (O - Organization)
// 2.5.4.11  (OU - Organizational Unit)
```

**X.509 Certificate Generation:**

Build TBSCertificate as a DER SEQUENCE following RFC 5280:

```
Certificate ::= SEQUENCE {
    tbsCertificate       TBSCertificate,
    signatureAlgorithm   AlgorithmIdentifier,
    signatureValue       BIT STRING
}

TBSCertificate ::= SEQUENCE {
    version         [0] EXPLICIT Version DEFAULT v1,     -- context tag 0xA0
    serialNumber        CertificateSerialNumber,         -- INTEGER
    signature           AlgorithmIdentifier,             -- SEQUENCE { OID, NULL }
    issuer              Name,                            -- SEQUENCE { SET { SEQUENCE { OID, PrintableString } } }
    validity            Validity,                        -- SEQUENCE { UTCTime, UTCTime }
    subject             Name,                            -- same as issuer for self-signed
    subjectPublicKeyInfo SubjectPublicKeyInfo            -- raw bytes from PublicKey.getEncoded()
}
```

Construction notes:
- Signing uses `java.security.Signature` with the algorithm chosen via `Algorithm` argument (no hardcoding).
- Time encoding uses UTCTime for dates before 2050, GeneralizedTime after (per RFC 5280).
- The result is passed back through `CertificateFactory` to get an `X509Certificate` object -- this is acceptable since CertificateFactory is standard JDK, not private API. The goal is to avoid private classes for *construction*, not necessarily for the return type.
- EC algorithm identifier sequences must include the curve OID alongside the algorithm OID (not NULL).
- EdDSA must be supported.
- v3 extensions are out of scope (see "Scope" below).

### Enhancements

**DER Infrastructure:**

| Class | Enhancement |
|-------|-------------|
| `DerValue` | Add factory methods: `newBitString()`, `newUTCTime()`, `newGeneralizedTime()`, `newNull()`, `newASCIIString()`, `newUTF8String()`. Add `getBitStringBytes()`. Add constructor `DerValue(Tag, DerOutputStream)`. Use `Instant` instead of `Date` for time methods. |
| `DerOutputStream` | Add `writeValue(byte[])` for raw byte injection (needed for `PublicKey.getEncoded()` passthrough). |
| `DerInputStream` | Handle zero-length values gracefully -- a `length == 0` case must not cause a read failure. |
| `Tag` | Add `GeneralizedTime = 24`, `UTFString = 12`. Verify `Set` and `Sequence` constants have the constructed bit set. |
| `ObjectIdentifier` | Add `encode(String)` for dot-notation to DER bytes. Add `X_520_DN_COMMON_NAME` and other DN attribute OIDs. Review multi-byte encoding for large component values. |

**X.509 Certificate Generation:**

Build self-signed or CA-signed certificates from components. API:

```java
public class X509CertificateBuilder {
    public X509CertificateBuilder serialNumber(BigInteger serial) { ... }
    public X509CertificateBuilder issuer(String commonName) { ... }
    public X509CertificateBuilder subject(String commonName) { ... }
    public X509CertificateBuilder validity(Instant notBefore, Instant notAfter) { ... }
    public X509CertificateBuilder publicKey(PublicKey key) { ... }

    /** Build the DER-encoded certificate, sign it, return PEM string. */
    public String buildPEM(PrivateKey signingKey, Algorithm signatureAlgorithm) { ... }

    /** Build and return an X509Certificate object via CertificateFactory. */
    public X509Certificate build(PrivateKey signingKey, Algorithm signatureAlgorithm) { ... }
}
```

Supported signature algorithms: RS256, RS384, RS512, ES256, ES384, ES512, Ed25519, Ed448, PS256, PS384, PS512.

The `build()` method constructs TBSCertificate DER, signs with `java.security.Signature`, wraps in the outer Certificate SEQUENCE, and optionally parses via `CertificateFactory` to return `X509Certificate`. Using CertificateFactory for the return type is acceptable -- it's standard JDK API, not private.

**X.509 Certificate Parsing (DER -> structured fields):**

Parse TBSCertificate fields from DER-encoded certificate bytes without `CertificateFactory`:

- Version, serial number, signature algorithm
- Issuer and subject distinguished names
- Validity period (notBefore, notAfter)
- Subject public key info -> `PublicKey` (via `KeyFactory` + `X509EncodedKeySpec`, standard JDK)

Primary use case: extracting the public key and metadata from PEM-encoded certificates in environments where `CertificateFactory` may not be desirable or for round-trip fidelity.

### Scope

The goal is to handle the common X.509 use cases in JWT/JWK workflows -- generating self-signed certificates, extracting public keys from certificates, and `x5c` chain handling. Full PKIX path validation, CRL/OCSP checking, and v3 extensions are out of scope, but the DER infrastructure should be extensible enough to add them later.

## 10. Key and Secret Generation

Two focused utility classes own the random-key helpers, with names that match the prior art on the per-family `Signer` / `Verifier` factories (alg/spec first):

**`KeyPairs` -- asymmetric key generation:**
- `generateRSA_2048()`, `generateRSA_3072()`, `generateRSA_4096()`
- `generateRSAPSS_2048()`, `generateRSAPSS_3072()`, `generateRSAPSS_4096()`
- `generateEC_256()`, `generateEC_384()`, `generateEC_521()`
- `generateEd25519()`, `generateEd448()`
- `generateMLDSA_44()`, `generateMLDSA_65()`, `generateMLDSA_87()`

**`HMACSecrets` -- HMAC secret generation:**
- `generateSHA256()`, `generateSHA384()`, `generateSHA512()`

The underlying `SecureRandom`-backed random helper is package-private; callers that need a custom byte length implement it themselves.

JWK thumbprints live as instance methods on the domain object: `JSONWebKey.thumbprintSHA1()` and `JSONWebKey.thumbprintSHA256()`. See "JWK Thumbprint Canonicalization" below.

**Moved to `org.lattejava.jwt.x509.X509`:** the X.509 fingerprint and thumbprint helpers (`fingerprintSHA1`, `fingerprintSHA256`, `thumbprintSHA1`, `thumbprintSHA256`, `fingerprintToThumbprint`, `thumbprintToFingerprint`) — see [Section 6: X.509 Facade](#6-x509-facade).

### JWK Thumbprint Canonicalization (RFC 7638)

RFC 7638 §3 requires a **specific canonical JSON form** for thumbprint computation:

1. Only the REQUIRED members for the key type are included.
2. Members are ordered lexicographically by Unicode code point of the JSON member name.
3. No whitespace is permitted.
4. UTF-8 encoding.

This form is **incompatible with a pluggable `JSONProcessor`**: a user-supplied implementation (Jackson, Gson, a custom encoder) might reorder keys, insert whitespace, or produce a different string representation of the same logical JSON value. If two services computing the same thumbprint disagree on canonicalization, `kid` lookups break silently across the infrastructure.

A naive Jackson-with-`LinkedHashMap` approach can appear to produce canonical output but only by accident: it requires (a) the serializer iterates the map in insertion order, (b) the serializer adds no whitespace, (c) nobody has reconfigured the `ObjectMapper` with `SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS`, (d) the `LinkedHashMap` contract is preserved. None of these are guaranteed by the `JSONProcessor` contract.

**Implementation:** `JSONWebKey.thumbprintSHA1()` and `JSONWebKey.thumbprintSHA256()` route through an internal `CanonicalJSONWriter` (not `JSONProcessor`) that produces RFC 7638-compliant output unconditionally. The writer is ~40 LOC, supports only the primitive types needed for JWK thumbprint members (strings, numbers, booleans, null), and lives under `org.lattejava.jwt.internal`. It is package-private and never exposed via public API.

Required members per key type (per RFC 7638 §3.2 and RFC 8037 §2):

| `kty` | Required members (in lex order) |
|-------|---------------------------------|
| `RSA` | `e`, `kty`, `n` |
| `EC` | `crv`, `kty`, `x`, `y` |
| `OKP` (Ed25519/Ed448) | `crv`, `kty`, `x` |
| `AKP` (ML-DSA) | `alg`, `kty`, `pub` |
| `oct` | `k`, `kty` |

**Input canonicalization is the caller's responsibility.** `CanonicalJSONWriter` canonicalizes key *ordering* and whitespace; it emits string *values* exactly as stored on the `JSONWebKey`. RFC 7518 §6.3.1.1 specifies a canonical byte encoding for RSA `n`/`e` (unsigned big-endian, no leading zero octets); similar rules apply to EC `x`/`y` and OKP `x`. If a `JSONWebKey` is built via `JSONWebKey.build(PublicKey)`, the library produces RFC 7518-canonical bytes automatically. If a `JSONWebKey` is built via the `Builder` with hand-constructed base64url strings, leading-zero padding or non-minimal encodings produce a *different* thumbprint than the canonical form -- callers who interoperate with external services MUST supply canonically-encoded values. This matches the behavior of jjwt, nimbus-jose-jwt, and auth0 java-jwt.

### Internal SHAKE256 Implementation (for OIDC Ed448 `at_hash` / `c_hash`)

**Motivation.** OpenID Connect `at_hash` and `c_hash` are computed with an algorithm-matched digest. For Ed448 the matched digest is SHAKE256 (FIPS 202). Stock `SunEC` uses SHAKE256 internally to implement Ed448 sign/verify but does **not** register it as a public `java.security.MessageDigest` service on any shipping JDK. `MessageDigest.getInstance("SHAKE256")` therefore throws `NoSuchAlgorithmException` on a stock JDK even when Ed448 sign/verify itself works. To keep the library zero-dependency for the Ed448 OIDC-hashing path, the library ships a minimal FIPS 202 SHAKE256 implementation and prefers a JCE-registered provider when one is available.

**Design.**

- New package-private class: `org.lattejava.jwt.internal.SHAKE256`.
- Self-contained implementation of FIPS 202 Keccak-f[1600] plus the SHAKE256 sponge (rate = 1088 bits, capacity = 512 bits, domain separator `0x1F`).
- Not registered as a JCE `Provider` or `MessageDigest` service. Called directly from `OpenIDConnect.generate_hash` in the `Ed448` branch; the SHA-2 branches continue to route through `MessageDigest.getInstance`.
- API is intentionally minimal:
  ```java
  final class SHAKE256 {
      // Returns `outputBytes` of SHAKE256 output for the given input.
      // Prefers a JCE-registered "SHAKE256" provider if one is available and
      // passes an internal self-test; otherwise falls back to the bundled
      // FIPS 202 implementation.
      static byte[] digest(byte[] input, int outputBytes);
  }
  ```
- The Ed448 branch of `OpenIDConnect.generate_hash` requests 57 bytes (228 bits), matching `114 * 8 / 2 = 456 / 8 = 57`. Today's code slices the digest with `Arrays.copyOfRange`; the new implementation directly squeezes the requested length.

**Provider preference (FIPS-aware).** Deployments that need FIPS 140 compliance will register a validated provider such as **BC-FIPS** (BouncyCastle FIPS, 1.0.2+) that exposes SHAKE256 via the standard JCA `MessageDigest` service. Calling our bundled implementation directly in that environment would bypass the FIPS boundary for `at_hash`/`c_hash`. To preserve FIPS compliance when a validated provider is present, `SHAKE256.digest(...)` **prefers the JCE-registered provider** and only falls back to the internal implementation when none is available.

- **Lazy probe.** On the first call to `SHAKE256.digest(...)`, the class probes `MessageDigest.getInstance("SHAKE256")`. Class-load-time probing is not used because BC / BC-FIPS is typically registered during application startup but after class-load of unrelated library classes; lazy probing ensures we see providers registered at any point before the first OIDC hash is computed.
- **Self-test at probe time.** Probing is not limited to `getInstance` success. We execute a one-shot `digest(buf, 0, 57)` against a known SHAKE256 KAT pair (input + expected 57-byte output) at probe time and compare the result with `MessageDigest.isEqual`. If the provider registers SHAKE256 but its variable-length digest is broken, incomplete, or inconsistent, the self-test fails and we fall back to the internal implementation. This protects against partial/incorrect provider registrations.
- **Caching.** On successful probe we cache the `Provider` (not the `MessageDigest` instance — `MessageDigest` is not thread-safe and cannot be reused across threads). Subsequent calls execute `MessageDigest.getInstance("SHAKE256", cachedProvider)` to bind to the same provider without rescanning. The cache is a `volatile` reference; a benign race on first call results in two threads probing independently and arriving at the same answer.
- **Lifetime.** The decision (JCE provider vs. internal) is cached for the lifetime of the VM. Providers are rarely unregistered in practice; if a caller removes a provider mid-run, the library continues to use the cached reference until VM exit.
- **No registration.** The library never calls `Security.addProvider` or `Security.insertProviderAt`. It does not register its internal SHAKE256 as a JCA service. The only JCA interaction is a read-only `MessageDigest.getInstance` probe.

**Drift / conformance risk.** SHAKE256 is a deterministic, fully specified function (FIPS 202 §6.2). Any conformant implementation produces bit-identical output for identical input — there is no implementation latitude (no blinding, no keying, no parameter choices). Both the bundled implementation and any JCA-registered provider (BC, BC-FIPS, etc.) produce identical results for identical inputs, so the choice between them is a *trust boundary* decision (FIPS compliance), not a behavioral one. Conformance of the bundled implementation is verified with the NIST CAVP SHAKE256 Known-Answer Test vectors in the test plan; cross-validation against BouncyCastle over randomized inputs provides additional assurance.

**FIPS compliance note.** Preferring the JCE provider makes *FIPS compliance possible* when the caller deploys a FIPS-validated provider and enables FIPS mode — it does not make the library itself FIPS-validated (libraries are not validated; cryptographic modules are). Callers remain responsible for provisioning BC-FIPS (or equivalent), configuring `java.security` for FIPS mode, and validating their full application stack.

**Provenance.** The bundled implementation is derived from a public-domain reference (e.g., XKCP or `tiny_sha3`) adapted to Java; the source is credited in the file header. No third-party runtime dependency is introduced.

**Non-goal.** The library does not expose `SHAKE256` as a public API, does not register it as a JCA service, and does not support SHAKE128, cSHAKE, or other Keccak variants. The implementation serves exactly one internal caller.

## 11. Exception Hierarchy

The exception hierarchy:

| Exception | Parent | Purpose |
|-----------|--------|---------|
| `JSONProcessingException` | `JWTException` | JSON serialization/deserialization failures. Thrown by `JSONProcessor` implementations. |
| `JSONWebKeyException` | `JWTException` | Failures producing or consuming a `JSONWebKey`. |
| `TooManyRedirectsException` | `JWTException` | `JSONWebKeySetHelper` exceeded `maxRedirects` while fetching a JWKS URL. |

Other exceptions:

- `JWTException` (base, extends `RuntimeException`)
- `InvalidJWTException`, `InvalidJWTSignatureException`, `InvalidKeyLengthException`, `InvalidKeyTypeException`
- `JWTExpiredException`, `JWTUnavailableForProcessingException`
- `JWTSigningException`, `JWTVerifierException`
- `MissingSignatureException`, `MissingVerifierException`
- `MissingPrivateKeyException`, `MissingPublicKeyException`
- `ResponseTooLargeException`
- `DerDecodingException`, `DerEncodingException`
- `PEMDecoderException`, `PEMEncoderException`
- `JSONWebKeyParserException`

`JWT.equals` includes the `Header` in the comparison; for claim-only comparison use `JWT.claimsEquals(JWT)`.

### Exception Message House Style

All exception messages thrown from `src/main/java` follow a single set of rules. The goal is consistency so log scans, assertions, and human readers all see the same shape regardless of which file threw. Applied library-wide by the 2026-04-22 exception-hygiene pass; future additions must keep the style.

- **No terminal period.** `"Header [typ] does not match expectedType"` — not `"...expectedType."`
- **Sentence case.** First word capitalized; the rest lowercase unless a proper noun.
- **Proper-noun casing preserved:** `JWT`, `JOSE`, `JWK`, `JWKS`, `JSON`, `PEM`, `DER`, `ECDSA`, `RSA`, `EdDSA`, `HMAC`, `OID`, `Ed25519`, `Ed448`. Do not write `Jwt`, `Json`, `Jwks`, etc.
- **`[square brackets]` around interpolated names and values.** No parentheses for values.
  - `"Header [typ] [" + typ + "] does not match expectedType [" + expectedType + "]"`
- **Mismatch phrasing:** `"expected [X] but found [Y]"`.
- **Numeric values carry units.** `"Key length [128] bits"` not `"Key length [128]"`.
- **Subject-first.** `"Header [alg] is missing"` not `"Missing header [alg]"`. (Exception: the `Missing*Exception` semantic types — see below — which take no message at all.)
- **Uniform nouns.** `Header [name]`, `Claim [name]`, `JWK [name]`. Do not mix in `"Header parameter [name]"` or equivalent variants.
- **No contractions.** Use `cannot`, `is not`, `does not`.
- **No absolute paths.** When echoing a caller-supplied file path, echo exactly what the caller passed; do not call `Path.toAbsolutePath()` and leak the process working directory into the message.

### Semantic Exceptions

Some exceptions carry their meaning primarily in their type. The contract is narrower than "no message":

- **`InvalidJWTSignatureException` is message-less and cause-less by design.** Signature verification failed, and no additional context is safe to expose. Propagating a JCA-level detail such as "Signature length not correct" would turn verification failures into an oracle that leaks information about the shape of the rejected ciphertext to an attacker probing forged variations. The type is the whole signal; do not add a message or cause.

- **The `Missing*` semantic types may carry context that varies between throw sites.** The type identifies the kind of failure; the message narrows the throw site so callers and operators can diagnose without re-deriving it from a stack trace. Keep the leading phrase uniform so assertions can start-match on it, and append the varying context after a `;` separator.
  - `MissingVerifierException` — no `Verifier` supplied / matched for the token's `alg`. Message includes the algorithm name.
  - `MissingSignatureException` — the token has no signature segment. Message names the shape that was expected.
  - `MissingPrivateKeyException` / `MissingPublicKeyException` — PEM or JWK did not contain the key material the caller asked for. Message names the expected key type where available.

  Tests against these types should assert on the exception class plus (where text matters) the stable leading phrase — not on the full message string, since the trailing context is allowed to evolve.

### Cause Chaining

Every `catch (Throwable t)` rethrow chains `t` as the cause of the rethrown exception. This is mechanical: `throw new SomeException(msg, e)` rather than `throw new SomeException(msg)`. Exception classes that lacked a `(Throwable)` or `(String, Throwable)` constructor have had one added.

Exceptions:
- **Pure validation re-throws** (the catch body is turning a caught exception into a caller-facing one with no new underlying cause worth preserving) may pass `null`. Rare.
- **Intentional swallows** exist in exactly two sites and are commented as such: `internal.http.AbstractHttpHelper` (best-effort response-body drain on error) and `SHAKE256` (JCA provider probe self-test).

No `throw new RuntimeException(...)` in main sources. Use a typed `JWTException` subclass, or `IllegalStateException` / `IllegalArgumentException` for programmer-error conditions at internal boundaries where a `JWTException` would be inappropriate.

### `ClassCastException` vs `InvalidJWTException`

`ClassCastException` is reserved for caller-supplied `Class<?>` mismatches — dev-time errors where the caller's static type choice is wrong. Everything else that used to be a CCE is now `InvalidJWTException`.

- `getString("iss")` where `iss` is a number in the token → **`InvalidJWTException`** ("Claim [iss] is not a String"). The token is malformed, not the caller's code.
- `getList("roles", Foo.class)` where roles is a list of maps that do not fit `Foo` → **keep `ClassCastException`**. The caller's class choice is the wrong shape; the token is fine.
- Plain reflective class cast on a caller-supplied `Class<?>` → **keep `ClassCastException`**.

### Attacker-Controlled Values

Any string that originated in a JWT header, a remote JWKS response, a redirect `Location`, or another attacker-influenced source is passed through `internal.MessageSanitizer.forMessage(...)` before interpolation into an exception message. The sanitizer:

- **Replaces ASCII control characters** (< 0x20, including `\r\n\t`) with `?` to prevent log-injection via CRLF or terminal escape sequences.
- **Truncates at 256 characters** with an ellipsis suffix to prevent log-volume blowup from a maliciously large header value.

This is not a secrets protection — the values sanitized (`typ`, `crit` entries, redirect `Location`) are not sensitive. It is insurance against downstream log pipelines that do not themselves escape or size-limit. Do **not** wrap values the library itself controls (built-in algorithm names, claim-name constants) — sanitization is only for inputs outside the library's control.

### Time-Exception Diagnostic Accessors

`JWTExpiredException` and `JWTUnavailableForProcessingException` expose the full comparison context as typed accessors (`getExpiration()` / `getNotBefore()` / `getNow()` / `getClockSkew()`), not only as a prebaked message. Callers handling these exceptions programmatically can read the operands directly instead of parsing the message string.

## 12. Performance Considerations

- **Map intermediary overhead:** Building a `LinkedHashMap` with ~7-10 entries is cheap (hundreds of nanoseconds). The trade-off vs. Jackson's reflection-based annotation processing is likely neutral or favorable for small payloads.
- **Built-in parser:** No reflection, no annotation processing, no module system. For JWT-sized payloads (~200-500 bytes of JSON), a hand-rolled parser can match or beat Jackson.
- **Number representation:** `Long` fast-path for integer digit runs ≤18 chars avoids `BigInteger` allocation for the common case (epoch-second timestamps, version numbers). `BigInteger` is reserved for genuinely large integer values where precision matters; `BigDecimal` is always used for decimal values.
- **Crypto dominates:** Signature operations (RSA, EC, HMAC) are orders of magnitude slower than JSON serialization. The JSON layer is not the bottleneck.
- **Benchmark plan:** Once implemented, benchmark against the current Jackson-based version and against other JWT libraries (JJWT, auth0, nimbus) for encode/decode throughput.

## 13. Test Plan

All tests should include a use-case comment at the top describing the scenario: `// Use case: <description>`.

**Test pattern.** The test suite uses TestNG with `@DataProvider`-fed parameterized tests for cases that vary over a dimension (algorithm family, input permutation, boundary value): a single `@Test(dataProvider = "...")` method with a `@DataProvider` method returning `Object[][]` is preferred over N copy-pasted single-case tests. The use-case bullets in this section describe the *test intent*; the implementing test class should collapse dimensional variants into a DataProvider where one exists. For cases marked "DataProvider over {X, Y, Z}" the data provider is named explicitly; other cases should still be refactored into DataProviders when the boundary condition varies predictably (e.g., malformed-input tests, algorithm-family tests).

### Unit Tests

**LatteJSONProcessor (critical -- new code):**
- // Use case: Round-trip serialization of every JSON type (object, array, string, integer, decimal, boolean, null)
- // Use case: Nested structures (objects within arrays within objects)
- // Use case: Unicode string escaping (multi-byte characters, control characters, surrogate pairs)
- // Use case: Empty objects and arrays
- // Use case: Large numbers (BigInteger beyond Long.MAX_VALUE, BigDecimal with high precision)
- // Use case: Malformed JSON input (unterminated strings, trailing commas, invalid escapes, truncated input)
- // Use case: JSON with duplicate keys (last-wins or reject -- decide and test)
- // Use case: Deeply nested structures (stack depth boundary)

**StandardAlgorithm / StandardKeyType:**
- // Use case: equals/hashCode contract -- two instances with the same name are equal
- // Use case: of() returns interned constant for standard names (reference equality with ==)
- // Use case: of() returns new instance for unknown names
- // Use case: Case sensitivity -- "rs256" vs "RS256" (decide behavior and test)

**JWT.Builder:**
- // Use case: Builder reusability -- build(), modify, build() again produces independent instances
- // Use case: claim("exp", numericValue) routes to exp field with type coercion
- // Use case: claim("exp", "not-a-number") throws IllegalArgumentException
- // Use case: claim("iss", stringValue) routes to iss field
- // Use case: claim("custom", value) stores in customClaims
- // Use case: Null claim values are omitted from build result

**JWT.fromMap():**
- // Use case: Time claim with Long value converts to Instant
- // Use case: Time claim with Integer value converts to Instant
- // Use case: Time claim with BigDecimal value converts to Instant
- // Use case: Time claim with String value throws InvalidJWTException
- // Use case: Unknown claims pass through to customClaims as-is
- // Use case: String claims (iss, sub, jti) with non-string values throw InvalidJWTException

**JWT.toSerializableMap():**
- // Use case: Instant values serialize to epoch seconds (long)
- // Use case: Null claims are omitted
- // Use case: Custom claims merge after registered claims, no collisions

**JWT claim accessors:**
- // Use case: getInteger() on BigInteger value returns narrowed int
- // Use case: getFloat() on BigDecimal value returns narrowed float
- // Use case: getNumber() on BigInteger returns the BigInteger directly (no coercion)
- // Use case: getObject() returns the raw value without coercion
- // Use case: getList("name", String.class) with all-String list returns typed List<String>
- // Use case: getList("name", String.class) with mixed-type list throws ClassCastException
- // Use case: getList("name") returns List<Object>
- // Use case: Accessor for missing claim returns null

**JWT audience helpers:**
- // Use case: hasAudience("x") returns true when audience list contains "x"
- // Use case: hasAudience("x") returns false when audience list does not contain "x"
- // Use case: hasAudience("x") returns false when audience is empty
- // Use case: hasAudience(null) returns false

**JWT equals / claimsEquals:**
- // Use case: Two JWTs with identical claims and identical Headers are equal
- // Use case: Two JWTs with identical claims but different Headers are NOT equal (strict equals)
- // Use case: Builder-constructed JWT (no Header) is NOT equal to decoded JWT with same claims
- // Use case: claimsEquals() returns true when claim fields match, regardless of Header
- // Use case: claimsEquals() returns false when any claim field differs
- // Use case: claimsEquals() ignores AudienceSerialization (STRING_WHEN_SINGLE vs ALWAYS_ARRAY with same audience list IS claimsEquals-equal -- serialization mode is not part of the claim-set comparison; settled question §15)

**Header.Builder:**
- // Use case: parameter("alg", ...) or parameter("typ", ...) behavior (reject or override -- decide and test)
- // Use case: Custom parameters accessible via get() and parameters()

### Integration Tests

**Round-trip encode/decode for every algorithm:**
- // Use case: HS256/384/512 -- build JWT, encode with HMACSigner, decode with HMACVerifier, verify all claims preserved
- // Use case: RS256/384/512 -- same with RSA key pair
- // Use case: PS256/384/512 -- same with RSA-PSS key pair
- // Use case: ES256/384/512 -- same with EC key pair (P-256, P-384, P-521)
- // Use case: Ed25519 -- same with Ed25519 key pair
- // Use case: Ed448 -- same with Ed448 key pair

**Cross-processor compatibility:**
- // Use case: Encode with LatteJSONProcessor, decode with JacksonJSONProcessor -- claims match
- // Use case: Encode with JacksonJSONProcessor, decode with LatteJSONProcessor -- claims match
- // Use case: Custom claims with BigInteger/BigDecimal survive cross-processor round-trip

**Verifier selection strategies:**
- // Use case: Single verifier -- canVerify() checked, signature verified
- // Use case: Map<String, Verifier> -- kid-based lookup from header
- // Use case: Function<Header, Verifier> -- custom resolver using any header parameter

**Post-decode validation:**
- // Use case: Validator that checks issuer -- accepted when correct, InvalidJWTException when wrong
- // Use case: Validator that checks audience -- accepted when present, rejected when missing

**Signers/Verifiers factory:**
- // Use case: Signers.forHMAC(HS256, secret) creates HMACSigner
- // Use case: Signers.forHMAC(RS256, secret) throws IllegalArgumentException (non-HMAC algorithm)
- // Use case: Signers.forAsymmetric(RS256, pemString) creates RSASigner from PEM
- // Use case: Signers.forAsymmetric(HS256, pem) throws IllegalArgumentException (non-asymmetric algorithm)
- // Use case: Signers.forAsymmetric(ES256, privateKey) creates ECSigner from PrivateKey
- // Use case: Verifiers.forAsymmetric(RS256, publicKey) creates RSAVerifier
- // Use case: Verifiers.forHMAC(HS256, byte[]) and forHMAC(HS256, String) produce signers that verify each other's signatures when secret bytes match

**Unsecured decode:**
- // Use case: decodeUnsecured() parses claims and header without signature verification
- // Use case: decodeUnsecured() on a signed token returns claims (signature ignored)
- // Use case: decodeUnsecured() on malformed input throws InvalidJWTException

### Security Tests

**Algorithm confusion and `none`:**
- // Use case: Algorithm "none" attack -- token with alg:none rejected with MissingVerifierException
- // Use case: Case-variant "none" -- DataProvider over {"none", "None", "NONE", "nOnE"} -- each produces a distinct non-standard Algorithm instance that no built-in verifier accepts; all rejected with MissingVerifierException
- // Use case: Algorithm confusion -- RSA public key material used as HMAC secret, single RSA verifier rejects
- // Use case: Algorithm confusion -- HMAC forgery token passed to `Map<String, Verifier>` with correct kid pointing to HMAC verifier built with real shared secret -- InvalidJWTSignatureException
- // Use case: Cross-algorithm -- EC-signed token with RSA verifier rejected via canVerify (MissingVerifierException)

**Signature / structure:**
- // Use case: Missing signature segment -- two-part token rejected with MissingSignatureException
- // Use case: Four-part token (e.g., JWE-looking) -- rejected with InvalidJWTException
- // Use case: Tampered payload -- valid header/signature with modified payload fails verification
- // Use case: Signature segment with `=` padding rejected (base64url strictness)
- // Use case: Header segment containing whitespace rejected (base64url strictness)
- // Use case: Segment with `+` or `/` characters (standard base64, not URL-safe) rejected
- // Use case: HMAC verifier uses constant-time comparison (regression test: measure timing variance under known-wrong signatures)

**Time claims:**
- // Use case: Expired token rejected with JWTExpiredException
- // Use case: Not-yet-valid token rejected with JWTUnavailableForProcessingException
- // Use case: Clock skew allows slightly expired token when configured
- // Use case: Default clock skew is Duration.ZERO

**Crit header:**
- // Use case: Token with crit header listing unknown parameter -- rejected with InvalidJWTException
- // Use case: Token with crit header listing parameter registered via criticalHeaders -- accepted
- // Use case: Token with empty crit array -- accepted (no critical parameters to check)

**Verifier selection:**
- // Use case: Map<String, Verifier> with missing kid in header -- rejected with MissingVerifierException
- // Use case: Map<String, Verifier> with unrecognized kid -- rejected with MissingVerifierException

**Decoder defenses:**
- // Use case: expectedType set, token has matching typ -- accepted
- // Use case: expectedType set, token has different typ -- rejected with InvalidJWTException
- // Use case: expectedType set, token has no typ -- rejected with InvalidJWTException
- // Use case: expectedType case-insensitive match ("JWT" vs "jwt")
- // Use case: expectedAlgorithms set, token alg in set -- accepted
- // Use case: expectedAlgorithms set, token alg not in set -- rejected before verifier selection
- // Use case: expectedAlgorithms with a custom Algorithm implementation whose equals/hashCode is Object-identity -- match still works because the decoder keys by name()
- // Use case: Token exceeding maxInputBytes rejected with InvalidJWTException before parsing
- // Use case: JSON payload exceeding maxNestingDepth rejected with JSONProcessingException
- // Use case: JSON header containing a 1001-digit number rejected with JSONProcessingException before BigInteger allocation (DataProvider over {header, payload} x {integer, decimal, integer-with-exponent})
- // Use case: Duplicate JSON key in payload rejected by default
- // Use case: Duplicate JSON key accepted when allowDuplicateJSONKeys=true

**Segment count (DataProvider-driven, input → expected exception):**
- // Use case: "a.b" (two segments, no signature) → MissingSignatureException
- // Use case: "a.b." (trailing dot, empty third segment) → accepted by decodeUnsecured; authenticated decode passes empty-bytes signature to verifier.verify (which rejects for every built-in verifier)
- // Use case: "a.b.c" → proceeds to base64url / signature-verification flow
- // Use case: "a.b.c.d" (four segments) → InvalidJWTException
- // Use case: "a.b.c.d.e" (five segments, JWE-looking) → InvalidJWTException
- // Use case: ".b.c" (empty first segment) → InvalidJWTException (base64url strictness)
- // Use case: "a..c" (empty second segment) → InvalidJWTException

**ECDSA format conformance (DataProvider over {ES256, ES384, ES512, ES256K}):**
- // Use case: Round-trip sign -> JOSE-encode (R||S) -> JOSE-decode -> DER re-encode -> verify succeeds
- // Use case: Signature of length != 2 * curveIntLength rejected with InvalidJWTException (wrong-length signature)
- // Use case: ES512 signature is exactly 132 bytes (P-521 uses 66-byte integers) -- 128-byte input rejected
- // Use case: Signature with integer high bit set round-trips through DER re-encoding (the library adds a leading zero byte)
- // Use case: Signature with leading-zero integer (R has MSB=0x00) decodes and verifies correctly

**ECDSA low-level attacks (DataProvider):**
- // Use case: ES256 signature forged as all-zero bytes rejected (length mismatch, never reaches JCA)
- // Use case: ES256 signature of length 64 where R=0 and S=0 rejected by JCA Signature.verify on JDK 17+ baseline

**RSASSA-PSS parameters (DataProvider over {PS256, PS384, PS512}):**
- // Use case: Round-trip sign -> verify with the library's explicit PSSParameterSpec
- // Use case: Signature forged with salt length != hash length rejected (regression test -- catches any drift from the RFC 7518 §3.5 contract)
- // Use case: Signature forged with MGF1 using a different hash than the signature hash rejected

**EC public-key validation:**
- // Use case: ES256 verifier constructed from an ECPublicKey with off-curve coordinates rejected at construction (InvalidKeyTypeException or InvalidKeySpecException wrapped)
- // Use case: ES256 verifier constructed from an ECPublicKey that is the point at infinity rejected
- // Use case: ES256 verifier constructed from a normal on-curve P-256 key succeeds

**Signer / Verifier thread-safety (DataProvider over every built-in Signer/Verifier):**
- // Use case: 32 concurrent sign() calls on a single shared Signer produce 32 distinct valid signatures, each of which verifies against the corresponding payload
- // Use case: 32 concurrent verify() calls on a single shared Verifier return consistent results (no state corruption, no unexpected exceptions)

**Time-claim numeric bounds (DataProvider over {exp, nbf, iat} x {Long.MAX_VALUE, Long.MIN_VALUE, BigInteger(Long.MAX_VALUE)+1, BigInteger(Long.MIN_VALUE)-1, BigDecimal("1e30"), BigDecimal("-1e30")}):**
- // Use case: Time-claim value at exactly Instant.MAX.getEpochSecond() accepted (boundary)
- // Use case: Time-claim value at exactly Instant.MIN.getEpochSecond() accepted (boundary)
- // Use case: Time-claim value = Long.MAX_VALUE rejected with InvalidJWTException (exceeds Instant bounds)
- // Use case: Time-claim value = BigInteger exceeding Long.MAX_VALUE rejected before longValue() narrowing
- // Use case: Time-claim value = BigDecimal("1e30") rejected before conversion

**Network-addressed headers (jku / x5u / jwk):**
- // Use case: JWT with jku header referencing localhost:12345 decodes without issuing any network connection (verified by a test-local socket that would accept and log)
- // Use case: JWT with x5u header referencing a remote URL decodes without issuing any network connection
- // Use case: JWT with inline jwk header parses the jwk map into Header.parameters() but does not construct a Verifier from it
- // Use case: VerifierResolver.from(h -> buildVerifierFrom(h.get("jwk"))) works -- explicit opt-in path for jwk-based verification

**JSONWebKeySetHelper response hardening:**
- // Use case: Response of exactly maxResponseBytes accepted
- // Use case: Response of maxResponseBytes + 1 rejected with ResponseTooLargeException (mid-stream abort verified by server-side Content-Length observation)
- // Use case: 3 sequential 301 redirects followed, 4th response returned
- // Use case: 4 sequential redirects rejected with TooManyRedirectsException (or equivalent)
- // Use case: Redirect to a new host whose body exceeds maxResponseBytes still rejected cleanly (size cap applies per-hop)
- // Use case: HTTP (not HTTPS) URL accepted (no scheme restriction by default)

**Key-length enforcement:**
- // Use case: HS256 HMACVerifier constructed with 31-byte secret -- InvalidKeyLengthException at verify time
- // Use case: HS384 HMACVerifier constructed with 47-byte secret -- InvalidKeyLengthException
- // Use case: HS512 HMACVerifier constructed with 63-byte secret -- InvalidKeyLengthException
- // Use case: RSAVerifier constructed with 1024-bit key -- InvalidKeyLengthException at construction
- // Use case: ES256 with P-384 key rejected with InvalidKeyTypeException
- // Use case: ES384 with P-256 key rejected
- // Use case: ES256K with P-256 key rejected
- // Use case: Ed25519 signer with Ed448 key rejected

**ES256K runtime behavior:**
- // Use case: ES256K sign on JDK without BouncyCastle throws NoSuchAlgorithmException (wrapped as JWTSigningException)
- // Use case: ES256K sign with BouncyCastle registered succeeds
- // Use case: ES256K constant defined and accessible (`Algorithm.ES256K.name().equals("ES256K")`)

### Wire-format Compatibility Tests

- // Use case: Tokens from other libraries (JJWT, auth0, nimbus) decode correctly
- // Use case: RFC 7515 Appendix A test vectors verify correctly
- // Use case: JWT re-serialized from decoded claims produces identical payload JSON

### JSONWebKey Tests

- // Use case: JSONWebKey round-trip -- build from PEM, serialize to JSON, parse back
- // Use case: x5t#S256 field maps to "x5t#S256" key in serialized JSON
- // Use case: fromMap() with "x5t#S256" key populates x5t_256 field
- // Use case: JWKS endpoint response with mixed key types (RSA, EC, oct) parses without error
- // Use case: KeyType.OCT entries in JWKS response parse the kty field correctly
- // Use case: key_ops field parses into List<String>, serializes back under "key_ops" map key
- // Use case: x5u field parses as String, serializes back under "x5u" map key
- // Use case: JSONWebKey.toString() does not contain values of d, dp, dq, p, q, qi fields (redacted as "***")
- // Use case: JSONWebKey.toString() on a public-only key (no private material) is unaffected
- // Use case: toPublicJSONWebKey() on RSA private key nulls d/p/q/dp/dq/qi; preserves n/e/kid/alg
- // Use case: toPublicJSONWebKey() on EC private key nulls d; preserves crv/x/y
- // Use case: toPublicJSONWebKey() on OKP (Ed25519) private key nulls d; preserves crv/x
- // Use case: toPublicJSONWebKey() on a public-only key returns an equal instance

**RFC 7638 Thumbprint (canonical):**
- // Use case: RSA thumbprint matches RFC 7638 §3.1 test vector
- // Use case: EC thumbprint for each curve (P-256, P-384, P-521) matches expected value
- // Use case: OKP thumbprint for Ed25519 matches RFC 8037 §A.3 test vector
- // Use case: Thumbprint is deterministic regardless of key field insertion order into Builder
- // Use case: Thumbprint is identical when computed via LatteJSONProcessor vs JacksonJSONProcessor (i.e., unaffected by JSONProcessor choice)
- // Use case: Thumbprint contains only required members (does not include `alg`, `use`, `kid`, etc.)

**OIDC `at_hash` / `c_hash` + internal SHAKE256 (FIPS 202):**

_Bundled implementation conformance:_
- // Use case: internal SHAKE256 matches NIST CAVP SHAKE256 Short Messages KAT vectors
- // Use case: internal SHAKE256 matches NIST CAVP SHAKE256 Long Messages KAT vectors
- // Use case: internal SHAKE256 matches NIST CAVP SHAKE256 Variable Output Length KAT vectors (including 57-byte output used by Ed448 at_hash/c_hash)
- // Use case: internal SHAKE256 produces bit-identical output to BouncyCastle's `SHAKEDigest` over randomized inputs (cross-validation, BC is test-scope only)

_OpenIDConnect end-to-end:_
- // Use case: OpenIDConnect.at_hash for Ed25519, ES256/384/512, HS256/384/512, PS256/384/512, RS256/384/512 continues to route through MessageDigest.getInstance and produces spec-correct output
- // Use case: OpenIDConnect.c_hash produces identical output to at_hash for a given (algorithm, input) pair (shared generate_hash path)

_Provider preference + FIPS-mode coverage (executed as a parameterized test matrix over two runtime configurations):_
- // Use case: [no-provider]    OpenIDConnect.at_hash(Ed448, ...) produces correct output on stock JDK with no SHAKE256 provider registered (bundled implementation path exercised)
- // Use case: [no-provider]    OpenIDConnect.c_hash(Ed448, ...) produces correct output on stock JDK with no SHAKE256 provider registered
- // Use case: [bc-registered]  OpenIDConnect.at_hash(Ed448, ...) produces correct output when BouncyCastle is on the classpath and registered (JCE path exercised)
- // Use case: [bc-registered]  OpenIDConnect.c_hash(Ed448, ...) produces correct output when BouncyCastle is on the classpath and registered
- // Use case: [both]            at_hash output is bit-identical across the two runtime configurations for the same (algorithm, input) pair — proves the JCE path and the bundled path are interchangeable
- // Use case: [both]            c_hash output is bit-identical across the two runtime configurations for the same (algorithm, input) pair
- // Use case: [bc-registered]  Provider-preference probe selects the BouncyCastle provider (verify cached Provider.getName() reports "BC" or "BCFIPS", not the bundled path)
- // Use case: [bc-registered]  Probe self-test against a known SHAKE256 KAT pair passes; provider is cached for the VM lifetime
- // Use case: [bc-registered]  Repeated calls to OpenIDConnect.at_hash do not rescan providers (cached Provider reused) — verified by mocking or a provider-count probe
- // Use case: [no-provider]    Probe records "no JCE SHAKE256 available"; subsequent calls route to bundled implementation without re-probing
- // Use case: [broken-provider] A test-only fake provider that registers SHAKE256 but returns wrong bytes via `digest(buf, off, len)` causes the probe self-test to fail and the library to fall back to the bundled implementation (not silently emit wrong at_hash values)
- // Use case: [both]            Thread-safety: concurrent first-call invocations of SHAKE256.digest from 16 threads all produce identical output, and the provider resolution converges to a single cached Provider

_FIPS-mode simulation (BC-FIPS path):_
- // Use case: [bcfips-registered] With BC-FIPS registered as the sole SHAKE256 provider, the probe selects BCFIPS and all at_hash/c_hash calls route through it (validates the FIPS compliance path without requiring a FIPS-enabled JDK in CI)
- // Use case: [bcfips-registered] Output under BC-FIPS matches output under the bundled implementation for the same inputs (byte-identical — confirms trust-boundary swap has no behavioral effect)

_Test infrastructure:_
- Provider variants are set up per test class / per test method via `Security.addProvider` / `Security.removeProvider` in `@BeforeMethod` and `@AfterMethod` to guarantee isolation. Tests that require BC or BC-FIPS declare the provider as a test-scope Maven dependency (not a compile-scope dependency); if the optional test dependency is unavailable, the BC/BCFIPS tests are skipped with a `SkipException` rather than failing the build.

### X.509 / DER Tests

- // Use case: X509CertificateBuilder generates valid self-signed cert for each supported algorithm
- // Use case: Generated certificate parses back via CertificateFactory
- // Use case: DerValue factory methods round-trip (newBitString -> getBitStringBytes)
- // Use case: newUTCTime for dates before 2050, newGeneralizedTime for dates after 2050
- // Use case: OID encoding for single-byte, two-byte, and three-byte component values
- // Use case: Zero-length DER values handled gracefully by DerInputStream

### RFC 8725 Compliance Tests

These tests are grouped in a `RFC8725ComplianceTest.java` class. Each test carries a `// RFC 8725 §X.Y - <item>` comment mapping it to the BCP item it validates. See [Section 14](#14-rfc-8725-compliance) for the full compliance matrix.

- // RFC 8725 §2.1 - "none" alg attack rejected
- // RFC 8725 §2.1 - HMAC-with-RSA-public-key (cross-algorithm) attack rejected
- // RFC 8725 §2.1 - signature stripping rejected (MissingSignatureException)
- // RFC 8725 §3.1 - algorithm verification: header alg must match verifier's canVerify
- // RFC 8725 §3.1 - expectedAlgorithms whitelist rejects out-of-set alg before verifier selection
- // RFC 8725 §2.2 - HS256 with 31-byte secret rejected (InvalidKeyLengthException) -- weak symmetric key
- // RFC 8725 §3.5 - RSA 1024-bit key rejected (InvalidKeyLengthException) -- insufficient entropy
- // RFC 8725 §3.11 - expectedType accepts matching typ
- // RFC 8725 §3.11 - expectedType rejects mismatched typ
- // RFC 8725 §3.12 - verifier per algorithm family (binding enforced via canVerify)

## 14. RFC 8725 Compliance

[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) — "JSON Web Token Best Current Practices" (BCP 225) — is the IETF's consolidated guidance on avoiding the known JWT pitfalls. This library aligns with RFC 8725 as follows. Items marked "Caller responsibility" are outside the library's purview but mentioned for completeness.

| RFC 8725 § | Topic | Library behavior |
|-----------|-------|------------------|
| §2.1 | Weak signatures and insufficient signature validation | Covers the "none" alg attack, algorithm confusion, and signature stripping. No built-in verifier handles `alg: none` -- the decoder throws `MissingVerifierException` unless the caller explicitly wires a verifier for it (see [Section 1](#1-algorithm-interface) "Security: the 'none' algorithm"). All built-in `Verifier` implementations have `canVerify()` that returns true only for their own algorithm family -- RSA/EC/EdDSA verifiers reject HS* header values, and the HMAC verifier's `verify()` fails on forged signatures. A token missing the signature segment throws `MissingSignatureException`. |
| §2.2 | Weak symmetric keys | Minimum HMAC secret sizes enforced at construction time per RFC 7518 §3.2 -- see [Section 6](#6-signer--verifier) "Key Length and Strength Enforcement". |
| §2.6 | Multiplicity of JSON encodings | Base64URL strict decoding rejects lenient encodings (see [Section 5](#5-encoder--decoder) "Base64URL Strictness"). `LatteJSONProcessor` rejects duplicate JSON keys by default. For RFC 7638 JWK thumbprints the library uses a separate internal `CanonicalJSONWriter` unaffected by user `JSONProcessor` choice (see [Section 10](#10-jwtutils)). |
| §2.8 | Cross-JWT confusion | Addressed via `expectedType` (§3.11) and `expectedAlgorithms` (§3.1). Callers enforce explicit type and algorithm per usage site. |
| §3.1 | Perform algorithm verification | Decoder checks `verifier.canVerify(header.alg)` before calling `verify()`. Optional `expectedAlgorithms` set provides defense-in-depth whitelist that runs before verifier resolution. |
| §3.2 | Use appropriate algorithms | All standard algorithms in [Section 1](#1-algorithm-interface) are from the IANA JOSE registry. Deprecated `"EdDSA"` identifier is not a standard constant per RFC 9864. No `Algorithm.NONE` constant. |
| §3.3 | Validate all cryptographic operations | `Verifier.verify()` throws on failure and the library does not silently fall through. Signature verification runs before payload parsing, so an unauthenticated payload is never surfaced through a `JWT` object. |
| §3.4 | Validate cryptographic inputs | Base64URL strictness rejects malformed segments. `LatteJSONProcessor` rejects duplicate keys and enforces depth limits. Token size is capped via `maxInputBytes`. `crit` structural validation rejects malformed critical-parameter lists (see [Section 3](#3-header-immutable--builder)). |
| §3.5 | Ensure cryptographic keys have sufficient entropy | Library enforces minimum key sizes (see [Section 6](#6-signer--verifier) "Key Length and Strength Enforcement"). **Caller responsibility:** key entropy itself cannot be measured; use the `KeyPairs.generate*()` / `HMACSecrets.generate*()` helpers which use `SecureRandom`. |
| §3.6 | Avoid compression of encryption inputs | N/A -- JWE is out of scope. |
| §3.7 | Use UTF-8 | All JSON and base64url decoding uses UTF-8 explicitly via `StandardCharsets.UTF_8`. |
| §3.8 | Validate issuer and subject | **Caller responsibility** -- use the post-decode `Consumer<JWT> validator` parameter to check `iss`/`sub` per application policy. |
| §3.9 | Use and validate audience | **Caller responsibility** -- `jwt.audience()` returns `List<String>`; check membership per application policy. Library always exposes `aud` as a list to eliminate the "string vs. array" branch at the call site (see [Section 2](#2-jwt-immutable--builder) "Audience Handling"). |
| §3.10 | Do not trust received claims | Decoder validates signature before claims are parsed into the `JWT` object. The post-decode `Consumer<JWT> validator` hook runs after signature/time validation, with explicit guidance that application-level claim validation is the caller's job. |
| §3.11 | Use explicit typing | Encoder defaults `typ` to `"JWT"`. Decoder supports `expectedType()` for applications that want to pin `typ` to a specific value (e.g., `"at+jwt"` per RFC 9068, `"dpop+jwt"` per RFC 9449). |
| §3.12 | Use mutually exclusive validation rules for different kinds of JWTs | Supported via `expectedType` + `expectedAlgorithms` combination. Different decoder instances can be configured with mutually-exclusive rule sets for access tokens vs. ID tokens vs. DPoP proofs. |

Note: `crit` unknown-parameter handling is defined by RFC 7515 §4.1.11 (not RFC 8725). See [Section 3](#3-header-immutable--builder) "Critical Header Parameter" for that contract.

### What this library does NOT do

The library deliberately stops at mechanism, not policy. The following are documented non-features — callers are expected to handle them in application code via the `Consumer<JWT> validator` hook:

- Issuer (`iss`) validation
- Audience (`aud`) validation against a known service identifier
- Subject (`sub`) format validation
- Maximum token lifetime policy
- Replay-protection / `jti` tracking
- Nonce (`nonce`) validation for OIDC

These are intentionally not built in because they are application-specific. Providing them as library defaults would mean either (a) getting them wrong for most users, or (b) exposing a wide configuration surface that duplicates what a 5-line `Consumer<JWT>` does cleanly.

## 15. Settled Design Questions

The table below captures decisions that have been raised and resolved across multiple review passes of this spec. Each entry notes the research that supports the decision. **Future reviewers should treat these as closed** -- reopen only with new evidence (new RFC, new CVE, new library convention), not with re-derived arguments from the same base facts.

| Question | Decision | Basis |
|---------|----------|-------|
| Reject empty `"crit": []` on the consumer side? | **No, accept.** | RFC 7515 §4.1.11 constrains producers only. jjwt (`DefaultJwtParser`), jose4j (`JsonWebStructure.checkCrit`), nimbus-jose-jwt (`CriticalHeaderParamsDeferral`), and auth0 java-jwt all accept empty `crit`. Rejecting breaks interop for zero security benefit (no unrecognized entries to guard against). |
| Is `CVE-2026-32597` / `CVE-2026-35042` / `GHSA-9ggr-2464-2j32` real? | **Yes, all three verified.** | PyJWT < 2.12.0, fast-jwt ≤ 6.1.0, Authlib < 1.6.4 respectively. All are JWT `crit` unrecognized-parameter-handling failures. Cited in §3 as concrete examples, not speculation. |
| What JDK removed `secp256k1` from `SunEC`? | **JDK 16** (JDK-8251547). | JDK 15 disabled by default; JDK 16 removed entirely. Deprecation began JDK 14 (JDK-8235184). |
| What RFC section governs duplicate JSON keys? | **RFC 8259 §4** (SHOULD-unique). | RFC 7519 §5.2 is the `cty` header (nested JWT content type). RFC 7519 §5.3 is claim replication in JWE headers. Neither is about duplicate member names. |
| Where does `typ` case-insensitivity come from? | **RFC 7515 §4.1.9 incorporating RFC 2045 §5.1.** | §4.1.9 itself states "Per [RFC 2045], all media type values, subtype values, and parameter names are case insensitive." Cite both. |
| Rename `maxTokenBytes` / `maxJsonDepth` / `allowDuplicateJsonKeys`? | **Yes:** `maxInputBytes` / `maxNestingDepth` / `allowDuplicateJSONKeys`. | Jackson `StreamReadConstraints` defines `maxDocumentLength` and `maxNestingDepth` as the industry-standard names. "Input" rather than "Document" for the size limit because the JWT input is an encoded token, not a single JSON document. Capitalization follows the house rule (use `JSON` not `Json`). |
| Offer `hasAudience(String)` membership test? | **Yes.** Novel to this library. | None of jjwt, nimbus-jose-jwt, auth0 java-jwt, or jose4j offer a membership test. jose4j has `hasAudience()` but it is presence-only. Membership-test is the dominant real-world use case and deserves a direct API. |
| Does `JWT.equals` include the `Header`? | **Yes, strict.** Separate `claimsEquals(JWT)` for claim-only comparison. | No library has a precedent that we want to inherit: jjwt inherits `Map.equals` (claims-only, implicit); nimbus/auth0/jose4j use `Object` identity. The strict-equals + named-`claimsEquals` split is deliberate and novel; either shape is one call away. |
| Keep `isUnavailableForProcessing()` name for the `nbf` check? | **Yes.** | Descriptive; no library convention to align with (none of jjwt, nimbus, auth0, jose4j expose a boolean `nbf` helper -- all return a raw date). Reads naturally at the call site. |
| `MissingVerifierException` vs. `InvalidJWTException` when `canVerify` returns false? | **`MissingVerifierException`.** | These are different failure modes: "caller did not supply a verifier capable of handling this token" is a configuration/routing issue, not a "the token is invalid" issue. We can't know the token is actually invalid without a capable verifier. |
| Split `Signers.forAlgorithm(Algorithm, String)` into typed factories? | **Yes:** `forHMAC` and `forAsymmetric`. | A single string-keyed factory silently turns a misconfigured PEM into an HMAC secret (algorithm/argument mismatch, no exception). Split factories make the mismatch a call-time `IllegalArgumentException`. Cost is one extra method name; benefit is eliminating a silent key-material misuse. |
| Add `Algorithm.NONE` constant? | **No.** | Creating a constant implies endorsement. The decoder already rejects `alg: none` via `MissingVerifierException` because no built-in verifier handles it. Applications that *need* `none` (should be vanishingly rare) build a custom `Verifier`. RFC 8725 §2.1, §3.2. |
| Add an `Algorithm.EdDSA` constant for RFC 9864 legacy? | **No.** | `EdDSA` is polymorphic (could be Ed25519 or Ed448). RFC 9864 (Oct 2025) deprecates the polymorphic identifier in favor of the fully-specified `Ed25519` / `Ed448`. Applications that receive legacy `EdDSA` tokens build a thin wrapper `Verifier` (example in §1). Library does not pick a curve on the application's behalf. |
| Add a global `JWTConfig.setDefaultJSONProcessor()`? | **No.** | Constructor injection + sharing the built encoder/decoder covers every DI container pattern (Spring, Guice, Dagger). Global mutable state introduces startup-order bugs and conflicts with DI wiring. |
| Use `ServiceLoader` / SPI for `JSONProcessor`? | **No.** | jjwt uses ServiceLoader and has documented issues with fat JARs and classpath ambiguity. Explicit construction covers every use case. |
| Signature verification before or after payload deserialization? | **Before.** (Decode step 9 before step 10 in §5.) | RFC 8725 §3.10. Ensures an unauthenticated payload is never parsed into a `JWT` object that a caller might accidentally trust. |
| Reject fractional NumericDate seconds in `exp`/`nbf`/`iat`? | **No, truncate.** | RFC 7519 §2 explicitly permits fractional seconds. Truncating via `Number.longValue()` matches jjwt, auth0 java-jwt, and nimbus-jose-jwt (all use `Date`, which truncates). Callers needing sub-second precision access the raw `BigDecimal` via `getBigDecimal("exp")`. |
| Audience `List<String>` or polymorphic `Object`? | **Always `List<String>`**; serialization controlled by `AudienceSerialization`. | Matches auth0 java-jwt and nimbus. Eliminates the "is it a string or a list?" branch at the call site. RFC 7519 §4.1.3 permits either JSON form; `fromMap` infers the serialization mode from the parsed shape so round-trip fidelity is preserved without branching on the parsed type. |
| Time type: `Instant` or `ZonedDateTime`? | **`Instant`.** | Semantically correct for epoch-second NumericDate values. No custom serializers needed. `Instant` is the type used by the JDK `Clock` API that we also adopt. |
| Default clock skew? | **`Duration.ZERO`.** | Strict by default. Matches jjwt and auth0 java-jwt (Nimbus defaults to 60s). No industry consensus; callers enable explicitly. |
| Any maximum on `clockSkew`? | **No cap.** | RFC 8725 gives no recommendation. Common practice is "a few seconds to a minute"; enforcing a library-side cap would be surprising for niche deployments. |
| Canonical JSON for RFC 7638 thumbprints: use `JSONProcessor`? | **No, internal `CanonicalJSONWriter`.** | RFC 7638 §3 requires deterministic member ordering and no whitespace. A user-supplied `JSONProcessor` cannot be trusted to produce this (e.g., key reordering breaks thumbprints silently). ~40 LOC package-private writer. |
| Ship our own SHAKE256 for OIDC Ed448 `at_hash`/`c_hash`? | **Yes**, with JCE provider preference. | `SunEC` uses SHAKE256 internally for Ed448 but does not register it as a public `MessageDigest` service. Bundled implementation keeps the library zero-dependency; provider preference keeps FIPS-mode deployments (BC-FIPS) inside the validated cryptographic module. §10. |
| Register the internal SHAKE256 as a JCA `Provider`? | **No.** | Library-registered JCA providers create global-state conflicts with application-configured providers. The bundled implementation is called directly from one internal site (`OpenIDConnect.generate_hash`). |
| Support JWE (RFC 7516)? | **No, out of scope.** | Explicitly called out in the Scope header. Re-evaluate for a future major version. |
| Provide `iss` / `aud` / `sub` / `jti` / `nonce` validation built-in? | **No.** See "What this library does NOT do" above. | Application-specific policy; a 5-line `Consumer<JWT>` does the job without a wide config surface. |
| Add explicit checks for CVE-2022-21449 "psychic signature" (ECDSA r=0, s=0)? | **No**, rely on the JDK. | Targeting JDK 17+ as the supported baseline. `SunEC` has rejected `r=0`/`s=0`/`r>=n`/`s>=n` since the CVE-2022-21449 fix (JDK-8284212). Callers running older/patched-out JDKs are explicitly unsupported. Documented in §6. |
| Specify ECDSA DER↔JOSE concat conversion contract in spec? | **Yes**, in §6. | JOSE/DER conversion is a known CVE surface in JWT libraries (Auth0 Node 2015, historical nimbus); codifying the contract makes the implementation auditable against a written rule rather than folklore. |
| Re-validate caller-supplied `ECPublicKey` on Verifier construction? | **Yes**, via `KeyFactory` round-trip. | JDK 17+ `SunEC` validates on-curve + not-infinity during `KeyFactory.generatePublic(X509EncodedKeySpec)`. Re-running a caller-supplied key through that path ensures invalid-curve rejection regardless of how the caller obtained the `ECPublicKey`. Nimbus does an explicit check (`ECChecks.isPointOnCurve`); this is the same defense expressed in standard JDK APIs. |
| Specify RSASSA-PSS `PSSParameterSpec` in spec? | **Yes**, in §6. | JCA provider defaults for `RSASSA-PSS` vary between stdlib and BouncyCastle. An implementation that omits `Signature.setParameter(...)` can accept non-RFC salt lengths and silently break interop with every other JWT library. Explicit contract with test coverage forecloses this. |
| Document Signer/Verifier thread-safety contract? | **Yes** -- implementations must be thread-safe; strategy is an implementation detail. | `Mac`, `Signature`, `MessageDigest` are not thread-safe, so a naive cached-and-shared instance corrupts output under concurrent `sign()`/`verify()` with no exception. Built-in HMAC implementations cache the `Mac` and synchronize on it (allocation cost is meaningful relative to the HMAC compute); built-in asymmetric signers allocate per call (allocation cost is noise vs. the crypto op). Either approach satisfies the contract. Documented in §6. |
| Add `maxNumberLength` to decoder config? | **Yes**, default `1000`. | `BigInteger`/`BigDecimal` string-to-value is O(n²) in JDK 17. A multi-hundred-KB digit string in the header parses in multi-second CPU time *before* signature verification -- a pre-auth CPU DoS primitive. 1000 digits is vastly more than any legitimate claim needs (`exp` is 10 digits) and matches Jackson 2.15+ `StreamReadConstraints.maxNumberLength`. |
| Key `expectedAlgorithms` membership by `name()` or by `Algorithm.equals`? | **By `name()`.** | Defense-in-depth against third-party `Algorithm` implementations that don't honor the equals/hashCode contract. Built-in `StandardAlgorithm` instances behave identically under either strategy; no perf or API cost. |
| `claimsEquals` sensitive to `AudienceSerialization`? | **No** -- ignores serialization mode, compares audience list contents. | The user intent behind `claimsEquals` is "same claims, ignore framing." Making it sensitive to `ALWAYS_ARRAY` vs `STRING_WHEN_SINGLE` defeats that purpose. Strict equals (including serialization mode) remains available via `equals()`. Matches jjwt/nimbus posture on audience equality. |
| Reject `exp`/`nbf`/`iat` numeric values outside `Instant` bounds? | **Yes**, throw `InvalidJWTException`. | Silent `longValue()` narrowing turns a nonsensical `exp: 1e30` into a valid-looking (but wrong) `Instant`. Rejection matches the "reject wrong-shape claims" principle already applied to non-numeric time values. Other libs (jjwt/auth0/nimbus) use `Date` and accept-then-truncate, which we treat as their bug rather than their convention. |
| Library auto-dereference `jku` / `x5u` / `jwk` headers? | **No, never.** | Auto-dereference is an SSRF + key-substitution primitive. Even if the current code happens not to dereference (they're just `String`s in `Header`), writing it down in §3 anchors the guarantee against future "helpful" drift. |
| `JSONWebKeySetHelper` default `maxResponseBytes`? | **1 MiB.** | Sized for 100 RSA-2048 keys with `x5c` chains; nimbus (50 KB) is too tight for enterprise IdP deployments, Tink (500 KB) sits right at the realistic ceiling. 1 MiB gives comfortable headroom without enabling GB-sized response-body DoS. |
| `JSONWebKeySetHelper` default `maxRedirects`? | **3.** | JWKS URLs do move (vendor rebrand, HTTP→HTTPS migration, domain consolidation); disabling redirects entirely would break legitimate deployments. 3 covers real scenarios while foreclosing redirect-chain abuse. Configurable, so paranoid deployments can drop to 0 and complex ones can raise. |
| `JSONWebKeySetHelper` restrict to HTTPS? | **No.** | Caller-chosen URL; HTTPS restriction would complicate local testing (mock endpoints on `http://localhost`) with no real security benefit -- the caller decided the URL was trustworthy. |
| Keep `HttpURLConnection` or migrate to `java.net.http.HttpClient`? | **Keep for now**; revisit later. | `HttpClient` is a cleaner API but has no built-in `maxResponseBytes` that aborts mid-stream; a workable `BodyHandler` exists but is non-trivial and not worth gating the initial release on. Future-work note in §8. |

## 16. Code Conventions

House rules that are not spec requirements but are enforced uniformly across the codebase. New code should match; review should flag drift. These were consolidated during the 2026-04-22 builder-pattern and exception-hygiene passes.

### Builder Pattern

Every immutable model type constructed through a builder follows the same shape:

- **Single entry point.** `X.builder()` is the only public path to a `X.Builder`. The `Builder` no-arg constructor is `private`. There is no public `new X.Builder()` in the codebase — callers who want to reach the builder go through the static factory. Applies to `JWT`, `Header`, `JSONWebKey`, `AuthorizationServerMetaData`, `JWTDecoder`, and `X509`.
- **Fluent setters return `this`.** No `get`/`set` prefixes on setter or getter names. The setter name is the field name.
- **Reuse contract (default).** After `build()` is called the builder retains its state and may be further modified to produce additional independent instances; each `build()` call returns a fresh immutable instance with an independent copy of any collection fields. Builders are not thread-safe and should not be shared across threads. The canonical Javadoc form appears verbatim on every Pattern A builder:

  ```java
  /**
   * Mutable, reusable builder for {@link X}. After {@link #build()} is
   * called, the builder retains its state and may be further modified to
   * produce additional independent {@link X} instances; each
   * {@code build()} call produces a fresh immutable instance with an
   * independent copy of any collection fields.
   */
  ```

- **One-shot exception.** `X509.Builder` documents the alternative semantics: reuse is permitted but typically undesirable because each certificate's serial and timestamps should differ. Callers should construct a fresh builder per certificate.
- **Defensive copy is mandatory.** Any mutable collection field in the built type is copied into an unmodifiable wrapper in the constructor (`Collections.unmodifiableList(new ArrayList<>(b.field))` or equivalent). Storing the builder's collection reference directly is a bug.
- **Duplicate field Javadoc on the getter and the builder setter.** When a built type exposes a field via both an accessor (e.g. `JWT.issuer()`) and a builder setter (e.g. `JWT.Builder.issuer(String)`), both carry the same field-semantics Javadoc paragraph verbatim. Javadoc's `{@inheritDoc}` only crosses class/interface hierarchies, and `@see` forces the caller to click through to discover what a field means — neither serves IDE users constructing instances, who see setter tooltips far more often than getter tooltips. Duplicating is a deliberate trade: two copies to keep in sync, in exchange for construction-site documentation that is immediately useful on hover. Setter-specific constraints (e.g. "required before {@link #build()}", "{@code null} clears it") are appended as additional sentences, not substituted for the shared semantic paragraph.

### Conversion Factories: `from(X)`

Static methods that convert *from* an external representation use `from(...)`, not `build(...)`. Matches `Instant.from(TemporalAccessor)` and `Duration.from(TemporalAmount)` in the JDK. `build(...)` is reserved for builder finalization.

- `JSONWebKey.from(PEM)` / `JSONWebKey.from(PublicKey)` / `JSONWebKey.from(PrivateKey)` / `JSONWebKey.from(Certificate)` — produce a `JSONWebKey` from existing key material.
- `JWT.fromMap(Map)` / `Header.fromMap(Map)` — deserialization helpers (the `Map`-specific name is retained because these are called from the decoder with a non-generic input type).

The internal `JSONWebKeyConverter` class (package-private) holds the conversion logic behind `JSONWebKey.from(...)`.

### JWK Wire Form vs Java Identifiers

JWK field names that are not valid Java identifiers are mapped to camelCase in the Java API and serialized back to the wire form on output:

| Wire (JSON) | Java identifier |
|-------------|-----------------|
| `x5t#S256` | `x5tS256` |
| `x5t` | `x5t` |
| `key_ops` | `keyOps` |

The Java-side `get(String)` accessor takes the **wire-form** name (`"x5t#S256"`), not the Java-identifier form.

### License Headers

Every new file under `src/main/java` and `src/test/java` carries the full MIT license header used by `Header.java:1-22` (Copyright year, permission grant, full warranty disclaimer, `@author` tag). Short-form headers are normalized to the full form. Files inherited under a different license regime keep their existing header.

### Test Conventions

- **`// Use case:` comments go inside the `@Test` method body**, not above the `@Test` annotation. The comment describes the scenario the assertion proves.
- **Parameterized tests over copy-paste.** Cases that vary over a dimension (algorithm family, input permutation, boundary value) use TestNG `@DataProvider` rather than N duplicated `@Test` methods. The use-case bullets in [Section 13](#13-test-plan) describe intent; implementing tests should collapse dimensional variants into a data provider.
- **Comment line wrap.** Comments are not hard-wrapped at 76 characters. Lines may run to ~110–120 before wrapping.

### Spec References in Code

Javadoc and inline comments reference **external, durable sources** (RFC numbers, FIPS publications, JDK issue IDs) — not internal plan documents, design-doc filenames, or this architecture spec. External references stay valid if the repo layout changes; internal ones rot the moment a plan is renamed or deleted.
