/*
 * Copyright (c) 2017-2026, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.jwks;

import java.security.*;
import java.security.cert.Certificate;
import java.util.*;

import org.lattejava.json.*;
import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.jwks.internal.JSONWebKeyJSON;

/**
 * A JSON Web Key as defined by <a href="https://tools.ietf.org/html/rfc7517#section-4">RFC 7517 §4</a> and <a
 * href="https://tools.ietf.org/html/rfc7518">RFC 7518</a>.
 *
 * <p>Immutable value type. Construct via {@link #builder()} for fluent
 * construction or via {@link #fromMap(Map)} for JSON-driven construction. Read state through the typed accessors
 * ({@link #alg()}, {@link #kty()}, ...).
 *
 * <p>{@link #toString()} <strong>always</strong> redacts the private-key
 * material fields (d, dp, dq, k, p, priv, q, qi) to {@code "***"}. Use {@link #toJSON()} for the full content.</p>
 *
 * @author Daniel DeGroff
 */
@JSON
public final class JSONWebKey {
  /**
   * RFC 7517 / 7518 typed parameter names this class binds to its own fields.
   */
  static final Set<String> REGISTERED_PARAMETER_NAMES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
      "alg", "crv", "kid", "kty", "use", "key_ops", "x5u",
      "d", "dp", "dq", "e", "k", "n", "p", "q", "qi",
      "priv", "pub",
      "x", "y", "x5c", "x5t", "x5t#S256"
  )));

  private final Algorithm alg;

  private final Map<String, Object> customParameters;

  private final String crv;

  private final String d;

  private final String dp;

  private final String dq;

  private final String e;
  private final String k;
  private final List<String> key_ops;
  private final String kid;
  private final KeyType kty;
  private final String n;


  private final String p;
  private final String priv;
  private final String pub;

  private final String q;

  private final String qi;

  private final String use;

  private final String x;

  private final List<String> x5c;

  private final String x5t;

  private final String x5tS256;

  private final String x5u;

  private final String y;

  private JSONWebKey(Builder b) {
    this.alg = b.alg;
    this.crv = b.crv;
    this.d = b.d;
    this.dp = b.dp;
    this.dq = b.dq;
    this.e = b.e;
    this.k = b.k;
    this.kid = b.kid;
    this.kty = b.kty;
    this.key_ops = b.key_ops == null ? null : Collections.unmodifiableList(new java.util.ArrayList<>(b.key_ops));
    this.n = b.n;
    this.customParameters = Collections.unmodifiableMap(new LinkedHashMap<>(b.customParameters));
    this.p = b.p;
    this.priv = b.priv;
    this.pub = b.pub;
    this.q = b.q;
    this.qi = b.qi;
    this.use = b.use;
    this.x = b.x;
    this.x5c = b.x5c == null ? null : Collections.unmodifiableList(new java.util.ArrayList<>(b.x5c));
    this.x5t = b.x5t;
    this.x5tS256 = b.x5tS256;
    this.x5u = b.x5u;
    this.y = b.y;
  }

  // ---------- Typed accessors ----------

  /**
   * Creates an empty builder for a {@link JSONWebKey}.
   *
   * @return A new builder.
   */
  @JSONBuilder
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Builds a JWK from the public key of an X.509 certificate.
   *
   * @param certificate The X.509 certificate.
   * @return The JWK for the certificate.
   * @throws JSONWebKeyException If the certificate or its key cannot be converted.
   */
  public static JSONWebKey from(Certificate certificate) {
    return new JSONWebKeyConverter().build(certificate);
  }

  /**
   * Builds a JWK from a private key. The result holds the private key parameters.
   *
   * @param privateKey The private key.
   * @return The JWK for the private key.
   * @throws JSONWebKeyException If the key cannot be converted.
   */
  public static JSONWebKey from(PrivateKey privateKey) {
    return new JSONWebKeyConverter().build(privateKey);
  }

  /**
   * Builds a JWK from a public key.
   *
   * @param publicKey The public key.
   * @return The JWK for the public key.
   * @throws JSONWebKeyException If the key cannot be converted.
   */
  public static JSONWebKey from(PublicKey publicKey) {
    return new JSONWebKeyConverter().build(publicKey);
  }

  /**
   * Builds a JWK from a PEM-encoded private key, public key or X.509 certificate.
   *
   * @param encodedPEM The PEM text.
   * @return The JWK for the key in the PEM.
   * @throws JSONWebKeyException If the PEM holds no key or the key cannot be converted.
   */
  public static JSONWebKey from(String encodedPEM) {
    return new JSONWebKeyConverter().build(encodedPEM);
  }

  /**
   * Build a {@link JSONWebKey} from a parsed JSON map. Reads {@code "x5t#S256"} into the {@code x5tS256} field and
   * {@code "key_ops"}/{@code "x5u"} into their typed fields. Registered parameters are typed as strictly as
   * {@link #fromJSON(byte[])} types them: a value of the wrong JSON type is rejected and never coerced.
   *
   * @param map The parsed JSON object. An entry with a {@code null} value is skipped.
   * @return The JWK built from the map.
   * @throws IllegalArgumentException if a registered parameter has the wrong type.
   */
  public static JSONWebKey fromMap(Map<String, Object> map) {
    Objects.requireNonNull(map, "map");
    Builder b = new Builder();
    for (Map.Entry<String, Object> entry : map.entrySet()) {
      // A null value leaves the parameter unset.
      if (entry.getValue() != null) {
        b.parameter(entry.getKey(), entry.getValue());
      }
    }
    return b.build();
  }

  /**
   * Builds the {@link PublicKey} that a JWK describes. When the JWK has an {@code x5c} chain, the public key of its
   * first certificate must match the JWK.
   *
   * @param key The JWK.
   * @return The public key.
   * @throws JSONWebKeyParserException     If the key material is malformed.
   * @throws UnsupportedOperationException If the JWK's {@code kty} is not RSA, EC, OKP, or AKP.
   */
  public static PublicKey parse(JSONWebKey key) {
    return new JSONWebKeyParser().parse(key);
  }

  private static String algName(Algorithm a) {
    return a == null ? null : a.name();
  }

  private static String ktyName(KeyType k) {
    return k == null ? null : k.name();
  }

  private static String requireString(String name, Object value) {
    if (value instanceof String s) {
      return s;
    }

    throw new IllegalArgumentException("JWK [" + name + "] must be a string");
  }

  /**
   * The {@code alg} parameter (RFC 7517 §4.4) identifies the algorithm intended for use with this key.
   *
   * @return The algorithm, or {@code null} if {@code alg} is not set.
   */
  public Algorithm alg() {
    return alg;
  }

  /**
   * The Elliptic Curve name for EC and OKP keys. Common values:
   * <ul>
   *   <li>{@code P-256}, {@code P-384}, {@code P-521} — EC (RFC 7518 §6.2.1.1)</li>
   *   <li>{@code Ed25519}, {@code Ed448} — OKP (RFC 8037 §2)</li>
   * </ul>
   *
   * @return The {@code crv} value, or {@code null} if it is not set.
   */
  public String crv() {
    return crv;
  }

  /**
   * The {@code d} parameter. For RSA (RFC 7518 §6.3.2.1) this is the private exponent. For EC (RFC 7518 §6.2.2.1) and
   * OKP (RFC 8037 §2) this is the private key value. Represented as a Base64urlUInt-encoded value for RSA/EC and a
   * base64URL-encoded octet string for OKP.
   *
   * @return The {@code d} value, or {@code null} if it is not set.
   */
  public String d() {
    return d;
  }

  /**
   * The {@code dp} parameter (RFC 7518 §6.3.2.4): the first factor CRT (Chinese Remainder Theorem) exponent for the RSA
   * private key. Represented as a Base64urlUInt-encoded value.
   *
   * @return The {@code dp} value, or {@code null} if it is not set.
   */
  public String dp() {
    return dp;
  }

  /**
   * The {@code dq} parameter (RFC 7518 §6.3.2.5): the second factor CRT (Chinese Remainder Theorem) exponent for the
   * RSA private key. Represented as a Base64urlUInt-encoded value.
   *
   * @return The {@code dq} value, or {@code null} if it is not set.
   */
  public String dq() {
    return dq;
  }

  /**
   * The {@code e} parameter (RFC 7518 §6.3.1.2): the public exponent of the RSA public key. Represented as a
   * Base64urlUInt-encoded value.
   *
   * @return The {@code e} value, or {@code null} if it is not set.
   */
  public String e() {
    return e;
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof JSONWebKey that)) return false;
    return Objects.equals(algName(alg), algName(that.alg))
        && Objects.equals(crv, that.crv)
        && Objects.equals(d, that.d)
        && Objects.equals(dp, that.dp)
        && Objects.equals(dq, that.dq)
        && Objects.equals(e, that.e)
        && Objects.equals(k, that.k)
        && Objects.equals(kid, that.kid)
        && Objects.equals(ktyName(kty), ktyName(that.kty))
        && Objects.equals(n, that.n)
        && Objects.equals(p, that.p)
        && Objects.equals(priv, that.priv)
        && Objects.equals(pub, that.pub)
        && Objects.equals(q, that.q)
        && Objects.equals(qi, that.qi)
        && Objects.equals(use, that.use)
        && Objects.equals(key_ops, that.key_ops)
        && Objects.equals(x5u, that.x5u)
        && Objects.equals(x, that.x)
        && Objects.equals(x5c, that.x5c)
        && Objects.equals(x5t, that.x5t)
        && Objects.equals(x5tS256, that.x5tS256)
        && Objects.equals(y, that.y)
        && Objects.equals(customParameters, that.customParameters);
  }

  /**
   * Returns the value of a JWK parameter by name.
   *
   * @return the value of {@code name}; returns the typed field for registered names or the value from the
   *     custom-parameters map.
   * @param name The parameter name as it appears in JSON, for example {@code kid} or {@code x5t#S256}.
   */
  public Object get(String name) {
    if (name == null) return null;
    switch (name) {
      case "alg":
        return alg;
      case "crv":
        return crv;
      case "kid":
        return kid;
      case "kty":
        return kty;
      case "use":
        return use;
      case "key_ops":
        return key_ops;
      case "x5u":
        return x5u;
      case "d":
        return d;
      case "dp":
        return dp;
      case "dq":
        return dq;
      case "e":
        return e;
      case "k":
        return k;
      case "n":
        return n;
      case "p":
        return p;
      case "priv":
        return priv;
      case "pub":
        return pub;
      case "q":
        return q;
      case "qi":
        return qi;
      case "x":
        return x;
      case "y":
        return y;
      case "x5c":
        return x5c;
      case "x5t":
        return x5t;
      case "x5t#S256":
        return x5tS256;
      default:
        return customParameters.get(name);
    }
  }

  @Override
  public int hashCode() {
    return Objects.hash(algName(alg), crv, d, dp, dq, e, k, kid, ktyName(kty), n, p, priv, pub, q, qi,
        use, key_ops, x5u, x, x5c, x5t, x5tS256, y, customParameters);
  }

  /**
   * The {@code k} parameter (RFC 7518 §6.4.1): the base64URL-encoded value of a symmetric {@code oct} key. This is
   * secret key material.
   *
   * @return The {@code k} value, or {@code null} if it is not set.
   */
  public String k() {
    return k;
  }

  /**
   * The {@code key_ops} parameter (RFC 7517 §4.3) identifying the operations this key is intended for. Values include
   * {@code sign}, {@code verify}, {@code encrypt}, {@code decrypt}, {@code wrapKey}, {@code unwrapKey},
   * {@code deriveKey}, {@code deriveBits}.
   *
   * @return The unmodifiable {@code key_ops} list, or {@code null} if it is not set.
   */
  public List<String> keyOps() {
    return key_ops;
  }

  /**
   * The {@code kid} parameter (RFC 7517 §4.5): key identifier. Used to match a key to a JWS header's {@code kid}
   * parameter during signature verification.
   *
   * @return The {@code kid} value, or {@code null} if it is not set.
   */
  public String kid() {
    return kid;
  }

  /**
   * The {@code kty} parameter (RFC 7517 §4.1) identifying the cryptographic family:
   * <ul>
   *   <li>{@code EC}  — Elliptic Curve (RFC 7518 §6.2)</li>
   *   <li>{@code RSA} — RSA (RFC 7518 §6.3)</li>
   *   <li>{@code OKP} — Octet Key Pair, used for Edwards curves (RFC 8037)</li>
   *   <li>{@code oct} — Octet sequence, used for symmetric keys (RFC 7518 §6.4)</li>
   *   <li>{@code AKP} — Algorithm Key Pair, used for ML-DSA (RFC 9964)</li>
   * </ul>
   *
   * @return The key type, or {@code null} if {@code kty} is not set.
   */
  public KeyType kty() {
    return kty;
  }

  // ---------- Thumbprints ----------

  /**
   * The {@code n} parameter (RFC 7518 §6.3.1.1): the modulus of the RSA public key. Represented as a
   * Base64urlUInt-encoded value.
   *
   * @return The {@code n} value, or {@code null} if it is not set.
   */
  public String n() {
    return n;
  }

  /**
   * Returns the unmodifiable map of custom (non-registered) JWK parameters.
   *
   * @return The custom parameters. The map is empty when there are none.
   */
  public Map<String, Object> customParameters() {
    return customParameters;
  }

  // ---------- Custom-parameter access ----------

  /**
   * The {@code p} parameter (RFC 7518 §6.3.2.2): the first prime factor of the RSA private key. Represented as a
   * Base64urlUInt-encoded value.
   *
   * @return The {@code p} value, or {@code null} if it is not set.
   */
  public String p() {
    return p;
  }

  /**
   * The {@code priv} parameter (RFC 9964 §3) of an {@code AKP} key: the base64URL-encoded private key. For ML-DSA this
   * is the 32-byte {@code ML-DSA.KeyGen} seed, never the expanded private key (RFC 9964 §4).
   *
   * @return The {@code priv} value, or {@code null} if it is not set.
   */
  public String priv() {
    return priv;
  }

  /**
   * The {@code pub} parameter (RFC 9964 §3) of an {@code AKP} key: the base64URL-encoded public key in the encoding
   * defined by the algorithm named in {@code alg}. For ML-DSA this is the raw FIPS 204 public key.
   *
   * @return The {@code pub} value, or {@code null} if it is not set.
   */
  public String pub() {
    return pub;
  }

  // ---------- Serialization ----------

  /**
   * The {@code q} parameter (RFC 7518 §6.3.2.3): the second prime factor of the RSA private key. Represented as a
   * Base64urlUInt-encoded value.
   *
   * @return The {@code q} value, or {@code null} if it is not set.
   */
  public String q() {
    return q;
  }

  /**
   * The {@code qi} parameter (RFC 7518 §6.3.2.6): the first CRT (Chinese Remainder Theorem) coefficient for the RSA
   * private key. Represented as a Base64urlUInt-encoded value.
   *
   * @return The {@code qi} value, or {@code null} if it is not set.
   */
  public String qi() {
    return qi;
  }

  /**
   * Returns the SHA-1 JWK thumbprint of this key as a base64URL-no-pad string. Provided for interoperability with
   * systems that still emit SHA-1 thumbprints; prefer {@link #thumbprintSHA256()} for new use.
   *
   * @return the base64URL-no-pad SHA-1 thumbprint
   * @throws IllegalArgumentException if {@link #kty()} is null or unsupported, or a member the key type's thumbprint
   *                                  requires is missing
   */
  public String thumbprintSHA1() {
    return JWKThumbprint.compute("SHA-1", this);
  }

  /**
   * Returns the RFC 7638 / RFC 8037 SHA-256 JWK thumbprint of this key as a base64URL-no-pad string. Suitable for use
   * as the JWS {@code kid} value.
   *
   * <p>The thumbprint is computed from the canonical JSON serialization of
   * the required member subset for {@link #kty()} (RFC 7638 §3.2 / RFC 8037 §2). Canonicalisation is independent of any
   * general-purpose JSON writer so the bytes are stable across deployments.</p>
   *
   * @return the base64URL-no-pad SHA-256 thumbprint
   * @throws IllegalArgumentException if {@link #kty()} is null or unsupported, or a member the key type's thumbprint
   *                                  requires is missing
   */
  public String thumbprintSHA256() {
    return JWKThumbprint.compute("SHA-256", this);
  }

  /**
   * Serializes this key to JSON, private key material included. {@code alg} and {@code kty} are written via their
   * {@code toString()}, which both interfaces require to be the registered name.
   *
   * @return The JSON text.
   */
  public String toJSON() {
    return JSONBridge.write(() -> JSONWebKeyJSON.toJSON(this));
  }

  /**
   * Parses a JWK from JSON bytes under this library's default parse caps ({@link JSONHardening#CONFIG}), which
   * reject a repeated member name outright -- a JWK carrying {@code kid} or {@code kty} twice is refused rather than
   * resolved to one of the two.
   *
   * <p>A registered parameter of the wrong JSON type fails inside the parser rather than with the targeted message
   * {@link #fromMap(Map)} produces; a {@code key_ops} that is not an array of strings is one example.
   *
   * @param json The UTF-8 JSON bytes of one JWK.
   * @return The parsed JWK.
   * @throws org.lattejava.jwt.JSONProcessingException if the bytes are not a JSON object, exceed a cap, carry a
   *     registered member with the wrong JSON type, or carry a null element in {@code key_ops} or {@code x5c}.
   */
  public static JSONWebKey fromJSON(byte[] json) {
    try {
      return JSONBridge.parse(json, JSONHardening.CONFIG, new JSONWebKeyJSON());
    } catch (IllegalArgumentException e) {
      // The builder rejected a value the typed parse accepted, so report it as the parse failure it is.
      throw new org.lattejava.jwt.JSONProcessingException(e.getMessage(), e);
    }
  }

  // ---------- Static convenience methods ----------

  /**
   * Returns a new {@code JSONWebKey} with all private key material removed (d, dp, dq, k, p, priv, q, qi). Safe to serve
   * from a public JWKS endpoint.
   *
   * <p>A symmetric {@code oct} key has no public form: its only key material is the secret {@code k} (RFC 7518
   * §6.4.1), so the result carries the key's metadata and no key material.</p>
   *
   * @return A new JWK without private key material.
   */
  public JSONWebKey toPublicJSONWebKey() {
    Builder b = new Builder()
        .alg(alg)
        .crv(crv)
        .kid(kid)
        .kty(kty)
        .use(use)
        .keyOps(key_ops)
        .x5u(x5u)
        .e(e)
        .n(n)
        .pub(pub)
        .x(x)
        .y(y)
        .x5c(x5c)
        .x5t(x5t)
        .x5tS256(x5tS256);
    for (Map.Entry<String, Object> entry : customParameters.entrySet()) {
      b.parameter(entry.getKey(), entry.getValue());
    }
    return b.build();
  }

  /**
   * Parse this JWK's public-key material into a {@link PublicKey}. Equivalent to {@code JSONWebKey.parse(this)};
   * provided as an instance shorthand. Each call performs a fresh KeyFactory parse — cache the result if hot.
   *
   * @return the public key represented by this JWK
   * @throws JSONWebKeyParserException     if the key material is malformed
   * @throws UnsupportedOperationException if the JWK's {@code kty} is not RSA, EC, OKP, or AKP
   */
  public PublicKey toPublicKey() {
    return parse(this);
  }

  /**
   * Map suitable for JSON serialization. The Java field {@code x5tS256} is emitted under the wire-form key
   * {@code "x5t#S256"} per RFC 7517 §4.9.
   *
   * <p>The returned map is mutable and not shared with the {@code JSONWebKey} instance. Callers MUST NOT retain or
   * mutate it -- the contract is that each call returns a fresh map intended for immediate handoff to a JSON
   * serializer. List values ({@code key_ops}, {@code x5c}) reference the JWK's internal unmodifiable lists directly;
   * the JSON serializer only iterates them.</p>
   *
   * @return A new map of the parameters that are set, keyed by their JSON names.
   */
  public Map<String, Object> toSerializableMap() {
    Map<String, Object> out = new LinkedHashMap<>();
    if (alg != null) out.put("alg", alg.name());
    if (crv != null) out.put("crv", crv);
    if (kid != null) out.put("kid", kid);
    if (kty != null) out.put("kty", kty.name());
    if (use != null) out.put("use", use);
    if (key_ops != null) out.put("key_ops", key_ops);
    if (x5u != null) out.put("x5u", x5u);
    if (d != null) out.put("d", d);
    if (dp != null) out.put("dp", dp);
    if (dq != null) out.put("dq", dq);
    if (e != null) out.put("e", e);
    if (k != null) out.put("k", k);
    if (n != null) out.put("n", n);
    if (p != null) out.put("p", p);
    if (q != null) out.put("q", q);
    if (qi != null) out.put("qi", qi);
    if (pub != null) out.put("pub", pub);
    if (priv != null) out.put("priv", priv);
    if (x != null) out.put("x", x);
    if (y != null) out.put("y", y);
    if (x5c != null) out.put("x5c", x5c);
    if (x5t != null) out.put("x5t", x5t);
    if (x5tS256 != null) out.put("x5t#S256", x5tS256);
    for (Map.Entry<String, Object> entry : customParameters.entrySet()) {
      if (entry.getValue() != null) {
        out.put(entry.getKey(), entry.getValue());
      }
    }
    return out;
  }

  /**
   * Debug-friendly representation. When populated, private key material fields (d, dp, dq, k, p, priv, q, qi) are replaced with
   * {@code "***"}; absent fields remain absent (never materialized as {@code "***"}). Use {@link #toJSON()} for the
   * full content.
   */
  @Override
  public String toString() {
    Map<String, Object> redacted = new LinkedHashMap<>(toSerializableMap());
    for (String field : new String[]{"d", "dp", "dq", "k", "p", "priv", "q", "qi"}) {
      if (redacted.containsKey(field)) {
        redacted.put(field, "***");
      }
    }
    return JSONBridge.write(redacted);
  }

  /**
   * The {@code use} parameter (RFC 7517 §4.2) identifying the intended use of the public key:
   * <ul>
   *   <li>{@code sig} — signature</li>
   *   <li>{@code enc} — encryption</li>
   * </ul>
   *
   * @return The {@code use} value, or {@code null} if it is not set.
   */
  public String use() {
    return use;
  }

  // ---------- toString / equals / hashCode ----------

  /**
   * The {@code x} parameter. For EC (RFC 7518 §6.2.1.2) this is the x coordinate of the public point,
   * Base64urlUInt-encoded. For OKP (RFC 8037 §2) this is the public key octet string, base64URL-encoded.
   *
   * @return The {@code x} value, or {@code null} if it is not set.
   */
  public String x() {
    return x;
  }

  /**
   * The {@code x5c} parameter (RFC 7517 §4.7): the X.509 certificate chain. Each entry is a base64-encoded (not
   * base64URL) DER-encoded X.509 certificate; the first entry holds the certificate matching this key.
   *
   * <p><strong>The chain is not validated.</strong> {@link #parse(JSONWebKey)} only checks the leaf certificate's
   * public key against this JWK's own key material — no path building, validity dates, key usage, or revocation.
   * Validate the chain yourself if your application relies on it.</p>
   *
   * @return The unmodifiable {@code x5c} list, or {@code null} if it is not set.
   */
  public List<String> x5c() {
    return x5c;
  }

  /**
   * The {@code x5t} parameter (RFC 7517 §4.8): the base64URL-encoded SHA-1 thumbprint of the DER-encoded X.509
   * certificate matching this key. Prefer {@link #x5tS256()} for new use; see RFC 6194 on SHA-1 collision resistance.
   *
   * @return The {@code x5t} value, or {@code null} if it is not set.
   */
  public String x5t() {
    return x5t;
  }

  /**
   * The {@code x5t#S256} parameter (RFC 7517 §4.9): the base64URL-encoded SHA-256 thumbprint of the DER-encoded X.509
   * certificate matching this key.
   *
   * @return The {@code x5t#S256} value, or {@code null} if it is not set.
   */
  public String x5tS256() {
    return x5tS256;
  }

  /**
   * The {@code x5u} parameter (RFC 7517 §4.6): a URI that refers to a resource for the X.509 public key certificate or
   * certificate chain.
   *
   * @return The {@code x5u} value, or {@code null} if it is not set.
   */
  public String x5u() {
    return x5u;
  }

  // ---------- Builder ----------

  /**
   * The {@code y} parameter (RFC 7518 §6.2.1.3): the y coordinate of the EC public point. Represented as a
   * Base64urlUInt-encoded value.
   *
   * @return The {@code y} value, or {@code null} if it is not set.
   */
  public String y() {
    return y;
  }

  /**
   * Mutable, reusable builder for {@link JSONWebKey}. After {@link #build()} is called, the builder retains its state
   * and may be further modified to produce additional independent {@link JSONWebKey} instances; each {@code build()}
   * call produces a fresh immutable instance with an independent copy of any collection fields.
   */
  public static final class Builder {
    private final Map<String, Object> customParameters = new LinkedHashMap<>();
    private Algorithm alg;
    private String crv;
    private String d;
    private String dp;
    private String dq;
    private String e;
    private String k;
    private List<String> key_ops;
    private String kid;
    private KeyType kty;
    private String n;
    private String p;
    private String priv;
    private String pub;
    private String q;
    private String qi;
    private String use;
    private String x;
    private List<String> x5c;
    private String x5t;
    private String x5tS256;
    private String x5u;
    private String y;

    private Builder() {
    }

    /**
     * The {@code alg} parameter (RFC 7517 §4.4) identifies the algorithm intended for use with this key.
     *
     * @param v The algorithm, or {@code null} to clear it.
     * @return This builder.
     */
    @JSONField(asString = true)
    public Builder alg(Algorithm v) {
      this.alg = v;
      return this;
    }

    /**
     * Builds a {@link JSONWebKey} from this builder's current state.
     *
     * @return A new immutable JWK.
     * @throws IllegalArgumentException if {@code key_ops} or {@code x5c} holds a null element.
     */
    public JSONWebKey build() {
      requireStrings("key_ops", key_ops);
      requireStrings("x5c", x5c);
      return new JSONWebKey(this);
    }

    /**
     * The Elliptic Curve name for EC and OKP keys. Common values:
     * <ul>
     *   <li>{@code P-256}, {@code P-384}, {@code P-521} — EC (RFC 7518 §6.2.1.1)</li>
     *   <li>{@code Ed25519}, {@code Ed448} — OKP (RFC 8037 §2)</li>
     * </ul>
     *
     * @param v The {@code crv} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder crv(String v) {
      this.crv = v;
      return this;
    }

    /**
     * The {@code d} parameter. For RSA (RFC 7518 §6.3.2.1) this is the private exponent. For EC (RFC 7518 §6.2.2.1) and
     * OKP (RFC 8037 §2) this is the private key value. Represented as a Base64urlUInt-encoded value for RSA/EC and a
     * base64URL-encoded octet string for OKP.
     *
     * @param v The {@code d} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder d(String v) {
      this.d = v;
      return this;
    }

    /**
     * The {@code dp} parameter (RFC 7518 §6.3.2.4): the first factor CRT (Chinese Remainder Theorem) exponent for the
     * RSA private key. Represented as a Base64urlUInt-encoded value.
     *
     * @param v The {@code dp} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder dp(String v) {
      this.dp = v;
      return this;
    }

    /**
     * The {@code dq} parameter (RFC 7518 §6.3.2.5): the second factor CRT (Chinese Remainder Theorem) exponent for the
     * RSA private key. Represented as a Base64urlUInt-encoded value.
     *
     * @param v The {@code dq} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder dq(String v) {
      this.dq = v;
      return this;
    }

    /**
     * The {@code e} parameter (RFC 7518 §6.3.1.2): the public exponent of the RSA public key. Represented as a
     * Base64urlUInt-encoded value.
     *
     * @param v The {@code e} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder e(String v) {
      this.e = v;
      return this;
    }

    /**
     * The {@code k} parameter (RFC 7518 §6.4.1): the base64URL-encoded value of a symmetric {@code oct} key. This is
     * secret key material.
     *
     * @param v The {@code k} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder k(String v) {
      this.k = v;
      return this;
    }

    /**
     * The {@code key_ops} parameter (RFC 7517 §4.3) identifying the operations this key is intended for. Values include
     * {@code sign}, {@code verify}, {@code encrypt}, {@code decrypt}, {@code wrapKey}, {@code unwrapKey},
     * {@code deriveKey}, {@code deriveBits}.
     *
     * @param v The {@code key_ops} values, or {@code null} to clear them.
     * @return This builder.
     */
    @JSONField(name = "key_ops")
    public Builder keyOps(List<String> v) {
      this.key_ops = v;
      return this;
    }

    /**
     * The {@code kid} parameter (RFC 7517 §4.5): key identifier. Used to match a key to a JWS header's {@code kid}
     * parameter during signature verification.
     *
     * @param v The {@code kid} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder kid(String v) {
      this.kid = v;
      return this;
    }

    /**
     * The {@code kty} parameter (RFC 7517 §4.1) identifying the cryptographic family:
     * <ul>
     *   <li>{@code EC}  — Elliptic Curve (RFC 7518 §6.2)</li>
     *   <li>{@code RSA} — RSA (RFC 7518 §6.3)</li>
     *   <li>{@code OKP} — Octet Key Pair, used for Edwards curves (RFC 8037)</li>
     *   <li>{@code oct} — Octet sequence, used for symmetric keys (RFC 7518 §6.4)</li>
     *   <li>{@code AKP} — Algorithm Key Pair, used for ML-DSA (RFC 9964)</li>
     * </ul>
     *
     * @param v The key type, or {@code null} to clear it.
     * @return This builder.
     */
    @JSONField(asString = true)
    public Builder kty(KeyType v) {
      this.kty = v;
      return this;
    }

    /**
     * The {@code n} parameter (RFC 7518 §6.3.1.1): the modulus of the RSA public key. Represented as a
     * Base64urlUInt-encoded value.
     *
     * @param v The {@code n} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder n(String v) {
      this.n = v;
      return this;
    }

    /**
     * The {@code p} parameter (RFC 7518 §6.3.2.2): the first prime factor of the RSA private key. Represented as a
     * Base64urlUInt-encoded value.
     *
     * @param v The {@code p} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder p(String v) {
      this.p = v;
      return this;
    }

    /**
     * Adds every entry of {@code customParameters} through {@link #parameter(String, Object)}, so each one is
     * validated the same way.
     *
     * @param customParameters The parameters to add, keyed by name.
     * @return This builder.
     */
    @JSONCatchAll
    public Builder customParameters(Map<String, Object> customParameters) {
      customParameters.forEach(this::parameter);
      return this;
    }

    /**
     * Sets a JWK parameter by name. A registered parameter is type-checked and stored in its typed field, exactly as
     * its typed builder method would store it: string parameters take a {@code String}, {@code alg} takes an
     * {@link Algorithm} or its name, {@code kty} takes a {@link KeyType} or its name, and {@code key_ops} and
     * {@code x5c} take a {@code List} of strings. Any other name is stored as a custom parameter. A {@code null} value
     * clears a registered parameter.
     *
     * @param name  The parameter name as it appears in JSON.
     * @param value The parameter value.
     * @return This builder.
     * @throws IllegalArgumentException if a registered parameter has the wrong type.
     */
    public Builder parameter(String name, Object value) {
      Objects.requireNonNull(name, "name");
      if (value == null && REGISTERED_PARAMETER_NAMES.contains(name)) {
        clear(name);
        return this;
      }

      switch (name) {
        case "alg":
          this.alg = value instanceof Algorithm a ? a : Algorithm.of(requireString(name, value));
          break;
        case "crv":
          this.crv = requireString(name, value);
          break;
        case "kid":
          this.kid = requireString(name, value);
          break;
        case "kty":
          this.kty = value instanceof KeyType kt ? kt : KeyType.of(requireString(name, value));
          break;
        case "use":
          this.use = requireString(name, value);
          break;
        case "key_ops":
          if (!(value instanceof List<?> keyOpsList)) {
            throw new IllegalArgumentException("JWK [key_ops] must be an array of strings");
          }
          List<String> ops = new java.util.ArrayList<>();
          for (Object element : keyOpsList) {
            if (!(element instanceof String op)) {
              throw new IllegalArgumentException("JWK [key_ops] must be an array of strings");
            }
            ops.add(op);
          }
          this.key_ops = ops;
          break;
        case "x5u":
          this.x5u = requireString(name, value);
          break;
        case "d":
          this.d = requireString(name, value);
          break;
        case "dp":
          this.dp = requireString(name, value);
          break;
        case "dq":
          this.dq = requireString(name, value);
          break;
        case "e":
          this.e = requireString(name, value);
          break;
        case "k":
          this.k = requireString(name, value);
          break;
        case "n":
          this.n = requireString(name, value);
          break;
        case "p":
          this.p = requireString(name, value);
          break;
        case "priv":
          this.priv = requireString(name, value);
          break;
        case "pub":
          this.pub = requireString(name, value);
          break;
        case "q":
          this.q = requireString(name, value);
          break;
        case "qi":
          this.qi = requireString(name, value);
          break;
        case "x":
          this.x = requireString(name, value);
          break;
        case "y":
          this.y = requireString(name, value);
          break;
        case "x5c":
          if (!(value instanceof List<?> x5cList)) {
            throw new IllegalArgumentException("JWK [x5c] must be an array of strings");
          }
          List<String> chain = new java.util.ArrayList<>();
          for (Object element : x5cList) {
            if (!(element instanceof String cert)) {
              throw new IllegalArgumentException("JWK [x5c] must be an array of strings");
            }
            chain.add(cert);
          }
          this.x5c = chain;
          break;
        case "x5t":
          this.x5t = requireString(name, value);
          break;
        case "x5t#S256":
          this.x5tS256 = requireString(name, value);
          break;
        default:
          customParameters.put(name, value);
          break;
      }

      return this;
    }

    /**
     * The {@code priv} parameter (RFC 9964 §3) of an {@code AKP} key: the base64URL-encoded private key. For ML-DSA
     * this is the 32-byte {@code ML-DSA.KeyGen} seed, never the expanded private key (RFC 9964 §4).
     *
     * @param v The {@code priv} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder priv(String v) {
      this.priv = v;
      return this;
    }

    /**
     * The {@code pub} parameter (RFC 9964 §3) of an {@code AKP} key: the base64URL-encoded public key. For ML-DSA this
     * is the raw FIPS 204 public key.
     *
     * @param v The {@code pub} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder pub(String v) {
      this.pub = v;
      return this;
    }

    /**
     * The {@code q} parameter (RFC 7518 §6.3.2.3): the second prime factor of the RSA private key. Represented as a
     * Base64urlUInt-encoded value.
     *
     * @param v The {@code q} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder q(String v) {
      this.q = v;
      return this;
    }

    /**
     * The {@code qi} parameter (RFC 7518 §6.3.2.6): the first CRT (Chinese Remainder Theorem) coefficient for the RSA
     * private key. Represented as a Base64urlUInt-encoded value.
     *
     * @param v The {@code qi} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder qi(String v) {
      this.qi = v;
      return this;
    }

    /**
     * The {@code use} parameter (RFC 7517 §4.2) identifying the intended use of the public key:
     * <ul>
     *   <li>{@code sig} — signature</li>
     *   <li>{@code enc} — encryption</li>
     * </ul>
     *
     * @param v The {@code use} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder use(String v) {
      this.use = v;
      return this;
    }

    /**
     * The {@code x} parameter. For EC (RFC 7518 §6.2.1.2) this is the x coordinate of the public point,
     * Base64urlUInt-encoded. For OKP (RFC 8037 §2) this is the public key octet string, base64URL-encoded.
     *
     * @param v The {@code x} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder x(String v) {
      this.x = v;
      return this;
    }

    /**
     * The {@code x5c} parameter (RFC 7517 §4.7): the X.509 certificate chain. Each entry is a base64-encoded (not
     * base64URL) DER-encoded X.509 certificate; the first entry holds the certificate matching this key.
     *
     * @param v The {@code x5c} certificates, or {@code null} to clear them.
     * @return This builder.
     */
    public Builder x5c(List<String> v) {
      this.x5c = v;
      return this;
    }

    /**
     * The {@code x5t} parameter (RFC 7517 §4.8): the base64URL-encoded SHA-1 thumbprint of the DER-encoded X.509
     * certificate matching this key. Prefer {@link #x5tS256(String)} for new use; see RFC 6194 on SHA-1 collision
     * resistance.
     *
     * @param v The {@code x5t} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder x5t(String v) {
      this.x5t = v;
      return this;
    }

    /**
     * The {@code x5t#S256} parameter (RFC 7517 §4.9): the base64URL-encoded SHA-256 thumbprint of the DER-encoded X.509
     * certificate matching this key.
     *
     * @param v The {@code x5t#S256} value, or {@code null} to clear it.
     * @return This builder.
     */
    @JSONField(name = "x5t#S256")
    public Builder x5tS256(String v) {
      this.x5tS256 = v;
      return this;
    }

    /**
     * The {@code x5u} parameter (RFC 7517 §4.6): a URI that refers to a resource for the X.509 public key certificate
     * or certificate chain.
     *
     * @param v The {@code x5u} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder x5u(String v) {
      this.x5u = v;
      return this;
    }

    /**
     * The {@code y} parameter (RFC 7518 §6.2.1.3): the y coordinate of the EC public point. Represented as a
     * Base64urlUInt-encoded value.
     *
     * @param v The {@code y} value, or {@code null} to clear it.
     * @return This builder.
     */
    public Builder y(String v) {
      this.y = v;
      return this;
    }

    private void clear(String name) {
      switch (name) {
        case "alg" -> alg = null;
        case "crv" -> crv = null;
        case "d" -> d = null;
        case "dp" -> dp = null;
        case "dq" -> dq = null;
        case "e" -> e = null;
        case "k" -> k = null;
        case "key_ops" -> key_ops = null;
        case "kid" -> kid = null;
        case "kty" -> kty = null;
        case "n" -> n = null;
        case "p" -> p = null;
        case "priv" -> priv = null;
        case "pub" -> pub = null;
        case "q" -> q = null;
        case "qi" -> qi = null;
        case "use" -> use = null;
        case "x" -> x = null;
        case "x5c" -> x5c = null;
        case "x5t" -> x5t = null;
        case "x5t#S256" -> x5tS256 = null;
        case "x5u" -> x5u = null;
        case "y" -> y = null;
        default -> throw new IllegalStateException("Unhandled registered parameter [" + name + "]");
      }
    }

    private static void requireStrings(String name, List<String> values) {
      // Immutable lists throw on contains(null), so look at each element instead.
      if (values != null && values.stream().anyMatch(Objects::isNull)) {
        throw new IllegalArgumentException("JWK [" + name + "] must be an array of strings");
      }
    }
  }
}
