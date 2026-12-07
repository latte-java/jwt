/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.math.*;
import java.nio.charset.*;
import java.time.*;
import java.util.*;

import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.lattejava.jwt.json.JSONParserConfig;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Comprehensive {@link JWTDecoder} coverage: time validation, expectedType, expectedAlgorithms (incl. broken-equals
 * Algorithm), maxInputBytes/maxNestingDepth/maxNumberLength boundaries, duplicate-key policy, tampered payload,
 * custom validator, signature- before-parse ordering, and crit understood-parameters check.
 *
 * @author Daniel DeGroff
 */
public class JWTDecoderTest {
  private static final Instant REQUIRED_CLAIMS_NOW = Instant.parse("2026-04-22T12:00:00Z");
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";

  private static String b64(String raw) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
  }

  /** Builds a signed compact token from raw header and payload JSON, so a test controls the exact bytes. */
  private static String sign(String header, String payload) {
    String signingInput = b64(header) + "." + b64(payload);
    byte[] signature = signer().sign(signingInput.getBytes(StandardCharsets.UTF_8));
    return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
  }

  private static Signer signer() {
    return HMACSigner.newSHA256Signer(SECRET);
  }

  private static Verifier verifier() {
    return HMACVerifier.newVerifier(Algorithm.HS256, SECRET);
  }

  // ---------------------------------------------------------------------
  // Time validation: expired, not-yet-valid, clock skew matrix
  // ---------------------------------------------------------------------

  @Test
  public void builder_rejects_invalid_settings() {
    // Use case: A null clock, a null or negative clock skew and an input size limit below one are rejected when the
    // builder method is called, and the smallest valid values are accepted.
    NullPointerException clock = expectThrows(NullPointerException.class, () -> JWTDecoder.builder().clock(null));
    assertEquals(clock.getMessage(), "clock");

    NullPointerException nullSkew = expectThrows(NullPointerException.class, () -> JWTDecoder.builder().clockSkew(null));
    assertEquals(nullSkew.getMessage(), "clockSkew");

    IllegalArgumentException negativeSkew = expectThrows(IllegalArgumentException.class,
        () -> JWTDecoder.builder().clockSkew(Duration.ofSeconds(-1)));
    assertEquals(negativeSkew.getMessage(), "clockSkew must not be negative");

    IllegalArgumentException zeroBytes = expectThrows(IllegalArgumentException.class, () -> JWTDecoder.builder().maxInputBytes(0));
    assertEquals(zeroBytes.getMessage(), "maxInputBytes must be > 0");

    IllegalArgumentException negativeBytes = expectThrows(IllegalArgumentException.class, () -> JWTDecoder.builder().maxInputBytes(-1));
    assertEquals(negativeBytes.getMessage(), "maxInputBytes must be > 0");

    // The smallest valid values build.
    assertNotNull(JWTDecoder.builder().clockSkew(Duration.ZERO).maxInputBytes(1).build());
  }

  @Test
  public void builder_reuse_criticalHeaders_defensiveCopy() {
    // Use case: Changing the caller's critical parameter set, or the builder, after a build does not change the
    // decoder already built.
    HashSet<String> crit = new HashSet<>();
    crit.add("org.lattejava.test.required");
    JWTDecoder.Builder b = JWTDecoder.builder().criticalHeaders(crit);
    JWTDecoder first = b.build();

    // Change the set and the builder, then build again.
    crit.add("org.lattejava.test.other");
    b.criticalHeaders(Collections.emptySet());
    JWTDecoder second = b.build();

    // Sign a token that marks a parameter as critical.
    JWT jwt = JWT.builder().subject("s").build();
    String encoded = new JWTEncoder().encode(jwt, signer(), h ->
        h.parameter("crit", List.of("org.lattejava.test.required"))
         .parameter("org.lattejava.test.required", "v"));

    // The first decoder still understands the parameter.
    assertEquals(first.decode(encoded, VerifierResolver.of(verifier())).subject(), "s");

    // The second decoder does not.
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> second.decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getMessage(), "Header [crit] lists unrecognized critical parameter [org.lattejava.test.required]");
  }

  @Test(dataProvider = "requiredClaimsCases")
  public void requiredClaims_presence(Set<String> required, JWT jwt, Class<? extends Exception> expected, String message) {
    // Use case: A token missing a claim the decoder requires is rejected by name, one that carries every required
    // claim is returned, and an expired token reports its expiry ahead of an absent claim.
    JWTDecoder decoder = JWTDecoder.builder()
                                   .clock(Clock.fixed(REQUIRED_CLAIMS_NOW, ZoneOffset.UTC))
                                   .requiredClaims(required)
                                   .build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    if (expected == null) {
      assertTrue(decoder.decode(encoded, VerifierResolver.of(verifier())).claimsEquals(jwt));
      return;
    }

    Exception e = expectThrows(expected, () -> decoder.decode(encoded, VerifierResolver.of(verifier())));
    assertSame(e.getClass(), expected);
    assertEquals(e.getMessage(), message);
  }

  /** Required claims, the token, and the exception type and message it is rejected with, or nulls when accepted. */
  @DataProvider(name = "requiredClaimsCases")
  public Object[][] requiredClaimsCases() {
    Instant expired = REQUIRED_CLAIMS_NOW.minusSeconds(60);
    Instant live = REQUIRED_CLAIMS_NOW.plusSeconds(60);
    return new Object[][]{
        {Set.of(), JWT.builder().subject("s").build(), null, null},
        {Set.of("exp"), JWT.builder().subject("s").build(), InvalidJWTException.class, "Claim [exp] is required but was not present"},
        {Set.of("exp"), JWT.builder().subject("s").expiresAt(live).build(), null, null},
        {Set.of("tenant"), JWT.builder().subject("s").claim("tenant", "acme").build(), null, null},
        {Set.of("tenant"), JWT.builder().subject("s").build(), InvalidJWTException.class, "Claim [tenant] is required but was not present"},
        // Time validation runs first, so an expired token reports the expiry rather than the absent claim.
        {Set.of("exp", "tenant"), JWT.builder().subject("s").expiresAt(expired).build(), JWTExpiredException.class, null},
        {Set.of("exp", "tenant"), JWT.builder().subject("s").expiresAt(live).build(), InvalidJWTException.class, "Claim [tenant] is required but was not present"}
    };
  }

  @Test
  public void requiredClaims_reuseAndNullDisable() {
    // Use case: The required claims are copied when the decoder is built, and passing null removes the requirement.
    Set<String> required = new HashSet<>();
    required.add("iss");
    JWTDecoder.Builder b = JWTDecoder.builder().requiredClaims(required);
    JWTDecoder strict = b.build();

    // Change the set, then clear the requirement and build again.
    required.add("sub");
    JWTDecoder relaxed = b.requiredClaims(null).build();

    String encoded = new JWTEncoder().encode(JWT.builder().subject("s").build(), signer());

    // The second decoder requires nothing.
    assertEquals(relaxed.decode(encoded, VerifierResolver.of(verifier())).subject(), "s");

    // The first decoder still requires the original claim.
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> strict.decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getMessage(), "Claim [iss] is required but was not present");
  }

  @Test
  public void requiredClaims_unsecuredDecodeNotSubjectToTheCheck() {
    // Use case: The unsecured decode returns a token that lacks a claim the decoder requires.
    JWTDecoder decoder = JWTDecoder.builder().requiredClaims(Set.of("exp")).build();
    String encoded = new JWTEncoder().encode(JWT.builder().subject("s").build(), signer());
    assertEquals(decoder.decodeUnsecured(encoded).subject(), "s");
  }

  @Test
  public void builder_reuse_producesIndependentDecoders() {
    // Use case: A decoder keeps the clock skew it was built with when the builder is changed and used again.
    Instant fakeNow = Instant.parse("2026-04-22T12:00:00Z");
    JWT jwt = JWT.builder()
                 .subject("s")
                 .issuedAt(fakeNow.minusSeconds(600))
                 .expiresAt(fakeNow.minusSeconds(5))
                 .build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    // A decoder with no skew rejects the recently expired token.
    JWTDecoder.Builder b = JWTDecoder.builder()
                                     .clock(Clock.fixed(fakeNow, ZoneOffset.UTC))
                                     .clockSkew(Duration.ZERO);
    JWTDecoder strict = b.build();
    expectThrows(JWTExpiredException.class, () -> strict.decode(encoded, VerifierResolver.of(verifier())));

    // A second decoder built with a skew accepts it.
    b.clockSkew(Duration.ofSeconds(30));
    JWTDecoder lenient = b.build();
    assertEquals(lenient.decode(encoded, VerifierResolver.of(verifier())).subject(), "s");

    // The first decoder still rejects it.
    expectThrows(JWTExpiredException.class, () -> strict.decode(encoded, VerifierResolver.of(verifier())));
  }

  // ---------------------------------------------------------------------
  // expectedType
  // ---------------------------------------------------------------------

  @Test
  public void crit_registered_accepted() {
    // Use case: A token that marks a parameter as critical is returned by a decoder configured to understand that
    // parameter.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer(),
        b -> b.parameter("crit", Collections.singletonList("foo")).parameter("foo", "bar"));

    JWTDecoder decoder = JWTDecoder.builder()
                                   .criticalHeaders(new HashSet<>(Collections.singletonList("foo")))
                                   .build();
    JWT decoded = decoder.decode(encoded, VerifierResolver.of(verifier()));
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void crit_unrecognized_rejected() {
    // Use case: A token that marks a parameter as critical is rejected by name when the decoder does not understand
    // that parameter.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer(),
        b -> b.parameter("crit", Collections.singletonList("foo")).parameter("foo", "bar"));

    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> new JWTDecoder().decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getMessage(), "Header [crit] lists unrecognized critical parameter [foo]");
  }

  // ---------------------------------------------------------------------
  // expectedAlgorithms (set, miss, broken-equals custom Algorithm)
  // ---------------------------------------------------------------------

  @Test
  public void customValidator_issuerMatch_passes() {
    // Use case: A caller's validator receives the verified token, and the token is returned when the validator
    // accepts it.
    JWT jwt = JWT.builder().subject("abc").issuer("good").build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    List<JWT> seen = new ArrayList<>();
    JWT decoded = new JWTDecoder().decode(encoded, VerifierResolver.of(verifier()), seen::add);
    assertEquals(decoded.issuer(), "good");
    assertEquals(seen.size(), 1);
    assertSame(seen.getFirst(), decoded);
  }

  @Test
  public void customValidator_issuerMismatch_throws() {
    // Use case: An exception thrown by a caller's validator reaches the caller unchanged.
    JWT jwt = JWT.builder().subject("abc").issuer("evil-issuer").build();
    String encoded = new JWTEncoder().encode(jwt, signer());
    InvalidJWTException rejection = new InvalidJWTException("Unexpected issuer");

    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> new JWTDecoder().decode(encoded, VerifierResolver.of(verifier()), decoded -> {
          if (!"expected-issuer".equals(decoded.issuer())) {
            throw rejection;
          }
        }));
    assertSame(e, rejection);
  }

  @Test
  public void decode_rejects_null_arguments() {
    // Use case: Decoding without a token or without a resolver fails with a null pointer error that names the
    // argument.
    String encoded = new JWTEncoder().encode(JWT.builder().subject("abc").build(), signer());

    NullPointerException token = expectThrows(NullPointerException.class,
        () -> new JWTDecoder().decode(null, VerifierResolver.of(verifier())));
    assertEquals(token.getMessage(), "encodedJWT");

    NullPointerException resolver = expectThrows(NullPointerException.class, () -> new JWTDecoder().decode(encoded, null));
    assertEquals(resolver.getMessage(), "resolver");

    NullPointerException unsecured = expectThrows(NullPointerException.class, () -> new JWTDecoder().decodeUnsecured(null));
    assertEquals(unsecured.getMessage(), "encodedJWT");

    NullPointerException claims = expectThrows(NullPointerException.class, () -> new JWTDecoder().decodeClaimsUnsecured(null));
    assertEquals(claims.getMessage(), "encodedJWT");

    NullPointerException header = expectThrows(NullPointerException.class, () -> new JWTDecoder().decodeHeaderUnsecured(null));
    assertEquals(header.getMessage(), "encodedJWT");
  }

  @Test
  public void decode_rejects_a_token_the_resolver_has_no_verifier_for() {
    // Use case: A token is rejected as having no verifier when the resolver returns none for its header.
    String encoded = new JWTEncoder().encode(JWT.builder().subject("abc").build(), signer());

    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(encoded, header -> null));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [HS256]");
  }

  @Test
  public void duplicateJsonKeys_default_vs_opt_in() {
    // Use case: A repeated claim is rejected by default and resolves to its last value when the decoder is configured
    // to keep it.
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "sub": "abc",
          "sub": "def"
        }""");

    // The default decoder rejects the token.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> new JWTDecoder().decode(token, VerifierResolver.of(verifier())));
    assertNotNull(e.getCause());

    // A decoder configured to keep the last value accepts it.
    JWT decoded = JWTDecoder.builder().jsonParserConfig(c -> c.duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST)).build()
                            .decode(token, VerifierResolver.of(verifier()));
    assertEquals(decoded.subject(), "def");
  }

  // ---------------------------------------------------------------------
  // Size / depth / number-length boundaries
  // ---------------------------------------------------------------------

  @Test
  public void expectedAlgorithms_brokenEquals_matchesByName() {
    // Use case: An expected algorithm is matched by its name, so a custom algorithm type with identity equality still
    // admits a token signed with that algorithm.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    Set<Algorithm> set = new HashSet<>();
    set.add(new BrokenEqualsAlgorithm("HS256"));
    JWTDecoder decoder = JWTDecoder.builder().expectedAlgorithms(set).build();
    JWT decoded = decoder.decode(encoded, VerifierResolver.of(verifier()));
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void expectedAlgorithms_match_accepted() {
    // Use case: A token signed with one of the decoder's expected algorithms is returned.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    JWTDecoder decoder = JWTDecoder.builder()
                                   .expectedAlgorithms(new HashSet<>(Collections.singletonList(Algorithm.HS256)))
                                   .build();
    JWT decoded = decoder.decode(encoded, VerifierResolver.of(verifier()));
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void decode_sanitizes_the_algorithm_name_in_its_messages() {
    // Use case: An algorithm name carrying a control character is sanitized in the message when it is outside the
    // expected algorithms, and when no verifier is found for it.
    String encoded = sign("""
        {
          "alg": "HS256\\u0001\\nX"
        }""", """
        {
          "sub": "abc"
        }""");

    // The expected-algorithms rejection.
    JWTDecoder restricted = JWTDecoder.builder().expectedAlgorithms(Set.of(Algorithm.RS256)).build();
    InvalidJWTException notExpected = expectThrows(InvalidJWTException.class, () -> restricted.decode(encoded, header -> verifier()));
    assertEquals(notExpected.getMessage(), "Header [alg] [HS256??X] is not in the expectedAlgorithms whitelist");

    // The missing-verifier rejection.
    MissingVerifierException missing = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(encoded, header -> null));
    assertEquals(missing.getMessage(), "No verifier provided to verify signature signed using [HS256??X]");
  }

  @Test
  public void expectedAlgorithms_miss_rejected() {
    // Use case: A token signed with an algorithm outside the decoder's expected algorithms is rejected by name before
    // a verifier is resolved.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    JWTDecoder decoder = JWTDecoder.builder()
                                   .expectedAlgorithms(new HashSet<>(Collections.singletonList(Algorithm.RS256)))
                                   .build();
    List<Header> resolved = new ArrayList<>();
    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> decoder.decode(encoded, header -> {
      resolved.add(header);
      return verifier();
    }));
    assertEquals(e.getMessage(), "Header [alg] [HS256] is not in the expectedAlgorithms whitelist");
    assertEquals(resolved, List.of());
  }

  @Test
  public void expectedAlgorithms_null_disables_the_check() {
    // Use case: Passing null for the expected algorithms removes an earlier restriction, so a token signed with any
    // algorithm the verifier supports is returned.
    String encoded = new JWTEncoder().encode(JWT.builder().subject("abc").build(), signer());

    JWTDecoder decoder = JWTDecoder.builder()
                                   .expectedAlgorithms(Set.of(Algorithm.RS256))
                                   .expectedAlgorithms(null)
                                   .build();
    assertEquals(decoder.decode(encoded, VerifierResolver.of(verifier())).subject(), "abc");
  }

  // ---------------------------------------------------------------------
  // Duplicate JSON keys
  // ---------------------------------------------------------------------

  @Test(dataProvider = "expectedTypeCases")
  public void expectedType(String expected, String headerTyp, String message) {
    // Use case: A token whose type matches the decoder's expected type in any letter case is returned, and one with a
    // different or absent type is rejected with both types named.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer(), b -> b.typ(headerTyp));
    JWTDecoder decoder = JWTDecoder.builder().expectedType(expected).build();

    if (message == null) {
      assertEquals(decoder.decode(encoded, VerifierResolver.of(verifier())).header().typ(), headerTyp);
      return;
    }

    InvalidJWTException e = expectThrows(InvalidJWTException.class, () -> decoder.decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getMessage(), message);
  }

  // ---------------------------------------------------------------------
  // Tampered payload
  // ---------------------------------------------------------------------

  /** Expected type, the type in the header, and the message the token is rejected with, or null when accepted. */
  @DataProvider(name = "expectedTypeCases")
  public Object[][] expectedTypeCases() {
    return new Object[][]{
        {"JWT", "JWT", null},
        // Matching ignores letter case.
        {"JWT", "jwt", null},
        {"jwt", "JWT", null},
        {"at+jwt", "AT+JWT", null},
        // No expected type accepts any type and none.
        {null, "anything", null},
        {null, null, null},
        // A different type
        {"at+jwt", "JWT", "Header [typ] [JWT] does not match expectedType [at+jwt]"},
        // No type
        {"at+jwt", null, "Header [typ] [null] does not match expectedType [at+jwt]"},
    };
  }

  // ---------------------------------------------------------------------
  // Custom validator
  // ---------------------------------------------------------------------

  @Test
  public void expired_exception_exposes_diagnostic_context() {
    // Use case: The exception for an expired token carries the expiration, the clock reading and the clock skew
    // applied.
    Instant now = Instant.parse("2026-04-22T12:00:00Z");
    Instant exp = now.minusSeconds(30);
    JWT jwt = JWT.builder().subject("s").expiresAt(exp).build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    JWTDecoder decoder = JWTDecoder.builder()
                                   .clock(Clock.fixed(now, ZoneOffset.UTC))
                                   .clockSkew(Duration.ZERO)
                                   .build();
    JWTExpiredException e = expectThrows(JWTExpiredException.class, () -> decoder.decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getExpiration(), exp);
    assertEquals(e.getNow(), now);
    assertEquals(e.getClockSkew(), Duration.ZERO);
  }

  @Test
  public void maxArrayElements_boundary() {
    // Use case: An array with exactly the configured number of elements is accepted, and one element more is rejected.
    String token = sign("""
        {"alg":"HS256"}""", """
        {"list":[1,2,3,4]}""");

    // A decoder whose limit equals the array size accepts the token.
    JWT decoded = JWTDecoder.builder().jsonParserConfig(c -> c.maxArrayElements(4)).build()
                            .decode(token, VerifierResolver.of(verifier()));
    assertEquals(decoded.getObject("list"), List.of(1L, 2L, 3L, 4L));

    // A decoder whose limit is one lower rejects it.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> JWTDecoder.builder().jsonParserConfig(c -> c.maxArrayElements(3)).build()
                        .decode(token, VerifierResolver.of(verifier())));
    assertNotNull(e.getCause());
  }

  @Test
  public void maxInputBytes_boundary() {
    // Use case: A token exactly as long as the input size limit is accepted, and a limit one lower rejects it.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer());
    int len = encoded.getBytes(StandardCharsets.UTF_8).length;

    // A decoder whose limit equals the token length accepts it.
    JWT decoded = JWTDecoder.builder().maxInputBytes(len).build().decode(encoded, VerifierResolver.of(verifier()));
    assertEquals(decoded.subject(), "abc");

    // A decoder whose limit is one lower rejects it.
    InvalidJWTException e = expectThrows(InvalidJWTException.class,
        () -> JWTDecoder.builder().maxInputBytes(len - 1).build().decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getMessage(), "Encoded JWT exceeds maxInputBytes [" + (len - 1) + "]");
  }

  @Test
  public void maxInputBytes_reaches_the_unsecured_helpers() {
    // Use case: The input size limit also applies to the unsecured header and claims helpers.
    String encoded = new JWTEncoder().encode(JWT.builder().subject("abc").build(), signer());
    JWTDecoder decoder = JWTDecoder.builder().maxInputBytes(encoded.length() - 1).build();
    String message = "Encoded JWT exceeds maxInputBytes [" + (encoded.length() - 1) + "]";

    InvalidJWTException header = expectThrows(InvalidJWTException.class, () -> decoder.decodeHeaderUnsecured(encoded));
    assertEquals(header.getMessage(), message);

    InvalidJWTException claims = expectThrows(InvalidJWTException.class, () -> decoder.decodeClaimsUnsecured(encoded));
    assertEquals(claims.getMessage(), message);
  }

  // ---------------------------------------------------------------------
  // Signature-before-parse ordering
  // ---------------------------------------------------------------------

  @Test
  public void maxNestingDepth_boundary() {
    // Use case: Claims nested exactly to the configured depth are accepted, and one level deeper is rejected.
    int depth = 6;
    String nested = """
        {"a":""".repeat(depth) + "1" + "}".repeat(depth);
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "sub": "abc",
          "deep": {{nested}}
        }""".replace("{{nested}}", nested));

    // A decoder whose limit equals the depth of the claims, counting the outer object, accepts the token.
    JWT decoded = JWTDecoder.builder().jsonParserConfig(c -> c.maxNestingDepth(depth + 1)).build()
                            .decode(token, VerifierResolver.of(verifier()));
    assertEquals(decoded.subject(), "abc");

    // A decoder whose limit is one lower rejects it.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> JWTDecoder.builder().jsonParserConfig(c -> c.maxNestingDepth(depth)).build()
                        .decode(token, VerifierResolver.of(verifier())));
    assertNotNull(e.getCause());
  }

  // ---------------------------------------------------------------------
  // crit understood-parameters check
  // ---------------------------------------------------------------------

  @Test
  public void maxNumberLength_boundary() {
    // Use case: A number exactly at the configured length is accepted, and a limit one digit shorter rejects it.
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "sub": "abc",
          "big": {{digits}}
        }""".replace("{{digits}}", "1".repeat(1001)));

    // A decoder whose limit is one digit short rejects the token.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> JWTDecoder.builder().jsonParserConfig(c -> c.maxNumberLength(1000)).build()
                        .decode(token, VerifierResolver.of(verifier())));
    assertNotNull(e.getCause());

    // A decoder whose limit equals the number's length accepts it.
    JWT decoded = JWTDecoder.builder().jsonParserConfig(c -> c.maxNumberLength(1001)).build()
                            .decode(token, VerifierResolver.of(verifier()));
    assertEquals(decoded.getObject("big"), new BigInteger("1".repeat(1001)));
  }

  @Test
  public void maxObjectMembers_boundary() {
    // Use case: An object with exactly the configured number of members is accepted, and one member more is rejected.
    String token = sign("""
        {"alg":"HS256"}""", """
        {
          "a": 1,
          "b": 2,
          "c": 3
        }""");

    // A decoder whose limit equals the member count accepts the token.
    JWT decoded = JWTDecoder.builder().jsonParserConfig(c -> c.maxObjectMembers(3)).build()
                            .decode(token, VerifierResolver.of(verifier()));
    assertEquals(decoded.customClaims(), Map.of("a", 1L, "b", 2L, "c", 3L));

    // A decoder whose limit is one lower rejects it.
    JSONProcessingException e = expectThrows(JSONProcessingException.class,
        () -> JWTDecoder.builder().jsonParserConfig(c -> c.maxObjectMembers(2)).build()
                        .decode(token, VerifierResolver.of(verifier())));
    assertNotNull(e.getCause());
  }

  @Test
  public void not_before_exception_exposes_diagnostic_context() {
    // Use case: The exception for a token that is not yet valid carries the not-before time, the clock reading and
    // the clock skew applied.
    Instant now = Instant.parse("2026-04-22T12:00:00Z");
    Instant nbf = now.plusSeconds(30);
    Instant exp = now.plusSeconds(3600);
    JWT jwt = JWT.builder().subject("s").notBefore(nbf).expiresAt(exp).build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    JWTDecoder decoder = JWTDecoder.builder()
                                   .clock(Clock.fixed(now, ZoneOffset.UTC))
                                   .clockSkew(Duration.ZERO)
                                   .build();
    JWTUnavailableForProcessingException e = expectThrows(JWTUnavailableForProcessingException.class,
        () -> decoder.decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(e.getNotBefore(), nbf);
    assertEquals(e.getNow(), now);
    assertEquals(e.getClockSkew(), Duration.ZERO);
  }

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------

  @Test
  public void signatureBeforeParseOrdering() {
    // Use case: A token with a bad signature and an unparseable payload fails on the signature, so an unauthenticated
    // payload is never parsed.
    String header = b64("""
        {"alg":"HS256"}""");
    String poisonPayload = b64("{not-valid-json");
    String unsignedPrefix = header + "." + poisonPayload;

    // Sign with a different key, so the signature does not verify.
    byte[] wrongSig = HMACSigner.newSHA256Signer("wrong-key-but-also-32-bytes-long-aaaaaaaa")
                                .sign(unsignedPrefix.getBytes(StandardCharsets.UTF_8));
    String token = unsignedPrefix + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(wrongSig);

    expectThrows(InvalidJWTSignatureException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(verifier())));
  }

  // ---------------------------------------------------------------------
  // Builder reusability (Javadoc contract: build() produces a new immutable decoder; the builder may be reused)
  // ---------------------------------------------------------------------

  @Test
  public void tamperedPayload_rejected() {
    // Use case: A token whose payload was changed after signing fails signature verification.
    JWT jwt = JWT.builder().subject("abc").build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    String[] parts = encoded.split("\\.", -1);
    String evilPayload = b64("""
        {"sub":"hacked"}""");
    String tampered = parts[0] + "." + evilPayload + "." + parts[2];

    expectThrows(InvalidJWTSignatureException.class, () -> new JWTDecoder().decode(tampered, VerifierResolver.of(verifier())));
  }

  /** Expiration offset, not-before offset and clock skew in seconds, then the exception type or null when accepted. */
  @DataProvider(name = "timeCases")
  public Object[][] timeCases() {
    return new Object[][]{
        // No skew: an expiration in the past is expired.
        {-1L, null, 0L, JWTExpiredException.class},
        // No skew: an expiration equal to now is expired.
        {0L, null, 0L, JWTExpiredException.class},
        // No skew: an expiration one second ahead is valid.
        {1L, null, 0L, null},
        // No skew: a not-before one second ahead is not yet valid.
        {3600L, 1L, 0L, JWTUnavailableForProcessingException.class},
        // No skew: a not-before equal to now is valid.
        {3600L, 0L, 0L, null},
        // Skew covers a recent expiration.
        {-5L, null, 10L, null},
        // Skew covers an expiration one second inside it.
        {-9L, null, 10L, null},
        // An expiration exactly the skew ago is expired.
        {-10L, null, 10L, JWTExpiredException.class},
        // An expiration beyond the skew is expired.
        {-11L, null, 10L, JWTExpiredException.class},
        // Skew covers a near not-before.
        {3600L, 5L, 10L, null},
        // A not-before exactly the skew ahead is valid.
        {3600L, 10L, 10L, null},
        // A not-before beyond the skew is not yet valid.
        {3600L, 11L, 10L, JWTUnavailableForProcessingException.class},
        // Well inside the validity window with no skew.
        {3600L, -3600L, 0L, null},
        // No expiration and no not-before.
        {null, null, 0L, null},
    };
  }

  @Test(dataProvider = "timeCases")
  public void timeValidation(Long expOffset, Long nbfOffset, long skewSec, Class<? extends JWTException> expected) {
    // Use case: A token is rejected as expired from its expiration onward and as not yet valid before its not-before
    // time, with the clock skew widening both windows.
    Instant fakeNow = Instant.parse("2026-04-22T12:00:00Z");
    JWT.Builder b = JWT.builder().subject("abc").issuedAt(fakeNow);
    if (expOffset != null) b.expiresAt(fakeNow.plusSeconds(expOffset));
    if (nbfOffset != null) b.notBefore(fakeNow.plusSeconds(nbfOffset));
    JWT jwt = b.build();

    String encoded = new JWTEncoder().encode(jwt, signer());

    JWTDecoder decoder = JWTDecoder.builder()
                                   .clock(Clock.fixed(fakeNow, ZoneOffset.UTC))
                                   .clockSkew(Duration.ofSeconds(skewSec))
                                   .build();
    if (expected == null) {
      assertTrue(decoder.decode(encoded, VerifierResolver.of(verifier())).claimsEquals(jwt));
      return;
    }

    JWTException e = expectThrows(expected, () -> decoder.decode(encoded, VerifierResolver.of(verifier())));
    assertSame(e.getClass(), expected);
  }

  @Test
  public void clockSkew_constructor_applies_the_skew() {
    // Use case: A decoder constructed with a clock skew accepts a token that expired within that skew, which a
    // default decoder rejects.
    JWT jwt = JWT.builder().subject("abc").expiresAt(Instant.now().minusSeconds(30)).build();
    String encoded = new JWTEncoder().encode(jwt, signer());

    expectThrows(JWTExpiredException.class, () -> new JWTDecoder().decode(encoded, VerifierResolver.of(verifier())));
    assertEquals(new JWTDecoder(Duration.ofMinutes(5)).decode(encoded, VerifierResolver.of(verifier())).subject(), "abc");
  }

  /**
   * Custom Algorithm with Object-identity equals/hashCode -- decoder must still match by name().
   */
  private record BrokenEqualsAlgorithm(String name) implements Algorithm {
    // intentionally inherits Object.equals / Object.hashCode (identity-based)
  }
}
