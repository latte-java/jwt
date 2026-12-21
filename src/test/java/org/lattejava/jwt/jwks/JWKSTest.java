/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.jwks;

import java.net.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

import com.sun.net.httpserver.*;
import org.lattejava.jwt.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class JWKSTest extends BaseTest {
  private static final int PORT = 4244;
  private static final String RSA_EXPONENT = "AQAB";
  private static final String RSA_JWKS_BODY = readResource("src/test/resources/jwks/rsa_one_key.json");
  private static final String RSA_JWKS_DUPLICATE_KID_BODY = readResource("src/test/resources/jwks/rsa_duplicate_kid.json");
  private static final String RSA_MODULUS = "sXch9_uEVyZw4d4XNjUMl7-DnbBwfXz9V_DwiHCNL5KNg6oHEcF7T7zJDSsBmWxAOKtc6vK4Ek5oN_R5kxdovfBdRRiClNxrRwmExZGMC8oBROHFEJiOFdDmqNJZbJ-w_e8KE2j_yWctgxX9LowhOWy0VEArLjr5tLqhwAtFm6gK_DfXXyZjU2DBBL_3Iaiu0YQz-jRR4lA1IAKVLA98m_4cP3pUvP6m9Eds3qpf0CzrI4DT9byOPQQX-FQOPaWTBcOJG6L9_kg7XYmbgrUKf6JhPYiTEVNvSXpHlxF6PoJiLvCNpyhGzFtOZf3GkmwNRbAdyOJ2HyjgNtuKnHcPlw";

  private static long countJWKSThreads() {
    return Thread.getAllStackTraces().keySet().stream()
                 .filter(t -> t.getName().startsWith("jwks-"))
                 .count();
  }

  /**
   * Returns a discovery document for the issuer whose key set lives at {@code /jwks.json} under it.
   */
  private static String discoveryDocument(String issuer) {
    return """
        {
          "issuer": "{{issuer}}",
          "jwks_uri": "{{issuer}}/jwks.json"
        }""".replace("{{issuer}}", issuer);
  }

  /**
   * Returns a JWKS JSON body holding the given JWK objects in order.
   */
  private static String jwksBody(String... keys) {
    return """
        {"keys":[{{keys}}]}""".replace("{{keys}}", String.join(",", keys));
  }

  private static String readResource(String path) {
    try {
      return new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path)));
    } catch (java.io.IOException e) {
      throw new RuntimeException("Failed to read test resource [" + path + "]", e);
    }
  }

  /**
   * Returns a valid RSA JWK (RS256) with the given kid, using the fixed test modulus and exponent.
   */
  private static JSONWebKey rsaJWK(String kid) {
    return JSONWebKey.builder()
                     .kty(KeyType.RSA)
                     .alg(Algorithm.RS256)
                     .kid(kid)
                     .use("sig")
                     .n(RSA_MODULUS)
                     .e(RSA_EXPONENT)
                     .build();
  }

  /**
   * Returns the JSON of an RSA JWK (RS256) with the given kid, modulus and exponent.
   */
  private static String rsaJWKJSON(String kid, String n, String e) {
    return """
        {
          "kty": "RSA",
          "kid": "{{kid}}",
          "alg": "RS256",
          "use": "sig",
          "n": "{{n}}",
          "e": "{{e}}"
        }""".replace("{{kid}}", kid).replace("{{n}}", n).replace("{{e}}", e);
  }

  /**
   * Returns the JSON of an RSA JWK (RS256) with the given kid and the public key's modulus and exponent.
   */
  private static String rsaJWKJSON(String kid, java.security.interfaces.RSAPublicKey pub) {
    java.util.Base64.Encoder enc = java.util.Base64.getUrlEncoder().withoutPadding();
    String n = enc.encodeToString(stripLeadingZero(pub.getModulus().toByteArray()));
    String e = enc.encodeToString(stripLeadingZero(pub.getPublicExponent().toByteArray()));
    return rsaJWKJSON(kid, n, e);
  }

  /**
   * Returns a JWKS JSON body containing a single kidless RSA JWK.
   */
  private static String rsaJWKSBodyAllKidless() {
    return jwksBody(rsaKidlessJWKJSON());
  }

  /**
   * Returns a JWKS JSON body containing three RSA JWKs: [kid0, kidless, kid1]. The kidless key uses the same
   * modulus/exponent as the keyed entries; tests use this to verify that kidless JWKs appear in {@code keys()} but not
   * in {@code keyIds()} or {@code get(kid)}.
   */
  private static String rsaJWKSBodyWithKidlessMiddle(String kid0, String kid1) {
    return jwksBody(rsaJWKJSON(kid0, RSA_MODULUS, RSA_EXPONENT), rsaKidlessJWKJSON(), rsaJWKJSON(kid1, RSA_MODULUS, RSA_EXPONENT));
  }

  /**
   * Returns the JSON of an RSA JWK (RS256) with no kid, using the fixed test modulus and exponent.
   */
  private static String rsaKidlessJWKJSON() {
    return """
        {
          "kty": "RSA",
          "alg": "RS256",
          "use": "sig",
          "n": "{{n}}",
          "e": "{{e}}"
        }""".replace("{{n}}", RSA_MODULUS).replace("{{e}}", RSA_EXPONENT);
  }

  private static byte[] stripLeadingZero(byte[] bytes) {
    if (bytes.length > 1 && bytes[0] == 0) {
      byte[] out = new byte[bytes.length - 1];
      System.arraycopy(bytes, 1, out, 0, out.length);
      return out;
    }
    return bytes;
  }

  /** Consecutive failure count, then the backoff in seconds under the default minimum and maximum intervals. */
  @DataProvider(name = "backoffSequence")
  public Object[][] backoffSequence() {
    return new Object[][]{
        {0, 0L}, {1, 30L}, {2, 60L}, {3, 120L}, {4, 240L}, {5, 480L}, {6, 960L}, {7, 1920L}, {8, 3600L}, {9, 3600L},
        {10, 3600L}, {60, 3600L}, {61, 3600L}, {62, 3600L}, {63, 3600L}, {64, 3600L}, {Integer.MAX_VALUE, 3600L}
    };
  }

  @Test(dataProvider = "backoffSequence")
  public void backoffSequence_30s_to_60m_capped(int consecutiveFailures, long expectedSeconds) {
    // Use case: The backoff is zero before any failure, doubles with each consecutive failure from the minimum
    // interval, and stays at the maximum interval once it reaches it, however long the failures continue.
    Duration actual = JWKS.backoff(consecutiveFailures, Duration.ofSeconds(30), Duration.ofMinutes(60));
    assertEquals(actual, Duration.ofSeconds(expectedSeconds));
  }

  @Test
  public void build_initialLoad_failure_leavesSourceUsable() {
    // Use case: A build whose first fetch cannot reach the endpoint returns a usable key set that holds no keys and has
    // recorded the failure.
    JWKS source = JWKS.fromJWKS("http://127.0.0.1:1/jwks.json")
                      .refreshTimeout(Duration.ofMillis(500))
                      .build();
    assertNull(source.lastSuccessfulRefresh());
    assertEquals(source.consecutiveFailures(), 1);
    assertTrue(source.keyIds().isEmpty());
    source.close();
  }

  @Test
  public void build_initialLoad_success_populatesSnapshot() throws Exception {
    // Use case: A build fetches the key set once before it returns, so the keys are available immediately.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build();
    assertNotNull(source.lastSuccessfulRefresh());
    assertEquals(source.consecutiveFailures(), 0);
    assertEquals(source.keyIds(), java.util.Set.of("k1"));
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, 1);
    source.close();
  }

  @Test
  public void builder_failFast_default_false_does_not_throw_on_initial_failure() throws Exception {
    // Use case: Without fail-fast, a build against an unreachable endpoint returns a key set that has never refreshed.
    String url = "http://127.0.0.1:1/no-such-server";
    try (JWKS jwks = JWKS.fromJWKS(url).build()) {
      assertNotNull(jwks);
      assertNull(jwks.lastSuccessfulRefresh());
    }
  }

  @Test
  public void builder_failFast_does_not_leak_threads_on_failure() throws Exception {
    // Use case: A fail-fast build that throws shuts its scheduler down and leaves no refresh threads behind.
    long before = countJWKSThreads();
    String url = "http://127.0.0.1:1/no-such-server";
    assertThrows(JWKSFetchException.class,
        () -> JWKS.fromJWKS(url).failFast(true).scheduledRefresh(true).build());
    Thread.sleep(200);
    long after = countJWKSThreads();
    assertTrue(after <= before, "expected no new jwks-* threads but went from " + before + " to " + after);
  }

  @Test
  public void builder_failFast_throws_on_initial_failure() throws Exception {
    // Use case: With fail-fast, a build against an unreachable endpoint throws the fetch failure.
    String url = "http://127.0.0.1:1/no-such-server";
    JWKSFetchException e = expectThrows(JWKSFetchException.class,
        () -> JWKS.fromJWKS(url).failFast(true).build());
    assertEquals(e.reason(), JWKSFetchException.Reason.NETWORK);
    assertEquals(e.getMessage(), "Failed to connect to [" + url + "]");
  }

  @Test
  public void builder_fetchLimits_applies_its_jsonParserConfig_to_the_jwks_response() throws Exception {
    // Use case: A key set with a repeated member fails the fetch, and fetch limits that lower a cap fail a key set the
    // default limits load.
    String duplicate = RSA_JWKS_BODY.replaceFirst("\\{", """
        {"x":1,"x":2,""");
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/duplicate.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = duplicate)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json"))
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    String base = "http://localhost:" + PORT;

    assertThrows(JWKSFetchException.class, () -> JWKS.fromJWKS(base + "/duplicate.json").failFast(true).build());

    // The key object sits at depth 3, inside the top-level object and the keys array.
    FetchLimits tight = FetchLimits.builder().jsonParserConfig(c -> c.maxNestingDepth(2)).build();
    try (JWKS jwks = JWKS.fromJWKS(base + "/jwks.json").failFast(true).build()) {
      assertEquals(jwks.keyIds(), java.util.Set.of("k1"));
    }
    assertThrows(JWKSFetchException.class, () -> JWKS.fromJWKS(base + "/jwks.json").fetchLimits(tight).failFast(true).build());
  }

  @Test
  public void builder_failFast_throws_on_a_wrong_typed_key_parameter() throws Exception {
    // Use case: A key set whose key carries a registered parameter of the wrong JSON type fails the fetch as a parse
    // failure, with the type error as its cause.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = """
                {
                  "keys": [
                    {
                      "kty": "RSA",
                      "kid": 123
                    }
                  ]
                }""")
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    String url = "http://localhost:" + PORT + "/jwks.json";

    JWKSFetchException e = expectThrows(JWKSFetchException.class, () -> JWKS.fromJWKS(url).failFast(true).build());
    assertEquals(e.reason(), JWKSFetchException.Reason.PARSE);
    assertEquals(e.getCause().getClass(), JSONProcessingException.class);
    assertTrue(e.getCause().getMessage().contains("[kid]"), e.getCause().getMessage());
  }

  @Test
  public void builder_fetchLimits_applies_to_jwks_response_size_cap() throws Exception {
    // Use case: A response larger than the configured size cap fails the first fetch, which is recorded as a failure.
    String url = startJWKSServerReturningLargeBody();
    FetchLimits tight = FetchLimits.builder().maxResponseBytes(64).build();
    try (JWKS jwks = JWKS.fromJWKS(url).fetchLimits(tight).build()) {
      Thread.sleep(200);  // give async worker time to fail
      assertTrue(jwks.consecutiveFailures() >= 1);
    }
  }

  @Test(dataProvider = "nonPositiveDurations")
  public void builder_rejects_nonPositive_minRefreshInterval(Duration duration) {
    // Use case: A minimum refresh interval that is zero or negative is rejected when the key set is built.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> JWKS.fromJWKS("http://localhost:9999/jwks.json")
                  .minRefreshInterval(duration)
                  .build());
    assertEquals(e.getMessage(), "minRefreshInterval must be > 0 but found [" + duration + "]");
  }

  @Test(dataProvider = "nonPositiveDurations")
  public void builder_rejects_nonPositive_refreshInterval(Duration duration) {
    // Use case: A refresh interval that is zero or negative is rejected when the key set is built.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> JWKS.fromJWKS("http://localhost:9999/jwks.json")
                  .refreshInterval(duration)
                  .build());
    assertEquals(e.getMessage(), "refreshInterval must be > 0 but found [" + duration + "]");
  }

  @Test(dataProvider = "nonPositiveDurations")
  public void builder_rejects_nonPositive_refreshTimeout(Duration duration) {
    // Use case: A refresh timeout that is zero or negative is rejected when the key set is built.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> JWKS.fromJWKS("http://localhost:9999/jwks.json")
                  .refreshTimeout(duration)
                  .build());
    assertEquals(e.getMessage(), "refreshTimeout must be > 0 but found [" + duration + "]");
  }

  @Test
  public void builder_rejects_null_or_empty_URL() {
    // Use case: An empty or null endpoint URL is rejected when the key set is built.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWKS.fromJWKS("").build());
    assertEquals(e.getMessage(), "url must be non-empty");

    assertThrows(NullPointerException.class, () -> JWKS.fromJWKS(null).build());
  }

  @Test
  public void builder_rejects_refreshInterval_below_minRefreshInterval() {
    // Use case: A refresh interval shorter than the minimum refresh interval is rejected when the key set is built.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> JWKS.fromJWKS("http://localhost:9999/jwks.json")
                  .minRefreshInterval(Duration.ofMinutes(5))
                  .refreshInterval(Duration.ofSeconds(30))
                  .build());
    assertEquals(e.getMessage(), "refreshInterval [PT30S] must be >= minRefreshInterval [PT5M]");
  }

  @Test
  public void cacheControl_CLAMP_maxAgeAboveRefreshInterval_clampedToCeiling() throws Exception {
    // Use case: A cache lifetime longer than the refresh interval is lowered to that interval.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Cache-Control", "max-age=7200"))));

    Instant fixedNow = Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(Clock.fixed(fixedNow, ZoneOffset.UTC))
                      .refreshInterval(Duration.ofMinutes(15))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plus(Duration.ofMinutes(15)));
    source.close();
  }

  @Test
  public void cacheControl_CLAMP_maxAgeBelowMin_clampedToFloor() throws Exception {
    // Use case: A cache lifetime shorter than the minimum refresh interval is raised to that minimum.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Cache-Control", "max-age=10"))));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plusSeconds(30));
    source.close();
  }

  @Test
  public void cacheControl_CLAMP_maxAgeWithinBounds_honored() throws Exception {
    // Use case: A cache lifetime between the minimum and the configured refresh interval schedules the next refresh.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Cache-Control", "public, max-age=300"))));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plusSeconds(300));
    source.close();
  }

  @Test
  public void cacheControl_IGNORE_alwaysUsesRefreshInterval() throws Exception {
    // Use case: Under the ignore policy the response's cache lifetime is disregarded and the configured refresh
    // interval schedules the next refresh.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Cache-Control", "max-age=300"))));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .refreshInterval(Duration.ofMinutes(15))
                      .cacheControlPolicy(CacheControlPolicy.IGNORE)
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plusSeconds(15 * 60));
    source.close();
  }

  @Test
  public void cacheControl_malformed_treatedAsAbsent() throws Exception {
    // Use case: An unparseable cache lifetime is logged as a warning and treated as absent, so the configured refresh
    // interval applies.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Cache-Control", "max-age=abc"))));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    RecordingLogger logger = new RecordingLogger();
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .logger(logger)
                      .refreshInterval(Duration.ofMinutes(15))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plusSeconds(15 * 60));
    assertTrue(logger.events.contains("Warn Malformed Cache-Control header [max-age=abc]; treating as absent"), logger.events.toString());
    source.close();
  }

  @Test
  public void cacheControl_noStore_clampedToFloor() throws Exception {
    // Use case: A response that forbids caching schedules the next refresh at the minimum refresh interval.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Cache-Control", "no-store"))));

    Instant fixedNow = Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(Clock.fixed(fixedNow, ZoneOffset.UTC))
                      .minRefreshInterval(Duration.ofSeconds(45))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plusSeconds(45));
    source.close();
  }

  @Test
  public void close_cancelsScheduler_andResolveReturnsNull() throws Exception {
    // Use case: After close, a cached key no longer resolves, and refreshing or closing again does nothing.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .scheduledRefresh(true)
                      .minRefreshInterval(Duration.ofMillis(100))
                      .refreshInterval(Duration.ofMillis(100))
                      .build();

    source.close();

    // A key that was cached no longer resolves.
    assertNull(source.resolve(org.lattejava.jwt.Header.builder()
                                                      .alg(org.lattejava.jwt.Algorithm.RS256).kid("k1").build()));

    // Refreshing and closing again are harmless.
    source.refresh();
    source.close();
  }

  @Test
  public void close_whileRefreshInflight_lateResultIsDiscarded() throws Exception {
    // Use case: A fetch still in flight when the key set is closed has its result discarded.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.delayMillis = 800)));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .refreshTimeout(Duration.ofMillis(50))
                      .build();
    // The build stopped waiting while the fetch was still running.
    assertNull(source.lastSuccessfulRefresh());

    // Close, then wait until the slow response has certainly arrived.
    source.close();
    Thread.sleep(1_500);

    // The late result was not applied.
    assertNull(source.lastSuccessfulRefresh());
  }

  @Test
  public void close_whileRefreshInflight_stopsTheFetch() throws Exception {
    // Use case: Closing the key set while a fetch is in flight stops that fetch, where it would otherwise run until
    // the server answered.
    // A server that holds its response until the test lets go of it.
    CountDownLatch requestArrived = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    HttpServer srv = HttpServer.create(new InetSocketAddress(PORT), 0);
    httpServers.add(srv);
    srv.createContext("/jwks.json", exchange -> {
      requestArrived.countDown();
      try {
        release.await(30, TimeUnit.SECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      exchange.close();
    });
    srv.start();

    // The build stops waiting while the fetch is still running. The customizer runs on the thread that fetches.
    AtomicReference<Thread> fetcher = new AtomicReference<>();
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .httpConnectionCustomizer(connection -> fetcher.set(Thread.currentThread()))
                      .refreshTimeout(Duration.ofMillis(50))
                      .scheduledRefresh(false)
                      .build();
    try {
      assertTrue(requestArrived.await(5, TimeUnit.SECONDS));

      // Closing ends the fetch while the server is still holding the response.
      source.close();
      assertTrue(fetcher.get().join(Duration.ofSeconds(5)));
      assertEquals(release.getCount(), 1);
    } finally {
      release.countDown();
      source.close();
    }
  }

  @Test
  public void duplicateKid_firstWriteWins_firstKeyVerifies() throws Exception {
    // Use case: When two fetched keys share a key ID the first is kept, so a signature from the first key verifies, and
    // the dropped duplicate is logged as a warning.

    // Generate two key pairs and sign a payload with the first.
    java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    java.security.KeyPair kp1 = kpg.generateKeyPair();
    java.security.KeyPair kp2 = kpg.generateKeyPair();

    byte[] payload = "first-wins-payload".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    java.security.Signature sigGen = java.security.Signature.getInstance("SHA256withRSA");
    sigGen.initSign(kp1.getPrivate());
    sigGen.update(payload);
    byte[] signature = sigGen.sign();

    // Serve both public keys under the same key ID.
    String jwks = jwksBody(
        rsaJWKJSON("k1", (java.security.interfaces.RSAPublicKey) kp1.getPublic()),
        rsaJWKJSON("k1", (java.security.interfaces.RSAPublicKey) kp2.getPublic()));

    RecordingLogger logger = new RecordingLogger();
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = jwks)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    // The resolved verifier accepts the first key's signature, which the second key could not verify.
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .logger(logger)
                      .build();
    org.lattejava.jwt.Verifier v = source.resolve(org.lattejava.jwt.Header.builder()
                                                                          .alg(org.lattejava.jwt.Algorithm.RS256).kid("k1").build());
    assertNotNull(v);
    v.verify(payload, signature);

    // The dropped duplicate is logged.
    assertTrue(logger.events.contains("Warn JWKS contains duplicate kid [k1]; first-write-wins"), logger.events.toString());
    source.close();
  }

  @Test
  public void duplicate_kid_first_write_wins() throws Exception {
    // Use case: A fetched key set that repeats a key ID keeps only the first key with that ID.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_DUPLICATE_KID_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertEquals(jwks.keys().size(), 1);
      assertNotNull(jwks.get("k1"));
    }
  }

  @Test
  public void emptyPostConversionResult_isFailure() throws Exception {
    // Use case: A key set holding no key usable for verification counts as a failed refresh.
    String octOnlyBody = """
        {
          "keys": [
            {
              "kty": "oct",
              "kid": "k1",
              "alg": "HS256",
              "k": "AAAA"
            }
          ]
        }""";
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = octOnlyBody)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build();
    assertNull(source.lastSuccessfulRefresh());
    assertEquals(source.consecutiveFailures(), 1);
    assertTrue(source.keyIds().isEmpty());
    JWKSFetchException ex = expectThrows(JWKSFetchException.class, source::refresh);
    assertEquals(ex.reason(), JWKSFetchException.Reason.EMPTY_RESULT);
    assertEquals(ex.getMessage(), "JWKS refresh produced no usable keys after JWK conversion");
    source.close();
  }

  @Test
  public void failure_preservesPriorKeys_andAdvancesObservability() throws Exception {
    // Use case: A failed refresh keeps the previously fetched keys resolvable and records the failure without moving
    // the last success time.
    org.lattejava.jwt.HttpServerBuilder b = new org.lattejava.jwt.HttpServerBuilder()
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json"));
    startHttpServer(b);

    // The first fetch succeeds.
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .minRefreshInterval(Duration.ofMillis(100))
                      .refreshInterval(Duration.ofSeconds(60))
                      .build();
    java.time.Instant priorSuccess = source.lastSuccessfulRefresh();
    assertNotNull(priorSuccess);
    assertNull(source.lastFailedRefresh());
    assertEquals(source.consecutiveFailures(), 0);
    assertEquals(source.lastRefreshAttempt(), priorSuccess,
        "lastRefreshAttempt matches lastSuccessfulRefresh when the last attempt succeeded");

    // The endpoint starts failing and a refresh throws.
    b.responses.get("/jwks.json").status = 500;
    JWKSFetchException ex = expectThrows(JWKSFetchException.class, source::refresh);
    assertEquals(ex.reason(), JWKSFetchException.Reason.NON_2XX);

    // The failure is recorded without moving the last success time.
    assertEquals(source.lastSuccessfulRefresh(), priorSuccess,
        "lastSuccessfulRefresh must not advance on failure");
    assertNotNull(source.lastFailedRefresh());
    assertEquals(source.consecutiveFailures(), 1);
    assertTrue(source.lastRefreshAttempt().isAfter(priorSuccess),
        "lastRefreshAttempt must advance on failure even when lastSuccessfulRefresh does not");
    assertEquals(source.lastRefreshAttempt(), source.lastFailedRefresh(),
        "lastRefreshAttempt matches lastFailedRefresh when the last attempt failed");

    // The previously fetched key still resolves.
    assertNotNull(source.resolve(org.lattejava.jwt.Header.builder()
                                                         .alg(org.lattejava.jwt.Algorithm.RS256).kid("k1").build()));
    source.close();
  }

  @Test
  public void fetch_enforces_the_configured_parse_caps() throws Exception {
    // Use case: a parse cap set on FetchLimits applies to the JWKS document, so a response over the cap is a parse
    // failure.
    String url = startJWKSServer("kid-1", "kid-2");
    FetchLimits tight = FetchLimits.builder().jsonParserConfig(c -> c.maxArrayElements(1)).build();

    JWKSFetchException e = expectThrows(JWKSFetchException.class, () -> JWKS.fetch(url, tight));
    assertEquals(e.reason(), JWKSFetchException.Reason.PARSE);
    assertTrue(e.getMessage().contains("response is malformed"), e.getMessage());
  }

  @Test
  public void fetch_ignores_unknown_document_members_and_keeps_unknown_key_parameters() throws Exception {
    // Use case: members of the JWKS document other than [keys] are ignored, while a parameter the library does not
    // model on a key is kept as a custom parameter.
    String url = startJWKSServerReturning("""
        {
          "next_update": 1700000000,
          "metadata": {
            "region": "us"
          },
          "keys": [
            {
              "kty": "RSA",
              "kid": "kid-1",
              "alg": "RS256",
              "n": "AQAB",
              "e": "AQAB",
              "x-rotation": 3
            }
          ]
        }""");

    List<JSONWebKey> keys = JWKS.fetch(url);
    assertEquals(keys.size(), 1);
    assertEquals(keys.getFirst().kid(), "kid-1");
    assertEquals(keys.getFirst().kty(), KeyType.RSA);
    assertEquals(keys.getFirst().alg(), Algorithm.RS256);
    assertEquals(keys.getFirst().customParameters(), Map.of("x-rotation", 3L));
  }

  @Test
  public void fetch_rejects_cross_origin_redirect_by_default() throws Exception {
    // Use case: A one-shot fetch refuses a redirect to another origin under the default limits.
    String url = startServerThatRedirectsToDifferentHost();
    JWKSFetchException ex = expectThrows(JWKSFetchException.class, () -> JWKS.fetch(url));
    assertEquals(ex.getMessage(), "Refusing cross-origin redirect from [http://127.0.0.1:" + PORT + "] to [http://localhost:" + PORT + "]");
  }

  @Test(dataProvider = "malformedDocuments")
  public void fetch_rejects_a_malformed_document(String body, String expectedMessage) throws Exception {
    // Use case: a response that is not a well-formed JWKS document fails the fetch as a parse failure whose message
    // says what was wrong.
    String url = startJWKSServerReturning(body);

    JWKSFetchException e = expectThrows(JWKSFetchException.class, () -> JWKS.fetch(url));
    assertEquals(e.reason(), JWKSFetchException.Reason.PARSE);
    assertTrue(e.getMessage().contains(expectedMessage), e.getMessage());
  }

  @DataProvider(name = "malformedDocuments")
  public Object[][] malformedDocuments() {
    return new Object[][]{
        // Not JSON
        {"<html></html>", "response is malformed"},
        // Top-level value is not an object
        {"""
            []""", "response is malformed"},
        // No [keys] member
        {"""
            {}""", "response is missing the [keys] array"},
        {"""
            {"keys": null}""", "response is missing the [keys] array"},
        // [keys] is not an array
        {"""
            {"keys": {}}""", "response is malformed"},
        {"""
            {"keys": "kid-1"}""", "response is malformed"},
        // An element of [keys] is not an object
        {"""
            {"keys": [null]}""", "response contains a null element in [keys]"},
        {"""
            {"keys": ["kid-1"]}""", "response is malformed"},
        {"""
            {"keys": [1]}""", "response is malformed"},
        // A registered key parameter has the wrong JSON type
        {"""
            {
              "keys": [
                {
                  "kty": "RSA",
                  "kid": 42
                }
              ]
            }""", "response is malformed"},
        {"""
            {
              "keys": [
                {
                  "kty": "RSA",
                  "key_ops": "sign"
                }
              ]
            }""", "response is malformed"},
        // A member name repeats, in a key and in the document
        {"""
            {
              "keys": [
                {
                  "kty": "RSA",
                  "kid": "a",
                  "kid": "b"
                }
              ]
            }""", "response is malformed"},
        {"""
            {
              "keys": [],
              "keys": []
            }""", "response is malformed"}
    };
  }

  @Test
  public void fetch_returns_keys_from_jwks_endpoint() throws Exception {
    // Use case: A one-shot fetch returns every key the endpoint serves, in document order.
    String url = startJWKSServer("kid-1", "kid-2");
    List<JSONWebKey> keys = JWKS.fetch(url);
    assertEquals(keys.stream().map(JSONWebKey::kid).toList(), List.of("kid-1", "kid-2"));
  }

  @Test
  public void fetch_with_FetchLimits_enforces_response_cap() throws Exception {
    // Use case: A one-shot fetch fails when the response exceeds the configured size cap.
    String url = startJWKSServerReturningLargeBody();
    FetchLimits tight = FetchLimits.builder().maxResponseBytes(64).build();
    JWKSFetchException e = expectThrows(JWKSFetchException.class, () -> JWKS.fetch(url, tight));
    assertEquals(e.getMessage(), "JWKS fetch failed");
    assertEquals(e.reason(), JWKSFetchException.Reason.NETWORK);

    // The size cap is the root cause.
    Throwable root = e;
    while (root.getCause() != null) {
      root = root.getCause();
    }
    assertEquals(root.getClass(), ResponseTooLargeException.class);
  }

  @Test
  public void fetch_with_customizer_applies_to_connection() throws Exception {
    // Use case: The connection customizer runs during a one-shot fetch.
    AtomicBoolean called = new AtomicBoolean();
    String url = startJWKSServer("kid-1");
    JWKS.fetch(url, conn -> {
      called.set(true);
      conn.setRequestProperty("X-Test", "y");
    });
    assertTrue(called.get());
  }

  @Test
  public void fromConfiguration_does_not_perform_discovery_at_build() throws Exception {
    // Use case: A key set built from a configuration fetches its keys directly, with no discovery request.
    AtomicInteger discoveryHits = new AtomicInteger();
    AtomicInteger jwksHits = new AtomicInteger();
    HttpServer srv = startOIDCServer(discoveryHits, jwksHits, new AtomicReference<>(null));

    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .issuer("http://localhost:" + PORT)
                                                               .jwksURI("http://localhost:" + PORT + "/jwks.json")
                                                               .build();
    try (JWKS jwks = JWKS.fromConfiguration(cfg).build()) {
      assertEquals(jwks.keyIds(), java.util.Set.of("k1"));
      assertEquals(discoveryHits.get(), 0, "fromConfiguration must not perform discovery");
      assertEquals(jwksHits.get(), 1);
    } finally {
      srv.stop(0);
    }
  }

  @Test
  public void fromConfiguration_throws_IllegalArgumentException_when_jwks_uri_is_empty() {
    // Use case: A configuration whose key set URL is empty is rejected when the key set is built.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().issuer("x").jwksURI("").build();
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWKS.fromConfiguration(cfg).build());
    assertEquals(e.getMessage(), "Cannot build a JWKS from a configuration with a null or empty jwksURI");
  }

  @Test
  public void fromConfiguration_throws_IllegalArgumentException_when_jwks_uri_is_null() {
    // Use case: A configuration with no key set URL is rejected when the key set is built.
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder().issuer("x").build();
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> JWKS.fromConfiguration(cfg).build());
    assertEquals(e.getMessage(), "Cannot build a JWKS from a configuration with a null or empty jwksURI");
  }

  @Test
  public void fromConfiguration_with_jwks_uri_builds_remote_backed_jwks() throws Exception {
    // Use case: A key set built from a configuration serves the keys published at the configuration's key set URL.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    OpenIDConnectConfiguration cfg = OpenIDConnectConfiguration.builder()
                                                               .issuer("ignored")
                                                               .jwksURI("http://localhost:" + PORT + "/jwks.json")
                                                               .build();
    try (JWKS jwks = JWKS.fromConfiguration(cfg).build()) {
      assertNotNull(jwks.get("k1"));
    }
  }

  @Test
  public void fromIssuer_first_refresh_hits_discovery_then_jwks() throws Exception {
    // Use case: A build from an issuer requests the discovery document once and then the key set once.
    AtomicInteger discoveryHits = new AtomicInteger();
    AtomicInteger jwksHits = new AtomicInteger();
    HttpServer srv = startOIDCServer(discoveryHits, jwksHits, new AtomicReference<>(null));

    try (JWKS jwks = JWKS.fromIssuer("http://localhost:" + PORT).build()) {
      assertEquals(jwks.keyIds(), java.util.Set.of("k1"));
      assertEquals(discoveryHits.get(), 1);
      assertEquals(jwksHits.get(), 1);
    } finally {
      srv.stop(0);
    }
  }

  @Test
  public void fromIssuer_happyPath() throws Exception {
    // Use case: A build from an issuer reads the key set URL from the issuer's discovery document and loads the keys
    // from it.
    String issuer = "http://localhost:" + PORT;
    String discoveryBody = discoveryDocument(issuer);
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/.well-known/openid-configuration")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = discoveryBody)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json"))
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromIssuer(issuer).build();
    assertEquals(source.keyIds(), java.util.Set.of("k1"));
    source.close();
  }

  @Test
  public void fromIssuer_refresh_reattempts_discovery_until_first_success() throws Exception {
    // Use case: Until discovery first succeeds every refresh runs it again, and the key set URL is locked only after
    // the first successful fetch.
    AtomicInteger discoveryHits = new AtomicInteger();
    AtomicInteger jwksHits = new AtomicInteger();

    // Serve a discovery endpoint that fails once and then succeeds, beside a working key set endpoint.
    AtomicInteger discoveryFailsRemaining = new AtomicInteger(1);
    HttpServer srv = HttpServer.create(new InetSocketAddress(PORT), 0);
    httpServers.add(srv);
    String jwksBody = RSA_JWKS_BODY;
    String issuerBase = "http://localhost:" + PORT;
    String discoveryDoc = discoveryDocument(issuerBase);
    srv.createContext("/.well-known/openid-configuration", exchange -> {
      discoveryHits.incrementAndGet();
      byte[] body;
      int status;
      if (discoveryFailsRemaining.getAndDecrement() > 0) {
        body = "{}".getBytes();
        status = 500;
      } else {
        body = discoveryDoc.getBytes();
        status = 200;
      }
      exchange.getResponseHeaders().add("Content-Type", "application/json");
      exchange.sendResponseHeaders(status, body.length);
      exchange.getResponseBody().write(body);
      exchange.getResponseBody().close();
    });
    srv.createContext("/jwks.json", exchange -> {
      jwksHits.incrementAndGet();
      byte[] body = jwksBody.getBytes();
      exchange.getResponseHeaders().add("Content-Type", "application/json");
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.getResponseBody().close();
    });
    srv.start();

    // The build's discovery attempt fails without throwing.
    JWKS jwks = JWKS.fromIssuer(issuerBase)
                    .refreshTimeout(Duration.ofSeconds(2))
                    .build();
    try {
      assertEquals(discoveryHits.get(), 1, "first attempt hits discovery");
      assertEquals(jwksHits.get(), 0, "jwks endpoint not reached when discovery failed");
      assertNull(jwks.lockedJWKSURI, "lock must not be set when discovery failed");

      // The next refresh repeats discovery, fetches the key set and locks its URL.
      jwks.refresh();

      assertEquals(discoveryHits.get(), 2, "second attempt must re-run discovery");
      assertEquals(jwksHits.get(), 1, "JWKS fetched after successful discovery");
      assertNotNull(jwks.lockedJWKSURI, "lock must be set after first successful fetch");
    } finally {
      jwks.close();
      srv.stop(0);
    }
  }

  @Test
  public void fromIssuer_refresh_throws_JWKSFetchException_after_discovery_locked() throws Exception {
    // Use case: Once discovery has locked the key set URL, a failing key set endpoint surfaces as a fetch failure and
    // discovery is not repeated.
    AtomicInteger discoveryHits = new AtomicInteger();
    AtomicInteger jwksHits = new AtomicInteger();
    AtomicReference<String> jwksOverride = new AtomicReference<>(null);
    HttpServer srv = startOIDCServer(discoveryHits, jwksHits, jwksOverride);

    JWKS jwks = JWKS.fromIssuer("http://localhost:" + PORT).build();
    try {
      assertEquals(discoveryHits.get(), 1);
      assertEquals(jwksHits.get(), 1);
      assertNotNull(jwks.lockedJWKSURI, "lock must be set after first successful fetch");

      // Break the key set endpoint.
      jwksOverride.set("FAIL");

      JWKSFetchException ex = expectThrows(JWKSFetchException.class, jwks::refresh);
      assertEquals(ex.reason(), JWKSFetchException.Reason.NON_2XX);
      assertEquals(discoveryHits.get(), 1, "discovery must not be called again after the lock");
    } finally {
      jwks.close();
      srv.stop(0);
    }
  }

  @Test
  public void fromIssuer_refresh_throws_OpenIDConnectException_while_discovery_not_yet_succeeded() throws Exception {
    // Use case: While discovery has never succeeded, a refresh fails with the discovery exception and no key set URL is
    // locked.
    HttpServer srv = HttpServer.create(new InetSocketAddress(PORT), 0);
    httpServers.add(srv);
    srv.createContext("/", exchange -> {
      exchange.sendResponseHeaders(500, 0);
      exchange.getResponseBody().close();
    });
    srv.start();

    JWKS jwks = JWKS.fromIssuer("http://localhost:" + PORT)
                    .refreshTimeout(Duration.ofSeconds(2))
                    .build();
    try {
      assertNull(jwks.lockedJWKSURI, "lock must not be set when discovery always fails");
      expectThrows(OpenIDConnectException.class, jwks::refresh);
    } finally {
      jwks.close();
      srv.stop(0);
    }
  }

  @Test
  public void fromIssuer_subsequent_refresh_skips_discovery() throws Exception {
    // Use case: After the first successful fetch, a refresh goes straight to the key set endpoint without repeating
    // discovery.
    AtomicInteger discoveryHits = new AtomicInteger();
    AtomicInteger jwksHits = new AtomicInteger();
    HttpServer srv = startOIDCServer(discoveryHits, jwksHits, new AtomicReference<>(null));

    try (JWKS jwks = JWKS.fromIssuer("http://localhost:" + PORT).build()) {
      assertEquals(discoveryHits.get(), 1);
      assertEquals(jwksHits.get(), 1);

      jwks.refresh();

      assertEquals(discoveryHits.get(), 1, "discovery must not be called again after the lock");
      assertEquals(jwksHits.get(), 2);
    } finally {
      srv.stop(0);
    }
  }

  @Test
  public void fromWellKnown_nonConventionalURL() throws Exception {
    // Use case: A discovery document at a non-standard path is read and the key set it points to is loaded.
    String discoveryBody = """
        {"jwks_uri":"http://localhost:{{port}}/keys"}""".replace("{{port}}", String.valueOf(PORT));
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/.custom-discovery")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = discoveryBody)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json"))
        .handleURI("/keys")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromWellKnown(
        "http://localhost:" + PORT + "/.custom-discovery").build();
    assertEquals(source.keyIds(), java.util.Set.of("k1"));
    source.close();
  }

  @Test
  public void get_returns_jwk_for_known_kid() throws Exception {
    // Use case: A fetched key is returned by its key ID.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertNotNull(jwks.get("k1"));
      assertEquals(jwks.get("k1").kid(), "k1");
    }
  }

  @Test
  public void get_returns_null_for_null_kid() throws Exception {
    // Use case: Looking up a null key ID returns null.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertNull(jwks.get(null));
    }
  }

  @Test
  public void get_returns_null_for_unknown_kid() throws Exception {
    // Use case: Looking up a key ID the set does not hold returns null.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertNull(jwks.get("not-present"));
    }
  }

  @Test
  public void keyIds_excludes_null_kids() throws Exception {
    // Use case: Keys without a key ID are left out of the key ID set.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = rsaJWKSBodyWithKidlessMiddle("kid-A", "kid-B"))
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertEquals(jwks.keyIds(), new java.util.LinkedHashSet<>(java.util.List.of("kid-A", "kid-B")));
    }
  }

  @Test
  public void keyIds_returns_unmodifiable_view() throws Exception {
    // Use case: The key ID set cannot be modified.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertThrows(UnsupportedOperationException.class, () -> jwks.keyIds().clear());
    }
  }

  @Test
  public void keys_preserves_insertion_order_and_includes_kidless() throws Exception {
    // Use case: Keys are listed in document order, including those without a key ID.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = rsaJWKSBodyWithKidlessMiddle("kid-A", "kid-B"))
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      java.util.List<String> kids = jwks.keys().stream().map(JSONWebKey::kid).toList();
      assertEquals(kids, java.util.Arrays.asList("kid-A", null, "kid-B"));
    }
  }

  @Test
  public void keys_returns_unmodifiable_view() throws Exception {
    // Use case: The key list cannot be modified.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertThrows(UnsupportedOperationException.class, () -> jwks.keys().clear());
    }
  }

  @Test
  public void kidless_only_jwks_is_a_valid_snapshot() throws Exception {
    // Use case: A key set whose keys all lack a key ID loads as a successful refresh: its keys are listed, but none can
    // be looked up by ID.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = rsaJWKSBodyAllKidless())
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build()) {
      assertEquals(jwks.keys().size(), 1);
      assertTrue(jwks.keyIds().isEmpty());
      assertNull(jwks.get("anything"));
      assertEquals(jwks.consecutiveFailures(), 0);
      assertNotNull(jwks.lastSuccessfulRefresh());
    }
  }

  @Test
  public void logger_emits_duplicateKid_at_warn() throws Exception {
    // Use case: A repeated key ID in a fetched key set is logged as a warning.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_DUPLICATE_KID_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    RecordingLogger logger = new RecordingLogger();
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .logger(logger)
                      .build();
    assertTrue(logger.events.contains("Warn JWKS contains duplicate kid [k1]; first-write-wins"), logger.events.toString());
    source.close();
  }

  @Test
  public void logger_emits_refreshFailure_at_error_with_throwable() {
    // Use case: A failed refresh is logged as an error together with its exception.
    RecordingLogger logger = new RecordingLogger();
    JWKS source = JWKS.fromJWKS("http://127.0.0.1:1/jwks.json")
                      .refreshTimeout(Duration.ofMillis(500))
                      .logger(logger)
                      .build();
    assertTrue(logger.events.contains("Error JWKS refresh failed [NETWORK] :: JWKSFetchException"), logger.events.toString());
    source.close();
  }

  @Test
  public void logger_emits_refreshSuccess_at_info() throws Exception {
    // Use case: A successful refresh is logged at info level with the key IDs it loaded.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    RecordingLogger logger = new RecordingLogger();
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .logger(logger)
                      .build();
    assertTrue(logger.events.contains("Info JWKS refresh succeeded; kids=[k1]"), logger.events.toString());
    source.close();
  }

  @Test
  public void logger_emits_retryAfterHonored_at_info() throws Exception {
    // Use case: A server retry delay that postpones the next refresh is logged at info level.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = "{}")
            .with(r -> r.status = 429)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Retry-After", "600"))));
    RecordingLogger logger = new RecordingLogger();
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .logger(logger)
                      .build();
    assertTrue(logger.events.contains("Info Retry-After honored; nextDueAt extended by [PT10M]"), logger.events.toString());
    source.close();
  }

  @Test
  public void of_first_write_wins_on_duplicate_kid() {
    // Use case: A static key set given two keys with the same key ID keeps the first.
    JSONWebKey first = rsaJWK("shared-kid");
    JSONWebKey second = rsaJWK("shared-kid");
    JWKS jwks = JWKS.of(first, second);
    assertEquals(jwks.keys().size(), 1);
    assertSame(jwks.get("shared-kid"), first);
  }

  @Test
  public void of_no_args_is_permitted() {
    // Use case: A static key set may be created with no keys.
    JWKS jwks = JWKS.of();
    assertNotNull(jwks);
    assertTrue(jwks.keys().isEmpty());
  }

  @Test
  public void of_static_refresh_is_noop() {
    // Use case: Refreshing or closing a static key set does nothing, and it reports no refresh history.
    JWKS jwks = JWKS.of(rsaJWK("kid-A"));
    jwks.refresh();
    assertEquals(jwks.consecutiveFailures(), 0);
    assertNull(jwks.lastFailedRefresh());
    assertNull(jwks.lastRefreshAttempt());
    assertNull(jwks.lastSuccessfulRefresh());
    assertNull(jwks.nextDueAt());
    jwks.close();  // no-op
  }

  @Test
  public void of_with_empty_list_is_permitted_and_returns_null_from_resolve() {
    // Use case: An empty static key set returns no key and resolves no verifier.
    JWKS jwks = JWKS.of(List.of());
    assertNotNull(jwks);
    assertTrue(jwks.keys().isEmpty());
    assertTrue(jwks.keyIds().isEmpty());
    assertNull(jwks.get("anything"));
    Header h = Header.builder().alg(Algorithm.HS256).kid("anything").build();
    assertNull(jwks.resolve(h));
  }

  @Test
  public void of_with_keys_returns_resolvable_static_set() {
    // Use case: A static key set returns each key by its key ID, resolves a verifier for a key it holds and returns
    // null for an ID it does not hold.
    JSONWebKey k1 = rsaJWK("kid-A");
    JSONWebKey k2 = rsaJWK("kid-B");
    JWKS jwks = JWKS.of(k1, k2);
    assertEquals(jwks.keys().size(), 2);
    assertEquals(jwks.keyIds(), new LinkedHashSet<>(List.of("kid-A", "kid-B")));
    assertSame(jwks.get("kid-A"), k1);
    assertSame(jwks.get("kid-B"), k2);
    assertNull(jwks.get("nope"));

    Verifier verifier = jwks.resolve(Header.builder().alg(Algorithm.RS256).kid("kid-B").build());
    assertNotNull(verifier);
    assertTrue(verifier.canVerify(Algorithm.RS256));
  }

  @Test
  public void parseCacheControl_conflictingMaxAge_isMalformed() {
    // Use case: A header that states two different cache lifetimes is malformed.
    JWKS.CacheControlDirectives d = JWKS.parseCacheControl("max-age=300, max-age=600");
    assertTrue(d.malformed());
  }

  @Test
  public void parseCacheControl_emptyMaxAgeValue_isMalformed() {
    // Use case: A cache lifetime with no value is malformed.
    JWKS.CacheControlDirectives d = JWKS.parseCacheControl("max-age=");
    assertTrue(d.malformed());
  }

  @Test
  public void parseCacheControl_noStoreAlone_returnsFloor() {
    // Use case: A directive that forbids caching is recognized on its own and is not malformed.
    JWKS.CacheControlDirectives d = JWKS.parseCacheControl("no-store");
    assertTrue(d.noStore());
    assertFalse(d.malformed());
  }

  @Test
  public void parseCacheControl_nonNumericMaxAge_isMalformed() {
    // Use case: A cache lifetime that is not a number is malformed.
    JWKS.CacheControlDirectives d = JWKS.parseCacheControl("max-age=abc");
    assertTrue(d.malformed());
  }

  @Test
  public void parseCacheControl_publicAlone_silentNoMaxAge() {
    // Use case: A header with no cache lifetime directive is well-formed and supplies no lifetime.
    JWKS.CacheControlDirectives d = JWKS.parseCacheControl("public");
    assertNull(d.maxAge());
    assertFalse(d.noStore());
    assertFalse(d.malformed());
  }

  @Test
  public void parseRetryAfter_HTTPDateForm_returnsRelativeDuration() {
    // Use case: A retry time given as an HTTP date is returned as the duration from now until that date.
    java.time.Instant now = java.time.Instant.parse("2026-04-25T12:00:00Z");
    Duration d = JWKS.parseRetryAfter("Sat, 25 Apr 2026 12:01:00 GMT", now);
    assertNotNull(d);
    assertEquals(d, Duration.ofSeconds(60));
  }

  @Test
  public void parseRetryAfter_HTTPDate_inPastClampsToZero() {
    // Use case: A retry date in the past yields a zero duration.
    java.time.Instant now = java.time.Instant.parse("2026-04-25T12:00:00Z");
    Duration d = JWKS.parseRetryAfter("Sat, 25 Apr 2026 11:00:00 GMT", now);
    assertEquals(d, Duration.ZERO);
  }

  @Test
  public void parseRetryAfter_unparseable_returnsNull() {
    // Use case: A retry value that is neither a number of seconds nor an HTTP date yields null.
    java.time.Instant now = java.time.Instant.parse("2026-04-25T12:00:00Z");
    assertNull(JWKS.parseRetryAfter("not-a-time", now));
  }

  @Test
  public void refreshTimeout_doesNotCountAsFailure() throws Exception {
    // Use case: A refresh that outlasts the caller's wait is not counted as a failure, and its result is applied when
    // the fetch completes.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.delayMillis = 800)));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .refreshTimeout(Duration.ofMillis(100))
                      .build();
    // The build stopped waiting while the fetch was still running, which is not a failure.
    assertEquals(source.consecutiveFailures(), 0);

    // Once the slow response arrives, its keys are applied.
    Thread.sleep(2_000);
    assertNotNull(source.lastSuccessfulRefresh());
    source.close();
  }

  @Test
  public void refresh_backToBack_eachFetches() throws Exception {
    // Use case: a refresh() that starts as soon as the previous one returns runs its own fetch. The in-flight slot is
    // cleared before the previous refresh completes, so the next caller is never handed that finished refresh. The window
    // is a few instructions wide, so many instances refresh at once to make the scheduler land in it.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    int refreshes = 100;
    int threadCount = Runtime.getRuntime().availableProcessors() * 2;
    AtomicInteger skipped = new AtomicInteger();
    AtomicReference<Throwable> failure = new AtomicReference<>();
    List<Thread> threads = new ArrayList<>();
    for (int i = 0; i < threadCount; i++) {
      Thread thread = new Thread(() -> {
        // Each instance counts its own fetches, the customizer runs once per JWKS request
        AtomicInteger fetches = new AtomicInteger();
        try (JWKS jwks = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                             .httpConnectionCustomizer(connection -> fetches.incrementAndGet())
                             .refreshTimeout(Duration.ofSeconds(30))
                             .scheduledRefresh(false)
                             .build()) {
          for (int r = 0; r < refreshes; r++) {
            jwks.refresh();
          }

          skipped.addAndGet(1 + refreshes - fetches.get());
        } catch (Throwable t) {
          failure.compareAndSet(null, t);
        }
      });
      thread.start();
      threads.add(thread);
    }

    for (Thread thread : threads) {
      thread.join();
    }

    assertNull(failure.get());
    assertEquals(skipped.get(), 0, "refresh() calls that returned without fetching");
  }

  @DataProvider
  public Object[][] rotatedKeyIds() {
    return new Object[][]{
        {"k1", InvalidJWTSignatureException.class},
        {"k2", MissingVerifierException.class}
    };
  }

  @Test(dataProvider = "rotatedKeyIds")
  public void refresh_retiresPreviousKey(String nextKid, Class<? extends JWTException> rejection) throws Exception {
    // Use case: After a successful refresh only the replacement key verifies tokens, even when the key ID is reused.
    var generator = java.security.KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    var original = generator.generateKeyPair();
    var replacement = generator.generateKeyPair();
    var claims = JWT.builder().subject("alice").build();
    var encoder = new JWTEncoder();
    String oldToken = encoder.encode(claims, Signers.forAsymmetric(Algorithm.RS256, original.getPrivate(), "k1"));
    String newToken = encoder.encode(claims, Signers.forAsymmetric(Algorithm.RS256, replacement.getPrivate(), nextKid));

    // Publish the original key and verify the token before retiring it.
    var response = new ExpectedResponse();
    response.response = jwksBody(rsaJWKJSON("k1", (java.security.interfaces.RSAPublicKey) original.getPublic()));
    startHttpServer(server -> server.listenOn(PORT).handleURI("/jwks.json").andReturn(response));
    try (var source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").refreshOnMiss(false).build()) {
      assertEquals(JWT.decode(oldToken, source).subject(), "alice");

      // Replace the entire key set and refresh the same resolver.
      response.response = jwksBody(rsaJWKJSON(nextKid, (java.security.interfaces.RSAPublicKey) replacement.getPublic()));
      source.refresh();

      assertEquals(JWT.decode(newToken, source).subject(), "alice");
      var error = expectThrows(rejection, () -> JWT.decode(oldToken, source));
      if (error instanceof MissingVerifierException) {
        assertEquals(error.getMessage(), "No verifier provided to verify signature signed using [RS256]");
      } else {
        assertNull(error.getMessage());
      }
    }
  }

  @Test
  public void refresh_succeeds_updatesSnapshot() throws Exception {
    // Use case: An explicit refresh fetches the key set from the endpoint again.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build();
    int before = httpHandlers.get(httpHandlers.size() - 1).called;
    source.refresh();
    assertTrue(httpHandlers.get(httpHandlers.size() - 1).called > before);
    source.close();
  }

  @Test
  public void refresh_throwsOnFailure() throws Exception {
    // Use case: An explicit refresh against an unreachable endpoint fails as a network failure and counts as a
    // consecutive failure.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build();

    httpServers.get(httpServers.size() - 1).stop(0);
    JWKSFetchException ex = expectThrows(JWKSFetchException.class, source::refresh);
    assertEquals(ex.reason(), JWKSFetchException.Reason.NETWORK);
    assertEquals(source.consecutiveFailures(), 1);
    source.close();
  }

  @Test(dataProvider = "invalidMaxStaleness")
  public void maxStaleness_invalidBound_rejected(Duration refreshInterval, Duration maxStaleness, String message) {
    // Use case: A staleness bound that is not positive, or is shorter than the refresh interval, is rejected when the
    // key set is built.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class,
        () -> JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                  .refreshInterval(refreshInterval)
                  .maxStaleness(maxStaleness)
                  .build());
    assertEquals(e.getMessage(), message);
  }

  @DataProvider(name = "invalidMaxStaleness")
  public Object[][] invalidMaxStaleness() {
    return new Object[][]{
        // (refreshInterval, maxStaleness, message)
        {Duration.ofMinutes(10), Duration.ZERO, "maxStaleness must be > 0 but found [PT0S]"},
        {Duration.ofMinutes(10), Duration.ofMinutes(-1), "maxStaleness must be > 0 but found [PT-1M]"},
        {Duration.ofMinutes(10), Duration.ofMinutes(5), "maxStaleness [PT5M] must be >= refreshInterval [PT10M]"}
    };
  }

  @DataProvider(name = "nonPositiveDurations")
  public Object[][] nonPositiveDurations() {
    return new Object[][]{
        {Duration.ZERO},
        {Duration.ofSeconds(-1)}
    };
  }

  @Test
  public void maxStaleness_freshSnapshot_resolves() throws Exception {
    // Use case: Keys fetched within the staleness bound resolve from the cache without another fetch.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    SettableClock clock = new SettableClock(Instant.parse("2026-04-25T12:00:00Z"));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(clock)
                      .refreshInterval(Duration.ofMinutes(60))
                      .maxStaleness(Duration.ofHours(24))
                      .build();

    clock.advance(Duration.ofHours(23));
    assertNotNull(source.resolve(Header.builder().alg(Algorithm.RS256).kid("k1").build()));
    source.close();
  }

  @Test
  public void maxStaleness_staleSnapshot_refreshFails_returnsNull() throws Exception {
    // Use case: Past the staleness bound, a cached key is no longer served when the refresh it triggers fails.
    HttpServerBuilder b = new HttpServerBuilder();
    b.listenOn(PORT)
     .handleURI("/jwks.json")
     .andReturn(new ExpectedResponse()
         .with(r -> r.response = RSA_JWKS_BODY)
         .with(r -> r.status = 200)
         .with(r -> r.contentType = "application/json"));
    startHttpServer(b);

    SettableClock clock = new SettableClock(Instant.parse("2026-04-25T12:00:00Z"));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(clock)
                      .refreshInterval(Duration.ofMinutes(60))
                      .maxStaleness(Duration.ofHours(24))
                      .build();
    Header header = Header.builder().alg(Algorithm.RS256).kid("k1").build();
    assertNotNull(source.resolve(header));

    b.responses.get("/jwks.json").status = 500;
    clock.advance(Duration.ofHours(25));
    assertNull(source.resolve(header));
    assertEquals(source.consecutiveFailures(), 1, "the stale resolve must have attempted a refresh");
    source.close();
  }

  @Test
  public void maxStaleness_staleSnapshot_refreshSucceeds_resolves() throws Exception {
    // Use case: Past the staleness bound, a resolve triggers a refresh and returns a verifier backed by the freshly
    // fetched keys.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    SettableClock clock = new SettableClock(Instant.parse("2026-04-25T12:00:00Z"));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(clock)
                      .refreshInterval(Duration.ofMinutes(60))
                      .maxStaleness(Duration.ofHours(24))
                      .build();
    Instant firstFetch = source.lastSuccessfulRefresh();

    clock.advance(Duration.ofHours(25));
    assertNotNull(source.resolve(Header.builder().alg(Algorithm.RS256).kid("k1").build()));
    assertTrue(source.lastSuccessfulRefresh().isAfter(firstFetch), "resolve must have refreshed the snapshot");
    source.close();
  }

  @Test
  public void maxStaleness_unset_staleSnapshotStillResolves() throws Exception {
    // Use case: With no staleness bound, an old snapshot keeps resolving after the endpoint stops answering.
    HttpServerBuilder b = new HttpServerBuilder();
    b.listenOn(PORT)
     .handleURI("/jwks.json")
     .andReturn(new ExpectedResponse()
         .with(r -> r.response = RSA_JWKS_BODY)
         .with(r -> r.status = 200)
         .with(r -> r.contentType = "application/json"));
    startHttpServer(b);

    SettableClock clock = new SettableClock(Instant.parse("2026-04-25T12:00:00Z"));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(clock)
                      .refreshInterval(Duration.ofMinutes(60))
                      .build();

    b.responses.get("/jwks.json").status = 500;
    clock.advance(Duration.ofDays(365));
    assertNotNull(source.resolve(Header.builder().alg(Algorithm.RS256).kid("k1").build()));
    source.close();
  }

  @Test
  public void resolve_cacheHit_returnsVerifier() throws Exception {
    // Use case: A cached key ID resolves to a verifier for the key's algorithm without another fetch.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build();
    int callsAfterBuild = httpHandlers.get(httpHandlers.size() - 1).called;
    org.lattejava.jwt.Header h = org.lattejava.jwt.Header.builder()
                                                         .alg(org.lattejava.jwt.Algorithm.RS256).kid("k1").build();
    org.lattejava.jwt.Verifier v = source.resolve(h);
    assertNotNull(v);
    assertTrue(v.canVerify(org.lattejava.jwt.Algorithm.RS256));
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, callsAfterBuild);
    source.close();
  }

  @Test
  public void resolve_canVerifyMismatch_returnsNull() throws Exception {
    // Use case: A header whose algorithm differs from the cached key's algorithm resolves to no verifier.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json").build();
    org.lattejava.jwt.Header h = org.lattejava.jwt.Header.builder()
                                                         .alg(org.lattejava.jwt.Algorithm.RS512).kid("k1").build();
    assertNull(source.resolve(h));
    source.close();
  }

  @Test
  public void resolve_onMissRefresh_picksUpRotatedKid_insideRefreshIntervalWindow() throws Exception {
    // Use case: An unknown key ID triggers a fetch once the minimum refresh interval has passed, even when the
    // scheduled refresh is still far off.
    String body1 = RSA_JWKS_BODY;
    String body2 = body1.replace("k1", "k2");
    org.lattejava.jwt.HttpServerBuilder b = new org.lattejava.jwt.HttpServerBuilder()
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = body1)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json"));
    startHttpServer(b);

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .minRefreshInterval(Duration.ofMillis(100))
                      .refreshInterval(Duration.ofMinutes(60))
                      .build();
    assertEquals(source.keyIds(), java.util.Set.of("k1"));

    // Rotate the published key and wait out the minimum refresh interval.
    b.responses.get("/jwks.json").response = body2;
    Thread.sleep(150);

    org.lattejava.jwt.Verifier v = source.resolve(org.lattejava.jwt.Header.builder()
                                                                          .alg(org.lattejava.jwt.Algorithm.RS256).kid("k2").build());
    assertNotNull(v, "on-miss refresh must fire after minRefreshInterval, not refreshInterval");
    source.close();
  }

  @Test
  public void resolve_onMissRefresh_findsNewlyAddedKid() throws Exception {
    // Use case: A key ID missing from the cache triggers a fetch and resolves when the endpoint now publishes it.
    String body1 = RSA_JWKS_BODY;
    String body2 = body1.replace("k1", "k2");
    org.lattejava.jwt.HttpServerBuilder b = new org.lattejava.jwt.HttpServerBuilder()
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = body1)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json"));
    startHttpServer(b);

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .minRefreshInterval(Duration.ofMillis(100))
                      .refreshInterval(Duration.ofMillis(100))
                      .build();
    assertEquals(source.keyIds(), java.util.Set.of("k1"));

    // Rotate the published key and wait out the minimum refresh interval.
    b.responses.get("/jwks.json").response = body2;
    Thread.sleep(150);

    org.lattejava.jwt.Verifier v = source.resolve(org.lattejava.jwt.Header.builder()
                                                                          .alg(org.lattejava.jwt.Algorithm.RS256).kid("k2").build());
    assertNotNull(v);
    source.close();
  }

  @Test
  public void resolve_unknownKid_inside_minRefreshInterval_returnsNullWithoutFetch() throws Exception {
    // Use case: Repeated misses within the minimum refresh interval return no verifier and trigger no fetch.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .minRefreshInterval(Duration.ofMinutes(5))
                      .refreshInterval(Duration.ofMinutes(60))
                      .build();
    int callsAfterBuild = httpHandlers.get(httpHandlers.size() - 1).called;
    for (int i = 0; i < 10; i++) {
      assertNull(source.resolve(org.lattejava.jwt.Header.builder()
                                                        .alg(org.lattejava.jwt.Algorithm.RS256).kid("unknown").build()));
    }
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, callsAfterBuild);
    source.close();
  }

  @Test
  public void resolve_unknownKid_refreshOnMissFalse_returnsNullWithoutFetch() throws Exception {
    // Use case: With refresh-on-miss disabled, an unknown key ID returns no verifier and triggers no fetch.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .refreshOnMiss(false)
                      .build();
    int callsBefore = httpHandlers.get(httpHandlers.size() - 1).called;
    org.lattejava.jwt.Header h = org.lattejava.jwt.Header.builder()
                                                         .alg(org.lattejava.jwt.Algorithm.RS256).kid("unknown").build();
    assertNull(source.resolve(h));
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, callsBefore);
    source.close();
  }

  @Test
  public void resolve_unknownKid_refreshOnMissTrue_singleflight_oneFetch_for_concurrent_calls() throws Exception {
    // Use case: Concurrent misses for an unknown key ID share a single fetch and all return no verifier.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .minRefreshInterval(Duration.ofMillis(200))
                      .refreshInterval(Duration.ofMillis(200))
                      .build();
    int callsAfterBuild = httpHandlers.get(httpHandlers.size() - 1).called;

    // Wait out the minimum refresh interval so a miss may fetch.
    Thread.sleep(250);

    // Resolve an unknown key ID from many threads at once.
    java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor();
    java.util.List<java.util.concurrent.Future<org.lattejava.jwt.Verifier>> futures = new java.util.ArrayList<>();
    for (int i = 0; i < 100; i++) {
      futures.add(pool.submit(() -> source.resolve(org.lattejava.jwt.Header.builder()
                                                                           .alg(org.lattejava.jwt.Algorithm.RS256).kid("unknown").build())));
    }
    for (var f : futures) assertNull(f.get());
    pool.shutdown();

    // The endpoint was asked once more, not once per caller.
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, callsAfterBuild + 1);
    source.close();
  }

  @Test
  public void resolve_unknownKid_refreshOnMissTrue_singleflight_refreshFinishedAfterRead_noSecondFetch() throws Exception {
    // Use case: A miss that read the cache just before another miss's refresh finished uses that refresh instead of
    // fetching again.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    SettableClock clock = new SettableClock(Instant.parse("2026-04-25T12:00:00Z"));
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(clock)
                      .build();
    int callsAfterBuild = httpHandlers.get(httpHandlers.size() - 1).called;
    Header unknown = Header.builder().alg(Algorithm.RS256).kid("unknown").build();

    // Move past the minimum refresh interval so a miss may fetch.
    clock.advance(Duration.ofMinutes(1));

    // Start a miss and hold it after it has read the cache.
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch paused = clock.pauseNextRead(release);
    FutureTask<Verifier> held = new FutureTask<>(() -> source.resolve(unknown));
    Thread.ofVirtual().start(held);
    assertTrue(paused.await(5, TimeUnit.SECONDS));

    // A second miss refreshes while the first is held.
    assertNull(source.resolve(unknown));
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, callsAfterBuild + 1);

    // The held miss finds the refreshed cache and does not fetch again.
    release.countDown();
    assertNull(held.get(5, TimeUnit.SECONDS));
    assertEquals(httpHandlers.get(httpHandlers.size() - 1).called, callsAfterBuild + 1);
    source.close();
  }

  @Test
  public void retryAfter_belowBackoff_doesNotShrinkNextDueAt() throws Exception {
    // Use case: A server retry delay shorter than the backoff does not bring the next refresh earlier than the backoff.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = "{}")
            .with(r -> r.status = 429)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Retry-After", "1"))));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .minRefreshInterval(Duration.ofSeconds(30))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plusSeconds(30));
    source.close();
  }

  @Test
  public void retryAfter_extendsNextDueAt_aboveBackoff() throws Exception {
    // Use case: A server retry delay longer than the backoff postpones the next refresh by at least that delay.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = """
                {"error":"throttled"}""")
            .with(r -> r.status = 429)
            .with(r -> r.contentType = "application/json")
            .with(r -> r.headers = java.util.Map.of("Retry-After", "600"))));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .build();
    assertEquals(source.consecutiveFailures(), 1);
    assertFalse(source.nextDueAt().isBefore(fixedNow.plusSeconds(600)));
    source.close();
  }

  @Test
  public void scheduledRefresh_fires_atTickBoundary() throws Exception {
    // Use case: With scheduled refresh on, the key set is fetched again in the background without any caller asking.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .scheduledRefresh(true)
                      .minRefreshInterval(Duration.ofMillis(200))
                      .refreshInterval(Duration.ofMillis(200))
                      .build();
    int callsAfterBuild = httpHandlers.get(httpHandlers.size() - 1).called;
    Thread.sleep(700);
    assertTrue(httpHandlers.get(httpHandlers.size() - 1).called > callsAfterBuild);
    source.close();
  }

  @Test
  public void successfulRefresh_setsNextDueAt_atLeastMinRefreshIntervalFromNow() throws Exception {
    // Use case: After a successful refresh with no cache headers, the next refresh is due one refresh interval later.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = RSA_JWKS_BODY)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));

    java.time.Instant fixedNow = java.time.Instant.parse("2026-04-25T12:00:00Z");
    JWKS source = JWKS.fromJWKS("http://localhost:" + PORT + "/jwks.json")
                      .clock(java.time.Clock.fixed(fixedNow, java.time.ZoneOffset.UTC))
                      .refreshInterval(Duration.ofMinutes(15))
                      .minRefreshInterval(Duration.ofSeconds(30))
                      .build();
    assertEquals(source.nextDueAt(), fixedNow.plus(Duration.ofMinutes(15)));
    source.close();
  }

  /**
   * Starts an HTTP server that serves a minimal JWKS body containing RSA keys with the given kids, and returns the URL
   * to the endpoint.
   */
  private String startJWKSServer(String... kids) throws Exception {
    String body = jwksBody(Arrays.stream(kids).map(kid -> rsaJWKJSON(kid, RSA_MODULUS, RSA_EXPONENT)).toArray(String[]::new));
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = body)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    return "http://localhost:" + PORT + "/jwks.json";
  }

  /**
   * Starts an HTTP server that returns {@code body} from the JWKS endpoint with status 200, and returns the URL to the
   * endpoint.
   */
  private String startJWKSServerReturning(String body) throws Exception {
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.response = body)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    return "http://localhost:" + PORT + "/jwks.json";
  }

  /**
   * Starts an HTTP server that returns a JWKS response body larger than 64 bytes (triggering a maxResponseBytes cap),
   * and returns the URL to the endpoint.
   */
  private String startJWKSServerReturningLargeBody() throws Exception {
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.responseSize = 1024 * 10)
            .with(r -> r.status = 200)
            .with(r -> r.contentType = "application/json")));
    return "http://localhost:" + PORT + "/jwks.json";
  }

  /**
   * Starts an inline OIDC server on {@link #PORT} serving a discovery document at
   * {@code /.well-known/openid-configuration} and a JWKS at {@code /jwks.json}. Hit counts are tracked via the provided
   * {@link AtomicInteger} arguments. When {@code jwksOverride} is set to {@code "FAIL"}, the JWKS endpoint returns
   * 500.
   */
  private HttpServer startOIDCServer(AtomicInteger discoveryHits, AtomicInteger jwksHits,
                                     AtomicReference<String> jwksOverride) throws Exception {
    HttpServer srv = HttpServer.create(new InetSocketAddress(PORT), 0);
    httpServers.add(srv);
    String discoveryDoc = discoveryDocument("http://localhost:" + PORT);
    String jwksBody = RSA_JWKS_BODY;
    srv.createContext("/.well-known/openid-configuration", exchange -> {
      discoveryHits.incrementAndGet();
      byte[] body = discoveryDoc.getBytes();
      exchange.getResponseHeaders().add("Content-Type", "application/json");
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.getResponseBody().close();
    });
    srv.createContext("/jwks.json", exchange -> {
      jwksHits.incrementAndGet();
      if ("FAIL".equals(jwksOverride.get())) {
        exchange.sendResponseHeaders(500, 0);
        exchange.getResponseBody().close();
        return;
      }
      byte[] body = jwksBody.getBytes();
      exchange.getResponseHeaders().add("Content-Type", "application/json");
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.getResponseBody().close();
    });
    srv.start();
    return srv;
  }

  /**
   * Starts an HTTP server that redirects to a different host (cross-origin), and returns the URL to the redirecting
   * endpoint.
   */
  private String startServerThatRedirectsToDifferentHost() throws Exception {
    // Redirect between two loopback hostnames, which are distinct origins.
    startHttpServer(server -> server
        .listenOn(PORT)
        .handleURI("/jwks.json")
        .andReturn(new ExpectedResponse()
            .with(r -> r.status = 302)
            .with(r -> r.redirectLocation = "http://localhost:" + PORT + "/jwks.json")));
    return "http://127.0.0.1:" + PORT + "/jwks.json";
  }

  static final class RecordingLogger implements org.lattejava.jwt.log.Logger {
    final java.util.List<String> events = new java.util.concurrent.CopyOnWriteArrayList<>();

    @Override
    public void debug(String m) {
      record(org.lattejava.jwt.log.Level.Debug, m, null);
    }

    @Override
    public void debug(String m, Object... v) {
      record(org.lattejava.jwt.log.Level.Debug, m, null);
    }

    @Override
    public void debug(String m, Throwable t) {
      record(org.lattejava.jwt.log.Level.Debug, m, t);
    }

    @Override
    public void error(String m) {
      record(org.lattejava.jwt.log.Level.Error, m, null);
    }

    @Override
    public void error(String m, Throwable t) {
      record(org.lattejava.jwt.log.Level.Error, m, t);
    }

    @Override
    public void info(String m) {
      record(org.lattejava.jwt.log.Level.Info, m, null);
    }

    @Override
    public void info(String m, Object... v) {
      record(org.lattejava.jwt.log.Level.Info, m, null);
    }

    @Override
    public boolean isDebugEnabled() {
      return true;
    }

    @Override
    public boolean isErrorEnabled() {
      return true;
    }

    @Override
    public boolean isInfoEnabled() {
      return true;
    }

    @Override
    public boolean isTraceEnabled() {
      return true;
    }

    @Override
    public boolean isWarnEnabled() {
      return true;
    }

    @Override
    public void setLevel(org.lattejava.jwt.log.Level level) {
    }

    @Override
    public void trace(String m) {
      record(org.lattejava.jwt.log.Level.Trace, m, null);
    }

    @Override
    public void trace(String m, Object... v) {
      record(org.lattejava.jwt.log.Level.Trace, m, null);
    }

    @Override
    public void warn(String m) {
      record(org.lattejava.jwt.log.Level.Warn, m, null);
    }

    @Override
    public void warn(String m, Object... v) {
      record(org.lattejava.jwt.log.Level.Warn, m, null);
    }

    @Override
    public void warn(String m, Throwable t) {
      record(org.lattejava.jwt.log.Level.Warn, m, t);
    }

    private void record(org.lattejava.jwt.log.Level level, String message, Throwable t) {
      events.add(level + " " + message + (t == null ? "" : " :: " + t.getClass().getSimpleName()));
    }
  }

  /**
   * A {@link Clock} the test can move forward on demand, to exercise time-dependent cache behavior without sleeping.
   */
  static final class SettableClock extends Clock {
    private volatile Instant instant;
    private final AtomicReference<Runnable> onNextRead = new AtomicReference<>();

    SettableClock(Instant instant) {
      this.instant = instant;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Instant instant() {
      Runnable hook = onNextRead.getAndSet(null);
      if (hook != null) {
        hook.run();
      }
      return instant;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    void advance(Duration amount) {
      this.instant = this.instant.plus(amount);
    }

    /**
     * Holds the next read of this clock, on whichever thread makes it, until {@code release} counts down or five
     * seconds pass.
     *
     * @return A latch that counts down once the held read has started.
     */
    CountDownLatch pauseNextRead(CountDownLatch release) {
      CountDownLatch paused = new CountDownLatch(1);
      onNextRead.set(() -> {
        paused.countDown();
        try {
          release.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      });
      return paused;
    }
  }
}
