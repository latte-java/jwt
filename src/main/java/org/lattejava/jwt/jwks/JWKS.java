/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.jwks;

import java.io.*;
import java.net.*;
import java.time.*;
import java.time.format.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;

import org.lattejava.jwt.*;
// Not redundant with the wildcards: org.lattejava.jwt.internal has a generated JSONProcessingException of its own, so
// the unqualified name is ambiguous without this. JSONBridge throws the org.lattejava.jwt one.
import org.lattejava.jwt.JSONProcessingException;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.internal.http.*;
import org.lattejava.jwt.internal.internal.*;
import org.lattejava.jwt.log.*;

/**
 * A self-refreshing {@link VerifierResolver} backed by a remote JWKS endpoint.
 *
 * <p>The URL scheme is not enforced, so that {@code http} remains usable against a local test server. Use
 * {@code https} in production: the fetched keys determine which tokens are trusted, and over {@code http} they can be
 * substituted in transit.</p>
 */
public final class JWKS implements VerifierResolver, AutoCloseable {
  private final CacheControlPolicy cacheControlPolicy;
  private final Clock clock;
  private final boolean failFast;
  private final FetchLimits fetchLimits;
  private final Consumer<HttpURLConnection> httpConnectionCustomizer;
  private final AtomicReference<CompletableFuture<Snapshot>> inflight = new AtomicReference<>();
  private final Logger logger;
  private final Duration maxStaleness;
  private final Duration minRefreshInterval;
  private final AtomicReference<Snapshot> ref = new AtomicReference<>();
  private final Duration refreshInterval;
  private final boolean refreshOnMiss;
  private final Duration refreshTimeout;
  private final boolean scheduledRefresh;
  private final ScheduledExecutorService scheduler;
  private final FetchSource source;
  private final boolean staticMode;
  private final String url;
  volatile String lockedJWKSURI = null;
  private volatile boolean closed;
  private volatile Throwable initialFetchFailure;
  private volatile Thread refreshThread;

  private JWKS(Builder b) {
    this.cacheControlPolicy = b.cacheControlPolicy;
    this.clock = b.clock;
    this.failFast = b.failFast;
    this.fetchLimits = b.fetchLimits;
    this.httpConnectionCustomizer = b.httpConnectionCustomizer;
    this.logger = b.logger;
    this.maxStaleness = b.maxStaleness;
    this.minRefreshInterval = b.minRefreshInterval;
    this.refreshInterval = b.refreshInterval;
    this.refreshOnMiss = b.refreshOnMiss;
    this.refreshTimeout = b.refreshTimeout;
    this.scheduledRefresh = b.scheduledRefresh;
    this.source = b.source;
    this.staticMode = false;
    this.url = b.url();
    this.ref.set(new Snapshot(List.of(), Map.of(), Map.of(), Instant.EPOCH, Instant.EPOCH, 0, null, Instant.EPOCH));
    CompletableFuture<Snapshot> initial = singleflightRefresh(null);
    try {
      initial.get(refreshTimeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (TimeoutException ignored) {
      // empty snapshot stays; the worker continues asynchronously
    } catch (InterruptedException ie) {
      Thread.currentThread().interrupt();
    } catch (ExecutionException ee) {
      // closed is necessarily false during construction, so the worker's
      // !closed guard always passes here and the failure snapshot is in ref
      Throwable c = ee.getCause();
      this.initialFetchFailure = (c != null) ? c : ee;
    }
    if (scheduledRefresh) {
      this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "jwks-scheduler");
        t.setDaemon(true);
        return t;
      });
      long tickMs = minRefreshInterval.toMillis();
      this.scheduler.scheduleAtFixedRate(this::onTick, tickMs, tickMs, TimeUnit.MILLISECONDS);
    } else {
      this.scheduler = null;
    }
  }

  private JWKS(List<JSONWebKey> staticKeys) {
    this.cacheControlPolicy = CacheControlPolicy.IGNORE;
    this.clock = Clock.systemUTC();
    this.failFast = false;
    this.fetchLimits = FetchLimits.defaults();
    this.httpConnectionCustomizer = null;
    this.logger = NoOpLogger.INSTANCE;
    this.maxStaleness = null;
    this.minRefreshInterval = Duration.ofMinutes(60);
    this.refreshInterval = Duration.ofMinutes(60);
    this.refreshOnMiss = false;
    this.refreshTimeout = Duration.ofSeconds(2);
    this.scheduledRefresh = false;
    this.scheduler = null;
    this.source = FetchSource.JWKS;
    this.staticMode = true;
    this.url = null;

    List<JSONWebKey> allKeys = new ArrayList<>();
    Map<String, Verifier> byKid = new LinkedHashMap<>();
    Map<String, JSONWebKey> jwkByKid = new LinkedHashMap<>();
    for (JSONWebKey jwk : staticKeys) {
      Verifier v;
      try {
        v = Verifiers.fromJWK(jwk);
      } catch (InvalidJWKException reject) {
        if (reject.reason() == InvalidJWKException.Reason.MISSING_KID) {
          allKeys.add(jwk);
        }
        continue;
      }
      String kid = jwk.kid();
      if (kid != null && byKid.containsKey(kid)) {
        continue;
      }
      allKeys.add(jwk);
      if (kid != null) {
        byKid.put(kid, v);
        jwkByKid.put(kid, jwk);
      }
    }
    this.ref.set(new Snapshot(Collections.unmodifiableList(new ArrayList<>(allKeys)), Collections.unmodifiableMap(new LinkedHashMap<>(byKid)), Collections.unmodifiableMap(new LinkedHashMap<>(jwkByKid)), Instant.EPOCH, Instant.EPOCH, 0, null, Instant.EPOCH));
  }

  // --- Public static methods ---

  /**
   * Performs a one-shot fetch of the JWKS at {@code jwksURL} and returns the parsed keys. Uses
   * {@link FetchLimits#defaults()} for all hardening limits.
   *
   * @param jwksURL the JWKS endpoint URL
   * @return the list of parsed {@link JSONWebKey} objects
   * @throws JWKSFetchException if the fetch or parse fails
   */
  public static List<JSONWebKey> fetch(String jwksURL) {
    return fetch(jwksURL, FetchLimits.defaults(), null);
  }

  /**
   * Performs a one-shot fetch of the JWKS at {@code jwksURL}, applying {@code customizer} to the connection before the
   * request is sent.
   *
   * @param jwksURL    the JWKS endpoint URL
   * @param customizer an optional consumer to configure the connection (e.g., set request headers)
   * @return the list of parsed {@link JSONWebKey} objects
   * @throws JWKSFetchException if the fetch or parse fails
   */
  public static List<JSONWebKey> fetch(String jwksURL, Consumer<HttpURLConnection> customizer) {
    return fetch(jwksURL, FetchLimits.defaults(), customizer);
  }

  /**
   * Performs a one-shot fetch of the JWKS at {@code jwksURL} with the supplied hardening limits.
   *
   * @param jwksURL the JWKS endpoint URL
   * @param limits  the hardening limits to apply
   * @return the list of parsed {@link JSONWebKey} objects
   * @throws JWKSFetchException if the fetch or parse fails
   */
  public static List<JSONWebKey> fetch(String jwksURL, FetchLimits limits) {
    return fetch(jwksURL, limits, null);
  }

  /**
   * Performs a one-shot fetch of the JWKS at {@code jwksURL} with the supplied hardening limits and connection
   * customizer.
   *
   * @param jwksURL    the JWKS endpoint URL
   * @param limits     the hardening limits to apply
   * @param customizer an optional consumer to configure the connection before sending
   * @return the list of parsed {@link JSONWebKey} objects
   * @throws JWKSFetchException if the fetch or parse fails
   */
  public static List<JSONWebKey> fetch(String jwksURL, FetchLimits limits, Consumer<HttpURLConnection> customizer) {
    Objects.requireNonNull(jwksURL, "jwksURL");
    Objects.requireNonNull(limits, "limits");
    HttpURLConnection connection = AbstractHTTPHelper.buildURLConnection(jwksURL, (msg, cause) -> new JWKSFetchException(JWKSFetchException.Reason.NETWORK, msg, cause));
    if (customizer != null) customizer.accept(connection);
    try {
      return AbstractHTTPHelper.get(connection, limits.maxResponseBytes(), limits.maxRedirects(), !limits.allowCrossOriginRedirects(), (conn, is) -> parseJWKSResponseKeys(conn, is, limits), JWKS::classifyFetchFailure);
    } catch (JWKSFetchException e) {
      throw e;
    } catch (RuntimeException e) {
      throw classifyFetchFailure("JWKS fetch failed", e);
    }
  }

  /**
   * Builds from a discovery document that has already been fetched, using its {@code jwks_uri}.
   *
   * @param cfg the previously fetched provider configuration
   * @return A builder for the JWKS.
   */
  public static Builder fromConfiguration(OpenIDConnectConfiguration cfg) {
    Objects.requireNonNull(cfg, "cfg");
    return new Builder(FetchSource.JWKS, cfg.jwksURI(), cfg);
  }

  /**
   * Builds from an OIDC issuer, discovering the JWKS URL from the issuer's {@code /.well-known/openid-configuration}.
   *
   * @param issuer the OIDC issuer URL
   * @return A builder for the JWKS.
   */
  public static Builder fromIssuer(String issuer) {
    return new Builder(FetchSource.ISSUER, issuer);
  }

  /**
   * Builds from a JWKS endpoint directly, skipping discovery.
   *
   * @param jwksURL the JWKS endpoint URL
   * @return A builder for the JWKS.
   */
  public static Builder fromJWKS(String jwksURL) {
    return new Builder(FetchSource.JWKS, jwksURL);
  }

  /**
   * Builds from a fully-qualified discovery URL, taking the JWKS URL from the document it returns.
   *
   * @param wellKnownURL the discovery document URL
   * @return A builder for the JWKS.
   */
  public static Builder fromWellKnown(String wellKnownURL) {
    return new Builder(FetchSource.WELL_KNOWN, wellKnownURL);
  }

  /**
   * Creates a static JWKS from the given keys. It never fetches or refreshes, and a key that cannot produce a verifier
   * is left out.
   *
   * @param keys The keys, or {@code null} for none.
   * @return The static JWKS.
   */
  public static JWKS of(JSONWebKey... keys) {
    return new JWKS(keys == null ? List.of() : Arrays.asList(keys));
  }

  /**
   * Creates a static JWKS from the given keys. It never fetches or refreshes, and a key that cannot produce a verifier
   * is left out.
   *
   * @param keys The keys.
   * @return The static JWKS.
   */
  public static JWKS of(List<JSONWebKey> keys) {
    Objects.requireNonNull(keys, "keys");
    return new JWKS(keys);
  }

  // --- Package-private static methods (test-visible) ---

  /**
   * Exponential backoff. Returns {@code min(refreshInterval, minRefreshInterval * 2^(consecutiveFailures-1))}, and
   * stays at {@code refreshInterval} for any higher failure count.
   */
  static Duration backoff(int consecutiveFailures, Duration minRefreshInterval, Duration refreshInterval) {
    if (consecutiveFailures <= 0) return Duration.ZERO;
    long minMs = minRefreshInterval.toMillis();
    long capMs = refreshInterval.toMillis();

    // Double one step at a time and stop at the cap, so the product never gets large enough to overflow.
    long ms = minMs;
    for (int i = 1; i < consecutiveFailures && ms < capMs; i++) {
      ms = ms > capMs / 2 ? capMs : ms * 2;
    }

    return Duration.ofMillis(Math.min(ms, capMs));
  }

  /**
   * Parse a {@code Cache-Control} header value into {@link CacheControlDirectives}. Distinguishes "header present but
   * no max-age directive" (e.g. {@code Cache-Control: public}) from "header is malformed" (e.g. {@code max-age=abc},
   * conflicting {@code max-age}).
   */
  static CacheControlDirectives parseCacheControl(String headerValue) {
    if (headerValue == null) return new CacheControlDirectives(null, false, false);
    boolean noStore = false;
    Long firstMaxAge = null;
    boolean malformed = false;
    for (String tok : headerValue.split(",")) {
      String t = tok.trim().toLowerCase(Locale.ROOT);
      if (t.equals("no-store")) {
        noStore = true;
        continue;
      }
      if (t.startsWith("max-age=")) {
        try {
          long v = Long.parseLong(t.substring("max-age=".length()));
          if (firstMaxAge != null && firstMaxAge != v) {
            malformed = true;
          } else if (firstMaxAge == null) {
            firstMaxAge = v;
          }
        } catch (NumberFormatException nfe) {
          malformed = true;
        }
      }
    }
    return new CacheControlDirectives(firstMaxAge, noStore, malformed);
  }

  /**
   * Parse a {@code Retry-After} header value (RFC 9110 §10.2.3). Supports the delta-seconds form and the HTTP-date (RFC
   * 1123) form. Returns {@code null} if neither parse succeeds.
   *
   * @param value the header value
   * @param now   the reference instant for HTTP-date deltas (the source's {@link Clock})
   */
  static Duration parseRetryAfter(String value, Instant now) {
    if (value == null) return null;
    String trimmed = value.trim();
    try {
      long seconds = Long.parseLong(trimmed);
      return seconds < 0 ? Duration.ZERO : Duration.ofSeconds(seconds);
    } catch (NumberFormatException ignored) {
      // fall through to HTTP-date parsing
    }
    try {
      ZonedDateTime when = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME);
      Duration delta = Duration.between(now, when.toInstant());
      return delta.isNegative() ? Duration.ZERO : delta;
    } catch (DateTimeParseException ignored) {
      return null;
    }
  }

  // --- Private static methods ---

  private static JWKSFetchException classifyFetchFailure(String msg, Throwable cause) {
    if (cause instanceof HTTPResponseException) {
      return new JWKSFetchException(JWKSFetchException.Reason.NON_2XX, msg, cause);
    }
    Throwable t = cause;
    while (t != null) {
      if (t instanceof IOException) {
        return new JWKSFetchException(JWKSFetchException.Reason.NETWORK, msg, cause);
      }
      t = t.getCause();
    }
    return new JWKSFetchException(JWKSFetchException.Reason.PARSE, msg, cause);
  }

  private static List<JSONWebKey> parseJWKSResponseKeys(HttpURLConnection conn, InputStream is, FetchLimits limits) {
    // Drained outside the catch below: a read failure is a transport problem, not a malformed document, and
    // classifyFetchFailure reports it from the cause chain.
    byte[] bytes = JSONBridge.drain(is);
    String endpoint = MessageSanitizer.forMessage(conn.getURL().toString());

    JWKSDocument document;
    try {
      document = JSONBridge.parse(bytes, limits.jsonParserConfig(), new JWKSDocumentJSON());
    } catch (JSONProcessingException e) {
      throw new JWKSFetchException(JWKSFetchException.Reason.PARSE, "JWKS endpoint [" + endpoint + "] response is malformed: " + MessageSanitizer.forMessage(e.getMessage()), e);
    }

    List<JSONWebKey> keys = document.keys();
    if (keys == null) {
      throw new JWKSFetchException(JWKSFetchException.Reason.PARSE, "JWKS endpoint [" + endpoint + "] response is missing the [keys] array");
    }

    for (JSONWebKey key : keys) {
      if (key == null) {
        throw new JWKSFetchException(JWKSFetchException.Reason.PARSE, "JWKS endpoint [" + endpoint + "] response contains a null element in [keys]");
      }
    }

    return keys;
  }

  /**
   * Render key IDs for a log message, sanitized because they are supplied by the remote JWKS.
   */
  private static String sanitizedKids(Set<String> kids) {
    StringJoiner joiner = new StringJoiner(", ");
    for (String kid : kids) {
      joiner.add(MessageSanitizer.forMessage(kid));
    }
    return joiner.toString();
  }

  private static HTTPResponseException unwrapHTTP(Throwable t) {
    while (t != null) {
      if (t instanceof HTTPResponseException he) return he;
      t = t.getCause();
    }
    return null;
  }

  // --- Public instance methods ---

  @Override
  public void close() {
    if (staticMode) return;
    if (closed) return;
    closed = true;
    if (scheduler != null) {
      scheduler.shutdownNow();
    }
    CompletableFuture<Snapshot> in = inflight.get();
    if (in != null && !in.isDone()) {
      in.complete(null);
    }
    Thread t = refreshThread;
    if (t != null) {
      t.interrupt();
    }
    if (logger.isDebugEnabled()) logger.debug("JWKS closed");
  }

  /**
   * Returns the number of refreshes that have failed in a row since the last success.
   *
   * @return The failure count, which is always 0 for a static JWKS.
   */
  public int consecutiveFailures() {
    if (staticMode) return 0;
    return ref.get().consecutiveFailures();
  }

  /**
   * Returns the cached key with the given {@code kid}, without fetching.
   *
   * @param kid The key identifier.
   * @return The key, or {@code null} if {@code kid} is {@code null} or no cached key has it.
   */
  public JSONWebKey get(String kid) {
    if (kid == null) return null;
    return ref.get().jwkByKid().get(kid);
  }

  /**
   * Returns the {@code kid} values of the cached keys that can verify a token.
   *
   * @return An unmodifiable copy of the key identifiers.
   */
  public Set<String> keyIds() {
    return Collections.unmodifiableSet(new LinkedHashSet<>(ref.get().jwkByKid().keySet()));
  }

  /**
   * Returns the cached keys, including keys that have no {@code kid}.
   *
   * @return An unmodifiable copy of the keys.
   */
  public Collection<JSONWebKey> keys() {
    return Collections.unmodifiableCollection(new ArrayList<>(ref.get().allKeys()));
  }

  /**
   * Returns when a refresh last failed.
   *
   * @return The time of the last failed refresh, or {@code null} if none is recorded or this is a static JWKS.
   */
  public Instant lastFailedRefresh() {
    if (staticMode) return null;
    return ref.get().lastFailedRefresh();
  }

  /**
   * Returns when a refresh was last attempted, whether it succeeded or failed.
   *
   * @return The time of the last attempt, or {@code null} if there has been none or this is a static JWKS.
   */
  public Instant lastRefreshAttempt() {
    if (staticMode) return null;
    Snapshot s = ref.get();
    return s.lastAttemptAt().equals(Instant.EPOCH) ? null : s.lastAttemptAt();
  }

  /**
   * Returns when the keys were last fetched successfully.
   *
   * @return The time of the last successful refresh, or {@code null} if there has been none or this is a static JWKS.
   */
  public Instant lastSuccessfulRefresh() {
    if (staticMode) return null;
    Snapshot s = ref.get();
    return s.fetchedAt().equals(Instant.EPOCH) ? null : s.fetchedAt();
  }

  /**
   * Returns when the next scheduled refresh is due.
   *
   * @return The time the next refresh is due, or {@code null} for a static JWKS.
   */
  public Instant nextDueAt() {
    if (staticMode) return null;
    return ref.get().nextDueAt();
  }

  /**
   * Synchronous, blocking, singleflight-coalesced refresh. Throws a {@link JWKSFetchException} on failure, with a
   * categorical {@link JWKSFetchException#reason()} so callers can dispatch programmatically without unwrapping the
   * cause chain.
   *
   * <p>While discovery has not yet succeeded, this method re-attempts discovery and may throw
   * {@link OpenIDConnectException}. After the JWKS URL has been locked from the first successful discovery, only
   * {@link JWKSFetchException} is thrown. Both extend {@link RuntimeException}, so callers catching the parent are
   * unaffected.</p>
   *
   * @throws JWKSFetchException     if the JWKS fetch or parse fails, or times out
   * @throws OpenIDConnectException if discovery has not yet succeeded and the discovery attempt fails
   */
  public void refresh() {
    if (staticMode) return;
    if (closed) {
      if (logger.isDebugEnabled()) logger.debug("refresh() called on closed JWKS");
      return;
    }
    CompletableFuture<Snapshot> fut = singleflightRefresh(null);
    try {
      fut.get(refreshTimeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (TimeoutException te) {
      throw new JWKSFetchException(JWKSFetchException.Reason.TIMEOUT, "Timed out after [" + refreshTimeout + "] waiting for JWKS refresh", te);
    } catch (InterruptedException ie) {
      Thread.currentThread().interrupt();
      throw new JWKSFetchException(JWKSFetchException.Reason.TIMEOUT, "Interrupted while waiting for JWKS refresh", ie);
    } catch (ExecutionException ee) {
      Throwable c = ee.getCause();
      if (c instanceof JWKSFetchException re) throw re;
      if (c instanceof OpenIDConnectException oe) throw oe;
      throw new JWKSFetchException(JWKSFetchException.Reason.PARSE, "JWKS refresh failed", c != null ? c : ee);
    }
  }

  /**
   * Resolves the {@link Verifier} for the token's {@code kid}.
   *
   * <p>Past {@code maxStaleness} a {@code kid} hit is not returned directly: a refresh is attempted, and the resolve
   * returns {@code null} unless it succeeds. {@link #keys()} and {@link #get(String)} report cache state as-is and are
   * not subject to the bound.</p>
   */
  @Override
  public Verifier resolve(Header header) {
    Objects.requireNonNull(header, "header");
    if (closed) {
      return null;
    }

    String kid = header.kid();
    if (kid == null) {
      return null;
    }

    // The snapshot is read before the clock so that JWKSTest can pause a resolve between the two.
    Snapshot snapshot = ref.get();
    Instant now = Instant.now(clock);
    boolean stale = isStale(snapshot, now);
    Verifier v = snapshot.byKid().get(kid);
    if (v != null && !stale) {
      return v.canVerify(header.alg()) ? v : null;
    }

    // Stale keys always warrant a refresh attempt, even under refreshOnMiss(false): that setting exists to keep a
    // plain kid miss off the network, whereas a stale snapshot means the alternative to fetching is serving keys the
    // caller has declared too old to trust. See the maxStaleness javadoc, which documents the override.
    if (!stale && !refreshOnMiss) {
      return null;
    }

    if (now.isBefore(snapshot.lastAttemptAt().plus(minRefreshInterval))) {
      return null;
    }

    CompletableFuture<Snapshot> fut = singleflightRefresh(snapshot);
    try {
      // The returned snapshot is intentionally discarded in favor of ref.get() below, which reads the latest
      // regardless of whether this inline refresh is the one that succeeded or another completed after it.
      fut.get(refreshTimeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (TimeoutException | ExecutionException e) {
      return null;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return null;
    }

    Snapshot fresh = ref.get();
    if (isStale(fresh, Instant.now(clock))) {
      return null;
    }

    Verifier v2 = fresh.byKid().get(kid);
    if (v2 == null) {
      return null;
    }

    return v2.canVerify(header.alg()) ? v2 : null;
  }

  // --- Private instance methods ---

  /**
   * Returns the {@link Duration} to use for {@code nextDueAt}. Honors the server's {@code Cache-Control: max-age} when
   * {@link CacheControlPolicy#CLAMP} is configured, clamped into {@code [minRefreshInterval, refreshInterval]}.
   */
  private Duration chosenInterval(JWKSResponse resp) {
    if (cacheControlPolicy == CacheControlPolicy.IGNORE) return refreshInterval;
    String cc = resp.selectedHeaders().get("Cache-Control");
    if (cc == null) return refreshInterval;

    CacheControlDirectives d = parseCacheControl(cc);
    if (d.malformed()) {
      if (logger.isWarnEnabled()) {
        logger.warn("Malformed Cache-Control header [" + MessageSanitizer.forMessage(cc) + "]; treating as absent");
      }
      return refreshInterval;
    }

    if (d.noStore()) {
      // no-store is clamped to the minRefreshInterval floor (same treatment as max-age=0 below).
      return minRefreshInterval;
    }

    if (d.maxAge() == null) {
      // header present but had no max-age directive (e.g. "Cache-Control: public")
      return refreshInterval;
    }

    long secs = Math.max(0, d.maxAge());
    long ms = (secs > Long.MAX_VALUE / 1000L) ? Long.MAX_VALUE : secs * 1000L;
    Duration desired = Duration.ofMillis(ms);
    if (desired.compareTo(minRefreshInterval) < 0) return minRefreshInterval;
    if (desired.compareTo(refreshInterval) > 0) return refreshInterval;
    return desired;
  }

  /**
   * Classify a non-{@link JWKSFetchException} failure into a refresh reason. HTTP-status failures land as
   * {@code NON_2XX}; IOExceptions land as {@code NETWORK}; everything else lands as {@code PARSE}.
   */
  private JWKSFetchException classifyFailure(Exception e) {
    if (unwrapHTTP(e) != null) {
      return new JWKSFetchException(JWKSFetchException.Reason.NON_2XX, "JWKS refresh failed: non-2xx HTTP response", e);
    }
    Throwable t = e;
    while (t != null) {
      if (t instanceof IOException) {
        return new JWKSFetchException(JWKSFetchException.Reason.NETWORK, "JWKS refresh failed: network error", e);
      }
      t = t.getCause();
    }
    return new JWKSFetchException(JWKSFetchException.Reason.PARSE, "JWKS refresh failed: parse error", e);
  }

  /**
   * Performs the refresh: fetch JWKS, build verifiers, install a Snapshot. Throws {@link JWKSFetchException} for the
   * empty-result case so the worker can complete the future exceptionally; other failures from {@code fetch()}
   * propagate directly and are classified by the worker.
   */
  private Snapshot doRefreshOrThrow(Snapshot prev) {
    Instant now = Instant.now(clock);
    JWKSResponse resp = fetchFromSource();
    List<JSONWebKey> allKeys = new ArrayList<>();
    Map<String, Verifier> byKid = new LinkedHashMap<>();
    Map<String, JSONWebKey> jwkByKid = new LinkedHashMap<>();
    for (JSONWebKey jwk : resp.keys()) {
      Verifier v;
      try {
        v = Verifiers.fromJWK(jwk);
      } catch (InvalidJWKException reject) {
        if (reject.reason() == InvalidJWKException.Reason.MISSING_KID) {
          // Kidless JWKs land in allKeys (visible via keys()) but cannot be resolved by kid.
          allKeys.add(jwk);
        } else {
          if (reject.reason() == InvalidJWKException.Reason.ALG_CRV_MISMATCH) {
            if (logger.isWarnEnabled()) {
              logger.warn("JWK rejected [" + reject.reason() + "]: " + reject.getMessage());
            }
          } else if (logger.isDebugEnabled()) {
            logger.debug("JWK rejected [" + reject.reason() + "]: " + reject.getMessage());
          }
        }
        continue;
      }
      String kid = jwk.kid();
      if (kid != null && byKid.containsKey(kid)) {
        if (logger.isWarnEnabled()) {
          logger.warn("JWKS contains duplicate kid [" + MessageSanitizer.forMessage(kid) + "]; first-write-wins");
        }
        continue;
      }
      allKeys.add(jwk);
      if (kid != null) {
        byKid.put(kid, v);
        jwkByKid.put(kid, jwk);
      }
    }
    if (allKeys.isEmpty()) {
      throw new JWKSFetchException(JWKSFetchException.Reason.EMPTY_RESULT, "JWKS refresh produced no usable keys after JWK conversion");
    }
    Instant nextDue = now.plus(chosenInterval(resp));
    if (logger.isInfoEnabled()) {
      logger.info("JWKS refresh succeeded; kids=[" + sanitizedKids(byKid.keySet()) + "]");
    }
    List<JSONWebKey> allKeysSnapshot = Collections.unmodifiableList(new ArrayList<>(allKeys));
    Map<String, Verifier> byKidSnapshot = Collections.unmodifiableMap(new LinkedHashMap<>(byKid));
    Map<String, JSONWebKey> jwkByKidSnapshot = Collections.unmodifiableMap(new LinkedHashMap<>(jwkByKid));
    return new Snapshot(allKeysSnapshot, byKidSnapshot, jwkByKidSnapshot, now, nextDue, 0, null, now);
  }

  /**
   * Build a failure-path {@link Snapshot}: carry forward the prior verifier map, increment {@code consecutiveFailures},
   * and compute {@code nextDueAt} as {@code now + backoff(...)}, extended to honor a {@code Retry-After} header when
   * present and stricter than the backoff.
   */
  private Snapshot failureSnapshot(Snapshot prev, Instant now, Throwable cause) {
    int prior = (prev == null) ? 0 : prev.consecutiveFailures();
    int next = prior + 1;
    List<JSONWebKey> allKeys = (prev == null) ? List.of() : prev.allKeys();
    Map<String, Verifier> byKid = (prev == null) ? Map.of() : prev.byKid();
    Map<String, JSONWebKey> jwkByKid = (prev == null) ? Map.of() : prev.jwkByKid();
    Instant fetchedAt = (prev == null) ? Instant.EPOCH : prev.fetchedAt();
    Duration off = backoff(next, minRefreshInterval, refreshInterval);
    Instant nextDue = now.plus(off);

    HTTPResponseException httpEx = unwrapHTTP(cause);
    if (httpEx != null) {
      String ra = httpEx.headerValue("Retry-After");
      if (ra != null) {
        Duration raDur = parseRetryAfter(ra, now);
        if (raDur != null) {
          Instant raNext = now.plus(raDur);
          if (raNext.isAfter(nextDue)) {
            nextDue = raNext;
            if (logger.isInfoEnabled()) {
              logger.info("Retry-After honored; nextDueAt extended by [" + raDur + "]");
            }
          }
        } else if (logger.isDebugEnabled()) {
          logger.debug("Retry-After header [" + MessageSanitizer.forMessage(ra) + "] could not be parsed; falling back to backoff");
        }
      }
    }
    return new Snapshot(allKeys, byKid, jwkByKid, fetchedAt, nextDue, next, now, now);
  }

  private JWKSResponse fetchFromSource() {
    String effectiveURL;
    if (lockedJWKSURI != null) {
      effectiveURL = lockedJWKSURI;
    } else {
      effectiveURL = switch (source) {
        case ISSUER -> resolveJWKSURIFromIssuer(url);
        case WELL_KNOWN -> resolveJWKSURIFromWellKnown(url);
        case JWKS -> url;
      };
    }
    JWKSResponse response = fetchJWKSDirect(effectiveURL);
    // First successful JWKS fetch on a discovery-derived path -> lock the URL.
    if (lockedJWKSURI == null && source != FetchSource.JWKS) {
      lockedJWKSURI = effectiveURL;
    }
    return response;
  }

  private JWKSResponse fetchJWKSDirect(String jwksURL) {
    HttpURLConnection connection = AbstractHTTPHelper.buildURLConnection(jwksURL, (msg, cause) -> new JWKSFetchException(JWKSFetchException.Reason.NETWORK, msg, cause));
    if (httpConnectionCustomizer != null) httpConnectionCustomizer.accept(connection);
    return AbstractHTTPHelper.get(connection, fetchLimits.maxResponseBytes(), fetchLimits.maxRedirects(), !fetchLimits.allowCrossOriginRedirects(), (conn, is) -> {
      List<JSONWebKey> keys = parseJWKSResponseKeys(conn, is, fetchLimits);
      int status = -1;
      try {
        status = conn.getResponseCode();
      } catch (IOException ignored) {
      }
      Map<String, String> sel = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
      for (String name : new String[]{"Cache-Control", "Retry-After"}) {
        String v = conn.getHeaderField(name);
        if (v != null) sel.put(name, v);
      }
      return new JWKSResponse(keys, status, sel);
    }, JWKS::classifyFetchFailure);
  }

  /**
   * Whether {@code snapshot}'s keys are older than {@code maxStaleness}. False when no bound is configured, and when
   * {@code fetchedAt} is the epoch.
   *
   * <p>The epoch marks a snapshot that no fetch produced, which is two different things. Before the first successful
   * refresh it is the empty placeholder, and exempting it is moot -- it holds no keys, so every lookup misses
   * anyway. It is also what the static-key constructor writes, and there the exemption is doing real work: those
   * keys came from the caller rather than a URL, there is nothing to refresh them from, and ageing them out would
   * strand the instance permanently. Measuring staleness from the epoch would mark both stale immediately.
   */
  private boolean isStale(Snapshot snapshot, Instant now) {
    Instant fetchedAt = snapshot.fetchedAt();
    if (maxStaleness == null || fetchedAt.equals(Instant.EPOCH)) {
      return false;
    }

    return now.isAfter(fetchedAt.plus(maxStaleness));
  }

  private void onTick() {
    if (closed) return;
    Snapshot s = ref.get();
    Instant now = Instant.now(clock);
    if (now.isBefore(s.nextDueAt())) return;
    // Fire-and-forget: singleflightRefresh dispatches on a virtual thread; we do not await.
    singleflightRefresh(null);
  }

  private String resolveJWKSURIFromIssuer(String issuer) {
    OpenIDConnectConfiguration cfg = OpenIDConnect.discover(issuer, fetchLimits, httpConnectionCustomizer);
    return cfg.jwksURI();
  }

  private String resolveJWKSURIFromWellKnown(String wellKnownURL) {
    OpenIDConnectConfiguration cfg = OpenIDConnect.discoverFromWellKnown(wellKnownURL, fetchLimits, httpConnectionCustomizer);
    return cfg.jwksURI();
  }

  /**
   * Returns the in-flight refresh future, dispatching a new one on a virtual thread if no refresh is currently active.
   * Order on completion: snapshot updated first, then slot cleared, then awaiters notified.
   *
   * <p>If the refresh fails, the future completes exceptionally with a
   * {@link JWKSFetchException} carrying the categorical reason. The operator-driven {@link #refresh()} surfaces it; the
   * on-miss path swallows the exception.</p>
   *
   * @param seen The snapshot the caller decided to refresh from, or {@code null} to fetch regardless. When a refresh has
   *             replaced it by the time this caller wins the slot, no fetch is made and the future completes with the
   *             current snapshot.
   */
  private CompletableFuture<Snapshot> singleflightRefresh(Snapshot seen) {
    CompletableFuture<Snapshot> existing = inflight.get();
    if (existing != null) return existing;

    CompletableFuture<Snapshot> mine = new CompletableFuture<>();
    if (!inflight.compareAndSet(null, mine)) {
      CompletableFuture<Snapshot> winner = inflight.get();
      // The winner can complete and clear the slot between the failed CAS and
      // this read; in that case the snapshot has already been installed, so
      // hand the loser a completed future over the latest snapshot.
      return winner != null ? winner : CompletableFuture.completedFuture(ref.get());
    }

    // A refresh that finished after the caller read seen installed its snapshot before it released the slot, so it is
    // visible here. Had the caller read that snapshot, the minRefreshInterval check would have stopped it, so it gets
    // that snapshot instead of a second fetch.
    Snapshot current = ref.get();
    if (seen != null && current != seen) {
      inflight.compareAndSet(mine, null);
      mine.complete(current);
      return mine;
    }

    if (logger.isDebugEnabled()) {
      logger.debug("JWKS refresh dispatched");
    }
    Thread.ofVirtual().start(() -> {
      refreshThread = Thread.currentThread();
      try {
        Snapshot prev = ref.get();
        Snapshot fresh;
        Throwable failureCause = null;
        try {
          fresh = doRefreshOrThrow(prev);
        } catch (JWKSFetchException re) {
          failureCause = re;
          if (logger.isErrorEnabled()) {
            logger.error("JWKS refresh failed [" + re.reason() + "]", re);
          }
          fresh = failureSnapshot(prev, Instant.now(clock), re);
        } catch (OpenIDConnectException oe) {
          failureCause = oe;
          if (logger.isErrorEnabled()) {
            logger.error("Discovery failed: " + oe.getMessage(), oe);
          }
          fresh = failureSnapshot(prev, Instant.now(clock), oe);
        } catch (Exception e) {
          JWKSFetchException wrapped = classifyFailure(e);
          failureCause = wrapped;
          if (logger.isErrorEnabled()) {
            logger.error("JWKS refresh failed [" + wrapped.reason() + "]", e);
          }
          fresh = failureSnapshot(prev, Instant.now(clock), wrapped);
        }
        if (!closed) {
          ref.set(fresh);
        }

        // Clear the slot before notifying awaiters. Otherwise a caller that runs after this future completes can still
        // find it in the slot and get this finished refresh back instead of starting a new one. The thread is released
        // first, so that this worker can't clear the thread of a refresh that starts once the slot is free.
        refreshThread = null;
        inflight.compareAndSet(mine, null);
        if (failureCause != null) {
          mine.completeExceptionally(failureCause);
        } else {
          initialFetchFailure = null;
          mine.complete(fresh);
        }
      } finally {
        // Reached with the thread still set only when the refresh failed before it released the slot.
        if (refreshThread == Thread.currentThread()) {
          refreshThread = null;
        }
        inflight.compareAndSet(mine, null);
      }
    });

    return mine;
  }

  // --- Inner types ---

  enum FetchSource {ISSUER, JWKS, WELL_KNOWN}

  /**
   * Configures and builds a {@link JWKS} that fetches its keys from a remote endpoint. Not thread-safe.
   */
  public static final class Builder {
    private final OpenIDConnectConfiguration cfg;
    private final FetchSource source;
    private final String url;
    private CacheControlPolicy cacheControlPolicy = CacheControlPolicy.CLAMP;
    private Clock clock = Clock.systemUTC();
    private boolean failFast = false;
    private FetchLimits fetchLimits = FetchLimits.defaults();
    private Consumer<HttpURLConnection> httpConnectionCustomizer;
    private Logger logger = NoOpLogger.INSTANCE;
    private Duration maxStaleness;
    private Duration minRefreshInterval = Duration.ofSeconds(30);
    private Duration refreshInterval = Duration.ofMinutes(60);
    private boolean refreshOnMiss = true;
    private Duration refreshTimeout = Duration.ofSeconds(2);
    private boolean scheduledRefresh = false;

    Builder(FetchSource source, String url) {
      this(source, url, null);
    }

    Builder(FetchSource source, String url, OpenIDConnectConfiguration cfg) {
      this.source = source;
      this.url = url;
      this.cfg = cfg;
    }

    /**
     * Validates the settings, performs the initial fetch and returns the JWKS. Unless {@link #failFast(boolean)} is
     * set, a failed initial fetch returns a JWKS with no keys that fetches again later.
     *
     * @return The JWKS.
     * @throws IllegalArgumentException If the URL is empty or a duration setting is out of range.
     * @throws JWKSFetchException       If {@code failFast} is set and the initial JWKS fetch fails.
     * @throws OpenIDConnectException   If {@code failFast} is set and the initial discovery fails.
     */
    public JWKS build() {
      if (cfg != null) {
        if (cfg.jwksURI() == null || cfg.jwksURI().isEmpty()) {
          throw new IllegalArgumentException("Cannot build a JWKS from a configuration with a null or empty jwksURI");
        }
      }
      Objects.requireNonNull(url, "url");
      if (url.isEmpty()) {
        throw new IllegalArgumentException("url must be non-empty");
      }
      if (refreshInterval.isZero() || refreshInterval.isNegative()) {
        throw new IllegalArgumentException("refreshInterval must be > 0 but found [" + refreshInterval + "]");
      }
      if (minRefreshInterval.isZero() || minRefreshInterval.isNegative()) {
        throw new IllegalArgumentException("minRefreshInterval must be > 0 but found [" + minRefreshInterval + "]");
      }
      if (refreshInterval.compareTo(minRefreshInterval) < 0) {
        throw new IllegalArgumentException("refreshInterval [" + refreshInterval + "] must be >= minRefreshInterval [" + minRefreshInterval + "]");
      }
      if (refreshTimeout.isZero() || refreshTimeout.isNegative()) {
        throw new IllegalArgumentException("refreshTimeout must be > 0 but found [" + refreshTimeout + "]");
      }
      if (maxStaleness != null) {
        if (maxStaleness.isZero() || maxStaleness.isNegative()) {
          throw new IllegalArgumentException("maxStaleness must be > 0 but found [" + maxStaleness + "]");
        }
        // A bound tighter than the refresh cadence would mark keys stale before the scheduled refresh could renew
        // them, turning every resolve into a blocking fetch.
        if (maxStaleness.compareTo(refreshInterval) < 0) {
          throw new IllegalArgumentException("maxStaleness [" + maxStaleness + "] must be >= refreshInterval [" + refreshInterval + "]");
        }
      }
      JWKS jwks = new JWKS(this);
      if (failFast && jwks.initialFetchFailure != null) {
        Throwable f = jwks.initialFetchFailure;
        jwks.close();
        if (f instanceof JWKSFetchException jfe) throw jfe;
        if (f instanceof OpenIDConnectException oce) throw oce;
        throw new JWKSFetchException(JWKSFetchException.Reason.PARSE, "Initial JWKS fetch failed", f);
      }
      return jwks;
    }

    /**
     * Sets how the endpoint's {@code Cache-Control} header affects the refresh schedule. The default is
     * {@link CacheControlPolicy#CLAMP}.
     *
     * @param p The policy.
     * @return This builder.
     */
    public Builder cacheControlPolicy(CacheControlPolicy p) {
      this.cacheControlPolicy = Objects.requireNonNull(p, "cacheControlPolicy");
      return this;
    }

    /**
     * Sets the clock used for refresh timing and staleness checks. The default is the system UTC clock.
     *
     * @param c The clock.
     * @return This builder.
     */
    public Builder clock(Clock c) {
      this.clock = Objects.requireNonNull(c, "clock");
      return this;
    }

    /**
     * Sets whether {@link #build()} throws when the initial fetch fails. The default is {@code false}.
     *
     * @param failFast {@code true} to throw from {@code build()} on a failed initial fetch.
     * @return This builder.
     */
    public Builder failFast(boolean failFast) {
      this.failFast = failFast;
      return this;
    }

    /**
     * Sets the limits applied to each fetch. The default is {@link FetchLimits#defaults()}.
     *
     * @param limits The fetch limits.
     * @return This builder.
     */
    public Builder fetchLimits(FetchLimits limits) {
      this.fetchLimits = Objects.requireNonNull(limits, "fetchLimits");
      return this;
    }

    /**
     * Sets a callback that can change each {@link HttpURLConnection} before the request is sent, for example to add a
     * header.
     *
     * @param c The callback, or {@code null} for none.
     * @return This builder.
     */
    public Builder httpConnectionCustomizer(Consumer<HttpURLConnection> c) {
      this.httpConnectionCustomizer = c;
      return this;
    }

    /**
     * Sets the logger. The default logs nothing.
     *
     * @param l The logger, or {@code null} to log nothing.
     * @return This builder.
     */
    public Builder logger(Logger l) {
      this.logger = (l == null) ? NoOpLogger.INSTANCE : l;
      return this;
    }

    /**
     * The longest a cached key set may be served after the last successful fetch. Past that bound
     * {@link JWKS#resolve(Header)} stops returning verifiers until a refresh succeeds, bounding how long a key
     * revoked at the provider stays trusted while the endpoint is unreachable.
     *
     * <p>Default: {@code null}, meaning unlimited — keys are retained across an outage of any length. A bound below
     * {@code refreshInterval} is rejected, since keys would go stale before the scheduled refresh could renew them.</p>
     *
     * <p><strong>This overrides {@link #refreshOnMiss(boolean)}.</strong> Once the snapshot is past the bound,
     * {@code resolve} attempts an inline refresh and blocks up to {@link #refreshTimeout(Duration)} even when
     * {@code refreshOnMiss} is {@code false} — the alternative would be to serve keys the caller has just declared
     * too old to trust. Callers who set {@code refreshOnMiss(false)} to keep the network off the request path should
     * size {@code refreshTimeout} accordingly, since enabling this puts it back on for the stale case. The
     * {@code minRefreshInterval} floor still applies, so a persistently unreachable endpoint is retried at most once
     * per interval and every resolve in between returns {@code null} rather than blocking again.</p>
     *
     * @param d the maximum staleness, or {@code null} for unlimited
     * @return this builder
     */
    public Builder maxStaleness(Duration d) {
      this.maxStaleness = d;
      return this;
    }

    /**
     * Sets the shortest time between refresh attempts, which is also the first backoff delay after a failed refresh.
     * The default is 30 seconds.
     *
     * @param d The minimum interval. It must be positive and no longer than {@code refreshInterval}.
     * @return This builder.
     */
    public Builder minRefreshInterval(Duration d) {
      this.minRefreshInterval = Objects.requireNonNull(d, "minRefreshInterval");
      return this;
    }

    /**
     * Sets the longest time between refreshes, which is also the cap on the backoff delay after failed refreshes. The
     * default is 60 minutes.
     *
     * @param d The refresh interval. It must be positive and no shorter than {@code minRefreshInterval}.
     * @return This builder.
     */
    public Builder refreshInterval(Duration d) {
      this.refreshInterval = Objects.requireNonNull(d, "refreshInterval");
      return this;
    }

    /**
     * Sets whether {@link JWKS#resolve(Header)} refreshes the keys when a token's {@code kid} is not cached. The
     * default is {@code true}.
     *
     * @param enabled {@code true} to refresh on an unknown {@code kid}.
     * @return This builder.
     */
    public Builder refreshOnMiss(boolean enabled) {
      this.refreshOnMiss = enabled;
      return this;
    }

    /**
     * Sets how long {@link #build()}, {@link JWKS#refresh()} and {@link JWKS#resolve(Header)} wait for a refresh to
     * finish. The default is 2 seconds.
     *
     * @param d The timeout. It must be positive.
     * @return This builder.
     */
    public Builder refreshTimeout(Duration d) {
      this.refreshTimeout = Objects.requireNonNull(d, "refreshTimeout");
      return this;
    }

    /**
     * Sets whether a background thread refreshes the keys when they come due. The default is {@code false}.
     *
     * @param enabled {@code true} to refresh in the background.
     * @return This builder.
     */
    public Builder scheduledRefresh(boolean enabled) {
      this.scheduledRefresh = enabled;
      return this;
    }

    String url() {
      return url;
    }
  }

  /**
   * Result of parsing a {@code Cache-Control} header. Distinguishes "no max-age directive of interest"
   * ({@code maxAge==null && !noStore && !malformed}) from "directive(s) present" and "header was malformed".
   */
  record CacheControlDirectives(Long maxAge, boolean noStore, boolean malformed) {
  }

  /**
   * Immutable cache snapshot.
   */
  record Snapshot(List<JSONWebKey> allKeys, Map<String, Verifier> byKid, Map<String, JSONWebKey> jwkByKid,
                  Instant fetchedAt, Instant nextDueAt, int consecutiveFailures, Instant lastFailedRefresh,
                  Instant lastAttemptAt) {
  }
}
