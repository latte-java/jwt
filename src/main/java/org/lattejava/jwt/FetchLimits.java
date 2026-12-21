/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.function.Consumer;

import org.lattejava.jwt.internal.JSONHardening;
import org.lattejava.jwt.json.JSONParserConfig;

/**
 * Per-instance hardening limits for HTTP fetches and JSON parsing performed by {@link org.lattejava.jwt.jwks.JWKS} and
 * discovery operations.
 *
 * <p>Instances are immutable. {@link #defaults()} returns a shared singleton.
 * Defaults match historical behavior exactly for the carried-forward fields; {@link #allowCrossOriginRedirects()} is
 * new in 7.0 and defaults to {@code false} (stricter than 6.x, which had no origin check).</p>
 *
 * <p>The response cap and JSON parser caps cannot be disabled — the
 * corresponding setters reject zero or negative values. {@link #maxRedirects()} is the exception: zero is permitted and
 * disables redirect following.</p>
 */
public final class FetchLimits {
  private static final FetchLimits DEFAULTS = new FetchLimits(new Builder());
  private final boolean allowCrossOriginRedirects;
  private final JSONParserConfig jsonParserConfig;
  private final int maxRedirects;
  private final int maxResponseBytes;

  private FetchLimits(Builder b) {
    this.allowCrossOriginRedirects = b.allowCrossOriginRedirects;
    this.jsonParserConfig = b.jsonParserConfig;
    this.maxRedirects = b.maxRedirects;
    this.maxResponseBytes = b.maxResponseBytes;
  }

  /**
   * Returns a new {@link Builder} set to the default limits.
   *
   * @return a new builder.
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Returns the shared instance that holds the default limits: no cross-origin redirects, at most 3 redirects, a 1 MiB
   * response cap and this library's default JSON parse caps.
   *
   * @return the shared default instance.
   */
  public static FetchLimits defaults() {
    return DEFAULTS;
  }

  /**
   * Whether a redirect whose (scheme, host, port) differs from the original request is followed.
   *
   * @return {@code true} if cross-origin redirects are permitted.
   */
  public boolean allowCrossOriginRedirects() {
    return allowCrossOriginRedirects;
  }

  /**
   * The parse-time caps applied to a fetched document: nesting depth, number length, and object and array size.
   * Duplicate keys are always rejected.
   *
   * @return the JSON parser configuration.
   */
  public JSONParserConfig jsonParserConfig() {
    return jsonParserConfig;
  }

  /**
   * The maximum number of HTTP redirects followed during a fetch. Zero means redirects are not followed.
   *
   * @return the redirect limit.
   */
  public int maxRedirects() {
    return maxRedirects;
  }

  /**
   * The maximum number of bytes read from an HTTP response body.
   *
   * @return the response size limit in bytes.
   */
  public int maxResponseBytes() {
    return maxResponseBytes;
  }

  /**
   * Reusable, mutable builder. Each {@link #build()} returns a fresh immutable {@link FetchLimits}.
   */
  public static final class Builder {
    private boolean allowCrossOriginRedirects = false;
    private JSONParserConfig jsonParserConfig = JSONHardening.CONFIG;
    private int maxRedirects = 3;
    private int maxResponseBytes = 1024 * 1024;

    private Builder() {
    }

    /**
     * Permits redirects whose (scheme, host, port) differ from the original request. Default: {@code false}. Setting
     * this to {@code true} is a deliberate security trade-off — a DNS hijack or CDN takeover targeting the original
     * host can silently swap the verifier's keys via a 302 to attacker-controlled infrastructure. Real OIDC providers
     * rarely require cross-origin redirects mid-fetch.
     *
     * @param allow {@code true} to permit cross-origin redirects.
     * @return this builder.
     */
    public Builder allowCrossOriginRedirects(boolean allow) {
      this.allowCrossOriginRedirects = allow;
      return this;
    }

    /**
     * Builds the limits from the current builder state.
     *
     * @return a new immutable {@link FetchLimits} from the current builder state.
     */
    public FetchLimits build() {
      return new FetchLimits(this);
    }

    /**
     * Changes the parse-time caps applied to a fetched document. The customizer receives a builder already set to
     * this library's defaults (nesting depth 16, duplicate keys rejected), so a cap it does not touch keeps its
     * hardened value.
     *
     * @param customizer adjusts the caps; must not be {@code null}.
     * @return this builder.
     * @throws IllegalArgumentException if a cap is set to zero or a negative value, or the duplicate-key policy is
     *                                  changed; duplicate keys are always rejected.
     */
    public Builder jsonParserConfig(Consumer<JSONParserConfig.Builder> customizer) {
      this.jsonParserConfig = JSONHardening.customize(customizer);
      return this;
    }

    /**
     * Sets the maximum number of HTTP redirects to follow. Zero disables redirect following. Must be &gt;= 0.
     *
     * @param n the limit.
     * @return this builder.
     * @throws IllegalArgumentException if {@code n} is negative.
     */
    public Builder maxRedirects(int n) {
      if (n < 0) throw new IllegalArgumentException("maxRedirects must be >= 0 but found [" + n + "]");
      this.maxRedirects = n;
      return this;
    }

    /**
     * Sets the maximum number of bytes read from an HTTP response body. Must be &gt; 0; the response cap cannot be
     * disabled.
     *
     * @param n the limit.
     * @return this builder.
     * @throws IllegalArgumentException if {@code n} is zero or negative.
     */
    public Builder maxResponseBytes(int n) {
      if (n <= 0)
        throw new IllegalArgumentException("maxResponseBytes must be > 0 but found [" + n + "] (the response cap cannot be disabled)");
      this.maxResponseBytes = n;
      return this;
    }
  }
}
