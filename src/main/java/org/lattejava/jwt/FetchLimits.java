/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.Objects;

import org.lattejava.jwt.internal.JSONHardening;
import org.lattejava.jwt.json.DuplicateKeyPolicy;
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
  private final DuplicateKeyPolicy duplicateKeyPolicy;
  private final int maxArrayElements;
  private final int maxNestingDepth;
  private final int maxNumberLength;
  private final int maxObjectMembers;
  private final int maxRedirects;
  private final int maxResponseBytes;

  private FetchLimits(Builder b) {
    this.allowCrossOriginRedirects = b.allowCrossOriginRedirects;
    this.duplicateKeyPolicy = b.duplicateKeyPolicy;
    this.maxArrayElements = b.maxArrayElements;
    this.maxNestingDepth = b.maxNestingDepth;
    this.maxNumberLength = b.maxNumberLength;
    this.maxObjectMembers = b.maxObjectMembers;
    this.maxRedirects = b.maxRedirects;
    this.maxResponseBytes = b.maxResponseBytes;
  }

  public static Builder builder() {
    return new Builder();
  }

  public static FetchLimits defaults() {
    return DEFAULTS;
  }

  public boolean allowCrossOriginRedirects() {
    return allowCrossOriginRedirects;
  }

  public DuplicateKeyPolicy duplicateKeyPolicy() {
    return duplicateKeyPolicy;
  }

  public int maxArrayElements() {
    return maxArrayElements;
  }

  public int maxNestingDepth() {
    return maxNestingDepth;
  }

  public int maxNumberLength() {
    return maxNumberLength;
  }

  public int maxObjectMembers() {
    return maxObjectMembers;
  }

  public int maxRedirects() {
    return maxRedirects;
  }

  public int maxResponseBytes() {
    return maxResponseBytes;
  }

  /**
   * The parse-time subset of these limits as a {@link JSONParserConfig}, for the parsing half of a fetch. The
   * transport-level caps ({@link #maxResponseBytes()}, {@link #maxRedirects()},
   * {@link #allowCrossOriginRedirects()}) have no equivalent on the config and are not carried over.
   *
   * @return a new config; {@link JSONParserConfig} is immutable, so the result is safe to retain and share.
   */
  public JSONParserConfig toJSONParserConfig() {
    return JSONParserConfig.builder()
                           .duplicateKeyPolicy(duplicateKeyPolicy)
                           .maxArrayElements(maxArrayElements)
                           .maxNestingDepth(maxNestingDepth)
                           .maxNumberLength(maxNumberLength)
                           .maxObjectMembers(maxObjectMembers)
                           .build();
  }

  /**
   * Reusable, mutable builder. Each {@link #build()} returns a fresh immutable {@link FetchLimits}.
   */
  public static final class Builder {
    private boolean allowCrossOriginRedirects = false;
    // The parse caps start from the library-wide default so a fetch and a token are held to the same posture.
    private DuplicateKeyPolicy duplicateKeyPolicy = JSONHardening.CONFIG.duplicateKeyPolicy();
    private int maxArrayElements = JSONHardening.CONFIG.maxArrayElements();
    private int maxNestingDepth = JSONHardening.CONFIG.maxNestingDepth();
    private int maxNumberLength = JSONHardening.CONFIG.maxNumberLength();
    private int maxObjectMembers = JSONHardening.CONFIG.maxObjectMembers();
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
     * @return a new immutable {@link FetchLimits} from the current builder state.
     */
    public FetchLimits build() {
      return new FetchLimits(this);
    }

    /**
     * How a repeated member name within a parsed JSON object is resolved. Default: {@link DuplicateKeyPolicy#REJECT}.
     *
     * @param policy the policy; must not be {@code null}.
     * @return this builder.
     */
    public Builder duplicateKeyPolicy(DuplicateKeyPolicy policy) {
      this.duplicateKeyPolicy = Objects.requireNonNull(policy, "policy");
      return this;
    }

    /**
     * Sets the maximum number of elements permitted in any JSON array. Must be &gt; 0.
     *
     * @param n the limit.
     * @return this builder.
     * @throws IllegalArgumentException if {@code n} is zero or negative.
     */
    public Builder maxArrayElements(int n) {
      if (n <= 0) throw new IllegalArgumentException("maxArrayElements must be > 0 but found [" + n + "]");
      this.maxArrayElements = n;
      return this;
    }

    /**
     * Sets the maximum JSON nesting depth. Must be &gt; 0.
     *
     * @param n the limit.
     * @return this builder.
     * @throws IllegalArgumentException if {@code n} is zero or negative.
     */
    public Builder maxNestingDepth(int n) {
      if (n <= 0) throw new IllegalArgumentException("maxNestingDepth must be > 0 but found [" + n + "]");
      this.maxNestingDepth = n;
      return this;
    }

    /**
     * Sets the maximum character length of any JSON number. Must be &gt; 0.
     *
     * @param n the limit.
     * @return this builder.
     * @throws IllegalArgumentException if {@code n} is zero or negative.
     */
    public Builder maxNumberLength(int n) {
      if (n <= 0) throw new IllegalArgumentException("maxNumberLength must be > 0 but found [" + n + "]");
      this.maxNumberLength = n;
      return this;
    }

    /**
     * Sets the maximum number of members permitted in any JSON object. Must be &gt; 0.
     *
     * @param n the limit.
     * @return this builder.
     * @throws IllegalArgumentException if {@code n} is zero or negative.
     */
    public Builder maxObjectMembers(int n) {
      if (n <= 0) throw new IllegalArgumentException("maxObjectMembers must be > 0 but found [" + n + "]");
      this.maxObjectMembers = n;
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
