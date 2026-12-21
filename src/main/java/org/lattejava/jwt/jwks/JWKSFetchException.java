/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.jwks;

import org.lattejava.jwt.*;

/**
 * Thrown by JWKS-endpoint fetches: {@link JWKS#refresh()} on a remote-backed JWKS, {@code JWKS.fetch(...)} (one-shot),
 * and the initial fetch performed inside {@code Builder.build()} when {@code failFast == true} and the JWKS hop fails.
 * {@link #reason()} carries the categorical reason so callers can dispatch programmatically without inspecting the
 * cause chain.
 */
public final class JWKSFetchException extends JWTException {
  /**
   * The category of the failure.
   */
  private final Reason reason;

  /**
   * Creates an exception with a reason and a message.
   *
   * @param reason  The category of the failure.
   * @param message The detail message.
   */
  public JWKSFetchException(Reason reason, String message) {
    super(message);
    this.reason = reason;
  }

  /**
   * Creates an exception with a reason, a message and a cause.
   *
   * @param reason  The category of the failure.
   * @param message The detail message.
   * @param cause   The underlying failure.
   */
  public JWKSFetchException(Reason reason, String message, Throwable cause) {
    super(message, cause);
    this.reason = reason;
  }

  /**
   * Returns the category of the failure.
   *
   * @return The reason.
   */
  public Reason reason() {
    return reason;
  }

  /**
   * Categorical reason a refresh failed.
   */
  public enum Reason {
    /**
     * Every JWK in the fetched JWKS was rejected by {@code Verifiers.fromJWK}, or the JWKS contained no keys.
     */
    EMPTY_RESULT,
    /**
     * Network-level failure: connect timeout, read timeout, DNS resolution, etc.
     */
    NETWORK,
    /**
     * HTTP response had a non-2xx status code. The cause is an {@code HTTPResponseException}.
     */
    NON_2XX,
    /**
     * JWKS document failed to parse as JSON, or the JWK structure was invalid.
     */
    PARSE,
    /**
     * The awaiter timed out waiting for a singleflight refresh to complete. The fetch itself may still complete
     * asynchronously.
     */
    TIMEOUT
  }
}
