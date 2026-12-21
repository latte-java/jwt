/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;

/**
 * Wrapped as the {@code cause} of an HTTP-call failure when the remote endpoint returned a non-2xx status. Carries the
 * status code and the response headers so callers (notably {@code JWKS}) can read {@code Retry-After} and
 * {@code Cache-Control} on the failure path.
 *
 * <p>Header lookup is case-insensitive per RFC 9110.</p>
 */
public final class HTTPResponseException extends RuntimeException {
  /**
   * The response headers, keyed by case-insensitive name.
   */
  private final Map<String, List<String>> headers;
  /**
   * The HTTP status code of the response.
   */
  private final int statusCode;

  /**
   * Create an exception for the given response status and headers. The headers are copied into a map with
   * case-insensitive names, and a header with a null name is dropped.
   *
   * @param statusCode The HTTP status code of the response.
   * @param headers    The response headers, which may be null.
   */
  public HTTPResponseException(int statusCode, Map<String, List<String>> headers) {
    super("HTTP response status [" + statusCode + "]");
    this.statusCode = statusCode;
    Map<String, List<String>> ci = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    if (headers != null) {
      for (Map.Entry<String, List<String>> e : headers.entrySet()) {
        if (e.getKey() != null) {
          ci.put(e.getKey(), e.getValue());
        }
      }
    }
    this.headers = Collections.unmodifiableMap(ci);
  }

  /**
   * Returns the first value of the named header, or {@code null} if absent. Lookup is case-insensitive.
   *
   * @param name The header name.
   * @return The first value of the header, or {@code null}.
   */
  public String headerValue(String name) {
    List<String> values = headers.get(name);
    return (values == null || values.isEmpty()) ? null : values.get(0);
  }

  /**
   * Returns the response headers. Lookup by name is case-insensitive.
   *
   * @return An unmodifiable map of header names to values.
   */
  public Map<String, List<String>> headers() {
    return headers;
  }

  /**
   * Returns the HTTP status code of the response.
   *
   * @return The status code.
   */
  public int statusCode() {
    return statusCode;
  }
}
