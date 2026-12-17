/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

public class HTTPResponseExceptionTest {
  @Test
  public void carriesStatusAndHeaders() {
    // Use case: The exception reports its status in the message and the accessor, and returns the first value of a
    // header whatever the case of the name, or null when the header is absent.
    Map<String, List<String>> headers = Map.of(
        "Retry-After", List.of("60"),
        "Cache-Control", List.of("public, max-age=300"));
    HTTPResponseException ex = new HTTPResponseException(429, headers);
    assertEquals(ex.getMessage(), "HTTP response status [429]");
    assertEquals(ex.statusCode(), 429);
    assertEquals(ex.headerValue("Retry-After"), "60");
    assertEquals(ex.headerValue("retry-after"), "60");
    assertEquals(ex.headerValue("Cache-Control"), "public, max-age=300");
    assertNull(ex.headerValue("X-Missing"));
  }

  @Test
  public void headers_are_unmodifiable() {
    // Use case: The header map cannot be modified through its accessor.
    HTTPResponseException ex = new HTTPResponseException(503, Map.of("Retry-After", List.of("60")));
    assertEquals(ex.headers(), Map.of("Retry-After", List.of("60")));
    expectThrows(UnsupportedOperationException.class, () -> ex.headers().put("X-Other", List.of("v")));
  }

  @Test
  public void tolerates_missing_headers() {
    // Use case: A null header map, a header with a null name and a header with no values are all tolerated, and each
    // reads as an absent header.
    // No header map at all.
    HTTPResponseException none = new HTTPResponseException(500, null);
    assertEquals(none.headers(), Map.of());
    assertNull(none.headerValue("Retry-After"));

    // A null name, as the JDK uses for the status line, and a header with an empty value list.
    Map<String, List<String>> headers = new HashMap<>();
    headers.put(null, List.of("HTTP/1.1 500"));
    headers.put("Retry-After", List.of());
    HTTPResponseException ex = new HTTPResponseException(500, headers);
    assertEquals(ex.headers(), Map.of("Retry-After", List.of()));
    assertNull(ex.headerValue("Retry-After"));
  }
}
