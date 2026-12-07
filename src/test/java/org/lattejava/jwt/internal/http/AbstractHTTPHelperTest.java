/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal.http;

import java.io.*;
import java.net.*;
import java.nio.charset.*;

import com.sun.net.httpserver.*;
import org.lattejava.jwt.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class AbstractHTTPHelperTest extends BaseTest {
  private static String get(String url, int maxResponseBytes, int maxRedirects, boolean sameOriginRedirectsOnly) {
    HttpURLConnection connection = AbstractHTTPHelper.buildURLConnection(url, IllegalStateException::new);
    return AbstractHTTPHelper.get(connection, maxResponseBytes, maxRedirects, sameOriginRedirectsOnly,
        (c, is) -> readAll(is),
        IllegalStateException::new);
  }

  private static String readAll(InputStream is) {
    try {
      return new String(is.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static void redirect(HttpServer server, String path, String location) {
    server.createContext(path, exchange -> {
      if (location != null) {
        exchange.getResponseHeaders().add("Location", location);
      }
      exchange.sendResponseHeaders(302, -1);
      exchange.close();
    });
  }

  private static void respond(HttpServer server, String path, int status, String body) {
    server.createContext(path, exchange -> {
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, bytes.length);
      exchange.getResponseBody().write(bytes);
      exchange.close();
    });
  }

  private static String url(HttpServer server, String path) {
    return "http://127.0.0.1:" + server.getAddress().getPort() + path;
  }

  @Test
  public void get_caps_the_response_body() throws Exception {
    // Use case: A body exactly at the response cap is returned, and reading a body one byte over fails with the
    // size error, which reaches the caller through the consumer's own exception.
    HttpServer server = startServer();
    respond(server, "/body", 200, "12345678");

    // The cap equals the body size.
    assertEquals(get(url(server, "/body"), 8, 3, true), "12345678");

    // The cap is one byte short.
    UncheckedIOException e = expectThrows(UncheckedIOException.class, () -> get(url(server, "/body"), 7, 3, true));
    assertEquals(e.getCause().getClass(), ResponseTooLargeException.class);
    assertEquals(e.getCause().getMessage(), "Response size exceeded the configured maximum of [7] bytes.");
  }

  @Test
  public void get_fails_on_a_redirect_without_a_location() throws Exception {
    // Use case: A redirect response that names no target fails with an error naming the endpoint and the status.
    HttpServer server = startServer();
    redirect(server, "/redirect", null);

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> get(url(server, "/redirect"), 1024, 3, true));
    assertEquals(e.getMessage(), "Failed to make a request to [" + url(server, "/redirect") + "]: status [302] returned without a Location header");
    assertNull(e.getCause());
  }

  @Test
  public void get_fails_on_an_error_status() throws Exception {
    // Use case: A response outside the success range fails with an error naming the endpoint and the status, and
    // carries the status as its cause.
    HttpServer server = startServer();
    respond(server, "/missing", 404, "nope");

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> get(url(server, "/missing"), 1024, 3, true));
    assertEquals(e.getMessage(), "Failed to make a request to [" + url(server, "/missing") + "]: status code [404] returned");
    assertEquals(e.getCause().getClass(), HTTPResponseException.class);
    assertEquals(((HTTPResponseException) e.getCause()).statusCode(), 404);
  }

  @Test(dataProvider = "nonPositiveResponseCaps")
  public void get_rejects_a_non_positive_response_cap(int maxResponseBytes) throws Exception {
    // Use case: A response cap that is not positive is rejected before any request is made, since the cap cannot be
    // disabled.
    HttpServer server = startServer();
    respond(server, "/body", 200, "ok");

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> get(url(server, "/body"), maxResponseBytes, 3, true));
    assertEquals(e.getMessage(), "maxResponseBytes must be > 0; the response cap cannot be disabled");
  }

  @Test
  public void get_stops_at_the_redirect_limit() throws Exception {
    // Use case: A chain of redirects is followed up to the configured limit, and one redirect past it fails with
    // the redirect error naming the original endpoint.
    HttpServer server = startServer();
    redirect(server, "/first", url(server, "/second"));
    redirect(server, "/second", url(server, "/target"));
    respond(server, "/target", 200, "ok");

    // The limit equals the length of the chain.
    assertEquals(get(url(server, "/first"), 1024, 2, true), "ok");

    // The limit is one short of the chain.
    TooManyRedirectsException e = expectThrows(TooManyRedirectsException.class, () -> get(url(server, "/first"), 1024, 1, true));
    assertEquals(e.getMessage(), "Failed to make a request to [" + url(server, "/first") + "] after exceeding maximum redirect count [1]");

    // A limit of zero follows no redirect at all.
    TooManyRedirectsException none = expectThrows(TooManyRedirectsException.class, () -> get(url(server, "/first"), 1024, 0, true));
    assertEquals(none.getMessage(), "Failed to make a request to [" + url(server, "/first") + "] after exceeding maximum redirect count [0]");
  }

  @Test
  public void get_sanitizes_the_endpoint_in_the_redirect_limit_message() throws Exception {
    // Use case: An endpoint longer than the message length limit is truncated in the redirect error.
    HttpServer server = startServer();
    String path = "/" + "a".repeat(400);
    redirect(server, path, url(server, "/target"));
    respond(server, "/target", 200, "ok");

    TooManyRedirectsException e = expectThrows(TooManyRedirectsException.class, () -> get(url(server, path), 1024, 0, true));
    assertEquals(e.getMessage(), "Failed to make a request to [" + url(server, path).substring(0, 256) + "...] after exceeding maximum redirect count [0]");
  }

  @Test
  public void get_with_same_origin_only_allows_same_origin_redirects() throws Exception {
    // Use case: With redirects restricted to the same origin, a redirect to another path on the same server is
    // followed and the target's body is returned.
    HttpServer server = startServer();
    redirect(server, "/redirect", url(server, "/target"));
    respond(server, "/target", 200, "ok");

    assertEquals(get(url(server, "/redirect"), 1024, 3, true), "ok");
  }

  @Test
  public void get_with_same_origin_only_rejects_cross_origin_redirect() throws Exception {
    // Use case: With redirects restricted to the same origin, a redirect to another host is refused with an error
    // naming both origins.
    HttpServer server = startServer();
    redirect(server, "/redirect", "http://localhost:1/target");
    int port = server.getAddress().getPort();

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> get(url(server, "/redirect"), 1024, 3, true));
    assertEquals(e.getMessage(), "Refusing cross-origin redirect from [http://127.0.0.1:" + port + "] to [http://localhost:1]");
    assertNull(e.getCause());
  }

  @Test
  public void get_with_same_origin_only_rejects_same_host_different_port_redirect() throws Exception {
    // Use case: With redirects restricted to the same origin, a redirect to the same host on another port is still
    // cross-origin and is refused.
    HttpServer server = startServer();
    redirect(server, "/redirect", "http://127.0.0.1:1/target");
    int port = server.getAddress().getPort();

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> get(url(server, "/redirect"), 1024, 3, true));
    assertEquals(e.getMessage(), "Refusing cross-origin redirect from [http://127.0.0.1:" + port + "] to [http://127.0.0.1:1]");
    assertNull(e.getCause());
  }

  @Test
  public void get_without_same_origin_only_follows_cross_origin_redirect() throws Exception {
    // Use case: Without the same-origin restriction, a redirect to a server on another port is followed and the
    // target's body is returned.
    HttpServer source = startServer();
    HttpServer destination = startServer();
    redirect(source, "/r", url(destination, "/t"));
    respond(destination, "/t", 200, "ok");

    assertEquals(get(url(source, "/r"), 1024, 3, false), "ok");
  }

  @DataProvider(name = "nonPositiveResponseCaps")
  public Object[][] nonPositiveResponseCaps() {
    return new Object[][]{{0}, {-1}};
  }

  /** Starts a server on a free loopback port. BaseTest stops it after the test. */
  private HttpServer startServer() throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.start();
    httpServers.add(server);
    return server;
  }
}
