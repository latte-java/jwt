/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.io.*;
import java.net.*;
import java.nio.charset.*;
import java.util.concurrent.atomic.*;

import com.sun.net.httpserver.*;
import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class OpenIDConnectDiscoverTest {
  private String baseURL;
  private HttpServer server;

  @Test
  public void discoverFromWellKnown_does_not_validate_issuer_equality() {
    // Use case: Discovery from an explicit well-known URL accepts a document whose issuer differs from the host it was
    // fetched from.
    String body = """
        {
          "issuer": "https://some-other-host.example",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    OpenIDConnectConfiguration cfg = OpenIDConnect.discoverFromWellKnown(baseURL + "/.well-known/openid-configuration");
    assertNotNull(cfg);
    assertEquals(cfg.issuer(), "https://some-other-host.example");
  }

  @Test
  public void discoverFromWellKnown_throws_OpenIDConnectException_on_malformed_JSON() {
    // Use case: A discovery document that is not valid JSON fails with the discovery exception, never with the JSON
    // parser's own type.
    serveJSON("/.well-known/openid-configuration", """
        {"issuer":""");

    try {
      OpenIDConnect.discoverFromWellKnown(baseURL + "/.well-known/openid-configuration");
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException expected) {
      assertTrue(expected.getMessage().contains("malformed"),
          "Expected message to contain [malformed] but got: " + expected.getMessage());
    }
  }

  @Test
  public void discoverFromWellKnown_throws_on_missing_jwks_uri() {
    // Use case: A discovery document without a key set URL is rejected with a message naming the missing field.
    String body = """
        {"issuer":"{{baseURL}}"}""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    try {
      OpenIDConnect.discoverFromWellKnown(baseURL + "/.well-known/openid-configuration");
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertTrue(ex.getMessage().contains("jwks_uri"),
          "Expected message to contain [jwks_uri] but got: " + ex.getMessage());
    }
  }

  @Test
  public void discover_appends_well_known_path_and_strips_trailing_slash_from_issuer() {
    // Use case: Discovery from an issuer with a trailing slash fetches the well-known path under it and returns the
    // parsed configuration.
    String body = """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    OpenIDConnectConfiguration cfg = OpenIDConnect.discover(baseURL + "/");
    assertNotNull(cfg);
    assertEquals(cfg.issuer(), baseURL);
    assertEquals(cfg.jwksURI(), baseURL + "/jwks");
  }

  @Test
  public void discover_applies_the_jsonParserConfig_from_FetchLimits() {
    // Use case: A discovery document with a repeated member is rejected by default and accepted when the fetch
    // limits allow duplicate keys.
    serveJSON("/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/other",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL));

    // The default limits reject the document, and the parse failure is the cause.
    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertNotNull(e.getCause());

    // Limits that keep the last value accept it.
    FetchLimits lenient = FetchLimits.builder().jsonParserConfig(c -> c.duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_LAST)).build();
    assertEquals(OpenIDConnect.discover(baseURL, lenient).jwksURI(), baseURL + "/jwks");
  }

  @Test
  public void discover_rejects_a_wrong_typed_registered_field() {
    // Use case: A fetched document whose registered field has the wrong JSON type fails with the discovery exception
    // and the public JSON exception as its cause.
    serveJSON("/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": 42
        }""".replace("{{baseURL}}", baseURL));

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getCause().getClass(), JSONProcessingException.class);
  }

  @Test
  public void discover_enforces_response_byte_cap_via_FetchLimits() {
    // Use case: A discovery response larger than the configured response size limit fails the discovery.
    serveJSON("/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks",
          "x_padding": "{{padding}}"
        }""".replace("{{baseURL}}", baseURL).replace("{{padding}}", "A".repeat(200)));

    FetchLimits limits = FetchLimits.builder().maxResponseBytes(64).build();
    try {
      OpenIDConnect.discover(baseURL, limits);
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertNotNull(ex.getMessage());
    }
  }

  @Test
  public void discover_normalizes_trailing_slash_on_both_sides_of_issuer_check() {
    // Use case: The issuer check ignores a trailing slash on either the requested issuer or the issuer in the response.
    // The root document's issuer has a trailing slash that the request lacks.
    String bodyRootWithSlash = """
        {
          "issuer": "{{baseURL}}/",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL);
    // The nested document's issuer lacks the trailing slash that the request has.
    String bodySubWithoutSlash = """
        {
          "issuer": "{{baseURL}}/x",
          "jwks_uri": "{{baseURL}}/x/jwks"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", bodyRootWithSlash);
    serveJSON("/x/.well-known/openid-configuration", bodySubWithoutSlash);

    // input without slash, response issuer has trailing slash — both normalize to same value
    OpenIDConnectConfiguration cfg1 = OpenIDConnect.discover(baseURL);
    assertNotNull(cfg1);

    // input with slash, response issuer has no trailing slash — both normalize to same value
    OpenIDConnectConfiguration cfg2 = OpenIDConnect.discover(baseURL + "/x/");
    assertNotNull(cfg2);
  }

  @Test
  public void discover_passes_response_through_typed_routing() {
    // Use case: Typed fields and unknown extension members of a fetched document are both present on the parsed
    // configuration.
    String body = """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks",
          "response_types_supported": ["code", "token"],
          "x_custom_extension": "hello"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    OpenIDConnectConfiguration cfg = OpenIDConnect.discover(baseURL);
    assertNotNull(cfg.responseTypesSupported());
    assertEquals(cfg.responseTypesSupported().size(), 2);
    assertEquals(cfg.customMetadata().get("x_custom_extension"), "hello");
  }

  @Test
  public void discover_rejects_cross_origin_redirect_by_default() {
    // Use case: discovery endpoint redirects to a different origin → OpenIDConnectException with cross-origin message.
    server.createContext("/.well-known/openid-configuration", ex -> {
      ex.getResponseHeaders().add("Location", "http://evil.example/.well-known/openid-configuration");
      ex.sendResponseHeaders(302, -1);
      ex.close();
    });

    try {
      OpenIDConnect.discover(baseURL);
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertTrue(ex.getMessage().contains("cross-origin") || ex.getMessage().contains("Refusing"),
          "Expected cross-origin message but got: " + ex.getMessage());
    }
  }

  @Test
  public void discover_rejects_issuer_equality_mismatch() {
    // Use case: A document whose issuer differs from the requested issuer is rejected with a message naming both.
    String body = """
        {
          "issuer": "https://attacker.example",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    try {
      OpenIDConnect.discover(baseURL);
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertTrue(ex.getMessage().contains("attacker.example"),
          "Expected message to contain [attacker.example] but got: " + ex.getMessage());
      assertTrue(ex.getMessage().contains(baseURL),
          "Expected message to contain expected-issuer value, got: " + ex.getMessage());
    }
  }

  @Test
  public void discover_throws_OpenIDConnectException_on_non_2xx() {
    // Use case: server returns 500 → OpenIDConnectException.
    server.createContext("/.well-known/openid-configuration", ex -> {
      ex.sendResponseHeaders(500, 0);
      ex.close();
    });

    try {
      OpenIDConnect.discover(baseURL);
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertNotNull(ex.getMessage());
    }
  }

  @Test
  public void discover_throws_OpenIDConnectException_on_unparseable_body() {
    // Use case: body is not valid JSON → OpenIDConnectException.
    server.createContext("/.well-known/openid-configuration", ex -> {
      byte[] bytes = "not-json".getBytes(StandardCharsets.UTF_8);
      ex.sendResponseHeaders(200, bytes.length);
      ex.getResponseBody().write(bytes);
      ex.close();
    });

    try {
      OpenIDConnect.discover(baseURL);
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertNotNull(ex.getMessage());
    }
  }

  @Test
  public void discover_throws_when_issuer_field_is_missing() {
    // Use case: A discovery document without an issuer is rejected when an issuer is expected.
    String body = """
        {"jwks_uri":"{{baseURL}}/jwks"}""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    try {
      OpenIDConnect.discover(baseURL);
      fail("Expected OpenIDConnectException");
    } catch (OpenIDConnectException ex) {
      assertTrue(ex.getMessage().contains("issuer"),
          "Expected message to mention [issuer] but got: " + ex.getMessage());
    }
  }

  @Test
  public void discover_with_customizer_invokes_customizer_on_connection() {
    // Use case: The connection customizer is called with the connection before the document is fetched.
    String body = """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    AtomicReference<HttpURLConnection> captured = new AtomicReference<>();
    OpenIDConnect.discover(baseURL, conn -> captured.set(conn));

    assertNotNull(captured.get(), "Customizer should have been called with the connection");
  }

  @BeforeMethod
  public void setUp() throws IOException {
    server = HttpServer.create(new InetSocketAddress(0), 0);
    server.start();
    int port = server.getAddress().getPort();
    baseURL = "http://localhost:" + port;
  }

  @AfterMethod
  public void tearDown() {
    if (server != null) {
      server.stop(0);
    }
  }

  private void serveJSON(String path, String body) {
    server.createContext(path, ex -> {
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      ex.getResponseHeaders().add("Content-Type", "application/json");
      ex.sendResponseHeaders(200, bytes.length);
      ex.getResponseBody().write(bytes);
      ex.close();
    });
  }
}
