/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.io.*;
import java.net.*;
import java.nio.charset.*;
import java.util.*;
import java.util.concurrent.atomic.*;

import com.sun.net.httpserver.*;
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
    assertEquals(cfg.issuer(), "https://some-other-host.example");
    assertEquals(cfg.jwksURI(), baseURL + "/jwks");
  }

  @Test
  public void discoverFromWellKnown_throws_OpenIDConnectException_on_malformed_JSON() {
    // Use case: A discovery document that is not valid JSON fails with the discovery exception, which names the URL
    // and carries the public JSON exception as its cause.
    serveJSON("/.well-known/openid-configuration", """
        {"issuer":""");
    String url = baseURL + "/.well-known/openid-configuration";

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discoverFromWellKnown(url));
    assertEquals(e.getCause().getClass(), JSONProcessingException.class);
    assertEquals(e.getMessage(), "Discovery document at [" + url + "] is malformed: " + e.getCause().getMessage());
  }

  @Test
  public void discoverFromWellKnown_throws_on_missing_jwks_uri() {
    // Use case: A discovery document without a key set URL is rejected with a message naming the missing field.
    String body = """
        {"issuer":"{{baseURL}}"}""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);
    String url = baseURL + "/.well-known/openid-configuration";

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discoverFromWellKnown(url));
    assertEquals(e.getMessage(), "Discovery document at [" + url + "] is missing the [jwks_uri] field");
  }

  @Test
  public void discover_treats_an_empty_required_field_as_missing() {
    // Use case: A key set URL or an issuer that is an empty string is rejected the same way as a missing one.
    // An empty key set URL.
    serveJSON("/a/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}/a",
          "jwks_uri": ""
        }""".replace("{{baseURL}}", baseURL));
    OpenIDConnectException jwksURI = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL + "/a"));
    assertEquals(jwksURI.getMessage(),
        "Discovery document at [" + baseURL + "/a/.well-known/openid-configuration] is missing the [jwks_uri] field");

    // An empty issuer.
    serveJSON("/b/.well-known/openid-configuration", """
        {
          "issuer": "",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL));
    OpenIDConnectException issuer = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL + "/b"));
    assertEquals(issuer.getMessage(),
        "Discovery document at [" + baseURL + "/b/.well-known/openid-configuration] is missing the [issuer] field");
  }

  @Test
  public void discover_rejects_null_arguments() {
    // Use case: A null issuer, well-known URL or fetch limits is rejected before any request is made.
    assertEquals(expectThrows(NullPointerException.class, () -> OpenIDConnect.discover(null)).getMessage(), "issuer");
    assertEquals(expectThrows(NullPointerException.class, () -> OpenIDConnect.discover(baseURL, (FetchLimits) null)).getMessage(), "limits");
    assertEquals(expectThrows(NullPointerException.class, () -> OpenIDConnect.discoverFromWellKnown(null)).getMessage(), "wellKnownURL");
    assertEquals(expectThrows(NullPointerException.class, () -> OpenIDConnect.discoverFromWellKnown(baseURL, (FetchLimits) null)).getMessage(), "limits");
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
    assertEquals(cfg.issuer(), baseURL);
    assertEquals(cfg.jwksURI(), baseURL + "/jwks");
  }

  @Test
  public void discover_applies_the_jsonParserConfig_from_FetchLimits() {
    // Use case: A discovery document with a repeated member is rejected, and fetch limits that lower a cap reject a
    // document the default limits accept.
    serveJSON("/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/other",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL));

    // The default limits reject the document, and the parse failure is the cause.
    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertNotNull(e.getCause());

    serveJSON("/valid/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}/valid",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL));
    FetchLimits tight = FetchLimits.builder().jsonParserConfig(c -> c.maxObjectMembers(1)).build();
    assertEquals(OpenIDConnect.discover(baseURL + "/valid").jwksURI(), baseURL + "/jwks");
    expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL + "/valid", tight));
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
  public void discover_rejects_a_null_element_in_a_string_array() {
    // Use case: A fetched document whose string array holds a null element fails with the discovery exception that
    // names the field, with the public JSON exception as its cause.
    serveJSON("/.well-known/openid-configuration", """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks",
          "scopes_supported": ["openid", null]
        }""".replace("{{baseURL}}", baseURL));

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getMessage(), "Discovery document at [" + baseURL + "/.well-known/openid-configuration] is malformed: "
        + "OpenID Connect metadata [scopes_supported] must be an array of strings");
    assertEquals(e.getCause().getClass(), JSONProcessingException.class);
  }

  @Test
  public void discover_enforces_response_byte_cap_via_FetchLimits() {
    // Use case: A discovery response exactly as large as the response size limit is accepted, and one byte over the
    // limit fails the discovery with the size failure at the root of the cause chain.
    String body = """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks",
          "x_padding": "{{padding}}"
        }""".replace("{{baseURL}}", baseURL).replace("{{padding}}", "A".repeat(200));
    serveJSON("/.well-known/openid-configuration", body);
    int size = body.getBytes(StandardCharsets.UTF_8).length;

    // A limit equal to the response size accepts it.
    FetchLimits exact = FetchLimits.builder().maxResponseBytes(size).build();
    assertEquals(OpenIDConnect.discover(baseURL, exact).issuer(), baseURL);

    // A limit one byte smaller rejects it.
    FetchLimits tooSmall = FetchLimits.builder().maxResponseBytes(size - 1).build();
    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL, tooSmall));
    assertEquals(e.getMessage(),
        "Failed to fetch OIDC discovery document from [" + baseURL + "/.well-known/openid-configuration]");
    assertEquals(e.getCause().getClass(), JSONProcessingException.class);
    assertEquals(e.getCause().getCause().getClass(), ResponseTooLargeException.class);
    assertEquals(((ResponseTooLargeException) e.getCause().getCause()).maximumResponseSize, size - 1);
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

    // The request has no trailing slash and the document's issuer does.
    OpenIDConnectConfiguration cfg1 = OpenIDConnect.discover(baseURL);
    assertEquals(cfg1.issuer(), baseURL + "/");

    // The request has a trailing slash and the document's issuer does not.
    OpenIDConnectConfiguration cfg2 = OpenIDConnect.discover(baseURL + "/x/");
    assertEquals(cfg2.issuer(), baseURL + "/x");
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
    assertEquals(cfg.issuer(), baseURL);
    assertEquals(cfg.jwksURI(), baseURL + "/jwks");
    assertEquals(cfg.responseTypesSupported(), List.of("code", "token"));
    assertEquals(cfg.customMetadata(), Map.of("x_custom_extension", "hello"));
  }

  @Test
  public void discover_rejects_cross_origin_redirect_by_default() {
    // Use case: A discovery endpoint that redirects to another origin fails the discovery under the default limits,
    // naming both origins.
    server.createContext("/.well-known/openid-configuration", ex -> {
      ex.getResponseHeaders().add("Location", "http://evil.example/.well-known/openid-configuration");
      ex.sendResponseHeaders(302, -1);
      ex.close();
    });

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getMessage(), "Refusing cross-origin redirect from [" + baseURL + "] to [http://evil.example:80]");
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

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getMessage(),
        "Discovery document issuer [https://attacker.example] does not match the expected issuer [" + baseURL + "]");
  }

  @Test
  public void discover_throws_OpenIDConnectException_on_non_2xx() {
    // Use case: An error status from the discovery endpoint fails the discovery, and the cause carries the status.
    server.createContext("/.well-known/openid-configuration", ex -> {
      ex.sendResponseHeaders(500, 0);
      ex.close();
    });

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getMessage(),
        "Failed to make a request to [" + baseURL + "/.well-known/openid-configuration]: status code [500] returned");
    assertEquals(e.getCause().getClass(), HTTPResponseException.class);
    assertEquals(((HTTPResponseException) e.getCause()).statusCode(), 500);
  }

  @Test
  public void discover_throws_OpenIDConnectException_on_unparseable_body() {
    // Use case: A response body that is not JSON at all fails the discovery with the public JSON exception as the
    // cause.
    server.createContext("/.well-known/openid-configuration", ex -> {
      byte[] bytes = "not-json".getBytes(StandardCharsets.UTF_8);
      ex.sendResponseHeaders(200, bytes.length);
      ex.getResponseBody().write(bytes);
      ex.close();
    });

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getCause().getClass(), JSONProcessingException.class);
    assertEquals(e.getMessage(), "Discovery document at [" + baseURL + "/.well-known/openid-configuration] is malformed: "
        + e.getCause().getMessage());
  }

  @Test
  public void discover_throws_when_issuer_field_is_missing() {
    // Use case: A discovery document without an issuer is rejected when an issuer is expected.
    String body = """
        {"jwks_uri":"{{baseURL}}/jwks"}""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    OpenIDConnectException e = expectThrows(OpenIDConnectException.class, () -> OpenIDConnect.discover(baseURL));
    assertEquals(e.getMessage(),
        "Discovery document at [" + baseURL + "/.well-known/openid-configuration] is missing the [issuer] field");
  }

  @Test
  public void discover_with_customizer_invokes_customizer_on_connection() {
    // Use case: The connection customizer is called with the connection to the well-known URL, and the document is
    // still fetched and returned.
    String body = """
        {
          "issuer": "{{baseURL}}",
          "jwks_uri": "{{baseURL}}/jwks"
        }""".replace("{{baseURL}}", baseURL);
    serveJSON("/.well-known/openid-configuration", body);

    AtomicReference<HttpURLConnection> captured = new AtomicReference<>();
    OpenIDConnectConfiguration cfg = OpenIDConnect.discover(baseURL, conn -> captured.set(conn));

    assertEquals(captured.get().getURL().toString(), baseURL + "/.well-known/openid-configuration");
    assertEquals(cfg.issuer(), baseURL);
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
