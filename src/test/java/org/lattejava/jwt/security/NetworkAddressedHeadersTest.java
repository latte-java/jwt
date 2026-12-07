/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.security;

import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.atomic.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.algorithm.hmac.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Network-addressed headers (jku / x5u / jwk): proves that the decoder never dereferences {@code jku}, {@code x5u}, or
 * inline {@code jwk} header parameters during decode.
 *
 * <p>The strategy is to bind a real {@link ServerSocket} on a chosen
 * {@code 127.0.0.1:PORT} and assert that no inbound TCP connection is ever made by the decoder. The acceptor thread
 * runs in the background and increments a counter on every accepted connection; after decode we assert the counter is
 * still zero.</p>
 *
 * @author Daniel DeGroff
 */
public class NetworkAddressedHeadersTest extends BaseJWTTest {
  private static final String SECRET = "super-secret-key-that-is-at-least-32-bytes-long!!";
  private final AtomicInteger connectionCount = new AtomicInteger();
  private Thread acceptorThread;
  private ServerSocket serverSocket;

  @Test
  public void inlineJwkHeader_parsedNotConsumed() throws Exception {
    // Use case: A token carrying an inline key in its header decodes with the caller's verifier, exposes the key as a
    // header parameter, and opens no network connection.
    Map<String, Object> jwk = new LinkedHashMap<>();
    jwk.put("kty", "oct");
    jwk.put("k", "wantToBeAVerifier");

    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(
        jwt,
        HMACSigner.newSHA256Signer(SECRET),
        b -> b.parameter("jwk", jwk));

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, SECRET);
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(hmac));
    assertEquals(decoded.subject(), "abc");
    assertEquals(decoded.header().get("jwk"), jwk);
    assertEquals(connectionCount.get(), 0);
  }

  @Test
  public void inlineJwk_explicitOptInPath_works() throws Exception {
    // Use case: A caller-supplied resolver that reads the inline key from the header decides the verifier, and the
    // token decodes.
    Map<String, Object> jwk = new LinkedHashMap<>();
    jwk.put("kty", "oct");
    jwk.put("alg", "HS256");

    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(
        jwt,
        HMACSigner.newSHA256Signer(SECRET),
        b -> b.parameter("jwk", jwk));

    // The caller's resolver returns a verifier only when the header carries an inline key.
    VerifierResolver resolver = VerifierResolver.from(h -> {
      Object inline = h.get("jwk");
      if (inline == null) {
        return null;
      }
      // The inline content is ignored; the known shared secret is used.
      return HMACVerifier.newVerifier(Algorithm.HS256, SECRET);
    });
    JWT decoded = new JWTDecoder().decode(token, resolver);
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void jkuHeader_notDereferenced() throws Exception {
    // Use case: A token whose header carries a key set URL decodes with the caller's verifier and the URL is never
    // contacted.
    String jkuUrl = "http://127.0.0.1:" + probePort() + "/keys.json";
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(
        jwt,
        HMACSigner.newSHA256Signer(SECRET),
        b -> b.parameter("jku", jkuUrl));

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, SECRET);
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(hmac));
    assertEquals(decoded.subject(), "abc");
    assertEquals(decoded.header().get("jku"), jkuUrl);
    assertEquals(connectionCount.get(), 0, "Decoder must not dereference jku; observed [" + connectionCount.get() + "] connections");
  }

  @BeforeMethod
  public void startProbeServer() throws IOException {
    // Bind to an ephemeral port; let the OS pick.
    serverSocket = new ServerSocket();
    serverSocket.setReuseAddress(true);
    serverSocket.bind(new InetSocketAddress("127.0.0.1", 0));
    connectionCount.set(0);

    acceptorThread = new Thread(() -> {
      while (!serverSocket.isClosed()) {
        try (Socket s = serverSocket.accept()) {
          connectionCount.incrementAndGet();
        } catch (IOException ignored) {
          // socket closed -- acceptor exits
          return;
        }
      }
    }, "network-probe-acceptor");
    acceptorThread.setDaemon(true);
    acceptorThread.start();
  }

  @AfterMethod
  public void stopProbeServer() throws IOException, InterruptedException {
    if (serverSocket != null) {
      serverSocket.close();
    }
    if (acceptorThread != null) {
      acceptorThread.join(2000);
    }
  }

  @Test
  public void x5uHeader_notDereferenced() throws Exception {
    // Use case: A token whose header carries a certificate URL decodes with the caller's verifier and the URL is never
    // contacted.
    String x5uUrl = "http://127.0.0.1:" + probePort() + "/cert.pem";
    JWT jwt = JWT.builder().subject("abc").build();
    String token = new JWTEncoder().encode(
        jwt,
        HMACSigner.newSHA256Signer(SECRET),
        b -> b.parameter("x5u", x5uUrl));

    Verifier hmac = HMACVerifier.newVerifier(Algorithm.HS256, SECRET);
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(hmac));
    assertEquals(decoded.subject(), "abc");
    assertEquals(decoded.header().get("x5u"), x5uUrl);
    assertEquals(connectionCount.get(), 0, "Decoder must not dereference x5u; observed [" + connectionCount.get() + "] connections");
  }

  private int probePort() {
    return serverSocket.getLocalPort();
  }
}
