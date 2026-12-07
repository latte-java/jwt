/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;
import java.util.concurrent.atomic.*;

import org.lattejava.jwt.algorithm.hmac.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Covers {@link VerifierResolver}: the three static factories ({@code of}, {@code byKid}, {@code from}), the
 * {@code byKid} no-kid behavior, and the defense-in-depth {@code canVerify} re-check on resolved verifiers.
 *
 * @author Daniel DeGroff
 */
public class VerifierResolverTest {
  private static Verifier hmacVerifier() {
    return HMACVerifier.newVerifier(Algorithm.HS256, "super-secret-key-that-is-at-least-32-bytes-long!!");
  }

  @Test
  public void byKid_kidMatch_returnsVerifier() {
    // Use case: A key ID resolver returns the verifier mapped to the key ID in the header.
    Verifier v1 = hmacVerifier();
    Verifier v2 = hmacVerifier();
    Map<String, Verifier> map = new HashMap<>();
    map.put("k1", v1);
    map.put("k2", v2);
    VerifierResolver resolver = VerifierResolver.byKid(map);
    Header header = Header.builder().alg(Algorithm.HS256).kid("k2").build();
    assertSame(resolver.resolve(header), v2);
  }

  @Test
  public void byKid_noKidInHeader_returnsNull() {
    // Use case: A key ID resolver returns no verifier for a header that carries no key ID.
    Map<String, Verifier> map = new HashMap<>();
    map.put("k1", hmacVerifier());
    VerifierResolver resolver = VerifierResolver.byKid(map);
    Header header = Header.builder().alg(Algorithm.HS256).build();
    assertNull(resolver.resolve(header));
  }

  @Test
  public void byKid_unknownKid_returnsNull() {
    // Use case: A key ID resolver returns no verifier for a key ID that is not in its map.
    Map<String, Verifier> map = new HashMap<>();
    map.put("k1", hmacVerifier());
    VerifierResolver resolver = VerifierResolver.byKid(map);
    Header header = Header.builder().alg(Algorithm.HS256).kid("unknown").build();
    assertNull(resolver.resolve(header));
  }

  @Test
  public void factories_reject_null() {
    // Use case: Each factory rejects a null argument when it is called, naming the argument.
    NullPointerException map = expectThrows(NullPointerException.class, () -> VerifierResolver.byKid(null));
    assertEquals(map.getMessage(), "map");

    NullPointerException fn = expectThrows(NullPointerException.class, () -> VerifierResolver.from(null));
    assertEquals(fn.getMessage(), "fn");

    NullPointerException verifier = expectThrows(NullPointerException.class, () -> VerifierResolver.of(null));
    assertEquals(verifier.getMessage(), "verifier");
  }

  @Test
  public void from_arbitraryLambda_delegates() {
    // Use case: A function resolver passes the header to the caller's function and returns the verifier it gives.
    Verifier v = hmacVerifier();
    AtomicReference<Header> seen = new AtomicReference<>();
    VerifierResolver resolver = VerifierResolver.from(h -> {
      seen.set(h);
      return v;
    });
    Header header = Header.builder().alg(Algorithm.RS256).kid("issuer-1").build();
    assertSame(resolver.resolve(header), v);
    assertSame(seen.get(), header);
  }

  @Test
  public void of_returnsNullWhenCannotVerify() {
    // Use case: A single-verifier resolver returns no verifier when the verifier does not support the header's
    // algorithm.
    VerifierResolver resolver = VerifierResolver.of(hmacVerifier());
    Header header = Header.builder().alg(Algorithm.RS256).build();
    assertNull(resolver.resolve(header));
  }

  @Test
  public void of_returnsVerifierWhenCanVerify() {
    // Use case: A single-verifier resolver returns its verifier when the verifier supports the header's algorithm.
    Verifier v = hmacVerifier();
    VerifierResolver resolver = VerifierResolver.of(v);
    Header header = Header.builder().alg(Algorithm.HS256).build();
    assertSame(resolver.resolve(header), v);
  }
}
