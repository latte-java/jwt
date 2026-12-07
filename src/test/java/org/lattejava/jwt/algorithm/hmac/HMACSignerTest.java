/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.hmac;

import java.nio.charset.*;
import java.util.*;
import java.util.function.*;

import org.lattejava.jwt.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class HMACSignerTest extends BaseJWTTest {
  private static final String SECRET_32 = "super-secret-key-that-is-at-least";
  private static final String SECRET_48 = "super-secret-key-that-is-at-least-48-bytes-long!";
  private static final String SECRET_64 = "super-secret-key-that-is-at-least-64-bytes-long-for-sha512-algo!";

  /** A signer factory, the algorithm it binds, and the shortest secret that algorithm accepts in bytes. */
  @DataProvider(name = "minimumSecretLengths")
  public Object[][] minimumSecretLengths() {
    Function<byte[], HMACSigner> sha256 = HMACSigner::newSHA256Signer;
    Function<byte[], HMACSigner> sha384 = HMACSigner::newSHA384Signer;
    Function<byte[], HMACSigner> sha512 = HMACSigner::newSHA512Signer;
    return new Object[][]{
        {sha256, Algorithm.HS256, 32},
        {sha384, Algorithm.HS384, 48},
        {sha512, Algorithm.HS512, 64}
    };
  }

  @Test
  public void test_algorithmAndKid() {
    // Use case: Each factory builds a signer bound to its algorithm, carrying the key ID it was given or none.
    assertEquals(HMACSigner.newSHA256Signer(SECRET_32).algorithm(), Algorithm.HS256);
    assertEquals(HMACSigner.newSHA384Signer(SECRET_48).algorithm(), Algorithm.HS384);
    assertEquals(HMACSigner.newSHA512Signer(SECRET_64).algorithm(), Algorithm.HS512);
    assertNull(HMACSigner.newSHA256Signer(SECRET_32).kid());

    assertEquals(HMACSigner.newSHA256Signer(SECRET_32, "kid-a").kid(), "kid-a");
    assertEquals(HMACSigner.newSHA384Signer(SECRET_48, "kid-b").kid(), "kid-b");
    assertEquals(HMACSigner.newSHA512Signer(SECRET_64, "kid-c").kid(), "kid-c");
    assertEquals(HMACSigner.newSHA256Signer(SECRET_32.getBytes(StandardCharsets.UTF_8), "kid-a").kid(), "kid-a");
    assertEquals(HMACSigner.newSHA384Signer(SECRET_48.getBytes(StandardCharsets.UTF_8), "kid-b").kid(), "kid-b");
    assertEquals(HMACSigner.newSHA512Signer(SECRET_64.getBytes(StandardCharsets.UTF_8), "kid-c").kid(), "kid-c");
  }

  @Test
  public void test_byteAndStringOverloadsProduceIdenticalSignatures() {
    // Use case: A signer built from a secret string and one built from that string's bytes produce the same signature.
    byte[] message = "a.b".getBytes(StandardCharsets.UTF_8);

    byte[] fromString = HMACSigner.newSHA256Signer(SECRET_32).sign(message);
    byte[] fromBytes = HMACSigner.newSHA256Signer(SECRET_32.getBytes(StandardCharsets.UTF_8)).sign(message);
    assertEquals(fromBytes, fromString);

    fromString = HMACSigner.newSHA384Signer(SECRET_48).sign(message);
    fromBytes = HMACSigner.newSHA384Signer(SECRET_48.getBytes(StandardCharsets.UTF_8)).sign(message);
    assertEquals(fromBytes, fromString);

    fromString = HMACSigner.newSHA512Signer(SECRET_64).sign(message);
    fromBytes = HMACSigner.newSHA512Signer(SECRET_64.getBytes(StandardCharsets.UTF_8)).sign(message);
    assertEquals(fromBytes, fromString);
  }

  @Test
  public void test_byteConstructorFactories_produceSigner() {
    // Use case: A secret given as bytes builds a signer bound to the factory's algorithm.
    assertEquals(HMACSigner.newSHA256Signer(SECRET_32.getBytes(StandardCharsets.UTF_8)).algorithm(), Algorithm.HS256);
    assertEquals(HMACSigner.newSHA384Signer(SECRET_48.getBytes(StandardCharsets.UTF_8)).algorithm(), Algorithm.HS384);
    assertEquals(HMACSigner.newSHA512Signer(SECRET_64.getBytes(StandardCharsets.UTF_8)).algorithm(), Algorithm.HS512);
  }

  @Test(dataProvider = "minimumSecretLengths")
  public void test_exactlyMinimumLengthIsAccepted(Function<byte[], HMACSigner> factory, Algorithm algorithm, int minimumLength) {
    // Use case: A secret exactly as long as the hash output, the shortest the algorithm allows, is accepted.
    assertEquals(factory.apply(new byte[minimumLength]).algorithm(), algorithm);
  }

  @Test
  public void test_nullByteSecret_throwsNpe() {
    // Use case: A null secret given as bytes is rejected when the signer is built.
    expectThrows(NullPointerException.class, () -> HMACSigner.newSHA256Signer((byte[]) null));
  }

  @Test
  public void test_nullMessage_throwsNpe() {
    // Use case: Signing a null message is rejected.
    expectThrows(NullPointerException.class, () -> HMACSigner.newSHA256Signer(SECRET_32).sign((byte[]) null));
  }

  @Test
  public void test_nullStringSecret_throwsNpe() {
    // Use case: A null secret given as a string is rejected when the signer is built.
    expectThrows(NullPointerException.class, () -> HMACSigner.newSHA256Signer((String) null));
  }

  @Test(dataProvider = "minimumSecretLengths")
  public void test_oneBelowMinimumLengthIsRejected(Function<byte[], HMACSigner> factory, Algorithm algorithm, int minimumLength) {
    // Use case: A secret one byte shorter than the hash output is rejected with a message stating both lengths and the
    // algorithm.
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class, () -> factory.apply(new byte[minimumLength - 1]));
    assertEquals(e.getMessage(), "Secret length [" + (minimumLength - 1) + "] bytes is less than required [" + minimumLength
        + "] bytes for algorithm [" + algorithm.name() + "]");
  }

  @Test
  public void test_secretIsDefensivelyCopied() {
    // Use case: Changing the caller's secret array after the signer is built does not change the signatures it
    // produces.
    byte[] original = SECRET_32.getBytes(StandardCharsets.UTF_8);
    HMACSigner signer = HMACSigner.newSHA256Signer(original);
    byte[] message = "m".getBytes(StandardCharsets.UTF_8);
    byte[] before = signer.sign(message);

    // Overwrite the caller's array.
    Arrays.fill(original, (byte) 0);

    byte[] after = signer.sign(message);
    assertEquals(after, before);
  }

  @Test
  public void test_secretTooShort_HS256() {
    // Use case: A secret shorter than the hash output is rejected, given as a string or as bytes, with a message
    // stating both lengths and the algorithm.
    String message = "Secret length [9] bytes is less than required [32] bytes for algorithm [HS256]";

    InvalidKeyLengthException string = expectThrows(InvalidKeyLengthException.class, () -> HMACSigner.newSHA256Signer("too-short"));
    assertEquals(string.getMessage(), message);

    InvalidKeyLengthException bytes = expectThrows(InvalidKeyLengthException.class,
        () -> HMACSigner.newSHA256Signer("too-short".getBytes(StandardCharsets.UTF_8)));
    assertEquals(bytes.getMessage(), message);
  }

  @Test
  public void test_secretTooShort_HS384() {
    // Use case: A secret long enough for the next smaller hash is still rejected for this one.
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class, () -> HMACSigner.newSHA384Signer(SECRET_32));
    assertEquals(e.getMessage(), "Secret length [33] bytes is less than required [48] bytes for algorithm [HS384]");
  }

  @Test
  public void test_secretTooShort_HS512() {
    // Use case: A secret long enough for the next smaller hash is still rejected for this one.
    InvalidKeyLengthException e = expectThrows(InvalidKeyLengthException.class, () -> HMACSigner.newSHA512Signer(SECRET_48));
    assertEquals(e.getMessage(), "Secret length [48] bytes is less than required [64] bytes for algorithm [HS512]");
  }

  @Test
  public void test_signatureIsDeterministic() {
    // Use case: Two signers built from the same secret produce the same signature for the same message.
    byte[] message = "the quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.UTF_8);

    byte[] first = HMACSigner.newSHA256Signer(SECRET_32).sign(message);
    byte[] second = HMACSigner.newSHA256Signer(SECRET_32).sign(message);
    assertEquals(second, first);
  }

  @Test
  public void test_stringConstructorFactories_produceSigner() {
    // Use case: A secret given as a string builds a signer bound to the factory's algorithm.
    assertEquals(HMACSigner.newSHA256Signer(SECRET_32).algorithm(), Algorithm.HS256);
    assertEquals(HMACSigner.newSHA384Signer(SECRET_48).algorithm(), Algorithm.HS384);
    assertEquals(HMACSigner.newSHA512Signer(SECRET_64).algorithm(), Algorithm.HS512);
  }

  @Test
  public void test_varargsSign_emptySegmentsProduceConstantSignature() {
    // Use case: Signing no segments produces the same signature as signing one empty segment, and does not throw.
    HMACSigner signer = HMACSigner.newSHA256Signer(SECRET_32);
    byte[] empty = signer.sign();
    byte[] singleEmpty = signer.sign(new byte[0]);
    assertEquals(singleEmpty, empty);
  }

  @Test
  public void test_varargsSign_segmentBoundariesDoNotChangeResult() {
    // Use case: Every grouping of the same bytes into segments produces the same signature, so segments are signed as
    // one contiguous message with no separator.
    HMACSigner signer = HMACSigner.newSHA256Signer(SECRET_32);
    byte[] header = "eyJhbGciOiJIUzI1NiJ9".getBytes(StandardCharsets.UTF_8);
    byte[] dot = {(byte) '.'};
    byte[] payload = "eyJzdWIiOiJ4In0".getBytes(StandardCharsets.UTF_8);
    byte[] combined = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0".getBytes(StandardCharsets.UTF_8);

    byte[] expected = signer.sign(combined);
    assertEquals(signer.sign(header, dot, payload), expected);
    assertEquals(signer.sign(header, new byte[]{(byte) '.'}, payload), expected);
    // First segment empty
    assertEquals(signer.sign(new byte[0], header, dot, payload), expected);
    // Empty segment in the middle
    assertEquals(signer.sign(header, new byte[0], dot, payload), expected);
    // Trailing empty segment
    assertEquals(signer.sign(header, dot, payload, new byte[0]), expected);
  }

  @Test
  public void test_varargsSign_threadSafetyUnderConcurrentCallers() throws InterruptedException {
    // Use case: Concurrent callers signing the same segments on one signer all get the correct signature, so one
    // call's segments are never interleaved with another's.
    HMACSigner signer = HMACSigner.newSHA256Signer(SECRET_32);
    byte[] header = "header-segment-bytes".getBytes(StandardCharsets.UTF_8);
    byte[] dot = {(byte) '.'};
    byte[] payload = "payload-segment-bytes".getBytes(StandardCharsets.UTF_8);
    byte[] expected = signer.sign(header, dot, payload);

    // Sign repeatedly from many threads and record any signature that differs.
    int threadCount = 16;
    int iterations = 200;
    Thread[] threads = new Thread[threadCount];
    boolean[] mismatched = new boolean[threadCount];
    for (int t = 0; t < threadCount; t++) {
      final int idx = t;
      threads[t] = new Thread(() -> {
        for (int i = 0; i < iterations; i++) {
          byte[] sig = signer.sign(header, dot, payload);
          if (!java.util.Arrays.equals(sig, expected)) {
            mismatched[idx] = true;
            return;
          }
        }
      });
    }
    for (Thread th : threads) th.start();
    for (Thread th : threads) th.join();

    // No thread saw a wrong signature.
    for (int t = 0; t < threadCount; t++) {
      assertFalse(mismatched[t], "Thread [" + t + "] observed a spliced signature under concurrent sign() calls");
    }
  }

  @Test
  public void test_varargsSign_nullSegmentArray_throwsNpe() {
    // Use case: Signing a null segment array is rejected.
    expectThrows(NullPointerException.class, () -> HMACSigner.newSHA256Signer(SECRET_32).sign((byte[][]) null));
  }

  @Test
  public void test_varargsSign_nullSegmentMidArray_doesNotPoisonNextCall() {
    // Use case: A null segment after valid ones is rejected before any bytes are consumed, so the next signature on
    // the same signer is still correct.
    HMACSigner signer = HMACSigner.newSHA256Signer(SECRET_32);
    byte[] header = "header-segment-bytes".getBytes(StandardCharsets.UTF_8);
    byte[] dot = {(byte) '.'};
    byte[] payload = "payload-segment-bytes".getBytes(StandardCharsets.UTF_8);
    byte[] expected = signer.sign(header, dot, payload);

    // Sign with a null segment in the middle.
    NullPointerException e = expectThrows(NullPointerException.class, () -> signer.sign(header, null, payload));
    assertEquals(e.getMessage(), "segment");

    // Sign again on the same signer.
    byte[] afterNpe = signer.sign(header, dot, payload);
    assertEquals(afterNpe, expected, "Mac left in dirty state after mid-array null segment");
  }
}
