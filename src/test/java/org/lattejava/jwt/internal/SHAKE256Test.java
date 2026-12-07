/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.nio.charset.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.*;

import org.bouncycastle.jcajce.provider.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link SHAKE256}.
 *
 * <p>NIST CAVP SHAKE256 KAT vectors plus cross-validation against
 * BouncyCastle's {@code SHAKEDigest(256)} (test-scope only) and provider-preference fall-back semantics.</p>
 *
 * @author Daniel DeGroff
 */
public class SHAKE256Test {

  // NIST SHAKE-256 KAT: input "abc", first 64 output bytes
  private static final String ABC_KAT_64 =
      "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
          + "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4";
  private static final Provider BC_FIPS = new BouncyCastleFipsProvider();
  // NIST SHAKE-256 KAT (well-known): empty input, first 64 output bytes
  private static final String EMPTY_KAT_64 =
      "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
          + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be";
  private static final HexFormat HEX = HexFormat.of();

  /**
   * BouncyCastle FIPS exposes SHAKE256 via JCE as a fixed 64-byte digest; the variable-length API is not surfaced. For
   * cross-validation we read the full 64 bytes and slice as needed.
   */
  private static byte[] bcShake64(byte[] input) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHAKE256", BC_FIPS);
      md.update(input);
      return md.digest();
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  @Test
  public void brokenProviderFallsBackToBundled() throws Exception {
    // Use case: A security provider whose digest returns wrong bytes fails the self-test, so the bundled
    // implementation computes the digest and no provider is cached. The provider is a stub because a real one cannot
    // be made to fail on demand.
    // Install the broken provider ahead of every other provider.
    BrokenShakeProvider broken = new BrokenShakeProvider();
    Security.insertProviderAt(broken, 1);
    try {
      // Reset the cached provider so the probe runs again.
      SHAKE256.resetProviderCacheForTesting();

      // The digest is the correct one, not the broken provider's output.
      byte[] actual = SHAKE256.digest("abc".getBytes(StandardCharsets.US_ASCII), 64);
      assertEquals(HEX.formatHex(actual), ABC_KAT_64,
          "must NOT echo the broken provider's all-zero output");

      // No provider is cached, so the bundled path took over.
      assertFalse(SHAKE256.hasCachedProviderForTesting(),
          "cached provider must be null after KAT failure");

      // The broken provider was consulted, so the test did not pass by falling through to another provider.
      assertTrue(BrokenShakeMessageDigest.INSTANTIATIONS.get() > 0,
          "broken provider's SHAKE256 service must have been instantiated");
    } finally {
      Security.removeProvider(broken.getName());
      SHAKE256.resetProviderCacheForTesting();
    }
  }

  @Test
  public void crossValidationAgainstBouncyCastle() {
    // Use case: For random inputs shorter and longer than one sponge block, the digest matches the one BouncyCastle
    // computes.
    Random r = new Random(0xCAFEBABEL);
    for (int trial = 0; trial < 64; trial++) {
      int inLen = r.nextInt(300);
      byte[] input = new byte[inLen];
      r.nextBytes(input);
      byte[] expected = bcShake64(input);
      byte[] actual = SHAKE256.digest(input, 64);
      assertEquals(actual, expected, "trial=" + trial + " inLen=" + inLen);
    }
  }

  @Test(dataProvider = "katVectors")
  public void katVector(String name, byte[] input, int outputBytes, String expectedHex) {
    // Use case: Each NIST known-answer input produces the published digest at the requested output length.
    byte[] actual = SHAKE256.digest(input, outputBytes);
    assertEquals(actual.length, outputBytes, name + " length");
    assertEquals(HEX.formatHex(actual), expectedHex, name);
  }

  @DataProvider(name = "katVectors")
  public Object[][] katVectors() {
    return new Object[][]{
        {"empty 64", new byte[0], 64, EMPTY_KAT_64},
        {"abc 64", "abc".getBytes(StandardCharsets.US_ASCII), 64, ABC_KAT_64},
        // Shorter outputs for the same input are prefixes of the same squeeze stream.
        {"empty 32", new byte[0], 32, EMPTY_KAT_64.substring(0, 64)},
        {"empty 57", new byte[0], 57, EMPTY_KAT_64.substring(0, 114)}
    };
  }

  @Test
  public void noProviderUsesBundled() {
    // Use case: With the provider cache cleared and only the stock providers to probe, the digest matches the one
    // BouncyCastle computes.
    SHAKE256.resetProviderCacheForTesting();
    try {
      byte[] expected = bcShake64("hello".getBytes(StandardCharsets.UTF_8));
      byte[] actual = SHAKE256.digest("hello".getBytes(StandardCharsets.UTF_8), 64);
      assertEquals(actual, expected);
    } finally {
      SHAKE256.resetProviderCacheForTesting();
    }
  }

  @DataProvider(name = "nonPositiveOutputBytes")
  public Object[][] nonPositiveOutputBytes() {
    return new Object[][]{
        {0, "outputBytes must be > 0 but found [0]"},
        {-1, "outputBytes must be > 0 but found [-1]"}
    };
  }

  @Test
  public void oneOutputByte() {
    // Use case: The smallest output length returns the first byte of the squeeze stream.
    assertEquals(HEX.formatHex(SHAKE256.digest(new byte[0], 1)), EMPTY_KAT_64.substring(0, 2));
  }

  @Test(dataProvider = "nonPositiveOutputBytes")
  public void rejectsNonPositiveOutputBytes(int outputBytes, String message) {
    // Use case: An output length that is not positive is rejected.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> SHAKE256.digest(new byte[0], outputBytes));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void rejectsNullInput() {
    // Use case: A null input is rejected.
    NullPointerException e = expectThrows(NullPointerException.class, () -> SHAKE256.digest(null, 32));
    assertEquals(e.getMessage(), "input");
  }

  @Test
  public void shake256_57Bytes() {
    // Use case: The output length the Ed448 OpenID Connect hashes need matches the same-length prefix of the digest
    // BouncyCastle computes.
    byte[] input = "openid-connect-at-hash-input".getBytes(StandardCharsets.UTF_8);
    byte[] expected64 = bcShake64(input);
    byte[] actual = SHAKE256.digest(input, 57);
    assertEquals(actual.length, 57);
    byte[] expected57 = new byte[57];
    System.arraycopy(expected64, 0, expected57, 0, 57);
    assertEquals(actual, expected57);
  }

  @Test
  public void variableLength_128() {
    // Use case: A digest longer than the reference vector starts with the bytes of the shorter digest of the same
    // input, which match the published vector.
    byte[] long128 = SHAKE256.digest(new byte[0], 128);
    byte[] short64 = SHAKE256.digest(new byte[0], 64);
    byte[] prefix = new byte[64];
    System.arraycopy(long128, 0, prefix, 0, 64);
    assertEquals(prefix, short64, "first 64 bytes of 128-byte squeeze must equal 64-byte squeeze");
    // The shorter digest is the published NIST vector.
    assertEquals(HEX.formatHex(short64), EMPTY_KAT_64);
  }

  /**
   * Always returns all-zeros; will fail the KAT self-test.
   */
  public static final class BrokenShakeMessageDigest extends MessageDigest {
    /**
     * Counts instantiations so tests can assert the service was actually consulted.
     */
    static final AtomicInteger INSTANTIATIONS = new AtomicInteger();

    private int outLen = 32;

    public BrokenShakeMessageDigest() {
      super("SHAKE256");
      INSTANTIATIONS.incrementAndGet();
    }

    @Override
    protected byte[] engineDigest() {
      return new byte[outLen];
    }

    @Override
    protected int engineDigest(byte[] buf, int offset, int len) throws java.security.DigestException {
      if (len < 0) {
        throw new ProviderException("negative len");
      }
      for (int i = 0; i < len; i++) {
        buf[offset + i] = 0;
      }
      outLen = len;
      return len;
    }

    @Override
    protected int engineGetDigestLength() {
      return 0; // SHAKE is variable-length
    }

    @Override
    protected void engineReset() {
    }

    @Override
    protected void engineUpdate(byte input) {
    }

    @Override
    protected void engineUpdate(byte[] input, int offset, int len) {
    }
  }

  /**
   * Broken Provider used to validate the probe self-test path.
   *
   * <p>Registers via {@code putService(...)} with an overridden
   * {@link Service#newInstance(Object)} rather than the legacy class-name form. The legacy form requires JCA
   * ({@code java.base}) to reflectively instantiate the impl class — which fails with {@code IllegalAccessException}
   * because {@code org.lattejava.jwt.internal} is not opened to {@code java.base} in this module. When that happens,
   * JCA silently falls through to the next provider offering SHAKE256 (e.g. BC-FIPS under {@code test.fips=true}),
   * which defeats the purpose of this test.
   */
  private static final class BrokenShakeProvider extends Provider {
    BrokenShakeProvider() {
      super("BrokenShake", "1.0", "Test-only broken SHAKE256 provider");
      putService(new Service(this, "MessageDigest", "SHAKE256",
          BrokenShakeMessageDigest.class.getName(), null, null) {
        @Override
        public Object newInstance(Object constructorParameter) {
          return new BrokenShakeMessageDigest();
        }
      });
    }
  }
}
