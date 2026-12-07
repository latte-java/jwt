/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.security.*;
import java.util.*;
import java.util.concurrent.*;

import org.bouncycastle.jcajce.provider.*;
import org.lattejava.jwt.internal.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * OIDC provider-preference matrix for the bundled SHAKE256 path.
 *
 * <p>Cases:
 * <ul>
 *   <li>[no-provider]    bundled path produces correct {@code at_hash}/{@code c_hash} for Ed448
 *   <li>[bc-registered]  JCE path; provider cached after first call
 *   <li>[both]           byte-identical output across configurations
 *   <li>[broken-provider] fall-back to bundled
 *   <li>thread-safety: 16 concurrent first-call invocations resolve to one cached provider
 * </ul>
 *
 * <p>Each test brackets provider mutations with {@code @BeforeMethod} /
 * {@code @AfterMethod} so the global {@link Security} state is restored.
 *
 * @author Daniel DeGroff
 */
public class OpenIDConnectProviderTest extends BaseTest {

  // Ordered snapshot of providers (and their positions) at the start of each
  // test. We restore the JCA provider list to this exact state in
  // {@code @AfterMethod} so other test classes (notably KeyPairsTest, which
  // depends on BC-FIPS sitting at position 1 in FIPS runs to provide the
  // "Ed25519"/"Ed448" algorithm names) see a pristine environment.
  private List<Provider> baselineProviders;

  @AfterMethod
  public void afterMethod() {
    // Remove every currently-registered provider, then re-insert the baseline
    // snapshot in its original order. This is the only reliable way to undo
    // {@code Security.insertProviderAt(...)} reorderings done by individual
    // tests.
    for (Provider p : Security.getProviders()) {
      Security.removeProvider(p.getName());
    }
    for (int i = 0; i < baselineProviders.size(); i++) {
      Security.insertProviderAt(baselineProviders.get(i), i + 1);
    }
    SHAKE256.resetProviderCacheForTesting();
  }

  @Test
  public void bcRegistered_providerIsCached() {
    // Use case: A registered provider that implements the digest correctly is selected by its position, produces the
    // expected hash and stays cached for later calls.
    // Put the provider first so it wins over any built-in implementation.
    if (Security.getProvider("BCFIPS") != null) {
      Security.removeProvider("BCFIPS");
    }
    BouncyCastleFipsProvider bc = new BouncyCastleFipsProvider();
    Security.insertProviderAt(bc, 1);

    SHAKE256.resetProviderCacheForTesting();

    String hash = OpenIDConnect.at_hash("dNZX1hEZ9wBCzNL40Upu646bdzQA", Algorithm.Ed448);
    assertEquals(hash,
        "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM");

    String cached = SHAKE256.cachedProviderNameForTesting();
    assertNotNull(cached, "provider must be cached after first successful probe");
    assertEquals(cached, bc.getName(),
        "BC-FIPS at position 1 must be selected over any other SHAKE256 provider");

    // A second call keeps the same cached provider.
    OpenIDConnect.c_hash("dNZX1hEZ9wBCzNL40Upu646bdzQA", Algorithm.Ed448);
    assertEquals(SHAKE256.cachedProviderNameForTesting(), bc.getName());
  }

  @BeforeMethod
  public void beforeMethod() {
    baselineProviders = new ArrayList<>();
    Collections.addAll(baselineProviders, Security.getProviders());
    SHAKE256.resetProviderCacheForTesting();
  }

  @Test
  public void both_byteIdenticalAcrossConfigurations() {
    // Use case: The bundled digest and a registered provider's digest produce the same hash for the same input.
    String input = "openid-connect-test-input-shake256";

    // Hash with every capable provider removed.
    removeAllShake256Providers();
    SHAKE256.resetProviderCacheForTesting();
    String bundled = OpenIDConnect.at_hash(input, Algorithm.Ed448);

    // Hash again with a capable provider registered.
    Security.insertProviderAt(new BouncyCastleFipsProvider(), 1);
    SHAKE256.resetProviderCacheForTesting();
    String viaProvider = OpenIDConnect.at_hash(input, Algorithm.Ed448);

    assertEquals(viaProvider, bundled,
        "BC-FIPS and bundled SHAKE256 must produce identical output");
  }

  @Test
  public void brokenProvider_fallsBackToBundled() {
    // Use case: A provider whose digest returns wrong bytes fails the self-test, so the bundled digest produces the
    // expected hash and the provider is not cached.
    Provider broken = new BrokenShakeProvider();

    // Leave the broken provider as the only candidate.
    removeAllShake256Providers();
    Security.insertProviderAt(broken, 1);

    SHAKE256.resetProviderCacheForTesting();

    String hash = OpenIDConnect.at_hash("dNZX1hEZ9wBCzNL40Upu646bdzQA", Algorithm.Ed448);
    assertEquals(hash,
        "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM");
    assertNull(SHAKE256.cachedProviderNameForTesting(), "broken provider must NOT be cached");
  }

  @Test
  public void noProvider_atHashEd448_usesBundled() {
    // Use case: With every capable provider removed, the access token hash still has the expected value.
    removeAllShake256Providers();
    SHAKE256.resetProviderCacheForTesting();

    String hash = OpenIDConnect.at_hash("dNZX1hEZ9wBCzNL40Upu646bdzQA", Algorithm.Ed448);
    assertEquals(hash,
        "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM");
  }

  @Test
  public void noProvider_cHashEd448_usesBundled() {
    // Use case: With every capable provider removed, the authorization code hash still has the expected value.
    removeAllShake256Providers();
    SHAKE256.resetProviderCacheForTesting();
    String hash = OpenIDConnect.c_hash("dNZX1hEZ9wBCzNL40Upu646bdzQA", Algorithm.Ed448);
    assertEquals(hash,
        "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM");
  }

  @Test
  public void threadSafety_singleDecisionUnderConcurrency() throws Exception {
    // Use case: Concurrent first calls all return the same digest and leave one stable provider decision cached.
    SHAKE256.resetProviderCacheForTesting();
    final byte[] input = "thread-safety-input".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    final int threads = 16;
    final CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      // Start every thread on the same first call.
      Future<byte[]>[] futures = new Future[threads];
      for (int i = 0; i < threads; i++) {
        futures[i] = pool.submit(() -> {
          start.await();
          return SHAKE256.digest(input, 57);
        });
      }
      start.countDown();

      // Every thread returns the same bytes.
      byte[] reference = futures[0].get(10, TimeUnit.SECONDS);
      for (int i = 1; i < threads; i++) {
        byte[] r = futures[i].get(10, TimeUnit.SECONDS);
        assertEquals(r, reference, "thread " + i + " produced different bytes");
      }
    } finally {
      pool.shutdownNow();
    }
    // The cached decision is a provider or none, depending on what the environment registers.
    String name = SHAKE256.cachedProviderNameForTesting();
    assertTrue(name == null || !name.isEmpty(),
        "cache must be a single, stable decision");
  }

  // ----------------------------------------------------------------------

  private void removeAllShake256Providers() {
    for (Provider p : Security.getProviders()) {
      try {
        MessageDigest md = MessageDigest.getInstance("SHAKE256", p);
        if (md != null) {
          Security.removeProvider(p.getName());
        }
      } catch (Exception ignore) {
      }
    }
  }

  /**
   * Returns all-zeros for any digest length; will fail the KAT self-test.
   */
  public static final class BrokenShakeMessageDigest extends MessageDigest {
    public BrokenShakeMessageDigest() {
      super("SHAKE256");
    }

    @Override
    protected byte[] engineDigest() {
      return new byte[64];
    }

    @Override
    protected int engineDigest(byte[] buf, int offset, int len) {
      for (int i = 0; i < len; i++) {
        buf[offset + i] = 0;
      }
      return len;
    }

    @Override
    protected int engineGetDigestLength() {
      return 0;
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
   * Test-only Provider that registers SHAKE256 returning all-zero bytes.
   */
  private static final class BrokenShakeProvider extends Provider {
    BrokenShakeProvider() {
      super("BrokenShakeOIDC", "1.0", "Test-only broken SHAKE256 provider");
      put("MessageDigest.SHAKE256", BrokenShakeMessageDigest.class.getName());
    }
  }
}
