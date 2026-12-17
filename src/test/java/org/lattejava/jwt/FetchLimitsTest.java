/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.function.*;

import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.lattejava.jwt.json.JSONParserConfig;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class FetchLimitsTest extends BaseTest {
  @Test
  public void builder_allows_zero_redirects() {
    // Use case: The smallest redirect limit, which disables redirect following, is accepted.
    FetchLimits limits = FetchLimits.builder().maxRedirects(0).build();
    assertEquals(limits.maxRedirects(), 0);
  }

  @Test
  public void builder_allows_the_smallest_response_size() {
    // Use case: The smallest positive response size limit is accepted.
    FetchLimits limits = FetchLimits.builder().maxResponseBytes(1).build();
    assertEquals(limits.maxResponseBytes(), 1);
  }

  @Test
  public void builder_is_reusable() {
    // Use case: A builder changed after a build produces second limits without altering the first.
    FetchLimits.Builder b = FetchLimits.builder().maxResponseBytes(1000);
    FetchLimits a = b.build();
    FetchLimits c = b.maxResponseBytes(2000).build();
    assertEquals(a.maxResponseBytes(), 1000);
    assertEquals(c.maxResponseBytes(), 2000);
  }

  @Test
  public void builder_overrides_each_field() {
    // Use case: Every limit set on the builder, including each parse cap set through the customizer, is returned by the
    // built limits.
    FetchLimits limits = FetchLimits.builder()
                                    .allowCrossOriginRedirects(true)
                                    .jsonParserConfig(c -> c.maxArrayElements(100)
                                                            .maxNestingDepth(8)
                                                            .maxNumberLength(500)
                                                            .maxObjectMembers(50))
                                    .maxRedirects(7)
                                    .maxResponseBytes(2048)
                                    .build();
    assertTrue(limits.allowCrossOriginRedirects());
    assertEquals(limits.jsonParserConfig().maxArrayElements(), 100);
    assertEquals(limits.jsonParserConfig().maxNestingDepth(), 8);
    assertEquals(limits.jsonParserConfig().maxNumberLength(), 500);
    assertEquals(limits.jsonParserConfig().maxObjectMembers(), 50);
    assertEquals(limits.maxRedirects(), 7);
    assertEquals(limits.maxResponseBytes(), 2048);
  }

  @Test
  public void builder_rejects_a_duplicate_key_policy_other_than_REJECT() {
    // Use case: Duplicate JSON keys are always rejected, so a customizer that changes the policy fails when the
    // builder method is called.
    for (DuplicateKeyPolicy policy : new DuplicateKeyPolicy[]{DuplicateKeyPolicy.KEEP_FIRST, DuplicateKeyPolicy.KEEP_LAST}) {
      assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().jsonParserConfig(c -> c.duplicateKeyPolicy(policy)));
    }
  }

  @Test
  public void builder_rejects_negative_redirects() {
    // Use case: A negative redirect limit is rejected when it is set.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxRedirects(-1));
    assertEquals(e.getMessage(), "maxRedirects must be >= 0 but found [-1]");
  }

  @Test
  public void builder_rejects_null_jsonParserConfig_customizer() {
    // Use case: A null customizer is rejected when it is set, not at the first fetch.
    NullPointerException e = expectThrows(NullPointerException.class, () -> FetchLimits.builder().jsonParserConfig(null));
    assertEquals(e.getMessage(), "customizer");
  }

  @Test(dataProvider = "invalidParseCaps")
  public void builder_rejects_zero_or_negative_parse_caps(Consumer<JSONParserConfig.Builder> customizer) {
    // Use case: A parse cap that is zero or negative is rejected when the customizer is applied, not at the first
    // fetch.
    expectThrows(IllegalArgumentException.class, () -> FetchLimits.builder().jsonParserConfig(customizer));
  }

  @Test(dataProvider = "invalidResponseSizes")
  public void builder_rejects_zero_or_negative_numeric_limits(int size) {
    // Use case: A response size limit that is zero or negative is rejected when it is set, since the cap cannot be
    // disabled.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxResponseBytes(size));
    assertEquals(e.getMessage(), "maxResponseBytes must be > 0 but found [" + size + "] (the response cap cannot be disabled)");
  }

  @Test
  public void changing_one_cap_keeps_the_other_hardened_defaults() {
    // Use case: A customizer that changes one parse cap leaves the others at this library's hardened defaults.
    FetchLimits limits = FetchLimits.builder().jsonParserConfig(c -> c.maxNumberLength(2000)).build();
    assertEquals(limits.jsonParserConfig().maxNumberLength(), 2000);
    assertEquals(limits.jsonParserConfig().maxNestingDepth(), 16);
    assertEquals(limits.jsonParserConfig().duplicateKeyPolicy(), DuplicateKeyPolicy.REJECT);
  }

  @Test
  public void defaults_match_documented_values() {
    // Use case: The default limits carry the documented response, redirect and parse caps and reject duplicate keys.
    FetchLimits d = FetchLimits.defaults();
    assertEquals(d.maxResponseBytes(), 1024 * 1024);
    assertEquals(d.maxRedirects(), 3);
    assertEquals(d.jsonParserConfig().maxNestingDepth(), 16);
    assertEquals(d.jsonParserConfig().maxNumberLength(), 1000);
    assertEquals(d.jsonParserConfig().maxObjectMembers(), 1000);
    assertEquals(d.jsonParserConfig().maxArrayElements(), 10000);
    assertEquals(d.jsonParserConfig().duplicateKeyPolicy(), DuplicateKeyPolicy.REJECT);
    assertFalse(d.allowCrossOriginRedirects());
  }

  @Test
  public void defaults_returns_singleton() {
    // Use case: The default limits are one shared instance.
    assertSame(FetchLimits.defaults(), FetchLimits.defaults());
  }

  /** A customizer that sets one parse cap to zero or to a negative value. */
  @DataProvider(name = "invalidParseCaps")
  public Object[][] invalidParseCaps() {
    return new Object[][]{
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxArrayElements(0)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxArrayElements(-1)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxNestingDepth(0)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxNestingDepth(-1)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxNumberLength(0)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxNumberLength(-1)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxObjectMembers(0)},
        {(Consumer<JSONParserConfig.Builder>) c -> c.maxObjectMembers(-1)}
    };
  }

  @DataProvider(name = "invalidResponseSizes")
  public Object[][] invalidResponseSizes() {
    return new Object[][]{{0}, {-1}};
  }
}
