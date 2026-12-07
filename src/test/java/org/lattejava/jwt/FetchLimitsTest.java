/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class FetchLimitsTest extends BaseTest {
  @Test
  public void builder_allows_zero_redirects() {
    // Use case: zero disables redirect following -- explicitly permitted.
    FetchLimits limits = FetchLimits.builder().maxRedirects(0).build();
    assertEquals(limits.maxRedirects(), 0);
  }

  @Test
  public void builder_is_reusable() {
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
                                    .jsonParserConfig(c -> c.duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_FIRST)
                                                            .maxArrayElements(100)
                                                            .maxNestingDepth(8)
                                                            .maxNumberLength(500)
                                                            .maxObjectMembers(50))
                                    .maxRedirects(7)
                                    .maxResponseBytes(2048)
                                    .build();
    assertTrue(limits.allowCrossOriginRedirects());
    assertEquals(limits.jsonParserConfig().duplicateKeyPolicy(), DuplicateKeyPolicy.KEEP_FIRST);
    assertEquals(limits.jsonParserConfig().maxArrayElements(), 100);
    assertEquals(limits.jsonParserConfig().maxNestingDepth(), 8);
    assertEquals(limits.jsonParserConfig().maxNumberLength(), 500);
    assertEquals(limits.jsonParserConfig().maxObjectMembers(), 50);
    assertEquals(limits.maxRedirects(), 7);
    assertEquals(limits.maxResponseBytes(), 2048);
  }

  @Test
  public void builder_rejects_negative_redirects() {
    // Use case: A negative redirect limit is rejected when it is set.
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxRedirects(-1));
  }

  @Test
  public void builder_rejects_null_jsonParserConfig_customizer() {
    // Use case: A null customizer is rejected when it is set, not at the first fetch.
    assertThrows(NullPointerException.class, () -> FetchLimits.builder().jsonParserConfig(null));
  }

  @Test
  public void builder_rejects_zero_or_negative_numeric_limits() {
    // Use case: A response size limit or parse cap that is zero or negative is rejected when it is set.
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxResponseBytes(0));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxResponseBytes(-1));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().jsonParserConfig(c -> c.maxNestingDepth(0)));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().jsonParserConfig(c -> c.maxNumberLength(0)));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().jsonParserConfig(c -> c.maxObjectMembers(0)));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().jsonParserConfig(c -> c.maxArrayElements(0)));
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
    assertSame(FetchLimits.defaults(), FetchLimits.defaults());
  }
}
