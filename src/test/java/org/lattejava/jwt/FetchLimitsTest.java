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
    FetchLimits limits = FetchLimits.builder()
                                    .allowCrossOriginRedirects(true)
                                    .duplicateKeyPolicy(DuplicateKeyPolicy.KEEP_FIRST)
                                    .maxArrayElements(100)
                                    .maxNestingDepth(8)
                                    .maxNumberLength(500)
                                    .maxObjectMembers(50)
                                    .maxRedirects(7)
                                    .maxResponseBytes(2048)
                                    .build();
    assertTrue(limits.allowCrossOriginRedirects());
    assertEquals(limits.duplicateKeyPolicy(), DuplicateKeyPolicy.KEEP_FIRST);
    assertEquals(limits.maxArrayElements(), 100);
    assertEquals(limits.maxNestingDepth(), 8);
    assertEquals(limits.maxNumberLength(), 500);
    assertEquals(limits.maxObjectMembers(), 50);
    assertEquals(limits.maxRedirects(), 7);
    assertEquals(limits.maxResponseBytes(), 2048);
  }

  @Test
  public void builder_rejects_negative_redirects() {
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxRedirects(-1));
  }

  @Test
  public void builder_rejects_null_duplicateKeyPolicy() {
    assertThrows(NullPointerException.class, () -> FetchLimits.builder().duplicateKeyPolicy(null));
  }

  @Test
  public void builder_rejects_zero_or_negative_numeric_limits() {
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxResponseBytes(0));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxResponseBytes(-1));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxNestingDepth(0));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxNumberLength(0));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxObjectMembers(0));
    assertThrows(IllegalArgumentException.class, () -> FetchLimits.builder().maxArrayElements(0));
  }

  @Test
  public void defaults_match_documented_values() {
    FetchLimits d = FetchLimits.defaults();
    assertEquals(d.maxResponseBytes(), 1024 * 1024);
    assertEquals(d.maxRedirects(), 3);
    assertEquals(d.maxNestingDepth(), 16);
    assertEquals(d.maxNumberLength(), 1000);
    assertEquals(d.maxObjectMembers(), 1000);
    assertEquals(d.maxArrayElements(), 10000);
    assertEquals(d.duplicateKeyPolicy(), DuplicateKeyPolicy.REJECT);
    assertFalse(d.allowCrossOriginRedirects());
  }

  @Test
  public void defaults_returns_singleton() {
    assertSame(FetchLimits.defaults(), FetchLimits.defaults());
  }
}
