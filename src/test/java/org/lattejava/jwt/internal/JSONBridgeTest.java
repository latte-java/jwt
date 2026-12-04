/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.io.*;
import java.nio.charset.*;
import java.util.*;

import org.lattejava.jwt.*;
// Not redundant with the wildcard above: this test's own package has a generated JSONProcessingException, which an
// unqualified name would resolve to instead. JSONBridge throws the org.lattejava.jwt one.
import org.lattejava.jwt.JSONProcessingException;
import org.testng.annotations.*;

import static org.testng.Assert.*;

public class JSONBridgeTest extends BaseTest {
  @Test
  public void parse_enforces_array_element_cap() {
    // Use case: array cap from FetchLimits is honoured -- too many elements raises JSONProcessingException.
    StringBuilder sb = new StringBuilder("""
        {"keys":[""");
    for (int i = 0; i < 5; i++) {
      if (i > 0) sb.append(',');
      sb.append("{}");
    }
    sb.append("]}");
    FetchLimits tight = FetchLimits.builder().maxArrayElements(3).build();
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(stream(sb.toString()), tight));
  }

  @Test
  public void parse_enforces_nesting_depth_cap() {
    // Use case: nesting depth cap from FetchLimits is honoured -- too deep raises JSONProcessingException.
    String deep = """
        {
          "a": {
            "b": {
              "c": {
                "d": {}
              }
            }
          }
        }""";
    FetchLimits tight = FetchLimits.builder().maxNestingDepth(2).build();
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(stream(deep), tight));
  }

  @Test
  public void parse_rejects_duplicate_keys_by_default() {
    // Use case: default FetchLimits disallows duplicate JSON keys.
    String dup = """
        {
          "k": 1,
          "k": 2
        }""";
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(stream(dup), FetchLimits.defaults()));
  }

  @Test
  public void parse_returns_top_level_object() {
    // Use case: valid JSON object is parsed and values are accessible by key.
    Map<String, Object> map = JSONBridge.parse(stream("""
        {
          "k": "v",
          "n": 3
        }"""), FetchLimits.defaults());
    assertEquals(map.get("k"), "v");
    assertEquals(((Number) map.get("n")).intValue(), 3);
  }

  @Test
  public void parse_wraps_io_exception() {
    // Use case: an IOException thrown by the InputStream during drain is wrapped in JSONProcessingException.
    InputStream broken = new InputStream() {
      @Override
      public int read() throws IOException {
        throw new IOException("simulated");
      }

      @Override
      public int read(byte[] b, int off, int len) throws IOException {
        throw new IOException("simulated");
      }
    };
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(broken, FetchLimits.defaults()));
  }

  private ByteArrayInputStream stream(String s) {
    return new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8));
  }
}
