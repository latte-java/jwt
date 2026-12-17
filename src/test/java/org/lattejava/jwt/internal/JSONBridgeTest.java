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
  public void drain_wraps_io_exception() {
    // Use case: A read failure on the stream surfaces as the public JSON exception with the I/O failure as its cause.
    IOException failure = new IOException("simulated");
    InputStream broken = new InputStream() {
      @Override
      public int read() throws IOException {
        throw failure;
      }

      @Override
      public int read(byte[] b, int off, int len) throws IOException {
        throw failure;
      }
    };
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.drain(broken));
    assertEquals(e.getMessage(), "Failed to read response stream");
    assertSame(e.getCause(), failure);
  }

  @Test
  public void parse_enforces_array_element_cap() {
    // Use case: An array with more elements than the fetch limits allow fails the parse with the public exception and
    // its cause.
    StringBuilder sb = new StringBuilder("""
        {"keys":[""");
    for (int i = 0; i < 5; i++) {
      if (i > 0) sb.append(',');
      sb.append("{}");
    }
    sb.append("]}");
    FetchLimits tight = FetchLimits.builder().jsonParserConfig(c -> c.maxArrayElements(3)).build();
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(sb.toString()), tight.jsonParserConfig()));
    assertNotNull(e.getCause());
  }

  @Test
  public void parse_enforces_nesting_depth_cap() {
    // Use case: A document nested deeper than the fetch limits allow fails the parse with the public exception and its
    // cause.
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
    FetchLimits tight = FetchLimits.builder().jsonParserConfig(c -> c.maxNestingDepth(2)).build();
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(deep), tight.jsonParserConfig()));
    assertNotNull(e.getCause());
  }

  @Test
  public void parse_rejects_duplicate_keys_by_default() {
    // Use case: A document with a repeated member fails the parse under the default caps.
    String dup = """
        {
          "k": 1,
          "k": 2
        }""";
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(dup)));
    assertNotNull(e.getCause());
  }

  @Test
  public void parse_returns_top_level_object() {
    // Use case: A valid JSON object is returned as a map of its members.
    Map<String, Object> map = JSONBridge.parse(bytes("""
        {
          "k": "v",
          "n": 3
        }"""));
    assertEquals(map.get("k"), "v");
    assertEquals(((Number) map.get("n")).intValue(), 3);
  }

  @Test
  public void parse_failure_chains_the_cause_and_sanitizes_the_message() {
    // Use case: A parse failure reaches the caller as the public exception with the runtime's exception as its
    // cause, and a control character from the document reaches the message only as an escape.
    String dup = """
        {
          "a\\u0007b": 1,
          "a\\u0007b": 2
        }""";
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(dup)));
    assertNotNull(e.getCause());
    assertTrue(e.getMessage().contains("a\\u0007b"), e.getMessage());
    assertFalse(e.getMessage().contains("\u0007"), e.getMessage());
  }

  @Test
  public void write_rejects_a_value_that_is_not_JSON() {
    // Use case: Writing a map that holds a value with no JSON form fails with the public exception and its cause.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.write(Map.of("a", new Object())));
    assertNotNull(e.getCause());
  }

  @Test
  public void write_returns_the_members_in_map_order() {
    // Use case: A map is written as compact JSON with its members in iteration order.
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("k", "v");
    map.put("n", 3);
    map.put("list", List.of(true));

    assertEquals(JSONBridge.write(map), """
        {"k":"v","n":3,"list":[true]}""");
  }

  private byte[] bytes(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }
}
