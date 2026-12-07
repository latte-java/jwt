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
    // Use case: the array element cap in the config is honoured -- too many elements raises JSONProcessingException.
    StringBuilder sb = new StringBuilder("""
        {"keys":[""");
    for (int i = 0; i < 5; i++) {
      if (i > 0) sb.append(',');
      sb.append("{}");
    }
    sb.append("]}");
    FetchLimits tight = FetchLimits.builder().jsonParserConfig(c -> c.maxArrayElements(3)).build();
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(sb.toString()), tight.jsonParserConfig()));
  }

  @Test
  public void parse_enforces_nesting_depth_cap() {
    // Use case: the nesting depth cap in the config is honoured -- too deep raises JSONProcessingException.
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
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(deep), tight.jsonParserConfig()));
  }

  @Test
  public void parse_rejects_duplicate_keys_by_default() {
    // Use case: the default caps disallow duplicate JSON keys.
    String dup = """
        {
          "k": 1,
          "k": 2
        }""";
    assertThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(dup)));
  }

  @Test
  public void parse_returns_top_level_object() {
    // Use case: valid JSON object is parsed and values are accessible by key.
    Map<String, Object> map = JSONBridge.parse(bytes("""
        {
          "k": "v",
          "n": 3
        }"""));
    assertEquals(map.get("k"), "v");
    assertEquals(((Number) map.get("n")).intValue(), 3);
  }

  @Test
  public void drain_wraps_io_exception() {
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
    assertThrows(JSONProcessingException.class, () -> JSONBridge.drain(broken));
  }

  @Test
  public void parse_failure_chains_the_cause_and_sanitizes_the_message() {
    // Use case: A parse failure reaches the caller as the public exception with the runtime's exception as its
    // cause, and control characters from the document are stripped from the message.
    String dup = """
        {
          "a\\u0007b": 1,
          "a\\u0007b": 2
        }""";
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.parse(bytes(dup)));
    assertNotNull(e.getCause());
    assertTrue(e.getMessage().contains("a?b"), e.getMessage());
    assertFalse(e.getMessage().contains("\u0007"), e.getMessage());
  }

  @Test
  public void write_rejects_a_value_that_is_not_JSON() {
    // Use case: Writing a map that holds a value with no JSON form fails with the public exception and its cause.
    JSONProcessingException e = expectThrows(JSONProcessingException.class, () -> JSONBridge.write(Map.of("a", new Object())));
    assertNotNull(e.getCause());
  }

  private byte[] bytes(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }
}
