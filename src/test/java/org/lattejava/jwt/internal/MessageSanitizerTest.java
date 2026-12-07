/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import org.testng.annotations.*;

import static org.testng.Assert.*;

public class MessageSanitizerTest {
  @Test(dataProvider = "controlCharacters")
  public void control_characters_replaced_with_question_mark(String input, String expected) {
    // Use case: Control characters are replaced with a placeholder, so untrusted input cannot inject a line break
    // into a log, and the printable characters on either side of each control range are kept.
    assertEquals(MessageSanitizer.forMessage(input), expected);
  }

  @DataProvider(name = "controlCharacters")
  public Object[][] controlCharacters() {
    return new Object[][]{
        {"foo\r\n[ERROR]", "foo??[ERROR]"},
        {"tab\there", "tab?here"},
        // The C0 range and the first printable character after it.
        {"\u0000\u001f ", "?? "},
        // DEL and its printable neighbor.
        {"~\u007f", "~?"},
        // The C1 range and the first printable character after it.
        {"\u0080\u009f\u00a0", "??\u00a0"}
    };
  }

  @Test
  public void exactly_256_chars_unchanged() {
    // Use case: A string exactly at the length limit is returned whole, with no truncation marker.
    String input = "x".repeat(256);
    assertEquals(MessageSanitizer.forMessage(input), input);
  }

  @Test
  public void long_string_truncated_with_ellipsis() {
    // Use case: A string past the length limit, by one character or by many, is cut at the limit and marked as
    // truncated.
    assertEquals(MessageSanitizer.forMessage("x".repeat(257)), "x".repeat(256) + "...");
    assertEquals(MessageSanitizer.forMessage("x".repeat(300)), "x".repeat(256) + "...");
  }

  @Test
  public void null_returns_null() {
    // Use case: A null value passes through as null, so callers can sanitize unconditionally.
    assertNull(MessageSanitizer.forMessage(null));
  }

  @Test
  public void short_printable_string_unchanged() {
    // Use case: A short printable string, including an empty one, is returned unchanged.
    assertEquals(MessageSanitizer.forMessage("JWT"), "JWT");
    assertEquals(MessageSanitizer.forMessage(""), "");
  }
}
