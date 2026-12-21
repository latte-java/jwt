/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

/**
 * Thrown when JSON serialization or deserialization fails: the input is not well-formed JSON, is not a JSON object,
 * exceeds a parse cap, or a value cannot be written as JSON. The encoder and decoder propagate these directly.
 *
 * @author Daniel DeGroff
 */
public class JSONProcessingException extends JWTException {
  /**
   * Create an exception with the given message.
   *
   * @param message The exception message.
   */
  public JSONProcessingException(String message) {
    super(message);
  }

  /**
   * Create an exception with the given message and cause.
   *
   * @param message The exception message.
   * @param cause   The underlying cause.
   */
  public JSONProcessingException(String message, Throwable cause) {
    super(message, cause);
  }

  /**
   * Create an exception with the given cause. The message is taken from the cause.
   *
   * @param cause The underlying cause, which may be null.
   */
  public JSONProcessingException(Throwable cause) {
    super(cause == null ? null : cause.getMessage(), cause);
  }
}
