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
  public JSONProcessingException(String message) {
    super(message);
  }

  public JSONProcessingException(String message, Throwable cause) {
    super(message, cause);
  }

  public JSONProcessingException(Throwable cause) {
    super(cause == null ? null : cause.getMessage(), cause);
  }
}
