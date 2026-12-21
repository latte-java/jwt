/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.log;

/**
 * Severity levels for {@link Logger} events. Constants are ordered from most-verbose to least-verbose:
 * {@code Trace < Debug < Info < Warn < Error}.
 */
public enum Level {
  /**
   * The most verbose level, for fine-grained diagnostic events.
   */
  Trace,
  /**
   * Diagnostic events that help when debugging.
   */
  Debug,
  /**
   * Informational events that report normal operation.
   */
  Info,
  /**
   * Events that report a problem the library recovered from.
   */
  Warn,
  /**
   * The least verbose level, for failures.
   */
  Error
}
