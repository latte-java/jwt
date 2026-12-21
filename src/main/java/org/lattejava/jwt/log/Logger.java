/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.log;

/**
 * A small logging interface used by latte-jwt internals (notably {@code JWKS}). Removes any compile-time coupling to a
 * specific logging framework like SLF4J or JUL.
 *
 * <p>Shape mirrors {@code org.lattejava.http.log.Logger} with one
 * intentional addition: a {@code warn} level. Integrators that wrap a single SLF4J/JUL adapter for both libraries map
 * {@code warn} to the underlying framework's {@code WARNING}.</p>
 */
public interface Logger {
  /**
   * Logs a message at the {@link Level#Debug} level.
   *
   * @param message the message.
   */
  void debug(String message);

  /**
   * Logs a message with values at the {@link Level#Debug} level. The implementation defines how the values are placed
   * in the message.
   *
   * @param message the message.
   * @param values  the values for the message.
   */
  void debug(String message, Object... values);

  /**
   * Logs a message and an exception at the {@link Level#Debug} level.
   *
   * @param message   the message.
   * @param throwable the exception to log with the message.
   */
  void debug(String message, Throwable throwable);

  /**
   * Logs a message at the {@link Level#Error} level.
   *
   * @param message the message.
   */
  void error(String message);

  /**
   * Logs a message and an exception at the {@link Level#Error} level.
   *
   * @param message   the message.
   * @param throwable the exception to log with the message.
   */
  void error(String message, Throwable throwable);

  /**
   * Logs a message at the {@link Level#Info} level.
   *
   * @param message the message.
   */
  void info(String message);

  /**
   * Logs a message with values at the {@link Level#Info} level. The implementation defines how the values are placed in
   * the message.
   *
   * @param message the message.
   * @param values  the values for the message.
   */
  void info(String message, Object... values);

  /**
   * Reports whether this logger writes {@link Level#Debug} events.
   *
   * @return true if the Debug level is enabled.
   */
  boolean isDebugEnabled();

  /**
   * Reports whether this logger writes events of the given level.
   *
   * @param level the level to check.
   * @return true if the level is enabled.
   */
  default boolean isEnabledForLevel(Level level) {
    return switch (level) {
      case Trace -> isTraceEnabled();
      case Debug -> isDebugEnabled();
      case Info -> isInfoEnabled();
      case Warn -> isWarnEnabled();
      case Error -> isErrorEnabled();
    };
  }

  /**
   * Reports whether this logger writes {@link Level#Error} events.
   *
   * @return true if the Error level is enabled.
   */
  boolean isErrorEnabled();

  /**
   * Reports whether this logger writes {@link Level#Info} events.
   *
   * @return true if the Info level is enabled.
   */
  boolean isInfoEnabled();

  /**
   * Reports whether this logger writes {@link Level#Trace} events.
   *
   * @return true if the Trace level is enabled.
   */
  boolean isTraceEnabled();

  /**
   * Reports whether this logger writes {@link Level#Warn} events.
   *
   * @return true if the Warn level is enabled.
   */
  boolean isWarnEnabled();

  /**
   * Sets the level of this logger. Optional; implementations whose level is controlled by the underlying framework may
   * treat this as a no-op.
   *
   * @param level the new level
   */
  void setLevel(Level level);

  /**
   * Logs a message at the {@link Level#Trace} level.
   *
   * @param message the message.
   */
  void trace(String message);

  /**
   * Logs a message with values at the {@link Level#Trace} level. The implementation defines how the values are placed
   * in the message.
   *
   * @param message the message.
   * @param values  the values for the message.
   */
  void trace(String message, Object... values);

  /**
   * Logs a message at the {@link Level#Warn} level.
   *
   * @param message the message.
   */
  void warn(String message);

  /**
   * Logs a message with values at the {@link Level#Warn} level. The implementation defines how the values are placed in
   * the message.
   *
   * @param message the message.
   * @param values  the values for the message.
   */
  void warn(String message, Object... values);

  /**
   * Logs a message and an exception at the {@link Level#Warn} level.
   *
   * @param message   the message.
   * @param throwable the exception to log with the message.
   */
  void warn(String message, Throwable throwable);
}
