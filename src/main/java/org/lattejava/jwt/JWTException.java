/*
 * Copyright (c) 2016, FusionAuth, All Rights Reserved
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific
 * language governing permissions and limitations under the License.
 */

package org.lattejava.jwt;

/**
 * Base JWT Exception
 *
 * @author Daniel DeGroff
 */
public class JWTException extends RuntimeException {
  /**
   * Create an exception with no message and no cause.
   */
  public JWTException() {
  }

  /**
   * Create an exception with the given message.
   *
   * @param message The exception message.
   */
  public JWTException(String message) {
    super(message);
  }

  /**
   * Create an exception with the given message and cause.
   *
   * @param message The exception message.
   * @param cause   The underlying cause.
   */
  public JWTException(String message, Throwable cause) {
    super(message, cause);
  }
}
