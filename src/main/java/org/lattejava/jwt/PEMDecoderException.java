/*
 * Copyright (c) 2018-2019, FusionAuth, All Rights Reserved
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
 * Thrown when a PEM-encoded key or certificate cannot be read or decoded.
 *
 * @author Daniel DeGroff
 */
public class PEMDecoderException extends RuntimeException {
  /**
   * Create an exception with the given message and cause.
   *
   * @param message The exception message.
   * @param cause   The underlying cause.
   */
  public PEMDecoderException(String message, Throwable cause) {
    super(message, cause);
  }

  /**
   * Create an exception with the given message.
   *
   * @param message The exception message.
   */
  public PEMDecoderException(String message) {
    super(message);
  }

  /**
   * Create an exception with the given cause.
   *
   * @param cause The underlying cause.
   */
  public PEMDecoderException(Throwable cause) {
    super(cause);
  }
}
