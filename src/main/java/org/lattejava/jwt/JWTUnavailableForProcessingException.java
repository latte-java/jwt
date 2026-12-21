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

import java.time.*;

/**
 * The JWT is not yet valid. The JWT has claimed it is not valid before a time that is in the future.
 * <p>
 * Carries the {@code nbf} claim, the clock reading used for the check, and the applied clock skew so consumers
 * diagnosing clock-sync issues can read the numbers directly instead of parsing them out of a message. Any of the three
 * may be {@code null} if the exception was thrown without diagnostic context.
 *
 * @author Daniel DeGroff
 */
public class JWTUnavailableForProcessingException extends JWTException {
  /**
   * The clock skew applied to the check, or {@code null}.
   */
  private final Duration clockSkew;
  /**
   * The {@code nbf} claim of the JWT, or {@code null}.
   */
  private final Instant notBefore;
  /**
   * The clock reading used for the check, or {@code null}.
   */
  private final Instant now;

  /**
   * Create an exception with the values used for the {@code nbf} check.
   *
   * @param notBefore The {@code nbf} claim of the JWT, which may be null.
   * @param now       The clock reading used for the check, which may be null.
   * @param clockSkew The clock skew applied to the check, which may be null.
   */
  public JWTUnavailableForProcessingException(Instant notBefore, Instant now, Duration clockSkew) {
    this.notBefore = notBefore;
    this.now = now;
    this.clockSkew = clockSkew;
  }

  /**
   * Returns the clock skew applied to the check.
   *
   * @return The clock skew, or {@code null}.
   */
  public Duration getClockSkew() {
    return clockSkew;
  }

  /**
   * Returns the {@code nbf} claim of the JWT.
   *
   * @return The {@code nbf} claim, or {@code null}.
   */
  public Instant getNotBefore() {
    return notBefore;
  }

  /**
   * Returns the clock reading used for the check.
   *
   * @return The clock reading, or {@code null}.
   */
  public Instant getNow() {
    return now;
  }
}
