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
 * The JWT has a valid signature but the JWT is expired. It is not trustworthy.
 * <p>
 * Carries the {@code exp} claim, the clock reading used for the check, and the applied clock skew so consumers
 * diagnosing clock-sync issues can read the numbers directly instead of parsing them out of a message. Any of the three
 * may be {@code null} if the exception was thrown without diagnostic context.
 *
 * @author Daniel DeGroff
 */
public class JWTExpiredException extends JWTException {
  /**
   * The clock skew applied to the check, or {@code null}.
   */
  private final Duration clockSkew;
  /**
   * The {@code exp} claim of the JWT, or {@code null}.
   */
  private final Instant expiration;
  /**
   * The clock reading used for the check, or {@code null}.
   */
  private final Instant now;

  /**
   * Create an exception with the values used for the {@code exp} check.
   *
   * @param expiration The {@code exp} claim of the JWT, which may be null.
   * @param now        The clock reading used for the check, which may be null.
   * @param clockSkew  The clock skew applied to the check, which may be null.
   */
  public JWTExpiredException(Instant expiration, Instant now, Duration clockSkew) {
    this.expiration = expiration;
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
   * Returns the {@code exp} claim of the JWT.
   *
   * @return The {@code exp} claim, or {@code null}.
   */
  public Instant getExpiration() {
    return expiration;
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
