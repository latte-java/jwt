/*
 * Copyright (c) 2016-2026, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.algorithm.hmac;

import java.nio.charset.*;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.Signer;

/**
 * HMAC-based {@link Signer} for the {@code HS256} / {@code HS384} / {@code HS512} JWA algorithms (RFC 7518 §3.2).
 *
 * <p>The JCA algorithm name and {@link SecretKeySpec} are cached at construction so {@link #sign(byte[]...)} skips
 * the per-call allocation and the redundant defensive copy of the secret. The {@link Mac} instance itself is also
 * initialized once in the constructor and reused across calls; {@link Mac} is not thread-safe, so
 * {@link #sign(byte[]...)} synchronizes on it. Uncontended monitors are inexpensive on modern HotSpot; under heavy contention
 * on a single shared signer, the lock will become a contention point, in which case callers can construct one signer per
 * thread or per partition.</p>
 *
 * @author Daniel DeGroff
 */
public class HMACSigner implements Signer {
  private final Algorithm algorithm;
  private final String kid;
  private final Mac mac;

  private HMACSigner(Algorithm algorithm, byte[] secret, String kid) {
    Objects.requireNonNull(algorithm);
    Objects.requireNonNull(secret);
    HMACFamily.assertMinimumSecretLength(algorithm, secret);

    this.algorithm = algorithm;
    String jcaAlgorithm = HMACFamily.toJCA(algorithm);
    SecretKeySpec keySpec = new SecretKeySpec(secret, jcaAlgorithm);
    this.kid = kid;
    try {
      this.mac = Mac.getInstance(jcaAlgorithm);
      this.mac.init(keySpec);
    } catch (NoSuchAlgorithmException | InvalidKeyException e) {
      throw new JWTSigningException("An unexpected exception occurred when initializing HMAC for [" + jcaAlgorithm + "]", e);
    }
  }

  private HMACSigner(Algorithm algorithm, String secret, String kid) {
    this(algorithm, secret == null ? null : secret.getBytes(StandardCharsets.UTF_8), kid);
  }

  /**
   * Build an {@code HS256} signer for the given shared secret bytes.
   *
   * @param secret The shared secret bytes.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 32 bytes.
   */
  public static HMACSigner newSHA256Signer(byte[] secret) {
    return new HMACSigner(Algorithm.HS256, secret, null);
  }

  /**
   * Build an {@code HS256} signer for the given shared secret string.
   *
   * @param secret The shared secret, which is encoded as UTF-8.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 32 bytes.
   */
  public static HMACSigner newSHA256Signer(String secret) {
    return new HMACSigner(Algorithm.HS256, secret, null);
  }

  /**
   * Build an {@code HS256} signer for the given shared secret bytes.
   *
   * @param secret The shared secret bytes.
   * @param kid    The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 32 bytes.
   */
  public static HMACSigner newSHA256Signer(byte[] secret, String kid) {
    return new HMACSigner(Algorithm.HS256, secret, kid);
  }

  /**
   * Build an {@code HS256} signer for the given shared secret string.
   *
   * @param secret The shared secret, which is encoded as UTF-8.
   * @param kid    The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 32 bytes.
   */
  public static HMACSigner newSHA256Signer(String secret, String kid) {
    return new HMACSigner(Algorithm.HS256, secret, kid);
  }

  /**
   * Build an {@code HS384} signer for the given shared secret bytes.
   *
   * @param secret The shared secret bytes.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 48 bytes.
   */
  public static HMACSigner newSHA384Signer(byte[] secret) {
    return new HMACSigner(Algorithm.HS384, secret, null);
  }

  /**
   * Build an {@code HS384} signer for the given shared secret string.
   *
   * @param secret The shared secret, which is encoded as UTF-8.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 48 bytes.
   */
  public static HMACSigner newSHA384Signer(String secret) {
    return new HMACSigner(Algorithm.HS384, secret, null);
  }

  /**
   * Build an {@code HS384} signer for the given shared secret bytes.
   *
   * @param secret The shared secret bytes.
   * @param kid    The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 48 bytes.
   */
  public static HMACSigner newSHA384Signer(byte[] secret, String kid) {
    return new HMACSigner(Algorithm.HS384, secret, kid);
  }

  /**
   * Build an {@code HS384} signer for the given shared secret string.
   *
   * @param secret The shared secret, which is encoded as UTF-8.
   * @param kid    The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 48 bytes.
   */
  public static HMACSigner newSHA384Signer(String secret, String kid) {
    return new HMACSigner(Algorithm.HS384, secret, kid);
  }

  /**
   * Build an {@code HS512} signer for the given shared secret bytes.
   *
   * @param secret The shared secret bytes.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 64 bytes.
   */
  public static HMACSigner newSHA512Signer(byte[] secret) {
    return new HMACSigner(Algorithm.HS512, secret, null);
  }

  /**
   * Build an {@code HS512} signer for the given shared secret string.
   *
   * @param secret The shared secret, which is encoded as UTF-8.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 64 bytes.
   */
  public static HMACSigner newSHA512Signer(String secret) {
    return new HMACSigner(Algorithm.HS512, secret, null);
  }

  /**
   * Build an {@code HS512} signer for the given shared secret bytes.
   *
   * @param secret The shared secret bytes.
   * @param kid    The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 64 bytes.
   */
  public static HMACSigner newSHA512Signer(byte[] secret, String kid) {
    return new HMACSigner(Algorithm.HS512, secret, kid);
  }

  /**
   * Build an {@code HS512} signer for the given shared secret string.
   *
   * @param secret The shared secret, which is encoded as UTF-8.
   * @param kid    The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyLengthException If the secret is shorter than 64 bytes.
   */
  public static HMACSigner newSHA512Signer(String secret, String kid) {
    return new HMACSigner(Algorithm.HS512, secret, kid);
  }

  @Override
  public Algorithm algorithm() {
    return algorithm;
  }

  @Override
  public String kid() {
    return kid;
  }

  @Override
  public byte[] sign(byte[]... segments) {
    Objects.requireNonNull(segments);
    // Validate segments before touching the Mac. A null mid-array would otherwise throw after some segments had
    // already been update()'d, leaving the Mac in a partially-fed state that poisons the next caller's signature.
    for (byte[] segment : segments) {
      Objects.requireNonNull(segment, "segment");
    }

    // Mac.doFinal implicitly resets the Mac so the same instance is reusable across calls.
    // The full update / doFinal sequence MUST be atomic — a second thread interleaving updates between ours would
    // splice its bytes into our MAC computation with no exception thrown. Synchronize because Mac is not thread-safe.
    synchronized (mac) {
      for (byte[] segment : segments) {
        mac.update(segment);
      }

      return mac.doFinal();
    }
  }
}
