/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.mldsa;

import java.security.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.Signer;
import org.lattejava.jwt.internal.*;

/**
 * ML-DSA {@link Signer} for the {@code ML-DSA-44} / {@code ML-DSA-65} / {@code ML-DSA-87} JWS algorithms (FIPS 204,
 * RFC 9964).
 *
 * <p>The JWA algorithm is derived from the key's parameter set at construction. Signatures use pure ML-DSA with an
 * empty context string, as RFC 9964 §2 requires; HashML-DSA is not used. Each call to {@link #sign(byte[]...)} obtains
 * a fresh {@link Signature} instance ({@link Signature} is not thread-safe).</p>
 *
 * <p>ML-DSA requires a JCA provider that implements FIPS 204, such as the JDK's {@code SUN} provider on JDK 24 and
 * later.</p>
 *
 * @author Daniel DeGroff
 */
public class MLDSASigner implements Signer {
  private final Algorithm algorithm;
  private final String kid;
  private final PrivateKey privateKey;

  private MLDSASigner(PrivateKey privateKey, Algorithm requested, String kid) {
    Objects.requireNonNull(privateKey);
    this.privateKey = privateKey;
    this.algorithm = requested == null
        ? MLDSAFamily.algorithmForKey(privateKey)
        : MLDSAFamily.assertKeyMatchesAlgorithm(privateKey, requested);
    this.kid = kid;
  }

  /**
   * Build a signer for the given private key, verifying that the key's parameter set matches {@code algorithm}.
   *
   * @param algorithm  the requested algorithm
   * @param privateKey the ML-DSA private key
   * @param kid        optional Key ID (may be null)
   * @return a new signer
   * @throws InvalidKeyTypeException if the key is not an ML-DSA key for {@code algorithm}
   */
  public static MLDSASigner newSigner(Algorithm algorithm, PrivateKey privateKey, String kid) {
    Objects.requireNonNull(algorithm, "algorithm");
    return new MLDSASigner(privateKey, algorithm, kid);
  }

  /**
   * Build a signer for the given PEM-encoded private key, verifying that the key's parameter set matches
   * {@code algorithm}.
   *
   * @param algorithm     the requested algorithm
   * @param pemPrivateKey the PEM-encoded ML-DSA private key
   * @param kid           optional Key ID (may be null)
   * @return a new signer
   * @throws InvalidKeyTypeException if the key is not an ML-DSA key for {@code algorithm}
   */
  public static MLDSASigner newSigner(Algorithm algorithm, String pemPrivateKey, String kid) {
    Objects.requireNonNull(algorithm, "algorithm");
    Objects.requireNonNull(pemPrivateKey);
    return new MLDSASigner(KeyCoercion.privateFromPem(pemPrivateKey, PrivateKey.class), algorithm, kid);
  }

  /**
   * Build a signer for the given ML-DSA private key. The algorithm, {@code ML-DSA-44}, {@code ML-DSA-65} or
   * {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param privateKey The ML-DSA private key.
   * @param kid        The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSASigner newSigner(PrivateKey privateKey, String kid) {
    return new MLDSASigner(privateKey, null, kid);
  }

  /**
   * Build a signer for the given ML-DSA private key. The algorithm, {@code ML-DSA-44}, {@code ML-DSA-65} or
   * {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param privateKey The ML-DSA private key.
   * @return A new signer.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSASigner newSigner(PrivateKey privateKey) {
    return new MLDSASigner(privateKey, null, null);
  }

  /**
   * Build a signer for the given PEM-encoded ML-DSA private key. The algorithm, {@code ML-DSA-44}, {@code ML-DSA-65} or
   * {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param pemPrivateKey The PEM-encoded ML-DSA private key.
   * @param kid           The optional key ID for the {@code kid} header parameter, which may be null.
   * @return A new signer.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSASigner newSigner(String pemPrivateKey, String kid) {
    Objects.requireNonNull(pemPrivateKey);
    return new MLDSASigner(KeyCoercion.privateFromPem(pemPrivateKey, PrivateKey.class), null, kid);
  }

  /**
   * Build a signer for the given PEM-encoded ML-DSA private key. The algorithm, {@code ML-DSA-44}, {@code ML-DSA-65} or
   * {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param pemPrivateKey The PEM-encoded ML-DSA private key.
   * @return A new signer.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSASigner newSigner(String pemPrivateKey) {
    return newSigner(pemPrivateKey, null);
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
    for (byte[] segment : segments) {
      Objects.requireNonNull(segment, "segment");
    }

    try {
      // The parameter-set-specific JCA name binds the Signature to this key's parameter set; the provider default is
      // pure ML-DSA with an empty context string.
      Signature signature = Signature.getInstance(algorithm.name());
      signature.initSign(privateKey);
      for (byte[] segment : segments) {
        signature.update(segment);
      }

      return signature.sign();
    } catch (InvalidKeyException | NoSuchAlgorithmException | SignatureException e) {
      throw new JWTSigningException("An unexpected exception occurred when attempting to sign the JWT", e);
    }
  }
}
