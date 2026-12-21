/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.mldsa;

import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.*;

/**
 * ML-DSA {@link Verifier} for the {@code ML-DSA-44} / {@code ML-DSA-65} / {@code ML-DSA-87} JWS algorithms (FIPS 204,
 * RFC 9964).
 *
 * <p>The bound JWA algorithm is derived from the key's parameter set at construction. {@link #canVerify(Algorithm)}
 * returns true only for that exact algorithm, so a key of one parameter set cannot be used to verify a token that names
 * another. Verification uses pure ML-DSA with an empty context string, as RFC 9964 §2 requires.</p>
 *
 * <p>Each call to {@link #verify(byte[], byte[])} obtains a fresh {@link Signature} instance ({@link Signature} is not
 * thread-safe).</p>
 *
 * @author Daniel DeGroff
 */
public class MLDSAVerifier implements Verifier {
  private final Algorithm algorithm;
  private final PublicKey publicKey;
  private final int signatureLength;

  private MLDSAVerifier(PublicKey publicKey, Algorithm requested) {
    Objects.requireNonNull(publicKey);
    this.publicKey = publicKey;
    this.algorithm = requested == null
        ? MLDSAFamily.algorithmForKey(publicKey)
        : MLDSAFamily.assertKeyMatchesAlgorithm(publicKey, requested);
    this.signatureLength = MLDSAKeys.signatureLength(algorithm.name());

    // The JDK accepts an encoding with unused bits in the BIT STRING and verifies against a truncated key, so require
    // the raw key to be whole bytes of the parameter set's exact length.
    try {
      MLDSAKeys.rawPublicKey(publicKey);
    } catch (IllegalArgumentException e) {
      throw new InvalidKeyTypeException("Invalid [" + algorithm.name() + "] public key encoding", e);
    }
  }

  /**
   * Build a verifier for the given public key, verifying that the key's parameter set matches {@code algorithm}.
   *
   * @param algorithm the requested algorithm
   * @param publicKey the ML-DSA public key
   * @return a new verifier
   * @throws InvalidKeyTypeException if the key is not an ML-DSA key for {@code algorithm}
   */
  public static MLDSAVerifier newVerifier(Algorithm algorithm, PublicKey publicKey) {
    Objects.requireNonNull(algorithm, "algorithm");
    return new MLDSAVerifier(publicKey, algorithm);
  }

  /**
   * Build a verifier for the given PEM-encoded public key, verifying that the key's parameter set matches
   * {@code algorithm}.
   *
   * @param algorithm    the requested algorithm
   * @param pemPublicKey the PEM-encoded ML-DSA public key or certificate
   * @return a new verifier
   * @throws InvalidKeyTypeException if the key is not an ML-DSA key for {@code algorithm}
   */
  public static MLDSAVerifier newVerifier(Algorithm algorithm, String pemPublicKey) {
    Objects.requireNonNull(algorithm, "algorithm");
    Objects.requireNonNull(pemPublicKey);
    return new MLDSAVerifier(KeyCoercion.publicFromPem(pemPublicKey, PublicKey.class), algorithm);
  }

  /**
   * Build a verifier for a file that holds a PEM-encoded ML-DSA public key or X.509 certificate. The algorithm,
   * {@code ML-DSA-44}, {@code ML-DSA-65} or {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param path The path of the file that holds the PEM-encoded ML-DSA public key or X.509 certificate.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   * @throws JWTVerifierException If the file cannot be read.
   */
  public static MLDSAVerifier newVerifier(Path path) {
    Objects.requireNonNull(path);
    try {
      return newVerifier(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new JWTVerifierException("Unable to read file from path [" + path + "]", e);
    }
  }

  /**
   * Build a verifier for the UTF-8 bytes of a PEM-encoded ML-DSA public key or X.509 certificate. The algorithm,
   * {@code ML-DSA-44}, {@code ML-DSA-65} or {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param bytes The UTF-8 bytes of the PEM-encoded ML-DSA public key or X.509 certificate.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSAVerifier newVerifier(byte[] bytes) {
    Objects.requireNonNull(bytes);
    return newVerifier(new String(bytes, StandardCharsets.UTF_8));
  }

  /**
   * Build a verifier for the given ML-DSA public key. The algorithm, {@code ML-DSA-44}, {@code ML-DSA-65} or
   * {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param publicKey The ML-DSA public key.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSAVerifier newVerifier(PublicKey publicKey) {
    return new MLDSAVerifier(publicKey, null);
  }

  /**
   * Build a verifier for the given PEM-encoded ML-DSA public key or X.509 certificate. The algorithm,
   * {@code ML-DSA-44}, {@code ML-DSA-65} or {@code ML-DSA-87}, is taken from the key's parameter set.
   *
   * @param pemPublicKey The PEM-encoded ML-DSA public key or X.509 certificate.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an ML-DSA key.
   */
  public static MLDSAVerifier newVerifier(String pemPublicKey) {
    Objects.requireNonNull(pemPublicKey);
    return new MLDSAVerifier(KeyCoercion.publicFromPem(pemPublicKey, PublicKey.class), null);
  }

  @Override
  public boolean canVerify(Algorithm algorithm) {
    return algorithm != null && this.algorithm.name().equals(algorithm.name());
  }

  @Override
  public void verify(byte[] message, byte[] signature) {
    Objects.requireNonNull(message);
    Objects.requireNonNull(signature);

    if (signature.length != signatureLength) {
      throw new InvalidJWTSignatureException();
    }

    try {
      Signature verifier = Signature.getInstance(algorithm.name());
      verifier.initVerify(publicKey);
      verifier.update(message);
      try {
        if (!verifier.verify(signature)) {
          throw new InvalidJWTSignatureException();
        }
      } catch (SignatureException e) {
        // JCA signals malformed signature bytes via SignatureException. The cause is intentionally dropped: the bare
        // exception type is the signal.
        throw new InvalidJWTSignatureException();
      }
    } catch (InvalidKeyException | NoSuchAlgorithmException | SignatureException e) {
      throw new JWTVerifierException("An unexpected exception occurred when attempting to verify the JWT", e);
    }
  }
}
