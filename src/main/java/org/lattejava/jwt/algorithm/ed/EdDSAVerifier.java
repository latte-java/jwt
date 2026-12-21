/*
 * Copyright (c) 2026, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.algorithm.ed;

import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.*;

/**
 * EdDSA {@link Verifier} for the {@code Ed25519} / {@code Ed448} JWA algorithms (RFC 8037 §3.1, JOSE registry).
 *
 * <p>The bound JWA algorithm is derived from the key's curve at
 * construction. {@link #canVerify(Algorithm)} returns true only for that exact algorithm, so a key cannot be cross-used
 * (Ed25519 key handed an Ed448-tagged signature) once the decoder gates the verify call on {@code canVerify}.</p>
 *
 * <p>Each call to {@link #verify(byte[], byte[])} obtains a fresh
 * {@link Signature} instance ({@link Signature} is not thread-safe).</p>
 *
 * @author Daniel DeGroff
 */
public class EdDSAVerifier implements Verifier {
  private final Algorithm algorithm;

  private final EdECPublicKey publicKey;

  private EdDSAVerifier(PublicKey publicKey) {
    Objects.requireNonNull(publicKey);
    this.publicKey = KeyCoercion.asPublic(publicKey, EdECPublicKey.class);
    this.algorithm = EdDSAFamily.algorithmForCurveName(this.publicKey.getParams().getName());
  }

  private EdDSAVerifier(String pemPublicKey) {
    Objects.requireNonNull(pemPublicKey);
    this.publicKey = KeyCoercion.publicFromPem(pemPublicKey, EdECPublicKey.class);
    this.algorithm = EdDSAFamily.algorithmForCurveName(this.publicKey.getParams().getName());
  }

  /**
   * Build a verifier for a file that holds a PEM-encoded EdDSA public key or X.509 certificate. The algorithm,
   * {@code Ed25519} or {@code Ed448}, is taken from the key's curve.
   *
   * @param path The path of the file that holds the PEM-encoded EdDSA public key or X.509 certificate.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an Ed25519 or Ed448 key.
   * @throws JWTVerifierException If the file cannot be read.
   */
  public static EdDSAVerifier newVerifier(Path path) {
    Objects.requireNonNull(path);
    try {
      return new EdDSAVerifier(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new JWTVerifierException("Unable to read file from path [" + path + "]", e);
    }
  }

  /**
   * Build a verifier for the UTF-8 bytes of a PEM-encoded EdDSA public key or X.509 certificate. The algorithm,
   * {@code Ed25519} or {@code Ed448}, is taken from the key's curve.
   *
   * @param bytes The UTF-8 bytes of the PEM-encoded EdDSA public key or X.509 certificate.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an Ed25519 or Ed448 key.
   */
  public static EdDSAVerifier newVerifier(byte[] bytes) {
    Objects.requireNonNull(bytes);
    return new EdDSAVerifier(new String(bytes, StandardCharsets.UTF_8));
  }

  /**
   * Build a verifier for the given EdDSA public key. The algorithm, {@code Ed25519} or {@code Ed448}, is taken from the
   * key's curve.
   *
   * @param publicKey The EdDSA public key.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an Ed25519 or Ed448 key.
   */
  public static EdDSAVerifier newVerifier(PublicKey publicKey) {
    return new EdDSAVerifier(publicKey);
  }

  /**
   * Build a verifier for the given PEM-encoded EdDSA public key or X.509 certificate. The algorithm, {@code Ed25519} or
   * {@code Ed448}, is taken from the key's curve.
   *
   * @param pemPublicKey The PEM-encoded EdDSA public key or X.509 certificate.
   * @return A new verifier.
   * @throws InvalidKeyTypeException If the key is not an Ed25519 or Ed448 key.
   */
  public static EdDSAVerifier newVerifier(String pemPublicKey) {
    return new EdDSAVerifier(pemPublicKey);
  }

  @Override
  public boolean canVerify(Algorithm algorithm) {
    return algorithm != null && this.algorithm.name().equals(algorithm.name());
  }

  @Override
  public void verify(byte[] message, byte[] signature) {
    Objects.requireNonNull(message);
    Objects.requireNonNull(signature);

    int expectedLength;
    try {
      expectedLength = EdDSAFamily.signatureLength(this.algorithm);
    } catch (IllegalArgumentException e) {
      // EdDSAFamily does not recognize the bound algorithm -- an internal precondition violation.
      // This should never happen because the constructor derives the algorithm from a supported curve.
      throw new IllegalStateException("EdDSAVerifier bound to unsupported algorithm ["
          + this.algorithm.name() + "]", e);
    }
    if (signature.length != expectedLength) {
      throw new InvalidJWTSignatureException();
    }

    try {
      Signature verifier = Signature.getInstance(EdDSAFamily.toJCA(this.algorithm));
      verifier.initVerify(publicKey);
      verifier.update(message);
      try {
        if (!verifier.verify(signature)) {
          throw new InvalidJWTSignatureException();
        }
      } catch (SignatureException e) {
        // JCA signals malformed/truncated signature bytes via SignatureException. The cause
        // is intentionally dropped: the bare exception type is the signal.
        throw new InvalidJWTSignatureException();
      }
    } catch (InvalidKeyException | NoSuchAlgorithmException | SignatureException e) {
      throw new JWTVerifierException("An unexpected exception occurred when attempting to verify the JWT", e);
    }
  }
}
