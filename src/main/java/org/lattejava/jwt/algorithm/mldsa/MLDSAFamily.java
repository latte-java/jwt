/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.mldsa;

import java.security.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.*;

/**
 * Package-private helpers shared by {@link MLDSASigner} and {@link MLDSAVerifier}: key-to-algorithm mapping and the
 * key / algorithm compatibility check.
 */
final class MLDSAFamily {
  private MLDSAFamily() {
  }

  /**
   * Map an ML-DSA key to the JWA {@link Algorithm} for its parameter set.
   *
   * @param key the key
   * @return {@link Algorithm#ML_DSA_44}, {@link Algorithm#ML_DSA_65}, or {@link Algorithm#ML_DSA_87}
   * @throws InvalidKeyTypeException if the key is not an ML-DSA key
   */
  static Algorithm algorithmForKey(Key key) {
    String parameterSet = MLDSAKeys.parameterSetName(key);
    if (parameterSet == null) {
      throw new InvalidKeyTypeException("Expected an ML-DSA key but found [" + key.getAlgorithm() + "]");
    }
    return Algorithm.of(parameterSet);
  }

  /**
   * Ensure the key's parameter set matches the requested algorithm, so a caller cannot ask for one parameter set and
   * silently get another.
   *
   * @param key       the key
   * @param requested the requested algorithm
   * @return the algorithm bound to the key
   * @throws InvalidKeyTypeException if the key is not an ML-DSA key or its parameter set differs from {@code requested}
   */
  static Algorithm assertKeyMatchesAlgorithm(Key key, Algorithm requested) {
    Algorithm actual = algorithmForKey(key);
    if (!actual.name().equals(requested.name())) {
      throw new InvalidKeyTypeException("ML-DSA key uses parameter set [" + actual.name() + "] but requested algorithm [" + requested.name() + "]");
    }
    return actual;
  }
}
