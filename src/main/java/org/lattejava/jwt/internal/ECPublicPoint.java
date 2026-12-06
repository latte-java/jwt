/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.math.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.*;

/**
 * Derives the public point Q = d·G of an EC private key. The JCA has no API that returns the public key of an
 * {@link ECPrivateKey}, and a JWK for an EC private key must carry the public coordinates {@code x} and {@code y}
 * (RFC 7518 §6.2.2).
 *
 * <p>The multiplication is a Montgomery ladder over Jacobian coordinates, so every scalar runs the same sequence of
 * point operations for its curve. {@link BigInteger} arithmetic is not constant time, so this is meant for exporting a
 * key, not for signing.</p>
 *
 * @author Daniel DeGroff
 */
public final class ECPublicPoint {
  private static final BigInteger THREE = BigInteger.valueOf(3);
  private static final BigInteger TWO = BigInteger.TWO;

  private ECPublicPoint() {
  }

  /**
   * Derive the public point of an EC private key on a prime-field curve.
   *
   * @param privateKey the EC private key.
   * @return the affine public point.
   * @throws IllegalArgumentException if the curve is not over a prime field, the scalar is not in [1, n - 1], or the
   *                                  result is not on the curve.
   */
  public static ECPoint derive(ECPrivateKey privateKey) {
    Objects.requireNonNull(privateKey, "privateKey");
    ECParameterSpec params = privateKey.getParams();
    BigInteger d = privateKey.getS();
    if (!(params.getCurve().getField() instanceof ECFieldFp field)) {
      throw new IllegalArgumentException("Expected an EC curve over a prime field");
    }

    BigInteger n = params.getOrder();
    if (d == null || d.signum() <= 0 || d.compareTo(n) >= 0) {
      throw new IllegalArgumentException("Expected an EC private scalar in the range [1, n - 1]");
    }

    BigInteger p = field.getP();
    BigInteger a = params.getCurve().getA().mod(p);
    BigInteger[] g = {params.getGenerator().getAffineX(), params.getGenerator().getAffineY(), BigInteger.ONE};

    // Montgomery ladder: R1 - R0 = G holds after every step
    BigInteger[] r0 = {BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
    BigInteger[] r1 = g;
    for (int i = n.bitLength() - 1; i >= 0; i--) {
      if (d.testBit(i)) {
        r0 = add(r0, r1, a, p);
        r1 = twice(r1, a, p);
      } else {
        r1 = add(r0, r1, a, p);
        r0 = twice(r0, a, p);
      }
    }

    if (r0[2].signum() == 0) {
      throw new IllegalArgumentException("EC public point derivation produced the point at infinity");
    }

    BigInteger zInverse = r0[2].modInverse(p);
    BigInteger zInverse2 = zInverse.multiply(zInverse).mod(p);
    BigInteger x = r0[0].multiply(zInverse2).mod(p);
    BigInteger y = r0[1].multiply(zInverse2).multiply(zInverse).mod(p);

    // y^2 = x^3 + ax + b
    BigInteger left = y.multiply(y).mod(p);
    BigInteger right = x.pow(3).add(a.multiply(x)).add(params.getCurve().getB()).mod(p);
    if (!left.equals(right)) {
      throw new IllegalArgumentException("EC public point derivation produced a point that is not on the curve");
    }

    return new ECPoint(x, y);
  }

  /**
   * Add two points in Jacobian coordinates (X, Y, Z), where Z = 0 is the point at infinity.
   */
  private static BigInteger[] add(BigInteger[] first, BigInteger[] second, BigInteger a, BigInteger p) {
    if (first[2].signum() == 0) {
      return second;
    }

    if (second[2].signum() == 0) {
      return first;
    }

    BigInteger z1z1 = first[2].multiply(first[2]).mod(p);
    BigInteger z2z2 = second[2].multiply(second[2]).mod(p);
    BigInteger u1 = first[0].multiply(z2z2).mod(p);
    BigInteger u2 = second[0].multiply(z1z1).mod(p);
    BigInteger s1 = first[1].multiply(second[2]).multiply(z2z2).mod(p);
    BigInteger s2 = second[1].multiply(first[2]).multiply(z1z1).mod(p);
    if (u1.equals(u2)) {
      return s1.equals(s2) ? twice(first, a, p) : new BigInteger[]{BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
    }

    BigInteger h = u2.subtract(u1).mod(p);
    BigInteger r = s2.subtract(s1).mod(p);
    BigInteger h2 = h.multiply(h).mod(p);
    BigInteger h3 = h2.multiply(h).mod(p);
    BigInteger u1h2 = u1.multiply(h2).mod(p);
    BigInteger x3 = r.multiply(r).subtract(h3).subtract(TWO.multiply(u1h2)).mod(p);
    BigInteger y3 = r.multiply(u1h2.subtract(x3)).subtract(s1.multiply(h3)).mod(p);
    BigInteger z3 = h.multiply(first[2]).multiply(second[2]).mod(p);
    return new BigInteger[]{x3, y3, z3};
  }

  /**
   * Double a point in Jacobian coordinates for a curve y^2 = x^3 + ax + b with any a.
   */
  private static BigInteger[] twice(BigInteger[] point, BigInteger a, BigInteger p) {
    if (point[2].signum() == 0 || point[1].signum() == 0) {
      return new BigInteger[]{BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
    }

    BigInteger y2 = point[1].multiply(point[1]).mod(p);
    BigInteger s = BigInteger.valueOf(4).multiply(point[0]).multiply(y2).mod(p);
    BigInteger z2 = point[2].multiply(point[2]).mod(p);
    BigInteger m = THREE.multiply(point[0]).multiply(point[0]).add(a.multiply(z2).multiply(z2)).mod(p);
    BigInteger x3 = m.multiply(m).subtract(TWO.multiply(s)).mod(p);
    BigInteger y3 = m.multiply(s.subtract(x3)).subtract(BigInteger.valueOf(8).multiply(y2).multiply(y2)).mod(p);
    BigInteger z3 = TWO.multiply(point[1]).multiply(point[2]).mod(p);
    return new BigInteger[]{x3, y3, z3};
  }
}
