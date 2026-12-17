/*
 * Copyright (c) 2018-2026, FusionAuth, All Rights Reserved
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

package org.lattejava.jwt.jwks;

import java.io.*;
import java.math.*;
import java.security.*;
import java.security.cert.*;
import java.security.cert.Certificate;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.internal.der.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;

import static org.lattejava.jwt.jwks.JWKUtils.*;

/**
 * Internal helper that converts Java key material (PEM, PrivateKey, PublicKey, Certificate) into {@link JSONWebKey}
 * instances. Package-private by design — external callers should use the {@code JSONWebKey.from(...)} overloads
 * instead.
 *
 * @author Daniel DeGroff
 */
class JSONWebKeyConverter {
  /**
   * Build a JSON Web Key from the provided encoded PEM.
   */
  JSONWebKey build(String encodedPEM) {
    Objects.requireNonNull(encodedPEM);
    PEM pem = PEM.decode(encodedPEM);
    if (pem.privateKey != null) {
      return build(pem.privateKey);
    } else if (pem.certificate != null) {
      return build(pem.certificate);
    } else if (pem.publicKey != null) {
      return build(pem.publicKey);
    }

    throw new JSONWebKeyException("PEM did not contain a public or private key");
  }

  /**
   * Build a JSON Web Key from the provided PrivateKey.
   */
  JSONWebKey build(PrivateKey privateKey) {
    Objects.requireNonNull(privateKey);
    KeyType kty = getKeyType(privateKey);
    JSONWebKey.Builder b = JSONWebKey.builder()
                                     .kty(kty)
                                     .use("sig");

    if (privateKey instanceof RSAPrivateKey rsaPrivateKey) {
      b.n(base64EncodeUint(rsaPrivateKey.getModulus()));
      b.d(base64EncodeUint(rsaPrivateKey.getPrivateExponent()));
    }

    // CRT (Chinese Remainder Theorem) private key
    if (privateKey instanceof RSAPrivateCrtKey rsaPrivateKey) {
      b.e(base64EncodeUint(rsaPrivateKey.getPublicExponent()));
      b.p(base64EncodeUint(rsaPrivateKey.getPrimeP()));
      b.q(base64EncodeUint(rsaPrivateKey.getPrimeQ()));
      b.qi(base64EncodeUint(rsaPrivateKey.getCrtCoefficient()));

      BigInteger dp = rsaPrivateKey.getPrivateExponent().mod(rsaPrivateKey.getPrimeP().subtract(BigInteger.valueOf(1)));
      BigInteger dq = rsaPrivateKey.getPrivateExponent().mod(rsaPrivateKey.getPrimeQ().subtract(BigInteger.valueOf(1)));

      b.dp(base64EncodeUint(dp));
      b.dq(base64EncodeUint(dq));
    }

    if (privateKey instanceof ECPrivateKey ecPrivateKey) {
      String crv = getCurveOID(privateKey);
      b.crv(crv);
      b.alg(algorithmForCurve(crv));

      int byteLength = getCoordinateLength(ecPrivateKey);
      b.d(base64EncodeUint(ecPrivateKey.getS(), byteLength));
      // RFC 7518 §6.2.2: an EC private JWK also carries the public point, which the JCA cannot read from a private key
      ECPoint publicPoint;
      try {
        publicPoint = ECPublicPoint.derive(ecPrivateKey);
      } catch (IllegalArgumentException e) {
        throw new JSONWebKeyException("Failed to derive the EC public key for curve [" + crv + "]", e);
      }

      b.x(base64EncodeUint(publicPoint.getAffineX(), byteLength));
      b.y(base64EncodeUint(publicPoint.getAffineY(), byteLength));
    } else if (privateKey instanceof EdECPrivateKey edPrivateKey) {
      String crv = getCurveOID(edPrivateKey);
      b.crv(crv);
      b.alg(Algorithm.fromName(crv));

      var privateKeyBytes = edPrivateKey.getBytes().orElseThrow(
          () -> new JSONWebKeyException("Failed to obtain private key bytes"));
      b.d(Base64URL.encodeToString(privateKeyBytes));
      try {
        byte[] publicKeyBytes = KeyUtils.deriveEdDSAPublicKeyFromPrivate(privateKeyBytes, crv);
        b.x(Base64URL.encodeToString(publicKeyBytes));
      } catch (java.security.NoSuchAlgorithmException | java.security.InvalidAlgorithmParameterException e) {
        throw new JSONWebKeyException("Failed to derive EdDSA public key for curve [" + crv + "]", e);
      }
    } else if (kty == KeyType.AKP) {
      String parameterSet = MLDSAKeys.parameterSetName(privateKey);
      byte[] seed;
      try {
        seed = MLDSAKeys.seed(privateKey);
      } catch (IllegalArgumentException e) {
        throw new JSONWebKeyException("Failed to read the [" + parameterSet + "] private key", e);
      }

      // RFC 9964 §4: priv is the seed. A key encoded in the RFC 9881 expandedKey-only form no longer has its seed, and
      // the seed cannot be recovered from the expanded key, so it has no JWK representation.
      if (seed == null) {
        throw new JSONWebKeyException("The [" + parameterSet + "] private key does not carry its seed, so it cannot be represented as a JWK");
      }

      b.alg(Algorithm.of(parameterSet));
      try {
        b.priv(Base64URL.encodeToString(seed));
        b.pub(Base64URL.encodeToString(MLDSAKeys.rawPublicKey(MLDSAKeys.derivePublicKey(parameterSet, seed))));
      } catch (RuntimeException e) {
        throw new JSONWebKeyException("Failed to derive the [" + parameterSet + "] public key", e);
      } finally {
        Arrays.fill(seed, (byte) 0);
      }
    }

    return b.build();
  }

  /**
   * Build a JSON Web Key from the provided PublicKey.
   */
  JSONWebKey build(PublicKey publicKey) {
    Objects.requireNonNull(publicKey);
    KeyType kty = getKeyType(publicKey);
    JSONWebKey.Builder b = JSONWebKey.builder()
                                     .kty(kty)
                                     .use("sig");

    if (publicKey instanceof RSAPublicKey rsaPublicKey) {
      b.e(base64EncodeUint(rsaPublicKey.getPublicExponent()));
      b.n(base64EncodeUint(rsaPublicKey.getModulus()));
    } else if (kty == KeyType.EC) {
      ECPublicKey ecPublicKey = (ECPublicKey) publicKey;
      // The curve, not the key length, selects the algorithm: secp256k1 is also a 256-bit curve but is ES256K.
      String crv = getCurveOID(ecPublicKey);
      b.crv(crv);
      b.alg(algorithmForCurve(crv));

      int byteLength = getCoordinateLength(ecPublicKey);
      b.x(base64EncodeUint(ecPublicKey.getW().getAffineX(), byteLength));
      b.y(base64EncodeUint(ecPublicKey.getW().getAffineY(), byteLength));
    } else if (kty == KeyType.OKP) {
      String crv = getCurveOID(publicKey);
      b.crv(crv);
      b.alg(Algorithm.fromName(crv));

      int keyLength = KeyUtils.getKeyLength(publicKey);
      byte[] publicKeyBytes;
      try {
        var sequence = new DerInputStream(publicKey.getEncoded()).getSequence();
        publicKeyBytes = sequence[1].toByteArray();
      } catch (DerDecodingException e) {
        throw new JSONWebKeyException("Failed to read public key from DER encoding", e);
      }

      b.x(base64EncodeUint(new BigInteger(publicKeyBytes), keyLength));
    } else if (kty == KeyType.AKP) {
      String parameterSet = MLDSAKeys.parameterSetName(publicKey);
      b.alg(Algorithm.of(parameterSet));
      try {
        b.pub(Base64URL.encodeToString(MLDSAKeys.rawPublicKey(publicKey)));
      } catch (IllegalArgumentException e) {
        throw new JSONWebKeyException("Failed to read the [" + parameterSet + "] public key", e);
      }
    }

    return b.build();
  }

  /**
   * Build a JSON Web Key from the provided X.509 Certificate.
   */
  JSONWebKey build(Certificate certificate) {
    Objects.requireNonNull(certificate);
    // A provider that serves the certificate but does not support the subject key's algorithm returns null here, as
    // BC-FIPS does for an ML-DSA subject key.
    PublicKey publicKey = certificate.getPublicKey();
    if (publicKey == null) {
      throw new JSONWebKeyException("Unable to read the certificate's public key, the provider may not support its algorithm");
    }

    JSONWebKey base = build(publicKey);
    if (!(certificate instanceof X509Certificate x509Certificate)) {
      return base;
    }

    Algorithm alg = base.alg() != null ? base.alg() : determineKeyAlgorithm(x509Certificate, base.kty());

    try {
      String encodedCertificate = new String(Base64.getEncoder().encode(certificate.getEncoded()));
      // Rebuild using the existing fields plus alg + x5c chain.
      return JSONWebKey.builder()
                       .alg(alg)
                       .crv(base.crv())
                       .kid(base.kid())
                       .kty(base.kty())
                       .use(base.use())
                       .keyOps(base.key_ops())
                       .x5u(base.x5u())
                       .d(base.d()).dp(base.dp()).dq(base.dq()).e(base.e()).n(base.n())
                       .p(base.p()).q(base.q()).qi(base.qi())
                       .priv(base.priv()).pub(base.pub())
                       .x(base.x()).y(base.y())
                       .x5c(Collections.singletonList(encodedCertificate))
                       .x5t(X509.thumbprintSHA1(x509Certificate))
                       .x5tS256(X509.thumbprintSHA256(x509Certificate))
                       .build();
    } catch (CertificateEncodingException e) {
      throw new JSONWebKeyException("Failed to encode X.509 certificate", e);
    }
  }

  private Algorithm algorithmForCurve(String crv) {
    if (crv == null) {
      return null;
    }

    return switch (crv) {
      case "P-256" -> Algorithm.ES256;
      case "P-384" -> Algorithm.ES384;
      case "P-521" -> Algorithm.ES512;
      case "secp256k1" -> Algorithm.ES256K;
      default -> null;
    };
  }

  private Algorithm determineKeyAlgorithm(X509Certificate x509Certificate, KeyType kty) {
    // The certificate's signature algorithm belongs to the issuer's key. It is only a hint for an RSA subject key, whose
    // JWA algorithm cannot be read from the key itself, and it is used only when it names an RSA algorithm.
    if (kty != KeyType.RSA) {
      return null;
    }

    String sigAlgName = x509Certificate.getSigAlgName();
    Algorithm result = Algorithm.fromName(sigAlgName);
    if (result != null) {
      return isRSAFamily(result) ? result : null;
    }

    if ("RSASSA-PSS".equals(sigAlgName)) {
      byte[] encodedBytes = x509Certificate.getSigAlgParams();
      try {
        // RSASSA-PSS-params: the [1] maskGenAlgorithm holds SEQUENCE { mgf1 OID, SEQUENCE { hash OID } }
        DerValue maskGenAlgorithm = new DerInputStream(encodedBytes).getSequence()[1];
        DerValue maskGenHash = new DerInputStream(maskGenAlgorithm).getSequence()[1];
        String oid = new DerInputStream(maskGenHash).getOID().toString();

        result = switch (oid) {
          case ObjectIdentifier.SHA256 -> Algorithm.PS256;
          case ObjectIdentifier.SHA384 -> Algorithm.PS384;
          case ObjectIdentifier.SHA512 -> Algorithm.PS512;
          default -> null;
        };
      } catch (IOException e) {
        throw new JSONWebKeyException("Failed to decode X.509 signature algorithm parameters", e);
      }
    }

    return result;
  }

  private int getCoordinateLength(ECKey key) {
    return (int) Math.ceil(key.getParams().getCurve().getField().getFieldSize() / 8d);
  }

  private String getCurveOID(Key key) {
    try {
      return KeyUtils.getCurveName(key);
    } catch (IOException e) {
      throw new JSONWebKeyException("Failed to read OID from the public key", e);
    }
  }

  private KeyType getKeyType(Key key) {
    return switch (key.getAlgorithm()) {
      case "RSA", "RSASSA-PSS" -> KeyType.RSA;
      case "EC" -> KeyType.EC;
      case "EdDSA", "Ed25519", "Ed448" -> KeyType.OKP;
      default -> MLDSAKeys.parameterSetName(key) != null ? KeyType.AKP : null;
    };
  }

  private boolean isRSAFamily(Algorithm algorithm) {
    return switch (algorithm.name()) {
      case "PS256", "PS384", "PS512", "RS256", "RS384", "RS512" -> true;
      default -> false;
    };
  }
}
