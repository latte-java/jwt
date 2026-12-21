/*
 * Copyright (c) 2018-2020, FusionAuth, All Rights Reserved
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

import java.math.*;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
import org.lattejava.jwt.internal.pem.PEMEncoder;

import static org.lattejava.jwt.jwks.JWKUtils.*;

/**
 * Converts a {@link JSONWebKey} into a Java {@link PublicKey} and checks whether a JWK holds private key parameters.
 *
 * @author Daniel DeGroff
 */
public class JSONWebKeyParser {
  /**
   * Creates a parser. It holds no state.
   */
  public JSONWebKeyParser() {
  }

  /**
   * Examine JSON Web Key return true if it contains parameters used in private keys. Parameters used to construct
   * public keys are not considered. Does not validate that a private key can be reconstructed from the parameters, so
   * does less work than parsePrivate().
   * <p>
   * An example use case is DPoP proof validation that does not allow private keys to be used in JWT headers.
   *
   * @param key the JSON web key
   * @return true if the key contains private key parameters given a key's kty Otherwise false.
   * @throws JSONWebKeyParserException for unsupported key types
   */
  public boolean containsPrivateKeyParams(JSONWebKey key) throws JSONWebKeyParserException {
    Objects.requireNonNull(key);

    if (key.kty() == KeyType.RSA) {
      // RSA public key only has n, e
      return key.p() != null || key.q() != null || key.d() != null || key.dp() != null || key.dq() != null || key.qi() != null;
    } else if (key.kty() == KeyType.EC) {
      // EC Public key only has crv, x, y
      return key.d() != null;
    } else if (key.kty() == KeyType.OKP) {
      // EdDSA Public keys have crv and x
      return key.d() != null;
    } else if (key.kty() == KeyType.AKP) {
      // AKP public keys have alg and pub
      return key.priv() != null;
    }

    throw new UnsupportedOperationException("Unsupported JWK [kty] [" + MessageSanitizer.forMessage(String.valueOf(key.kty())) + "], expected [RSA], [EC], [OKP], or [AKP]");
  }

  /**
   * Parse a JSON Web Key and extract the public key.
   *
   * @param key the JSON web key
   * @return the public key
   */
  public PublicKey parse(JSONWebKey key) {
    Objects.requireNonNull(key);

    try {
      // RSA Public key
      if (key.kty() == KeyType.RSA) {
        BigInteger modulus = base64DecodeUint(key.n());
        BigInteger publicExponent = base64DecodeUint(key.e());
        PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, publicExponent));

        // If the x5c is non-null, verify the public key
        if (key.x5c() != null && !key.x5c().isEmpty()) {
          verifyX5cRSA(key, modulus, publicExponent);
        }

        return publicKey;
      } else if (key.kty() == KeyType.EC) {
        // EC Public key
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        switch (key.crv()) {
          case "P-256":
            parameters.init(new ECGenParameterSpec("secp256r1"));
            break;
          case "P-384":
            parameters.init(new ECGenParameterSpec("secp384r1"));
            break;
          case "P-521":
            parameters.init(new ECGenParameterSpec("secp521r1"));
            break;
          case "secp256k1":
            parameters.init(new ECGenParameterSpec("secp256k1"));
            break;
          default:
            throw new UnsupportedOperationException("Unsupported EC curve [" + MessageSanitizer.forMessage(key.crv()) + "], expected [P-256], [P-384], [P-521], or [secp256k1]");
        }

        ECParameterSpec ecParameterSpec = parameters.getParameterSpec(ECParameterSpec.class);
        BigInteger xCoordinate = base64DecodeUint(key.x());
        BigInteger yCoordinate = base64DecodeUint(key.y());
        ECPoint ecPoint = new ECPoint(xCoordinate, yCoordinate);
        PublicKey publicKey = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(ecPoint, ecParameterSpec));

        // If the x5x is non-null, verify the public key
        if (key.x5c() != null && !key.x5c().isEmpty()) {
          verifyX5cEC(key, xCoordinate, yCoordinate);
        }

        return publicKey;
      } else if (key.kty() == KeyType.OKP) {
        if (!"Ed25519".equals(key.crv()) && !"Ed448".equals(key.crv())) {
          throw new UnsupportedOperationException("Unsupported OKP curve [" + MessageSanitizer.forMessage(key.crv()) + "], expected [Ed25519] or [Ed448]");
        }

        byte[] bytes = Base64URL.decode(key.x());
        reverseArray(bytes);

        int lastBit = bytes[0] & 0xFF;
        boolean xOdd = (lastBit & 0b1000_0000) == 0b1000_0000;
        bytes[0] = (byte) (lastBit & Byte.MAX_VALUE);
        BigInteger y = new BigInteger(1, bytes);

        KeySpec keySpec = new EdECPublicKeySpec(new NamedParameterSpec(key.crv()), new EdECPoint(xOdd, y));
        PublicKey publicKey = KeyFactory.getInstance(key.crv()).generatePublic(keySpec);

        // If the x5c is non-null, verify the public key
        if (key.x5c() != null && !key.x5c().isEmpty()) {
          verifyX5cOKP(key, y, xOdd);
        }

        return publicKey;
      } else if (key.kty() == KeyType.AKP) {
        // RFC 9964 §3: alg is required on every AKP key and names the parameter set pub is encoded for.
        String parameterSet = key.alg() == null ? null : key.alg().name();
        if (!MLDSAKeys.isParameterSet(parameterSet)) {
          throw new UnsupportedOperationException("Unsupported AKP [alg] [" + MessageSanitizer.forMessage(parameterSet) + "], expected [ML-DSA-44], [ML-DSA-65], or [ML-DSA-87]");
        }
        if (key.pub() == null) {
          throw new JSONWebKeyParserException("AKP key is missing required member [pub]");
        }

        byte[] pub = Base64URL.decode(key.pub());
        PublicKey publicKey = MLDSAKeys.publicKeyFromRaw(parameterSet, pub);

        // RFC 9964 §4 and §7.3: priv is the 32-byte seed and its length MUST be checked. It must also derive pub.
        if (key.priv() != null) {
          verifyAKPSeed(key.priv(), parameterSet, pub);
        }

        // If the x5c is non-null, verify the public key
        if (key.x5c() != null && key.x5c().size() > 0) {
          verifyX5cAKP(key, parameterSet, pub);
        }

        return publicKey;
      }
    } catch (JSONWebKeyParserException e) {
      throw e;
    } catch (Exception e) {
      throw new JSONWebKeyParserException("Failed to parse JWK", e);
    }

    throw new UnsupportedOperationException("Unsupported JWK [kty] [" + MessageSanitizer.forMessage(String.valueOf(key.kty())) + "], expected [RSA], [EC], [OKP], or [AKP]");
  }

  private void reverseArray(byte[] arr) {
    int i = 0;
    int j = arr.length - 1;

    while (i < j) {
      byte tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
      i++;
      j--;
    }
  }

  private void verifyAKPSeed(String priv, String parameterSet, byte[] expectedPublicKey) {
    byte[] seed = Base64URL.decode(priv);
    try {
      if (seed.length != MLDSAKeys.SEED_LENGTH) {
        throw new JSONWebKeyParserException("Expected AKP [priv] to be the [" + MLDSAKeys.SEED_LENGTH + "]-byte seed but found [" + seed.length + "] bytes");
      }

      if (!MessageDigest.isEqual(MLDSAKeys.rawPublicKey(MLDSAKeys.derivePublicKey(parameterSet, seed)), expectedPublicKey)) {
        throw new JSONWebKeyParserException("AKP [priv] does not match [pub]");
      }
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  private void verifyX5cAKP(JSONWebKey key, String expectedParameterSet, byte[] expectedPublicKey) {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c().get(0);
    String pem = new PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;
    if (actual == null) {
      throw new JSONWebKeyParserException("Unable to read the public key of the certificate in [x5c], the provider may not support its algorithm");
    }

    String certParameterSet = MLDSAKeys.parameterSetName(actual);
    if (certParameterSet == null) {
      throw new JSONWebKeyParserException("Public key in [x5c] does not match the key type declared in [kty]");
    }

    if (!certParameterSet.equals(expectedParameterSet)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] uses parameter set [" + certParameterSet + "] but JWK declares [alg] [" + expectedParameterSet + "]");
    }

    if (!MessageDigest.isEqual(MLDSAKeys.rawPublicKey(actual), expectedPublicKey)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match [pub]");
    }
  }

  private void verifyX5cEC(JSONWebKey key, BigInteger expectedXCoordinate, BigInteger expectedYCoordinate) {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c().getFirst();
    String pem = new org.lattejava.jwt.internal.pem.PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;
    if (!(actual instanceof ECPublicKey ecPublicKey)) {
      throw new JSONWebKeyParserException("Public key in [x5c] does not match the key type declared in [kty]");
    }

    ECPoint point = ecPublicKey.getW();

    if (!point.getAffineX().equals(expectedXCoordinate)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match the [x] coordinate: expected [" + expectedXCoordinate + "] but found [" + point.getAffineX() + "]");
    }

    //noinspection SuspiciousNameCombination
    if (!point.getAffineY().equals(expectedYCoordinate)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match the [y] coordinate: expected [" + expectedYCoordinate + "] but found [" + point.getAffineY() + "]");
    }
  }

  private void verifyX5cOKP(JSONWebKey key, BigInteger expectedY, boolean expectedXOdd) {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c().getFirst();
    String pem = new org.lattejava.jwt.internal.pem.PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;
    if (!(actual instanceof EdECPublicKey edECPublicKey)) {
      throw new JSONWebKeyParserException("Public key in [x5c] does not match the key type declared in [kty]");
    }

    String certCurve = edECPublicKey.getParams().getName();
    if (!certCurve.equals(key.crv())) {
      throw new JSONWebKeyParserException("Certificate in [x5c] declares curve [" + certCurve + "] but JWK declares [crv] [" + key.crv() + "]");
    }

    EdECPoint point = edECPublicKey.getPoint();
    //noinspection SuspiciousNameCombination
    if (!point.getY().equals(expectedY)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match the [x] coordinate y-value: expected [" + expectedY + "] but found [" + point.getY() + "]");
    }

    if (point.isXOdd() != expectedXOdd) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match the [x] coordinate x-parity");
    }
  }

  private void verifyX5cRSA(JSONWebKey key, BigInteger expectedModulus, BigInteger expectedPublicExponent) {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c().getFirst();
    String pem = new org.lattejava.jwt.internal.pem.PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;

    if (!(actual instanceof RSAPublicKey rsaPublicKey)) {
      throw new JSONWebKeyParserException("Public key in [x5c] does not match the key type declared in [kty]");
    }

    if (!rsaPublicKey.getModulus().equals(expectedModulus)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match [n]: expected [" + expectedModulus + "] but found [" + rsaPublicKey.getModulus() + "]");
    }

    if (!rsaPublicKey.getPublicExponent().equals(expectedPublicExponent)) {
      throw new JSONWebKeyParserException("Certificate in [x5c] does not match [e]: expected [" + expectedPublicExponent + "] but found [" + rsaPublicKey.getPublicExponent() + "]");
    }
  }
}
