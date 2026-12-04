/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.mldsa;

import java.math.*;
import java.nio.charset.*;
import java.security.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.KeyPair;
import org.lattejava.jwt.Signer;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.internal.der.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.jwks.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * ML-DSA (FIPS 204) support, checked against the RFC 9964 JOSE examples and the RFC 9881 private key examples.
 *
 * @author Daniel DeGroff
 */
public class MLDSATest extends BaseJWTTest {
  private static final byte[] RFC_9881_SEED = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

  @DataProvider(name = "parameterSets")
  public Object[][] parameterSets() {
    return new Object[][]{
        {Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44(), 2420},
        {Algorithm.ML_DSA_65, KeyPairs.generateMLDSA_65(), 3309},
        {Algorithm.ML_DSA_87, KeyPairs.generateMLDSA_87(), 4627},
    };
  }

  @DataProvider(name = "rfc9964")
  public Object[][] rfc9964() {
    return new Object[][]{
        {"ml_dsa/rfc9964_ml_dsa_44.json", Algorithm.ML_DSA_44},
        {"ml_dsa/rfc9964_ml_dsa_65.json", Algorithm.ML_DSA_65},
    };
  }

  @Test
  public void jwk_akp_algMismatch_rejected() {
    // Use case: Verifiers.fromJWK rejects an AKP key whose alg is not an ML-DSA parameter set, and one that carries crv
    JSONWebKey jwk = JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey());
    JSONWebKey wrongAlg = rebuild(jwk).alg(Algorithm.ES256).kid("a").build();
    InvalidJWKException e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(wrongAlg));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);

    JSONWebKey withCrv = rebuild(jwk).crv("Ed25519").kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(withCrv));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);

    JSONWebKey missingAlg = rebuild(jwk).alg(null).kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(missingAlg));
    assertEquals(e.reason(), InvalidJWKException.Reason.MISSING_ALG);
  }

  @Test
  public void jwk_akp_pubForOtherParameterSet_rejected() {
    // Use case: a pub whose length belongs to another parameter set fails to parse instead of producing a key
    JSONWebKey jwk44 = JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey());
    JSONWebKey mislabeled = rebuild(jwk44).alg(Algorithm.ML_DSA_65).build();
    expectException(JSONWebKeyParserException.class, mislabeled::toPublicKey);

    JSONWebKey missingPub = rebuild(jwk44).pub(null).build();
    expectException(JSONWebKeyParserException.class, missingPub::toPublicKey);
  }

  @Test
  public void jwk_akp_privateMaterialHandling() {
    // Use case: priv is redacted by toString, dropped by toPublicJSONWebKey, and detected by containsPrivateKeyParams
    JSONWebKey jwk = JSONWebKey.from(KeyPairs.generateMLDSA_65().privateKey());
    assertNotNull(jwk.priv());
    assertTrue(new JSONWebKeyParser().containsPrivateKeyParams(jwk));
    assertFalse(jwk.toString().contains(jwk.priv()));
    assertTrue(jwk.toString().contains("\"priv\":\"***\""));

    JSONWebKey publicJWK = jwk.toPublicJSONWebKey();
    assertNull(publicJWK.priv());
    assertEquals(publicJWK.pub(), jwk.pub());
    assertFalse(new JSONWebKeyParser().containsPrivateKeyParams(publicJWK));
    assertEquals(publicJWK.thumbprintSHA256(), jwk.thumbprintSHA256());
  }

  @Test
  public void jwk_akp_roundTripThroughJSON() {
    // Use case: an AKP JWK serializes and deserializes without loss, and the parsed key verifies a token
    KeyPair keyPair = KeyPairs.generateMLDSA_87();
    JSONWebKey jwk = rebuild(JSONWebKey.from(keyPair.publicKey())).kid("key-1").build();
    Map<String, Object> json = new LatteJSONProcessor().deserialize(jwk.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(json.get("kty"), "AKP");
    assertEquals(json.get("alg"), "ML-DSA-87");
    assertFalse(json.containsKey("priv"));

    JSONWebKey parsed = JSONWebKey.fromMap(json);
    assertEquals(parsed, jwk);

    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(Algorithm.ML_DSA_87, keyPair.privateKey(), "key-1"));
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.byKid(Map.of("key-1", Verifiers.fromJWK(parsed))));
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void keyGen_rfc9964_mlDSA87_zeroSeed() throws Exception {
    // Use case: ML-DSA.KeyGen known answer for ML-DSA-87. RFC 9964 Appendix A.1 Figure 5 uses the all-zero seed; its kid
    // is the RFC 7638 thumbprint over alg, kty, and pub, and the SHA-256 of its raw public key is pinned below.
    PublicKey publicKey = MLDSAKeys.derivePublicKey("ML-DSA-87", new byte[32]);
    byte[] raw = MLDSAKeys.rawPublicKey(publicKey);
    assertEquals(raw.length, 2592);
    assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)), "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa");
    assertEquals(JSONWebKey.from(publicKey).thumbprintSHA256(), "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU");
  }

  @Test
  public void keyGen_seedRandomGuard() {
    // Use case: a seed that is not exactly 32 bytes is rejected before any key generation is attempted
    expectException(IllegalArgumentException.class, () -> MLDSAKeys.derivePublicKey("ML-DSA-44", new byte[31]));
    expectException(IllegalArgumentException.class, () -> MLDSAKeys.derivePublicKey("ML-DSA-44", new byte[33]));
    expectException(IllegalArgumentException.class, () -> MLDSAKeys.derivePublicKey("ML-DSA-99", new byte[32]));
  }

  @Test
  public void keyType_forOid() {
    // Use case: the RFC 9881 ML-DSA OIDs resolve to the AKP key type
    assertSame(KeyType.forOid(ObjectIdentifier.ML_DSA_44), KeyType.AKP);
    assertSame(KeyType.forOid(ObjectIdentifier.ML_DSA_65), KeyType.AKP);
    assertSame(KeyType.forOid(ObjectIdentifier.ML_DSA_87), KeyType.AKP);
    assertSame(KeyType.of("AKP"), KeyType.AKP);
    assertSame(Algorithm.of("ML-DSA-65"), Algorithm.ML_DSA_65);
  }

  @Test
  public void pem_rfc9881_both() throws Exception {
    // Use case: the RFC 9881 both-format private key decodes, yields the seed for its JWK, and derives the same public
    // key as the seed-only form
    PEM both = PEM.decode(readFile("ml_dsa/rfc9881_ml_dsa_44_both.pem"));
    PEM seed = PEM.decode(readFile("ml_dsa/rfc9881_ml_dsa_44_seed.pem"));
    assertEquals(both.getPublicKey().getEncoded(), seed.getPublicKey().getEncoded());

    JSONWebKey jwk = JSONWebKey.from(both.<PrivateKey>getPrivateKey());
    assertEquals(Base64URL.decode(jwk.priv()), RFC_9881_SEED);
    assertEquals(jwk.alg(), Algorithm.ML_DSA_44);
  }

  @Test
  public void pem_rfc9881_expandedOnly() throws Exception {
    // Use case: an expandedKey-only private key can sign, but it has no seed, so neither its public key nor a JWK can be
    // produced from it
    PrivateKey expandedOnly = expandedOnlyFromBoth(readFile("ml_dsa/rfc9881_ml_dsa_44_both.pem"));
    PEM pem = PEM.decode(PEM.encode(expandedOnly));
    assertNotNull(pem.getPrivateKey());
    assertNull(pem.getPublicKey());
    assertNull(MLDSAKeys.seed(expandedOnly));

    PEM seed = PEM.decode(readFile("ml_dsa/rfc9881_ml_dsa_44_seed.pem"));
    Signer signer = Signers.forAsymmetric(Algorithm.ML_DSA_44, expandedOnly);
    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), signer);
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(Verifiers.forAsymmetric(Algorithm.ML_DSA_44, seed.<PublicKey>getPublicKey())));
    assertEquals(decoded.subject(), "abc");

    expectException(JSONWebKeyException.class, () -> JSONWebKey.from(expandedOnly));
  }

  @Test
  public void pem_rfc9881_inconsistentSeedAndExpandedKey_rejected() {
    // Use case: RFC 9881 §8.2 / Appendix C.4. A both-format key whose seed and expanded key disagree is rejected.
    expectException(PEMDecoderException.class, () -> PEM.decode(readFile("ml_dsa/rfc9881_ml_dsa_44_inconsistent.pem")));
  }

  @Test
  public void pem_rfc9881_seed() throws Exception {
    // Use case: ML-DSA.KeyGen known answer for ML-DSA-44. The RFC 9881 Appendix C.1.1.1 seed-format key decodes and the
    // derived public key matches the SHA-256 of the Appendix C.2 ML-DSA-44 SubjectPublicKeyInfo.
    PEM pem = PEM.decode(readFile("ml_dsa/rfc9881_ml_dsa_44_seed.pem"));
    PublicKey publicKey = pem.getPublicKey();
    assertNotNull(publicKey);
    assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded())), "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be");
    assertEquals(MLDSAKeys.seed(pem.getPrivateKey()), RFC_9881_SEED);
  }

  @Test(dataProvider = "rfc9964")
  public void rfc9964_vectors(String file, Algorithm algorithm) throws Exception {
    // Use case: RFC 9964 Appendix A.1. The example JWK parses, its kid is its thumbprint, its seed derives its pub, the
    // example JWS verifies, and a key built from the example seed converts back to the same JWK.
    Map<String, Object> vector = new LatteJSONProcessor().deserialize(readFile(file).getBytes(StandardCharsets.UTF_8));
    @SuppressWarnings("unchecked")
    JSONWebKey jwk = JSONWebKey.fromMap((Map<String, Object>) vector.get("jwk"));
    assertSame(jwk.kty(), KeyType.AKP);
    assertSame(jwk.alg(), algorithm);
    assertEquals(jwk.thumbprintSHA256(), jwk.kid());

    // KeyGen: the 32-byte seed in priv derives exactly the pub in the example
    PrivateKey privateKey = MLDSAKeys.privateKeyFromSeed(algorithm.name(), Base64URL.decode(jwk.priv()));
    JSONWebKey converted = JSONWebKey.from(privateKey);
    assertEquals(converted.pub(), jwk.pub());
    assertEquals(converted.priv(), jwk.priv());
    assertEquals(converted.alg(), algorithm);
    assertEquals(converted.thumbprintSHA256(), jwk.kid());

    // Verify: the example JWS verifies against the public key parsed from the JWK
    String[] parts = ((String) vector.get("jws")).split("\\.");
    byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
    Verifier verifier = Verifiers.fromJWK(jwk);
    assertTrue(verifier.canVerify(algorithm));
    verifier.verify(signingInput, Base64URL.decode(parts[2]));

    // A one-bit change to the signature fails
    byte[] tampered = Base64URL.decode(parts[2]);
    tampered[100] ^= 0x01;
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(signingInput, tampered));

    // Sign: a signature produced from the example seed verifies against the example public key
    byte[] signature = Signers.forAsymmetric(algorithm, privateKey).sign(signingInput);
    verifier.verify(signingInput, signature);
  }

  @Test(dataProvider = "parameterSets")
  public void signAndVerify(Algorithm algorithm, KeyPair keyPair, int signatureLength) {
    // Use case: sign and decode a JWT for each parameter set via the PEM factories, and the token header names the
    // parameter set
    Signer signer = Signers.forAsymmetric(algorithm, keyPair.privateKey(), "k1");
    assertSame(signer.algorithm(), algorithm);
    String token = new JWTEncoder().encode(JWT.builder().subject("123").build(), signer);
    assertEquals(Base64URL.decode(token.substring(token.lastIndexOf('.') + 1)).length, signatureLength);

    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(Verifiers.forAsymmetric(algorithm, keyPair.publicKey())));
    assertEquals(decoded.subject(), "123");
    assertEquals(decoded.header().alg(), algorithm);
    assertEquals(decoded.header().kid(), "k1");
  }

  @Test
  public void signAndVerify_wrongLengthSignature_rejected() {
    // Use case: a signature of the wrong length for the parameter set is rejected before the JCA verify call
    Verifier verifier = MLDSAVerifier.newVerifier(KeyPairs.generateMLDSA_44().publicKey());
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, new byte[2419]));
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, new byte[3309]));
  }

  @Test
  public void signer_parameterSetMismatch_rejected() {
    // Use case: asking for one parameter set with a key of another is rejected at construction, for signers and verifiers
    KeyPair keyPair = KeyPairs.generateMLDSA_44();
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.ML_DSA_65, keyPair.privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ML_DSA_87, keyPair.publicKey()));
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateEd25519().privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateEC_256().publicKey()));
  }

  @Test
  public void verifier_otherParameterSetToken_notResolved() {
    // Use case: a verifier bound to ML-DSA-65 does not claim an ML-DSA-44 token
    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44().privateKey()));
    Verifier verifier65 = MLDSAVerifier.newVerifier(KeyPairs.generateMLDSA_65().publicKey());
    assertFalse(verifier65.canVerify(Algorithm.ML_DSA_44));
    expectException(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(verifier65)));
  }

  /**
   * Rebuild an RFC 9881 both-format private key in the expandedKey-only form by dropping the seed.
   */
  private PrivateKey expandedOnlyFromBoth(String pem) throws Exception {
    String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
    DerValue[] info = new DerInputStream(Base64.getDecoder().decode(body)).getSequence();
    DerValue choice = new DerInputStream(info[2].toByteArray()).readDerValue();
    DerValue[] both = new DerInputStream(new DerOutputStream().writeValue(choice).toByteArray()).getSequence();
    byte[] expanded = new DerOutputStream().writeValue(new DerValue(Tag.OctetString, both[1].toByteArray())).toByteArray();
    byte[] pkcs8 = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.ZERO))
            .writeValue(new DerValue(Tag.Sequence, info[1].toByteArray()))
            .writeValue(new DerValue(Tag.OctetString, expanded))))
        .toByteArray();
    return KeyFactory.getInstance("ML-DSA").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(pkcs8));
  }

  private JSONWebKey.Builder rebuild(JSONWebKey jwk) {
    return JSONWebKey.builder()
                     .alg(jwk.alg())
                     .crv(jwk.crv())
                     .kid(jwk.kid())
                     .kty(jwk.kty())
                     .priv(jwk.priv())
                     .pub(jwk.pub())
                     .use(jwk.use());
  }
}
