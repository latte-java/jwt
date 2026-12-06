/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.algorithm.mldsa;

import java.io.*;
import java.math.*;
import java.nio.charset.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.time.*;
import java.time.temporal.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.KeyPair;
import org.lattejava.jwt.Signer;
import org.lattejava.jwt.internal.*;
import org.lattejava.jwt.internal.der.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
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

  @DataProvider(name = "malformedPEM")
  public Object[][] malformedPEM() throws Exception {
    byte[] rawPublicKey = MLDSAKeys.rawPublicKey(MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED));
    byte[] seedChoice = new DerOutputStream().writeValue(new DerValue(0x80, RFC_9881_SEED)).toByteArray();
    byte[] trailing = Arrays.copyOf(seedChoice, seedChoice.length + 2);
    trailing[seedChoice.length] = 0x05;
    return new Object[][]{
        {"PKCS#8 with NULL AlgorithmIdentifier parameters", privateKeyPEM(pkcs8(algorithmIdentifierWithNull(), seedChoice))},
        {"PKCS#8 with trailing data after the seed", privateKeyPEM(pkcs8(algorithmIdentifier(), trailing))},
        {"PKCS#8 with a constructed [0] seed tag", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(0xA0, RFC_9881_SEED)).toByteArray()))},
        {"PKCS#8 with a 31-byte seed", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(0x80, Arrays.copyOf(RFC_9881_SEED, 31))).toByteArray()))},
        {"PKCS#8 with an empty private key", privateKeyPEM(pkcs8(algorithmIdentifier(), new byte[0]))},
        {"PKCS#8 both form with an INTEGER expanded key", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.OctetString, RFC_9881_SEED))
            .writeValue(new DerValue(BigInteger.ONE)))).toByteArray()))},
        {"PKCS#8 both form with a short expanded key", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.OctetString, RFC_9881_SEED))
            .writeValue(new DerValue(Tag.OctetString, new byte[10])))).toByteArray()))},
        {"SPKI with NULL AlgorithmIdentifier parameters", publicKeyPEM(spki(algorithmIdentifierWithNull(), rawPublicKey, 0))},
        {"SPKI with unused bits in the BIT STRING", publicKeyPEM(spki(algorithmIdentifier(), rawPublicKey, 1))},
        {"SPKI with a truncated public key", publicKeyPEM(spki(algorithmIdentifier(), Arrays.copyOf(rawPublicKey, 1311), 0))},
    };
  }

  @DataProvider(name = "misbehavingProviders")
  public Object[][] misbehavingProviders() {
    return new Object[][]{
        {Behavior.GENERATE_SEED},
        {Behavior.NEVER_READS},
        {Behavior.READS_TWICE},
        {Behavior.RESEEDS},
        {Behavior.WRONG_DERIVATION},
        {Behavior.WRONG_LENGTH},
    };
  }

  @DataProvider(name = "parameterSets")
  public Object[][] parameterSets() {
    return new Object[][]{
        {Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44(), 2420},
        {Algorithm.ML_DSA_65, KeyPairs.generateMLDSA_65(), 3309},
        {Algorithm.ML_DSA_87, KeyPairs.generateMLDSA_87(), 4627},
    };
  }

  @DataProvider(name = "pemForms")
  public Object[][] pemForms() {
    return new Object[][]{
        {Algorithm.ML_DSA_44, "ml_dsa/rfc9881_ml_dsa_44_seed.pem", "ml_dsa/rfc9881_ml_dsa_44_both.pem", "ml_dsa/ml_dsa_44_expanded.pem", "ml_dsa/rfc9881_ml_dsa_44_inconsistent.pem"},
        {Algorithm.ML_DSA_65, "ml_dsa/ml_dsa_65_seed.pem", "ml_dsa/ml_dsa_65_both.pem", "ml_dsa/ml_dsa_65_expanded.pem", "ml_dsa/ml_dsa_65_inconsistent.pem"},
        {Algorithm.ML_DSA_87, "ml_dsa/ml_dsa_87_seed.pem", "ml_dsa/ml_dsa_87_both.pem", "ml_dsa/ml_dsa_87_expanded.pem", "ml_dsa/ml_dsa_87_inconsistent.pem"},
    };
  }

  @DataProvider(name = "rfc9964")
  public Object[][] rfc9964() {
    return new Object[][]{
        {"ml_dsa/rfc9964_ml_dsa_44.json", Algorithm.ML_DSA_44},
        {"ml_dsa/rfc9964_ml_dsa_65.json", Algorithm.ML_DSA_65},
    };
  }

  @Test(dataProvider = "parameterSets")
  public void canVerify_onlyOwnParameterSet(Algorithm algorithm, KeyPair keyPair, int signatureLength) {
    // Use case: a verifier claims exactly the algorithm its key belongs to, and no other ML-DSA or classical algorithm
    Verifier verifier = Verifiers.forAsymmetric(algorithm, keyPair.publicKey());
    for (Algorithm other : List.of(Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87, Algorithm.ES256, Algorithm.Ed25519, Algorithm.HS256, Algorithm.RS256)) {
      assertEquals(verifier.canVerify(other), other == algorithm, other.name());
    }
    assertFalse(verifier.canVerify(null));
    assertTrue(verifier.canVerify(Algorithm.of(algorithm.name())));
  }

  @Test
  public void jwk_akp_algMismatch_rejected() {
    // Use case: Verifiers.fromJWK rejects any JWK whose alg, kty, and crv disagree across the ML-DSA boundary
    JSONWebKey jwk = JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey());
    JSONWebKey wrongAlg = rebuild(jwk).alg(Algorithm.ES256).kid("a").build();
    InvalidJWKException e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(wrongAlg));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);

    JSONWebKey edAlg = rebuild(jwk).alg(Algorithm.Ed25519).kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(edAlg));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);

    JSONWebKey withCrv = rebuild(jwk).crv("Ed25519").kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(withCrv));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);

    JSONWebKey missingAlg = rebuild(jwk).alg(null).kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(missingAlg));
    assertEquals(e.reason(), InvalidJWKException.Reason.MISSING_ALG);

    // An ML-DSA alg on a classical key type
    JSONWebKey okp = rebuild(JSONWebKey.from(KeyPairs.generateEd25519().publicKey())).alg(Algorithm.ML_DSA_44).kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(okp));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);

    JSONWebKey ec = rebuild(JSONWebKey.from(KeyPairs.generateEC_256().publicKey())).alg(Algorithm.ML_DSA_44).kid("a").build();
    e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(ec));
    assertEquals(e.reason(), InvalidJWKException.Reason.ALG_CRV_MISMATCH);
  }

  @Test
  public void jwk_akp_invalidPriv_rejected() {
    // Use case: RFC 9964 requires priv to be the 32-byte seed; an expanded key, or a seed for another key, is rejected
    KeyPair keyPair = KeyPairs.generateMLDSA_44();
    JSONWebKey jwk = JSONWebKey.from(PEM.decode(keyPair.privateKey()).<PrivateKey>getPrivateKey());
    assertNotNull(jwk.toPublicKey());

    JSONWebKey expanded = rebuild(jwk).priv(Base64URL.encodeToString(new byte[2560])).kid("a").build();
    expectException(JSONWebKeyParserException.class, expanded::toPublicKey);
    InvalidJWKException e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(expanded));
    assertEquals(e.reason(), InvalidJWKException.Reason.PARSE_FAILURE);

    JSONWebKey otherSeed = rebuild(jwk).priv(Base64URL.encodeToString(RFC_9881_SEED)).build();
    expectException(JSONWebKeyParserException.class, otherSeed::toPublicKey);
  }

  @Test
  public void jwk_akp_invalidPub_rejected() {
    // Use case: a pub that is not base64url fails to parse instead of producing a key
    JSONWebKey jwk = rebuild(JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey())).pub("!!!").build();
    expectException(JSONWebKeyParserException.class, jwk::toPublicKey);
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
  public void jwk_akp_pubForOtherParameterSet_rejected() {
    // Use case: a pub whose length belongs to another parameter set fails to parse instead of producing a key
    JSONWebKey jwk44 = JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey());
    JSONWebKey mislabeled = rebuild(jwk44).alg(Algorithm.ML_DSA_65).build();
    expectException(JSONWebKeyParserException.class, mislabeled::toPublicKey);

    JSONWebKey missingPub = rebuild(jwk44).pub(null).build();
    expectException(JSONWebKeyParserException.class, missingPub::toPublicKey);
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
  public void jwk_akp_thumbprintRequiresAlg() {
    // Use case: alg is a required thumbprint member for AKP keys, so a key without it has no thumbprint
    JSONWebKey jwk = rebuild(JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey())).alg(null).build();
    expectException(IllegalArgumentException.class, jwk::thumbprintSHA256);
  }

  @Test
  public void jwk_akp_x5c() throws Exception {
    // Use case: the leaf certificate in x5c must carry the same ML-DSA parameter set and public key as pub
    PublicKey publicKey44 = PEM.decode(KeyPairs.generateMLDSA_44().publicKey()).getPublicKey();
    X509Certificate certificate44 = certificate(publicKey44);
    if (FipsEnabled) {
      // BC-FIPS serves the certificate factory but has no ML-DSA, so the certificate's public key is null. Both paths
      // fail with a clear exception.
      assertNull(certificate44.getPublicKey());
      expectException(JSONWebKeyException.class, () -> JSONWebKey.from(certificate44));

      JSONWebKey withX5c = rebuild(JSONWebKey.from(publicKey44)).x5c(List.of(encoded(certificate44))).build();
      expectException(JSONWebKeyParserException.class, withX5c::toPublicKey);
      return;
    }

    JSONWebKey jwk = JSONWebKey.from(certificate44);
    assertEquals(jwk.alg(), Algorithm.ML_DSA_44);
    assertEquals(jwk.x5c().size(), 1);
    assertEquals(MLDSAKeys.rawPublicKey(jwk.toPublicKey()), MLDSAKeys.rawPublicKey(publicKey44));

    // A certificate for another ML-DSA-44 key
    PublicKey other44 = PEM.decode(KeyPairs.generateMLDSA_44().publicKey()).getPublicKey();
    JSONWebKey otherKey = rebuild(jwk).x5c(List.of(encoded(certificate(other44)))).build();
    expectException(JSONWebKeyParserException.class, otherKey::toPublicKey);

    // A certificate for an ML-DSA-65 key
    PublicKey publicKey65 = PEM.decode(KeyPairs.generateMLDSA_65().publicKey()).getPublicKey();
    JSONWebKey otherSet = rebuild(jwk).x5c(List.of(encoded(certificate(publicKey65)))).build();
    expectException(JSONWebKeyParserException.class, otherSet::toPublicKey);

    // A certificate for an EC key
    PublicKey ecKey = PEM.decode(KeyPairs.generateEC_256().publicKey()).getPublicKey();
    JSONWebKey otherType = rebuild(jwk).x5c(List.of(encoded(certificate(ecKey)))).build();
    expectException(JSONWebKeyParserException.class, otherType::toPublicKey);
  }

  @Test
  public void keyGen_conformingProvider_accepted() {
    // Use case: a provider other than the JDK's that consumes the seed as FIPS 204 Algorithm 1 does passes the guard and
    // the known-answer test, and derives the same public key as the default provider
    PublicKey expected = MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED);
    PublicKey actual = MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED, new StubProvider(Behavior.CONFORMING));
    assertEquals(MLDSAKeys.rawPublicKey(actual), MLDSAKeys.rawPublicKey(expected));
  }

  @Test(dataProvider = "misbehavingProviders")
  public void keyGen_misbehavingProvider_rejected(Behavior behavior) {
    // Use case: a provider that reads the seed more than once, reads the wrong length, never reads it, draws other
    // randomness, or derives the key differently from FIPS 204 is rejected instead of producing a key for another seed
    expectException(IllegalStateException.class, () -> MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED, new StubProvider(behavior)));
  }

  @Test
  public void keyGen_rfc9964_mlDSA87_zeroSeed() throws Exception {
    // Use case: ML-DSA.KeyGen known answer for ML-DSA-87. RFC 9964 Appendix A.1 gives the ML-DSA-87 all-zero seed key
    // as a COSE key whose kid is its RFC 9679 COSE Key Thumbprint over kty, alg, and pub.
    PublicKey publicKey = MLDSAKeys.derivePublicKey("ML-DSA-87", new byte[32]);
    byte[] raw = MLDSAKeys.rawPublicKey(publicKey);
    assertEquals(raw.length, 2592);
    assertEquals(HexFormat.of().formatHex(coseThumbprint(-50, raw)), "d9bc439f97bd6d4093e68f0f3fcf09c9a97adf888ed7308dd565247a166cb4fa");
    assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)), "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa");
    assertEquals(JSONWebKey.from(publicKey).thumbprintSHA256(), "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU");
  }

  @Test
  public void keyGen_seedLength() {
    // Use case: a seed that is not exactly 32 bytes, or an unknown parameter set, is rejected before any key generation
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
  public void parameterSetName_nonMLDSAKey() {
    // Use case: a key that is not ML-DSA, including a secret key whose bytes look like a truncated DER SEQUENCE, has no
    // parameter set and does not throw
    assertNull(MLDSAKeys.parameterSetName(new javax.crypto.spec.SecretKeySpec(new byte[]{0x30, (byte) 0x84, 1, 1, 1, 1}, "HmacSHA256")));
    assertNull(MLDSAKeys.parameterSetName(PEM.decode(KeyPairs.generateEC_256().publicKey()).getPublicKey()));
    assertNull(MLDSAKeys.parameterSetName(null));
  }

  @Test(dataProvider = "pemForms")
  public void pem_forms(Algorithm algorithm, String seedFile, String bothFile, String expandedFile, String inconsistentFile) {
    // Use case: the RFC 9881 seed and both forms decode to the same key and public key; the expandedKey form signs but
    // has no seed, so it has neither a public key nor a JWK; a both form whose seed and expanded key disagree is rejected
    PEM seed = PEM.decode(readFile(seedFile));
    PEM both = PEM.decode(readFile(bothFile));
    assertEquals(both.getPublicKey().getEncoded(), seed.getPublicKey().getEncoded());
    assertEquals(MLDSAKeys.seed(seed.getPrivateKey()), RFC_9881_SEED);
    assertEquals(MLDSAKeys.seed(both.getPrivateKey()), RFC_9881_SEED);

    JSONWebKey jwk = JSONWebKey.from(both.<PrivateKey>getPrivateKey());
    assertEquals(Base64URL.decode(jwk.priv()), RFC_9881_SEED);
    assertSame(jwk.alg(), algorithm);

    PEM expanded = PEM.decode(readFile(expandedFile));
    assertNotNull(expanded.getPrivateKey());
    assertNull(expanded.getPublicKey());
    assertNull(MLDSAKeys.seed(expanded.getPrivateKey()));
    expectException(JSONWebKeyException.class, () -> JSONWebKey.from(expanded.<PrivateKey>getPrivateKey()));

    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(algorithm, expanded.<PrivateKey>getPrivateKey()));
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(Verifiers.forAsymmetric(algorithm, seed.<PublicKey>getPublicKey())));
    assertEquals(decoded.subject(), "abc");

    expectException(PEMDecoderException.class, () -> PEM.decode(readFile(inconsistentFile)));
  }

  @Test(dataProvider = "malformedPEM")
  public void pem_malformed_rejected(String description, String pem) {
    // Use case: malformed RFC 9881 encodings are rejected with PEMDecoderException, including the ones the JDK accepts
    expectException(PEMDecoderException.class, () -> PEM.decode(pem));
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

  @Test
  public void pem_v2PublicKeyField_ignored() throws Exception {
    // Use case: the optional OneAsymmetricKey publicKey field is never trusted; the public key is always derived from the
    // seed, even when the field carries another key
    byte[] otherPublicKey = MLDSAKeys.rawPublicKey(PEM.decode(KeyPairs.generateMLDSA_44().publicKey()).getPublicKey());
    byte[] bitString = new byte[otherPublicKey.length + 1];
    System.arraycopy(otherPublicKey, 0, bitString, 1, otherPublicKey.length);
    byte[] der = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.ONE))
            .writeValue(algorithmIdentifier())
            .writeValue(new DerValue(Tag.OctetString, new DerOutputStream().writeValue(new DerValue(0x80, RFC_9881_SEED)).toByteArray()))
            .writeValue(new DerValue(0x81, bitString))))
        .toByteArray();

    PEM pem = PEM.decode(privateKeyPEM(der));
    assertEquals(pem.getPublicKey().getEncoded(), MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED).getEncoded());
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

  @Test(dataProvider = "parameterSets")
  public void signAndVerify_wrongLengthSignature_rejected(Algorithm algorithm, KeyPair keyPair, int signatureLength) {
    // Use case: a signature one byte short, one byte long, or empty is rejected before the JCA verify call, and an
    // all-zero or all-0xFF signature of the right length fails verification
    Verifier verifier = Verifiers.forAsymmetric(algorithm, keyPair.publicKey());
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, new byte[signatureLength - 1]));
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, new byte[signatureLength + 1]));
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, new byte[0]));
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, new byte[signatureLength]));

    byte[] allOnes = new byte[signatureLength];
    Arrays.fill(allOnes, (byte) 0xFF);
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, allOnes));
  }

  @Test
  public void signer_parameterSetMismatch_rejected() {
    // Use case: asking for one parameter set with a key of another is rejected at construction, for signers and verifiers
    KeyPair keyPair = KeyPairs.generateMLDSA_44();
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.ML_DSA_65, keyPair.privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ML_DSA_87, keyPair.publicKey()));
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateEd25519().privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateEC_256().publicKey()));

    // An ML-DSA key passed to a classical algorithm's factory
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.ES256, keyPair.privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.Ed25519, keyPair.privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(Algorithm.Ed448, keyPair.privateKey()));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ES256, keyPair.publicKey()));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.RS256, keyPair.publicKey()));
  }

  @Test
  public void verifier_otherParameterSetToken_notResolved() {
    // Use case: a verifier bound to ML-DSA-65 does not claim an ML-DSA-44 token
    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44().privateKey()));
    Verifier verifier65 = MLDSAVerifier.newVerifier(KeyPairs.generateMLDSA_65().publicKey());
    assertFalse(verifier65.canVerify(Algorithm.ML_DSA_44));
    expectException(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(verifier65)));
  }

  @Test
  public void verifier_unusedBitsPublicKey_rejected() throws Exception {
    // Use case: the JDK accepts a SubjectPublicKeyInfo with unused bits and verifies against a truncated key; the
    // verifier refuses such a key at construction
    byte[] raw = MLDSAKeys.rawPublicKey(MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED));
    PublicKey publicKey = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki(algorithmIdentifier(), raw, 1)));
    expectException(InvalidKeyTypeException.class, () -> MLDSAVerifier.newVerifier(publicKey));
    expectException(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ML_DSA_44, publicKey));
  }

  private DerValue algorithmIdentifier() throws Exception {
    return new DerValue(Tag.Sequence, new DerOutputStream().writeValue(new DerValue(Tag.ObjectIdentifier, ObjectIdentifier.encode(ObjectIdentifier.ML_DSA_44))));
  }

  private DerValue algorithmIdentifierWithNull() throws Exception {
    return new DerValue(Tag.Sequence, new DerOutputStream()
        .writeValue(new DerValue(Tag.ObjectIdentifier, ObjectIdentifier.encode(ObjectIdentifier.ML_DSA_44)))
        .writeValue(DerValue.newNull()));
  }

  /**
   * A certificate for {@code subjectKey}, signed by a throwaway EC key (the X.509 builder does not sign with ML-DSA).
   */
  private X509Certificate certificate(PublicKey subjectKey) {
    PrivateKey signingKey = PEM.decode(KeyPairs.generateEC_256().privateKey()).getPrivateKey();
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return X509.builder()
               .serialNumber(BigInteger.ONE)
               .issuer("CN=Issuer")
               .subject("CN=Subject")
               .validity(now, now.plus(1, ChronoUnit.DAYS))
               .publicKey(subjectKey)
               .signingKey(signingKey)
               .signatureAlgorithm(Algorithm.ES256)
               .build();
  }

  /**
   * RFC 9679 COSE Key Thumbprint of an AKP key: SHA-256 over the deterministic CBOR map {1: 7, 3: alg, -1: pub}.
   */
  private byte[] coseThumbprint(int coseAlgorithm, byte[] publicKey) throws Exception {
    ByteArrayOutputStream cbor = new ByteArrayOutputStream();
    cbor.write(0xA3);
    cbor.write(0x01);
    cbor.write(0x07);
    cbor.write(0x03);
    cbor.write(0x38);
    cbor.write(-1 - coseAlgorithm);
    cbor.write(0x20);
    cbor.write(0x59);
    cbor.write(publicKey.length >> 8);
    cbor.write(publicKey.length & 0xFF);
    cbor.write(publicKey);
    return MessageDigest.getInstance("SHA-256").digest(cbor.toByteArray());
  }

  private String encoded(X509Certificate certificate) throws Exception {
    return Base64.getEncoder().encodeToString(certificate.getEncoded());
  }

  private byte[] pkcs8(DerValue algorithmIdentifier, byte[] privateKey) throws Exception {
    return new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.ZERO))
            .writeValue(algorithmIdentifier)
            .writeValue(new DerValue(Tag.OctetString, privateKey))))
        .toByteArray();
  }

  private String privateKeyPEM(byte[] der) {
    return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder().encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
  }

  private String publicKeyPEM(byte[] der) {
    return "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder().encodeToString(der) + "\n-----END PUBLIC KEY-----\n";
  }

  private JSONWebKey.Builder rebuild(JSONWebKey jwk) {
    return JSONWebKey.builder()
                     .alg(jwk.alg())
                     .crv(jwk.crv())
                     .e(jwk.e())
                     .kid(jwk.kid())
                     .kty(jwk.kty())
                     .n(jwk.n())
                     .priv(jwk.priv())
                     .pub(jwk.pub())
                     .use(jwk.use())
                     .x(jwk.x())
                     .x5c(jwk.x5c())
                     .y(jwk.y());
  }

  private byte[] spki(DerValue algorithmIdentifier, byte[] publicKey, int unusedBits) throws Exception {
    byte[] bitString = new byte[publicKey.length + 1];
    bitString[0] = (byte) unusedBits;
    System.arraycopy(publicKey, 0, bitString, 1, publicKey.length);
    return new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(algorithmIdentifier)
            .writeValue(new DerValue(Tag.BitString, bitString))))
        .toByteArray();
  }

  /**
   * How a {@link StubProvider} key generator treats the randomness it is given.
   */
  public enum Behavior {
    CONFORMING,
    GENERATE_SEED,
    NEVER_READS,
    READS_TWICE,
    RESEEDS,
    WRONG_DERIVATION,
    WRONG_LENGTH
  }

  /**
   * A {@link SecureRandom} that returns a fixed value, used to hand a chosen seed to the JDK's key generator.
   */
  private static final class FixedRandom extends SecureRandom {
    private final byte[] value;

    private FixedRandom(byte[] value) {
      this.value = value;
    }

    @Override
    public void nextBytes(byte[] bytes) {
      System.arraycopy(value, 0, bytes, 0, bytes.length);
    }
  }

  /**
   * An ML-DSA key generator that treats the supplied randomness as its {@link Behavior} says, then delegates key
   * generation to the JDK.
   */
  private static final class StubKeyPairGenerator extends KeyPairGeneratorSpi {
    private final Behavior behavior;
    private final String parameterSet;
    private SecureRandom random;

    private StubKeyPairGenerator(String parameterSet, Behavior behavior) {
      this.behavior = behavior;
      this.parameterSet = parameterSet;
    }

    @Override
    public java.security.KeyPair generateKeyPair() {
      byte[] seed = new byte[32];
      switch (behavior) {
        case CONFORMING -> random.nextBytes(seed);
        case GENERATE_SEED -> {
          random.nextBytes(seed);
          random.generateSeed(32);
        }
        case NEVER_READS -> {
        }
        case READS_TWICE -> {
          random.nextBytes(seed);
          random.nextBytes(new byte[32]);
        }
        case RESEEDS -> {
          random.nextBytes(seed);
          random.setSeed(new byte[32]);
        }
        case WRONG_DERIVATION -> {
          random.nextBytes(seed);
          seed[0] ^= 0x01;
        }
        case WRONG_LENGTH -> random.nextBytes(new byte[64]);
      }

      try {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(parameterSet, "SUN");
        generator.initialize(new NamedParameterSpec(parameterSet), new FixedRandom(seed));
        return generator.generateKeyPair();
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
    }

    @Override
    public void initialize(AlgorithmParameterSpec params, SecureRandom random) {
      this.random = random;
    }

    @Override
    public void initialize(int keysize, SecureRandom random) {
      this.random = random;
    }
  }

  /**
   * A JCA provider whose ML-DSA key generators are {@link StubKeyPairGenerator} instances. Each instance has a unique
   * name, so the library's per-provider known-answer cache does not carry over between tests.
   */
  private static final class StubProvider extends Provider {
    private StubProvider(Behavior behavior) {
      super("MLDSATest-" + behavior + "-" + UUID.randomUUID(), "1.0", "ML-DSA key generator stub");
      for (String parameterSet : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
        putService(new Service(this, "KeyPairGenerator", parameterSet, StubKeyPairGenerator.class.getName(), null, null) {
          @Override
          public Object newInstance(Object constructorParameter) {
            return new StubKeyPairGenerator(parameterSet, behavior);
          }
        });
      }
    }
  }
}
