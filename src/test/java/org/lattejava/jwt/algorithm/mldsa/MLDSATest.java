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

  @DataProvider(name = "algorithmMismatchJWKs")
  public Object[][] algorithmMismatchJWKs() {
    JSONWebKey mlDSA44 = JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey());
    JSONWebKey ed25519 = JSONWebKey.from(KeyPairs.generateEd25519().publicKey());
    JSONWebKey ec256 = JSONWebKey.from(KeyPairs.generateEC_256().publicKey());
    return new Object[][]{
        // An AKP key labeled with a classical algorithm
        {rebuild(mlDSA44).alg(Algorithm.ES256).kid("a").build(), InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [a] has inconsistent [alg=ES256], [kty=AKP], [crv=null]"},
        {rebuild(mlDSA44).alg(Algorithm.Ed25519).kid("a").build(), InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [a] has inconsistent [alg=Ed25519], [kty=AKP], [crv=null]"},
        // An AKP key that carries a curve
        {rebuild(mlDSA44).crv("Ed25519").kid("a").build(), InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [a] has inconsistent [alg=ML-DSA-44], [kty=AKP], [crv=Ed25519]"},
        // An AKP key with no algorithm
        {rebuild(mlDSA44).alg(null).kid("a").build(), InvalidJWKException.Reason.MISSING_ALG, "JWK [a] is missing required member [alg]"},
        // A classical key labeled with an ML-DSA algorithm
        {rebuild(ed25519).alg(Algorithm.ML_DSA_44).kid("a").build(), InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [a] has inconsistent [alg=ML-DSA-44], [kty=OKP], [crv=Ed25519]"},
        {rebuild(ec256).alg(Algorithm.ML_DSA_44).kid("a").build(), InvalidJWKException.Reason.ALG_CRV_MISMATCH, "JWK [a] has inconsistent [alg=ML-DSA-44], [kty=EC], [crv=P-256]"},
    };
  }

  @DataProvider(name = "invalidPrivs")
  public Object[][] invalidPrivs() {
    JSONWebKey jwk = JSONWebKey.from(PEM.decode(KeyPairs.generateMLDSA_44().privateKey()).<PrivateKey>getPrivateKey());
    return new Object[][]{
        // An expanded private key in place of the seed
        {rebuild(jwk).priv(Base64URL.encodeToString(new byte[2560])).kid("a").build(), "Expected AKP [priv] to be the [32]-byte seed but found [2560] bytes"},
        // The seed of another key
        {rebuild(jwk).priv(Base64URL.encodeToString(RFC_9881_SEED)).kid("a").build(), "AKP [priv] does not match [pub]"},
    };
  }

  @DataProvider(name = "keyAlgorithmMismatches")
  public Object[][] keyAlgorithmMismatches() {
    KeyPair mlDSA44 = KeyPairs.generateMLDSA_44();
    return new Object[][]{
        // An ML-DSA key of another parameter set
        {Algorithm.ML_DSA_65, mlDSA44, "ML-DSA key uses parameter set [ML-DSA-44] but requested algorithm [ML-DSA-65]", "ML-DSA key uses parameter set [ML-DSA-44] but requested algorithm [ML-DSA-65]"},
        {Algorithm.ML_DSA_87, mlDSA44, "ML-DSA key uses parameter set [ML-DSA-44] but requested algorithm [ML-DSA-87]", "ML-DSA key uses parameter set [ML-DSA-44] but requested algorithm [ML-DSA-87]"},
        // A classical key for an ML-DSA algorithm
        {Algorithm.ML_DSA_44, KeyPairs.generateEd25519(), "Expected an ML-DSA key but found [{{algorithm}}]", "Expected an ML-DSA key but found [{{algorithm}}]"},
        {Algorithm.ML_DSA_44, KeyPairs.generateEC_256(), "Expected an ML-DSA key but found [{{algorithm}}]", "Expected an ML-DSA key but found [{{algorithm}}]"},
        // An ML-DSA key for a classical algorithm
        {Algorithm.ES256, mlDSA44, "Expected private key of type [ECPrivateKey] but found [NamedPKCS8Key]", "Expected public key of type [ECPublicKey] but found [NamedX509Key]"},
        {Algorithm.Ed25519, mlDSA44, "Expected private key of type [EdECPrivateKey] but found [NamedPKCS8Key]", "Expected public key of type [EdECPublicKey] but found [NamedX509Key]"},
        {Algorithm.Ed448, mlDSA44, "Expected private key of type [EdECPrivateKey] but found [NamedPKCS8Key]", "Expected public key of type [EdECPublicKey] but found [NamedX509Key]"},
        {Algorithm.RS256, mlDSA44, "Expected private key of type [RSAPrivateKey] but found [NamedPKCS8Key]", "Expected public key of type [RSAPublicKey] but found [NamedX509Key]"},
    };
  }

  @DataProvider(name = "malformedPEM")
  public Object[][] malformedPEM() throws Exception {
    byte[] rawPublicKey = MLDSAKeys.rawPublicKey(MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED));
    byte[] seedChoice = new DerOutputStream().writeValue(new DerValue(0x80, RFC_9881_SEED)).toByteArray();
    byte[] trailing = Arrays.copyOf(seedChoice, seedChoice.length + 2);
    trailing[seedChoice.length] = 0x05;
    return new Object[][]{
        {"PKCS#8 with NULL AlgorithmIdentifier parameters", privateKeyPEM(pkcs8(algorithmIdentifierWithNull(), seedChoice)), "Expected no parameters in the ML-DSA AlgorithmIdentifier"},
        {"PKCS#8 with trailing data after the seed", privateKeyPEM(pkcs8(algorithmIdentifier(), trailing)), "Unexpected trailing data after the [ML-DSA-44] private key"},
        {"SPKI with NULL AlgorithmIdentifier parameters", publicKeyPEM(spki(algorithmIdentifierWithNull(), rawPublicKey, 0)), "Expected no parameters in the ML-DSA AlgorithmIdentifier"},
        {"SPKI with unused bits in the BIT STRING", publicKeyPEM(spki(algorithmIdentifier(), rawPublicKey, 1)), "Invalid ML-DSA public key encoding"},
        {"SPKI with a truncated public key", publicKeyPEM(spki(algorithmIdentifier(), Arrays.copyOf(rawPublicKey, 1311), 0)), "Invalid ML-DSA public key encoding"},
    };
  }

  @DataProvider(name = "malformedPEMRejectedByJDK")
  public Object[][] malformedPEMRejectedByJDK() throws Exception {
    return new Object[][]{
        {"PKCS#8 with a constructed [0] seed tag", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(0xA0, RFC_9881_SEED)).toByteArray()))},
        {"PKCS#8 with a 31-byte seed", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(0x80, Arrays.copyOf(RFC_9881_SEED, 31))).toByteArray()))},
        {"PKCS#8 with an empty private key", privateKeyPEM(pkcs8(algorithmIdentifier(), new byte[0]))},
        {"PKCS#8 both form with an INTEGER expanded key", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.OctetString, RFC_9881_SEED))
            .writeValue(new DerValue(BigInteger.ONE)))).toByteArray()))},
        {"PKCS#8 both form with a short expanded key", privateKeyPEM(pkcs8(algorithmIdentifier(), new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.OctetString, RFC_9881_SEED))
            .writeValue(new DerValue(Tag.OctetString, new byte[10])))).toByteArray()))},
    };
  }

  @DataProvider(name = "misbehavingProviders")
  public Object[][] misbehavingProviders() {
    return new Object[][]{
        {Behavior.GENERATE_SEED, "Expected only a single request for the ML-DSA seed but found a request for [32] seed bytes"},
        {Behavior.NEVER_READS, "Expected the ML-DSA key generator to read the seed exactly once but it read [0] times"},
        {Behavior.READS_TWICE, "Expected a single request for [32] bytes of randomness but found a request for [32] bytes after [1] prior requests"},
        {Behavior.RESEEDS, "Expected only a single request for the ML-DSA seed but found an attempt to reseed"},
        {Behavior.WRONG_DERIVATION, "The [{{provider}}] ML-DSA key generator failed the [ML-DSA-65] known-answer test"},
        {Behavior.WRONG_LENGTH, "Expected a single request for [32] bytes of randomness but found a request for [64] bytes after [0] prior requests"},
    };
  }

  @DataProvider(name = "mlDSAOIDs")
  public Object[][] mlDSAOIDs() {
    return new Object[][]{{ObjectIdentifier.ML_DSA_44}, {ObjectIdentifier.ML_DSA_65}, {ObjectIdentifier.ML_DSA_87}};
  }

  @DataProvider(name = "nonMLDSAKeys")
  public Object[][] nonMLDSAKeys() {
    return new Object[][]{
        // A secret key whose bytes look like a truncated DER SEQUENCE
        {new javax.crypto.spec.SecretKeySpec(new byte[]{0x30, (byte) 0x84, 1, 1, 1, 1}, "HmacSHA256")},
        {PEM.decode(KeyPairs.generateEC_256().publicKey()).getPublicKey()},
        {null},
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

  @DataProvider(name = "seedInputs")
  public Object[][] seedInputs() {
    return new Object[][]{
        {"ML-DSA-44", new byte[31], "Expected an ML-DSA seed of [32] bytes but found [31]"},
        {"ML-DSA-44", new byte[33], "Expected an ML-DSA seed of [32] bytes but found [33]"},
        {"ML-DSA-99", new byte[32], "Expected an ML-DSA parameter set [ML-DSA-44], [ML-DSA-65], or [ML-DSA-87] but found [ML-DSA-99]"},
    };
  }

  @DataProvider(name = "unusablePubs")
  public Object[][] unusablePubs() {
    JSONWebKey jwk = JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey());
    return new Object[][]{
        // Not base64url
        {rebuild(jwk).pub("!!!").build(), "Failed to parse JWK", "Illegal base64 character 21"},
        // The length of another parameter set's public key
        {rebuild(jwk).alg(Algorithm.ML_DSA_65).build(), "Failed to parse JWK", "Expected an [ML-DSA-65] public key of [1952] bytes but found [1312]"},
        // Missing
        {rebuild(jwk).pub(null).build(), "AKP key is missing required member [pub]", null},
    };
  }

  @DataProvider(name = "verifierClaims")
  public Object[][] verifierClaims() {
    List<Object[]> rows = new ArrayList<>();
    Map<Algorithm, KeyPair> keyPairs = Map.of(Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44(),
        Algorithm.ML_DSA_65, KeyPairs.generateMLDSA_65(),
        Algorithm.ML_DSA_87, KeyPairs.generateMLDSA_87());
    List<Algorithm> candidates = List.of(Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87, Algorithm.ES256,
        Algorithm.Ed25519, Algorithm.HS256, Algorithm.RS256);
    for (Map.Entry<Algorithm, KeyPair> entry : keyPairs.entrySet()) {
      for (Algorithm candidate : candidates) {
        rows.add(new Object[]{entry.getKey(), entry.getValue(), candidate, candidate == entry.getKey()});
      }

      // The same name looked up again
      rows.add(new Object[]{entry.getKey(), entry.getValue(), Algorithm.of(entry.getKey().name()), true});
    }
    return rows.toArray(new Object[0][]);
  }

  @DataProvider(name = "wrongSignatures")
  public Object[][] wrongSignatures() {
    List<Object[]> rows = new ArrayList<>();
    for (Object[] row : parameterSets()) {
      int length = (int) row[2];
      byte[] allOnes = new byte[length];
      Arrays.fill(allOnes, (byte) 0xFF);
      // One byte short, one byte long, and empty
      rows.add(new Object[]{row[0], row[1], new byte[length - 1]});
      rows.add(new Object[]{row[0], row[1], new byte[length + 1]});
      rows.add(new Object[]{row[0], row[1], new byte[0]});
      // The right length, but no valid signature
      rows.add(new Object[]{row[0], row[1], new byte[length]});
      rows.add(new Object[]{row[0], row[1], allOnes});
    }
    return rows.toArray(new Object[0][]);
  }

  @DataProvider(name = "x5cMismatches")
  public Object[][] x5cMismatches() {
    return new Object[][]{
        // A certificate for another key of the same parameter set
        {PEM.decode(KeyPairs.generateMLDSA_44().publicKey()).getPublicKey(), "Certificate in [x5c] does not match [pub]", "Unable to read the public key of the certificate in [x5c], the provider may not support its algorithm"},
        // A certificate for a key of another parameter set
        {PEM.decode(KeyPairs.generateMLDSA_65().publicKey()).getPublicKey(), "Certificate in [x5c] uses parameter set [ML-DSA-65] but JWK declares [alg] [ML-DSA-44]", "Unable to read the public key of the certificate in [x5c], the provider may not support its algorithm"},
        // A certificate for a classical key
        {PEM.decode(KeyPairs.generateEC_256().publicKey()).getPublicKey(), "Public key in [x5c] does not match the key type declared in [kty]", "Public key in [x5c] does not match the key type declared in [kty]"},
    };
  }

  @Test(dataProvider = "verifierClaims")
  public void canVerify_onlyOwnParameterSet(Algorithm algorithm, KeyPair keyPair, Algorithm candidate, boolean expected) {
    // Use case: A verifier claims exactly the algorithm its key belongs to and no other ML-DSA or classical algorithm.
    Verifier verifier = Verifiers.forAsymmetric(algorithm, keyPair.publicKey());
    assertEquals(verifier.canVerify(candidate), expected);
  }

  @Test
  public void canVerify_null() {
    // Use case: A verifier does not claim a missing algorithm.
    assertFalse(Verifiers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44().publicKey()).canVerify(null));
  }

  @Test(dataProvider = "algorithmMismatchJWKs")
  public void jwk_akp_algMismatch_rejected(JSONWebKey jwk, InvalidJWKException.Reason reason, String message) {
    // Use case: A JWK whose algorithm, key type and curve disagree across the ML-DSA boundary yields no verifier, and
    // the rejection names the disagreement.
    InvalidJWKException e = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(jwk));
    assertEquals(e.reason(), reason);
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "invalidPrivs")
  public void jwk_akp_invalidPriv_rejected(JSONWebKey jwk, String message) {
    // Use case: A priv that is not the seed of the key's own pub is rejected when the key is read and when a verifier
    // is built from it.
    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, jwk::toPublicKey);
    assertEquals(e.getMessage(), message);

    InvalidJWKException fromJWK = expectThrows(InvalidJWKException.class, () -> Verifiers.fromJWK(jwk));
    assertEquals(fromJWK.reason(), InvalidJWKException.Reason.PARSE_FAILURE);
  }

  @Test
  public void jwk_akp_privateMaterialHandling() {
    // Use case: The private seed is redacted from the string form and dropped from the public form, which keeps the
    // public key and the thumbprint.
    JSONWebKey jwk = JSONWebKey.from(KeyPairs.generateMLDSA_65().privateKey());
    assertNotNull(jwk.priv());
    assertTrue(new JSONWebKeyParser().containsPrivateKeyParams(jwk));

    // The string form redacts the seed and keeps the public key.
    Map<String, Object> printed = JSONBridge.parse(jwk.toString().getBytes(StandardCharsets.UTF_8));
    assertEquals(printed.get("priv"), "***");
    assertEquals(printed.get("pub"), jwk.pub());

    // The public form has no seed.
    JSONWebKey publicJWK = jwk.toPublicJSONWebKey();
    assertNull(publicJWK.priv());
    assertEquals(publicJWK.pub(), jwk.pub());
    assertFalse(new JSONWebKeyParser().containsPrivateKeyParams(publicJWK));
    assertEquals(publicJWK.thumbprintSHA256(), jwk.thumbprintSHA256());
  }

  @Test
  public void jwk_akp_roundTripThroughJSON() {
    // Use case: An AKP JWK written as JSON reads back equal, and the key it reads back as verifies a token.
    KeyPair keyPair = KeyPairs.generateMLDSA_87();
    JSONWebKey jwk = rebuild(JSONWebKey.from(keyPair.publicKey())).kid("key-1").build();

    // Write the key and check its members.
    Map<String, Object> json = JSONBridge.parse(jwk.toJSON().getBytes(StandardCharsets.UTF_8));
    assertEquals(json, Map.of("alg", "ML-DSA-87", "kid", "key-1", "kty", "AKP", "pub", jwk.pub(), "use", "sig"));

    // Read it back through both entry points.
    JSONWebKey parsed = JSONWebKey.fromMap(json);
    assertEquals(parsed, jwk);
    assertEquals(JSONWebKey.fromJSON(jwk.toJSON().getBytes(StandardCharsets.UTF_8)), jwk);

    // The parsed key verifies a token signed by the private key.
    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(Algorithm.ML_DSA_87, keyPair.privateKey(), "key-1"));
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.byKid(Map.of("key-1", Verifiers.fromJWK(parsed))));
    assertEquals(decoded.subject(), "abc");
  }

  @Test
  public void jwk_akp_thumbprintRequiresAlg() {
    // Use case: An AKP key without an algorithm has no thumbprint, because the algorithm is a required member.
    JSONWebKey jwk = rebuild(JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey())).alg(null).build();
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, jwk::thumbprintSHA256);
    assertEquals(e.getMessage(), "JWK is missing required thumbprint member [alg]");
  }

  @Test(dataProvider = "unusablePubs")
  public void jwk_akp_unusablePub_rejected(JSONWebKey jwk, String message, String causeMessage) {
    // Use case: An AKP key whose pub is missing, isn't base64url, or doesn't fit its parameter set yields no public
    // key, with the decoding fault as the cause when there is one.
    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, jwk::toPublicKey);
    assertEquals(e.getMessage(), message);
    assertEquals(e.getCause() != null ? e.getCause().getMessage() : null, causeMessage);
  }

  @Test
  public void jwk_akp_x5c() throws Exception {
    // Use case: A JWK built from a certificate carries the certificate and reads back as its key, or fails clearly when
    // the provider can't read ML-DSA keys.
    PublicKey publicKey44 = PEM.decode(KeyPairs.generateMLDSA_44().publicKey()).getPublicKey();
    X509Certificate certificate44 = certificate(publicKey44);
    if (FipsEnabled) {
      // BC-FIPS serves the certificate factory but has no ML-DSA, so the certificate's public key is null.
      assertNull(certificate44.getPublicKey());
      JSONWebKeyException e = expectThrows(JSONWebKeyException.class, () -> JSONWebKey.from(certificate44));
      assertEquals(e.getMessage(), "Unable to read the certificate's public key, the provider may not support its algorithm");
      return;
    }

    JSONWebKey jwk = JSONWebKey.from(certificate44);
    assertEquals(jwk.alg(), Algorithm.ML_DSA_44);
    assertEquals(jwk.x5c(), List.of(encoded(certificate44)));
    assertEquals(MLDSAKeys.rawPublicKey(jwk.toPublicKey()), MLDSAKeys.rawPublicKey(publicKey44));
  }

  @Test(dataProvider = "x5cMismatches")
  public void jwk_akp_x5cMismatch_rejected(PublicKey certificateKey, String message, String fipsMessage) throws Exception {
    // Use case: A JWK whose leaf certificate holds a key other than its pub yields no public key. Under BC-FIPS, which
    // can't read ML-DSA certificate keys, the certificate is refused as unreadable.
    JSONWebKey jwk = rebuild(JSONWebKey.from(KeyPairs.generateMLDSA_44().publicKey())).x5c(List.of(encoded(certificate(certificateKey)))).build();
    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, jwk::toPublicKey);
    assertEquals(e.getMessage(), FipsEnabled ? fipsMessage : message);
  }

  @Test
  public void keyGen_conformingProvider_accepted() {
    // Use case: A provider other than the default that consumes the seed as FIPS 204 does passes the guard and derives
    // the same public key as the default provider.
    PublicKey expected = MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED);
    PublicKey actual = MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED, new StubProvider(Behavior.CONFORMING));
    assertEquals(MLDSAKeys.rawPublicKey(actual), MLDSAKeys.rawPublicKey(expected));
  }

  @Test(dataProvider = "misbehavingProviders")
  public void keyGen_misbehavingProvider_rejected(Behavior behavior, String message) {
    // Use case: A provider that uses the seed in any way other than FIPS 204 does is refused instead of producing a key
    // for another seed.
    StubProvider provider = new StubProvider(behavior);
    IllegalStateException e = expectThrows(IllegalStateException.class, () -> MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED, provider));
    assertEquals(e.getMessage(), message.replace("{{provider}}", provider.getName()));
  }

  @Test
  public void keyGen_rfc9964_mlDSA87_zeroSeed() throws Exception {
    // Use case: The all-zero seed derives the RFC 9964 Appendix A.1 example key, whose COSE and JWK thumbprints match
    // the published values.
    PublicKey publicKey = MLDSAKeys.derivePublicKey("ML-DSA-87", new byte[32]);
    byte[] raw = MLDSAKeys.rawPublicKey(publicKey);
    assertEquals(raw.length, 2592);
    assertEquals(HexFormat.of().formatHex(coseThumbprint(-50, raw)), "d9bc439f97bd6d4093e68f0f3fcf09c9a97adf888ed7308dd565247a166cb4fa");
    assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)), "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa");
    assertEquals(JSONWebKey.from(publicKey).thumbprintSHA256(), "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU");
  }

  @Test(dataProvider = "seedInputs")
  public void keyGen_seedOrParameterSet_rejected(String parameterSet, byte[] seed, String message) {
    // Use case: A seed of the wrong length, or an unknown parameter set, is rejected before any key is generated.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> MLDSAKeys.derivePublicKey(parameterSet, seed));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "keyAlgorithmMismatches")
  public void keyType_algorithmMismatch_rejected(Algorithm algorithm, KeyPair keyPair, String signerMessage, String verifierMessage) {
    // Use case: A key of another parameter set or family is rejected at construction by both the signer and the
    // verifier factories.
    // The key's algorithm name depends on the provider.
    InvalidKeyTypeException signer = expectThrows(InvalidKeyTypeException.class, () -> Signers.forAsymmetric(algorithm, keyPair.privateKey()));
    assertEquals(signer.getMessage(), signerMessage.replace("{{algorithm}}", PEM.decode(keyPair.privateKey()).getPrivateKey().getAlgorithm()));

    InvalidKeyTypeException verifier = expectThrows(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(algorithm, keyPair.publicKey()));
    assertEquals(verifier.getMessage(), verifierMessage.replace("{{algorithm}}", PEM.decode(keyPair.publicKey()).getPublicKey().getAlgorithm()));
  }

  @Test(dataProvider = "mlDSAOIDs")
  public void keyType_forOid(String oid) {
    // Use case: Each ML-DSA OID resolves to the AKP key type.
    assertSame(KeyType.forOid(oid), KeyType.AKP);
  }

  @Test
  public void keyType_and_algorithm_lookup() {
    // Use case: The AKP key type and the ML-DSA algorithm names resolve to the interned constants.
    assertSame(KeyType.of("AKP"), KeyType.AKP);
    assertSame(Algorithm.of("ML-DSA-65"), Algorithm.ML_DSA_65);
  }

  @Test(dataProvider = "nonMLDSAKeys")
  public void parameterSetName_nonMLDSAKey(Key key) {
    // Use case: A key that is not ML-DSA has no parameter set, and asking does not throw.
    assertNull(MLDSAKeys.parameterSetName(key));
  }

  @Test(dataProvider = "pemForms")
  public void pem_forms(Algorithm algorithm, String seedFile, String bothFile, String expandedFile, String inconsistentFile) {
    // Use case: The seed and both forms decode to the same key, the expanded form signs but has no public key or JWK,
    // and a both form whose halves disagree is rejected.
    // The seed and both forms carry the same seed and public key.
    PEM seed = PEM.decode(readFile(seedFile));
    PEM both = PEM.decode(readFile(bothFile));
    assertEquals(both.getPublicKey().getEncoded(), seed.getPublicKey().getEncoded());
    assertEquals(MLDSAKeys.seed(seed.getPrivateKey()), RFC_9881_SEED);
    assertEquals(MLDSAKeys.seed(both.getPrivateKey()), RFC_9881_SEED);

    // The both form converts to a JWK holding the seed.
    JSONWebKey jwk = JSONWebKey.from(both.<PrivateKey>getPrivateKey());
    assertEquals(Base64URL.decode(jwk.priv()), RFC_9881_SEED);
    assertSame(jwk.alg(), algorithm);

    // The expanded form has no seed, so no public key and no JWK.
    PEM expanded = PEM.decode(readFile(expandedFile));
    assertNotNull(expanded.getPrivateKey());
    assertNull(expanded.getPublicKey());
    assertNull(MLDSAKeys.seed(expanded.getPrivateKey()));
    JSONWebKeyException noJWK = expectThrows(JSONWebKeyException.class, () -> JSONWebKey.from(expanded.<PrivateKey>getPrivateKey()));
    assertEquals(noJWK.getMessage(), "The [" + algorithm.name() + "] private key does not carry its seed, so it cannot be represented as a JWK");

    // The expanded form still signs a token the seed form's public key verifies.
    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(algorithm, expanded.<PrivateKey>getPrivateKey()));
    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(Verifiers.forAsymmetric(algorithm, seed.<PublicKey>getPublicKey())));
    assertEquals(decoded.subject(), "abc");

    // A both form whose seed and expanded key disagree is rejected by the JDK.
    PEMDecoderException e = expectThrows(PEMDecoderException.class, () -> PEM.decode(readFile(inconsistentFile)));
    assertEquals(rootCause(e).getClass(), InvalidKeyException.class);
  }

  @Test(dataProvider = "malformedPEM")
  public void pem_malformed_rejected(String description, String pem, String message) {
    // Use case: A malformed encoding that the JDK would accept is rejected by this library's own checks, with an error
    // naming the check that failed.
    PEMDecoderException e = expectThrows(PEMDecoderException.class, () -> PEM.decode(pem));
    assertEquals(e.getCause() != null ? e.getCause().getMessage() : e.getMessage(), message, description);
  }

  @Test(dataProvider = "malformedPEMRejectedByJDK")
  public void pem_malformed_rejectedByJDK(String description, String pem) {
    // Use case: A malformed private key choice that the JDK refuses surfaces as a PEM decoding failure caused by the
    // JDK's invalid key error.
    PEMDecoderException e = expectThrows(PEMDecoderException.class, () -> PEM.decode(pem));
    assertEquals(rootCause(e).getClass(), InvalidKeyException.class, description);
  }

  @Test
  public void pem_rfc9881_seed() throws Exception {
    // Use case: The RFC 9881 Appendix C.1.1.1 seed-format key decodes, and its derived public key matches the
    // Appendix C.2 public key.
    PEM pem = PEM.decode(readFile("ml_dsa/rfc9881_ml_dsa_44_seed.pem"));
    PublicKey publicKey = pem.getPublicKey();
    assertNotNull(publicKey);
    assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded())), "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be");
    assertEquals(MLDSAKeys.seed(pem.getPrivateKey()), RFC_9881_SEED);
  }

  @Test
  public void pem_v2PublicKeyField_ignored() throws Exception {
    // Use case: The optional public key field of a private key file is never trusted; the public key always comes
    // from the seed, even when the field carries another key.
    // Build a private key file whose public key field holds another key.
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
    // Use case: The RFC 9964 Appendix A.1 example JWK parses with its thumbprint as its key ID, its seed derives its
    // public key, and the example JWS verifies.
    Map<String, Object> vector = JSONBridge.parse(readFile(file).getBytes(StandardCharsets.UTF_8));
    @SuppressWarnings("unchecked")
    JSONWebKey jwk = JSONWebKey.fromMap((Map<String, Object>) vector.get("jwk"));
    assertSame(jwk.kty(), KeyType.AKP);
    assertSame(jwk.alg(), algorithm);
    assertEquals(jwk.thumbprintSHA256(), jwk.kid());

    // The seed in priv derives exactly the example's pub.
    PrivateKey privateKey = MLDSAKeys.privateKeyFromSeed(algorithm.name(), Base64URL.decode(jwk.priv()));
    JSONWebKey converted = JSONWebKey.from(privateKey);
    assertEquals(converted.pub(), jwk.pub());
    assertEquals(converted.priv(), jwk.priv());
    assertEquals(converted.alg(), algorithm);
    assertEquals(converted.thumbprintSHA256(), jwk.kid());

    // The example JWS verifies against the key parsed from the JWK.
    String[] parts = ((String) vector.get("jws")).split("\\.");
    byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
    Verifier verifier = Verifiers.fromJWK(jwk);
    assertTrue(verifier.canVerify(algorithm));
    verifier.verify(signingInput, Base64URL.decode(parts[2]));

    // A one-bit change to the signature fails.
    byte[] tampered = Base64URL.decode(parts[2]);
    tampered[100] ^= 0x01;
    expectThrows(InvalidJWTSignatureException.class, () -> verifier.verify(signingInput, tampered));

    // A signature made with the example seed verifies against the example public key.
    byte[] signature = Signers.forAsymmetric(algorithm, privateKey).sign(signingInput);
    verifier.verify(signingInput, signature);
  }

  @Test(dataProvider = "parameterSets")
  public void signAndVerify(Algorithm algorithm, KeyPair keyPair, int signatureLength) {
    // Use case: A token signed with each parameter set decodes, carries a signature of that set's length, and names the
    // set and key ID in its header.
    Signer signer = Signers.forAsymmetric(algorithm, keyPair.privateKey(), "k1");
    assertSame(signer.algorithm(), algorithm);
    String token = new JWTEncoder().encode(JWT.builder().subject("123").build(), signer);
    assertEquals(Base64URL.decode(token.substring(token.lastIndexOf('.') + 1)).length, signatureLength);

    JWT decoded = new JWTDecoder().decode(token, VerifierResolver.of(Verifiers.forAsymmetric(algorithm, keyPair.publicKey())));
    assertEquals(decoded.subject(), "123");
    assertEquals(decoded.header().alg(), algorithm);
    assertEquals(decoded.header().kid(), "k1");
  }

  @Test(dataProvider = "wrongSignatures")
  public void signAndVerify_wrongSignature_rejected(Algorithm algorithm, KeyPair keyPair, byte[] signature) {
    // Use case: A signature of the wrong length, or of the right length but not valid, fails verification. The
    // exception carries no message, so that a caller learns nothing about why.
    Verifier verifier = Verifiers.forAsymmetric(algorithm, keyPair.publicKey());
    InvalidJWTSignatureException e = expectThrows(InvalidJWTSignatureException.class, () -> verifier.verify(new byte[]{1}, signature));
    assertNull(e.getMessage());
  }

  @Test
  public void verifier_otherParameterSetToken_notResolved() {
    // Use case: A verifier bound to one parameter set does not claim a token signed with another, so no verifier is
    // found for it.
    String token = new JWTEncoder().encode(JWT.builder().subject("abc").build(), Signers.forAsymmetric(Algorithm.ML_DSA_44, KeyPairs.generateMLDSA_44().privateKey()));
    Verifier verifier65 = MLDSAVerifier.newVerifier(KeyPairs.generateMLDSA_65().publicKey());
    assertFalse(verifier65.canVerify(Algorithm.ML_DSA_44));
    MissingVerifierException e = expectThrows(MissingVerifierException.class, () -> new JWTDecoder().decode(token, VerifierResolver.of(verifier65)));
    assertEquals(e.getMessage(), "No verifier provided to verify signature signed using [ML-DSA-44]");
  }

  @Test
  public void verifier_unusedBitsPublicKey_rejected() throws Exception {
    // Use case: A public key whose encoding declares unused bits, which the JDK accepts and truncates, is refused when
    // a verifier is built from it.
    byte[] raw = MLDSAKeys.rawPublicKey(MLDSAKeys.derivePublicKey("ML-DSA-44", RFC_9881_SEED));
    PublicKey publicKey = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki(algorithmIdentifier(), raw, 1)));

    InvalidKeyTypeException direct = expectThrows(InvalidKeyTypeException.class, () -> MLDSAVerifier.newVerifier(publicKey));
    assertEquals(direct.getMessage(), "Invalid [ML-DSA-44] public key encoding");
    InvalidKeyTypeException factory = expectThrows(InvalidKeyTypeException.class, () -> Verifiers.forAsymmetric(Algorithm.ML_DSA_44, publicKey));
    assertEquals(factory.getMessage(), "Invalid [ML-DSA-44] public key encoding");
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

  private Throwable rootCause(Throwable throwable) {
    while (throwable.getCause() != null) {
      throwable = throwable.getCause();
    }
    return throwable;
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
