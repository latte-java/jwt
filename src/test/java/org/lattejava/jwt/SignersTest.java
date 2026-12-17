/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.function.*;

import org.lattejava.jwt.algorithm.ec.*;
import org.lattejava.jwt.algorithm.ed.*;
import org.lattejava.jwt.algorithm.hmac.*;
import org.lattejava.jwt.algorithm.rsa.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
import org.testng.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Coverage of the {@code Signers} factory contract:
 * <ul>
 *   <li>{@code forHMAC} accepts only HS* algorithms; rejects asymmetric algorithms with
 *       {@link IllegalArgumentException} so a misplaced PEM cannot become an HMAC secret.</li>
 *   <li>{@code forAsymmetric} accepts only RS{@literal *}/PS{@literal *}/ES{@literal *}/Ed{@literal *}
 *       algorithms; rejects HS{@literal *}.</li>
 *   <li>The {@code kid} parameter is propagated to the produced {@code Signer}.</li>
 *   <li>Signers produced by these factories round-trip with the matching family verifier.</li>
 * </ul>
 *
 * @author Daniel DeGroff
 */
public class SignersTest extends BaseTest {
  private static final String HMAC_SECRET_32 = "super-secret-key-that-is-at-least-32-bytes-long!!";
  private static final String HMAC_SECRET_64 =
      "super-secret-key-that-is-at-least-64-bytes-long-for-sha512-algorithm-compat-requirement!!";

  private static String readFile(String name) {
    try {
      return new String(Files.readAllBytes(Paths.get("src/test/resources/" + name)));
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  /** Generates a secp256k1 key pair, or skips the test when the provider does not offer the curve. */
  private static java.security.KeyPair secp256k1KeyPair() {
    try {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp256k1"));
      return g.generateKeyPair();
    } catch (NoSuchAlgorithmException | java.security.InvalidAlgorithmParameterException e) {
      throw new SkipException("secp256k1 KeyPairGenerator unavailable in this JCA profile");
    }
  }

  private static Signer signerForHMAC(Algorithm algorithm, String secret) {
    return switch (algorithm.name()) {
      case "HS256" -> HMACSigner.newSHA256Signer(secret);
      case "HS384" -> HMACSigner.newSHA384Signer(secret);
      case "HS512" -> HMACSigner.newSHA512Signer(secret);
      default -> throw new AssertionError(algorithm.name());
    };
  }

  // (HMAC algorithm crossed with asymmetric API call) -- IllegalArgumentException
  @DataProvider(name = "asymmetricAPIRejectsHMAC")
  public Object[][] asymmetricAPIRejectsHMAC() {
    return new Object[][]{
        {Algorithm.HS256},
        {Algorithm.HS384},
        {Algorithm.HS512},
    };
  }

  // (algorithm, signer-from-factory supplier, verifier supplier)
  @DataProvider(name = "asymmetricAlgorithms")
  public Object[][] asymmetricAlgorithms() {
    return new Object[][]{
        {Algorithm.RS256,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.RS256, readFile("rsa_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAVerifier.newVerifier(Algorithm.RS256, readFile("rsa_public_key_2048.pem"))},
        {Algorithm.RS384,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.RS384, readFile("rsa_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAVerifier.newVerifier(Algorithm.RS384, readFile("rsa_public_key_2048.pem"))},
        {Algorithm.RS512,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.RS512, readFile("rsa_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAVerifier.newVerifier(Algorithm.RS512, readFile("rsa_public_key_2048.pem"))},
        {Algorithm.PS256,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.PS256, readFile("rsa_pss_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAPSSVerifier.newVerifier(Algorithm.PS256, readFile("rsa_pss_public_key_2048.pem"))},
        {Algorithm.PS384,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.PS384, readFile("rsa_pss_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAPSSVerifier.newVerifier(Algorithm.PS384, readFile("rsa_pss_public_key_2048.pem"))},
        {Algorithm.PS512,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.PS512, readFile("rsa_pss_private_key_2048.pem")),
            (Supplier<Verifier>) () -> RSAPSSVerifier.newVerifier(Algorithm.PS512, readFile("rsa_pss_public_key_2048.pem"))},
        {Algorithm.ES256,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.ES256, readFile("ec_private_key_p_256.pem")),
            (Supplier<Verifier>) () -> ECVerifier.newVerifier(readFile("ec_public_key_p_256.pem"))},
        {Algorithm.ES384,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.ES384, readFile("ec_private_key_p_384.pem")),
            (Supplier<Verifier>) () -> ECVerifier.newVerifier(readFile("ec_public_key_p_384.pem"))},
        {Algorithm.ES512,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.ES512, readFile("ec_private_key_p_521.pem")),
            (Supplier<Verifier>) () -> ECVerifier.newVerifier(readFile("ec_public_key_p_521.pem"))},
        {Algorithm.Ed25519,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.Ed25519, readFile("ed_dsa_ed25519_private_key.pem")),
            (Supplier<Verifier>) () -> EdDSAVerifier.newVerifier(readFile("ed_dsa_ed25519_public_key.pem"))},
        {Algorithm.Ed448,
            (Supplier<Signer>) () -> Signers.forAsymmetric(Algorithm.Ed448, readFile("ed_dsa_ed448_private_key.pem")),
            (Supplier<Verifier>) () -> EdDSAVerifier.newVerifier(readFile("ed_dsa_ed448_public_key.pem"))},
    };
  }

  @Test
  public void forAsymmetric_kidPropagated_pem() {
    // Use case: A key ID given with a PEM private key is reported by the signer.
    Signer signer = Signers.forAsymmetric(Algorithm.RS256,
        readFile("rsa_private_key_2048.pem"), "rsa-kid");
    assertEquals(signer.kid(), "rsa-kid");
  }

  @Test
  public void forAsymmetric_kidPropagated_privateKey() {
    // Use case: A key ID given with a private key object is reported by the signer.
    PrivateKey key = PEM.decode(readFile("rsa_private_key_2048.pem")).privateKey;
    Signer signer = Signers.forAsymmetric(Algorithm.RS256, key, "rsa-kid-pk");
    assertEquals(signer.kid(), "rsa-kid-pk");
  }

  @Test(dataProvider = "asymmetricAlgorithms")
  public void forAsymmetric_pem_returnsWorkingSigner(Algorithm algorithm,
                                                     Supplier<Signer> signerFactory,
                                                     Supplier<Verifier> verifierFactory) {
    // Use case: A signer built from a PEM private key carries the requested algorithm and produces a signature the
    // matching family verifier accepts.
    Signer signer = signerFactory.get();
    assertNotNull(signer);
    assertSame(signer.algorithm(), algorithm);

    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] signature = signer.sign(msg);
    assertNotNull(signature);
    assertTrue(signature.length > 0);

    Verifier verifier = verifierFactory.get();
    verifier.verify(msg, signature);
  }

  @Test
  public void forAsymmetric_privateKey_ed25519() {
    // Use case: A signer built from an Edwards-curve private key object carries the requested algorithm.
    PrivateKey key = PEM.decode(readFile("ed_dsa_ed25519_private_key.pem")).privateKey;
    Signer signer = Signers.forAsymmetric(Algorithm.Ed25519, key);
    assertSame(signer.algorithm(), Algorithm.Ed25519);
  }

  @Test
  public void forAsymmetric_privateKey_es256() {
    // Use case: A signer built from an elliptic curve private key object produces a signature the matching public key
    // verifies.
    PrivateKey key = PEM.decode(readFile("ec_private_key_p_256.pem")).privateKey;
    Signer signer = Signers.forAsymmetric(Algorithm.ES256, key);
    assertSame(signer.algorithm(), Algorithm.ES256);
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sig = signer.sign(msg);

    PublicKey pub = PEM.decode(readFile("ec_public_key_p_256.pem")).publicKey;
    ECVerifier.newVerifier(pub).verify(msg, sig);
  }

  @Test
  public void forAsymmetric_privateKey_es256k() throws Exception {
    // Use case: A signer built from a secp256k1 private key carries the secp256k1 algorithm and its signature verifies
    // with the matching public key. Depends on the provider offering the curve.
    java.security.KeyPair kp = secp256k1KeyPair();

    // Build the signer from the generated private key.
    Signer signer = Signers.forAsymmetric(Algorithm.ES256K, kp.getPrivate());
    assertSame(signer.algorithm(), Algorithm.ES256K);

    // Sign, tolerating a provider that generates the keys but cannot sign with them.
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sig;
    try {
      sig = signer.sign(msg);
    } catch (org.lattejava.jwt.JWTSigningException e) {
      Throwable root = e.getCause();
      if (root instanceof NoSuchAlgorithmException || root instanceof java.security.NoSuchProviderException) {
        return;
      }
      throw e;
    }

    // Verify with the matching public key.
    Verifier verifier = ECVerifier.newVerifier(kp.getPublic());
    verifier.verify(msg, sig);
  }

  @Test
  public void forAsymmetric_privateKey_es256k_kidPropagated() throws Exception {
    // Use case: A key ID given with a secp256k1 private key is reported by the signer. Depends on the provider offering
    // the curve.
    java.security.KeyPair kp = secp256k1KeyPair();
    Signer signer = Signers.forAsymmetric(Algorithm.ES256K, kp.getPrivate(), "btc-kid");
    assertSame(signer.algorithm(), Algorithm.ES256K);
    assertEquals(signer.kid(), "btc-kid");
  }

  @Test
  public void forAsymmetric_privateKey_ps256() {
    // Use case: A signer built from an RSA-PSS private key object produces a signature the matching public key
    // verifies.
    PrivateKey key = PEM.decode(readFile("rsa_pss_private_key_2048.pem")).privateKey;
    Signer signer = Signers.forAsymmetric(Algorithm.PS256, key);
    assertSame(signer.algorithm(), Algorithm.PS256);
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sig = signer.sign(msg);
    PublicKey pub = PEM.decode(readFile("rsa_pss_public_key_2048.pem")).publicKey;
    RSAPSSVerifier.newVerifier(Algorithm.PS256, pub).verify(msg, sig);
  }

  @Test
  public void forAsymmetric_privateKey_rs256() {
    // Use case: A signer built from an RSA private key object produces a signature the matching public key verifies.
    PrivateKey key = PEM.decode(readFile("rsa_private_key_2048.pem")).privateKey;
    Signer signer = Signers.forAsymmetric(Algorithm.RS256, key);
    assertSame(signer.algorithm(), Algorithm.RS256);
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sig = signer.sign(msg);
    PublicKey pub = PEM.decode(readFile("rsa_public_key_2048.pem")).publicKey;
    RSAVerifier.newVerifier(Algorithm.RS256, pub).verify(msg, sig);
  }

  @Test(dataProvider = "asymmetricAPIRejectsHMAC")
  public void forAsymmetric_rejectsHMACAlgorithm_pem(Algorithm hmacAlgorithm) {
    // Use case: The asymmetric factory refuses an HMAC algorithm with a PEM key, naming the algorithm.
    String anyPem = readFile("rsa_private_key_2048.pem");
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forAsymmetric(hmacAlgorithm, anyPem));
    assertEquals(e.getMessage(), "Expected asymmetric algorithm but found [" + hmacAlgorithm.name() + "]");
  }

  @Test(dataProvider = "asymmetricAPIRejectsHMAC")
  public void forAsymmetric_rejectsHMACAlgorithm_pemWithKid(Algorithm hmacAlgorithm) {
    // Use case: The asymmetric factory refuses an HMAC algorithm with a PEM key and a key ID, naming the algorithm.
    String anyPem = readFile("rsa_private_key_2048.pem");
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forAsymmetric(hmacAlgorithm, anyPem, "kid"));
    assertEquals(e.getMessage(), "Expected asymmetric algorithm but found [" + hmacAlgorithm.name() + "]");
  }

  @Test(dataProvider = "asymmetricAPIRejectsHMAC")
  public void forAsymmetric_rejectsHMACAlgorithm_privateKey(Algorithm hmacAlgorithm) {
    // Use case: The asymmetric factory refuses an HMAC algorithm with a private key object, naming the algorithm.
    PrivateKey rsa = PEM.decode(readFile("rsa_private_key_2048.pem")).privateKey;
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forAsymmetric(hmacAlgorithm, rsa));
    assertEquals(e.getMessage(), "Expected asymmetric algorithm but found [" + hmacAlgorithm.name() + "]");
  }

  @Test(dataProvider = "asymmetricAPIRejectsHMAC")
  public void forAsymmetric_rejectsHMACAlgorithm_privateKeyWithKid(Algorithm hmacAlgorithm) {
    // Use case: The asymmetric factory refuses an HMAC algorithm with a private key object and a key ID, naming the
    // algorithm.
    PrivateKey rsa = PEM.decode(readFile("rsa_private_key_2048.pem")).privateKey;
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forAsymmetric(hmacAlgorithm, rsa, "kid"));
    assertEquals(e.getMessage(), "Expected asymmetric algorithm but found [" + hmacAlgorithm.name() + "]");
  }

  @Test
  public void factories_reject_a_null_algorithm() {
    // Use case: Both signer factories reject a null algorithm, naming the argument.
    NullPointerException hmac = expectThrows(NullPointerException.class, () -> Signers.forHMAC(null, HMAC_SECRET_32));
    assertEquals(hmac.getMessage(), "algorithm");

    NullPointerException asymmetric = expectThrows(NullPointerException.class,
        () -> Signers.forAsymmetric(null, readFile("rsa_private_key_2048.pem")));
    assertEquals(asymmetric.getMessage(), "algorithm");
  }

  @Test(dataProvider = "hmacAlgorithms")
  public void forHMAC_bytes_returnsWorkingSigner(Algorithm algorithm, String secret) {
    // Use case: A signer built from secret bytes carries the requested algorithm and produces a signature the HMAC
    // verifier accepts.
    byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
    Signer signer = Signers.forHMAC(algorithm, secretBytes);
    assertSame(signer.algorithm(), algorithm);

    byte[] signature = signer.sign("message".getBytes(StandardCharsets.UTF_8));
    Verifier verifier = HMACVerifier.newVerifier(algorithm, secretBytes);
    verifier.verify("message".getBytes(StandardCharsets.UTF_8), signature);
  }

  @Test
  public void forHMAC_kidIsPropagated_bytes() {
    // Use case: A key ID given with secret bytes is reported by the signer.
    Signer signer = Signers.forHMAC(Algorithm.HS256, HMAC_SECRET_32.getBytes(StandardCharsets.UTF_8), "kid-2");
    assertEquals(signer.kid(), "kid-2");
  }

  @Test
  public void forHMAC_kidIsPropagated_string() {
    // Use case: A key ID given with a secret string is reported by the signer.
    Signer signer = Signers.forHMAC(Algorithm.HS256, HMAC_SECRET_32, "kid-1");
    assertEquals(signer.kid(), "kid-1");
  }

  @Test
  public void forHMAC_nullKidYieldsNullKid() {
    // Use case: A signer built without a key ID reports none.
    Signer signer = Signers.forHMAC(Algorithm.HS256, HMAC_SECRET_32);
    assertNull(signer.kid());
  }

  @Test(dataProvider = "hmacAPIRejectsAsymmetric")
  public void forHMAC_rejectsAsymmetricAlgorithm_bytes(Algorithm algorithm) {
    // Use case: The HMAC factory refuses an asymmetric algorithm with secret bytes, naming the algorithm.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forHMAC(algorithm, HMAC_SECRET_32.getBytes(StandardCharsets.UTF_8)));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [" + algorithm.name() + "]");
  }

  @Test(dataProvider = "hmacAPIRejectsAsymmetric")
  public void forHMAC_rejectsAsymmetricAlgorithm_bytesWithKid(Algorithm algorithm) {
    // Use case: The HMAC factory refuses an asymmetric algorithm with secret bytes and a key ID, naming the algorithm.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forHMAC(algorithm, HMAC_SECRET_32.getBytes(StandardCharsets.UTF_8), "kid"));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [" + algorithm.name() + "]");
  }

  @Test(dataProvider = "hmacAPIRejectsAsymmetric")
  public void forHMAC_rejectsAsymmetricAlgorithm_string(Algorithm algorithm) {
    // Use case: The HMAC factory refuses an asymmetric algorithm with a secret string, so misplaced key material never
    // becomes a shared secret.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forHMAC(algorithm, HMAC_SECRET_32));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [" + algorithm.name() + "]");
  }

  @Test(dataProvider = "hmacAPIRejectsAsymmetric")
  public void forHMAC_rejectsAsymmetricAlgorithm_stringWithKid(Algorithm algorithm) {
    // Use case: The HMAC factory refuses an asymmetric algorithm with a secret string and a key ID, naming the
    // algorithm.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Signers.forHMAC(algorithm, HMAC_SECRET_32, "kid"));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [" + algorithm.name() + "]");
  }

  @Test
  public void forHMAC_stringAndBytesEquivalent() {
    // Use case: Signers built from a secret string and from the same secret as bytes produce identical signatures.
    Signer fromString = Signers.forHMAC(Algorithm.HS256, HMAC_SECRET_32);
    Signer fromBytes = Signers.forHMAC(Algorithm.HS256, HMAC_SECRET_32.getBytes(StandardCharsets.UTF_8));
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sigA = fromString.sign(msg);
    byte[] sigB = fromBytes.sign(msg);
    assertEquals(sigA, sigB);
  }

  @Test(dataProvider = "hmacAlgorithms")
  public void forHMAC_string_returnsWorkingSigner(Algorithm algorithm, String secret) {
    // Use case: A signer built from a secret string carries the requested algorithm and produces a signature the HMAC
    // verifier accepts.
    Signer signer = Signers.forHMAC(algorithm, secret);
    assertNotNull(signer);
    assertSame(signer.algorithm(), algorithm);

    byte[] signature = signer.sign("message".getBytes(StandardCharsets.UTF_8));
    assertNotNull(signature);
    assertTrue(signature.length > 0);

    // Verify the signature with the matching family verifier.
    Verifier verifier = HMACVerifier.newVerifier(algorithm, secret);
    verifier.verify("message".getBytes(StandardCharsets.UTF_8), signature);
  }

  // (asymmetric algorithm crossed with HMAC API call) -- IllegalArgumentException
  @DataProvider(name = "hmacAPIRejectsAsymmetric")
  public Object[][] hmacAPIRejectsAsymmetric() {
    return new Object[][]{
        {Algorithm.RS256}, {Algorithm.RS384}, {Algorithm.RS512},
        {Algorithm.PS256}, {Algorithm.PS384}, {Algorithm.PS512},
        {Algorithm.ES256}, {Algorithm.ES384}, {Algorithm.ES512},
        {Algorithm.Ed25519}, {Algorithm.Ed448},
        {Algorithm.ES256K},
    };
  }

  @DataProvider(name = "hmacAlgorithms")
  public Object[][] hmacAlgorithms() {
    return new Object[][]{
        {Algorithm.HS256, HMAC_SECRET_32},
        {Algorithm.HS384, HMAC_SECRET_64},
        {Algorithm.HS512, HMAC_SECRET_64},
    };
  }

  @Test
  public void verifiers_forAsymmetric_pem_ec() {
    // Use case: A verifier built from an elliptic curve PEM public key accepts a signature from the matching private
    // key.
    Verifier verifier = Verifiers.forAsymmetric(Algorithm.ES256, readFile("ec_public_key_p_256.pem"));
    assertTrue(verifier.canVerify(Algorithm.ES256));
    Signer signer = ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem"));
    byte[] msg = "m".getBytes(StandardCharsets.UTF_8);
    verifier.verify(msg, signer.sign(msg));
  }

  @Test
  public void verifiers_forAsymmetric_pem_ed25519() {
    // Use case: A verifier built from an Edwards-curve PEM public key accepts a signature from the matching private
    // key.
    Verifier verifier = Verifiers.forAsymmetric(Algorithm.Ed25519, readFile("ed_dsa_ed25519_public_key.pem"));
    assertTrue(verifier.canVerify(Algorithm.Ed25519));
    Signer signer = EdDSASigner.newSigner(readFile("ed_dsa_ed25519_private_key.pem"));
    byte[] msg = "m".getBytes(StandardCharsets.UTF_8);
    verifier.verify(msg, signer.sign(msg));
  }

  @Test
  public void verifiers_forAsymmetric_pem_pss() {
    // Use case: A verifier built from an RSA-PSS PEM public key accepts a signature from the matching private key.
    Verifier verifier = Verifiers.forAsymmetric(Algorithm.PS256, readFile("rsa_pss_public_key_2048.pem"));
    assertTrue(verifier.canVerify(Algorithm.PS256));
    Signer signer = RSAPSSSigner.newSHA256Signer(readFile("rsa_pss_private_key_2048.pem"));
    byte[] msg = "m".getBytes(StandardCharsets.UTF_8);
    verifier.verify(msg, signer.sign(msg));
  }

  @Test
  public void verifiers_forAsymmetric_pem_rsa() {
    // Use case: A verifier built from an RSA PEM public key accepts a signature from the matching private key.
    Verifier verifier = Verifiers.forAsymmetric(Algorithm.RS256, readFile("rsa_public_key_2048.pem"));
    assertTrue(verifier.canVerify(Algorithm.RS256));
    Signer signer = RSASigner.newSHA256Signer(readFile("rsa_private_key_2048.pem"));
    byte[] msg = "m".getBytes(StandardCharsets.UTF_8);
    verifier.verify(msg, signer.sign(msg));
  }

  @Test
  public void verifiers_forAsymmetric_publicKey_rsa() {
    // Use case: A verifier built from a public key object reports that it verifies the requested algorithm.
    PublicKey pub = PEM.decode(readFile("rsa_public_key_2048.pem")).publicKey;
    Verifier verifier = Verifiers.forAsymmetric(Algorithm.RS256, pub);
    assertTrue(verifier.canVerify(Algorithm.RS256));
  }

  @Test(dataProvider = "asymmetricAPIRejectsHMAC")
  public void verifiers_forAsymmetric_rejectsHMACAlgorithm_pem(Algorithm hmacAlgorithm) {
    // Use case: The asymmetric verifier factory refuses an HMAC algorithm with a PEM key, naming the algorithm.
    String anyPem = readFile("rsa_public_key_2048.pem");
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Verifiers.forAsymmetric(hmacAlgorithm, anyPem));
    assertEquals(e.getMessage(), "Expected asymmetric algorithm but found [" + hmacAlgorithm.name() + "]");
  }

  @Test(dataProvider = "asymmetricAPIRejectsHMAC")
  public void verifiers_forAsymmetric_rejectsHMACAlgorithm_publicKey(Algorithm hmacAlgorithm) {
    // Use case: The asymmetric verifier factory refuses an HMAC algorithm with a public key object, naming the
    // algorithm.
    PublicKey pub = PEM.decode(readFile("rsa_public_key_2048.pem")).publicKey;
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Verifiers.forAsymmetric(hmacAlgorithm, pub));
    assertEquals(e.getMessage(), "Expected asymmetric algorithm but found [" + hmacAlgorithm.name() + "]");
  }

  @Test(dataProvider = "hmacAlgorithms")
  public void verifiers_forHMAC_bytes_roundTrip(Algorithm algorithm, String secret) {
    // Use case: A verifier built from secret bytes accepts a signature from an HMAC signer using the same secret.
    byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
    Verifier verifier = Verifiers.forHMAC(algorithm, secretBytes);
    assertTrue(verifier.canVerify(algorithm));
    Signer signer = signerForHMAC(algorithm, secret);
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sig = signer.sign(msg);
    verifier.verify(msg, sig);
  }

  @Test(dataProvider = "hmacAPIRejectsAsymmetric")
  public void verifiers_forHMAC_rejectsAsymmetric_bytes(Algorithm algorithm) {
    // Use case: The HMAC verifier factory refuses an asymmetric algorithm with secret bytes, naming the algorithm.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Verifiers.forHMAC(algorithm, HMAC_SECRET_32.getBytes(StandardCharsets.UTF_8)));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [" + algorithm.name() + "]");
  }

  @Test(dataProvider = "hmacAPIRejectsAsymmetric")
  public void verifiers_forHMAC_rejectsAsymmetric_string(Algorithm algorithm) {
    // Use case: The HMAC verifier factory refuses an asymmetric algorithm with a secret string, naming the algorithm.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> Verifiers.forHMAC(algorithm, HMAC_SECRET_32));
    assertEquals(e.getMessage(), "Expected HMAC algorithm but found [" + algorithm.name() + "]");
  }

  @Test
  public void verifiers_factories_reject_a_null_algorithm() {
    // Use case: Both verifier factories reject a null algorithm, naming the argument.
    NullPointerException hmac = expectThrows(NullPointerException.class, () -> Verifiers.forHMAC(null, HMAC_SECRET_32));
    assertEquals(hmac.getMessage(), "algorithm");

    NullPointerException asymmetric = expectThrows(NullPointerException.class,
        () -> Verifiers.forAsymmetric(null, readFile("rsa_public_key_2048.pem")));
    assertEquals(asymmetric.getMessage(), "algorithm");
  }

  @Test(dataProvider = "hmacAlgorithms")
  public void verifiers_forHMAC_string_roundTrip(Algorithm algorithm, String secret) {
    // Use case: A verifier built from a secret string accepts a signature from an HMAC signer using the same secret.
    Verifier verifier = Verifiers.forHMAC(algorithm, secret);
    assertNotNull(verifier);
    assertTrue(verifier.canVerify(algorithm));

    Signer signer = signerForHMAC(algorithm, secret);
    byte[] msg = "message".getBytes(StandardCharsets.UTF_8);
    byte[] sig = signer.sign(msg);
    verifier.verify(msg, sig);
  }
}
