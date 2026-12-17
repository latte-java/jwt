/*
 * Copyright (c) 2018-2025, FusionAuth, All Rights Reserved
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
import java.nio.charset.*;
import java.nio.file.*;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.time.*;
import java.time.temporal.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.algorithm.rsa.*;
import org.lattejava.jwt.internal.pem.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Note that the higher invocationCount parameters are helpful to indentify incorrect assumptions in key parsing.
 * <p>
 * Key lengths can differ, and when encoding larger integers in DER encode sequences, or parsing them in and out of JWK
 * formats, we want to be certain we are not making incorrect assumptions. During development, you may wish to run some
 * of these with 5-10k invocation counts to ensure these types of anomalies are un-covered and addressed.
 * <p>
 * It may be reasonable to reduce the invocation counts if tests take too long to run - once we know that the tests will
 * pass with a high number of invocations. However, the time is not yet that significant, and there is value to ensuring
 * that the same result can be expected regardless of the number of times we run the same test.
 *
 * @author Daniel DeGroff
 */
public class JSONWebKeyFromTest extends BaseJWTTest {
  @Test
  public void builder_build_defensive_copies_lists_and_other() {
    // Use case: caller-supplied key_ops/x5c lists and later parameter() calls must not leak into a JWK already produced by build().
    List<String> keyOps = new ArrayList<>();
    keyOps.add("sign");
    List<String> x5c = new ArrayList<>();
    x5c.add("cert-a");

    JSONWebKey.Builder b = JSONWebKey.builder()
                                     .kty(KeyType.RSA)
                                     .keyOps(keyOps)
                                     .x5c(x5c)
                                     .parameter("custom", "v1");

    JSONWebKey first = b.build();

    keyOps.add("verify");
    x5c.add("cert-b");
    b.parameter("custom2", "v2");

    assertEquals(first.keyOps(), List.of("sign"));
    assertEquals(first.x5c(), List.of("cert-a"));
    assertEquals(first.customParameters().get("custom"), "v1");
    assertNull(first.customParameters().get("custom2"));

    JSONWebKey second = b.build();
    assertEquals(second.customParameters().get("custom"), "v1");
    assertEquals(second.customParameters().get("custom2"), "v2");
  }

  @Test
  public void builder_is_reusable() {
    // Use case: the builder doc promises build() produces a new immutable instance and the builder may be reused — prove a later kid() mutation doesn't leak into an already-built JWK.
    JSONWebKey.Builder b = JSONWebKey.builder()
                                     .kty(KeyType.RSA)
                                     .kid("key-1");

    JSONWebKey first = b.build();

    b.kid("key-2");
    JSONWebKey second = b.build();

    assertNotSame(second, first);
    assertEquals(first.kid(), "key-1");
    assertEquals(second.kid(), "key-2");
    assertEquals(first.kty(), KeyType.RSA);
    assertEquals(second.kty(), KeyType.RSA);
  }

  @Test
  public void builder_parameter_rejects_registered_names() {
    Arrays.asList(
        "alg",
        "crv",
        "d",
        "dp",
        "dq",
        "e",
        "kid",
        "kty",
        "n",
        "p",
        "q",
        "qi",
        "use",
        "x",
        "x5c",
        "x5t",
        "x5t#S256",
        "y"
    ).forEach(key -> expectException(JSONWebKeyException.class,
        () -> JSONWebKey.builder().parameter(key, "Nunya, Business")));
  }

  @Test
  public void certificate_algFromIssuer_onlyForRSAFamily() {
    // Use case: an RSA key's alg cannot be read from the key, so the certificate's signature algorithm is used as a hint,
    // but only when it names an RSA algorithm; the issuer's key may belong to another family entirely
    PublicKey rsaKey = PEM.decode(KeyPairs.generateRSA_2048().publicKey()).getPublicKey();
    assertEquals(JSONWebKey.from(certificate(rsaKey, KeyPairs.generateRSA_2048().privateKey(), Algorithm.RS384)).alg(), Algorithm.RS384);
    assertNull(JSONWebKey.from(certificate(rsaKey, KeyPairs.generateEC_256().privateKey(), Algorithm.ES256)).alg());
    assertNull(JSONWebKey.from(certificate(rsaKey, KeyPairs.generateEd25519().privateKey(), Algorithm.Ed25519)).alg());

    // A key whose alg is known from the key itself keeps it, whatever the issuer used
    PublicKey ecKey = PEM.decode(KeyPairs.generateEC_384().publicKey()).getPublicKey();
    assertEquals(JSONWebKey.from(certificate(ecKey, KeyPairs.generateRSA_2048().privateKey(), Algorithm.RS256)).alg(), Algorithm.ES384);
  }

  @Test
  public void ec_private() throws Exception {
    // EC 256 Private key - PKCS#8 encapsulated already
    ECPrivateKey key = PEM.decode(Paths.get("src/test/resources/ec_private_prime256v1_p_256_openssl_pkcs8.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(key), "src/test/resources/jwk/ec_private_prime256v1_p_256_openssl_pkcs8.json");
  }

  @DataProvider(name = "ecKeyPairs")
  public Object[][] ecKeyPairs() throws Exception {
    // The JDK no longer generates secp256k1 keys, so that pair is the scalar 3 and its published public point 3G
    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC", "SunEC");
    parameters.init(new ECGenParameterSpec("secp256k1"));
    ECParameterSpec secp256k1 = parameters.getParameterSpec(ECParameterSpec.class);
    KeyFactory keyFactory = KeyFactory.getInstance("EC", "SunEC");
    ECPoint threeG = new ECPoint(new BigInteger("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9", 16),
        new BigInteger("388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672", 16));
    java.security.KeyPair secp256k1Pair = new java.security.KeyPair(keyFactory.generatePublic(new ECPublicKeySpec(threeG, secp256k1)),
        keyFactory.generatePrivate(new ECPrivateKeySpec(BigInteger.valueOf(3), secp256k1)));

    return new Object[][]{
        {"P-256", pair(KeyPairs.generateEC_256())},
        {"P-384", pair(KeyPairs.generateEC_384())},
        {"P-521", pair(KeyPairs.generateEC_521())},
        {"secp256k1", secp256k1Pair}
    };
  }

  @Test(dataProvider = "ecKeyPairs")
  public void ec_private_publicPoint(String curve, java.security.KeyPair keyPair) throws Exception {
    // Use case: a private EC JWK carries the key's own public point. It once carried the curve generator G, which is the
    // public key of the private scalar 1, so a JWKS published from it would have accepted tokens signed with the scalar 1.
    JSONWebKey privateJWK = JSONWebKey.from(keyPair.getPrivate());
    JSONWebKey publicJWK = JSONWebKey.from(keyPair.getPublic());
    assertEquals(privateJWK.crv(), curve);
    assertEquals(privateJWK.x(), publicJWK.x());
    assertEquals(privateJWK.y(), publicJWK.y());
    assertEquals(privateJWK.toPublicJSONWebKey().toPublicKey().getEncoded(), keyPair.getPublic().getEncoded());

    ECParameterSpec spec = ((ECPrivateKey) keyPair.getPrivate()).getParams();
    BigInteger generatorX = spec.getGenerator().getAffineX();
    assertNotEquals(new BigInteger(1, Base64.getUrlDecoder().decode(privateJWK.x())), generatorX);
  }

  @Test
  public void ec_public() throws Exception {
    // EC 256 Public key
    ECPublicKey ecPublic_p256 = PEM.decode(Paths.get("src/test/resources/ec_public_key_p_256.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(ecPublic_p256), "src/test/resources/jwk/ec_public_key_p_256.json");

    // EC 256 Certificate
    Certificate ec_certificate_p256 = PEM.decode(Paths.get("src/test/resources/ec_certificate_p_256.pem")).getCertificate();
    assertJSONEquals(JSONWebKey.from(ec_certificate_p256), "src/test/resources/jwk/ec_certificate_p_256.json");

    // EC 384 Public key
    ECPublicKey ecPublic_p384 = PEM.decode(Paths.get("src/test/resources/ec_public_key_p_384.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(ecPublic_p384), "src/test/resources/jwk/ec_public_key_p_384.json");

    // EC 384 Certificate
    Certificate ec_certificate_p384 = PEM.decode(Paths.get("src/test/resources/ec_certificate_p_384.pem")).getCertificate();
    assertJSONEquals(JSONWebKey.from(ec_certificate_p384), "src/test/resources/jwk/ec_certificate_p_384.json");

    // EC 521 Public key
    ECPublicKey ecPublic_p512 = PEM.decode(Paths.get("src/test/resources/ec_public_key_p_521.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(ecPublic_p512), "src/test/resources/jwk/ec_public_key_p_521.json");

    // EC 521 Certificate
    Certificate ec_certificate_p512 = PEM.decode(Paths.get("src/test/resources/ec_certificate_p_521.pem")).getCertificate();
    assertJSONEquals(JSONWebKey.from(ec_certificate_p512), "src/test/resources/jwk/ec_certificate_p_521.json");

    // EC Reference P-521
    ECPublicKey ec521key = PEM.decode(Paths.get("src/test/resources/ec_public_p_521_reference.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(ec521key), "src/test/resources/jwk/ec_public_p_521_reference.json");
  }

  @Test
  public void ec_secp256k1_alg() throws Exception {
    // Use case: secp256k1 is a 256-bit curve, but its algorithm is ES256K; the curve, not the key length, selects alg
    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC", "SunEC");
    parameters.init(new ECGenParameterSpec("secp256k1"));
    ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
    KeyFactory keyFactory = KeyFactory.getInstance("EC", "SunEC");
    PublicKey publicKey = keyFactory.generatePublic(new ECPublicKeySpec(spec.getGenerator(), spec));
    PrivateKey privateKey = keyFactory.generatePrivate(new ECPrivateKeySpec(BigInteger.ONE, spec));

    JSONWebKey publicJWK = JSONWebKey.from(publicKey);
    assertEquals(publicJWK.crv(), "secp256k1");
    assertEquals(publicJWK.alg(), Algorithm.ES256K);
    assertEquals(JSONWebKey.from(privateKey).alg(), Algorithm.ES256K);
  }

  @Test
  public void eddsa_private() throws Exception {
    // ed25519
    EdECPrivateKey key25519 = PEM.decode(Paths.get("src/test/resources/ed_dsa_ed25519_private_key.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(key25519), "src/test/resources/jwk/ed_dsa_ed25519_private_key.json");

    // ed448
    EdECPrivateKey key448 = PEM.decode(Paths.get("src/test/resources/ed_dsa_ed448_private_key.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(key448), "src/test/resources/jwk/ed_dsa_ed448_private_key.json");
  }

  @Test
  public void eddsa_public() throws Exception {
    // ed25519
    EdECPublicKey key25519 = PEM.decode(Paths.get("src/test/resources/ed_dsa_ed25519_public_key.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(key25519), "src/test/resources/jwk/ed_dsa_ed25519_public_key.json");

    // X.509 PEM encoded
    Certificate cert25519 = PEM.decode(Paths.get("src/test/resources/ed_dsa_ed25519_certificate.pem")).certificate;
    assertJSONEquals(JSONWebKey.from(cert25519), "src/test/resources/jwk/ed_dsa_ed25519_certificate.json");

    // ed448
    EdECPublicKey key448 = PEM.decode(Paths.get("src/test/resources/ed_dsa_ed448_public_key.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(key448), "src/test/resources/jwk/ed_dsa_ed448_public_key.json");

    // X.509 PEM encoded
    Certificate cert448 = PEM.decode(Paths.get("src/test/resources/ed_dsa_ed448_certificate.pem")).certificate;
    assertJSONEquals(JSONWebKey.from(cert448), "src/test/resources/jwk/ed_dsa_ed448_certificate.json");
  }

  @Test
  public void embedded_jwk() {
    JWT jwt = JWT.builder().claim("foo", "bar").build();

    RSAPrivateKey privateKey = PEM.decode(Paths.get("src/test/resources/rsa_private_key_2048.pem")).getPrivateKey();
    RSAPublicKey publicKey = PEM.decode(Paths.get("src/test/resources/rsa_public_key_2048.pem")).getPublicKey();
    JSONWebKey jwk = JSONWebKey.from(publicKey);

    Signer signer = RSASigner.newSHA256Signer(privateKey);
    // JSONWebKey exposes a Map view via toSerializableMap() -- no Jackson needed.
    Map<String, Object> jwkAsMap = jwk.toSerializableMap();
    String encodedJWT = new org.lattejava.jwt.JWTEncoder().encode(jwt, signer, b -> {
      b.parameter("cty", "application/json");
      b.parameter("jwk", jwkAsMap);
    });

    Header header = new org.lattejava.jwt.JWTDecoder().decodeUnsecured(encodedJWT).header();
    assertEquals(header.get("cty"), "application/json");
    assertEquals(((Map<?, ?>) header.get("jwk")).get("e"), jwk.e());
    assertEquals(((Map<?, ?>) header.get("jwk")).get("kty"), jwk.kty().name());
    assertEquals(((Map<?, ?>) header.get("jwk")).get("n"), jwk.n());
    assertEquals(((Map<?, ?>) header.get("jwk")).get("use"), jwk.use());
  }

  @Test
  public void extra_properties() throws Exception {
    // EC 256 Public key
    ECPublicKey ecPublic_p256 = PEM.decode(Paths.get("src/test/resources/ec_public_key_p_256.pem")).getPublicKey();
    JSONWebKey base = JSONWebKey.from(ecPublic_p256);
    JSONWebKey withExtras = JSONWebKey.builder()
                                      .alg(base.alg())
                                      .crv(base.crv())
                                      .kid(base.kid())
                                      .kty(base.kty())
                                      .use(base.use())
                                      .keyOps(base.keyOps())
                                      .x5u(base.x5u())
                                      .e(base.e()).n(base.n())
                                      .x(base.x()).y(base.y())
                                      .x5c(base.x5c())
                                      .x5t(base.x5t())
                                      .x5tS256(base.x5tS256())
                                      .parameter("more", "cowbell")
                                      .parameter("boom", "goes the dynamite")
                                      .build();
    assertJSONEquals(withExtras, "src/test/resources/jwk/extra_properties.json");
  }

  @Test
  public void rsa_private() throws Exception {
    // RSA private key
    RSAPrivateKey privateKey = PEM.decode(Paths.get("src/test/resources/rsa_private_key_jwk_control.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(privateKey), "src/test/resources/jwk/rsa_private_key_jwk_control.json");
  }

  @Test
  public void rsa_pss_private() throws Exception {
    // RSA PSS private key
    RSAPrivateKey privateKey = PEM.decode(Paths.get("src/test/resources/rsa_pss_private_key_2048.pem")).getPrivateKey();
    // Note that the alg property in the JWK is optional, and with an RSA key we don't know the algorithm.
    // - This key could be used with PS256, PS384 or PS512.
    assertJSONEquals(JSONWebKey.from(privateKey), "src/test/resources/jwk/rsa_pss_private_key_2048.json");

    // See!
    Signer signer = RSAPSSSigner.newSHA256Signer(privateKey);
    String message = "hello world!";
    byte[] messageBytes = message.getBytes(StandardCharsets.UTF_8);
    byte[] signature = signer.sign(messageBytes);

    RSAPublicKey publicKey = PEM.decode(Paths.get("src/test/resources/rsa_pss_public_key_2048.pem")).getPublicKey();
    Verifier verifier = RSAPSSVerifier.newVerifier(Algorithm.PS256, publicKey);
    verifier.canVerify(Algorithm.PS256);
    verifier.canVerify(Algorithm.PS384);
    verifier.canVerify(Algorithm.PS512);
    verifier.verify(messageBytes, signature);
  }

  @Test
  public void rsa_pss_public() throws Exception {
    // RSA PSS public key
    RSAPublicKey publicKey = PEM.decode(Paths.get("src/test/resources/rsa_pss_public_key_2048.pem")).getPublicKey();
    // Note that the alg property in the JWK is optional, and with an RSA key we don't know the algorithm.
    // - This key could be used with PS256, PS384 or PS512.
    assertJSONEquals(JSONWebKey.from(publicKey), "src/test/resources/jwk/rsa_pss_public_key_2048.json");

    // X.509 cert, the certificate will contain the algorithm 'SHA256withRSAandMGF1' so we will expect PS256 in the JWK
    Certificate certificate = PEM.decode(Paths.get("src/test/resources/rsa_pss_public_key_2048_certificate.pem")).certificate;
    assertJSONEquals(JSONWebKey.from(certificate), "src/test/resources/jwk/rsa_pss_public_key_2048_certificate.json");
  }

  @Test
  public void rsa_public() throws Exception {
    // PKCS#1 RSA PEM Encoded Public Key
    RSAPublicKey pkcs1PublicKey = PEM.decode(Paths.get("src/test/resources/rsa_public_key_2048.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(pkcs1PublicKey), "src/test/resources/jwk/rsa_public_key_2048.json");

    // X.509 RSA PEM Encoded Public Key
    RSAPublicKey x509PublicKey = PEM.decode(Paths.get("src/test/resources/rsa_public_key_x509.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(x509PublicKey), "src/test/resources/jwk/rsa_public_key_x509.json");

    // X.509 PEM encoded
    Certificate cert1 = PEM.decode(Paths.get("src/test/resources/rsa_certificate_2048.pem")).certificate;
    assertJSONEquals(JSONWebKey.from(cert1), "src/test/resources/jwk/rsa_certificate_2048.json");

    // Perform the same test again using a PEM version of the certificate to ensure we get the x5t
    assertJSONEquals(JSONWebKey.from(new String(Files.readAllBytes(Paths.get("src/test/resources/rsa_certificate_2048.pem")))), "src/test/resources/jwk/rsa_certificate_2048.json");

    // X509 certificate with a chain, not yet calculating the x5c chain
    Certificate cert2 = PEM.decode(Paths.get("src/test/resources/rsa_certificate_gd_bundle_g2.pem")).certificate;
    assertJSONEquals(JSONWebKey.from(cert2), "src/test/resources/jwk/rsa_certificate_gd_bundle_g2.json");
  }

  private X509Certificate certificate(PublicKey subjectKey, String issuerPrivateKey, Algorithm signatureAlgorithm) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return X509.builder()
               .serialNumber(BigInteger.ONE)
               .issuer("CN=Issuer")
               .subject("CN=Subject")
               .validity(now, now.plus(1, ChronoUnit.DAYS))
               .publicKey(subjectKey)
               .signingKey(PEM.decode(issuerPrivateKey).getPrivateKey())
               .signatureAlgorithm(signatureAlgorithm)
               .build();
  }

  private java.security.KeyPair pair(KeyPair keyPair) {
    return new java.security.KeyPair(PEM.decode(keyPair.publicKey()).getPublicKey(), PEM.decode(keyPair.privateKey()).getPrivateKey());
  }
}
