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

import java.nio.charset.*;
import java.nio.file.*;
import java.security.cert.*;
import java.security.interfaces.*;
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
    // Use case: Changing a list passed to the builder, or adding a parameter after the build, does not change a key
    // already built.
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
    // Use case: A builder changed after a build produces a second key without altering the first.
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

  @Test(dataProvider = "registeredParameterNames")
  public void builder_parameter_rejects_registered_names(String name) {
    // Use case: A registered parameter name is refused as a custom parameter, so it can only be set through its
    // typed builder method.
    JSONWebKeyException e = expectThrows(JSONWebKeyException.class,
        () -> JSONWebKey.builder().parameter(name, "Nunya, Business"));
    assertEquals(e.getMessage(), "JWK [" + name + "] is a registered parameter; set it via the typed builder method");
  }

  @Test(dataProvider = "certificates")
  public void certificate(String pemFile, String jsonFile) throws Exception {
    // Use case: A key built from a certificate carries the certificate's public key, its algorithm where the
    // certificate names one, and the certificate chain and thumbprints.
    Certificate certificate = PEM.decode(Paths.get(pemFile)).getCertificate();
    assertJSONEquals(JSONWebKey.from(certificate), jsonFile);
  }

  /** PEM file of a certificate, then the file holding the key expected from it. */
  @DataProvider(name = "certificates")
  public Object[][] certificates() {
    return new Object[][]{
        {"src/test/resources/ec_certificate_p_256.pem", "src/test/resources/jwk/ec_certificate_p_256.json"},
        {"src/test/resources/ec_certificate_p_384.pem", "src/test/resources/jwk/ec_certificate_p_384.json"},
        {"src/test/resources/ec_certificate_p_521.pem", "src/test/resources/jwk/ec_certificate_p_521.json"},
        {"src/test/resources/ed_dsa_ed25519_certificate.pem", "src/test/resources/jwk/ed_dsa_ed25519_certificate.json"},
        {"src/test/resources/ed_dsa_ed448_certificate.pem", "src/test/resources/jwk/ed_dsa_ed448_certificate.json"},
        {"src/test/resources/rsa_certificate_2048.pem", "src/test/resources/jwk/rsa_certificate_2048.json"},
        // A certificate file that holds a chain; only the first certificate is read.
        {"src/test/resources/rsa_certificate_gd_bundle_g2.pem", "src/test/resources/jwk/rsa_certificate_gd_bundle_g2.json"},
        // An RSASSA-PSS certificate names its signature algorithm, so the key carries one.
        {"src/test/resources/rsa_pss_public_key_2048_certificate.pem", "src/test/resources/jwk/rsa_pss_public_key_2048_certificate.json"}
    };
  }

  /** PEM file of an elliptic curve public key, then the file holding the key expected from it. */
  @DataProvider(name = "ecPublicKeys")
  public Object[][] ecPublicKeys() {
    return new Object[][]{
        {"src/test/resources/ec_public_key_p_256.pem", "src/test/resources/jwk/ec_public_key_p_256.json"},
        {"src/test/resources/ec_public_key_p_384.pem", "src/test/resources/jwk/ec_public_key_p_384.json"},
        {"src/test/resources/ec_public_key_p_521.pem", "src/test/resources/jwk/ec_public_key_p_521.json"},
        {"src/test/resources/ec_public_p_521_reference.pem", "src/test/resources/jwk/ec_public_p_521_reference.json"}
    };
  }

  @Test
  public void ec_private() throws Exception {
    // Use case: A key built from an elliptic curve private key carries the curve, the public coordinates and the
    // private value.
    ECPrivateKey key = PEM.decode(Paths.get("src/test/resources/ec_private_prime256v1_p_256_openssl_pkcs8.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(key), "src/test/resources/jwk/ec_private_prime256v1_p_256_openssl_pkcs8.json");
  }

  @Test(dataProvider = "ecPublicKeys")
  public void ec_public(String pemFile, String jsonFile) throws Exception {
    // Use case: A key built from an elliptic curve public key carries the curve and both coordinates.
    ECPublicKey key = PEM.decode(Paths.get(pemFile)).getPublicKey();
    assertJSONEquals(JSONWebKey.from(key), jsonFile);
  }

  /** PEM file of an Edwards curve private key, then the file holding the key expected from it. */
  @DataProvider(name = "edPrivateKeys")
  public Object[][] edPrivateKeys() {
    return new Object[][]{
        {"src/test/resources/ed_dsa_ed25519_private_key.pem", "src/test/resources/jwk/ed_dsa_ed25519_private_key.json"},
        {"src/test/resources/ed_dsa_ed448_private_key.pem", "src/test/resources/jwk/ed_dsa_ed448_private_key.json"}
    };
  }

  /** PEM file of an Edwards curve public key, then the file holding the key expected from it. */
  @DataProvider(name = "edPublicKeys")
  public Object[][] edPublicKeys() {
    return new Object[][]{
        {"src/test/resources/ed_dsa_ed25519_public_key.pem", "src/test/resources/jwk/ed_dsa_ed25519_public_key.json"},
        {"src/test/resources/ed_dsa_ed448_public_key.pem", "src/test/resources/jwk/ed_dsa_ed448_public_key.json"}
    };
  }

  @Test(dataProvider = "edPrivateKeys")
  public void eddsa_private(String pemFile, String jsonFile) throws Exception {
    // Use case: A key built from an Edwards curve private key carries the curve, the public coordinate and the
    // private value.
    EdECPrivateKey key = PEM.decode(Paths.get(pemFile)).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(key), jsonFile);
  }

  @Test(dataProvider = "edPublicKeys")
  public void eddsa_public(String pemFile, String jsonFile) throws Exception {
    // Use case: A key built from an Edwards curve public key carries the curve and the public coordinate.
    EdECPublicKey key = PEM.decode(Paths.get(pemFile)).getPublicKey();
    assertJSONEquals(JSONWebKey.from(key), jsonFile);
  }

  @Test
  public void embedded_jwk() {
    // Use case: A public key embedded in a token header as a map is read back from the decoded header with the same
    // members.
    JWT jwt = JWT.builder().claim("foo", "bar").build();

    // Load the key pair and build the public key's JSON form.
    RSAPrivateKey privateKey = PEM.decode(Paths.get("src/test/resources/rsa_private_key_2048.pem")).getPrivateKey();
    RSAPublicKey publicKey = PEM.decode(Paths.get("src/test/resources/rsa_public_key_2048.pem")).getPublicKey();
    JSONWebKey jwk = JSONWebKey.from(publicKey);

    // Sign a token whose header carries the key.
    Signer signer = RSASigner.newSHA256Signer(privateKey);
    Map<String, Object> jwkAsMap = jwk.toSerializableMap();
    String encodedJWT = new org.lattejava.jwt.JWTEncoder().encode(jwt, signer, b -> {
      b.parameter("cty", "application/json");
      b.parameter("jwk", jwkAsMap);
    });

    // Read the header back without verifying.
    Header header = new org.lattejava.jwt.JWTDecoder().decodeUnsecured(encodedJWT).header();
    assertEquals(header.get("cty"), "application/json");
    assertEquals(((Map<?, ?>) header.get("jwk")).get("e"), jwk.e());
    assertEquals(((Map<?, ?>) header.get("jwk")).get("kty"), jwk.kty().name());
    assertEquals(((Map<?, ?>) header.get("jwk")).get("n"), jwk.n());
    assertEquals(((Map<?, ?>) header.get("jwk")).get("use"), jwk.use());
  }

  @Test
  public void extra_properties() throws Exception {
    // Use case: Custom parameters added to a key built from a public key are written beside its typed members.
    // Load the public key.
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

  /** Registered parameter names, which the builder only accepts through typed methods. */
  @DataProvider(name = "registeredParameterNames")
  public Object[][] registeredParameterNames() {
    return new Object[][]{
        {"alg"}, {"crv"}, {"d"}, {"dp"}, {"dq"}, {"e"}, {"key_ops"}, {"kid"}, {"kty"}, {"n"}, {"p"}, {"q"}, {"qi"}, {"use"},
        {"x"}, {"x5c"}, {"x5t"}, {"x5t#S256"}, {"x5u"}, {"y"}
    };
  }

  /** PEM file of an RSA public key in each supported encoding, then the file holding the key expected from it. */
  @DataProvider(name = "rsaPublicKeys")
  public Object[][] rsaPublicKeys() {
    return new Object[][]{
        // PKCS#1
        {"src/test/resources/rsa_public_key_2048.pem", "src/test/resources/jwk/rsa_public_key_2048.json"},
        // X.509 SubjectPublicKeyInfo
        {"src/test/resources/rsa_public_key_x509.pem", "src/test/resources/jwk/rsa_public_key_x509.json"}
    };
  }

  @Test
  public void rsa_certificate_from_pem_text() throws Exception {
    // Use case: A key built from the PEM text of a certificate equals the key built from the decoded certificate,
    // thumbprints included.
    String pem = new String(Files.readAllBytes(Paths.get("src/test/resources/rsa_certificate_2048.pem")));
    assertJSONEquals(JSONWebKey.from(pem), "src/test/resources/jwk/rsa_certificate_2048.json");
  }

  @Test
  public void rsa_private() throws Exception {
    // Use case: A key built from an RSA private key carries the modulus, both exponents and the CRT values.
    RSAPrivateKey privateKey = PEM.decode(Paths.get("src/test/resources/rsa_private_key_jwk_control.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(privateKey), "src/test/resources/jwk/rsa_private_key_jwk_control.json");
  }

  @Test
  public void rsa_pss_private() throws Exception {
    // Use case: A key built from an RSASSA-PSS private key names no algorithm, since the key alone does not fix one,
    // and the private key still signs a message its public key verifies.
    RSAPrivateKey privateKey = PEM.decode(Paths.get("src/test/resources/rsa_pss_private_key_2048.pem")).getPrivateKey();
    assertJSONEquals(JSONWebKey.from(privateKey), "src/test/resources/jwk/rsa_pss_private_key_2048.json");

    // Sign a message with the private key.
    Signer signer = RSAPSSSigner.newSHA256Signer(privateKey);
    String message = "hello world!";
    byte[] messageBytes = message.getBytes(StandardCharsets.UTF_8);
    byte[] signature = signer.sign(messageBytes);

    // Verify it with the public key, which answers only for the algorithm it was built with.
    RSAPublicKey publicKey = PEM.decode(Paths.get("src/test/resources/rsa_pss_public_key_2048.pem")).getPublicKey();
    Verifier verifier = RSAPSSVerifier.newVerifier(Algorithm.PS256, publicKey);
    assertTrue(verifier.canVerify(Algorithm.PS256));
    assertFalse(verifier.canVerify(Algorithm.PS384));
    assertFalse(verifier.canVerify(Algorithm.PS512));
    verifier.verify(messageBytes, signature);
  }

  @Test
  public void rsa_pss_public() throws Exception {
    // Use case: A key built from an RSASSA-PSS public key names no algorithm, since the key alone does not fix one.
    RSAPublicKey publicKey = PEM.decode(Paths.get("src/test/resources/rsa_pss_public_key_2048.pem")).getPublicKey();
    assertJSONEquals(JSONWebKey.from(publicKey), "src/test/resources/jwk/rsa_pss_public_key_2048.json");
  }

  @Test(dataProvider = "rsaPublicKeys")
  public void rsa_public(String pemFile, String jsonFile) throws Exception {
    // Use case: A key built from an RSA public key in either PEM encoding carries the modulus and exponent.
    RSAPublicKey publicKey = PEM.decode(Paths.get(pemFile)).getPublicKey();
    assertJSONEquals(JSONWebKey.from(publicKey), jsonFile);
  }
}
