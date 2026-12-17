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
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.KeyPair;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
import org.testng.annotations.*;

import static org.lattejava.jwt.jwks.JWKUtils.*;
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
public class JSONWebKeyParserTest extends BaseJWTTest {
  private static JSONWebKey loadJWK(String path) throws Exception {
    byte[] bytes = Files.readAllBytes(Paths.get(path));
    return JSONWebKey.fromMap(org.lattejava.jwt.internal.JSONBridge.parse(bytes));
  }

  @DataProvider(name = "EdDSACurves")
  public Object[][] EdDSACurves() {
    return new Object[][]{
        {"Ed25519"},
        {"Ed448"},
    };
  }

  @Test
  public void containsPrivateKeyParams_ec() {
    // Use case: An elliptic curve private key is reported as carrying private parameters and its public key is not.
    KeyPair keyPair = KeyPairs.generateEC_256();

    JSONWebKey privateJwk = JSONWebKey.from(keyPair.privateKey());
    JSONWebKey publicJwk = JSONWebKey.from(keyPair.publicKey());

    JSONWebKeyParser parser = new JSONWebKeyParser();
    assertTrue(parser.containsPrivateKeyParams(privateJwk));
    assertFalse(parser.containsPrivateKeyParams(publicJwk));
  }

  @Test(dataProvider = "EdDSACurves")
  public void containsPrivateKeyParams_eddsa(String curve) {
    // Use case: An Edwards curve private key is reported as carrying private parameters and its public key is not.
    KeyPair keyPair = curve.equals("Ed25519")
        ? KeyPairs.generateEd25519()
        : KeyPairs.generateEd448();

    JSONWebKey privateJwk = JSONWebKey.from(keyPair.privateKey());
    JSONWebKey publicJwk = JSONWebKey.from(keyPair.publicKey());

    JSONWebKeyParser parser = new JSONWebKeyParser();
    assertTrue(parser.containsPrivateKeyParams(privateJwk));
    assertFalse(parser.containsPrivateKeyParams(publicJwk));
  }

  @Test
  public void containsPrivateKeyParams_rsa() {
    // Use case: An RSA private key is reported as carrying private parameters and its public key is not.
    KeyPair keyPair = KeyPairs.generateRSA_2048();

    JSONWebKey privateJwk = JSONWebKey.from(keyPair.privateKey());
    JSONWebKey publicJwk = JSONWebKey.from(keyPair.publicKey());

    JSONWebKeyParser parser = new JSONWebKeyParser();
    assertTrue(parser.containsPrivateKeyParams(privateJwk));
    assertFalse(parser.containsPrivateKeyParams(publicJwk));
  }

  @Test
  public void containsPrivateKeyParams_rsapss() {
    // Use case: An RSASSA-PSS private key is reported as carrying private parameters and its public key is not.
    KeyPair keyPair = KeyPairs.generateRSAPSS_2048();

    JSONWebKey privateJwk = JSONWebKey.from(keyPair.privateKey());
    JSONWebKey publicJwk = JSONWebKey.from(keyPair.publicKey());

    JSONWebKeyParser parser = new JSONWebKeyParser();
    assertTrue(parser.containsPrivateKeyParams(privateJwk));
    assertFalse(parser.containsPrivateKeyParams(publicJwk));
  }

  @Test
  public void containsPrivateKeyParams_unsupported_key_type() {
    // Use case: A key type with no private parameter rules is refused by name rather than reported as public.
    JSONWebKey jwk = JSONWebKey.builder().kty(KeyType.OCT).build();

    UnsupportedOperationException e = expectThrows(UnsupportedOperationException.class,
        () -> new JSONWebKeyParser().containsPrivateKeyParams(jwk));
    assertEquals(e.getMessage(), "Unsupported JWK [kty] [oct], expected [RSA], [EC], [OKP], or [AKP]");
  }

  /** Each elliptic curve certificate key whose certificate matches its coordinates. */
  @DataProvider(name = "ecCertificates")
  public Object[][] ecCertificates() {
    return new Object[][]{
        {"src/test/resources/jwk/ec_certificate_p_256.json"},
        {"src/test/resources/jwk/ec_certificate_p_384.json"},
        {"src/test/resources/jwk/ec_certificate_p_521.json"}
    };
  }

  @DataProvider(name = "ecPublicKeys")
  public Object[][] ecPublicKeys() {
    // X and Y coordinates from EC JSON Web Keys
    return new Object[][]{/*
        Alg     Crv      X, Y
        --------------------------------------------------------------------------------------------------------------*/
        {"P-256", "NIWpsIea0qzB22S0utDG8dGFYqEInv9C7ZgZuKtwjno", "iVFFtTgiInz_fjh-n1YqbibnUb2vtBZFs3wPpQw3mc0"},
        {"P-384", "z6kxnA_HZP8t9F9XBH-YYggdQi4FrcuhSElu0mxcRITIuJG7YgtSWYUmBHNv9J0-", "uDShjOHRepB5ll8B8Cs-A4kxbs8cl-PfE0gAtqE72Cdhbb5ZPNclrzi6rSfx1TuU"},
        {"P-521", "AASKtNZn-wSH5gPokx0SR2R9rpv8Gzf8pmSUJ8dBvrsSLSL-nSMtQC5lsmgTKpyd8p3WZFkn3BkUgYPrNxrR8Wcy", "AehbMYfcRK8RfeHG2XHyWM0PuEVWcKB35NwXhce9meNyjsgJAZPBaCfR9FqDZrPCc4ARpw9UNmlYsZ-j3wHmxu-M"}
    };
  }

  @Test
  public void parse_ec_secp256k1() {
    // Use case: A key on the Koblitz curve parses to an elliptic curve public key.
    JSONWebKey jwk = JSONWebKey.builder()
                               .kty(KeyType.EC)
                               .alg(Algorithm.ES256K)
                               .kid("k1")
                               .use("sig")
                               .crv("secp256k1")
                               .x("eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5g")
                               .y("SDradyajxGVdpPv8DhEIqP0XtEimhVQZnEfQj_sQ1Lg")
                               .build();
    assertNotNull(JSONWebKey.parse(jwk));
  }

  @Test
  public void parse_ec_unknownCurveStillRejected() {
    // Use case: A key naming a curve the parser does not know is rejected with the parser exception.
    JSONWebKey jwk = JSONWebKey.builder()
                               .kty(KeyType.EC)
                               .alg(Algorithm.ES256)
                               .kid("k1")
                               .use("sig")
                               .crv("brainpoolP256r1")
                               .x("NIWpsIea0qzB22S0utDG8dGFYqEInv9C7ZgZuKtwjno")
                               .y("iVFFtTgiInz_fjh-n1YqbibnUb2vtBZFs3wPpQw3mc0")
                               .build();
    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, () -> JSONWebKey.parse(jwk));
    assertEquals(e.getMessage(), "Failed to parse JWK");
    assertTrue(e.getCause() instanceof UnsupportedOperationException, String.valueOf(e.getCause()));
    assertEquals(e.getCause().getMessage(),
        "Unsupported EC curve [brainpoolP256r1], expected [P-256], [P-384], [P-521], or [secp256k1]");
  }

  @Test(invocationCount = 1_000)
  public void parse_ec() {
    // Use case: A key built from a generated elliptic curve key pair parses to a public key with the same coordinates.
    KeyPair keyPair = KeyPairs.generateEC_256();

    // Build a key from the generated public key.
    JSONWebKey base = JSONWebKey.from(keyPair.publicKey());
    JSONWebKey expected = JSONWebKey.builder()
                                    .alg(Algorithm.ES256)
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
                                    .build();

    PublicKey publicKey = JSONWebKey.parse(expected);
    assertNotNull(publicKey);

    // Encode the parsed key as PEM and compare it to the original.
    String encodedPEM = PEM.encode(publicKey);
    assertEquals(JSONWebKey.from(encodedPEM).x(), expected.x());
    assertEquals(JSONWebKey.from(encodedPEM).y(), expected.y());

    // Decode the PEM and compare the public key it holds.
    PEM pem = PEM.decode(encodedPEM);
    assertEquals(JSONWebKey.from(pem.publicKey).x(), expected.x());
    assertEquals(JSONWebKey.from(pem.publicKey).y(), expected.y());
  }

  @Test(dataProvider = "ecCertificates")
  public void parse_ec_certificates(String path) throws Exception {
    // Use case: An elliptic curve key whose certificate carries the same public key parses to that public key.
    assertTrue(JSONWebKey.parse(loadJWK(path)) instanceof ECPublicKey);
  }

  @Test
  public void parse_ec_certificate_mismatch() throws Exception {
    // Use case: An elliptic curve key whose certificate carries a different public key is rejected, so a certificate
    // cannot vouch for coordinates it does not contain.
    JSONWebKey jwk = loadJWK("src/test/resources/jwk/ec_certificate_hacked_x5c_p_256.json");

    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, () -> JSONWebKey.parse(jwk));
    assertEquals(e.getMessage(),
        "Certificate in [x5c] does not match the [x] coordinate: expected [92281275340165409471170845681463968816032370456437802964396339248939820362156] but found [114355049275855008944383887078211226358178801567209304915100916863237914171390]");
  }

  @Test
  public void parse_certificate_of_another_key_type() throws Exception {
    // Use case: A key whose certificate holds a public key of a different key type is rejected.
    JSONWebKey rsa = loadJWK("src/test/resources/jwk/rsa_certificate_2048.json");
    JSONWebKey ec = JSONWebKey.from(KeyPairs.generateEC_256().publicKey());
    JSONWebKey jwk = JSONWebKey.builder().kty(ec.kty()).crv(ec.crv()).x(ec.x()).y(ec.y()).x5c(rsa.x5c()).build();

    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, () -> JSONWebKey.parse(jwk));
    assertEquals(e.getMessage(), "Public key in [x5c] does not match the key type declared in [kty]");
  }

  @Test(dataProvider = "ecPublicKeys")
  public void parse_ec_keys(String curve, String x, String y) {
    // Use case: A key on each supported NIST curve parses to a public key that encodes back to the same coordinates.
    JSONWebKey expected = JSONWebKey.builder()
                                    .crv(curve)
                                    .kty(KeyType.EC)
                                    .x(x)
                                    .y(y)
                                    .build();

    PublicKey publicKey = JSONWebKey.parse(expected);
    assertNotNull(publicKey);

    // Encode the parsed key as PEM and compare it to the original.
    String encodedPEM = PEM.encode(publicKey);
    assertEquals(JSONWebKey.from(encodedPEM).x(), expected.x());
    assertEquals(JSONWebKey.from(encodedPEM).y(), expected.y());

    // Decode the PEM and compare the public key it holds.
    PEM pem = PEM.decode(encodedPEM);
    assertEquals(JSONWebKey.from(pem.publicKey).x(), expected.x());
    assertEquals(JSONWebKey.from(pem.publicKey).y(), expected.y());
  }

  @Test(dataProvider = "EdDSACurves")
  public void parse_eddsa(String curve) {
    // Use case: A key built from a generated Edwards curve public key parses to a public key with the same
    // coordinate, and the private key's JSON form shares that coordinate.
    KeyPair keyPair = curve.equals("Ed25519")
        ? KeyPairs.generateEd25519()
        : KeyPairs.generateEd448();

    // Build a key from the generated public key.
    JSONWebKey publicBase = JSONWebKey.from(keyPair.publicKey());
    JSONWebKey expectedPublicJWK = JSONWebKey.builder()
                                             .alg(Algorithm.Ed25519)
                                             .crv(publicBase.crv())
                                             .kty(KeyType.OKP)
                                             .x(publicBase.x())
                                             .build();
    assertNotNull(expectedPublicJWK.x());
    assertNull(expectedPublicJWK.y());

    PublicKey publicKey = JSONWebKey.parse(expectedPublicJWK);
    assertNotNull(publicKey);

    // Encode the parsed key as PEM and compare it to the original.
    String encodedPublicPEM = PEM.encode(publicKey);
    assertEquals(JSONWebKey.from(encodedPublicPEM).x(), expectedPublicJWK.x());

    // Decode the PEM and compare the public key it holds.
    PEM pem = PEM.decode(encodedPublicPEM);
    assertEquals(JSONWebKey.from(pem.publicKey).x(), expectedPublicJWK.x());

    // Build a key from the generated private key.
    JSONWebKey privateBase = JSONWebKey.from(keyPair.privateKey());
    JSONWebKey expectedPrivateJWK = JSONWebKey.builder()
                                              .alg(Algorithm.Ed25519)
                                              .crv(privateBase.crv())
                                              .kty(KeyType.OKP)
                                              .d(privateBase.d())
                                              .x(privateBase.x())
                                              .build();
    assertNotNull(expectedPrivateJWK.d());
    assertNotNull(expectedPrivateJWK.x());
    assertNull(expectedPrivateJWK.e());
    assertNull(expectedPrivateJWK.p());
    assertNull(expectedPrivateJWK.q());
    assertNull(expectedPrivateJWK.y());

    // The public and private forms share the public coordinate.
    assertEquals(expectedPrivateJWK.x(), expectedPublicJWK.x());
  }

  @Test(invocationCount = 100)
  public void parse_rsa() {
    // Use case: A key built from a generated RSA key pair parses to a public key with the same modulus and exponent.
    KeyPair keyPair = KeyPairs.generateRSA_2048();

    // Build a key from the generated public key.
    JSONWebKey base = JSONWebKey.from(keyPair.publicKey());
    JSONWebKey expected = JSONWebKey.builder()
                                    .alg(Algorithm.RS256)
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
                                    .build();

    PublicKey publicKey = JSONWebKey.parse(expected);
    assertNotNull(publicKey);

    // Encode the parsed key as PEM and compare it to the original.
    String encodedPEM = PEM.encode(publicKey);
    assertEquals(JSONWebKey.from(encodedPEM).n(), expected.n());
    assertEquals(JSONWebKey.from(encodedPEM).e(), expected.e());

    // Decode the PEM and compare the public key it holds.
    PEM pem = PEM.decode(encodedPEM);
    assertEquals(JSONWebKey.from(pem.publicKey).n(), expected.n());
    assertEquals(JSONWebKey.from(pem.publicKey).e(), expected.e());
  }

  @Test
  public void parse_okp_unknown_curve() {
    // Use case: An octet key pair naming a curve the parser does not know is rejected with the parser exception.
    JSONWebKey ed = JSONWebKey.from(KeyPairs.generateEd25519().publicKey());
    JSONWebKey jwk = JSONWebKey.builder().kty(KeyType.OKP).crv("X25519").x(ed.x()).build();

    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, () -> JSONWebKey.parse(jwk));
    assertEquals(e.getMessage(), "Failed to parse JWK");
    assertTrue(e.getCause() instanceof UnsupportedOperationException, String.valueOf(e.getCause()));
    assertEquals(e.getCause().getMessage(), "Unsupported OKP curve [X25519], expected [Ed25519] or [Ed448]");
  }

  @Test
  public void parse_unsupported_key_type() {
    // Use case: A key type that holds no public key is refused by name.
    JSONWebKey jwk = JSONWebKey.builder().kty(KeyType.OCT).build();

    UnsupportedOperationException e = expectThrows(UnsupportedOperationException.class, () -> JSONWebKey.parse(jwk));
    assertEquals(e.getMessage(), "Unsupported JWK [kty] [oct], expected [RSA], [EC], [OKP], or [AKP]");
  }

  @Test
  public void parse_rsa_certificates() throws Exception {
    // Use case: An RSA key whose certificate carries the same public key parses, and one whose certificate carries a
    // different modulus is rejected.
    // The certificate matches the key.
    assertTrue(JSONWebKey.parse(loadJWK("src/test/resources/jwk/rsa_certificate_2048.json")) instanceof RSAPublicKey);

    // The certificate holds another key.
    JSONWebKey hacked = loadJWK("src/test/resources/jwk/rsa_certificate_hacked_x5c_2048.json");
    JSONWebKeyParserException e = expectThrows(JSONWebKeyParserException.class, () -> JSONWebKey.parse(hacked));
    assertEquals(e.getMessage(),
          "Certificate in [x5c] does not match [n]: expected [23801198360346180032294480920715767764472197020631570074480649915781538912816195975417363780765112968383673580578571989252090383113994304028563474394397459725649506248716739361908616836476913309708506822850917404774975668734124236432466647775976571217892167355716913557523437407297392112679627645666491794339857374054870860501484016751889383673483750306612278874647610454856410468740384624100471457481543991766630885386515400127553119191608234405247675208060619388776358270769904028886336830442777210583872889885286842313649680068015006466942721801737282566078347249842971299237584314259050491201295146063321006623569] but found [23464936089672074238558227240738642188401652750559322139110223472800898724452171193507830144175059459702529905676615071074993228771373136540482674196545025295733738196449583666610315977490986925474739841268554665863093665527055011951462798054655387514678326260004075182975117421140397782473200702068600919372009187240660911098390145147467211797777009862056159391483377819086435980778585967055870497149033762110952962582355410428105094882392320868563187123866160347835848217107617930191075074037337201254401445272297107644739005851884807909929228393436982535239808806968215135043030563617161016982313909247836020691707]");
  }

  @Test(dataProvider = "rsaPublicKeys")
  public void parse_well_known(String exponent, String modulus) {
    // Use case: A public RSA key published by a well-known provider parses to a public key that encodes back to the
    // same modulus and exponent.
    JSONWebKey expected = JSONWebKey.builder()
                                    .kty(KeyType.RSA)
                                    .e(exponent)
                                    .n(modulus)
                                    .build();

    PublicKey publicKey = JSONWebKey.parse(expected);
    assertNotNull(publicKey);

    // Encode the parsed key as PEM and compare it to the original.
    String encodedPEM = PEM.encode(publicKey);
    assertEquals(JSONWebKey.from(encodedPEM).n(), expected.n());
    assertEquals(JSONWebKey.from(encodedPEM).e(), expected.e());

    // Decode the PEM and compare the public key it holds.
    PEM pem = PEM.decode(encodedPEM);
    assertEquals(JSONWebKey.from(pem.publicKey).n(), expected.n());
    assertEquals(JSONWebKey.from(pem.publicKey).e(), expected.e());
  }

  @DataProvider(name = "rsaPublicKeys")
  public Object[][] rsaPublicKeys() {
    return new Object[][]{
        // Apple : https://appleid.apple.com/auth/keys
        {"AQAB", "iGaLqP6y-SJCCBq5Hv6pGDbG_SQ11MNjH7rWHcCFYz4hGwHC4lcSurTlV8u3avoVNM8jXevG1Iu1SY11qInqUvjJur--hghr1b56OPJu6H1iKulSxGjEIyDP6c5BdE1uwprYyr4IO9th8fOwCPygjLFrh44XEGbDIFeImwvBAGOhmMB2AD1n1KviyNsH0bEB7phQtiLk-ILjv1bORSRl8AK677-1T8isGfHKXGZ_ZGtStDe7Lu0Ihp8zoUt59kx2o9uWpROkzF56ypresiIl4WprClRCjz8x6cPZXU2qNWhu71TQvUFwvIvbkE1oYaJMb0jcOTmBRZA2QuYw-zHLwQ"},
        // Google : https://www.googleapis.com/oauth2/v3/certs
        {"AQAB", "q9WQ8_ucw5sLCKMZpWj1WhZXW1C83G6aE7NST1D3cUNnKIN3RhI04EOtJrbfF5wJwmdMurqwIJuhXBC44pyhBkaxJ0-lyrvgLHVhQhxH6K9b-UV0whE0eqiOOl1snKk-N0BRfT5dmCghr7rxcHUJqSFuDpZo2ZJzMiuF2DmeQHaTtusLnU-7xnP4B4eHG_h4nisK1zx8-l-rBYyaGHRf6ZqelTpRDHDVQMGuunbGqVXRgc1OjwPci6ZDzdSFRGST3gCZFirRfOoXMqF2474TD3KjYPdmwfETiPAfOVCA9I2mVj4IhbELDTVVYdh0DBs3mks1j2TBIUniUiDs5c-_ow"},
        // Microsoft : https://login.microsoftonline.com/common/discovery/v2.0/keys
        {"AQAB", "18uZ3P3IgOySlnOsxeIN5WUKzvlm6evPDMFbmXPtTF0GMe7tD2JPfai2UGn74s7AFwqxWO5DQZRu6VfQUux8uMR4J7nxm1Kf__7pVEVJJyDuL5a8PARRYQtH68w-0IZxcFOkgsSdhtIzPQ2jj4mmRzWXIwh8M_8pJ6qiOjvjF9bhEq0CC_f27BnljPaFn8hxY69pCoxenWWqFcsUhFZvCMthhRubAbBilDr74KaXS5xCgySBhPzwekD9_NdCUuCsdqavd4T-VWnbplbB8YsC-R00FptBFKuTyT9zoGZjWZilQVmj7v3k8jXqYB2nWKgTAfwjmiyKz78FHkaE-nCIDw"}
    };
  }

  @Test
  public void unsignedEncodingTest() {
    // Use case: The modulus and exponent of a key decode to the integers of the original public key and encode back
    // to the same text.
    // Generate a key pair and decode its public key.
    KeyPair keyPair = KeyPairs.generateRSA_2048();
    PEM pem = PEM.decode(keyPair.publicKey());
    JSONWebKey key = JSONWebKey.from(keyPair.publicKey());

    // Read the modulus and exponent from the decoded public key.
    BigInteger controlN = ((RSAPublicKey) pem.publicKey).getModulus();
    BigInteger controlE = ((RSAPublicKey) pem.publicKey).getPublicExponent();

    // Decode and encode the modulus.
    BigInteger bigIntegerN = base64DecodeUint(key.n());
    String encodedN = base64EncodeUint(bigIntegerN);

    assertEquals(controlN, bigIntegerN);
    assertEquals(key.n(), encodedN);

    // Decode and encode the exponent.
    BigInteger bigIntegerE = base64DecodeUint(key.e());
    String encodedE = base64EncodeUint(bigIntegerE);

    assertEquals(controlE, bigIntegerE);
    assertEquals(key.e(), encodedE);
  }
}
