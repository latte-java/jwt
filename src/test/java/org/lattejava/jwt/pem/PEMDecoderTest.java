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

package org.lattejava.jwt.pem;

import java.io.*;
import java.math.*;
import java.nio.file.*;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.interfaces.*;
import java.security.cert.*;
import java.time.*;
import java.time.temporal.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.der.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.x509.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class PEMDecoderTest {
  private static String read(String file) throws Exception {
    return new String(Files.readAllBytes(Paths.get("src/test/resources/" + file)));
  }

  @DataProvider(name = "certificateFiles")
  public Object[][] certificateFiles() {
    return new Object[][]{
        {"rsa_certificate_1024.pem"},
        {"rsa_certificate_2048.pem"}
    };
  }

  @Test(dataProvider = "certificateFiles")
  public void certificates(String file) throws Exception {
    // Use case: A certificate PEM decodes to the certificate and its public key, with no private key.
    String encodedPEM = read(file);
    assertTrue(encodedPEM.contains(PEM.X509_CERTIFICATE_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNull(pem.privateKey);
    assertNotNull(pem.certificate);
    assertNotNull(pem.publicKey);
    assertEquals(pem.publicKey.getFormat(), "X.509");
    assertEquals(pem.certificate.getType(), "X.509");
  }

  @Test
  public void decodeTBSCertificateFields_roundTrip() throws Exception {
    // Use case: The serial number, validity window, issuer and subject are read straight from a certificate's DER
    // encoding and match the values the certificate was built with.
    // Build a certificate with known fields.
    KeyPair kp = X509BuilderTest.generateKeyPair(Algorithm.RS256);
    Instant notBefore = Instant.parse("2024-06-01T12:00:00Z");
    Instant notAfter = notBefore.plus(180, ChronoUnit.DAYS);
    X509Certificate cert = X509.builder()
                               .serialNumber(BigInteger.valueOf(424242))
                               .issuer("CN=TBS Issuer")
                               .subject("CN=TBS Subject")
                               .validity(notBefore, notAfter)
                               .publicKey(kp.getPublic())
                               .signingKey(kp.getPrivate())
                               .signatureAlgorithm(Algorithm.RS256)
                               .build();

    // Read the fields back from its encoding.
    PEMDecoder.TBSFields tbs = new PEMDecoder().decodeTBSCertificateFields(cert.getEncoded());
    assertEquals(tbs.serialNumber(), BigInteger.valueOf(424242));
    assertEquals(tbs.notBefore(), notBefore);
    assertEquals(tbs.notAfter(), notAfter);
    assertEquals(tbs.issuerDer(), cert.getIssuerX500Principal().getEncoded());
    assertEquals(tbs.subjectDer(), cert.getSubjectX500Principal().getEncoded());
  }

  @Test
  public void inputs() throws Exception {
    // Use case: The same PEM decodes to the same public key whether it is given as a path, as bytes or as a string.
    Path path = Paths.get("src/test/resources/ec_public_key_p_256.pem");
    PEM fromPath = PEM.decode(path);
    PEM fromBytes = PEM.decode(Files.readAllBytes(path));
    PEM fromString = PEM.decode(new String(Files.readAllBytes(path)));

    assertNotNull(fromPath.publicKey);
    assertEquals(fromBytes.publicKey, fromPath.publicKey);
    assertEquals(fromString.publicKey, fromPath.publicKey);
  }

  @DataProvider(name = "malformed")
  public Object[][] malformed() throws Exception {
    byte[] ecPublicKey = PEM.decode(Paths.get("src/test/resources/ec_public_key_p_256.pem")).publicKey.getEncoded();
    byte[] trailing = Arrays.copyOf(ecPublicKey, ecPublicKey.length + 1);

    // A valid RSA public key whose two INTEGERs carry the context-specific [2] tag. Only the tag check can reject it.
    RSAPublicKey rsaPublicKey = (RSAPublicKey) PEM.decode(Paths.get("src/test/resources/rsa_public_key_2048.pem")).publicKey;
    byte[] contextSpecificIntegers = new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
        .writeValue(new DerValue(0x82, rsaPublicKey.getModulus().toByteArray()))
        .writeValue(new DerValue(0x82, rsaPublicKey.getPublicExponent().toByteArray())))).toByteArray();

    // A PKCS#1 public key cut one byte short inside a SEQUENCE whose own length is still correct. Padding the missing
    // byte of the exponent would decode as a different key.
    byte[] integers = new DerOutputStream().writeValue(new DerValue(rsaPublicKey.getModulus()))
                                           .writeValue(new DerValue(rsaPublicKey.getPublicExponent()))
                                           .toByteArray();
    byte[] truncatedExponent = new DerOutputStream().writeValue(new DerValue(Tag.Sequence, Arrays.copyOf(integers, integers.length - 1))).toByteArray();

    String trailingMessage ="Found [1] unexpected bytes after the DER SEQUENCE";
    return new Object[][]{
        {"PKCS#1 public key with data after the outer SEQUENCE", pem("RSA PUBLIC KEY", withTrailingByte("rsa_public_key_2048.pem")), trailingMessage},
        {"PKCS#1 private key with data after the outer SEQUENCE", pem("RSA PRIVATE KEY", withTrailingByte("rsa_private_key_2048.pem")), trailingMessage},
        {"EC private key with data after the outer SEQUENCE", pem("EC PRIVATE KEY", withTrailingByte("ec_private_prime256v1_p_256_openssl.pem")), trailingMessage},
        {"PKCS#8 private key with data after the outer SEQUENCE", pem("PRIVATE KEY", withTrailingByte("ec_private_key_p_256.pem")), trailingMessage},
        {"PKCS#1 public key with a truncated exponent", pem("RSA PUBLIC KEY", truncatedExponent), "DER length [3] exceeds the [2] bytes available"},        {"SPKI with a 2 GB inner length", pem("PUBLIC KEY", HexFormat.of().parseHex("300604847FFFFFFF")), "DER length [2147483647] exceeds the [0] bytes available"},
        {"SPKI with data after the outer SEQUENCE", pem("PUBLIC KEY", trailing), "Found [1] unexpected bytes after the DER SEQUENCE"},
        {"PKCS#1 public key with empty INTEGERs", pem("RSA PUBLIC KEY", HexFormat.of().parseHex("300402000200")), "Expected at least [1] INTEGER content byte but found [0]"},
        {"PKCS#1 public key with context-specific [2] tags", pem("RSA PUBLIC KEY", contextSpecificIntegers), "Expected PKCS#1 public key DER sequence format [Integer | Integer]"},
        {"PKCS#1 private key with empty INTEGERs", pem("RSA PRIVATE KEY", HexFormat.of().parseHex("3012020002000200020002000200020002000200")), "Expected at least [1] INTEGER content byte but found [0]"},
        {"PKCS#1 private key with OCTET STRING values", pem("RSA PRIVATE KEY", HexFormat.of().parseHex("301B020100" + "040101".repeat(8))), "Expected PKCS#1 private key DER sequence of [9] INTEGER values"},
        {"EC private key with an empty SEQUENCE", pem("EC PRIVATE KEY", HexFormat.of().parseHex("3000")), "Expected EC private key DER sequence format [Integer | OctetString | [0] | [1]]"},
        {"EC private key with an empty version INTEGER", pem("EC PRIVATE KEY", HexFormat.of().parseHex("30050200040100")), "Expected at least [1] INTEGER content byte but found [0]"},
        {"EC private key with an OCTET STRING in place of [0]", pem("EC PRIVATE KEY", HexFormat.of().parseHex("3009020101040100040100")), "EC private key does not contain the curve identifier required to convert to PKCS#8 format"},
    };
  }

  @Test(dataProvider = "malformed")
  public void malformed_rejected(String description, String pem, String expectedMessage) {
    // Use case: malformed DER inside a PEM fails with PEMDecoderException, never with an OutOfMemoryError,
    // ArrayIndexOutOfBoundsException, or NumberFormatException, and never decodes to a key. The message names the check
    // that rejected it, so a key the JCA would also refuse cannot pass for a different reason.
    PEMDecoderException e = expectThrows(PEMDecoderException.class, () -> PEM.decode(pem));
    Throwable source = e.getCause() != null ? e.getCause() : e;
    assertEquals(source.getMessage(), expectedMessage, description);
  }

  @Test
  public void missing_file_is_rejected() {
    // Use case: A path that cannot be read fails with an error naming the path as given and the I/O failure as its
    // cause.
    Path path = Paths.get("src/test/resources/does_not_exist.pem");

    PEMDecoderException e = expectThrows(PEMDecoderException.class, () -> PEM.decode(path));
    assertEquals(e.getMessage(), "Unable to read file from path [src/test/resources/does_not_exist.pem]");
    assertTrue(e.getCause() instanceof IOException);
  }

  @DataProvider(name = "pkcs1PrivateKeyFiles")
  public Object[][] pkcs1PrivateKeyFiles() {
    return new Object[][]{
        {"rsa_private_key_2048.pem"},
        {"rsa_private_key_2048_pkcs_1.pem"},
        {"rsa_private_key_4096_pkcs_1.pem"},
        {"rsa_private_key_2048_pkcs_1_control.pem"},
        {"rsa_private_key_2048_with_meta.pem"},
        {"rsa_private_key_4096.pem"},
        {"rsa_private_key_2048_RS256_control.pem"}
    };
  }

  @DataProvider(name = "pkcs8PrivateKeyFilesWithPublicKey")
  public Object[][] pkcs8PrivateKeyFilesWithPublicKey() {
    return new Object[][]{
        {"ec_private_key_control.pem"},
        {"ec_private_prime256v1_p_256_openssl_pkcs8.pem"},
        {"ec_private_secp384r1_p_384_openssl_pkcs8.pem"},
        {"ec_private_secp521r1_p_512_openssl_pkcs8.pem"},
        {"rsa_private_key_2048_pkcs_8_control.pem"},
        {"rsa_private_key_3072.pem"},
        {"rsa_pss_private_key_2048.pem"},
        {"rsa_pss_private_key_3072.pem"},
        {"rsa_pss_private_key_4096.pem"}
    };
  }

  @DataProvider(name = "pkcs8PrivateKeyFilesWithoutPublicKey")
  public Object[][] pkcs8PrivateKeyFilesWithoutPublicKey() {
    return new Object[][]{
        {"ec_private_key_p_256.pem"},
        {"ec_private_key_p_384.pem"},
        {"ec_private_key_p_521.pem"}
    };
  }

  @Test(dataProvider = "sec1PrivateKeyFiles")
  public void private_ec(String file) throws Exception {
    // Use case: An EC private key that is not wrapped in PKCS#8 decodes to a PKCS#8 private key and the public key
    // it carries.
    String encodedPEM = read(file);
    assertTrue(encodedPEM.contains(PEM.EC_PRIVATE_KEY_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNotNull(pem.privateKey);
    assertEquals(pem.privateKey.getFormat(), "PKCS#8");
    assertNotNull(pem.publicKey);
    assertEquals(pem.publicKey.getFormat(), "X.509");
  }

  @Test
  public void private_ec_withoutPublicKey() throws Exception {
    // Use case: An EC private key that leaves out its optional public key decodes to the private key alone.
    // Rebuild a key file without its public key field.
    PEM full = PEM.decode(Paths.get("src/test/resources/ec_private_prime256v1_p_256_openssl.pem"));
    byte[] encoded = Base64.getMimeDecoder().decode(Files.readString(Paths.get("src/test/resources/ec_private_prime256v1_p_256_openssl.pem"))
                                                         .replaceAll("-----[A-Z ]+-----", ""));
    DerValue[] sequence = new DerInputStream(encoded).getSequence();
    byte[] withoutPublicKey = new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
        .writeValue(sequence[0])
        .writeValue(sequence[1])
        .writeValue(sequence[2]))).toByteArray();

    PEM pem = PEM.decode(pem("EC PRIVATE KEY", withoutPublicKey));
    assertEquals(((ECPrivateKey) pem.privateKey).getS(), ((ECPrivateKey) full.privateKey).getS());
    assertNull(pem.publicKey);
  }

  @Test(dataProvider = "pkcs8PrivateKeyFilesWithPublicKey")
  public void private_pkcs_8(String file) throws Exception {
    // Use case: A PKCS#8 private key that carries its public key decodes to both keys.
    String encodedPEM = read(file);
    assertTrue(encodedPEM.contains(PEM.PKCS_8_PRIVATE_KEY_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNotNull(pem.privateKey);
    assertEquals(pem.privateKey.getFormat(), "PKCS#8");
    assertNotNull(pem.publicKey);
    assertEquals(pem.publicKey.getFormat(), "X.509");
  }

  @Test(dataProvider = "pkcs8PrivateKeyFilesWithoutPublicKey")
  public void private_pkcs_8_without_public_key(String file) throws Exception {
    // Use case: A PKCS#8 EC private key that does not carry its public key decodes to the private key alone.
    String encodedPEM = read(file);
    assertTrue(encodedPEM.contains(PEM.PKCS_8_PRIVATE_KEY_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNotNull(pem.privateKey);
    assertNull(pem.publicKey);
  }

  @Test(dataProvider = "pkcs1PrivateKeyFiles")
  public void private_rsa_pkcs_1(String file) throws Exception {
    // Use case: A PKCS#1 RSA private key decodes to a private key in PKCS#8 format and the public key derived from
    // it.
    String encodedPEM = read(file);
    assertTrue(encodedPEM.contains(PEM.PKCS_1_PRIVATE_KEY_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNotNull(pem.privateKey);
    assertEquals(pem.privateKey.getFormat(), "PKCS#8");
    assertNotNull(pem.publicKey);
    assertEquals(pem.publicKey.getFormat(), "X.509");
  }

  @Test
  public void public_pkcs_1_nonMinimalModulus() throws Exception {
    // Use case: A PKCS#1 public key whose modulus carries a redundant leading zero byte decodes to the same key, as
    // it does in the JDK and OpenSSL.
    RSAPublicKey expected = (RSAPublicKey) PEM.decode(Paths.get("src/test/resources/rsa_public_key_2048.pem")).publicKey;
    byte[] modulus = expected.getModulus().toByteArray();
    byte[] paddedModulus = new byte[modulus.length + 1];
    System.arraycopy(modulus, 0, paddedModulus, 1, modulus.length);
    byte[] der = new DerOutputStream().writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
        .writeValue(new DerValue(Tag.Integer, paddedModulus))
        .writeValue(new DerValue(expected.getPublicExponent())))).toByteArray();

    RSAPublicKey actual = (RSAPublicKey) PEM.decode(pem("RSA PUBLIC KEY", der)).publicKey;
    assertEquals(actual.getModulus(), expected.getModulus());
    assertEquals(actual.getPublicExponent(), expected.getPublicExponent());
  }

  @Test
  public void public_rsa_pkcs_1() throws Exception {
    // Use case: A PKCS#1 RSA public key decodes to a public key in X.509 format, with no private key.
    String encodedPEM = read("rsa_public_key_2048.pem");
    assertTrue(encodedPEM.contains(PEM.PKCS_1_PUBLIC_KEY_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNull(pem.privateKey);
    assertNotNull(pem.publicKey);
    assertEquals(pem.publicKey.getFormat(), "X.509");
    assertEquals(pem.publicKey.getAlgorithm(), "RSA");
  }

  @Test(dataProvider = "x509PublicKeyFiles")
  public void public_x509(String file) throws Exception {
    // Use case: An X.509 public key PEM decodes to the public key, with no private key.
    String encodedPEM = read(file);
    assertTrue(encodedPEM.contains(PEM.X509_PUBLIC_KEY_PREFIX));

    PEM pem = PEM.decode(encodedPEM);
    assertNull(pem.privateKey);
    assertNotNull(pem.publicKey);
    assertEquals(pem.publicKey.getFormat(), "X.509");
  }

  @DataProvider(name = "sec1PrivateKeyFiles")
  public Object[][] sec1PrivateKeyFiles() {
    return new Object[][]{
        {"ec_private_prime256v1_p_256_openssl.pem"},
        {"ec_private_secp384r1_p_384_openssl.pem"},
        {"ec_private_secp521r1_p_512_openssl.pem"}
    };
  }

  @Test
  public void unrecognized_format_is_rejected() {
    // Use case: Text that carries none of the supported PEM markers is rejected, with the reason as the cause.
    PEMDecoderException e = expectThrows(PEMDecoderException.class, () -> PEM.decode("not a PEM"));
    assertEquals(e.getCause().getClass(), InvalidParameterException.class);
    assertEquals(e.getCause().getMessage(), "Unexpected PEM format");
  }

  @DataProvider(name = "x509PublicKeyFiles")
  public Object[][] x509PublicKeyFiles() {
    return new Object[][]{
        {"ec_public_key_p_256.pem"},
        {"ec_public_key_p_256_control.pem"},
        {"rsa_public_key_2048_x509.pem"},
        {"rsa_public_key_4096_x509.pem"},
        {"rsa_public_key_2048_x509_control.pem"},
        {"rsa_public_key_2048_RS256_control.pem"}
    };
  }

  private String pem(String type, byte[] der) {
    return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder().encodeToString(der) + "\n-----END " + type + "-----\n";
  }

  private byte[] withTrailingByte(String fileName) throws Exception {
    byte[] der = Base64.getMimeDecoder().decode(Files.readString(Paths.get("src/test/resources/" + fileName)).replaceAll("-----[A-Z0-9 ]+-----", ""));
    return Arrays.copyOf(der, der.length + 1);
  }
}
