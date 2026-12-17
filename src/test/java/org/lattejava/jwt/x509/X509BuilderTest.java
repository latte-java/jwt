/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.x509;

import java.io.*;
import java.math.*;
import java.security.*;
import java.security.KeyPair;
import java.security.cert.*;
import java.security.spec.*;
import java.time.*;
import java.time.temporal.*;
import java.util.function.*;

import org.lattejava.jwt.*;
import org.lattejava.jwt.internal.pem.*;
import org.lattejava.jwt.internal.pem.PEM;
import org.lattejava.jwt.internal.pem.PEMDecoder;
import org.lattejava.jwt.internal.pem.PEMEncoder;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link X509}, the sun.*-free X.509 self-signed certificate builder.
 *
 * @author Daniel DeGroff
 */
public class X509BuilderTest extends BaseJWTTest {

  public static KeyPair generateKeyPair(Algorithm algorithm) throws Exception {
    String name = algorithm.name();
    if (name.startsWith("RS")) {
      KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
      g.initialize(2048);
      return g.generateKeyPair();
    } else if (name.startsWith("PS")) {
      KeyPairGenerator g = KeyPairGenerator.getInstance("RSASSA-PSS");
      g.initialize(2048);
      return g.generateKeyPair();
    } else if (name.equals("ES256")) {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp256r1"));
      return g.generateKeyPair();
    } else if (name.equals("ES384")) {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp384r1"));
      return g.generateKeyPair();
    } else if (name.equals("ES512")) {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp521r1"));
      return g.generateKeyPair();
    } else if (name.equals("Ed25519")) {
      return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    } else if (name.equals("Ed448")) {
      return KeyPairGenerator.getInstance("Ed448").generateKeyPair();
    }
    throw new IllegalArgumentException("Unsupported algorithm [" + name + "]");
  }

  /** A builder with every required value set, self-signed with the given key pair. */
  private static X509.Builder complete(KeyPair kp, Algorithm algorithm) {
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    return X509.builder()
               .serialNumber(BigInteger.ONE)
               .issuer("CN=A")
               .subject("CN=B")
               .validity(now, now.plus(30, ChronoUnit.DAYS))
               .publicKey(kp.getPublic())
               .signingKey(kp.getPrivate())
               .signatureAlgorithm(algorithm);
  }

  @Test
  public void invalidValidity_rejected() throws Exception {
    // Use case: A validity period that ends before it starts is rejected when the certificate is built.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant t = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .serialNumber(BigInteger.ONE)
                         .issuer("CN=A")
                         .subject("CN=A")
                         .validity(t.plus(1, ChronoUnit.DAYS), t)
                         .publicKey(kp.getPublic())
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    IllegalStateException e = expectThrows(IllegalStateException.class, b::build);
    assertEquals(e.getMessage(), "Expected notBefore [2024-01-02T00:00:00Z] not after notAfter [2024-01-01T00:00:00Z]");
  }

  @Test(dataProvider = "malformedDistinguishedNames")
  public void malformedDistinguishedName_rejected(String dn, String message) throws Exception {
    // Use case: A distinguished name with a malformed segment or an unsupported attribute is rejected when the
    // certificate is built, with a message naming the offending part.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    X509.Builder b = complete(kp, Algorithm.ES256).subject(dn);
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, b::build);
    assertEquals(e.getMessage(), message);
  }

  /** A distinguished name that cannot be encoded and the message it is rejected with. */
  @DataProvider(name = "malformedDistinguishedNames")
  public Object[][] malformedDistinguishedNames() {
    return new Object[][]{
        {"no-equals-sign", "Malformed RDN segment [no-equals-sign]"},
        {"=value", "Malformed RDN segment [=value]"},
        {"CN=A,broken", "Malformed RDN segment [broken]"},
        {"UID=A", "Unsupported DN attribute [UID]"}
    };
  }

  @Test
  public void missingPublicKey_rejected() throws Exception {
    // Use case: A builder with no public key is rejected when the certificate is built.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .serialNumber(BigInteger.ONE)
                         .issuer("CN=A")
                         .subject("CN=B")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    IllegalStateException e = expectThrows(IllegalStateException.class, b::build);
    assertEquals(e.getMessage(), "X509.Builder requires [publicKey]");
  }

  @Test
  public void missingSerial_rejected() throws Exception {
    // Use case: A builder with no serial number is rejected when the certificate is built.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .issuer("CN=A")
                         .subject("CN=B")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .publicKey(kp.getPublic())
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    IllegalStateException e = expectThrows(IllegalStateException.class, b::build);
    assertEquals(e.getMessage(), "X509.Builder requires [serialNumber]");
  }

  @Test
  public void missingSubject_rejected() throws Exception {
    // Use case: A builder with no subject is rejected when the certificate is built.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .serialNumber(BigInteger.ONE)
                         .issuer("CN=A")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .publicKey(kp.getPublic())
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    IllegalStateException e = expectThrows(IllegalStateException.class, b::build);
    assertEquals(e.getMessage(), "X509.Builder requires [subject]");
  }

  @Test(dataProvider = "otherRequiredFields")
  public void missingRequiredField_rejected(String field, Consumer<X509.Builder> clear) throws Exception {
    // Use case: A builder missing any other required value is rejected when the certificate is built, with a message
    // naming the value.
    X509.Builder b = complete(generateKeyPair(Algorithm.ES256), Algorithm.ES256);
    clear.accept(b);
    IllegalStateException e = expectThrows(IllegalStateException.class, b::build);
    assertEquals(e.getMessage(), "X509.Builder requires [" + field + "]");
  }

  /** The name a missing value is reported under, and a change that removes the value from a complete builder. */
  @DataProvider(name = "otherRequiredFields")
  public Object[][] otherRequiredFields() {
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    Consumer<X509.Builder> issuer = b -> b.issuer(null);
    Consumer<X509.Builder> signingKey = b -> b.signingKey(null);
    Consumer<X509.Builder> notAfter = b -> b.validity(now, null);
    Consumer<X509.Builder> notBefore = b -> b.validity(null, now);
    return new Object[][]{
        {"issuer", issuer},
        {"signingKey", signingKey},
        {"validity", notAfter},
        {"validity", notBefore}
    };
  }

  @Test
  public void missingSignatureAlgorithm_rejected() throws Exception {
    // Use case: A builder with no signature algorithm is rejected when the certificate is built.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .serialNumber(BigInteger.ONE)
                         .issuer("CN=A")
                         .subject("CN=B")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .publicKey(kp.getPublic())
                         .signingKey(kp.getPrivate());
    IllegalStateException e = expectThrows(IllegalStateException.class, b::build);
    assertEquals(e.getMessage(), "X509.Builder requires [signatureAlgorithm]");
  }

  @Test
  public void pem_roundTrip() throws Exception {
    // Use case: A built certificate encoded to PEM and decoded again equals the original.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509Certificate cert = X509.builder()
                               .serialNumber(BigInteger.valueOf(99))
                               .issuer("CN=PEM Issuer")
                               .subject("CN=PEM Subject")
                               .validity(now, now.plus(30, ChronoUnit.DAYS))
                               .publicKey(kp.getPublic())
                               .signingKey(kp.getPrivate())
                               .signatureAlgorithm(Algorithm.ES256)
                               .build();
    String pem = new org.lattejava.jwt.internal.pem.PEMEncoder().encode(cert);

    assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----"));
    assertTrue(pem.endsWith("-----END CERTIFICATE-----"));

    PEM decoded = new org.lattejava.jwt.internal.pem.PEMDecoder().decode(pem);
    assertEquals(decoded.certificate, cert);
    assertEquals(((X509Certificate) decoded.certificate).getSerialNumber(), BigInteger.valueOf(99));
  }

  @Test(dataProvider = "signatureAlgorithms")
  public void roundTrip_perAlgorithm(Algorithm algorithm) throws Exception {
    // Use case: A certificate built with each supported signature algorithm parses back with every value it was given
    // and verifies against its own public key.
    KeyPair kp = generateKeyPair(algorithm);
    Instant notBefore = Instant.parse("2024-01-01T00:00:00Z");
    Instant notAfter = notBefore.plus(365, ChronoUnit.DAYS);
    BigInteger serial = new BigInteger("1234567890");

    X509Certificate cert = X509.builder()
                               .serialNumber(serial)
                               .issuer("CN=Latte Test CA")
                               .subject("CN=Latte Test Subject")
                               .validity(notBefore, notAfter)
                               .publicKey(kp.getPublic())
                               .signingKey(kp.getPrivate())
                               .signatureAlgorithm(algorithm)
                               .build();

    assertNotNull(cert);

    // Parse the encoded certificate back.
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    X509Certificate parsed = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(cert.getEncoded()));

    assertEquals(parsed.getSerialNumber(), serial);
    assertEquals(parsed.getSubjectX500Principal().getName(), "CN=Latte Test Subject");
    assertEquals(parsed.getIssuerX500Principal().getName(), "CN=Latte Test CA");
    assertEquals(parsed.getNotBefore().toInstant(), notBefore);
    assertEquals(parsed.getNotAfter().toInstant(), notAfter);
    assertEquals(parsed.getPublicKey(), kp.getPublic());

    // Verify the self-signed certificate against its own public key.
    parsed.verify(kp.getPublic());
  }

  @DataProvider(name = "signatureAlgorithms")
  public Object[][] signatureAlgorithms() {
    return new Object[][]{
        {Algorithm.RS256}, {Algorithm.RS384}, {Algorithm.RS512},
        {Algorithm.PS256}, {Algorithm.PS384}, {Algorithm.PS512},
        {Algorithm.ES256}, {Algorithm.ES384}, {Algorithm.ES512},
        {Algorithm.Ed25519}, {Algorithm.Ed448}
    };
  }

  @Test
  public void unsupportedSignatureAlgorithm_rejected() {
    // Use case: An algorithm that cannot sign a certificate is rejected when it is set, and a null one is rejected too.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> X509.builder().signatureAlgorithm(Algorithm.HS256));
    assertEquals(e.getMessage(), "Unsupported signature algorithm for X.509 [HS256]");

    NullPointerException npe = expectThrows(NullPointerException.class, () -> X509.builder().signatureAlgorithm(null));
    assertEquals(npe.getMessage(), "algorithm");
  }

  @Test
  public void validity_acrossBoundary() throws Exception {
    // Use case: A validity period that starts before and ends after the year where the time encoding changes keeps
    // both instants.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    Instant notBefore = Instant.parse("2049-12-31T00:00:00Z"); // UTCTime
    Instant notAfter = Instant.parse("2050-06-01T00:00:00Z"); // GeneralizedTime

    X509Certificate cert = X509.builder()
                               .serialNumber(BigInteger.ONE)
                               .issuer("CN=Boundary")
                               .subject("CN=Boundary")
                               .validity(notBefore, notAfter)
                               .publicKey(kp.getPublic())
                               .signingKey(kp.getPrivate())
                               .signatureAlgorithm(Algorithm.ES256)
                               .build();

    assertEquals(cert.getNotBefore().toInstant(), notBefore);
    assertEquals(cert.getNotAfter().toInstant(), notAfter);
  }

  @Test
  public void validity_before1950() throws Exception {
    // Use case: A validity date before 1950 is written in the four-digit-year encoding, so it reads back as the same
    // instant and not one a century later.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    Instant notBefore = Instant.parse("1949-06-01T00:00:00Z");
    Instant notAfter = Instant.parse("1950-01-01T00:00:00Z");

    X509Certificate cert = complete(kp, Algorithm.ES256).validity(notBefore, notAfter).build();

    // The JDK reads both dates back.
    assertEquals(cert.getNotBefore().toInstant(), notBefore);
    assertEquals(cert.getNotAfter().toInstant(), notAfter);

    // So does this library's own decoder.
    PEMDecoder.TBSFields tbs = new PEMDecoder().decodeTBSCertificateFields(cert.getEncoded());
    assertEquals(tbs.notBefore(), notBefore);
    assertEquals(tbs.notAfter(), notAfter);
  }

  @Test
  public void validity_ofASingleInstant_accepted() throws Exception {
    // Use case: A validity period that starts and ends at the same instant is accepted.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    Instant instant = Instant.parse("2024-01-01T00:00:00Z");

    X509Certificate cert = complete(kp, Algorithm.ES256).validity(instant, instant).build();

    assertEquals(cert.getNotBefore().toInstant(), instant);
    assertEquals(cert.getNotAfter().toInstant(), instant);
  }
}
