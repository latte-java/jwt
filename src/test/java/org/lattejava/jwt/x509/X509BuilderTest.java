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
    throw new IllegalArgumentException("Unsupported algorithm: " + name);
  }

  @Test
  public void invalidValidity_rejected() throws Exception {
    // Use case: validity with notBefore > notAfter is rejected at build time.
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
    assertThrows(IllegalStateException.class, b::build);
  }

  @Test
  public void missingPublicKey_rejected() throws Exception {
    // Use case: missing public key is rejected.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .serialNumber(BigInteger.ONE)
                         .issuer("CN=A")
                         .subject("CN=B")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    assertThrows(IllegalStateException.class, b::build);
  }

  @Test
  public void missingSerial_rejected() throws Exception {
    // Use case: missing serial number is rejected.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .issuer("CN=A")
                         .subject("CN=B")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .publicKey(kp.getPublic())
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    assertThrows(IllegalStateException.class, b::build);
  }

  @Test
  public void missingSubject_rejected() throws Exception {
    // Use case: missing subject is rejected.
    KeyPair kp = generateKeyPair(Algorithm.RS256);
    Instant now = Instant.parse("2024-01-01T00:00:00Z");
    X509.Builder b = X509.builder()
                         .serialNumber(BigInteger.ONE)
                         .issuer("CN=A")
                         .validity(now, now.plus(30, ChronoUnit.DAYS))
                         .publicKey(kp.getPublic())
                         .signingKey(kp.getPrivate())
                         .signatureAlgorithm(Algorithm.RS256);
    assertThrows(IllegalStateException.class, b::build);
  }

  @Test
  public void pem_roundTrip() throws Exception {
    // Use case: a built certificate round-trips through PEM encoding and decoding.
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
    String pem = new PEMEncoder().encode(cert);

    assertTrue(pem.contains("-----BEGIN CERTIFICATE-----"));
    assertTrue(pem.contains("-----END CERTIFICATE-----"));

    PEM decoded = new PEMDecoder().decode(pem);
    assertNotNull(decoded.certificate);
    assertEquals(((X509Certificate) decoded.certificate).getSerialNumber(), BigInteger.valueOf(99));
  }

  @Test(dataProvider = "signatureAlgorithms")
  public void roundTrip_perAlgorithm(Algorithm algorithm) throws Exception {
    // Use case: For each supported signature algorithm, X509.builder() produces a
    // certificate that round-trips through CertificateFactory and preserves subject,
    // issuer, validity, serial, and public key.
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

    // Round-trip via CertificateFactory using the encoded form.
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    X509Certificate parsed = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(cert.getEncoded()));

    assertEquals(parsed.getSerialNumber(), serial);
    assertEquals(parsed.getSubjectX500Principal().getName(), "CN=Latte Test Subject");
    assertEquals(parsed.getIssuerX500Principal().getName(), "CN=Latte Test CA");
    assertEquals(parsed.getNotBefore().toInstant(), notBefore);
    assertEquals(parsed.getNotAfter().toInstant(), notAfter);
    assertEquals(parsed.getPublicKey(), kp.getPublic());

    // Self-signed: verify the cert against its own public key.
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

  // ---- Helpers ----

  @Test
  public void validity_acrossBoundary() throws Exception {
    // Use case: validity beyond the 2050 boundary uses GeneralizedTime for notAfter (RFC 5280 §4.1.2.5).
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
    // Use case: a date before 1950 is outside what UTCTime can represent, so it is written as GeneralizedTime and reads
    // back as the same instant instead of one a century later.
    KeyPair kp = generateKeyPair(Algorithm.ES256);
    Instant notBefore = Instant.parse("1949-06-01T00:00:00Z"); // GeneralizedTime
    Instant notAfter = Instant.parse("1950-01-01T00:00:00Z"); // UTCTime

    X509Certificate cert = X509.builder()
                               .serialNumber(BigInteger.ONE)
                               .issuer("CN=Boundary")
                               .subject("CN=Boundary")
                               .validity(notBefore, notAfter)
                               .publicKey(kp.getPublic())
                               .signingKey(kp.getPrivate())
                               .signatureAlgorithm(Algorithm.ES256)
                               .build();

    // The JDK parser
    assertEquals(cert.getNotBefore().toInstant(), notBefore);
    assertEquals(cert.getNotAfter().toInstant(), notAfter);

    // Our own parser
    PEMDecoder.TBSFields tbs = new PEMDecoder().decodeTBSCertificateFields(cert.getEncoded());
    assertEquals(tbs.notBefore(), notBefore);
    assertEquals(tbs.notAfter(), notAfter);
  }
}
