/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.math.*;
import java.security.*;
import java.util.*;

import org.lattejava.jwt.*;
import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link JOSEConverter} covering DER↔JOSE round-trip over every curve length, the high-bit-set DER
 * padding edge case, leading-zero JOSE values, and rejection of malformed DER / wrong-length JOSE input.
 *
 * @author Daniel DeGroff
 */
public class JOSEConverterTest {
  private static final SecureRandom RNG = new SecureRandom();

  private static byte[] concat(byte[] a, byte[] b) {
    byte[] out = new byte[a.length + b.length];
    System.arraycopy(a, 0, out, 0, a.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }

  private static byte[] randomBytes(int len) {
    byte[] out = new byte[len];
    RNG.nextBytes(out);
    // Ensure the value is non-zero so DER stripping never returns 0-length.
    if (out[len - 1] == 0) {
      out[len - 1] = 1;
    }
    return out;
  }

  @DataProvider(name = "curveIntLengths")
  public Object[][] curveIntLengths() {
    return new Object[][]{
        {32},   // ES256, ES256K
        {48},   // ES384
        {66},   // ES512 (P-521)
    };
  }

  @Test
  public void derToJose_integerExceedsCurveLength_throws() {
    // Use case: A well-formed DER signature whose integer is longer than the curve allows is rejected.
    // Encode r as an INTEGER one byte longer than the curve, and s as a small INTEGER.
    byte[] rContent = BigInteger.ONE.shiftLeft(33 * 8).subtract(BigInteger.ONE).toByteArray();
    byte[] rTlv = concat(new byte[]{0x02, (byte) rContent.length}, rContent);
    byte[] sTlv = new byte[]{0x02, 0x01, 0x01};
    byte[] der = concat(new byte[]{0x30, (byte) (rTlv.length + sTlv.length)}, concat(rTlv, sTlv));

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "ECDSA integer exceeds curve length [32]");
  }

  @Test(dataProvider = "invalidCurveIntLengths")
  public void derToJose_invalidCurveLength_throws(int curveIntLength, String message) {
    // Use case: A curve integer length that is not positive is rejected before the signature is read.
    byte[] der = new byte[]{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, curveIntLength));
    assertEquals(e.getMessage(), message);
  }

  @Test(dataProvider = "invalidLengths")
  public void derToJose_invalidLengthEncoding_throws(byte[] der, String message) {
    // Use case: A SEQUENCE or INTEGER length this parser does not accept, and bytes left over after the second
    // integer, are each rejected with an error naming the fault.
    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void derToJose_missingIntegerTag_throws() {
    // Use case: A SEQUENCE whose first element is not an INTEGER is rejected.
    byte[] der = new byte[]{0x30, 0x06, 0x05, 0x01, 0x01, 0x02, 0x01, 0x02};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: missing INTEGER tag");
  }

  @Test
  public void derToJose_missingSequenceTag_throws() {
    // Use case: A signature that does not open with a SEQUENCE is rejected.
    byte[] der = new byte[]{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: missing SEQUENCE tag");
  }

  @Test
  public void derToJose_negativeInteger_throws() {
    // Use case: An INTEGER whose high bit is set with no padding byte is negative, which an ECDSA signature value
    // never is, so the malleable encoding is rejected.
    byte[] der = new byte[]{0x30, 0x06, 0x02, 0x01, (byte) 0x80, 0x02, 0x01, 0x01};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: negative INTEGER");
  }

  @Test
  public void derToJose_nonCanonicalLongFormSequenceLength_throws() {
    // Use case: A SEQUENCE length written in the long form when the short form would hold it is a malleable encoding
    // and is rejected.
    byte[] der = new byte[]{0x30, (byte) 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: non-canonical long-form SEQUENCE length");
  }

  @Test
  public void derToJose_null_throws() {
    // Use case: A null DER signature is rejected.
    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(null, 32));
    assertEquals(e.getMessage(), "DER signature is null");
  }

  @Test
  public void derToJose_redundantLeadingZero_throws() {
    // Use case: An INTEGER padded with a zero byte it does not need is a non-minimal, malleable encoding and is
    // rejected.
    byte[] der = new byte[]{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: non-minimal INTEGER encoding");
  }

  @Test
  public void derToJose_sequenceLengthMismatch_throws() {
    // Use case: A SEQUENCE that declares more content than the signature holds is rejected.
    byte[] der = new byte[]{0x30, 0x10, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: SEQUENCE length mismatch");
  }

  @Test
  public void derToJose_trailingBytesAfterSignature_throws() {
    // Use case: Bytes appended after the declared end of the SEQUENCE are a malleable encoding and are rejected.
    byte[] der = new byte[]{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: SEQUENCE length mismatch");
  }

  @Test
  public void derToJose_truncated_throws() {
    // Use case: A signature too short to hold a SEQUENCE of two integers is rejected.
    byte[] der = new byte[]{0x30, 0x06, 0x02, 0x02, 0x01, 0x02};

    IllegalStateException e = expectThrows(IllegalStateException.class, () -> JOSEConverter.derToJose(der, 32));
    assertEquals(e.getMessage(), "Malformed ECDSA DER signature: missing SEQUENCE tag");
  }

  @DataProvider(name = "invalidCurveIntLengths")
  public Object[][] invalidCurveIntLengths() {
    return new Object[][]{
        {0, "Invalid curve integer length [0]"},
        {-1, "Invalid curve integer length [-1]"}
    };
  }

  @DataProvider(name = "invalidLengths")
  public Object[][] invalidLengths() {
    return new Object[][]{
        // SEQUENCE length spread over two length bytes.
        {new byte[]{0x30, (byte) 0x82, 0x00, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, "Malformed ECDSA DER signature: invalid SEQUENCE length"},
        // INTEGER with no content.
        {new byte[]{0x30, 0x06, 0x02, 0x00, 0x02, 0x01, 0x01, 0x05}, "Malformed ECDSA DER signature: invalid INTEGER length"},
        // INTEGER with a long-form length.
        {new byte[]{0x30, 0x07, 0x02, (byte) 0x81, 0x01, 0x01, 0x02, 0x01, 0x02}, "Malformed ECDSA DER signature: invalid INTEGER length"},
        // INTEGER that runs past the end of the signature.
        {new byte[]{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x05, 0x02}, "Malformed ECDSA DER signature: invalid INTEGER length"},
        // A third element inside the SEQUENCE.
        {new byte[]{0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}, "Malformed ECDSA DER signature: trailing bytes after S"}
    };
  }

  @Test
  public void joseToDer_null_throws() {
    // Use case: A null JOSE signature is rejected as an invalid signature.
    expectThrows(InvalidJWTSignatureException.class, () -> JOSEConverter.joseToDer(null, 32));
  }

  @Test(dataProvider = "wrongJoseLengths")
  public void joseToDer_wrongLength_throws(int len, int joseLength) {
    // Use case: A JOSE signature one byte shorter or longer than twice the curve length is rejected as an invalid
    // signature.
    expectThrows(InvalidJWTSignatureException.class, () -> JOSEConverter.joseToDer(new byte[joseLength], len));
  }

  @Test(dataProvider = "curveIntLengths")
  public void roundTrip_highBitSet(int len) {
    // Use case: Signature values with their high bit set gain a DER padding byte on the way out and lose it on the
    // way back, returning the original JOSE bytes.
    byte[] r = randomBytes(len);
    r[0] = (byte) 0xFF;
    byte[] s = randomBytes(len);
    s[0] = (byte) 0x80;
    byte[] jose = concat(r, s);
    byte[] der = JOSEConverter.joseToDer(jose, len);
    byte[] roundTrip = JOSEConverter.derToJose(der, len);
    assertEquals(roundTrip, jose);
  }

  @Test(dataProvider = "curveIntLengths")
  public void roundTrip_leadingZeroInJose(int len) {
    // Use case: Signature values with leading zero bytes, which DER strips, come back padded to the curve length.
    byte[] jose = new byte[2 * len];
    jose[len - 1] = 0x01;
    jose[2 * len - 1] = 0x7F;
    byte[] der = JOSEConverter.joseToDer(jose, len);
    byte[] roundTrip = JOSEConverter.derToJose(der, len);
    assertEquals(roundTrip, jose);
  }

  @Test(dataProvider = "curveIntLengths")
  public void roundTrip_random(int len) {
    // Use case: Random signature values survive a conversion to DER and back unchanged.
    for (int i = 0; i < 256; i++) {
      byte[] r = randomBytes(len);
      byte[] s = randomBytes(len);
      byte[] jose = concat(r, s);
      byte[] der = JOSEConverter.joseToDer(jose, len);
      byte[] roundTrip = JOSEConverter.derToJose(der, len);
      assertEquals(roundTrip, jose, "JOSE round-trip mismatch (len=" + len + ")");
    }
  }

  @DataProvider(name = "wrongJoseLengths")
  public Object[][] wrongJoseLengths() {
    return new Object[][]{
        {32, 63}, {32, 65},
        {48, 95}, {48, 97},
        {66, 131}, {66, 133}
    };
  }

  @Test(dataProvider = "curveIntLengths")
  public void roundTrip_smallValues(int len) {
    // Use case: Small signature values that fit in a single DER byte come back left-padded to the curve length.
    byte[] jose = new byte[2 * len];
    jose[len - 1] = 0x01;
    jose[2 * len - 1] = 0x02;
    byte[] der = JOSEConverter.joseToDer(jose, len);
    byte[] roundTrip = JOSEConverter.derToJose(der, len);
    assertEquals(roundTrip, jose);
  }
}
