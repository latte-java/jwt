/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal.der;

import java.math.*;
import java.nio.charset.*;
import java.time.*;
import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for the new {@link DerValue} factory methods introduced in Checkpoint 9.
 *
 * @author Daniel DeGroff
 */
public class DerValueTest {
  @Test
  public void asciiString_round_trip() {
    // Use case: An ASCII string is carried as a printable string holding its ASCII bytes.
    DerValue v = DerValue.newASCIIString("Latte");
    assertEquals(v.tag.value, Tag.PrintableString);
    assertEquals(v.toByteArray(), "Latte".getBytes(StandardCharsets.US_ASCII));
  }

  @Test
  public void bitString_empty_rejected() {
    // Use case: A bit string with no content, and so no pad byte, is rejected as malformed DER whether it is read as
    // bits or as bytes.
    DerValue v = new DerValue(Tag.BitString, new byte[0]);
    DerDecodingException e = expectThrows(DerDecodingException.class, v::getBitString);
    assertEquals(e.getMessage(), "Empty BIT STRING value, missing pad byte");
    e = expectThrows(DerDecodingException.class, v::getBitStringBytes);
    assertEquals(e.getMessage(), "Empty BIT STRING value, missing pad byte");
  }

  @Test(dataProvider = "invalidUnusedBitCounts")
  public void bitString_invalidUnusedBits_rejected(byte[] content, String message) {
    // Use case: A bit string that declares more unused bits than a byte holds, or unused bits with no content to
    // hold them, is rejected as malformed DER.
    DerValue v = new DerValue(Tag.BitString, content);
    DerDecodingException e = expectThrows(DerDecodingException.class, v::getBitString);
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void bitString_noContent_isEmpty() throws Exception {
    // Use case: A bit string holding only a zero pad byte reads as no bits.
    assertEquals(new DerValue(Tag.BitString, new byte[]{0}).getBitString(), "");
  }

  @Test
  public void bitString_nonZeroPad_rejected() {
    // Use case: Reading the bytes of a bit string that declares unused bits is rejected, since only whole-byte
    // content is supported.
    DerValue v = new DerValue(Tag.BitString, new byte[]{0x03, 0x06});
    DerDecodingException e = expectThrows(DerDecodingException.class, v::getBitStringBytes);
    assertEquals(e.getMessage(), "Expected BIT STRING with whole-byte content but found [3] unused bits");
  }

  @Test(dataProvider = "nonBitStringTags")
  public void bitString_otherTagClass_notBitString(int tag) throws Exception {
    // Use case: A value that shares the bit string tag number but is context specific or constructed is not a bit
    // string, so it reads as no bits and its bytes are refused.
    DerValue v = new DerValue(tag, new byte[]{0x00, (byte) 0xF0});
    assertNull(v.getBitString());
    IllegalStateException e = expectThrows(IllegalStateException.class, v::getBitStringBytes);
    assertEquals(e.getMessage(), "Expected BIT STRING but found tag [" + v.tag + "]");
  }

  @Test
  public void bitString_round_trip() throws Exception {
    // Use case: A bit string built from whole bytes stores a zero pad byte ahead of them and returns the original
    // bytes when read back.
    byte[] payload = new byte[]{(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};
    DerValue v = DerValue.newBitString(payload);
    assertEquals(v.tag.value, Tag.BitString);

    // The stored value is the pad byte followed by the payload.
    byte[] raw = v.toByteArray();
    assertEquals(raw.length, payload.length + 1);
    assertEquals(raw[0], (byte) 0x00);

    // Reading the bytes back drops the pad byte.
    byte[] round = v.getBitStringBytes();
    assertEquals(round, payload);
  }

  @Test
  public void bitString_wrongTag_rejected() {
    // Use case: Reading bit string bytes from a value of another type is rejected with an error naming its tag.
    DerValue v = new DerValue(Tag.OctetString, new byte[]{1, 2, 3});
    IllegalStateException e = expectThrows(IllegalStateException.class, v::getBitStringBytes);
    assertEquals(e.getMessage(), "Expected BIT STRING but found tag [4 [Octet String, 0x04]]");
  }

  @Test(dataProvider = "timeBoundary")
  public void chooseTimeEncoding_boundary(Instant t, int expectedTag) {
    // Use case: An instant from 1950 through 2049 takes the two-digit-year encoding, and any other instant takes the
    // four-digit-year encoding.
    assertEquals(DerValue.newTime(t).tag.value, expectedTag);
  }

  @Test
  public void constructorFromStream_wrapsBytes() throws Exception {
    // Use case: A value built from an output stream is constructed and holds the stream's encoded bytes as its
    // content.
    DerOutputStream inner = new DerOutputStream();
    inner.writeValue(new DerValue(Tag.Integer, new byte[]{0x01}));
    DerValue v = new DerValue(new Tag(Tag.Sequence), inner);
    assertEquals(v.tag.value, Tag.Sequence & 0x1F);
    assertTrue(v.tag.isConstructed());
    assertEquals(v.toByteArray(), new byte[]{0x02, 0x01, 0x01});
  }

  @Test
  public void equals_comparesTagValue() {
    // Use case: two values built separately with the same tag and content are equal and hash alike
    assertEquals(new DerValue(Tag.Integer, new byte[]{5}), new DerValue(Tag.Integer, new byte[]{5}));
    assertEquals(new DerValue(Tag.Integer, new byte[]{5}).hashCode(), new DerValue(Tag.Integer, new byte[]{5}).hashCode());
    assertNotEquals(new DerValue(Tag.Integer, new byte[]{5}), new DerValue(Tag.OctetString, new byte[]{5}));
  }

  @Test
  public void generalizedTime_format() {
    // Use case: A generalized time is written with a four-digit year, in UTC, to the second.
    Instant t = Instant.parse("2050-04-22T10:30:45Z");
    DerValue v = DerValue.newGeneralizedTime(t);
    assertEquals(v.tag.value, Tag.GeneralizedTime);
    assertEquals(new String(v.toByteArray(), StandardCharsets.US_ASCII), "20500422103045Z");
  }

  @Test
  public void integer_empty_rejected() {
    // Use case: an INTEGER with no content bytes has no value (X.690 §8.3.1)
    assertThrows(DerDecodingException.class, () -> new DerValue(Tag.Integer, new byte[0]).getBigInteger());
  }

  @Test(dataProvider = "integers")
  public void integer_minimal_accepted(String hex, int expected) throws Exception {
    // Use case: minimally encoded INTEGERs decode, including the ones that need a leading 0x00 or 0xFF for their sign
    assertEquals(new DerValue(Tag.Integer, HexFormat.of().parseHex(hex)).getBigInteger().intValue(), expected);
    assertEquals(new DerValue(BigInteger.valueOf(expected)).toByteArray(), HexFormat.of().parseHex(hex));
  }

  @Test
  public void integer_nonMinimal_accepted() throws Exception {
    // Use case: a redundant leading 0x00 or 0xFF is not minimal DER, but it decodes to the same value and is accepted, as
    // the JDK and OpenSSL accept it when they load a key
    assertEquals(new DerValue(Tag.Integer, new byte[]{0x00, 0x05}).getBigInteger().intValue(), 5);
    assertEquals(new DerValue(Tag.Integer, new byte[]{0x00, 0x00, 0x05}).getBigInteger().intValue(), 5);
    assertEquals(new DerValue(Tag.Integer, new byte[]{(byte) 0xFF, (byte) 0x80}).getBigInteger().intValue(), -128);
  }

  @DataProvider(name = "integers")
  public Object[][] integers() {
    return new Object[][]{
        {"00", 0}, {"7F", 127}, {"0080", 128}, {"00FF", 255}, {"0100", 256}, {"FF", -1}, {"80", -128}, {"FF7F", -129}
    };
  }

  @DataProvider(name = "invalidUnusedBitCounts")
  public Object[][] invalidUnusedBitCounts() {
    return new Object[][]{
        // More unused bits than a byte holds
        {new byte[]{8, (byte) 0xFF}, "Invalid BIT STRING unused bit count [8]"},
        // Unused bits with no content
        {new byte[]{3}, "Invalid BIT STRING unused bit count [3]"}
    };
  }

  @DataProvider(name = "nonBitStringTags")
  public Object[][] nonBitStringTags() {
    return new Object[][]{
        // Context specific [3]
        {0x83},
        // Constructed bit string
        {0x23}
    };
  }

  @Test
  public void nullValue_zeroLengthBody() {
    // Use case: A null value carries the null tag and no content.
    DerValue v = DerValue.newNull();
    assertEquals(v.tag.value, Tag.Null);
    assertEquals(v.getLength(), 0);
    assertEquals(v.toByteArray().length, 0);
  }

  @DataProvider(name = "timeBoundary")
  public Object[][] timeBoundary() {
    return new Object[][]{
        // Strictly before 2050-01-01: UTCTime
        {Instant.parse("2049-12-31T23:59:59Z"), Tag.UTCTime},
        // Exactly the boundary: GeneralizedTime
        {Instant.parse("2050-01-01T00:00:00Z"), Tag.GeneralizedTime},
        // After: GeneralizedTime
        {Instant.parse("2050-01-01T00:00:01Z"), Tag.GeneralizedTime},
        // Far past (still UTC range): UTCTime
        {Instant.parse("1970-01-01T00:00:00Z"), Tag.UTCTime},
        // The first UTCTime instant
        {Instant.parse("1950-01-01T00:00:00Z"), Tag.UTCTime},
        // Before 1950 a two-digit year would read as 20xx: GeneralizedTime
        {Instant.parse("1949-12-31T23:59:59Z"), Tag.GeneralizedTime}
    };
  }

  @Test
  public void utcTime_format() {
    // Use case: A UTC time is written with a two-digit year, in UTC, to the second.
    Instant t = Instant.parse("2024-04-22T10:30:45Z");
    DerValue v = DerValue.newUTCTime(t);
    assertEquals(v.tag.value, Tag.UTCTime);
    assertEquals(new String(v.toByteArray(), StandardCharsets.US_ASCII), "240422103045Z");
  }

  @Test
  public void utcTime_outOfRange_rejected() {
    // Use case: UTCTime refuses a date its two-digit year cannot represent instead of encoding 1949 as 2049
    assertThrows(IllegalArgumentException.class, () -> DerValue.newUTCTime(Instant.parse("1949-06-01T00:00:00Z")));
    assertThrows(IllegalArgumentException.class, () -> DerValue.newUTCTime(Instant.parse("2050-01-01T00:00:00Z")));
  }

  @Test
  public void utf8String_round_trip() {
    // Use case: A UTF-8 string keeps non-ASCII characters as their UTF-8 bytes.
    DerValue v = DerValue.newUTF8String("naïve\u4e2d");
    assertEquals(v.tag.value, Tag.UTFString);
    assertEquals(v.toByteArray(), "naïve\u4e2d".getBytes(StandardCharsets.UTF_8));
  }

  @Test
  public void value_hasNoCursor() throws Exception {
    // Use case: a value has no read position, so each stream opened on it starts at its first byte, whatever was read
    // from it before
    DerValue value = new DerValue(0xA0, new byte[]{0x06, 0x03, 0x2B, 0x65, 0x70});
    assertEquals(new DerInputStream(value).getOID().decode(), ObjectIdentifier.EdDSA_25519);
    value.toByteArray();
    value.hashCode();
    assertEquals(value, new DerValue(0xA0, new byte[]{0x06, 0x03, 0x2B, 0x65, 0x70}));
    assertEquals(new DerInputStream(value).getOID().decode(), ObjectIdentifier.EdDSA_25519);
  }
}
