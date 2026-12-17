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
    // Use case: newASCIIString uses PrintableString tag (19 / 0x13) with US-ASCII body.
    DerValue v = DerValue.newASCIIString("Latte");
    assertEquals(v.tag.value, Tag.PrintableString);
    assertEquals(v.toByteArray(), "Latte".getBytes(StandardCharsets.US_ASCII));
  }

  @Test
  public void bitString_malformed_rejected() throws Exception {
    // Use case: a BIT STRING with no pad byte, more than 7 unused bits, or unused bits but no content is rejected with
    // the same checked exception as any other malformed DER
    assertThrows(DerDecodingException.class, () -> new DerValue(Tag.BitString, new byte[0]).getBitString());
    assertThrows(DerDecodingException.class, () -> new DerValue(Tag.BitString, new byte[0]).getBitStringBytes());
    assertThrows(DerDecodingException.class, () -> new DerValue(Tag.BitString, new byte[]{8, (byte) 0xFF}).getBitString());
    assertThrows(DerDecodingException.class, () -> new DerValue(Tag.BitString, new byte[]{3}).getBitString());
    assertEquals(new DerValue(Tag.BitString, new byte[]{0}).getBitString(), "");
  }

  @Test
  public void bitString_nonZeroPad_rejected() {
    // Use case: getBitStringBytes rejects non-zero pad byte.
    DerValue v = new DerValue(Tag.BitString, new byte[]{0x03, 0x06});
    assertThrows(DerDecodingException.class, v::getBitStringBytes);
  }

  @Test
  public void bitString_otherTagClass_notBitString() throws Exception {
    // Use case: a context-specific [3] or a constructed BIT STRING shares the tag number but is not a DER BIT STRING
    for (int tag : new int[]{0x83, 0x23}) {
      DerValue v = new DerValue(tag, new byte[]{0x00, (byte) 0xF0});
      assertNull(v.getBitString());
      assertThrows(IllegalStateException.class, v::getBitStringBytes);
    }
  }

  @Test
  public void bitString_round_trip() throws Exception {
    // Use case: newBitString prepends a zero pad byte and getBitStringBytes round-trips it back.
    byte[] payload = new byte[]{(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};
    DerValue v = DerValue.newBitString(payload);
    assertEquals(v.tag.value, Tag.BitString);
    // Internally the value bytes are pad + payload
    byte[] raw = v.toByteArray();
    assertEquals(raw.length, payload.length + 1);
    assertEquals(raw[0], (byte) 0x00);

    byte[] round = v.getBitStringBytes();
    assertEquals(round, payload);
  }

  @Test
  public void bitString_wrongTag_rejected() {
    // Use case: getBitStringBytes errors when called on a non-BitString value.
    DerValue v = new DerValue(Tag.OctetString, new byte[]{1, 2, 3});
    assertThrows(IllegalStateException.class, v::getBitStringBytes);
  }

  @Test(dataProvider = "timeBoundary")
  public void chooseTimeEncoding_boundary(Instant t, int expectedTag) {
    // Use case: UTCTime covers 1950 through 2049 and GeneralizedTime everything else (RFC 5280 §4.1.2.5).
    assertEquals(DerValue.newTime(t).tag.value, expectedTag);
  }

  @Test
  public void constructorFromStream_wrapsBytes() throws Exception {
    // Use case: DerValue(Tag, DerOutputStream) wraps the inner stream's bytes as the value.
    DerOutputStream inner = new DerOutputStream();
    inner.writeValue(new DerValue(Tag.Integer, new byte[]{0x01}));
    DerValue v = new DerValue(new Tag(Tag.Sequence), inner);
    assertEquals(v.tag.value, Tag.Sequence & 0x1F);
    assertTrue(v.tag.isConstructed());
    // Should contain the encoded inner integer: [02 01 01]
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
    // Use case: newGeneralizedTime formats as yyyyMMddHHmmssZ and emits tag 24.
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

  @Test
  public void nullValue_zeroLengthBody() {
    // Use case: newNull produces a NULL tag with zero-length body.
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
    // Use case: newUTCTime formats as yyMMddHHmmssZ and emits tag 23.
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
    // Use case: newUTF8String uses tag 12 (0x0C) with UTF-8 bytes.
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
