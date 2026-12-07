/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal.der;

import java.nio.charset.*;
import java.time.*;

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
  public void bitString_nonZeroPad_rejected() {
    // Use case: Reading the bytes of a bit string that declares unused bits is rejected, since only whole-byte
    // content is supported.
    DerValue v = new DerValue(Tag.BitString, new byte[]{0x03, 0x06});
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, v::getBitStringBytes);
    assertEquals(e.getMessage(), "Expected BIT STRING with whole-byte content but found [3] unused bits");
  }

  @Test
  public void bitString_empty_rejected() {
    // Use case: Reading the bytes of a bit string with no content, and so no pad byte, is rejected.
    DerValue v = new DerValue(Tag.BitString, new byte[0]);
    IllegalStateException e = expectThrows(IllegalStateException.class, v::getBitStringBytes);
    assertEquals(e.getMessage(), "Empty BIT STRING value, missing pad byte");
  }

  @Test
  public void bitString_round_trip() {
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
    // Use case: The time encoding boundary sorts an instant before it into the two-digit-year encoding and an
    // instant on or after it into the four-digit-year encoding.
    DerValue v = t.isBefore(DerValue.TIME_ENCODING_BOUNDARY)
        ? DerValue.newUTCTime(t)
        : DerValue.newGeneralizedTime(t);
    assertEquals(v.tag.value, expectedTag);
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
  public void generalizedTime_format() {
    // Use case: A generalized time is written with a four-digit year, in UTC, to the second.
    Instant t = Instant.parse("2050-04-22T10:30:45Z");
    DerValue v = DerValue.newGeneralizedTime(t);
    assertEquals(v.tag.value, Tag.GeneralizedTime);
    assertEquals(new String(v.toByteArray(), StandardCharsets.US_ASCII), "20500422103045Z");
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
        {Instant.parse("1970-01-01T00:00:00Z"), Tag.UTCTime}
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
  public void utf8String_round_trip() {
    // Use case: A UTF-8 string keeps non-ASCII characters as their UTF-8 bytes.
    DerValue v = DerValue.newUTF8String("naïve\u4e2d");
    assertEquals(v.tag.value, Tag.UTFString);
    assertEquals(v.toByteArray(), "naïve\u4e2d".getBytes(StandardCharsets.UTF_8));
  }
}
