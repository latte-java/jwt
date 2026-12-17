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

package org.lattejava.jwt.internal.der;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class ObjectIdentifierTest {
  @Test(dataProvider = "decodeOIDs")
  public void decode(String expected, int[] encoded) throws Exception {
    // Use case: Encoded object identifier bytes decode to their dotted form, for arcs of every supported width.
    assertEquals(new ObjectIdentifier(bytes(encoded)).decode(), expected);
  }

  @DataProvider(name = "decodeOIDs")
  public Object[][] decodeOIDs() {
    return new Object[][]{
        // EC
        {"1.2.840.10045.2.1", new int[]{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}},
        // EC curves
        {"1.2.840.10045.3.1.7", new int[]{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}},
        {"1.3.132.0.34", new int[]{0x2B, 0x81, 0x04, 0x00, 0x22}},
        {"1.3.132.0.35", new int[]{0x2B, 0x81, 0x04, 0x00, 0x23}},
        // EdDSA Ed25519 and Ed448
        {"1.3.101.112", new int[]{0x2B, 0x65, 0x70}},
        {"1.3.101.113", new int[]{0x2B, 0x65, 0x71}},
        // RSA
        {"1.2.840.113549.1.1.1", new int[]{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01}},
        // RSA with SHA-256, SHA-384 and SHA-512
        {"1.2.840.113549.1.1.11", new int[]{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B}},
        {"1.2.840.113549.1.1.12", new int[]{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C}},
        {"1.2.840.113549.1.1.13", new int[]{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D}},
        // Other identifiers
        {"2.1.1", new int[]{0x51, 0x01}},
        {"2.1.3.0.1", new int[]{0x51, 0x03, 0x00, 0x01}},
        {"1.3.6.1.4.1.5923.1.3.1", new int[]{0x2B, 0x06, 0x01, 0x04, 0x01, 0xAE, 0x23, 0x01, 0x03, 0x01}},
        {"1.3.6.1.4.1.3375.2.1.2.4.1.2.1.17", new int[]{0x2B, 0x06, 0x01, 0x04, 0x01, 0x9A, 0x2F, 0x02, 0x01, 0x02, 0x04, 0x01, 0x02, 0x01, 0x11}},
        // Made up identifiers
        {"2.3.6.1.4.1.5923.1.3.1", new int[]{0x53, 0x06, 0x01, 0x04, 0x01, 0xAE, 0x23, 0x01, 0x03, 0x01}},
        {"2.3.6.113249.111549.1.119549.1.3.1", new int[]{0x53, 0x06, 0x86, 0xF4, 0x61, 0x86, 0xE7, 0x3D, 0x01, 0x87, 0xA5, 0x7D, 0x01, 0x03, 0x01}}
    };
  }

  @Test
  public void decode_rejects_an_arc_wider_than_supported() {
    // Use case: An arc encoded in more bytes than this decoder supports is rejected.
    ObjectIdentifier oid = new ObjectIdentifier(bytes(0x51, 0x87, 0xFF, 0xFF, 0xFF, 0x7F, 0x01));

    DerDecodingException e = expectThrows(DerDecodingException.class, oid::decode);
    assertEquals(e.getMessage(), "Object identifier node larger than [4] bytes is not supported");
  }

  @Test(dataProvider = "malformedEncodings")
  public void decode_rejects_malformed(int[] encoded, String message) {
    // Use case: Identifier content that is empty, pads an arc with a leading zero, or ends partway through an arc
    // is rejected as malformed DER.
    ObjectIdentifier oid = new ObjectIdentifier(bytes(encoded));

    DerDecodingException e = expectThrows(DerDecodingException.class, oid::decode);
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void dn_attribute_constants() {
    // Use case: The distinguished name attribute constants carry their X.520 object identifiers.
    assertEquals(ObjectIdentifier.X_520_DN_COMMON_NAME, "2.5.4.3");
    assertEquals(ObjectIdentifier.X_520_DN_COUNTRY, "2.5.4.6");
    assertEquals(ObjectIdentifier.X_520_DN_LOCALITY, "2.5.4.7");
    assertEquals(ObjectIdentifier.X_520_DN_STATE, "2.5.4.8");
    assertEquals(ObjectIdentifier.X_520_DN_ORGANIZATION, "2.5.4.10");
    assertEquals(ObjectIdentifier.X_520_DN_ORGANIZATIONAL_UNIT, "2.5.4.11");
  }

  @DataProvider(name = "encodeOIDs")
  public Object[][] encodeOIDs() {
    return new Object[][]{
        // Single-byte arc
        {"1.2.3", new int[]{0x2A, 0x03}},
        // Two-byte arc (113549 requires 3 bytes; 840 is 2 bytes)
        {"1.2.840", new int[]{0x2A, 0x86, 0x48}},
        // RSA PKCS#1 (mix of 1, 2, 3-byte arcs)
        {"1.2.840.113549.1.1.11", new int[]{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B}},
        // Three-byte arc: 16384 -> 0x81 0x80 0x00
        {"1.2.16384", new int[]{0x2A, 0x81, 0x80, 0x00}},
        // EC P-256
        {"1.2.840.10045.3.1.7", new int[]{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}},
        // EdDSA Ed25519
        {"1.3.101.112", new int[]{0x2B, 0x65, 0x70}},
        // X.520 commonName
        {"2.5.4.3", new int[]{0x55, 0x04, 0x03}},
        // X.520 country
        {"2.5.4.6", new int[]{0x55, 0x04, 0x06}},
        // First arc 2 with arc2 > 39 (legal): 2.100 -> 40*2 + 100 = 180 -> 0x81 0x34
        {"2.100", new int[]{0x81, 0x34}}
    };
  }

  @Test(dataProvider = "encodeOIDs")
  public void encode_decode_roundtrip(String oid, int[] expected) throws DerDecodingException {
    // Use case: An object identifier encoded and then decoded returns the original dotted form.
    byte[] encoded = ObjectIdentifier.encode(oid);
    String decoded = new ObjectIdentifier(encoded).decode();
    assertEquals(decoded, oid);
  }

  @Test(dataProvider = "encodeOIDs")
  public void encode_matches_expected(String oid, int[] expected) {
    // Use case: A dotted object identifier encodes to its DER content bytes, for arcs of every encoded width.
    assertEquals(ObjectIdentifier.encode(oid), bytes(expected), "encoding mismatch for " + oid);
  }

  @Test(dataProvider = "malformedOIDs")
  public void encode_rejects_malformed(String oid, String message) {
    // Use case: A dotted identifier with too few arcs, an arc that is not a number, or an arc outside its allowed
    // range is rejected with an error naming the fault.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> ObjectIdentifier.encode(oid));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void encode_rejects_null() {
    // Use case: A null identifier is rejected.
    NullPointerException e = expectThrows(NullPointerException.class, () -> ObjectIdentifier.encode(null));
    assertEquals(e.getMessage(), "oid");
  }

  @Test
  public void equals_ignoresDecodeCache() throws Exception {
    // Use case: Two identifiers with the same bytes are equal and hash alike whether or not one of them has been
    // decoded.
    ObjectIdentifier decoded = new ObjectIdentifier(ObjectIdentifier.encode(ObjectIdentifier.EdDSA_25519));
    decoded.decode();
    ObjectIdentifier fresh = new ObjectIdentifier(ObjectIdentifier.encode(ObjectIdentifier.EdDSA_25519));
    assertEquals(decoded, fresh);
    assertEquals(decoded.hashCode(), fresh.hashCode());
  }

  @DataProvider(name = "malformedEncodings")
  public Object[][] malformedEncodings() {
    return new Object[][]{
        {new int[]{}, "Expected at least [1] Object Identifier content byte but found [0]"},
        // A padded arc in the middle, at the start, and on its own
        {new int[]{0x2B, 0x80, 0x65, 0x70}, "Object identifier arc is not minimally encoded"},
        {new int[]{0x80, 0x2B, 0x65, 0x70}, "Object identifier arc is not minimally encoded"},
        {new int[]{0x80, 0x80}, "Object identifier arc is not minimally encoded"},
        // The last byte still has its continuation bit set
        {new int[]{0x2B, 0x65, 0xF0}, "Object identifier ends partway through an arc"}
    };
  }

  @DataProvider(name = "malformedOIDs")
  public Object[][] malformedOIDs() {
    return new Object[][]{
        {"", "OID must have at least [2] arcs but found []"},
        {"1", "OID must have at least [2] arcs but found [1]"},
        {"3.0.1", "First OID arc must be [0], [1], or [2] but found [3.0.1]"},
        {"1.40", "Second OID arc out of range [1.40]"},
        // Too large to fold into the first byte with arc 2
        {"2.9223372036854775807", "Second OID arc out of range [2.9223372036854775807]"},
        {"a.b.c", "Invalid arc in OID [a.b.c]"},
        {"1.2.x", "Invalid arc in OID [1.2.x]"},
        // Empty arcs
        {"1.2.", "Invalid arc in OID [1.2.]"},
        {"1..2", "Invalid arc in OID [1..2]"},
        // Signs
        {"-1.0", "Invalid arc in OID [-1.0]"},
        {"1.-1", "Invalid arc in OID [1.-1]"},
        {"1.2.-3", "Invalid arc in OID [1.2.-3]"},
        {"1.2.+3", "Invalid arc in OID [1.2.+3]"},
        // Leading zero
        {"01.2", "Invalid arc in OID [01.2]"},
        // Wider than a long
        {"1.2.99999999999999999999", "Invalid arc in OID [1.2.99999999999999999999]"}
    };
  }

  private static byte[] bytes(int... array) {
    byte[] bytes = new byte[array.length];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) array[i];
    }

    return bytes;
  }
}
