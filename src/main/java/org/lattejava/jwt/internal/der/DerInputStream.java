/*
 * Copyright (c) 2018-2019, FusionAuth, All Rights Reserved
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

import java.io.*;
import java.util.*;

/**
 * Reads the subset of DER (X.690) this library needs: single-byte tags and definite lengths. Every length is checked
 * against the bytes that remain before anything is allocated or copied, so a truncated or oversized length is rejected
 * with a {@link DerDecodingException}.
 *
 * @author Daniel DeGroff
 */
public class DerInputStream {
  public final ByteArrayInputStream data;
  public final int length;
  private final byte[] bytes;

  public DerInputStream(DerValue dervalue) {
    this(dervalue.toByteArray());
  }

  public DerInputStream(byte[] bytes) {
    this.bytes = bytes.clone();
    data = new ByteArrayInputStream(this.bytes);
    length = bytes.length;
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }

    if (!(o instanceof DerInputStream that)) {
      return false;
    }

    return Arrays.equals(bytes, that.bytes);
  }

  public ObjectIdentifier getOID() throws DerDecodingException {
    int tag = readTag();
    if (tag != Tag.ObjectIdentifier) {
      throw new DerDecodingException("Expected Object Identifier tag [" + Tag.ObjectIdentifier + " / " + Tag.hexString(Tag.ObjectIdentifier) + "] "
          + "but found [" + tag + " / " + Tag.hexString(tag) + "]");
    }

    return new ObjectIdentifier(readContent(readLength(data)));
  }

  public DerValue[] getSequence() throws DerDecodingException {
    int tag = readTag();
    if (tag != Tag.Sequence) {
      throw new DerDecodingException("Expected Sequence tag [" + Tag.Sequence + " / " + Tag.hexString(Tag.Sequence) + "] "
          + "but found [" + tag + " / " + Tag.hexString(tag) + "]");
    }

    DerInputStream contents = new DerInputStream(readContent(readLength(data)));
    List<DerValue> result = new ArrayList<>();
    while (contents.data.available() > 0) {
      result.add(contents.readDerValue());
    }

    return result.toArray(new DerValue[0]);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  public DerValue readDerValue() throws DerDecodingException {
    int tag = readTag();
    return new DerValue(tag, readContent(readLength(data)));
  }

  /**
   * @return a copy of every byte this stream was built from, regardless of how much has been read.
   */
  public byte[] toByteArray() {
    return bytes.clone();
  }

  private int readByte(ByteArrayInputStream inputStream, String expected) throws DerDecodingException {
    int b = inputStream.read();
    if (b == -1) {
      throw new DerDecodingException("Unexpected end of DER data, expected " + expected);
    }

    return b;
  }

  private byte[] readContent(int length) throws DerDecodingException {
    if (length > data.available()) {
      throw new DerDecodingException("DER length [" + length + "] exceeds the [" + data.available() + "] bytes available");
    }

    byte[] content = new byte[length];
    data.readNBytes(content, 0, length);
    return content;
  }

  private int readLength(ByteArrayInputStream inputStream) throws DerDecodingException {
    int first = readByte(inputStream, "a length");
    if ((first & 0x80) == 0) {
      // Short form, the length is fully represented in the first byte
      return first;
    }

    int count = first & 0x7F;
    if (count == 0) {
      // 0x80 alone signals BER indefinite-length form. DER (X.690 §10.1) forbids it, a definite length is required.
      throw new DerDecodingException("Indefinite-length encoding is not allowed in DER (X.690 §10.1)");
    }

    if (count > 4) {
      throw new DerDecodingException("Invalid DER encoding, length value too large");
    }

    int length = readByte(inputStream, "a length");
    if (length == 0) {
      throw new DerDecodingException("Redundant length bytes found");
    }

    for (int i = 1; i < count; i++) {
      length = (length << 8) | readByte(inputStream, "a length");
    }

    if (length < 0) {
      throw new DerDecodingException("Invalid length bytes");
    }

    if (length <= 127) {
      throw new DerDecodingException("Length encoding should use short form");
    }

    return length;
  }

  private int readTag() throws DerDecodingException {
    int tag = readByte(data, "a tag");
    // A tag number of 31 signals the multi-byte high-tag-number form, which nothing this library reads uses
    if ((tag & 0x1F) == 0x1F) {
      throw new DerDecodingException("High-tag-number form is not supported, found tag [" + Tag.hexString(tag) + "]");
    }

    return tag;
  }
}
