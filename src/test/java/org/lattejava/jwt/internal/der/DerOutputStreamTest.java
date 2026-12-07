/*
 * Copyright (c) 2017-2019, FusionAuth, All Rights Reserved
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

import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * @author Daniel DeGroff
 */
public class DerOutputStreamTest {
  @DataProvider(name = "lengths")
  public Object[][] lengths() {
    return new Object[][]{
        // Short form, a single length byte.
        {0, new int[]{0x00}},
        {127, new int[]{0x7F}},
        // Long form with one length byte to follow.
        {128, new int[]{0x81, 0x80}},
        {255, new int[]{0x81, 0xFF}},
        // Long form with two length bytes to follow.
        {256, new int[]{0x82, 0x01, 0x00}},
        {65_535, new int[]{0x82, 0xFF, 0xFF}},
        // Long form with three length bytes to follow.
        {65_536, new int[]{0x83, 0x01, 0x00, 0x00}},
        {16_777_215, new int[]{0x83, 0xFF, 0xFF, 0xFF}},
        // Long form with four length bytes to follow.
        {16_777_216, new int[]{0x84, 0x01, 0x00, 0x00, 0x00}},
        {16_777_217, new int[]{0x84, 0x01, 0x00, 0x00, 0x01}}
    };
  }

  @Test(dataProvider = "lengths")
  public void long_binaryString(int length, int[] expectedLengthBytes) throws Exception {
    // Use case: A value is written as its tag, the shortest length encoding that holds its size, and its bytes
    // unchanged, on either side of each point where the length encoding grows.
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) '$');

    DerOutputStream os = new DerOutputStream();
    os.writeValue(new DerValue(Tag.BitString, bytes));
    byte[] output = os.toByteArray();

    // The tag, then the length bytes.
    assertEquals(output.length, 1 + expectedLengthBytes.length + length);
    assertEquals(output[0], (byte) Tag.BitString);
    for (int i = 0; i < expectedLengthBytes.length; i++) {
      assertEquals(output[1 + i], (byte) expectedLengthBytes[i], "Length byte [" + i + "] for length [" + length + "]");
    }

    // The value follows unchanged.
    assertTrue(Arrays.equals(output, 1 + expectedLengthBytes.length, output.length, bytes, 0, bytes.length));
  }

  @Test
  public void writeValue_rawBytes() throws Exception {
    // Use case: Bytes that are already DER encoded are written as they are, with no tag or length added.
    byte[] raw = new byte[]{0x02, 0x01, 0x05};
    DerOutputStream os = new DerOutputStream();
    os.writeValue(raw);
    assertEquals(os.toByteArray(), raw);
  }

  @Test
  public void writeValue_zeroLength() throws Exception {
    // Use case: A value with no content is written as its tag and a zero length.
    DerOutputStream os = new DerOutputStream();
    os.writeValue(DerValue.newNull());
    assertEquals(os.toByteArray(), new byte[]{0x05, 0x00});
  }
}
