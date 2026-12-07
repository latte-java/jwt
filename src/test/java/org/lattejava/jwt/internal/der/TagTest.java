/*
 * Copyright (c) 2018-2020, FusionAuth, All Rights Reserved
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
public class TagTest {
  @Test
  public void binaryAssertions() {
    // Use case: The two high bits of a tag byte select its class, and the low bits carry the tag number whatever
    // the class.
    assertEquals(new Tag(0b00000000).tagClass, TagClass.Universal);
    assertEquals(new Tag(0b01000000).tagClass, TagClass.Application);
    assertEquals(new Tag(0b10000000).tagClass, TagClass.ContextSpecific);
    assertEquals(new Tag(0b11000000).tagClass, TagClass.Private);

    // A context specific integer and object identifier keep their tag numbers.
    assertEquals(new Tag(0b10000010).value, Tag.Integer);
    assertEquals(new Tag(0b10000110).value, Tag.ObjectIdentifier);
  }

  @Test
  public void contextSpecific_tag_numbers() {
    // Use case: The context specific tags an EC private key carries are read as their tag numbers and are
    // constructed.
    Tag parameters = new Tag(0xA0);
    assertEquals(parameters.value, 0);
    assertEquals(parameters.tagClass, TagClass.ContextSpecific);
    assertTrue(parameters.isConstructed());

    Tag publicKey = new Tag(0xA1);
    assertEquals(publicKey.value, 1);
    assertEquals(publicKey.tagClass, TagClass.ContextSpecific);
    assertTrue(publicKey.isConstructed());
  }

  @Test
  public void new_tag_constants() {
    // Use case: The generalized time and UTF-8 string tags carry their standard tag numbers and are primitive.
    assertEquals(Tag.GeneralizedTime, 24);
    assertEquals(Tag.UTFString, 12);

    Tag gt = new Tag(Tag.GeneralizedTime);
    assertTrue(gt.isPrimitive());
    assertEquals(gt.value, 24);

    Tag utf = new Tag(Tag.UTFString);
    assertTrue(utf.isPrimitive());
    assertEquals(utf.value, 12);
  }

  @Test
  public void sequence_and_set_constants_are_constructed() {
    // Use case: The sequence and set constants include the constructed bit, as DER requires for both.
    Tag seq = new Tag(Tag.Sequence);
    assertTrue(seq.isConstructed(), "Tag.Sequence must encode the constructed bit");
    assertEquals(seq.value, 16);
    assertEquals(Tag.Sequence, 0x30);

    Tag set = new Tag(Tag.Set);
    assertTrue(set.isConstructed(), "Tag.Set must encode the constructed bit");
    assertEquals(set.value, 17);
    assertEquals(Tag.Set, 0x31);
  }

  @Test(dataProvider = "tags")
  public void tag(int rawByte, TagClass tagClass, int tagConstant, boolean constructed) {
    // Use case: A raw tag byte is split into its class, its tag number and whether it is primitive or constructed.
    Tag tag = new Tag(rawByte);
    assertEquals(tag.tagClass, tagClass);
    assertTrue(tag.is(tagConstant));
    assertEquals(tag.isConstructed(), constructed);
    assertEquals(tag.isPrimitive(), !constructed);
  }

  @DataProvider(name = "tags")
  public Object[][] tags() {
    return new Object[][]{
        {0b00000010, TagClass.Universal, Tag.Integer, false},
        {0b10000010, TagClass.ContextSpecific, Tag.Integer, false},
        {0b00000110, TagClass.Universal, Tag.ObjectIdentifier, false},
        {0b10000110, TagClass.ContextSpecific, Tag.ObjectIdentifier, false},
        // A sequence is always constructed.
        {0b00110000, TagClass.Universal, Tag.Sequence, true},
        // A bit string and an octet string may be primitive or constructed.
        {0b00000011, TagClass.Universal, Tag.BitString, false},
        {0b00100011, TagClass.Universal, Tag.BitString, true},
        {0b00000100, TagClass.Universal, Tag.OctetString, false},
        {0b00100100, TagClass.Universal, Tag.OctetString, true},
        {0b00010011, TagClass.Universal, Tag.PrintableString, false},
        // A set tag number without the constructed bit.
        {0b00010001, TagClass.Universal, Tag.Set, false},
        {0b00010111, TagClass.Universal, Tag.UTCTime, false}
    };
  }
}
