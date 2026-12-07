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
    // I know these won't change - this is for (my) understanding.

    assertEquals(0b00000000, 0); // General
    assertEquals(0b01000000, 64); // Application
    assertEquals(0b10000000, 128); // Context Specific
    assertEquals(0b11000000, 192); // Private

    // Context specific - Integer
    assertEquals(0b10000010, 130);
    // Context specific - Object Identifier
    assertEquals(0b10000110, 134);
  }

  @Test
  public void new_tag_constants() {
    // Use case: GeneralizedTime and UTFString constants exist with the standard values.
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
    // Use case: Sequence and Set constants encode the constructed bit per ASN.1 / DER (X.690 §8.10).
    // Sequence raw byte 0x30 -> tag number 16, constructed
    Tag seq = new Tag(Tag.Sequence);
    assertTrue(seq.isConstructed(), "Tag.Sequence must encode the constructed bit");
    assertEquals(seq.value, 16);
    assertEquals(Tag.Sequence, 0x30);

    // Set raw byte 0x31 -> tag number 17, constructed (always constructed per X.690)
    Tag set = new Tag(Tag.Set);
    assertTrue(set.isConstructed(), "Tag.Set must encode the constructed bit");
    assertEquals(set.value, 17);
    assertEquals(Tag.Set, 0x31);
  }

  @Test
  public void tag() {
    // Use case: is() compares the whole tag byte, so a context-specific or constructed tag with the same tag number as a
    // universal primitive type does not match it
    // Universal primitive Integer
    assertEquals(new Tag(0b00000010).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00000010).is(Tag.Integer));
    assertTrue(new Tag(0b00000010).isPrimitive());

    // Context specific primitive Integer
    assertEquals(new Tag(0b10000010).tagClass, TagClass.ContextSpecific);
    assertFalse(new Tag(0b10000010).is(Tag.Integer));
    assertTrue(new Tag(0b10000010).isPrimitive());

    // Universal primitive Object Identifier
    assertEquals(new Tag(0b00000110).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00000110).is(Tag.ObjectIdentifier));
    assertTrue(new Tag(0b00000110).isPrimitive());

    // Context specific primitive Object Identifier
    assertEquals(new Tag(0b10000110).tagClass, TagClass.ContextSpecific);
    assertFalse(new Tag(0b10000110).is(Tag.ObjectIdentifier));
    assertTrue(new Tag(0b10000110).isPrimitive());

    // Universal Sequence, always constructed
    assertEquals(new Tag(0b00110000).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00110000).is(Tag.Sequence));
    assertTrue(new Tag(0b00110000).isConstructed());

    // A primitive tag number 16, or a context-specific constructed [16], is not a Sequence
    assertFalse(new Tag(0b00010000).is(Tag.Sequence));
    assertFalse(new Tag(0b10110000).is(Tag.Sequence));

    // Application and private classes never match a universal type
    assertEquals(new Tag(0b01000010).tagClass, TagClass.Application);
    assertFalse(new Tag(0b01000010).is(Tag.Integer));
    assertEquals(new Tag(0b11000010).tagClass, TagClass.Private);
    assertFalse(new Tag(0b11000010).is(Tag.Integer));

    // Universal Bit String, may be both primitive and constructive  - primitive
    assertEquals(new Tag(0b00000011).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00000011).is(Tag.BitString));
    assertTrue(new Tag(0b00000011).isPrimitive());

    // Universal Bit String, may be both primitive and constructive - constructed
    assertEquals(new Tag(0b00100011).tagClass, TagClass.Universal);
    assertFalse(new Tag(0b00100011).is(Tag.BitString));
    assertTrue(new Tag(0b00100011).isConstructed());

    // Universal Octet String, may be both primitive and constructive - primitive
    assertEquals(new Tag(0b00000100).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00000100).is(Tag.OctetString));
    assertTrue(new Tag(0b00000100).isPrimitive());

    // Universal Octet String, may be both primitive and constructive - constructed
    assertEquals(new Tag(0b00100100).tagClass, TagClass.Universal);
    assertFalse(new Tag(0b00100100).is(Tag.OctetString));
    assertTrue(new Tag(0b00100100).isConstructed());

    // Actual values from a EC Private key
    assertEquals(new Tag(0xA0).value, 0);
    assertEquals(new Tag(0xA0).tagClass, TagClass.ContextSpecific);

    assertEquals(new Tag(0xA1).value, 1);
    assertEquals(new Tag(0xA1).tagClass, TagClass.ContextSpecific);

    // A context-specific tag matches its own raw byte, which is above 127, and no other
    assertTrue(new Tag(0xA0).is(0xA0));
    assertTrue(new Tag(0xA0).isConstructed());
    assertFalse(new Tag(0xA0).is(0xA1));
    assertFalse(new Tag(0xA0).is(0));

    // Universal PrintableString
    assertEquals(new Tag(0b00010011).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00010011).is(Tag.PrintableString));
    assertTrue(new Tag(0b00010011).isPrimitive());

    // Universal Set, always constructed
    assertEquals(new Tag(0b00110001).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00110001).is(Tag.Set));
    assertTrue(new Tag(0b00110001).isConstructed());

    // A primitive tag number 17 is not a Set
    assertEquals(new Tag(0b00010001).tagClass, TagClass.Universal);
    assertFalse(new Tag(0b00010001).is(Tag.Set));
    assertTrue(new Tag(0b00010001).isPrimitive());

    // Universal UTCTime
    assertEquals(new Tag(0b00010111).tagClass, TagClass.Universal);
    assertTrue(new Tag(0b00010111).is(Tag.UTCTime));
    assertTrue(new Tag(0b00010111).isPrimitive());
  }
}
