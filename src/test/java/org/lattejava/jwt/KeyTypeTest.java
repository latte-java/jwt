/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for the KeyType interface and StandardKeyType implementation.
 *
 * @author Daniel DeGroff
 */
public class KeyTypeTest {
  @Test
  public void caseSensitivityForStandardNames() {
    // Use case: A name that differs from a standard name only in letter case yields a distinct, unequal key type that
    // keeps the name as given.
    KeyType lower = KeyType.of("rsa");
    assertNotSame(lower, KeyType.RSA);
    assertNotEquals(lower, KeyType.RSA);
    assertEquals(lower.name(), "rsa");
  }

  @Test
  public void equalsAndHashCodeForSameName() {
    // Use case: Two key types looked up by the same unregistered name are equal and share a hash code.
    KeyType a = KeyType.of("MY_KTY");
    KeyType b = KeyType.of("MY_KTY");
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
  }

  @Test
  public void equalsFalseForNullAndDifferentType() {
    // Use case: A key type equals neither null nor a value of another type.
    KeyType a = KeyType.of("X");
    assertNotEquals(a, null);
    assertNotEquals(a, "X");
  }

  @Test(dataProvider = "keyOids")
  public void forOid_maps_a_key_algorithm_OID(String oid, KeyType keyType) {
    // Use case: A public key algorithm OID maps to its key type, and an OID the library does not know maps to null.
    assertSame(KeyType.forOid(oid), keyType);
  }

  @Test
  public void forOid_rejects_null() {
    // Use case: Mapping a null OID is rejected.
    expectThrows(NullPointerException.class, () -> KeyType.forOid(null));
  }

  /** Key algorithm OID and the key type it maps to, or null when the OID is unknown. */
  @DataProvider(name = "keyOids")
  public Object[][] keyOids() {
    return new Object[][]{
        {"1.2.840.10045.2.1", KeyType.EC},
        {"1.3.101.112", KeyType.OKP},
        {"1.3.101.113", KeyType.OKP},
        {"1.2.840.113549.1.1.1", KeyType.RSA},
        {"1.2.840.113549.1.1.10", KeyType.RSA},
        {"1.2.840.113549.1.1.11", null},
    };
  }

  @Test
  public void octIsLowercase() {
    // Use case: The symmetric key type reports its registered lowercase name.
    assertEquals(KeyType.OCT.name(), "oct");
  }

  @Test
  public void ofNullThrows() {
    // Use case: Looking up a null name is rejected, naming the argument.
    NullPointerException e = expectThrows(NullPointerException.class, () -> KeyType.of(null));
    assertEquals(e.getMessage(), "name");
  }

  @Test(dataProvider = "standardKeyTypes")
  public void ofReturnsInternedStandardConstant(KeyType keyType, String name) {
    // Use case: Looking up a standard name returns the same instance as its constant.
    assertSame(KeyType.of(name), keyType);
  }

  @Test
  public void ofReturnsNewInstanceForUnknownNames() {
    // Use case: Each lookup of an unregistered name returns a new instance.
    KeyType a = KeyType.of("MY_KTY");
    KeyType b = KeyType.of("MY_KTY");
    assertNotSame(a, b);
  }

  @Test(dataProvider = "standardKeyTypes")
  public void standardConstantNameMatches(KeyType keyType, String expectedName) {
    // Use case: Every standard constant reports its exact registered name.
    assertEquals(keyType.name(), expectedName);
  }

  @DataProvider(name = "standardKeyTypes")
  public Object[][] standardKeyTypes() {
    return new Object[][]{
        {KeyType.RSA, "RSA"},
        {KeyType.EC, "EC"},
        {KeyType.OKP, "OKP"},
        {KeyType.OCT, "oct"},
        {KeyType.AKP, "AKP"},
    };
  }

  @Test
  public void standardValuesContainsAllStandardKeyTypes() {
    // Use case: The standard values hold every standard constant exactly once.
    Set<KeyType> expected = new HashSet<>();
    for (Object[] row : standardKeyTypes()) {
      expected.add((KeyType) row[0]);
    }

    KeyType[] values = KeyType.standardValues();
    assertEquals(values.length, expected.size());
    assertEquals(new HashSet<>(Arrays.asList(values)), expected);
  }
}
