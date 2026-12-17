/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt;

import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for the Algorithm interface and StandardAlgorithm implementation.
 *
 * @author Daniel DeGroff
 */
public class AlgorithmTest {
  @Test
  public void caseSensitivityForStandardNames() {
    // Use case: A name that differs from a standard name only in letter case yields a distinct, unequal algorithm that
    // keeps the name as given.
    Algorithm lower = Algorithm.of("rs256");
    assertNotSame(lower, Algorithm.RS256);
    assertNotEquals(lower, Algorithm.RS256);
    assertEquals(lower.name(), "rs256");
  }

  @Test
  public void equalsAcrossStandardAndCustomWithSameName() {
    // Use case: A caller's own algorithm type reports its name, and a standard constant with the same name does not
    // equal it.
    Algorithm custom = new TestAlgorithm("RS256");
    assertEquals(custom.name(), "RS256");
    assertNotEquals(Algorithm.RS256, custom);
  }

  @Test
  public void equalsAndHashCodeForSameName() {
    // Use case: Two algorithms looked up by the same unregistered name are equal and share a hash code.
    Algorithm a = Algorithm.of("MY_ALG");
    Algorithm b = Algorithm.of("MY_ALG");
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
  }

  @Test
  public void equalsFalseForNullAndDifferentType() {
    // Use case: An algorithm equals neither null nor a value of another type.
    Algorithm a = Algorithm.of("X");
    assertNotEquals(a, null);
    assertNotEquals(a, "X");
  }

  @Test(dataProvider = "standardAlgorithms")
  public void fromName_resolves_a_standard_name(Algorithm algorithm, String name) {
    // Use case: The internal name bridge resolves every standard name to its constant.
    assertSame(Algorithm.fromName(name), algorithm);
  }

  @Test(dataProvider = "jcaNames")
  public void fromName_resolves_a_JCA_name_in_any_case(String jcaName, Algorithm algorithm) {
    // Use case: The internal name bridge resolves a JCA signature name to its standard constant, whatever its letter
    // case.
    assertSame(Algorithm.fromName(jcaName), algorithm);
    assertSame(Algorithm.fromName(jcaName.toLowerCase(Locale.ROOT)), algorithm);
    assertSame(Algorithm.fromName(jcaName.toUpperCase(Locale.ROOT)), algorithm);
  }

  @Test
  public void fromName_returns_null_for_null_and_unknown_names() {
    // Use case: The internal name bridge returns null for a null name, an unknown name, and a standard name in the
    // wrong letter case.
    assertNull(Algorithm.fromName(null));
    assertNull(Algorithm.fromName("SHA1withRSA"));
    assertNull(Algorithm.fromName("hs256"));
  }

  /** JCA signature name and the standard constant it maps to. */
  @DataProvider(name = "jcaNames")
  public Object[][] jcaNames() {
    return new Object[][]{
        {"HmacSHA256", Algorithm.HS256},
        {"HmacSHA384", Algorithm.HS384},
        {"HmacSHA512", Algorithm.HS512},
        {"SHA256withRSA", Algorithm.RS256},
        {"SHA384withRSA", Algorithm.RS384},
        {"SHA512withRSA", Algorithm.RS512},
        {"SHA256withRSAandMGF1", Algorithm.PS256},
        {"SHA384withRSAandMGF1", Algorithm.PS384},
        {"SHA512withRSAandMGF1", Algorithm.PS512},
        {"SHA256withECDSA", Algorithm.ES256},
        {"SHA384withECDSA", Algorithm.ES384},
        {"SHA512withECDSA", Algorithm.ES512},
        {"SHA256withECDSAinP1363Format", Algorithm.ES256},
        {"SHA384withECDSAinP1363Format", Algorithm.ES384},
        {"SHA512withECDSAinP1363Format", Algorithm.ES512},
        {"Ed25519", Algorithm.Ed25519},
        {"Ed448", Algorithm.Ed448},
    };
  }

  @Test(dataProvider = "standardAlgorithms")
  public void nameNeverNull(Algorithm algorithm, String expectedName) {
    // Use case: Every standard constant reports a name.
    assertNotNull(algorithm.name());
  }

  @Test
  public void ofEdDSAReturnsNonStandardAlgorithm() {
    // Use case: The generic Edwards-curve name has no standard constant, so looking it up yields an algorithm distinct
    // from both curve-specific constants.
    Algorithm eddsa = Algorithm.of("EdDSA");
    assertEquals(eddsa.name(), "EdDSA");
    assertNotSame(eddsa, Algorithm.Ed25519);
    assertNotSame(eddsa, Algorithm.Ed448);
  }

  @Test
  public void ofNoneReturnsNonStandardAlgorithm() {
    // Use case: The unsecured algorithm name has no standard constant, so each lookup yields a fresh algorithm that
    // carries the name.
    Algorithm none = Algorithm.of("none");
    assertEquals(none.name(), "none");
    assertNotSame(none, Algorithm.of("none"));
  }

  @Test
  public void ofNullThrows() {
    // Use case: Looking up a null name is rejected, naming the argument.
    NullPointerException e = expectThrows(NullPointerException.class, () -> Algorithm.of(null));
    assertEquals(e.getMessage(), "name");
  }

  @Test(dataProvider = "standardAlgorithms")
  public void ofReturnsInternedStandardConstant(Algorithm algorithm, String name) {
    // Use case: Looking up a standard name returns the same instance as its constant.
    assertSame(Algorithm.of(name), algorithm);
  }

  @Test
  public void ofReturnsNewInstanceForUnknownNames() {
    // Use case: Each lookup of an unregistered name returns a new instance.
    Algorithm a = Algorithm.of("MY_ALG");
    Algorithm b = Algorithm.of("MY_ALG");
    assertNotSame(a, b);
  }

  @DataProvider(name = "standardAlgorithms")
  public Object[][] standardAlgorithms() {
    return new Object[][]{
        {Algorithm.HS256, "HS256"},
        {Algorithm.HS384, "HS384"},
        {Algorithm.HS512, "HS512"},
        {Algorithm.RS256, "RS256"},
        {Algorithm.RS384, "RS384"},
        {Algorithm.RS512, "RS512"},
        {Algorithm.PS256, "PS256"},
        {Algorithm.PS384, "PS384"},
        {Algorithm.PS512, "PS512"},
        {Algorithm.ES256, "ES256"},
        {Algorithm.ES384, "ES384"},
        {Algorithm.ES512, "ES512"},
        {Algorithm.Ed25519, "Ed25519"},
        {Algorithm.Ed448, "Ed448"},
        {Algorithm.ES256K, "ES256K"},
        {Algorithm.ML_DSA_44, "ML-DSA-44"},
        {Algorithm.ML_DSA_65, "ML-DSA-65"},
        {Algorithm.ML_DSA_87, "ML-DSA-87"},
    };
  }

  @Test(dataProvider = "standardAlgorithms")
  public void standardConstantNameMatches(Algorithm algorithm, String expectedName) {
    // Use case: Every standard constant reports its exact registered name.
    assertEquals(algorithm.name(), expectedName);
  }

  @Test
  public void standardValuesContainsAllStandardAlgorithms() {
    // Use case: The standard values hold every standard constant exactly once.
    Set<Algorithm> expected = new HashSet<>();
    for (Object[] row : standardAlgorithms()) {
      expected.add((Algorithm) row[0]);
    }

    Algorithm[] values = Algorithm.standardValues();
    assertEquals(values.length, expected.size());
    assertEquals(new HashSet<>(Arrays.asList(values)), expected);
  }

  @Test(dataProvider = "standardAlgorithms")
  public void toStringIsTheName(Algorithm algorithm, String expectedName) {
    // Use case: The string form of a standard constant is its name.
    assertEquals(algorithm.toString(), expectedName);
  }

  /**
   * Test-only Algorithm impl used to confirm the interface contract is open for extension.
   */
  private record TestAlgorithm(String name) implements Algorithm {
  }
}
