/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.math.*;
import java.nio.charset.*;
import java.util.*;

import org.testng.annotations.*;

import static org.testng.Assert.*;

/**
 * Tests for {@link CanonicalJSONWriter}.
 *
 * @author Daniel DeGroff
 */
public class CanonicalJSONWriterTest {
  private static String write(Map<String, Object> input) {
    return new String(CanonicalJSONWriter.write(input), StandardCharsets.UTF_8);
  }

  @Test
  public void emptyObject() {
    // Use case: A map with no members is written as an empty JSON object.
    assertEquals(write(new LinkedHashMap<>()), "{}");
  }

  @Test
  public void lexOrderingByCodePoint() {
    // Use case: Members are written in Unicode code point order, so uppercase sorts ahead of lowercase and non-ASCII
    // names sort after ASCII ones, whatever the insertion order.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("z", "z");
    input.put("a", "a");
    input.put("B", "B");
    input.put("é", "eacute");
    input.put("à", "agrave");

    assertEquals(write(input), """
        {"B":"B","a":"a","z":"z","à":"agrave","é":"eacute"}""");
  }

  @Test
  public void noWhitespace() {
    // Use case: The canonical form carries no whitespace between tokens.
    Map<String, Object> jwk = new LinkedHashMap<>();
    jwk.put("kty", "oct");
    jwk.put("k", "secret");

    assertEquals(write(jwk), """
        {"k":"secret","kty":"oct"}""");
  }

  @DataProvider(name = "nonFiniteNumbers")
  public Object[][] nonFiniteNumbers() {
    return new Object[][]{
        {Double.NaN, "Non-finite number [NaN]"},
        {Double.POSITIVE_INFINITY, "Non-finite number [Infinity]"},
        {Double.NEGATIVE_INFINITY, "Non-finite number [-Infinity]"},
        {Float.NaN, "Non-finite number [NaN]"}
    };
  }

  @Test
  public void numberValueTypes() {
    // Use case: Integral, decimal and floating point numbers are written as plain JSON numbers, and a decimal never
    // uses exponent notation.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("a", 1);
    input.put("b", 2L);
    input.put("c", (short) 3);
    input.put("d", (byte) 4);
    input.put("e", new BigDecimal("1E+3"));
    input.put("f", 1.5d);
    input.put("g", 2.5f);

    assertEquals(write(input), """
        {"a":1,"b":2,"c":3,"d":4,"e":1000,"f":1.5,"g":2.5}""");
  }

  @Test
  public void primitiveValueTypes() {
    // Use case: Big integers, booleans and null are written as JSON primitives.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("a", BigInteger.valueOf(1));
    input.put("b", Boolean.TRUE);
    input.put("c", Boolean.FALSE);
    input.put("d", null);

    assertEquals(write(input), """
        {"a":1,"b":true,"c":false,"d":null}""");
  }

  @Test
  public void rejectsArbitraryObject() {
    // Use case: A value with no canonical JSON form is rejected with an error naming its type.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("a", new Object());

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> CanonicalJSONWriter.write(input));
    assertEquals(e.getMessage(), "Unsupported value type for canonical JSON [java.lang.Object]");
  }

  @Test
  public void rejectsListValue() {
    // Use case: An array value is rejected with an error naming its type, since no thumbprint member is an array.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("a", new ArrayList<>(List.of(1, 2, 3)));

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> CanonicalJSONWriter.write(input));
    assertEquals(e.getMessage(), "Unsupported value type for canonical JSON [java.util.ArrayList]");
  }

  @Test
  public void rejectsNestedMapValue() {
    // Use case: A nested object value is rejected with an error naming its type, since no thumbprint member is an
    // object.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("a", new LinkedHashMap<String, Object>());

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> CanonicalJSONWriter.write(input));
    assertEquals(e.getMessage(), "Unsupported value type for canonical JSON [java.util.LinkedHashMap]");
  }

  @Test(dataProvider = "nonFiniteNumbers")
  public void rejectsNonFiniteNumber(Number value, String message) {
    // Use case: A floating point value that is not a finite number is rejected, since JSON cannot express it.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("a", value);

    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> CanonicalJSONWriter.write(input));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void rejectsNullInput() {
    // Use case: A null map is rejected.
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> CanonicalJSONWriter.write(null));
    assertEquals(e.getMessage(), "Input map is null");
  }

  @Test
  public void rfc7638RSAExample() {
    // Use case: The RFC 7638 RSA example key, inserted out of order, is written as the canonical bytes the RFC
    // documents.
    Map<String, Object> jwk = new LinkedHashMap<>();
    jwk.put("kty", "RSA");
    jwk.put("n", "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4"
        + "cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiF"
        + "V4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6C"
        + "f0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9"
        + "c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTW"
        + "hAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1"
        + "jF44-csFCur-kEgU8awapJzKnqDKgw");
    jwk.put("e", "AQAB");

    String expected = """
        {"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}""";

    // Compare the text, then the bytes, which are pure ASCII for this key.
    byte[] out = CanonicalJSONWriter.write(jwk);
    assertEquals(new String(out, StandardCharsets.UTF_8), expected);
    assertEquals(out, expected.getBytes(StandardCharsets.UTF_8));
  }

  @Test
  public void rfc8037OKPExample() {
    // Use case: The RFC 8037 Ed25519 example key, inserted out of order, is written as the canonical text the RFC
    // documents.
    Map<String, Object> jwk = new LinkedHashMap<>();
    jwk.put("kty", "OKP");
    jwk.put("crv", "Ed25519");
    jwk.put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");

    assertEquals(write(jwk), """
        {"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""");
  }

  @Test
  public void stringEscaping() {
    // Use case: Quotes, backslashes and control characters in a member name or value are escaped per RFC 8259.
    Map<String, Object> input = new LinkedHashMap<>();
    input.put("k", "a\"b\\c\nd");
    input.put("l\t", "\b\f\r\t\u0001");

    assertEquals(write(input), """
        {"k":"a\\"b\\\\c\\nd","l\\t":"\\b\\f\\r\\t\\u0001"}""");
  }
}
