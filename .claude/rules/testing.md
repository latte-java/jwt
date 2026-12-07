---
paths:
  - "src/test/**/*.java"
---

# Testing

## Comments in tests

### Use case comment

Every test method starts with a `// Use case: <use case>` comment as the first line of its body. Keep it short: what the test exercises and the outcome it expects. One sentence is the target; two is the limit.

- Describe behavior. Do not paraphrase the method name.
- State the expected outcome: the decoded claim, the encoded token, the resolved verifier, or the exception.
- Do not repeat input or expected values from the test (claim names, strings, numbers, limits). They change with the test and the comment goes stale. Say "a repeated claim is rejected by default", not "a second `sub` throws Duplicate JSON key [sub]".
- Wrap at 120 columns. Continuation lines are ordinary `//` comment lines with no extra indent.
- A `@DataProvider` method needs no use case comment. The comment on the test it feeds covers every row.

### Step comments

When a test has several logical parts, put a single-line `//` comment above each part saying what it does: sign the token, serve the key set, decode with the default decoder, decode with the configured one. Detail that does not fit the use case goes here, next to the code it describes.

- One line per comment. If it needs more, the step is doing too much.
- Only add them where they help. A short test with one call and one assertion needs none.
- The same rule about values applies: describe the step, not the literals in it.

### Example

```java
// Wrong: paraphrases the method name.
@Test
public void duplicateClaim_default_vs_configured() {
  // Use case: Duplicate claim default vs configured.
  ...
}

// Wrong: too long, and it repeats the test's values.
@Test
public void duplicateClaim_default_vs_configured() {
  // Use case: A payload of {"sub":"a","sub":"b"} throws JSONProcessingException from new JWTDecoder(), and a decoder
  // built with DuplicateKeyPolicy.KEEP_LAST returns a JWT whose subject is "b".
  ...
}

// Right
@Test
public void duplicateClaim_default_vs_configured() {
  // Use case: A repeated claim is rejected by default and resolves to its last value when the decoder allows it.
  String token = sign("""
      {
        "sub": "a",
        "sub": "b"
      }""");

  // The default decoder rejects the token.
  assertThrows(JSONProcessingException.class, () -> new JWTDecoder().decode(token, verifier));

  // A decoder configured to keep the last value accepts it.
  JWT jwt = keepLastDecoder.decode(token, verifier);
  assertEquals(jwt.subject(), "b");
}
```

### Why

The method name says which case a test covers. The use case says what correct behavior looks like, so a reader can judge a failing test without reverse-engineering its assertions. Step comments make a long test readable in parts. Keeping values out of both means the comments survive changes to the test data.

## JSON in tests

Write JSON documents as text blocks. Do not build them from escaped-quote strings (`"{\"a\":1}"`) or string concatenation.

- A document generated in a loop (a wide object, deep nesting) may be built in code, since a text block cannot express it.
- Assert on parsed values or on the whole document. Avoid `contains("\"kid\"")` fragments.

## When something is fully tested

A feature is not done until its tests cover every runtime decision it makes. Before calling an API or behavior fully tested, walk its implementation and check each of these.

### Validation

Find every runtime validation and give each one a test that shows it accepts valid input and rejects invalid input with the expected error.

- Range checks: test the minimum, the maximum, one below the minimum and one above the maximum. This covers NumericDate bounds, input size, clock skew and every parse limit.
- Required values: test null or missing, and blank where blank is rejected.
- Type checks on registered claims, header parameters, JWK parameters and discovery fields. For hand-written checks (`JWT`, `Header.fromMap`, `JSONWebKey.fromMap`), test every registered name with each wrong JSON type the code distinguishes and with null. For `@JSON` types, test every registered name once with a wrong type and once with null.
- Format checks (Base64URL, segment count, algorithm names, URLs): test a valid value and each class of invalid value the code distinguishes.
- Assert the error itself. For an error this library writes, assert the exception type and the full message. For an error translated from the JSON runtime, assert the public type, the chained cause, and that quoted input is sanitized; the message text belongs to the JSON library.
- An exception that reaches a caller must be a public type this module exports or a documented JDK type, never a type from an unexported package.
- Test each limit's boundary once, through `JWTDecoder.decode`. Other entry points need one test showing the setting reaches them, as described under business logic.

### Business logic

Find every branch the code takes at runtime: conditionals, defaults, fallbacks, precedence between settings, error and retry paths, and state transitions. Each one should have a test that drives the code down that branch and asserts the result. If a branch can't be reached from a test, treat that as a design question: the branch may be dead or the code may need a seam.

- A setting is tested end to end at each entry point that reads it. A parser config is tested through `JWTDecoder.decode` for the header and for the claims, through the unsecured decode helpers, and through a JWKS fetch and a discovery fetch.
- A setting is tested in both directions: a non-default value that tightens the behavior and one that loosens it past the default.
- Every policy value is exercised on a parse path, including the interaction with null values.
- Both directions of serialization count. Test `fromJSON`, `toJSON`, and the encode then decode round trip, including large numbers and non-ASCII strings.
- Tests run in both JCA and FIPS modes. A test that depends on the provider says so.

### Real code over mocks

Test the real runtime code wherever you can. Sign and verify with real keys, encode and decode real compact tokens, and serve JWKS and discovery documents from a real local HTTP server (`BaseTest.startHttpServer`).

- Mock only what you can't run in a test: a clock, or a failure that can't be produced on demand.
- Assert inputs and outputs: the token or document given and the value returned, including the header, each claim, and the exact JSON text written.
- Assert side effects when the code has them: requests the HTTP server received, redirects followed, refreshes attempted, cached keys replaced or retained, and log output.
