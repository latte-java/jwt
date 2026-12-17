# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build system

This project is built with the Latte CLI (`latte`), not Maven and not Savant. The authoritative build is `project.latte`; `.github/workflows/test.yml` drives the same targets with `latte clean int`. Compile target is Java 25. ML-DSA needs the FIPS 204 provider that ships in JDK 24 and later.

Common targets (run from the repo root):

```
latte clean      # delete build/
latte build      # compile + jar
latte test       # build, then run TestNG twice: once with JCA default, once with BouncyCastle FIPS
latte test --jca    # JCA only (skip the FIPS pass)
latte test --fips   # FIPS only (skip the JCA pass)
latte doc        # Javadoc
latte int        # local integration publish (depends on test)
latte idea       # regenerate the IntelliJ .iml module file
latte --listTargets   # list all build targets
```

`latte test` runs the full TestNG suite twice to cover both provider modes. The toggle is `-Dtest.fips=true|false`, which `BaseTest#beforeSuite` reads — FIPS mode inserts `BouncyCastleFipsProvider` at position 1 and sets `org.bouncycastle.fips.approved_only=true`. Any new test that asserts provider-specific behavior must tolerate both modes.

Run a single test class with `latte test --test=ExampleTest` (pass the simple class name, not the fully qualified name). Combine with `--jca` / `--fips` to scope the provider mode, e.g. `latte test --test=JWTDecoderTest --jca`. From IntelliJ, running a single TestNG class or method works too — pass `-Dtest.fips=true` in the run-config VM options to exercise the FIPS path.

Other Latte CLI commands worth knowing: `latte install <artifact-id> [version] [group]` adds a dependency, `latte upgrade <parameter>` upgrades runtime/plugins/dependencies. But remember: this project is deliberately zero-dep at compile scope — don't `latte install` into the `compile` group without a discussion.

## Testing

How to write a test and when a feature counts as fully tested are in `.claude/rules/java-testing.md`. For this repository:

- Type checks on registered claims, header parameters, JWK parameters and discovery fields: for the hand-written checks (`JWT`, `Header.fromMap`, `JSONWebKey.fromMap`), test every registered name with each wrong JSON type the code distinguishes and with null. For `@JSON` types, test every registered name once with a wrong type and once with null.
- For an error translated from the JSON runtime, assert the public type, the chained cause, and that quoted input is sanitized. The message text belongs to the JSON library.
- Test each parse limit's boundary once through `JWTDecoder.decode`. A parser config also gets one test each through the header and the claims of `JWTDecoder.decode`, the unsecured decode helpers, a JWKS fetch and a discovery fetch.
- Range checks include NumericDate bounds, input size and clock skew.
- A repeated member is rejected on every parse path, including when one occurrence is null, and a parser config that changes the `DuplicateKeyPolicy` is refused.
- Sign and verify with real keys, decode real compact tokens, and serve JWKS and discovery documents from `BaseTest.startHttpServer`. Mock only a clock or a failure that can't be produced on demand.

## Runtime dependencies

There are **zero** compile dependencies — this is a point of pride, not an accident. Every `group(name: "compile")` line is empty. `org.lattejava:json` sits in `compile-processors` and `module-info.java` declares it `requires static`: it runs only during this project's compilation, emitting its runtime and the `*JSON` companions into this module. Nothing resolves it at runtime, so the zero-dependency claim holds. Keep it in that group. Do not add a runtime dependency without a discussion; adding one breaks the central value proposition in the README. BouncyCastle appears only in `test-compile`, where BC-FIPS drives the FIPS test pass.

## Architecture

The library's design is documented in `specs/architecture.md` (status: Under Review, pass 4). Read that spec before making any non-trivial change to public API surface — it contains the rationale for the decisions summarized below and often names specific behaviors that look wrong but are intentional (e.g. strict `Ed25519`/`Ed448` acceptance with no `EdDSA` alias, rejection of numeric `exp`/`nbf`/`iat` outside `Instant` bounds).

Key architectural choices:

- **`Algorithm` is an interface, not an enum.** `StandardAlgorithm` provides the 15 IANA JWA constants (`HS256`…`Ed448`, `ES256K`) plus the 3 RFC 9964 post-quantum constants (`ML_DSA_44/65/87`), 18 in all. `Algorithm.of(name)` returns the interned constant so `==` works for standard values; unknown names return a fresh `StandardAlgorithm`. Do not assume `Algorithm` maps to a JCA string — that mapping is internal to each `Signer`/`Verifier`. `Algorithm.fromName` is package-private and exists only as an internal JCA→JWA bridge for callers like `JSONWebKeyConverter` that consume the JDK's `getSigAlgName()` strings (`SHA256withRSA` etc.); it is not a public migration shim, and application code uses `Algorithm.of`.
- **One JSON runtime, and it is not pluggable.** All JSON goes through the runtime that the `org.lattejava:json` annotation processor emits into `org.lattejava.jwt.internal` (`JSONParser`, `JSONWriter`, observers). There is no `JSONProcessor` strategy interface and no bring-your-own-JSON hook; both were removed once the emitted runtime measured faster than the hand-written `LatteJSONProcessor` on every path (JMH, HS256: encode +47%, decode +29%, claims to `Map` +14%). Fixed-schema types (`Header`, `JSONWebKey`, `OpenIDConnectConfiguration`, and the internal `JWKSDocument` envelope) are `@JSON`-annotated and get generated `toJSON`/`fromJSON` companions; `JWT` reads and writes its claims by hand on the same runtime. `internal/JSONBridge` is the single bridge: it translates the runtime's own `JSONProcessingException` (an unexported copy) into the public `org.lattejava.jwt.JSONProcessingException`. **Any new call into the runtime goes through `JSONBridge` or translates the same way**, or callers get an exception they cannot name.
- **The annotated types deserialize through their builders.** `@JSONBuilder` marks each type's static `builder()`; every fluent single-argument builder method is a JSON member, and the `@JSONCatchAll` builder method (`customParameters(Map)` / `customMetadata(Map)`) receives the unknown keys and feeds each through `parameter(String, Object)` / `metadata(String, Object)`. There is no public all-argument constructor, so the builder's validation (for example `JSONWebKey.Builder.build` rejecting a null element in `key_ops`) applies to parsed input too. `parameter` and `metadata` route a registered name to its typed field with a type check, as `JWT.Builder.claim` and `Header.Builder.parameter` do, so no registered name can land in the custom map. **Adding a field means adding a builder method and a same-named accessor**; a builder method with no matching accessor is a compile error unless it is marked `@JSONField(writeOnly = true)` or `@JSONField(ignore = true)`. Every builder method is called once per parse, with `null` for an absent key, so a builder default (`Header.Builder` defaults `typ` to `JWT`) never leaks into a parsed value.
- **`JWT` is deliberately NOT `@JSON` annotated.** The `aud` claim's wire form (bare string vs array) is per-instance state recorded in `audienceSerialization()`, NumericDate claims accept fractional values, and a wrong-typed registered claim must surface as `InvalidJWTException` with the claim named. A compile-time schema expresses none of those, so `JWT` carries a private `ClaimsObserver` (read, straight into the `Builder`, no intermediate `Map`) and `toJSONBytes()` (write). The seven registered claims are matched on raw key bytes; everything else is a custom claim. Do not "finish the migration" by annotating it. `toSerializableMap()`/`fromMap()` remain as public conveniences and are no longer on the encode/decode path.
- **Parse-time hardening is one object, with one default.** `JSONParserConfig` (nesting depth, number length, object members, array elements, `DuplicateKeyPolicy`) is stated once and consumed by `FetchLimits` (network fetches; it holds one `JSONParserConfig`), `JWTDecoder.Builder` (token parsing), and the `fromJSON` methods on `JWT`/`Header`/`JSONWebKey`/`OpenIDConnectConfiguration`, whose public forms use the default. `internal/JSONHardening.CONFIG` is the single source of that default — depth 16 and `DuplicateKeyPolicy.REJECT`, stricter than the JSON library's depth 64 / `KEEP_LAST`, because a repeated member name in a header or claim set is a parser-confusion vector. Both builders take the config as a customizer, `jsonParserConfig(Consumer<JSONParserConfig.Builder>)`, and build it through `JSONHardening.customize`, which starts from that default, so changing one limit keeps the rest. **Duplicate keys are always rejected**: `customize` refuses any other `DuplicateKeyPolicy`, and the `fromJSON` overloads that take a config are package-private, so no public path parses under `KEEP_FIRST` or `KEEP_LAST`. `ClaimsObserver` relies on this: it never has to clear a claim an earlier occurrence set. Add a `KEEP_LAST` option only when someone asks for it. **Any new parse entry point resolves to `JSONHardening.CONFIG` when the caller states nothing**; reaching for `JSONParserConfig.DEFAULT` silently opts into the looser general-purpose posture. Do not relax the default to match the library.
- **A wrong-typed registered field is an error, never a silent null.** The generated parsers reject a known key whose JSON type does not match its member (`{"issuer":42}`) with `JSONProcessingException`. `JWT` and `Header` report a wrong-typed registered claim or parameter as `InvalidJWTException` with the name in the message; `Header.fromJSON` gets there by re-reading the bytes through `fromMap` on the failure path only, so the hot path stays a single typed parse. The JWKS fetch reads the response through the generated `JWKSDocumentJSON` (`internal/JWKSDocument` is the `@JSON` envelope, `{"keys":[...]}`), so each key goes through the same generated parser as `JSONWebKey.fromJSON` and a wrong-typed parameter fails the fetch with `JWKSFetchException` (`PARSE`). `JSONWebKey.fromMap` remains as a public convenience off that path; it rejects wrong types with `IllegalArgumentException` and never coerces with `toString()`. `Header.fromJSON` additionally applies the RFC 7515 structural rules (`alg` required; `cty`/`jku`/`x5t`/`x5t#S256`/`x5u` strings; `jwk` a JSON object; `x5c` and `crit` shape), so it and `fromMap` enforce the same thing. Consumers still fail closed on an absent field (`discover` requires `issuer`/`jwks_uri`, `Verifiers.fromJWK` requires `kid`/`alg`/`kty`); keep it that way.
- **`JWT` and `Header` are immutable**, built via fluent `Builder` inner classes. Time claims (`exp`, `nbf`, `iat`) are `Instant`, not `ZonedDateTime`. `build()` on a builder returns a fresh instance; builders are reusable but not thread-safe.
- **`Signer` / `Verifier` are the two crypto interfaces.** `Signers.forHMAC` / `Signers.forAsymmetric` (and the `Verifiers` equivalents) are the recommended factories — the split exists so a private key passed to `forHMAC` (or a shared secret to `forAsymmetric`) is rejected with `IllegalArgumentException` at construction, preventing the wrong-key-wrong-family coercion class of vulnerability. Family-specific factories (`HMACSigner.newSHA256Signer`, `RSASigner.newSHA256Signer`, `ECVerifier.newVerifier`, `EdDSASigner`, `RSAPSSSigner`, etc.) still exist under `algorithm/{hmac,rsa,ec,ed}/`. Built signers/verifiers are thread-safe and reusable.
- **Decoding uses a `VerifierResolver`.** `VerifierResolver.of(verifier)` for a single key; `VerifierResolver.byKid(Map)` for a `kid`-indexed keyring. `JWTDecoder.builder().clockSkew(Duration).fixedTime(Instant).build()` configures clock skew and the decoder's notion of "now" (keep `fixedTime` test-only).
- **No `sun.*`, `com.sun.*`, or `jdk.internal.*` in production code.** X.509 generation and parsing go through our own `der/` package (`DerInputStream`, `DerOutputStream`, `DerValue`, `ObjectIdentifier`, `Tag`, `TagClass`). `X509.builder()` DER-encodes per RFC 5280 and hands the bytes back to the JDK `CertificateFactory` for the final parse. PEM decode/encode lives in `pem/`. The one exception is `com.sun.net.httpserver.HttpServer` used in **tests only**.
- **Zero-dep internals.** `internal/SHAKE256.java` provides SHAKE256 for Ed448 OIDC hashing (no BC required at runtime). `internal/CanonicalJSONWriter` implements RFC 7638 canonical JWK thumbprint. `internal/MessageSanitizer` controls what reaches exception messages (do not leak untrusted input into throw sites without running it through this).

### Package map (production)

```
org.lattejava.jwt                      core: JWT, Header, JWTEncoder, JWTDecoder, Signer/Verifier interfaces, Signers/Verifiers factories, Algorithm, exception hierarchy
org.lattejava.jwt.algorithm.{hmac,rsa,ec,ed,mldsa}   per-family Signer/Verifier implementations + Family helpers
org.lattejava.jwt.der                  DER encoder/decoder used by x509 and jwks
org.lattejava.jwt.pem                  PEM read/write (PKCS#8, SEC1, SPKI, X.509)
org.lattejava.jwt.jwks                 JSONWebKey, JWK parser/converter, JWKS endpoint retrieval
org.lattejava.jwt.x509                 X509.builder()
org.lattejava.jwt.oauth2               OpenID Connect discovery helpers
org.lattejava.jwt.internal             SHAKE256, canonical JSON, thumbprint, message sanitizer, key utilities,
                                       plus the JSON runtime the annotation processor emits (JSONParser, JSONWriter,
                                       observers) and the generated *JSON companions. Not exported.
org.lattejava.jwt.internal.internal     GENERATED. The companion of internal/JWKSDocument; a companion always lands in its
                                       type's .internal subpackage. Not exported.
org.lattejava.jwt.json                 GENERATED. JSONParserConfig + DuplicateKeyPolicy, emitted by the annotation
                                       processor into <module>.json and exported so FetchLimits/JWTDecoder can name
                                       them in public API. Do not hand-edit; edit them in the json project.
```

### Exception hierarchy

Top-level `JWTException` (unchecked) with specific subtypes (`InvalidJWTException`, `InvalidJWTSignatureException`, `JWTExpiredException`, `MissingVerifierException`, etc.). Per `specs/architecture.md` §11, exception messages use `[value]` delimiters for runtime values and never include untrusted input directly — funnel through `MessageSanitizer` first. Cause chaining is mandatory when wrapping — do not swallow the underlying exception.

## Code conventions

Project-specific conventions are in `.claude/rules/`:
- `java-code-conventions.md` — acronym casing (`JSONProcessor` not `JsonProcessor`), alphabetization rules, import ordering, class-member ordering, Javadoc style.
- `java-error-messages.md` — runtime values in exception/log messages use `[value]`, not `'value'` or `"value"`.
- `java-testing.md` — every test opens with a `// Use case:` comment, JSON in tests is written as text blocks, and what a feature needs before it counts as fully tested (validation, business logic, real code over mocks).

Follow all three without being asked. They are not advisory.

## Specs

`specs/` is not a scratchpad — see `specs/README.md` for the spec lifecycle. Only long-lived designs (architecture redesigns, cross-cutting features, security-relevant decisions) belong there. Short-term work goes in PR descriptions. When implementing against `specs/architecture.md`, treat it as authoritative; if the code and spec disagree, update the spec rather than quietly deviating.

## License headers

Two license regimes coexist: files derived from [fusionauth-jwt](https://github.com/FusionAuth/fusionauth-jwt) keep the Apache-2.0 header and original `@author`; brand-new files use the MIT SPDX header from `.claude/rules/java-copyright.md`. Do not rewrite an Apache-2.0 header to MIT on an inherited file — check `git log` if you're unsure which regime applies.
