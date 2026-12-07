/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import org.lattejava.jwt.json.DuplicateKeyPolicy;
import org.lattejava.jwt.json.JSONParserConfig;

/**
 * The parse-time caps this library applies when the caller states none. Every entry point that parses JSON without an
 * explicit {@link JSONParserConfig} resolves to {@link #CONFIG}, so the hardening posture is stated once rather than
 * re-derived per call site.
 */
public final class JSONHardening {
  /**
   * Deliberately stricter than {@link JSONParserConfig#DEFAULT} on two counts.
   *
   * <p>Nesting depth is 16 rather than 64: JWT headers, claim sets, JWKs, and discovery documents are shallow, and
   * nothing legitimate on those wires needs more.
   *
   * <p>Duplicate keys are {@link DuplicateKeyPolicy#REJECT} rather than {@code KEEP_LAST}. The JSON library's default
   * matches what mainstream parsers do, which is the right default for general-purpose JSON; it is the wrong one
   * here. A repeated member name is a parser-confusion vector on every document this library reads -- two
   * implementations that disagree about which {@code alg} or {@code kid} wins can be made to disagree about which
   * key verifies a token. Rejecting outright is the only resolution that cannot be gamed.
   */
  public static final JSONParserConfig CONFIG = builder().build();

  private JSONHardening() {
  }

  /**
   * A new builder already set to this library's defaults. Callers that change one cap start here, so the rest keep
   * the hardened values instead of falling back to the JSON library's own.
   */
  public static JSONParserConfig.Builder builder() {
    return JSONParserConfig.builder()
                           .duplicateKeyPolicy(DuplicateKeyPolicy.REJECT)
                           .maxNestingDepth(16);
  }
}
