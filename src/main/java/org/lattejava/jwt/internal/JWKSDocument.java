/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.util.*;

import org.lattejava.json.*;
import org.lattejava.jwt.jwks.*;

/**
 * The JWK Set document a JWKS endpoint serves (RFC 7517 §5): an object whose {@code keys} member is an array of JWKs.
 * It exists so a fetched response is read by the generated parser straight into typed {@link JSONWebKey} values, the
 * same way {@link JSONWebKey#fromJSON(byte[])} reads one key.
 *
 * <p>Other members of the document are ignored, as RFC 7517 §5 requires. {@code keys} is {@code null} when the document
 * omits it; the caller decides what that means.</p>
 *
 * @param keys the keys in document order, or {@code null} when the document has no {@code keys} member.
 * @author Daniel DeGroff
 */
@JSON
public record JWKSDocument(List<JSONWebKey> keys) {
}
