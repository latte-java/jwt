/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.io.*;
import java.util.*;
import java.util.function.*;

import org.lattejava.jwt.FetchLimits;
import org.lattejava.jwt.json.JSONParserConfig;

/**
 * The one place this library crosses into the JSON runtime that the {@code org.lattejava:json} annotation processor
 * emits into this package. Not part of the public API; module-system encapsulation prevents access from outside this
 * module (the {@code org.lattejava.jwt.internal} package is not exported in {@code module-info.java}).
 *
 * <p>The emitted runtime throws its own {@link JSONProcessingException}, a copy that lives in this unexported package
 * and that a caller can neither name nor catch as a {@code JWTException}. Every method here translates it to the
 * public {@link org.lattejava.jwt.JSONProcessingException}, which is the single failure surface.</p>
 */
public final class JSONBridge {
  private JSONBridge() {
  }

  /**
   * Read {@code is} fully into a byte array. The caller has already wrapped the stream with the per-hop
   * response-byte cap, so this is bounded by that wrapper rather than by anything here.
   *
   * @param is the input stream to drain; the caller retains ownership and is responsible for closing it.
   * @throws org.lattejava.jwt.JSONProcessingException if the stream raises an {@link IOException} while being
   *                                                   drained.
   */
  public static byte[] drain(InputStream is) {
    try {
      return is.readAllBytes();
    } catch (IOException e) {
      throw new org.lattejava.jwt.JSONProcessingException("Failed to read response stream", e);
    }
  }

  /**
   * As {@link #parse(byte[], JSONParserConfig)}, under this library's default caps ({@link JSONHardening#CONFIG}).
   */
  public static Map<String, Object> parse(byte[] json) {
    return parse(json, JSONHardening.CONFIG);
  }

  /**
   * Parses {@code json} as a top-level JSON object into its natural Java shapes: {@code LinkedHashMap},
   * {@code ArrayList}, {@code String}, {@code Boolean}, {@code Long} or {@code BigInteger}, and {@code BigDecimal}.
   *
   * @throws org.lattejava.jwt.JSONProcessingException if the bytes are not a JSON object or exceed a cap.
   */
  public static Map<String, Object> parse(byte[] json, JSONParserConfig config) {
    return parse(json, config, new AnyObjectObserver());
  }

  /**
   * Parses {@code json} as a top-level JSON object into {@code observer} under the caps in {@code config}. An
   * exception the observer itself throws propagates unchanged.
   *
   * @throws org.lattejava.jwt.JSONProcessingException if the bytes are not a JSON object or exceed a cap.
   */
  public static <T> T parse(byte[] json, JSONParserConfig config, JSONObserver<T> observer) {
    try {
      return new JSONParser(config).parse(json, observer);
    } catch (JSONProcessingException e) {
      throw translate(e);
    }
  }

  /**
   * Read {@code is} fully and parse the bytes as a top-level JSON object subject to the parser caps in {@code limits}.
   *
   * @param is     the input stream to drain; the caller retains ownership and is responsible for closing it.
   * @param limits the hardening caps to apply during parsing.
   * @return the parsed top-level JSON object.
   * @throws org.lattejava.jwt.JSONProcessingException if the bytes do not parse as a JSON object, if any cap is
   *                                                   exceeded, or if the input stream raises an
   *                                                   {@link IOException} while being drained.
   */
  public static Map<String, Object> parse(InputStream is, FetchLimits limits) {
    return parse(drain(is), limits.jsonParserConfig());
  }

  /**
   * Converts the emitted runtime's exception to the public one. The message can quote attacker-supplied key names, so
   * it goes through {@link MessageSanitizer}.
   */
  public static org.lattejava.jwt.JSONProcessingException translate(JSONProcessingException e) {
    return new org.lattejava.jwt.JSONProcessingException(MessageSanitizer.forMessage(e.getMessage()), e);
  }

  /**
   * Runs a write through a generated companion, translating the emitted runtime's exception to the public one. Every
   * call into a companion's {@code toJSON} goes through here.
   */
  public static <T> T write(Supplier<T> write) {
    try {
      return write.get();
    } catch (JSONProcessingException e) {
      throw translate(e);
    }
  }

  /**
   * Serializes {@code map} as a JSON object, omitting members whose value is {@code null}.
   *
   * @throws org.lattejava.jwt.JSONProcessingException if a value is not a JSON-natural type.
   */
  public static String write(Map<String, Object> map) {
    JSONWriter w = JSONWriter.acquire(true);
    try {
      w.beginObject();
      for (Map.Entry<String, Object> e : map.entrySet()) {
        w.any(e.getKey(), e.getValue());
      }
      w.endObject();
      return w.finishString();
    } catch (JSONProcessingException e) {
      throw translate(e);
    } finally {
      w.release();
    }
  }
}
