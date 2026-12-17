/*
 * Copyright (c) 2026 The Latte Project
 * SPDX-License-Identifier: MIT
 */

package org.lattejava.jwt.internal;

import java.io.*;
import java.math.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.concurrent.*;

import org.lattejava.jwt.internal.der.*;

/**
 * ML-DSA (FIPS 204) key helpers shared by the signer/verifier, PEM, and JWK code paths. The JDK exposes ML-DSA keys
 * only as opaque {@link Key} instances, so the raw public key, the private key seed, and the parameter set are read
 * from (and written to) the X.509 SubjectPublicKeyInfo and PKCS#8 encodings defined by RFC 9881 using the library's own
 * DER code.
 *
 * <p>The private key is carried as the 32-byte {@code ML-DSA.KeyGen} seed (FIPS 204 Algorithm 1, the value
 * {@code xi}), which is the only private key form RFC 9964 permits in a JWK and the RFC 9881 recommended PKCS#8 form.
 * The public key is derived from the seed by running the provider's own {@code ML-DSA.KeyGen} with the seed supplied
 * as its randomness, so the key generation itself is always performed by the JCA provider rather than by this
 * library.</p>
 *
 * @author Daniel DeGroff
 */
public final class MLDSAKeys {
  /**
   * The length in bytes of an ML-DSA private key seed (FIPS 204 §5.1, RFC 9964 §4).
   */
  public static final int SEED_LENGTH = 32;
  private static final Map<String, ParameterSet> BY_NAME;
  private static final Map<String, ParameterSet> BY_OID;
  private static final Set<String> VERIFIED_PROVIDERS = ConcurrentHashMap.newKeySet();

  static {
    // Sizes per FIPS 204 Table 2; OIDs per RFC 9881 §2. The last value is the SHA-256 of the raw public key that
    // ML-DSA.KeyGen produces from the all-zero seed. The ML-DSA-44 and ML-DSA-65 values match the RFC 9964 Appendix A.1
    // JWK examples, and the ML-DSA-87 value matches the RFC 9964 Appendix A.1 COSE example's key thumbprint.
    List<ParameterSet> all = List.of(
        new ParameterSet("ML-DSA-44", ObjectIdentifier.ML_DSA_44, 1312, 2420,
            "eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1"),
        new ParameterSet("ML-DSA-65", ObjectIdentifier.ML_DSA_65, 1952, 3309,
            "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911"),
        new ParameterSet("ML-DSA-87", ObjectIdentifier.ML_DSA_87, 2592, 4627,
            "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa")
    );
    Map<String, ParameterSet> byName = new HashMap<>();
    Map<String, ParameterSet> byOID = new HashMap<>();
    for (ParameterSet set : all) {
      byName.put(set.name(), set);
      byOID.put(set.oid(), set);
    }
    BY_NAME = Collections.unmodifiableMap(byName);
    BY_OID = Collections.unmodifiableMap(byOID);
  }

  private MLDSAKeys() {
  }

  /**
   * Derive the public key for an ML-DSA private key seed by running the provider's {@code ML-DSA.KeyGen} with the seed
   * supplied as its only randomness. FIPS 204 Algorithm 1 draws exactly one 32-byte value from the RBG and hands it to
   * {@code ML-DSA.KeyGen_internal}, so the result is the deterministic key pair for that seed.
   *
   * <p>The supplied {@link SecureRandom} refuses any request other than a single 32-byte read, including
   * {@code generateSeed}, {@code reseed}, and {@code setSeed}, and the method fails if the provider never asks for
   * randomness. Either case means the provider is not running FIPS 204 Algorithm 1 as specified, and a public key
   * produced that way would not belong to the seed. Before a provider's key generator is trusted for the first time, it
   * must also reproduce the known public key for the all-zero seed of every parameter set.</p>
   *
   * @param parameterSet the parameter set name, e.g. {@code "ML-DSA-65"}
   * @param seed         the 32-byte private key seed
   * @return the public key matching the seed
   * @throws IllegalArgumentException if the parameter set is unknown or the seed is not 32 bytes
   * @throws IllegalStateException    if the provider does not consume the seed exactly as FIPS 204 Algorithm 1 does, or
   *                                  fails the known-answer test
   */
  public static PublicKey derivePublicKey(String parameterSet, byte[] seed) {
    ParameterSet set = requireParameterSet(parameterSet);
    Objects.requireNonNull(seed, "seed");
    if (seed.length != SEED_LENGTH) {
      throw new IllegalArgumentException("Expected an ML-DSA seed of [" + SEED_LENGTH + "] bytes but found [" + seed.length + "]");
    }

    KeyPairGenerator generator;
    try {
      generator = KeyPairGenerator.getInstance(set.name());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("Unable to derive the public key for [" + set.name() + "]", e);
    }

    requireKnownAnswers(generator.getProvider());
    return generate(generator, set, seed);
  }

  /**
   * Derive the public key for an ML-DSA private key seed using a specific provider's key generator, with the same seed
   * and known-answer checks as {@link #derivePublicKey(String, byte[])}.
   *
   * @param parameterSet the parameter set name, e.g. {@code "ML-DSA-65"}
   * @param seed         the 32-byte private key seed
   * @param provider     the provider whose ML-DSA key generator to use
   * @return the public key matching the seed
   * @throws IllegalArgumentException if the parameter set is unknown or the seed is not 32 bytes
   * @throws IllegalStateException    if the provider has no generator for the parameter set, does not consume the seed
   *                                  exactly as FIPS 204 Algorithm 1 does, or fails the known-answer test
   */
  public static PublicKey derivePublicKey(String parameterSet, byte[] seed, Provider provider) {
    ParameterSet set = requireParameterSet(parameterSet);
    Objects.requireNonNull(seed, "seed");
    Objects.requireNonNull(provider, "provider");
    if (seed.length != SEED_LENGTH) {
      throw new IllegalArgumentException("Expected an ML-DSA seed of [" + SEED_LENGTH + "] bytes but found [" + seed.length + "]");
    }

    KeyPairGenerator generator;
    try {
      generator = KeyPairGenerator.getInstance(set.name(), provider);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("The [" + provider.getName() + "] provider does not support [" + set.name() + "] key generation", e);
    }

    requireKnownAnswers(provider);
    return generate(generator, set, seed);
  }

  /**
   * @param name a parameter set name
   * @return true if {@code name} is one of {@code ML-DSA-44}, {@code ML-DSA-65}, or {@code ML-DSA-87}
   */
  public static boolean isParameterSet(String name) {
    return name != null && BY_NAME.containsKey(name);
  }

  /**
   * Identify the ML-DSA parameter set of a key. The provider-reported {@link NamedParameterSpec} is consulted first; if
   * the provider reports none, the algorithm OID is read from the key's X.509 or PKCS#8 encoding.
   *
   * @param key the key
   * @return the parameter set name ({@code "ML-DSA-44"}, {@code "ML-DSA-65"}, or {@code "ML-DSA-87"}), or {@code null}
   *     if {@code key} is not an ML-DSA key
   */
  public static String parameterSetName(Key key) {
    if (key == null) {
      return null;
    }

    if (key instanceof AsymmetricKey asymmetricKey &&
        asymmetricKey.getParams() instanceof NamedParameterSpec spec &&
        BY_NAME.containsKey(spec.getName())) {
      return spec.getName();
    }

    byte[] encoded = key.getEncoded();
    if (encoded == null) {
      return null;
    }

    try {
      DerValue[] sequence = new DerInputStream(encoded).getSequence();
      // SubjectPublicKeyInfo: [AlgorithmIdentifier, BIT STRING]; PrivateKeyInfo: [INTEGER, AlgorithmIdentifier, ...]
      int index = key instanceof PrivateKey ? 1 : 0;
      if (sequence.length <= index || !sequence[index].tag.is(Tag.Sequence)) {
        return null;
      }
      ParameterSet set = BY_OID.get(new DerInputStream(sequence[index]).getOID().decode());
      return set == null ? null : set.name();
    } catch (IOException e) {
      return null;
    }
  }

  /**
   * Build an ML-DSA private key from its 32-byte seed by wrapping it in the RFC 9881 seed-only PKCS#8 encoding and
   * handing it to the provider's {@link KeyFactory}.
   *
   * @param parameterSet the parameter set name
   * @param seed         the 32-byte private key seed
   * @return the private key
   * @throws IllegalArgumentException if the parameter set is unknown, the seed is not 32 bytes, or the provider rejects
   *                                  the key
   */
  public static PrivateKey privateKeyFromSeed(String parameterSet, byte[] seed) {
    ParameterSet set = requireParameterSet(parameterSet);
    Objects.requireNonNull(seed, "seed");
    if (seed.length != SEED_LENGTH) {
      throw new IllegalArgumentException("Expected an ML-DSA seed of [" + SEED_LENGTH + "] bytes but found [" + seed.length + "]");
    }

    byte[] choice = null;
    byte[] pkcs8 = null;
    try {
      // OneAsymmetricKey ::= SEQUENCE { version INTEGER (0), privateKeyAlgorithm AlgorithmIdentifier, privateKey OCTET STRING }
      // where privateKey wraps the ML-DSA-PrivateKey CHOICE, here the seed alternative: seed [0] IMPLICIT OCTET STRING (SIZE (32))
      choice = new DerOutputStream()
          .writeValue(new DerValue(0x80, seed))
          .toByteArray();
      pkcs8 = new DerOutputStream()
          .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
              .writeValue(new DerValue(BigInteger.ZERO))
              .writeValue(algorithmIdentifier(set))
              .writeValue(new DerValue(Tag.OctetString, choice))))
          .toByteArray();
      return KeyFactory.getInstance("ML-DSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    } catch (IOException | InvalidKeySpecException | NoSuchAlgorithmException e) {
      throw new IllegalArgumentException("Unable to build an [" + set.name() + "] private key from the seed", e);
    } finally {
      // The seed is copied into both buffers; the provider's key keeps its own copy.
      if (choice != null) {
        Arrays.fill(choice, (byte) 0);
      }
      if (pkcs8 != null) {
        Arrays.fill(pkcs8, (byte) 0);
      }
    }
  }

  /**
   * Build an ML-DSA public key from its raw FIPS 204 encoding by wrapping it in an RFC 9881 SubjectPublicKeyInfo and
   * handing it to the provider's {@link KeyFactory}.
   *
   * @param parameterSet the parameter set name
   * @param publicKey    the raw public key bytes
   * @return the public key
   * @throws IllegalArgumentException if the parameter set is unknown, the length is wrong for the parameter set, or the
   *                                  provider rejects the key
   */
  public static PublicKey publicKeyFromRaw(String parameterSet, byte[] publicKey) {
    ParameterSet set = requireParameterSet(parameterSet);
    Objects.requireNonNull(publicKey, "publicKey");
    if (publicKey.length != set.publicKeyLength()) {
      throw new IllegalArgumentException("Expected an [" + set.name() + "] public key of [" + set.publicKeyLength() + "] bytes but found [" + publicKey.length + "]");
    }

    try {
      byte[] bitString = new byte[publicKey.length + 1];
      System.arraycopy(publicKey, 0, bitString, 1, publicKey.length);
      byte[] spki = new DerOutputStream()
          .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
              .writeValue(algorithmIdentifier(set))
              .writeValue(new DerValue(Tag.BitString, bitString))))
          .toByteArray();
      return KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki));
    } catch (IOException | InvalidKeySpecException | NoSuchAlgorithmException e) {
      throw new IllegalArgumentException("Unable to build an [" + set.name() + "] public key", e);
    }
  }

  /**
   * Read the raw FIPS 204 public key bytes out of an ML-DSA public key's SubjectPublicKeyInfo encoding.
   *
   * @param publicKey the ML-DSA public key
   * @return the raw public key bytes
   * @throws IllegalArgumentException if the key is not an ML-DSA public key or cannot be encoded
   */
  public static byte[] rawPublicKey(PublicKey publicKey) {
    Objects.requireNonNull(publicKey, "publicKey");
    ParameterSet set = requireParameterSet(parameterSetName(publicKey));
    byte[] encoded = publicKey.getEncoded();
    if (encoded == null) {
      throw new IllegalArgumentException("The [" + set.name() + "] public key does not support encoding");
    }

    try {
      DerValue[] sequence = new DerInputStream(encoded).getSequence();
      if (sequence.length != 2 || !sequence[1].tag.is(Tag.BitString)) {
        throw new IllegalArgumentException("Expected an X.509 SubjectPublicKeyInfo for the [" + set.name() + "] public key");
      }
      byte[] raw = sequence[1].getBitStringBytes();
      if (raw.length != set.publicKeyLength()) {
        throw new IllegalArgumentException("Expected an [" + set.name() + "] public key of [" + set.publicKeyLength() + "] bytes but found [" + raw.length + "]");
      }
      return raw;
    } catch (IOException e) {
      throw new IllegalArgumentException("Unable to read the [" + set.name() + "] public key encoding", e);
    }
  }

  /**
   * Read the 32-byte seed out of an ML-DSA private key's PKCS#8 encoding. RFC 9881 §6 defines three encodings of the
   * private key; the {@code seed} and {@code both} forms carry the seed, the {@code expandedKey} form does not. The
   * expanded key is derived from the seed by a one-way function, so the seed cannot be recovered from it.
   *
   * @param privateKey the ML-DSA private key
   * @return the seed, or {@code null} if the key was encoded without one ({@code expandedKey} form) or the provider
   *     does not expose the key's encoding
   * @throws IllegalArgumentException if the key is not an ML-DSA private key or its encoding is malformed
   */
  public static byte[] seed(PrivateKey privateKey) {
    Objects.requireNonNull(privateKey, "privateKey");
    ParameterSet set = requireParameterSet(parameterSetName(privateKey));
    byte[] encoded = privateKey.getEncoded();
    if (encoded == null) {
      return null;
    }

    try {
      DerValue[] sequence = new DerInputStream(encoded).getSequence();
      if (sequence.length < 3 || !sequence[2].tag.is(Tag.OctetString)) {
        throw new IllegalArgumentException("Expected a PKCS#8 PrivateKeyInfo for the [" + set.name() + "] private key");
      }

      DerInputStream privateKeyStream = new DerInputStream(sequence[2].toByteArray());
      DerValue choice = privateKeyStream.readDerValue();
      if (privateKeyStream.data.available() != 0) {
        throw new IllegalArgumentException("Unexpected trailing data after the [" + set.name() + "] private key");
      }

      // Compare the full tag byte: the CHOICE alternatives differ only in class and constructed bits.
      byte[] seed;
      if (choice.tag.rawByte == (byte) 0x80) {
        // seed [0] IMPLICIT OCTET STRING
        seed = choice.toByteArray();
      } else if (choice.tag.rawByte == (byte) 0x30) {
        // both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
        DerValue[] both = new DerInputStream(new DerOutputStream().writeValue(choice).toByteArray()).getSequence();
        if (both.length != 2 || both[0].tag.rawByte != (byte) 0x04 || both[1].tag.rawByte != (byte) 0x04) {
          throw new IllegalArgumentException("Expected the [both] form of the [" + set.name() + "] private key to be [OCTET STRING, OCTET STRING]");
        }
        seed = both[0].toByteArray();
      } else if (choice.tag.rawByte == (byte) 0x04) {
        // expandedKey OCTET STRING
        return null;
      } else {
        throw new IllegalArgumentException("Unexpected [" + set.name() + "] private key encoding tag [" + choice.tag + "]");
      }

      if (seed.length != SEED_LENGTH) {
        throw new IllegalArgumentException("Expected an ML-DSA seed of [" + SEED_LENGTH + "] bytes but found [" + seed.length + "]");
      }
      return seed;
    } catch (IOException e) {
      throw new IllegalArgumentException("Unable to read the [" + set.name() + "] private key encoding", e);
    }
  }

  /**
   * @param parameterSet the parameter set name
   * @return the length in bytes of a signature for the parameter set (FIPS 204 Table 2)
   * @throws IllegalArgumentException if the parameter set is unknown
   */
  public static int signatureLength(String parameterSet) {
    return requireParameterSet(parameterSet).signatureLength();
  }

  private static DerValue algorithmIdentifier(ParameterSet set) {
    // AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER } -- parameters MUST be absent (RFC 9881 §2)
    try {
      return new DerValue(Tag.Sequence, new DerOutputStream()
          .writeValue(new DerValue(Tag.ObjectIdentifier, ObjectIdentifier.encode(set.oid()))));
    } catch (DerEncodingException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Run one key generation with the seed as the generator's only randomness, and confirm the generator read it exactly
   * once.
   */
  private static PublicKey generate(KeyPairGenerator generator, ParameterSet set, byte[] seed) {
    SeedSpi spi = new SeedSpi(seed);
    try {
      // SecureRandom's SPI constructor is protected; the anonymous subclass routes every SecureRandom method to the SPI.
      generator.initialize(new NamedParameterSpec(set.name()), new SecureRandom(spi, null) {
      });
      PublicKey publicKey = generator.generateKeyPair().getPublic();
      if (spi.reads != 1) {
        throw new IllegalStateException("Expected the ML-DSA key generator to read the seed exactly once but it read [" + spi.reads + "] times");
      }
      return publicKey;
    } catch (InvalidAlgorithmParameterException e) {
      throw new IllegalStateException("Unable to derive the public key for [" + set.name() + "]", e);
    } finally {
      spi.clear();
    }
  }

  /**
   * Confirm, once per provider, that the provider's key generator reproduces the known public key for the all-zero seed
   * of every parameter set. A provider that reads the seed but does not run FIPS 204 ML-DSA.KeyGen_internal on it, such
   * as one built on a draft of the standard, fails here instead of producing public keys that do not match their seeds.
   */
  private static void requireKnownAnswers(Provider provider) {
    if (VERIFIED_PROVIDERS.contains(provider.getName())) {
      return;
    }

    for (ParameterSet set : BY_NAME.values()) {
      byte[] digest;
      try {
        PublicKey publicKey = generate(KeyPairGenerator.getInstance(set.name(), provider), set, new byte[SEED_LENGTH]);
        digest = MessageDigest.getInstance("SHA-256").digest(rawPublicKey(publicKey));
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException("The [" + provider.getName() + "] provider does not support [" + set.name() + "] key generation", e);
      }

      if (!MessageDigest.isEqual(digest, HexFormat.of().parseHex(set.zeroSeedPublicKeySHA256()))) {
        throw new IllegalStateException("The [" + provider.getName() + "] ML-DSA key generator failed the [" + set.name() + "] known-answer test");
      }
    }

    VERIFIED_PROVIDERS.add(provider.getName());
  }

  private static ParameterSet requireParameterSet(String name) {
    ParameterSet set = name == null ? null : BY_NAME.get(name);
    if (set == null) {
      throw new IllegalArgumentException("Expected an ML-DSA parameter set [ML-DSA-44], [ML-DSA-65], or [ML-DSA-87] but found [" + MessageSanitizer.forMessage(name) + "]");
    }
    return set;
  }

  private record ParameterSet(String name, String oid, int publicKeyLength, int signatureLength,
                              String zeroSeedPublicKeySHA256) {
  }

  /**
   * A {@link SecureRandomSpi} that returns the supplied seed for a single 32-byte request and refuses everything else,
   * including {@code generateSeed}, {@code reseed}, and {@code setSeed}, so no other source of randomness can reach the
   * key generator.
   */
  private static final class SeedSpi extends SecureRandomSpi {
    private final byte[] seed;
    private int reads;

    private SeedSpi(byte[] seed) {
      this.seed = seed.clone();
    }

    @Override
    protected byte[] engineGenerateSeed(int numBytes) {
      throw new IllegalStateException("Expected only a single request for the ML-DSA seed but found a request for [" + numBytes + "] seed bytes");
    }

    @Override
    protected void engineNextBytes(byte[] bytes) {
      if (reads > 0 || bytes.length != seed.length) {
        throw new IllegalStateException("Expected a single request for [" + seed.length + "] bytes of randomness but found a request for [" + bytes.length + "] bytes after [" + reads + "] prior requests");
      }
      reads++;
      System.arraycopy(seed, 0, bytes, 0, seed.length);
    }

    @Override
    protected void engineSetSeed(byte[] seed) {
      throw new IllegalStateException("Expected only a single request for the ML-DSA seed but found an attempt to reseed");
    }

    private void clear() {
      Arrays.fill(seed, (byte) 0);
    }
  }
}
