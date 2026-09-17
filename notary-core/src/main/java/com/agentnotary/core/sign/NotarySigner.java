package com.agentnotary.core.sign;

/**
 * Crypto-agile signer interface (pattern lifted from LedgerMind's {@code JournalSigner}, same author:
 * see {@code C:\me\MCPs finance 1\ledgermind\src\main\java\com\ledgermind\ledger\JournalSigner.java}).
 * The v1 implementation ({@link BcMlDsaSigner}) is ML-DSA (FIPS 204, post-quantum); the interface
 * allows rotating to a hybrid or a different scheme without touching the domain.
 *
 * <p>Honesty of scope, same as LedgerMind: {@code verify} proves message integrity against the supplied
 * public key, not signer authenticity — that requires an external trust anchor (a pinned key, an HSM,
 * or a transparency log), which is Phase 2/3 work, not beta-1.
 */
public interface NotarySigner {

    /** The signature algorithm name, persisted alongside every signature it produces. */
    String algorithm();

    /** The current PUBLIC key, base64 of its X.509 encoding. Never logs or exposes the private key. */
    String publicKeyBase64();

    /** Signs the given bytes and returns the raw signature bytes. */
    byte[] sign(byte[] message);

    /** Verifies a signature against a message using an explicit X.509-encoded public key. */
    boolean verify(byte[] message, byte[] signature, byte[] publicKeyX509Encoded);
}
