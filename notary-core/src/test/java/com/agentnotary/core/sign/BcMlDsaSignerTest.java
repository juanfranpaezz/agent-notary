package com.agentnotary.core.sign;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * Proves ML-DSA-65 is REAL on this JDK/library combination (Java 21, BouncyCastle bcprov-jdk18on
 * 1.84, same version LedgerMind uses) — not asserted from a vendor doc, but actually exercised: key
 * generation, sign, verify-true and verify-false all run for real via the BC provider.
 */
class BcMlDsaSignerTest {

    @Test
    void signAndVerify_roundTrips() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        byte[] message = "agent-notary:acta:v0:deadbeef".getBytes(StandardCharsets.UTF_8);

        byte[] signature = signer.sign(message);

        assertTrue(signer.verify(message, signature, keyPair.getPublic().getEncoded()));
    }

    @Test
    void verify_tamperedMessage_returnsFalse() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        byte[] message = "agent-notary:acta:v0:deadbeef".getBytes(StandardCharsets.UTF_8);
        byte[] signature = signer.sign(message);

        byte[] tamperedMessage = "agent-notary:acta:v0:tampered".getBytes(StandardCharsets.UTF_8);

        assertFalse(signer.verify(tamperedMessage, signature, keyPair.getPublic().getEncoded()));
    }

    @Test
    void verify_wrongPublicKey_returnsFalse() {
        KeyPair signerKeyPair = BcMlDsaSigner.generateKeyPair();
        KeyPair otherKeyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(signerKeyPair);
        byte[] message = "agent-notary:acta:v0:deadbeef".getBytes(StandardCharsets.UTF_8);
        byte[] signature = signer.sign(message);

        assertFalse(signer.verify(message, signature, otherKeyPair.getPublic().getEncoded()));
    }

    @Test
    void algorithm_isMlDsa65() {
        BcMlDsaSigner signer = new BcMlDsaSigner(BcMlDsaSigner.generateKeyPair());
        assertEquals("ML-DSA-65", signer.algorithm());
    }

    @Test
    void publicKeyRoundTripsThroughEncodeDecode() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        var decoded = BcMlDsaSigner.decodePublicKey(keyPair.getPublic().getEncoded());
        assertArrayEquals(keyPair.getPublic().getEncoded(), decoded.getEncoded());
    }

    @Test
    void privateKeyRoundTripsAndCanStillSign() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        var decodedPrivate = BcMlDsaSigner.decodePrivateKey(keyPair.getPrivate().getEncoded());
        KeyPair reconstructed = new KeyPair(keyPair.getPublic(), decodedPrivate);
        BcMlDsaSigner signer = new BcMlDsaSigner(reconstructed);
        byte[] message = "round-trip".getBytes(StandardCharsets.UTF_8);
        byte[] signature = signer.sign(message);
        assertTrue(BcMlDsaSigner.verifyStatic(message, signature, keyPair.getPublic().getEncoded()));
    }
}
