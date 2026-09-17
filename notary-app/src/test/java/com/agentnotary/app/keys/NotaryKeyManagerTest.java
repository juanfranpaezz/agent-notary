package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * FAIL-CLOSED gate: proves both outcomes on the real constructor path (not a synthetic mock) — refuses
 * with a blank/missing directory, succeeds and persists with a real one, and reloads the SAME key
 * (not a fresh one) on a second construction against the same directory.
 */
class NotaryKeyManagerTest {

    @Test
    void construction_withBlankPath_failsClosed() {
        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> new NotaryKeyManager(""));
        assertTrue(ex.getMessage().contains(NotaryKeyManager.ENV_VAR), ex.getMessage());
    }

    @Test
    void construction_withNullPath_failsClosed() {
        assertThrows(IllegalStateException.class, () -> new NotaryKeyManager(null));
    }

    @Test
    void construction_withRealDirectory_generatesAndPersistsKeyFiles(@TempDir Path tempDir) {
        Path keyDir = tempDir.resolve("keys");
        NotaryKeyManager manager = new NotaryKeyManager(keyDir.toString());

        assertTrue(Files.exists(keyDir.resolve("notary-private.key")));
        assertTrue(Files.exists(keyDir.resolve("notary-public.pem")));
        assertEquals("ML-DSA-65", manager.signer().algorithm());
    }

    @Test
    void secondConstruction_sameDirectory_loadsSameKeyInsteadOfRegenerating(@TempDir Path tempDir) {
        Path keyDir = tempDir.resolve("keys");
        NotaryKeyManager first = new NotaryKeyManager(keyDir.toString());
        String firstPublicKey = first.signer().publicKeyBase64();

        NotaryKeyManager second = new NotaryKeyManager(keyDir.toString());

        assertEquals(firstPublicKey, second.signer().publicKeyBase64(),
                "a second construction against the same directory must LOAD the existing key, not regenerate one");
    }

    @Test
    void signAndVerify_roundTripsThroughTheLoadedKey(@TempDir Path tempDir) {
        Path keyDir = tempDir.resolve("keys");
        NotaryKeyManager manager = new NotaryKeyManager(keyDir.toString());
        byte[] message = "acta-hash-under-test".getBytes(java.nio.charset.StandardCharsets.UTF_8);

        byte[] signature = manager.signer().sign(message);

        assertTrue(manager.signer().verify(message, signature,
                java.util.Base64.getDecoder().decode(manager.signer().publicKeyBase64())));
    }

    @Test
    void notarySignerInterface_exposesNoPrivateKeyGetter(@TempDir Path tempDir) {
        // The encapsulation boundary the rest of the app actually relies on: NotaryKeyManager.signer()
        // is typed as NotarySigner, whose only public surface is algorithm()/publicKeyBase64()/sign()/
        // verify() -- there is no getPrivateKey()-shaped method on that interface to even accidentally
        // call from a log statement. (The concrete BcMlDsaSigner class ALSO exposes a static
        // decodePrivateKey(byte[]) utility -- a decoder for bytes the CALLER already has, not a getter
        // on an instance's own key -- which is why this checks the interface, the real boundary.)
        Path keyDir = tempDir.resolve("keys");
        NotaryKeyManager manager = new NotaryKeyManager(keyDir.toString());
        assertTrue(manager.signer() instanceof com.agentnotary.core.sign.NotarySigner);
        long interfaceMethodsThatCouldExposePrivateKey = java.util.Arrays.stream(
                        com.agentnotary.core.sign.NotarySigner.class.getMethods())
                .filter(m -> m.getName().toLowerCase().contains("private"))
                .count();
        assertEquals(0, interfaceMethodsThatCouldExposePrivateKey);
    }
}
