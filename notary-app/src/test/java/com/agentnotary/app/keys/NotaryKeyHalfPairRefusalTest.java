package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * KEY-CEREMONY-RUNSHEET-v0 open gap <b>OG-3</b>: "private key missing, public key still there -> a NEW
 * identity with no error". Until this change {@code NotaryKeyManager} loaded the pair only when BOTH
 * files existed and otherwise MINTED A NEW PAIR, overwriting whatever half was there. A private key
 * lost to a partial restore, a half-finished copy or an interrupted backup therefore gave the notary a
 * brand-new identity SILENTLY, and every acta signed before that moment would stop verifying against
 * the fingerprint read aloud in the ceremony - with nothing in the logs saying so except a line that
 * looks like a normal first start.
 *
 * <p>The rule now: a directory holding EXACTLY ONE half of the pair is an unresolved custody accident,
 * and the notary refuses to start. Minting is still automatic when the directory holds NEITHER file
 * (the ceremony's own first run, and every throwaway demo directory).
 *
 * <p>This test never reads, prints or asserts on key MATERIAL: it asserts on file existence, on the
 * public key fingerprint the manager already publishes, and on the refusal message.
 *
 * <p>NOTE on the two file deletions below: both are inside a JUnit {@code @TempDir} created by this
 * test, and they are the fixture - there is no way to reach the "exactly one half present" state
 * without producing it.
 */
class NotaryKeyHalfPairRefusalTest {

    private static final String PRIVATE_KEY_FILE = "notary-private.key";
    private static final String PUBLIC_KEY_FILE = "notary-public.pem";

    private static Path seedAKeyDirectory(Path tempDir) {
        Path keyDir = tempDir.resolve("keys");
        new NotaryKeyManager(keyDir.toString());
        return keyDir;
    }

    /** FIRES: the ceremony hazard itself - the private key is gone, the public key is still there. */
    @Test
    void privateKeyMissingWhilePublicKeyRemains_refusesToStart(@TempDir Path tempDir) throws IOException {
        Path keyDir = seedAKeyDirectory(tempDir);
        Files.delete(keyDir.resolve(PRIVATE_KEY_FILE));

        IllegalStateException refusal =
                assertThrows(IllegalStateException.class, () -> new NotaryKeyManager(keyDir.toString()));

        assertTrue(refusal.getMessage().contains(PRIVATE_KEY_FILE), refusal.getMessage());
        assertTrue(refusal.getMessage().contains(PUBLIC_KEY_FILE), refusal.getMessage());
        assertFalse(Files.exists(keyDir.resolve(PRIVATE_KEY_FILE)),
                "refusing must not have minted a replacement private key");
        assertTrue(Files.exists(keyDir.resolve(PUBLIC_KEY_FILE)),
                "and must not have overwritten the surviving half either");
    }

    /** FIRES: the mirror case - the public key is gone, the private key is still there. */
    @Test
    void publicKeyMissingWhilePrivateKeyRemains_refusesToStart(@TempDir Path tempDir) throws IOException {
        Path keyDir = seedAKeyDirectory(tempDir);
        Files.delete(keyDir.resolve(PUBLIC_KEY_FILE));

        IllegalStateException refusal =
                assertThrows(IllegalStateException.class, () -> new NotaryKeyManager(keyDir.toString()));

        assertTrue(refusal.getMessage().contains(PUBLIC_KEY_FILE), refusal.getMessage());
        assertTrue(Files.exists(keyDir.resolve(PRIVATE_KEY_FILE)),
                "refusing must not have overwritten the surviving private key");
    }

    /** DOES NOT FIRE: an EMPTY directory still mints a pair - the ceremony's own first run. */
    @Test
    void anEmptyDirectory_stillMintsAPair(@TempDir Path tempDir) {
        Path keyDir = tempDir.resolve("fresh");

        NotaryKeyManager manager = new NotaryKeyManager(keyDir.toString());

        assertTrue(Files.exists(keyDir.resolve(PRIVATE_KEY_FILE)));
        assertTrue(Files.exists(keyDir.resolve(PUBLIC_KEY_FILE)));
        assertEquals("ML-DSA-65", manager.signer().algorithm());
    }

    /** DOES NOT FIRE: a COMPLETE pair still loads, and loads the SAME identity. */
    @Test
    void aCompletePair_stillLoadsTheSameIdentity(@TempDir Path tempDir) {
        Path keyDir = seedAKeyDirectory(tempDir);
        String firstPublicKey = new NotaryKeyManager(keyDir.toString()).signer().publicKeyBase64();

        String secondPublicKey = new NotaryKeyManager(keyDir.toString()).signer().publicKeyBase64();

        assertEquals(firstPublicKey, secondPublicKey, "a complete pair must load, never re-key");
    }

    /** OG-1, the permissions half: the manager reports what hardening it actually achieved on THIS
     *  filesystem, and the report is never silence. The value is a description, never key material. */
    @Test
    void thePrivateKeyFileHardeningOutcome_isReportedNotAssumed(@TempDir Path tempDir) {
        Path keyDir = tempDir.resolve("keys");

        NotaryKeyManager manager = new NotaryKeyManager(keyDir.toString());

        String note = manager.privateKeyPermissionsNote();
        assertTrue(note != null && !note.isBlank(), "the hardening outcome must be stated, not assumed");
        assertTrue(note.startsWith("OWNER_ONLY") || note.startsWith("NOT_HARDENED"),
                "the note must be one of the two honest outcomes, and say which: " + note);
        assertFalse(note.contains(manager.signer().publicKeyBase64()),
                "the note must carry no key material of any kind");
    }
}
