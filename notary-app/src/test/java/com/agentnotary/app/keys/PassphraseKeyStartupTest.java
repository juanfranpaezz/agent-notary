package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

/**
 * The key manager's startup contract with an encrypted key file, on the real constructor, with the
 * passphrase and the plaintext opt-in passed EXPLICITLY (the surefire JVM carries the opt-in in its
 * environment, so these tests never rely on it). Passphrases are random per run.
 */
class PassphraseKeyStartupTest {

    private static String randomPassphrase() {
        return "startup-test-" + UUID.randomUUID();
    }

    private static KeyPassphraseSource fixed(String passphrase) {
        return confirm -> passphrase.toCharArray();
    }

    private static final KeyPassphraseSource NONE = confirm -> null;

    private static String privateFile(Path dir) throws Exception {
        return Files.readString(dir.resolve("notary-private.key"), StandardCharsets.UTF_8);
    }

    @Test
    void rightPassphrase_mintsEncrypted_thenReloadsTheSameKey_andSignsUnderThePublishedPem(@TempDir Path tmp)
            throws Exception {
        Path dir = tmp.resolve("keys");
        String passphrase = randomPassphrase();

        NotaryKeyManager minted = new NotaryKeyManager(dir.toString(), fixed(passphrase), false);
        assertTrue(minted.privateKeyEncrypted());
        assertTrue(privateFile(dir).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));

        NotaryKeyManager reloaded = new NotaryKeyManager(dir.toString(), fixed(passphrase), false);
        assertEquals(minted.signer().publicKeyBase64(), reloaded.signer().publicKeyBase64());
        byte[] message = "acta-hash-under-test".getBytes(StandardCharsets.UTF_8);
        byte[] pemX509 = PublicKeyPemCodec.decode(
                Files.readString(dir.resolve("notary-public.pem"), StandardCharsets.UTF_8)).x509Encoded();
        assertTrue(BcMlDsaSigner.verifyStatic(message, reloaded.signer().sign(message), pemX509));
        assertFalse(privateFile(dir).contains(passphrase));
    }

    @Test
    void wrongPassphrase_refusesToStart_andTheMessageCarriesNeitherPassphrase(@TempDir Path tmp) {
        Path dir = tmp.resolve("keys");
        String right = randomPassphrase();
        String wrong = randomPassphrase();
        new NotaryKeyManager(dir.toString(), fixed(right), false);

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), fixed(wrong), false));

        assertTrue(ex.getMessage().startsWith("Refusing to start"), ex.getMessage());
        assertTrue(ex.getMessage().contains("did not decrypt"), ex.getMessage());
        assertFalse(ex.getMessage().contains(right));
        assertFalse(ex.getMessage().contains(wrong));
    }

    @Test
    void encryptedFile_withNoPassphrase_refuses_evenWithThePlaintextOptInOn(@TempDir Path tmp) {
        Path dir = tmp.resolve("keys");
        new NotaryKeyManager(dir.toString(), fixed(randomPassphrase()), false);

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), NONE, true));

        assertTrue(ex.getMessage().contains("is ENCRYPTED and no passphrase was given"), ex.getMessage());
    }

    @Test
    void plaintextFile_withoutOptIn_refuses_andNamesTheMigrationCommand(@TempDir Path tmp) throws Exception {
        Path dir = tmp.resolve("keys");
        new NotaryKeyManager(dir.toString(), NONE, true);
        String before = privateFile(dir);

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), NONE, false));

        assertTrue(ex.getMessage().contains("is NOT encrypted"), ex.getMessage());
        assertTrue(ex.getMessage().contains(EncryptKeyFileCommand.NAME), ex.getMessage());
        assertTrue(ex.getMessage().contains(NotaryKeyManager.ALLOW_PLAINTEXT_ENV_VAR), ex.getMessage());
        assertEquals(before, privateFile(dir), "a refusal must not touch the key file");
    }

    @Test
    void plaintextFile_withOptIn_loads_andLogsExactlyOneWarning(@TempDir Path tmp) {
        Path dir = tmp.resolve("keys");
        NotaryKeyManager first = new NotaryKeyManager(dir.toString(), NONE, true);
        assertFalse(first.privateKeyEncrypted());

        Logger logger = (Logger) LoggerFactory.getLogger(NotaryKeyManager.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            NotaryKeyManager second = new NotaryKeyManager(dir.toString(), NONE, true);
            assertEquals(first.signer().publicKeyBase64(), second.signer().publicKeyBase64());
        } finally {
            logger.detachAppender(appender);
        }
        long warnings = appender.list.stream()
                .filter(e -> e.getLevel() == Level.WARN && e.getFormattedMessage().contains("UNENCRYPTED"))
                .count();
        assertEquals(1, warnings, "the plaintext opt-in must log exactly one WARN on load");
    }

    @Test
    void emptyDirectory_noPassphrase_noOptIn_refuses_andWritesNoKeyFile(@TempDir Path tmp) throws Exception {
        Path dir = tmp.resolve("keys");

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), NONE, false));

        assertTrue(ex.getMessage().contains("no passphrase was given to encrypt it"), ex.getMessage());
        try (Stream<Path> files = Files.list(dir)) {
            assertEquals(0, files.count(), "a refused mint must leave no key file behind");
        }
    }

    @Test
    void newKey_withAPassphraseShorterThanTwelve_refuses_andWritesNoKeyFile(@TempDir Path tmp) throws Exception {
        Path dir = tmp.resolve("keys");

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), fixed("elevenchars"), false));

        assertTrue(ex.getMessage().contains("at least 12 characters"), ex.getMessage());
        try (Stream<Path> files = Files.list(dir)) {
            assertEquals(0, files.count());
        }
    }

    @Test
    void passphraseAsAJvmSystemProperty_isRefused_notUsed() {
        String value = randomPassphrase();
        System.setProperty(KeyPassphraseSource.ENV_VAR, value);
        try {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> KeyPassphraseSource.fromEnvironmentOrTerminal().passphrase(false));
            assertTrue(ex.getMessage().contains("system property"), ex.getMessage());
            assertFalse(ex.getMessage().contains(value));
        } finally {
            System.clearProperty(KeyPassphraseSource.ENV_VAR);
        }
    }

    /**
     * Gate fix F4 (2026-09-26): an ENCRYPTED private key from ANOTHER pair, under the same passphrase, decrypts
     * and decodes fine - only the sign/verify probe against notary-public.pem stops it. Guards requireHalvesMatch
     * in the start path.
     */
    @Test
    void encryptedPrivateKeyFromAnotherPair_samePassphrase_refusesToStart_andNamesTheMismatch(@TempDir Path tmp)
            throws Exception {
        String passphrase = randomPassphrase();
        Path dir = tmp.resolve("keys");
        Path other = tmp.resolve("other-keys");
        new NotaryKeyManager(dir.toString(), fixed(passphrase), false);
        new NotaryKeyManager(other.toString(), fixed(passphrase), false);
        Files.copy(other.resolve("notary-private.key"), dir.resolve("notary-private.key"),
                StandardCopyOption.REPLACE_EXISTING);

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), fixed(passphrase), false));

        assertTrue(ex.getMessage().startsWith("Refusing to start"), ex.getMessage());
        assertTrue(ex.getMessage().contains("does not match"), ex.getMessage());
        assertFalse(ex.getMessage().contains(passphrase));
    }

    /**
     * Gate fix F4 (2026-09-26): the one-time migration of a PLAINTEXT pair whose halves come from different pairs
     * is refused and changes nothing. Guards requireHalvesMatch in {@link EncryptKeyFileCommand}.
     */
    @Test
    void migration_ofAPairWithMismatchedHalves_isRefused_andChangesNothing(@TempDir Path tmp) throws Exception {
        Path dir = tmp.resolve("keys");
        Path other = tmp.resolve("other-keys");
        new NotaryKeyManager(dir.toString(), NONE, true);
        new NotaryKeyManager(other.toString(), NONE, true);
        Files.copy(other.resolve("notary-private.key"), dir.resolve("notary-private.key"),
                StandardCopyOption.REPLACE_EXISTING);
        String privateBefore = privateFile(dir);
        String publicBefore = Files.readString(dir.resolve("notary-public.pem"), StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        String passphrase = randomPassphrase();

        int code = EncryptKeyFileCommand.run(new String[] {EncryptKeyFileCommand.NAME}, dir.toString(), fixed(passphrase),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));

        String errText = err.toString(StandardCharsets.UTF_8);
        assertEquals(1, code, errText);
        assertTrue(errText.contains("does not match"), errText);
        assertFalse(errText.contains(passphrase) || out.toString(StandardCharsets.UTF_8).contains(passphrase));
        assertEquals(privateBefore, privateFile(dir), "a refused migration must not touch the private key file");
        assertEquals(publicBefore, Files.readString(dir.resolve("notary-public.pem"), StandardCharsets.UTF_8));
        try (Stream<Path> files = Files.list(dir)) {
            assertEquals(2, files.count(), "a refused migration must leave exactly the two key files");
        }
    }

    /**
     * Gate fix F2 (2026-09-26), on the real constructor: the notary's own key re-encrypted at 2048 iterations
     * (OpenSSL's default) with the RIGHT passphrase is a refusal to start that names the iteration count.
     */
    @Test
    void ownKeyReEncryptedAtAWeakIterationCount_refusesToStart_evenWithTheRightPassphrase(@TempDir Path tmp)
            throws Exception {
        String passphrase = randomPassphrase();
        Path dir = tmp.resolve("keys");
        new NotaryKeyManager(dir.toString(), fixed(passphrase), false);
        byte[] pkcs8 = PassphraseKeyFileCodec.decrypt(privateFile(dir), passphrase.toCharArray());
        Files.writeString(dir.resolve("notary-private.key"),
                PassphraseKeyFileCodecTest.pbes2File(pkcs8, passphrase.toCharArray(), 2048), StandardCharsets.UTF_8);

        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> new NotaryKeyManager(dir.toString(), fixed(passphrase), false));

        assertTrue(ex.getMessage().startsWith("Refusing to start: Unsupported encrypted key file"), ex.getMessage());
        assertTrue(ex.getMessage().contains("iteration count"), ex.getMessage());
        assertFalse(ex.getMessage().contains(passphrase));
    }

    /** Gate fix F6 (2026-09-26): the opt-in value is exactly "true"; the real-wiring side is in the child-JVM test. */
    @Test
    void plaintextOptIn_isExactlyLowerCaseTrue_withNoTrimming() {
        assertTrue(NotaryKeyManager.isPlaintextOptIn("true"));
        for (String notOptIn : new String[] {"TRUE", "True", " true", "true ", "yes", "1", "", null}) {
            assertFalse(NotaryKeyManager.isPlaintextOptIn(notOptIn), "'" + notOptIn + "' must not be the opt-in");
        }
    }
}
