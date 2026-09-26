package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The one-time migration, on real key files: the fingerprint survives, no plaintext copy is left, and
 * every refusal leaves the directory byte-for-byte as it was. Passphrases are random per run.
 */
class EncryptKeyFileCommandTest {

    private static final String[] COMMAND = {EncryptKeyFileCommand.NAME};

    private record Run(int exit, String out, String err) {
    }

    private static Run run(String[] args, Path dir, KeyPassphraseSource source) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = EncryptKeyFileCommand.run(args, dir.toString(), source,
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(exit, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static KeyPassphraseSource fixed(String passphrase) {
        return confirm -> passphrase.toCharArray();
    }

    private static Path plaintextPair(Path tmp) {
        Path dir = tmp.resolve("keys");
        new NotaryKeyManager(dir.toString(), confirm -> null, true);
        return dir;
    }

    private static byte[] read(Path file) throws Exception {
        return Files.readAllBytes(file);
    }

    @Test
    void migration_keepsTheFingerprint_andTheKey_andLeavesExactlyTwoFiles(@TempDir Path tmp) throws Exception {
        Path dir = plaintextPair(tmp);
        byte[] pemBefore = read(dir.resolve("notary-public.pem"));
        byte[] x509Before = PublicKeyPemCodec.decode(new String(pemBefore, StandardCharsets.UTF_8)).x509Encoded();
        String fingerprintBefore = EncryptKeyFileCommand.sha256Hex(x509Before);
        byte[] pkcs8Before = Base64.getDecoder().decode(
                Files.readString(dir.resolve("notary-private.key"), StandardCharsets.UTF_8).trim());
        String passphrase = "migration-test-" + UUID.randomUUID();

        Run r = run(COMMAND, dir, fixed(passphrase));

        assertEquals(0, r.exit(), r.err());
        assertTrue(r.out().contains(fingerprintBefore), "the command must print the unchanged fingerprint");
        assertFalse(r.out().contains(passphrase) || r.err().contains(passphrase));
        assertArrayEquals(pemBefore, read(dir.resolve("notary-public.pem")), "the public key file must not change");
        String encrypted = Files.readString(dir.resolve("notary-private.key"), StandardCharsets.UTF_8);
        assertTrue(PassphraseKeyFileCodec.isEncrypted(encrypted));
        assertArrayEquals(pkcs8Before, PassphraseKeyFileCodec.decrypt(encrypted, passphrase.toCharArray()),
                "the encrypted file must hold the SAME private key");

        NotaryKeyManager loaded = new NotaryKeyManager(dir.toString(), fixed(passphrase), false);
        byte[] loadedX509 = Base64.getDecoder().decode(loaded.signer().publicKeyBase64());
        assertEquals(fingerprintBefore, EncryptKeyFileCommand.sha256Hex(loadedX509));
        byte[] message = "post-migration acta".getBytes(StandardCharsets.UTF_8);
        assertTrue(BcMlDsaSigner.verifyStatic(message, loaded.signer().sign(message), x509Before),
                "a signature made after migration must verify under the PRE-migration public key");

        try (Stream<Path> files = Files.list(dir)) {
            assertEquals(List.of("notary-private.key", "notary-public.pem"),
                    files.map(p -> p.getFileName().toString()).sorted().toList(),
                    "no plaintext backup and no temp file may be left behind");
        }
    }

    @Test
    void alreadyEncrypted_isRefused_andTheFileIsUnchanged(@TempDir Path tmp) throws Exception {
        Path dir = plaintextPair(tmp);
        String passphrase = "migration-test-" + UUID.randomUUID();
        assertEquals(0, run(COMMAND, dir, fixed(passphrase)).exit());
        byte[] before = read(dir.resolve("notary-private.key"));

        Run again = run(COMMAND, dir, fixed(passphrase));

        assertEquals(1, again.exit());
        assertTrue(again.err().contains("already encrypted"), again.err());
        assertArrayEquals(before, read(dir.resolve("notary-private.key")));
    }

    @Test
    void noPassphrase_isRefused_andThePlaintextFileIsUnchanged(@TempDir Path tmp) throws Exception {
        Path dir = plaintextPair(tmp);
        byte[] before = read(dir.resolve("notary-private.key"));

        Run r = run(COMMAND, dir, confirm -> null);

        assertEquals(1, r.exit());
        assertTrue(r.err().contains("no passphrase"), r.err());
        assertArrayEquals(before, read(dir.resolve("notary-private.key")));
    }

    @Test
    void shortPassphrase_isRefused_andThePlaintextFileIsUnchanged(@TempDir Path tmp) throws Exception {
        Path dir = plaintextPair(tmp);
        byte[] before = read(dir.resolve("notary-private.key"));

        Run r = run(COMMAND, dir, fixed("elevenchars"));

        assertEquals(1, r.exit());
        assertTrue(r.err().contains("at least 12 characters"), r.err());
        assertArrayEquals(before, read(dir.resolve("notary-private.key")));
    }

    @Test
    void anyExtraArgument_isRefused_neverEchoed_andNothingChanges(@TempDir Path tmp) throws Exception {
        Path dir = plaintextPair(tmp);
        byte[] before = read(dir.resolve("notary-private.key"));
        String smuggled = "--keep-plaintext-backup=" + UUID.randomUUID();

        Run r = run(new String[] {EncryptKeyFileCommand.NAME, smuggled}, dir, fixed("migration-test-" + UUID.randomUUID()));

        assertEquals(2, r.exit());
        assertFalse(r.err().contains(smuggled) || r.out().contains(smuggled), "an extra argument must never be echoed");
        assertArrayEquals(before, read(dir.resolve("notary-private.key")));
    }

    @Test
    void halfPair_isRefused(@TempDir Path tmp) throws Exception {
        Path full = plaintextPair(tmp);
        Path half = Files.createDirectories(tmp.resolve("half"));
        Files.copy(full.resolve("notary-public.pem"), half.resolve("notary-public.pem"));

        Run r = run(COMMAND, half, fixed("migration-test-" + UUID.randomUUID()));

        assertEquals(1, r.exit());
        assertTrue(r.err().contains("does not hold both"), r.err());
    }
}
