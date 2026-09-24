package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * PERMANENT REGRESSION TESTS for the SHIPPED SURFACE - the same {@code run} entry point the packaged
 * {@code acta-verify.jar} calls, on real files on disk. Ported from the independent adversarial
 * verification of 2026-09-17: finding A (three tampered signed fields the CLI reported as
 * {@code OVERALL: PASS} with exit code 0) and case CC-3 (a self-signed attacker chain that printed a
 * bare {@code OVERALL: PASS} with no trust-anchor warning).
 */
class ActaVerifyCliAdversarialTest {

    private static final Instant NOW = Instant.parse("2026-09-15T12:00:00Z");

    @AfterEach
    void clearPin() {
        System.clearProperty(ActaVerifyCli.TRUSTED_KEY_VAR);
    }

    private record Run(int exitCode, String out, String err) {
    }

    private static Run run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ActaVerifyCli.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static ActaRecord buildPassingActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = new MandateSnapshot("mandate-demo", 1, "acme", 10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, Set.of(), Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"));
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", "rail-ref-1", "intent-hash-x", NOW);
        LedgerEffect ledgerEffect = LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:vendor-a:USD",
                100_000L, 96_000L, 0L, 4_000L);
        return ActaBuilder.build("acta-cli-adv", NOW, null, mandate, event, null, null, 4_000L, ledgerEffect,
                com.agentnotary.core.verifier.InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    private static Path writeText(Path dir, String name, String text) throws Exception {
        Path file = dir.resolve(name);
        Files.writeString(file, text);
        return file;
    }

    private static Path writeKey(Path dir, KeyPair keyPair) throws Exception {
        return writeText(dir, "notary-public-key.pem",
                PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()));
    }

    private static String fingerprint(KeyPair keyPair) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(keyPair.getPublic().getEncoded());
        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static Run runTampered(Path dir, KeyPair keyPair, String regex, String replacement) throws Exception {
        String json = ActaJson.toJson(buildPassingActa(keyPair));
        String tampered = json.replaceFirst(regex, replacement);
        assertNotEquals(json, tampered, "test setup: the tamper must actually change the file text");
        Path actaFile = writeText(dir, "acta.json", tampered);
        Path keyFile = writeKey(dir, keyPair);
        return run(actaFile.toString(), keyFile.toString());
    }

    // ---- Finding A, on the shipped CLI, on real files ----

    @Test
    void cli_tamperedEvidenceGrade_exitsOne(@TempDir Path dir) throws Exception {
        Run r = runTampered(dir, BcMlDsaSigner.generateKeyPair(),
                "\"evidenceGrade\"\\s*:\\s*\"DECLARED\"", "\"evidenceGrade\" : \"ATTESTED\"");

        assertEquals(1, r.exitCode(), r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
        assertTrue(r.out().contains("CORE_HASH_MISMATCH"), r.out());
    }

    @Test
    void cli_tamperedChainSeq_exitsOne(@TempDir Path dir) throws Exception {
        Run r = runTampered(dir, BcMlDsaSigner.generateKeyPair(), "\"chainSeq\"\\s*:\\s*1", "\"chainSeq\" : 7");

        assertEquals(1, r.exitCode(), r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
        assertTrue(r.out().contains("CORE_HASH_MISMATCH"), r.out());
    }

    @Test
    void cli_tamperedSignatureAlgorithm_exitsOne(@TempDir Path dir) throws Exception {
        Run r = runTampered(dir, BcMlDsaSigner.generateKeyPair(),
                "\"signatureAlgorithm\"\\s*:\\s*\"ML-DSA-65\"", "\"signatureAlgorithm\" : \"RSA-512\"");

        assertEquals(1, r.exitCode(), r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
        assertTrue(r.out().contains("CORE_HASH_MISMATCH"), r.out());
    }

    /** An acta in the superseded, unversioned format is refused BY NAME through the shipped tool. */
    @Test
    void cli_actaInTheSupersededFormat_exitsOne_andSaysWhy(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Run r = runTampered(dir, keyPair, "\\s*\"actaFormatVersion\"\\s*:\\s*\"[^\"]*\",", "");

        assertEquals(1, r.exitCode(), r.out());
        assertTrue(r.out().contains("ACTA_FORMAT_UNSUPPORTED"), r.out());
        assertTrue(r.out().contains("Re-notarize"), r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
    }

    // ---- CC-3: trust anchor ----

    /** Case CC-3. Measured at bc953dd: a self-consistent chain signed by an ATTACKER-generated key and
     *  verified with that same key printed a bare {@code OVERALL: PASS}, with nothing anywhere saying
     *  that a signature proves integrity against whatever key you hand it, never identity. */
    @Test
    void cli_unpinnedKey_warnsAndNeverPrintsABareOverallPass(@TempDir Path dir) throws Exception {
        KeyPair attackerKeyPair = BcMlDsaSigner.generateKeyPair();
        Path actaFile = writeText(dir, "acta.json", ActaJson.toJson(buildPassingActa(attackerKeyPair)));
        Path keyFile = writeKey(dir, attackerKeyPair);

        Run r = run(actaFile.toString(), keyFile.toString());

        assertEquals(0, r.exitCode(), "an unpinned key is a deployment gap, not a broken acta");
        assertTrue(r.out().contains("TRUST_ANCHOR"), r.out());
        assertTrue(r.out().contains("WARNING"), r.out());
        assertTrue(r.out().contains("NOT PINNED"), r.out());
        assertFalse(r.out().contains("OVERALL: PASS\n") || r.out().trim().endsWith("OVERALL: PASS"),
                "the OVERALL line must be qualified when the key is not pinned: " + r.out());
        assertTrue(r.out().contains(fingerprint(attackerKeyPair)),
                "the warning must print the fingerprint the operator would pin");
    }

    /** Pin configured and MATCHING: a clean, unqualified PASS. */
    @Test
    void cli_pinnedMatchingKey_printsACleanPass(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Path actaFile = writeText(dir, "acta.json", ActaJson.toJson(buildPassingActa(keyPair)));
        Path keyFile = writeKey(dir, keyPair);
        System.setProperty(ActaVerifyCli.TRUSTED_KEY_VAR, fingerprint(keyPair));

        Run r = run(actaFile.toString(), keyFile.toString());

        assertEquals(0, r.exitCode(), r.out());
        assertTrue(r.out().contains("TRUST_ANCHOR        PASS"), r.out());
        assertTrue(r.out().trim().endsWith("OVERALL: PASS"), r.out());
        assertFalse(r.out().contains("NOT PINNED"), r.out());
    }

    /** Pin configured and NOT matching - the CC-3 attack when the operator actually pinned: exit 1. */
    @Test
    void cli_pinnedMismatchingKey_fails(@TempDir Path dir) throws Exception {
        KeyPair attackerKeyPair = BcMlDsaSigner.generateKeyPair();
        KeyPair realNotaryKeyPair = BcMlDsaSigner.generateKeyPair();
        Path actaFile = writeText(dir, "acta.json", ActaJson.toJson(buildPassingActa(attackerKeyPair)));
        Path keyFile = writeKey(dir, attackerKeyPair);
        System.setProperty(ActaVerifyCli.TRUSTED_KEY_VAR, fingerprint(realNotaryKeyPair));

        Run r = run(actaFile.toString(), keyFile.toString());

        assertEquals(1, r.exitCode(), r.out());
        assertTrue(r.out().contains("TRUST_ANCHOR_MISMATCH"), r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
    }
}
