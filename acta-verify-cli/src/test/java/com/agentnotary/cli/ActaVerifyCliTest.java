package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
import com.agentnotary.core.verifier.InvariantVerifier;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Set;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Fires the REAL CLI entry point (the {@code run} method the packaged jar's {@code main} calls) BOTH
 * ways, on files written to disk exactly as the real command line invocation reads them — not a mocked
 * or in-memory-only fixture — per the instrument-fitness requirement.
 */
class ActaVerifyCliTest {

    private static final Instant NOW = Instant.parse("2026-09-15T12:00:00Z");

    @Test
    void run_untamperedActa_exitsZero_andPrintsPassForAllSixRules(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair, "vendor-a", 4_000L);
        Path actaFile = writeActa(dir, "acta1.json", acta);
        Path keyFile = writePublicKey(dir, "notary-public.pem", keyPair);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exitCode = ActaVerifyCli.run(new String[] {actaFile.toString(), keyFile.toString()},
                new PrintStream(out), System.err);

        String output = out.toString(StandardCharsets.UTF_8);
        assertEquals(0, exitCode);
        assertTrue(output.contains("OVERALL: PASS"), output);
        assertTrue(lineMatches(output, "MONEY_CONSERVATION", "PASS"), output);
        assertTrue(lineMatches(output, "MANDATE_RESPECTED", "PASS"), output);
        assertTrue(lineMatches(output, "CHAIN_CONTINUITY", "PASS"), output);
    }

    @Test
    void run_actaViolatingMandateLimit_exitsOne_andNamesTheFailingRule(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair, "vendor-c", 15_000L); // exceeds the 10_000 per-tx limit
        Path actaFile = writeActa(dir, "acta3.json", acta);
        Path keyFile = writePublicKey(dir, "notary-public.pem", keyPair);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exitCode = ActaVerifyCli.run(new String[] {actaFile.toString(), keyFile.toString()},
                new PrintStream(out), System.err);

        String output = out.toString(StandardCharsets.UTF_8);
        assertEquals(1, exitCode);
        assertTrue(output.contains("OVERALL: FAIL"), output);
        assertTrue(output.contains("PER_TRANSACTION_MAX_EXCEEDED"), output);
    }

    @Test
    void run_tamperedActaFile_exitsOne_andReportsHashIntegrityFail(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair, "vendor-a", 4_000L);
        Path actaFile = writeActa(dir, "acta1.json", acta);
        Path keyFile = writePublicKey(dir, "notary-public.pem", keyPair);

        // Simulate an attacker editing the JSON on disk after it was signed.
        String tampered = Files.readString(actaFile).replace("\"amountMinor\" : 4000", "\"amountMinor\" : 9999999");
        Files.writeString(actaFile, tampered);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exitCode = ActaVerifyCli.run(new String[] {actaFile.toString(), keyFile.toString()},
                new PrintStream(out), System.err);

        String output = out.toString(StandardCharsets.UTF_8);
        assertEquals(1, exitCode);
        assertTrue(output.contains("OVERALL: FAIL"), output);
        assertTrue(lineMatches(output, "HASH_INTEGRITY", "FAIL"), output);
    }

    /**
     * CC-6 fix (adversarial review 2026-09-15) exercised at the CLI layer: with only two args, a forged
     * previousHash (self-consistently resealed) cannot be caught -- honestly reported as PASS with the
     * limitation named in HASH_INTEGRITY's detail. With the optional third arg (the real previous acta),
     * the SAME forged file now fails.
     */
    @Test
    void run_forgedPreviousHash_passesWithTwoArgs_failsWithThirdArgSupplied(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta1 = buildPassingActa(keyPair, "vendor-a", 4_000L);
        Path acta1File = writeActa(dir, "acta1.json", acta1);
        Path keyFile = writePublicKey(dir, "notary-public.pem", keyPair);

        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = new MandateSnapshot("mandate-demo", 1, "acme", 10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, Set.of(), Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"));
        ActaRecord forgedActa2 = ActaBuilder.build("acta-2", NOW.plusSeconds(1), null, mandate,
                new ActionEventCore("pay", "vendor-b", 4_000L, "USD", "rail-ref-1", "intent-hash-x", NOW.plusSeconds(1)),
                null, null, 8_000L,
                LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:vendor-b:USD", 96_000L, 92_000L, 0L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, "f".repeat(64), 2L, signer);
        Path acta2File = writeActa(dir, "acta2.json", forgedActa2);

        ByteArrayOutputStream twoArgOut = new ByteArrayOutputStream();
        int twoArgExit = ActaVerifyCli.run(new String[] {acta2File.toString(), keyFile.toString()},
                new PrintStream(twoArgOut), System.err);
        assertEquals(0, twoArgExit, "documented limitation: two-arg form cannot detect a forged link");

        ByteArrayOutputStream threeArgOut = new ByteArrayOutputStream();
        int threeArgExit = ActaVerifyCli.run(new String[] {acta2File.toString(), keyFile.toString(), acta1File.toString()},
                new PrintStream(threeArgOut), System.err);
        assertEquals(1, threeArgExit, "with the real previous acta supplied, the forged link must be caught");
        assertTrue(lineMatches(threeArgOut.toString(StandardCharsets.UTF_8), "HASH_INTEGRITY", "FAIL"));
    }

    private static boolean lineMatches(String output, String label, String status) {
        return Pattern.compile("^" + Pattern.quote(label) + "\\s+" + Pattern.quote(status), Pattern.MULTILINE)
                .matcher(output).find();
    }

    @Test
    void run_wrongArgCount_exitsTwo() {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exitCode = ActaVerifyCli.run(new String[] {"only-one-arg"}, System.out, new PrintStream(err));
        assertEquals(2, exitCode);
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("Usage:"));
    }

    @Test
    void run_missingFiles_exitsTwo_notOne(@TempDir Path dir) {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exitCode = ActaVerifyCli.run(
                new String[] {dir.resolve("does-not-exist.json").toString(), dir.resolve("does-not-exist.pem").toString()},
                System.out, new PrintStream(err));
        assertEquals(2, exitCode);
    }

    private static ActaRecord buildPassingActa(KeyPair keyPair, String counterparty, long amountMinor) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = new MandateSnapshot("mandate-demo", 1, "acme", 10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, Set.of(), Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"));
        ActionEventCore event = new ActionEventCore("pay", counterparty, amountMinor, "USD", "rail-ref-1", "intent-hash-x", NOW);
        LedgerEffect ledgerEffect = LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:" + counterparty + ":USD",
                100_000L, 100_000L - amountMinor, 0L, amountMinor);
        return ActaBuilder.build("acta-cli-test", NOW, null, mandate, event, null, null, amountMinor, ledgerEffect,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    private static Path writeActa(Path dir, String fileName, ActaRecord acta) throws Exception {
        Path file = dir.resolve(fileName);
        Files.writeString(file, ActaJson.toJson(acta));
        return file;
    }

    private static Path writePublicKey(Path dir, String fileName, KeyPair keyPair) throws Exception {
        Path file = dir.resolve(fileName);
        Files.writeString(file, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()));
        return file;
    }
}
