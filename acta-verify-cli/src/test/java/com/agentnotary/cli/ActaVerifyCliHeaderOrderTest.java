package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * PERMANENT REGRESSION TEST for open item O13 ("what would embarrass the founder in the first demo",
 * item 3): <b>the CLI printed the acta's own claims BEFORE it checked them.</b>
 *
 * <p>At {@code 464889a}, {@code ActaVerifyCli.java:103} printed
 * {@code "Acta acta-1 (chain seq 1, evidence grade ATTESTED, format ...)"} as the FIRST line, and
 * {@code HASH_INTEGRITY FAIL} arrived four lines later. On a file whose evidence grade had been tampered
 * with, the first thing a reader saw was the attacker's claim, asserted by the product's own tool in its
 * own voice. People read the top of the output and stop.
 *
 * <p>The header now prints AFTER the verdicts and is explicitly qualified, so the words "evidence grade
 * ATTESTED" can never appear above a failing integrity line.
 */
class ActaVerifyCliHeaderOrderTest {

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

    private static ActaRecord attestedActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = new MandateSnapshot("mandate-demo", 1, "acme", 10_000L, 25_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"));
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", "rail-ref",
                "intent-hash", NOW);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
        LedgerEffect ledgerEffect = LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:vendor-a:USD",
                100_000L, 96_000L, 0L, 4_000L);
        return ActaBuilder.build("acta-1", NOW, NOW, mandate, event, rail, null, 4_000L, ledgerEffect,
                86_400L, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    private record Fixture(Path actaPath, Path keyPath) {
    }

    private static Fixture write(Path dir, KeyPair keyPair, ActaRecord acta, String tamperFrom,
                                 String tamperTo) throws IOException {
        String json = ActaJson.toJson(acta);
        if (tamperFrom != null) {
            String tampered = json.replace(tamperFrom, tamperTo);
            assertNotEquals(json, tampered, "test setup: the tamper must actually change the file text");
            json = tampered;
        }
        Path actaPath = dir.resolve("acta.json");
        Files.writeString(actaPath, json, StandardCharsets.UTF_8);
        Path keyPath = dir.resolve("key.pem");
        Files.writeString(keyPath,
                PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()),
                StandardCharsets.UTF_8);
        return new Fixture(actaPath, keyPath);
    }

    private static int indexOfLineContaining(String output, String needle) {
        List<String> lines = List.of(output.split("\\R", -1));
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).contains(needle)) {
                return i;
            }
        }
        return -1;
    }

    /** THE CASE THAT WAS WRONG: a tampered grade must never be announced above the failure. */
    @Test
    void onATamperedGradeFile_theClaimNeverAppearsAboveTheIntegrityVerdict(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        // The acta is genuinely DECLARED-free; we forge it upward, the direction an attacker wants.
        ActaRecord acta = attestedActa(keyPair);
        Fixture f = write(dir, keyPair, acta, "\"evidenceGrade\" : \"ATTESTED\"",
                "\"evidenceGrade\" : \"SIGNED\"");

        Run r = run(f.actaPath().toString(), f.keyPath().toString());

        assertEquals(1, r.exitCode(), r.out());
        int integrityLine = indexOfLineContaining(r.out(), "HASH_INTEGRITY");
        int gradeLine = indexOfLineContaining(r.out(), "evidence grade");
        assertTrue(integrityLine >= 0, r.out());
        assertTrue(gradeLine > integrityLine,
                "the file's own claim must print BELOW the integrity verdict, not above it:\n" + r.out());
        assertTrue(r.out().contains("CLAIMED BY THE FILE, NOT VERIFIED"),
                "and it must be labelled as unverified:\n" + r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
    }

    /** THE DOES-NOT-FIRE SIDE: on an intact file the header is still printed, and labelled VERIFIED. */
    @Test
    void onAnIntactFile_theHeaderIsPrintedAndLabelledVerified(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Fixture f = write(dir, keyPair, attestedActa(keyPair), null, null);
        System.setProperty(ActaVerifyCli.TRUSTED_KEY_VAR, sha256HexOfPem(f.keyPath()));

        Run r = run(f.actaPath().toString(), f.keyPath().toString());

        assertEquals(0, r.exitCode(), r.out());
        assertTrue(r.out().contains("Acta header (verified:"), r.out());
        assertTrue(r.out().contains("evidence grade ATTESTED"), r.out());
        assertTrue(indexOfLineContaining(r.out(), "evidence grade")
                > indexOfLineContaining(r.out(), "HASH_INTEGRITY"), r.out());
        assertTrue(r.out().contains("OVERALL: PASS"), r.out());
    }

    /** EVIDENCE-GRADE-POLICY ACTION A4 at the surface a partner actually reads: ATTESTED must be printed
     *  with what it rests on, so it cannot be read as "the rail told us". */
    @Test
    void anAttestedGradeIsPrintedWithItsSource(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Fixture f = write(dir, keyPair, attestedActa(keyPair), null, null);

        Run r = run(f.actaPath().toString(), f.keyPath().toString());

        assertTrue(r.out().contains("CLIENT_SUPPLIED"), r.out());
        assertTrue(r.out().contains("the rail confirmation was supplied by the CLIENT"), r.out());
        assertTrue(r.out().contains("the notary did not fetch it from the rail"), r.out());
    }

    private static String sha256HexOfPem(Path pem) throws IOException {
        byte[] x509 = PublicKeyPemCodec.decode(Files.readString(pem, StandardCharsets.UTF_8)).x509Encoded();
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(x509);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
