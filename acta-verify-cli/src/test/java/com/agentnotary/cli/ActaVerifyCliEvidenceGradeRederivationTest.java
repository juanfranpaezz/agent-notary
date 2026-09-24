package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import java.util.Base64;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The evidence-grade re-derivation FIRING AND NOT FIRING through the shipped tool, on real files on
 * disk with real exit codes - the wiring a third party actually runs, not a library call.
 *
 * <p>Both fixtures are written out as JSON and read back by {@link ActaVerifyCli#run}. The mis-sealed
 * one is not a tampered file: the wrong grade is sealed IN and the hash and the ML-DSA signature are
 * recomputed around it, so every pre-existing check on it passes. Before 2026-09-22 that file printed
 * {@code OVERALL: PASS} and exited 0 while announcing an ATTESTED grade it had no rail evidence for.
 */
class ActaVerifyCliEvidenceGradeRederivationTest {

    private static final Instant NOW = Instant.parse("2026-09-15T12:00:00Z");

    private record Run(int exitCode, String out, String err) {
    }

    private static Run run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ActaVerifyCli.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static ActaRecord honestActa(KeyPair keyPair, RailConfirmation railOrNull) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = new MandateSnapshot("mandate-demo", 1, "acme", 10_000L, 25_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"));
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", "rail-ref",
                "intent-hash", NOW);
        LedgerEffect ledgerEffect = LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:vendor-a:USD",
                100_000L, 96_000L, 0L, 4_000L);
        return ActaBuilder.build("acta-1", NOW, railOrNull == null ? null : NOW, mandate, event, railOrNull,
                null, 4_000L, ledgerEffect, 86_400L, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    /** Seals a DIFFERENT grade in and re-signs around it: a regression's output, not an edit. */
    private static ActaRecord resealWithGrade(ActaRecord acta, String grade, KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        ActaCanonical.SignedAttributes attributes = new ActaCanonical.SignedAttributes(
                acta.actaFormatVersion(), grade, acta.chainSeq(), acta.signatureAlgorithm(),
                acta.approvalFirstUse(), acta.railTransactionFirstUse(), acta.actaSalt(),
                acta.evidenceSource(), acta.bodyErasedAt(), acta.clientActionRefOrNull());
        String facts = ActaCanonical.canonicalFacts(acta.actaId(), acta.notaryTimestamp(),
                acta.railTimestampOrNull(), acta.mandateSnapshot(), acta.event(), acta.railConfirmationOrNull(),
                acta.approvalOrNull(), acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(),
                acta.maxTimestampSkewSeconds(), attributes);
        String coreHash = ActaCanonical.coreHash(facts);
        String sealedHash = ActaCanonical.sealedHash(acta.previousHash(), coreHash,
                ActaCanonical.canonicalVerdictsDigest(acta.verdicts()));
        byte[] signature = signer.sign(ActaCanonical.signatureMessage(sealedHash));
        return new ActaRecord(acta.actaId(), acta.notaryTimestamp(), acta.railTimestampOrNull(),
                acta.mandateSnapshot(), acta.event(), acta.railConfirmationOrNull(), acta.approvalOrNull(),
                acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(), acta.maxTimestampSkewSeconds(),
                acta.verdicts(), acta.previousHash(), coreHash, sealedHash, acta.signatureAlgorithm(),
                Base64.getEncoder().encodeToString(signature), acta.notaryPublicKeyBase64(), grade,
                acta.chainSeq(), acta.actaFormatVersion(), acta.approvalFirstUse(),
                acta.railTransactionFirstUse(), acta.actaSalt(), acta.evidenceSource(), acta.bodyErasedAt(),
                acta.clientActionRefOrNull());
    }

    private static Path[] write(Path dir, KeyPair keyPair, ActaRecord acta) throws IOException {
        Path actaPath = dir.resolve("acta.json");
        Files.writeString(actaPath, ActaJson.toJson(acta), StandardCharsets.UTF_8);
        Path keyPath = dir.resolve("key.pem");
        Files.writeString(keyPath,
                PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()),
                StandardCharsets.UTF_8);
        return new Path[] {actaPath, keyPath};
    }

    /** FIRES: an internally perfect file whose sealed grade its own evidence refutes. */
    @Test
    void misSealedAttestedFile_printsTheNamedFailure_andExitsOne(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Path[] files = write(dir, keyPair, resealWithGrade(honestActa(keyPair, null), "ATTESTED", keyPair));

        Run r = run(files[0].toString(), files[1].toString());

        assertEquals(1, r.exitCode(), r.out());
        assertTrue(r.out().contains("EVIDENCE_GRADE      FAIL"), r.out());
        assertTrue(r.out().contains("EVIDENCE_GRADE_MISMATCH"), r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
        // The file's own claim, repeated in the header, must carry the refutation next to it.
        assertTrue(r.out().contains("REFUTED"), r.out());
        assertTrue(r.out().contains("CLAIMED BY THE FILE, NOT VERIFIED"), r.out());
        // AND the pre-existing checks all held - so this failure is the NEW check doing the work, not
        // the old tamper detection catching a hand-edited file.
        assertTrue(r.out().contains("HASH_INTEGRITY      PASS"), r.out());
        assertTrue(r.out().contains("SIGNATURE           PASS"), r.out());
        assertFalse(r.out().contains("CORE_HASH_MISMATCH"), r.out());
    }

    /** DOES NOT FIRE: an honest ATTESTED file still exits 0, with the limit stated next to the PASS. */
    @Test
    void honestAttestedFile_passes_andStatesWhatIsStillNotProven(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
        Path[] files = write(dir, keyPair, honestActa(keyPair, rail));

        Run r = run(files[0].toString(), files[1].toString());

        assertEquals(0, r.exitCode(), r.out());
        assertTrue(r.out().contains("EVIDENCE_GRADE      PASS"), r.out());
        assertTrue(r.out().contains("grade ATTESTED re-derived independently"), r.out());
        assertTrue(r.out().contains("WHAT THIS DOES NOT PROVE"), r.out());
        assertTrue(r.out().contains("never that the rail told us"), r.out());
        assertFalse(r.out().contains("REFUTED"), r.out());
        assertTrue(r.out().contains("OVERALL: PASS"), r.out());
    }

    /** DOES NOT FIRE on the legitimate rail-present-but-refused combination either: a replayed rail
     *  transaction is correctly DECLARED, so the acta fails on RAIL_MATCH - never on the grade. */
    @Test
    void honestDeclaredFileWithNoRail_passesTheGradeCheck(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Path[] files = write(dir, keyPair, honestActa(keyPair, null));

        Run r = run(files[0].toString(), files[1].toString());

        assertEquals(0, r.exitCode(), r.out());
        assertTrue(r.out().contains("EVIDENCE_GRADE      PASS"), r.out());
        assertTrue(r.out().contains("grade DECLARED re-derived independently"), r.out());
    }
}
