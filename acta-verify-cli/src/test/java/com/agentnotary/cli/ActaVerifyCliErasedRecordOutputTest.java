package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaOfflineVerifier;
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
 * What a THIRD PARTY sees at the command line when the record they hold was lawfully erased
 * (action A4, 2026-09-22).
 *
 * <p>Before the fix this tool printed, on an honest erased record:
 * {@code EVIDENCE_GRADE FAIL EVIDENCE_GRADE_MISMATCH: sealed grade 'ATTESTED' but this acta's own
 * facts re-derive to 'DECLARED' ... the acta claims INDEPENDENT CORROBORATION that its own rail
 * evidence does not support}, and in the header {@code evidence grade ATTESTED -- REFUTED}. That is an
 * accusation of mis-grading levelled at a record whose evidence was destroyed under a retention duty,
 * manufactured by the verification tool itself.
 *
 * <p>It now prints {@code N/A} and {@code GRADE_NOT_RE_DERIVABLE_ERASED}, and the header says NOT
 * RE-DERIVABLE rather than REFUTED. It still exits 1: an erased record cannot be verified, and once the
 * salt is gone the core hash cannot be recomputed either, so nothing on it verifies. Failing closed is
 * correct; accusing is not.
 */
class ActaVerifyCliErasedRecordOutputTest {

    private static final Instant NOW = Instant.parse("2026-09-15T12:00:00Z");
    private static final Instant ERASED_AT = Instant.parse("2027-03-01T09:30:00Z");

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
        MandateSnapshot mandate = new MandateSnapshot("mandate-1", 1, "acme", 10_000L, 25_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), Instant.parse("2026-09-01T00:00:00Z"),
                Instant.parse("2026-12-31T23:59:59Z"));
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", "rail-ref-1",
                "intent-hash", NOW);
        LedgerEffect ledgerEffect = LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:vendor-a:USD",
                100_000L, 96_000L, 0L, 4_000L);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
        return ActaBuilder.build("acta-1", NOW, NOW, mandate, event, rail, null, 4_000L, ledgerEffect,
                86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keyPair));
    }

    /** Destroys the body (rail confirmation, class R1) and stamps bodyErasedAt; the grade (class R2) is
     *  RETAINED as sealed, exactly as PRIVACY-DESIGN-v0 specifies. Re-sealed by the honest notary. */
    private static ActaRecord erase(ActaRecord acta, KeyPair keyPair) {
        ActaCanonical.SignedAttributes attributes = new ActaCanonical.SignedAttributes(
                acta.actaFormatVersion(), acta.evidenceGrade(), acta.chainSeq(), acta.signatureAlgorithm(),
                acta.approvalFirstUse(), acta.railTransactionFirstUse(), acta.actaSalt(), acta.evidenceSource(),
                ERASED_AT, acta.clientActionRefOrNull());
        String facts = ActaCanonical.canonicalFacts(acta.actaId(), acta.notaryTimestamp(),
                acta.railTimestampOrNull(), acta.mandateSnapshot(), acta.event(), null, acta.approvalOrNull(),
                acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(), acta.maxTimestampSkewSeconds(),
                attributes);
        String coreHash = ActaCanonical.coreHash(facts);
        String sealedHash = ActaCanonical.sealedHash(acta.previousHash(), coreHash,
                ActaCanonical.canonicalVerdictsDigest(acta.verdicts()));
        byte[] signature = new BcMlDsaSigner(keyPair).sign(ActaCanonical.signatureMessage(sealedHash));
        return new ActaRecord(acta.actaId(), acta.notaryTimestamp(), acta.railTimestampOrNull(),
                acta.mandateSnapshot(), acta.event(), null, acta.approvalOrNull(),
                acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(), acta.maxTimestampSkewSeconds(),
                acta.verdicts(), acta.previousHash(), coreHash, sealedHash, acta.signatureAlgorithm(),
                Base64.getEncoder().encodeToString(signature), acta.notaryPublicKeyBase64(), acta.evidenceGrade(),
                acta.chainSeq(), acta.actaFormatVersion(), acta.approvalFirstUse(),
                acta.railTransactionFirstUse(), acta.actaSalt(), acta.evidenceSource(), ERASED_AT,
                acta.clientActionRefOrNull());
    }

    @Test
    void erasedRecord_printsNotReDerivable_neverAMismatchAndNeverRefuted(@TempDir Path dir) throws IOException {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord erased = erase(attestedActa(keyPair), keyPair);
        Path actaPath = dir.resolve("acta-erased.json");
        Files.writeString(actaPath, ActaJson.toJson(erased), StandardCharsets.UTF_8);
        Path keyPath = dir.resolve("key.pem");
        Files.writeString(keyPath,
                PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()),
                StandardCharsets.UTF_8);

        Run r = run(actaPath.toString(), keyPath.toString());
        System.out.println("=== CLI OUTPUT ON AN ERASED RECORD (A4 evidence) ===");
        System.out.println(r.out());

        assertTrue(r.out().contains(ActaOfflineVerifier.GRADE_NOT_RE_DERIVABLE_ERASED_CODE), r.out());
        assertFalse(r.out().contains("EVIDENCE_GRADE_MISMATCH"),
                "the tool must not accuse a lawfully erased record of a wrong grade: " + r.out());
        assertFalse(r.out().contains("REFUTED"),
                "NOT RE-DERIVABLE is not a refutation: " + r.out());
        assertTrue(r.out().contains("EVIDENCE_GRADE      N/A"),
                "the grade line must read N/A, not FAIL: " + r.out());
        assertTrue(r.out().contains("NOT RE-DERIVABLE, which is NOT a refutation"), r.out());
        assertEquals(1, r.exitCode(), "it still fails closed - an erased record cannot be verified: " + r.out());
        assertTrue(r.out().contains("OVERALL: FAIL"), r.out());
    }
}
