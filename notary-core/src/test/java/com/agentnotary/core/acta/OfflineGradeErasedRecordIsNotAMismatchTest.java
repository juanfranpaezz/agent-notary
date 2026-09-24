package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.BcMlDsaSigner;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * THE DEFECT THIS CLASS GUARDS (2026-09-22, action A4). PRIVACY-DESIGN-v0 destroys the acta BODY on
 * erasure - which includes the rail confirmation (retention class R1) and the per-acta salt - while
 * {@code evidenceGrade} is RETAINED (class R2). So a lawfully erased record still says "ATTESTED"
 * while every input the grade re-derivation needs is gone.
 *
 * <p>Before the fix, {@code ActaOfflineVerifier} re-derived DECLARED from the absent rail confirmation
 * and raised {@code EVIDENCE_GRADE_MISMATCH}: it told the third party holding that record that the
 * notary had sealed a WRONG grade, when in truth the evidence had been lawfully destroyed. A FALSE
 * ACCUSATION, manufactured by the verifier itself, against an honest record - the worst failure mode
 * available to a tool whose entire product is "you do not have to take our word for it".
 *
 * <p>These tests pin the corrected behaviour: an erased record reports
 * {@code GRADE_NOT_RE_DERIVABLE_ERASED}, reports the re-derived grade as absent, and NEVER emits the
 * mismatch token in either direction.
 *
 * <p>RED-PROOF NOTE for whoever re-runs this: delete the {@code record.bodyErasedAt() != null} branch
 * from {@code ActaOfflineVerifier.verify} and both tests below fail, showing EVIDENCE_GRADE_MISMATCH
 * on a record that was erased, not mis-graded.
 */
class OfflineGradeErasedRecordIsNotAMismatchTest {

    private static final MandateSnapshot MANDATE = TestFixtures.mandate(10_000L, 25_000L);
    private static final ActionEventCore EVENT = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
    private static final LedgerEffect LEDGER = TestFixtures.ledgerEffect(100_000L, 4_000L);
    private static final RailConfirmation GOOD_RAIL = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
    private static final Instant ERASED_AT = Instant.parse("2027-03-01T09:30:00Z");

    /** An honest ATTESTED acta, straight from the builder, before anything is erased. */
    private static ActaRecord attestedActa(KeyPair keyPair) {
        return ActaBuilder.build("acta-erasure", NOW, NOW, MANDATE, EVENT, GOOD_RAIL, null, 4_000L, LEDGER,
                300L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keyPair), true, true);
    }

    /**
     * Applies the erasure PRIVACY-DESIGN-v0 describes: the rail confirmation (class R1) is destroyed,
     * {@code bodyErasedAt} is stamped, and {@code evidenceGrade} (class R2) is RETAINED exactly as
     * sealed. Everything is re-sealed around the erased body, which is the generous case - the honest
     * notary who re-signs what is left. {@code destroySalt} additionally destroys the per-acta salt, the
     * case the design document actually mandates (M1).
     */
    private static ActaRecord erase(ActaRecord acta, KeyPair keyPair, boolean destroySalt) {
        String salt = destroySalt ? "" : acta.actaSalt();
        ActaCanonical.SignedAttributes attributes = new ActaCanonical.SignedAttributes(
                acta.actaFormatVersion(), acta.evidenceGrade(), acta.chainSeq(), acta.signatureAlgorithm(),
                acta.approvalFirstUse(), acta.railTransactionFirstUse(), salt, acta.evidenceSource(),
                ERASED_AT, acta.clientActionRefOrNull());
        String facts = ActaCanonical.canonicalFacts(acta.actaId(), acta.notaryTimestamp(),
                acta.railTimestampOrNull(), acta.mandateSnapshot(), acta.event(), null,
                acta.approvalOrNull(), acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(),
                acta.maxTimestampSkewSeconds(), attributes);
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
                acta.railTransactionFirstUse(), salt, acta.evidenceSource(), ERASED_AT,
                acta.clientActionRefOrNull());
    }

    @Test
    void anErasedAttestedRecordIsReportedAsNotReDerivable_neverAsAMismatch() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord erased = erase(attestedActa(keyPair), keyPair, false);

        ActaOfflineVerifier.Outcome outcome =
                ActaOfflineVerifier.verify(erased, keyPair.getPublic().getEncoded());

        String detail = outcome.evidenceGradeDetail();
        assertEquals("ATTESTED", erased.evidenceGrade(), "the grade is class R2, RETAINED through erasure");
        assertTrue(detail.contains(ActaOfflineVerifier.GRADE_NOT_RE_DERIVABLE_ERASED_CODE),
                "an erased record must be reported as not re-derivable: " + detail);
        assertFalse(detail.contains(ActaOfflineVerifier.EVIDENCE_GRADE_MISMATCH_CODE),
                "ACCUSING A LAWFULLY ERASED RECORD OF A WRONG GRADE IS THE DEFECT: " + detail);
        assertNull(outcome.rederivedEvidenceGradeOrNull(),
                "no grade may be guessed from a record whose evidence was destroyed");
        assertFalse(outcome.evidenceGradeOk(),
                "not re-derivable is not a pass either - it fails closed, it just does not accuse");
        assertTrue(detail.contains("NOT A MISMATCH"), detail);
    }

    /**
     * The same, in the shape the design document actually mandates: the per-acta salt goes with the body
     * (M1). This is also the evidence for the wider consequence stated in the handoff - once the salt is
     * gone the core hash cannot be recomputed at all, so the grade is not specially doomed: ALL offline
     * verification of an erased acta is. The grade line must still refuse to accuse.
     */
    @Test
    void whenTheSaltIsErasedTooTheWholeRecordStopsVerifying_andTheGradeStillDoesNotAccuse() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = attestedActa(keyPair);
        // Erase, then hand the verifier the ORIGINAL core hash: a holder who keeps the sealed hash they
        // were given cannot recompute it once the salt is destroyed.
        ActaRecord erasedNoSalt = erase(acta, keyPair, true);
        ActaRecord asHeldByTheThirdParty = new ActaRecord(erasedNoSalt.actaId(), erasedNoSalt.notaryTimestamp(),
                erasedNoSalt.railTimestampOrNull(), erasedNoSalt.mandateSnapshot(), erasedNoSalt.event(), null,
                erasedNoSalt.approvalOrNull(), erasedNoSalt.cumulativeDayTotalMinorIncludingThis(),
                erasedNoSalt.ledgerEffect(), erasedNoSalt.maxTimestampSkewSeconds(), erasedNoSalt.verdicts(),
                erasedNoSalt.previousHash(), acta.coreHash(), erasedNoSalt.hash(),
                erasedNoSalt.signatureAlgorithm(), erasedNoSalt.signatureBase64(),
                erasedNoSalt.notaryPublicKeyBase64(), erasedNoSalt.evidenceGrade(), erasedNoSalt.chainSeq(),
                erasedNoSalt.actaFormatVersion(), erasedNoSalt.approvalFirstUse(),
                erasedNoSalt.railTransactionFirstUse(), "", erasedNoSalt.evidenceSource(), ERASED_AT,
                erasedNoSalt.clientActionRefOrNull());

        ActaOfflineVerifier.Outcome outcome =
                ActaOfflineVerifier.verify(asHeldByTheThirdParty, keyPair.getPublic().getEncoded());

        assertFalse(outcome.hashIntegrityOk(), "with the salt destroyed the core hash cannot be recomputed");
        assertTrue(outcome.hashIntegrityDetail().contains("CORE_HASH_MISMATCH"), outcome.hashIntegrityDetail());
        String detail = outcome.evidenceGradeDetail();
        assertTrue(detail.contains(ActaOfflineVerifier.GRADE_NOT_RE_DERIVABLE_ERASED_CODE), detail);
        assertFalse(detail.contains(ActaOfflineVerifier.EVIDENCE_GRADE_MISMATCH_CODE),
                "still no accusation, even when nothing else verifies either: " + detail);
        assertTrue(detail.contains("NO part of this acta can be verified offline"),
                "the record must state the wider collapse, not only the grade: " + detail);
        assertFalse(outcome.overallPass());
    }
}
