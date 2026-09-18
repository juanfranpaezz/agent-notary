package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * Proves the SAME logic {@code acta-verify-cli} ships fires BOTH ways: PASS on an untampered acta,
 * FAIL (naming which check) on a tampered one — the instrument-fitness demonstration for the offline
 * verifier required before it can be trusted.
 */
class ActaOfflineVerifierTest {

    private static ActaRecord buildPassingActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        return ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L, ledgerEffect,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    @Test
    void verify_untamperedActa_passesEverything() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertTrue(outcome.overallPass(), outcome.toString());
        assertTrue(outcome.hashIntegrityOk());
        assertTrue(outcome.signatureOk());
    }

    @Test
    void verify_tamperedAmount_failsHashIntegrity() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);

        // Simulate an attacker editing the JSON on disk: change the witnessed amount without re-sealing.
        ActionEventCore tamperedEvent = new ActionEventCore(acta.event().actionType(), acta.event().counterpartyId(),
                acta.event().amountMinor() + 1, acta.event().currency(), acta.event().railReference(),
                acta.event().agentIntentHash(), acta.event().occurredAt());
        ActaRecord tampered = new ActaRecord(acta.actaId(), acta.notaryTimestamp(), acta.railTimestampOrNull(),
                acta.mandateSnapshot(), tamperedEvent, acta.railConfirmationOrNull(), acta.approvalOrNull(),
                acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(), acta.maxTimestampSkewSeconds(),
                acta.verdicts(), acta.previousHash(), acta.coreHash(), acta.hash(), acta.signatureAlgorithm(),
                acta.signatureBase64(), acta.notaryPublicKeyBase64(), acta.evidenceGrade(), acta.chainSeq(),
                acta.actaFormatVersion(), acta.approvalFirstUse(), acta.railTransactionFirstUse(),
                // v3 (2026-09-17): four new record components, all passed through UNCHANGED from the
                // original acta, so this fixture still differs from it in exactly one field (the amount).
                acta.actaSalt(), acta.evidenceSource(), acta.bodyErasedAt(), acta.clientActionRefOrNull());

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(tampered, keyPair.getPublic().getEncoded());

        assertFalse(outcome.overallPass());
        assertFalse(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
    }

    @Test
    void verify_wrongPublicKey_failsSignature() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        KeyPair wrongKeyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, wrongKeyPair.getPublic().getEncoded());

        assertFalse(outcome.overallPass());
        assertFalse(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(outcome.hashIntegrityOk(), "content itself was not tampered, only the wrong key was supplied");
    }

    @Test
    void verify_actaThatFailedAMandateInvariant_reportsThatFailureButHashAndSignatureStillOk() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-c", 15_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 15_000L);
        ActaRecord acta = ActaBuilder.build("acta-3", NOW, null, mandate, event, null, null, 15_000L,
                ledgerEffect, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityOk());
        assertTrue(outcome.signatureOk());
        boolean mandateFailed = outcome.recomputedVerdicts().stream()
                .anyMatch(v -> v.rule().equals("MANDATE_RESPECTED") && !v.pass()
                        && v.detail().contains("PER_TRANSACTION_MAX_EXCEEDED"));
        assertTrue(mandateFailed, outcome.recomputedVerdicts().toString());
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect CC-6). RED evidence captured pre-fix, on the OLD
     * (only) single-acta {@code verify(record, key)}: {@code mvn -pl notary-core test
     * -Dtest=ActaOfflineVerifierTest#verify_forgedPreviousHash_selfConsistentReseal_PROVES_CC6_BUG_onOldTwoArgApi}
     * -> "Tests run: 1, Failures: 0" (a forged-but-self-consistently-resealed previousHash wrongly
     * passed). The fix adds a pair-aware overload. This test now demonstrates BOTH sides honestly:
     * <ul>
     *   <li>WITHOUT the previous acta (the 2-arg overload, chainSeq &gt; 1): still cannot detect a
     *       forged link — that limitation is now DOCUMENTED (see {@code hashIntegrityDetail}), not
     *       silently claimed as verified.</li>
     *   <li>WITH the previous acta supplied (the new 3-arg overload): the forgery is caught.</li>
     * </ul>
     */
    @Test
    void verify_forgedPreviousHash_CC6_FIXED_caughtOnlyWhenPreviousActaSupplied() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        // acta1 exists and has a REAL hash.
        ActaRecord acta1 = ActaBuilder.build("acta-1", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        // A forged "acta2" that claims to follow acta1 but is actually sealed on top of a FAKE previous
        // hash -- ActaBuilder happily seals/signs around whatever previousHash it is handed, exactly as
        // a rogue writer with signing access would exploit. chainSeq=2 (not 1), so the free genesis-hash
        // check does not apply here either -- a genuine second source is required.
        String forgedPreviousHash = "f".repeat(64);
        ActaRecord forgedActa2 = ActaBuilder.build("acta-2", NOW.plusSeconds(1), null, mandate,
                TestFixtures.event("vendor-b", 4_000L, "USD", NOW.plusSeconds(1)), null, null, 8_000L,
                TestFixtures.ledgerEffect(96_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                forgedPreviousHash, 2L, signer);

        assertTrue(!forgedActa2.previousHash().equals(acta1.hash()),
                "test setup: the forgery must actually diverge from the real previous hash");

        ActaOfflineVerifier.Outcome withoutPrevious = ActaOfflineVerifier.verify(forgedActa2, keyPair.getPublic().getEncoded());
        assertTrue(withoutPrevious.overallPass(),
                "honest, documented limitation: without a real previous acta, only self-consistency is checked");
        assertTrue(withoutPrevious.hashIntegrityDetail().contains("NOT verified"),
                withoutPrevious.hashIntegrityDetail());

        ActaOfflineVerifier.Outcome withPrevious = ActaOfflineVerifier.verify(forgedActa2, keyPair.getPublic().getEncoded(), acta1);
        assertFalse(withPrevious.overallPass(), "with the real previous acta supplied, the forged link must be caught");
        boolean chainFailed = withPrevious.recomputedVerdicts().stream()
                .anyMatch(v -> v.rule().equals("CHAIN_CONTINUITY") && !v.pass()
                        && v.detail().contains("CHAIN_PREVIOUS_HASH_MISMATCH"));
        assertTrue(chainFailed, withPrevious.recomputedVerdicts().toString());
    }

    @Test
    void verify_genesisRecord_previousHashVerifiedAgainstFixedConstant_evenWithoutAPreviousActa() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        String forgedGenesisPredecessor = "e".repeat(64);
        ActaRecord forgedFirstActa = ActaBuilder.build("acta-1", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                forgedGenesisPredecessor, 1L, signer);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(forgedFirstActa, keyPair.getPublic().getEncoded());

        assertFalse(outcome.overallPass(), "chainSeq==1 must be checked against the real GENESIS constant even with no previous acta");
    }
}
