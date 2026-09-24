package com.agentnotary.core.verifier;

import static com.agentnotary.core.TestFixtures.MANDATE_FROM;
import static com.agentnotary.core.TestFixtures.MANDATE_UNTIL;
import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Exhaustive adversarial tests for the six deterministic invariants. Every case explicitly required by
 * the beta-1 brief is present: amount exactly at the limit, limit exceeded by one unit, expired
 * mandate, counterparty on the deny list, missing approval, rail amount mismatch, tampered previous
 * hash — plus symmetric PASS cases and more boundary conditions added by the 2026-09-15 adversarial
 * review (OD-1/OD-2 overdraft-leg-flip, AV-1 approval binding, MR-2 timestamp skew).
 */
class InvariantVerifierTest {

    // ---- 1. MONEY_CONSERVATION ----

    @Test
    void moneyConservation_equalTotals_passes() {
        Verdict v = InvariantVerifier.moneyConservation(10_000L, 10_000L);
        assertTrue(v.pass());
        assertEquals(InvariantVerifier.MONEY_CONSERVATION, v.rule());
    }

    @Test
    void moneyConservation_unequalTotals_fails() {
        Verdict v = InvariantVerifier.moneyConservation(10_000L, 9_999L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("DEBIT_CREDIT_MISMATCH"));
    }

    // ---- 2. NO_OVERDRAFT ----

    @Test
    void noOverdraft_bothLegsNonNegative_passes() {
        assertTrue(InvariantVerifier.noOverdraft(0L, 0L).pass());
        assertTrue(InvariantVerifier.noOverdraft(51_000L, 4_000L).pass());
    }

    @Test
    void noOverdraft_debitLegNegative_fails() {
        Verdict v = InvariantVerifier.noOverdraft(-1L, 0L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("OVERDRAFT"));
    }

    @Test
    void noOverdraft_creditLegNegative_fails() {
        Verdict v = InvariantVerifier.noOverdraft(0L, -1L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("OVERDRAFT"));
    }

    @Test
    void noOverdraft_bothLegsNegative_fails() {
        Verdict v = InvariantVerifier.noOverdraft(-5L, -3L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("OVERDRAFT"));
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect OD-1). RED evidence captured pre-fix, on the OLD
     * single-arg {@code noOverdraft(long)}: {@code mvn -pl notary-core test
     * -Dtest=InvariantVerifierTest#noOverdraft_singleArgSignature_blindToCreditLegGoingNegative_PROVES_OD1_BUG}
     * -> "Tests run: 1, Failures: 0" (the assertion that this wrongly PASSED was itself green, i.e. the
     * bug was confirmed present). This is the same scenario re-run against the FIXED two-arg method,
     * now GREEN because it correctly FAILS.
     */
    @Test
    void noOverdraft_negativeAmountFlippedLeg_nowCorrectlyFails_OD1_FIXED() {
        long debitPostBalanceThatLooksFine = 51_000L; // 1_000 - (-50_000) -- looks perfectly healthy
        long creditPostBalanceActuallyNegative = -49_000L; // 1_000 + (-50_000)
        Verdict v = InvariantVerifier.noOverdraft(debitPostBalanceThatLooksFine, creditPostBalanceActuallyNegative);
        assertFalse(v.pass(), "the two-leg check must catch the credit leg going negative");
        assertTrue(v.detail().contains("credit"));
    }

    // ---- 3. MANDATE_RESPECTED ----

    @Test
    void mandateRespected_amountExactlyAtPerTransactionLimit_passes() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 10_000L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 10_000L);
        assertTrue(v.pass(), v.detail());
    }

    @Test
    void mandateRespected_amountExceedsPerTransactionLimitByOneUnit_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 10_001L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 10_001L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("PER_TRANSACTION_MAX_EXCEEDED"));
    }

    @Test
    void mandateRespected_perDayTotalExactlyAtLimit_passes() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 25_000L);
        assertTrue(v.pass(), v.detail());
    }

    @Test
    void mandateRespected_perDayTotalExceededByOneUnit_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 25_001L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("PER_DAY_MAX_EXCEEDED"));
    }

    @Test
    void mandateRespected_expiredMandate_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        Instant afterExpiry = MANDATE_UNTIL.plusSeconds(1);
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", afterExpiry);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("MANDATE_EXPIRED"));
    }

    @Test
    void mandateRespected_beforeValidFrom_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        Instant beforeStart = MANDATE_FROM.minusSeconds(1);
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", beforeStart);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("MANDATE_NOT_YET_VALID"));
    }

    @Test
    void mandateRespected_counterpartyOnDenyList_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("blocked-vendor", 1_000L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("COUNTERPARTY_DENIED"));
    }

    @Test
    void mandateRespected_counterpartyNotOnNonEmptyAllowList_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of("only-this-vendor"),
                Set.of(), null, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("some-other-vendor", 1_000L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("COUNTERPARTY_NOT_ALLOWLISTED"));
    }

    @Test
    void mandateRespected_currencyNotAllowed_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "EUR", NOW);
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("CURRENCY_NOT_ALLOWED"));
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect OD-2). RED evidence captured pre-fix:
     * {@code mvn -pl notary-core test
     * -Dtest=InvariantVerifierTest#mandateRespected_zeroOrNegativeAmount_PROVES_OD2_BUG_onMissingPositivityCheck}
     * -> "Tests run: 1, Failures: 0" (both zero and negative amounts wrongly passed). Now GREEN: both
     * correctly fail as INVALID_AMOUNT.
     */
    @Test
    void mandateRespected_zeroOrNegativeAmount_fails_OD2_FIXED() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore zeroAmountEvent = TestFixtures.event("vendor-a", 0L, "USD", NOW);
        ActionEventCore negativeAmountEvent = TestFixtures.event("vendor-a", -50_000L, "USD", NOW);

        Verdict zeroVerdict = InvariantVerifier.mandateRespected(mandate, zeroAmountEvent, 0L);
        Verdict negativeVerdict = InvariantVerifier.mandateRespected(mandate, negativeAmountEvent, -50_000L);

        assertFalse(zeroVerdict.pass());
        assertTrue(zeroVerdict.detail().contains("INVALID_AMOUNT"));
        assertFalse(negativeVerdict.pass());
        assertTrue(negativeVerdict.detail().contains("INVALID_AMOUNT"));
    }

    @Test
    void mandateRespected_unknownMandate_fails() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        Verdict v = InvariantVerifier.mandateRespected(null, event, 1_000L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("MANDATE_VERSION_UNKNOWN"));
    }

    // ---- 3b. MANDATE_RESPECTED / TIMESTAMP_SKEW (MR-2) ----

    @Test
    void mandateRespected_occurredAtWithinSkew_passes() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        Instant receivedAt = NOW;
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW.minusSeconds(30));
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L, receivedAt, 60L);
        assertTrue(v.pass(), v.detail());
    }

    @Test
    void mandateRespected_occurredAtBeyondSkew_fails_MR2() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        Instant receivedAt = NOW;
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW.minusSeconds(120));
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L, receivedAt, 60L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("TIMESTAMP_SKEW"));
    }

    @Test
    void mandateRespected_occurredAtInTheFutureBeyondSkew_fails_MR2() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        Instant receivedAt = NOW;
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW.plusSeconds(120));
        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L, receivedAt, 60L);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("TIMESTAMP_SKEW"));
    }

    // ---- 4. APPROVAL_VALID ----

    @Test
    void approval_notRequiredBelowThreshold_passes() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                50_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        assertTrue(InvariantVerifier.approvalPresentWhenRequired(mandate, event, null).pass());
    }

    @Test
    void approval_missingWhenRequired_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, null);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("APPROVAL_MISSING"));
    }

    @Test
    void approval_presentWhenRequiredAndBoundToThisAction_passes() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        HumanApproval approval = com.agentnotary.core.TestFixtures.signedApproval("approval-fixture-1", "approver-1", NOW.minusSeconds(60), null,
                mandate.mandateId(), mandate.version(), "vendor-a", 5_000L, "USD");
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approval);
        assertTrue(v.pass(), v.detail());
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect AV-1). RED evidence captured pre-fix, on the OLD
     * 3-field {@code HumanApproval} (no binding fields existed): {@code mvn -pl notary-core test
     * -Dtest=InvariantVerifierTest#approval_reusedForADifferentCounterpartyAndAmount_PROVES_AV1_BUG_onUnboundApproval}
     * -> "Tests run: 1, Failures: 0" (an approval for one action was wrongly accepted for a totally
     * different one). Now GREEN: the SAME scenario, on the fixed bound {@code HumanApproval}, correctly
     * fails as APPROVAL_MISMATCH.
     */
    @Test
    void approval_reusedForADifferentCounterpartyAndAmount_fails_AV1_FIXED() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        // The approval was genuinely given for a SMALL, harmless payment to "vendor-a".
        HumanApproval approvalForADifferentAction = com.agentnotary.core.TestFixtures.signedApproval("approval-fixture-1", "approver-1", NOW.minusSeconds(60), null,
                mandate.mandateId(), mandate.version(), "vendor-a", 50L, "USD");
        // But it is attached here to a LARGE payment to a DIFFERENT counterparty.
        ActionEventCore actualEvent = TestFixtures.event("vendor-EVIL", 9_000L, "USD", NOW);

        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, actualEvent, approvalForADifferentAction);

        assertFalse(v.pass(), "an approval for a different action must never authorize this one");
        assertTrue(v.detail().contains("APPROVAL_MISMATCH"));
    }

    @Test
    void approval_boundToWrongMandateVersion_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        HumanApproval approvalForOldVersion = com.agentnotary.core.TestFixtures.signedApproval("approval-fixture-1", "approver-1", NOW.minusSeconds(60), null,
                mandate.mandateId(), mandate.version() + 1, "vendor-a", 5_000L, "USD");
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approvalForOldVersion);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("APPROVAL_MISMATCH"));
    }

    @Test
    void approval_boundToWrongCurrency_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        HumanApproval approvalForEur = com.agentnotary.core.TestFixtures.signedApproval("approval-fixture-1", "approver-1", NOW.minusSeconds(60), null,
                mandate.mandateId(), mandate.version(), "vendor-a", 5_000L, "EUR");
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approvalForEur);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("APPROVAL_MISMATCH"));
    }

    @Test
    void approval_expired_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        HumanApproval approval = com.agentnotary.core.TestFixtures.signedApproval("approval-fixture-1", "approver-1", NOW.minusSeconds(120), NOW.minusSeconds(60),
                mandate.mandateId(), mandate.version(), "vendor-a", 5_000L, "USD");
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approval);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("APPROVAL_EXPIRED"));
    }

    @Test
    void approval_afterAction_fails() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                5_000L, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        HumanApproval approval = com.agentnotary.core.TestFixtures.signedApproval("approval-fixture-1", "approver-1", NOW.plusSeconds(60), null,
                mandate.mandateId(), mandate.version(), "vendor-a", 5_000L, "USD");
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approval);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("APPROVAL_AFTER_ACTION"));
    }

    // ---- 5. RAIL_MATCH ----

    @Test
    void railMatch_noConfirmation_passes() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        Verdict v = InvariantVerifier.railMatch(event, null);
        assertTrue(v.pass());
        assertTrue(v.detail().contains("DECLARED"));
    }

    @Test
    void railMatch_amountMismatch_fails() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 999L, "USD", "vendor-a");
        Verdict v = InvariantVerifier.railMatch(event, rail);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("RAIL_AMOUNT_MISMATCH"));
    }

    @Test
    void railMatch_currencyMismatch_fails() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 1_000L, "EUR", "vendor-a");
        Verdict v = InvariantVerifier.railMatch(event, rail);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("RAIL_CURRENCY_MISMATCH"));
    }

    @Test
    void railMatch_counterpartyMismatch_fails() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 1_000L, "USD", "vendor-b");
        Verdict v = InvariantVerifier.railMatch(event, rail);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("RAIL_COUNTERPARTY_MISMATCH"));
    }

    @Test
    void railMatch_exactMatch_passes() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 1_000L, "USD", "vendor-a");
        assertTrue(InvariantVerifier.railMatch(event, rail).pass());
    }

    // ---- 6. CHAIN_CONTINUITY ----

    @Test
    void chainContinuity_atCreation_alwaysPasses() {
        Verdict v = InvariantVerifier.chainContinuity("head-hash", "head-hash", null, null);
        assertTrue(v.pass());
    }

    @Test
    void chainContinuity_tamperedPreviousHash_fails() {
        // A full-chain audit context: the TRUE previous record's hash is known ("expected"), but this
        // record declares a different one — someone rewrote the previousHash pointer.
        Verdict v = InvariantVerifier.chainContinuity("true-previous-hash", "forged-previous-hash", null, null);
        assertFalse(v.pass());
        assertTrue(v.detail().contains("CHAIN_PREVIOUS_HASH_MISMATCH"));
    }

    @Test
    void chainContinuity_tamperedContent_fails() {
        // Offline single-acta context: previousHash checks out, but the content no longer recomputes to
        // the declared hash — someone edited a field without re-sealing.
        Verdict v = InvariantVerifier.chainContinuity("prev", "prev", "declared-hash-abc", "recomputed-hash-xyz");
        assertFalse(v.pass());
        assertTrue(v.detail().contains("CHAIN_HASH_TAMPERED"));
    }

    @Test
    void chainContinuity_intactContent_passes() {
        Verdict v = InvariantVerifier.chainContinuity("prev", "prev", "same-hash", "same-hash");
        assertTrue(v.pass());
    }
}
