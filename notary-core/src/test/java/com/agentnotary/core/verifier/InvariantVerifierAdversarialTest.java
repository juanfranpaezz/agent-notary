package com.agentnotary.core.verifier;

import static com.agentnotary.core.TestFixtures.MANDATE_FROM;
import static com.agentnotary.core.TestFixtures.MANDATE_UNTIL;
import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS ported from the independent adversarial verification of 2026-09-17
 * (report: {@code meta/cache/_verifier-fidez-beta1-and-spikes-2026-09-17-1540.md}), cases MR-6, AV-2,
 * AV-3, MC-8 and RM-2/RM-3. Every FIRES test here was RED at commit {@code bc953dd}.
 *
 * <p>Each check is exercised BOTH ways - a case where it fires and a case where it must NOT - because a
 * rule that only ever returns one answer is exactly the defect class this pass exists to remove
 * (finding D: MONEY_CONSERVATION was structurally pinned to PASS).
 */
class InvariantVerifierAdversarialTest {

    // ---- MR-6: identifier normalisation on the deny/allow lists ----

    /** Measured at bc953dd: with {@code scammer-x} on the deny list, paying {@code Scammer-X} PASSED. */
    @Test
    void denyList_matchesADifferentlyCasedCounterparty_MR6() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("scammer-x"), null, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("Scammer-X", 1_000L, "USD", NOW);

        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);

        assertFalse(v.pass(), "a deny-listed counterparty must not be evaded by changing the case");
        assertTrue(v.detail().contains("COUNTERPARTY_DENIED"), v.detail());
    }

    /** Measured at bc953dd: the same deny list was also evaded by a single leading space. */
    @Test
    void denyList_matchesAWhitespacePaddedCounterparty_MR6() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("scammer-x"), null, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event(" scammer-x", 1_000L, "USD", NOW);

        Verdict v = InvariantVerifier.mandateRespected(mandate, event, 1_000L);

        assertFalse(v.pass(), "a deny-listed counterparty must not be evaded by padding it with spaces");
        assertTrue(v.detail().contains("COUNTERPARTY_DENIED"), v.detail());
    }

    /** DOES-NOT-FIRE side: normalising must not start denying innocent counterparties. */
    @Test
    void denyList_doesNotFireOnAnUnrelatedCounterparty() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("scammer-x"), null, MANDATE_FROM, MANDATE_UNTIL);
        ActionEventCore event = TestFixtures.event("Vendor-A", 1_000L, "USD", NOW);

        assertTrue(InvariantVerifier.mandateRespected(mandate, event, 1_000L).pass());
    }

    /** DOES-NOT-FIRE side for the allow list, plus its firing side, in one pair. */
    @Test
    void allowList_normalisedBothWays() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of("Vendor-A"),
                Set.of(), null, MANDATE_FROM, MANDATE_UNTIL);

        assertTrue(InvariantVerifier.mandateRespected(mandate, TestFixtures.event("vendor-a", 1_000L, "USD", NOW), 1_000L).pass(),
                "an allow-listed counterparty spelled differently must still be allowed");
        assertFalse(InvariantVerifier.mandateRespected(mandate, TestFixtures.event("vendor-z", 1_000L, "USD", NOW), 1_000L).pass(),
                "a counterparty that is genuinely not on the allow list must still be refused");
    }

    // ---- MC-8 / finding D: MONEY_CONSERVATION must be able to FAIL ----

    /** Measured at bc953dd: the two-argument check was equal BY CONSTRUCTION - {@code [true x 7]} over
     *  seven hostile amounts - so nothing ever compared the ledger effect to the declared amount. */
    @Test
    void moneyConservation_movementDifferentFromDeclaredAmount_fails_MC8() {
        Verdict v = InvariantVerifier.moneyConservation(100_000_000L, 100_000_000L, 100L);

        assertFalse(v.pass(), "a record declaring 100 while moving 100,000,000 must not pass");
        assertTrue(v.detail().contains("LEDGER_EFFECT_NOT_BOUND_TO_ACTION"), v.detail());
    }

    /** DOES-NOT-FIRE side, plus the leg-imbalance side, so all three outcomes are demonstrated. */
    @Test
    void moneyConservation_firesOnImbalance_andPassesOnAnHonestRecord() {
        assertTrue(InvariantVerifier.moneyConservation(4_000L, 4_000L, 4_000L).pass(),
                "an honest record must still pass");
        assertTrue(InvariantVerifier.moneyConservation(0L, 0L, -50_000L).pass(),
                "a refused non-positive amount posts nothing, and nothing is the correct movement");
        assertFalse(InvariantVerifier.moneyConservation(4_000L, 3_000L, 4_000L).pass(),
                "unbalanced legs must still fail");
    }

    // ---- AV-2 / AV-3: approval identity and single use ----

    private static MandateSnapshot approvalMandate() {
        return TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(), 5_000L,
                MANDATE_FROM, MANDATE_UNTIL);
    }

    private static HumanApproval approval(String approvalId, String approverId, MandateSnapshot mandate) {
        return com.agentnotary.core.TestFixtures.signedApproval(approvalId, approverId, NOW.minusSeconds(60), null, mandate.mandateId(),
                mandate.version(), "vendor-a", 5_000L, "USD");
    }

    /** Case AV-2. Measured at bc953dd: ONE approval object attached to five separate, byte-identical
     *  1,000,000 payments produced {@code allPass=true} on all five - nothing marked it spent. */
    @Test
    void approval_secondUseOfTheSameApprovalId_failsAsReplay_AV2() {
        MandateSnapshot mandate = approvalMandate();
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);
        HumanApproval sameApproval = approval("approval-7", "approver-1", mandate);

        Verdict firstUse = InvariantVerifier.approvalPresentWhenRequired(mandate, event, sameApproval, true);
        Verdict secondUse = InvariantVerifier.approvalPresentWhenRequired(mandate, event, sameApproval, false);

        assertTrue(firstUse.pass(), firstUse.detail());
        assertFalse(secondUse.pass(), "one human approval authorizes one action");
        assertTrue(secondUse.detail().contains("APPROVAL_REPLAYED"), secondUse.detail());
    }

    /** Part of case AV-3. Measured at bc953dd: {@code approverId = ""} PASSED, and the acta's own detail
     *  read "approval by  at ... is present and within window". */
    @Test
    void approval_withABlankApprover_fails_AV3() {
        MandateSnapshot mandate = approvalMandate();
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);

        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approval("approval-8", "", mandate));

        assertFalse(v.pass(), "an approval that names nobody is not an approval");
        assertTrue(v.detail().contains("APPROVAL_APPROVER_UNIDENTIFIED"), v.detail());
    }

    /** An approval with no id cannot be tracked as spent, so it is refused outright. */
    @Test
    void approval_withABlankApprovalId_fails() {
        MandateSnapshot mandate = approvalMandate();
        ActionEventCore event = TestFixtures.event("vendor-a", 5_000L, "USD", NOW);

        Verdict v = InvariantVerifier.approvalPresentWhenRequired(mandate, event, approval("   ", "approver-1", mandate));

        assertFalse(v.pass());
        assertTrue(v.detail().contains("APPROVAL_ID_MISSING"), v.detail());
    }

    // ---- RM-2 / RM-3: rail confirmation identity and single use ----

    /** Case RM-2, at the pure-function level. */
    @Test
    void railMatch_blankTransactionId_fails_RM2() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        Verdict v = InvariantVerifier.railMatch(event, new RailConfirmation("  ", 1_000L, "USD", "vendor-a"));

        assertFalse(v.pass(), "a confirmation with no transaction id proves nothing");
        assertTrue(v.detail().contains("RAIL_TRANSACTION_ID_MISSING"), v.detail());
    }

    /** Case RM-3 / CC-1, at the pure-function level. */
    @Test
    void railMatch_reusedTransactionId_failsAsReplay_RM3() {
        ActionEventCore event = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);
        RailConfirmation rail = new RailConfirmation("rail-tx-1", 1_000L, "USD", "vendor-a");

        assertTrue(InvariantVerifier.railMatch(event, rail, true).pass());
        Verdict replay = InvariantVerifier.railMatch(event, rail, false);

        assertFalse(replay.pass(), "one rail transaction settles one action");
        assertTrue(replay.detail().contains("RAIL_TRANSACTION_REPLAYED"), replay.detail());
    }

    // ---- Finding B: the mandate window is anchored to the notary's own receivedAt ----

    /**
     * The core of finding B in isolation: a mandate that has ALREADY closed cannot be reopened by
     * stamping the action an hour in the past. Measured at bc953dd: the window was compared against the
     * client-supplied {@code occurredAt}, so this passed.
     */
    @Test
    void mandateWindow_isAnchoredToReceivedAt_notToClientOccurredAt() {
        MandateSnapshot closedMandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                null, MANDATE_FROM, NOW.minusSeconds(1800));
        ActionEventCore backdated = TestFixtures.event("vendor-a", 1_000L, "USD", NOW.minusSeconds(3600));

        Verdict v = InvariantVerifier.mandateRespected(closedMandate, backdated, 1_000L, NOW,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

        assertFalse(v.pass(), "a mandate that closed 30 minutes ago must not authorize an action received now");
        assertTrue(v.detail().contains("MANDATE_EXPIRED"), v.detail());
    }

    /** DOES-NOT-FIRE side: a still-open mandate is unaffected by the anchoring change. */
    @Test
    void mandateWindow_stillOpenMandate_passes() {
        MandateSnapshot openMandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore recent = TestFixtures.event("vendor-a", 1_000L, "USD", NOW.minusSeconds(60));

        Verdict v = InvariantVerifier.mandateRespected(openMandate, recent, 1_000L, NOW,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

        assertTrue(v.pass(), v.detail());
    }

    /** The window's upper edge is now EXCLUSIVE, which is what closes the exact-instant amendment race. */
    @Test
    void mandateWindow_exactlyAtValidUntil_isRefused() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                null, MANDATE_FROM, NOW);
        ActionEventCore atTheEdge = TestFixtures.event("vendor-a", 1_000L, "USD", NOW);

        Verdict v = InvariantVerifier.mandateRespected(mandate, atTheEdge, 1_000L, NOW,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

        assertFalse(v.pass(), "the validity window's upper edge must be exclusive");
        assertTrue(v.detail().contains("MANDATE_EXPIRED"), v.detail());
    }
}
