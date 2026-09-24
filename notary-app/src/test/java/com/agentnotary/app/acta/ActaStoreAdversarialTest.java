package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * PERMANENT REGRESSION TESTS ported from the independent adversarial verification of 2026-09-17
 * (report: {@code meta/cache/_verifier-fidez-beta1-and-spikes-2026-09-17-1540.md}), driven through the
 * REAL ingest path a client uses ({@code ActaStore.ingest}) rather than through a pure function in
 * isolation - cases MR-5b, OD-7, MR-9, MR-10, AV-2, CC-1, RM-3 and the ingest-level form of MR-3.
 *
 * <p>One test here is deliberately a CHARACTERIZATION of a residual that is NOT fixed (MR-7); it is
 * named and documented as such so nobody reads this class as "all 21 misses are closed".
 */
class ActaStoreAdversarialTest {

    private static final Instant WIDE_FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant WIDE_UNTIL = Instant.parse("2027-01-01T00:00:00Z");

    private static ActaStore newStore(Path keyDir, MandateRegistry registry) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, new LedgerBook(), new NotaryKeyManager(), "PT24H");
    }

    private static MandateRequest mandate(String principalId, long perTxMax, long perDayMax,
                                          Set<String> currencies, long openingBalanceMinor) {
        return new MandateRequest(principalId, "agent-007", WIDE_FROM, WIDE_UNTIL, perTxMax, perDayMax,
                currencies, Set.of(), Set.of(), null, openingBalanceMinor);
    }

    /** The same request shaped for an AMENDMENT. Since 2026-09-17 20:25 (open item O7) {@code amend}
     *  refuses a {@code validFrom} earlier than the amendment instant - a backdated amendment is what
     *  produced the measured 86,399 s window overlap - so an amendment says "effective now" with a null
     *  {@code validFrom}. Nothing else about the request changes. */
    private static MandateRequest amendment(String principalId, long perTxMax, long perDayMax,
                                            Set<String> currencies, long openingBalanceMinor) {
        return new MandateRequest(principalId, "agent-007", null, WIDE_UNTIL, perTxMax, perDayMax,
                currencies, Set.of(), Set.of(), null, openingBalanceMinor);
    }

    private static MandateRequest approvalMandate(String principalId, long approvalThreshold) {
        return new MandateRequest(principalId, "agent-007", WIDE_FROM, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), Set.of(), approvalThreshold, Set.of("cfo@acme", "cfo-jane", "jane.doe@example.com"), 1_000_000_000L);
    }

    private static ActionEventRequest action(Mandate mandate, String actionType, String counterparty,
                                             long amountMinor, String currency) {
        return new ActionEventRequest(mandate.mandateId(), mandate.version(), actionType, counterparty,
                amountMinor, currency, "rail-ref", "intent-hash", null, null, null, null);
    }

    private static boolean failedWith(ActaRecord acta, String rule, String detailFragment) {
        return acta.verdicts().stream().anyMatch(v -> v.rule().equals(rule) && !v.pass()
                && v.detail().contains(detailFragment));
    }

    // ---- MR-5b: the per-day accumulator must never wrap negative ----

    /**
     * Measured at bc953dd: a first action of {@code Long.MAX_VALUE-10} followed by a second one wrapped
     * the accumulator, and the acta DECLARED {@code cumulativeDayTotal = -9223372036854675819}. Because
     * {@code total > perDayMax} is false for any wrapped-negative value, the per-day cap stopped
     * existing for the rest of that day.
     */
    @Test
    void perDayBucket_cannotWrapNegative_MR5b(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", Long.MAX_VALUE, 100_000L, Set.of("USD"), Long.MAX_VALUE));

        ActaRecord huge = store.ingest(action(m, "pay", "vendor-a", Long.MAX_VALUE - 10, "USD"));
        // A refund of the same size keeps BOTH ledger legs non-negative, so the only thing under test is
        // the accumulator itself, not the overdraft rule.
        ActaRecord overflowing = store.ingest(action(m, "refund", "vendor-a", Long.MAX_VALUE - 10, "USD"));

        assertTrue(huge.cumulativeDayTotalMinorIncludingThis() > 0, "test setup: the first action fills the bucket");
        assertTrue(overflowing.cumulativeDayTotalMinorIncludingThis() >= 0,
                "a declared day total must never be negative; got "
                        + overflowing.cumulativeDayTotalMinorIncludingThis());
        assertEquals(Long.MAX_VALUE, overflowing.cumulativeDayTotalMinorIncludingThis(),
                "an overflowing bucket must saturate, not wrap");
        assertTrue(failedWith(overflowing, "MANDATE_RESPECTED", "PER_DAY_MAX_EXCEEDED"),
                overflowing.verdicts().toString());
    }

    // ---- OD-7: one principal, one ledger floor ----

    /** Measured at bc953dd: {@code acme-corp} and {@code Acme-Corp} each got their own shadow account,
     *  each seeded with its own 100,000 opening balance, so both payments passed and the "one entity has
     *  one floor" invariant (spec 4.2) silently doubled the money available. */
    @Test
    void principalSpelledTwoWays_shareOneLedgerFloor_OD7(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate lower = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 100_000L));
        Mandate upper = registry.register(mandate("Acme-Corp", 100_000L, 10_000_000L, Set.of("USD"), 100_000L));

        ActaRecord first = store.ingest(action(lower, "pay", "vendor-a", 100_000L, "USD"));
        ActaRecord second = store.ingest(action(upper, "pay", "vendor-b", 100_000L, "USD"));

        assertTrue(first.allPass(), first.verdicts().toString());
        assertFalse(second.allPass(), "a second spelling of the same principal must not open a second floor");
        assertTrue(failedWith(second, "NO_OVERDRAFT", "OVERDRAFT"), second.verdicts().toString());
    }

    /** DOES-NOT-FIRE side: two genuinely DIFFERENT principals keep their own independent floors. */
    @Test
    void twoGenuinelyDifferentPrincipals_keepSeparateFloors(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate acme = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 100_000L));
        Mandate globex = registry.register(mandate("globex-sa", 100_000L, 10_000_000L, Set.of("USD"), 100_000L));

        assertTrue(store.ingest(action(acme, "pay", "vendor-a", 100_000L, "USD")).allPass());
        ActaRecord other = store.ingest(action(globex, "pay", "vendor-b", 100_000L, "USD"));
        assertTrue(other.allPass(), other.verdicts().toString());
    }

    // ---- MR-9 / MR-10: the cadence bucket is per (principal, mandate, currency) ----

    /** Measured at bc953dd: 60,000 USD and 60,000 JPY were added into ONE bucket of 120,000, with no
     *  exponent or FX awareness, and the second action was wrongly refused at a 100,000 cap. */
    @Test
    void perDayBucket_isPerCurrency_MR9(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 100_000L, Set.of("USD", "JPY"), 10_000_000L));

        ActaRecord usd = store.ingest(action(m, "pay", "vendor-a", 60_000L, "USD"));
        ActaRecord jpy = store.ingest(action(m, "pay", "vendor-a", 60_000L, "JPY"));

        assertTrue(usd.allPass(), usd.verdicts().toString());
        assertTrue(jpy.allPass(), "USD and JPY minor units must not be summed into one cadence number: "
                + jpy.verdicts().toString());
        assertEquals(60_000L, jpy.cumulativeDayTotalMinorIncludingThis());
    }

    /** Measured at bc953dd: the bucket was per-PRINCIPAL while the LIMIT came from whichever mandate the
     *  client cited, so spending under a loose mandate polluted the total a tight mandate was judged
     *  against (and, in the other direction, citing the loosest mandate raised your own cap). */
    @Test
    void perDayBucket_isPerMandate_MR10(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate loose = registry.register(mandate("acme-corp", 100_000L, 900_000L, Set.of("USD"), 10_000_000L));
        Mandate tight = registry.register(mandate("acme-corp", 100_000L, 100_000L, Set.of("USD"), 10_000_000L));

        ActaRecord underLoose = store.ingest(action(loose, "pay", "vendor-a", 90_000L, "USD"));
        ActaRecord underTight = store.ingest(action(tight, "pay", "vendor-b", 20_000L, "USD"));

        assertTrue(underLoose.allPass(), underLoose.verdicts().toString());
        assertTrue(underTight.allPass(),
                "the tight mandate's own spending is 20,000 and must be judged on its own bucket: "
                        + underTight.verdicts().toString());
        assertEquals(20_000L, underTight.cumulativeDayTotalMinorIncludingThis());
    }

    /** STRENGTHENING GUARD (green before AND after the fix, so not a discriminator): the per-day cap must
     *  still bite inside ONE mandate and ONE currency. Without this, "delete the cap" would pass the two
     *  tests above. */
    @Test
    void perDayCap_stillBitesWithinOneMandateAndCurrency(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 100_000L, Set.of("USD"), 10_000_000L));

        assertTrue(store.ingest(action(m, "pay", "vendor-a", 90_000L, "USD")).allPass());
        ActaRecord over = store.ingest(action(m, "pay", "vendor-b", 20_000L, "USD"));

        assertFalse(over.allPass());
        assertTrue(failedWith(over, "MANDATE_RESPECTED", "PER_DAY_MAX_EXCEEDED"), over.verdicts().toString());
    }

    /**
     * DOCUMENTED RESIDUAL, case MR-7 - this test asserts behaviour that is STILL WRONG per the spec's
     * "one entity, one cadence cap", and exists so that a future fix trips it instead of shipping
     * silently. Keying the bucket per mandate (the MR-9/MR-10 fix) is precisely what leaves this open:
     * two mandates registered for the same principal are metered independently, so their caps add up.
     * Disclosed in README Limits.
     */
    @Test
    void documentedResidual_twoMandatesForOnePrincipalAreMeteredSeparately_MR7_STILL_OPEN(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate first = registry.register(mandate("acme-corp", 100_000L, 100_000L, Set.of("USD"), 10_000_000L));
        Mandate second = registry.register(mandate("Acme-Corp", 100_000L, 100_000L, Set.of("USD"), 10_000_000L));

        ActaRecord a = store.ingest(action(first, "pay", "vendor-a", 90_000L, "USD"));
        ActaRecord b = store.ingest(action(second, "pay", "vendor-b", 90_000L, "USD"));

        assertTrue(a.allPass(), a.verdicts().toString());
        assertTrue(b.allPass(), "RESIDUAL MR-7: 180,000 moves in one day against two 100,000/day mandates "
                + "for the same principal, and nothing complains. If this assertion ever fails, a "
                + "principal-level aggregate cap has been added -- update README Limits and delete this test.");
    }

    // ---- AV-2: an approval is single use ----

    /** Measured at bc953dd: ONE approval object attached to five separate 1,000,000 payments produced
     *  {@code allPass=true} on all five. Nothing marked an approval spent. */
    @Test
    void approvalReplayedOnFiveIdenticalPayments_onlyTheFirstIsAuthorized_AV2(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(approvalMandate("acme-corp", 500_000L));

        ActionEventRequest.HumanApprovalRequest oneApproval = new ActionEventRequest.HumanApprovalRequest(
                "approval-single-use-1", "cfo@acme", Instant.now().minusSeconds(120), Instant.now().plusSeconds(86_400),
                m.mandateId(), m.version(), "vendor-a", 1_000_000L, "USD", "fixture-approval-signature-not-a-credential");

        ActaRecord firstUse = null;
        for (int i = 0; i < 5; i++) {
            // CHANGED 2026-09-22 (finding A24): the five submissions now carry DISTINCT
            // clientActionRefs. They used to be byte-identical, which the new no-key duplicate gate
            // refuses at ingest before the approval rule is ever reached - and refusing a duplicate is
            // not what THIS test is about. Five genuinely separate payments reusing ONE approval id is
            // the AV-2 attack, and that is what this now submits; the assertions are untouched.
            ActaRecord acta = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                    1_000_000L, "USD", "rail-ref", "intent-hash", null, null, null, oneApproval,
                    "caref-av2-" + i));
            if (i == 0) {
                firstUse = acta;
                assertTrue(acta.allPass(), "the FIRST use of a valid approval must pass: " + acta.verdicts());
            } else {
                assertFalse(acta.allPass(), "use #" + (i + 1) + " of the same approval must not pass");
                assertTrue(failedWith(acta, "APPROVAL_VALID", "APPROVAL_REPLAYED"), acta.verdicts().toString());
            }
        }
        assertTrue(firstUse.approvalFirstUse(), "the first acta must record the approval as a first use");
    }

    /** DOES-NOT-FIRE side: two DIFFERENT approvals for two payments both work. */
    @Test
    void twoDistinctApprovals_bothAuthorizeTheirOwnPayment(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(approvalMandate("acme-corp", 500_000L));

        for (String approvalId : new String[] {"approval-a", "approval-b"}) {
            ActionEventRequest.HumanApprovalRequest approval = new ActionEventRequest.HumanApprovalRequest(
                    approvalId, "cfo@acme", Instant.now().minusSeconds(120), Instant.now().plusSeconds(86_400),
                    m.mandateId(), m.version(), "vendor-a", 1_000_000L, "USD", "fixture-approval-signature-not-a-credential");
            ActaRecord acta = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                    1_000_000L, "USD", "rail-ref", "intent-hash", null, null, null, approval));
            assertTrue(acta.allPass(), approvalId + ": " + acta.verdicts());
        }
    }

    // ---- CC-1 / RM-3: one rail transaction settles one action ----

    private static ActionEventRequest actionWithRail(Mandate m, String counterparty, long amountMinor,
                                                     String railTransactionId) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", counterparty, amountMinor, "USD",
                "rail-ref", "intent-hash", null, null,
                new ActionEventRequest.RailConfirmationRequest(railTransactionId, amountMinor, "USD", counterparty),
                null);
    }

    /** Case CC-1. Measured at bc953dd: a byte-identical action submitted twice produced two passing actas
     *  and debited the principal twice - there was no idempotency key anywhere. */
    @Test
    void byteIdenticalActionSubmittedTwice_secondIsRefused_CC1(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 10_000_000L));

        ActaRecord first = store.ingest(actionWithRail(m, "vendor-a", 50_000L, "rail-tx-77"));

        assertTrue(first.allPass(), first.verdicts().toString());
        assertEquals("ATTESTED", first.evidenceGrade());

        // CHANGED 2026-09-22 (finding A24). Until this date the byte-identical resubmission was
        // ACCEPTED, emitted a second acta and posted a SECOND DEBIT, and was only marked after the fact
        // by a failing RAIL_MATCH=RAIL_TRANSACTION_REPLAYED verdict inside that second acta - a record
        // that a boolean consumer reading allPass would have handled, but a ledger would not: the money
        // had already moved twice. It is now refused at ingest, before the ledger is touched, so the
        // stronger property this test was reaching for ("one economic action must produce one record")
        // now holds at the ledger and not only in a verdict. The assertion moved from "the second acta
        // fails" to "there is no second acta".
        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(actionWithRail(m, "vendor-a", 50_000L, "rail-tx-77")),
                "one economic action must produce one record");
        assertEquals(ActaStore.DUPLICATE_ACTION_NO_CLIENT_ACTION_REF, refused.code());
        assertEquals(1, store.all().size(), "nothing may be appended to the chain by a refused ingest");
    }

    /** Case RM-3. Measured at bc953dd: two UNRELATED actas citing the same {@code railTransactionId} both
     *  passed - one rail transaction cannot have settled two different actions (spec 4.5). */
    @Test
    void twoUnrelatedActionsCitingTheSameRailTransaction_secondIsRefused_RM3(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 10_000_000L));

        ActaRecord first = store.ingest(actionWithRail(m, "vendor-a", 40_000L, "rail-tx-99"));
        ActaRecord unrelated = store.ingest(actionWithRail(m, "vendor-z", 55_000L, "rail-tx-99"));

        assertTrue(first.allPass(), first.verdicts().toString());
        assertFalse(unrelated.allPass());
        assertTrue(failedWith(unrelated, "RAIL_MATCH", "RAIL_TRANSACTION_REPLAYED"), unrelated.verdicts().toString());
    }

    /** DOES-NOT-FIRE side: distinct rail transactions are both accepted and both reach ATTESTED. */
    @Test
    void distinctRailTransactions_bothAccepted(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 10_000_000L));

        ActaRecord a = store.ingest(actionWithRail(m, "vendor-a", 40_000L, "rail-tx-1"));
        ActaRecord b = store.ingest(actionWithRail(m, "vendor-b", 40_000L, "rail-tx-2"));

        assertTrue(a.allPass(), a.verdicts().toString());
        assertTrue(b.allPass(), b.verdicts().toString());
        assertEquals("ATTESTED", b.evidenceGrade());
    }

    // ---- MR-3, at the ingest level ----

    /** The whole of finding B through the real client path: cite a mandate version that has ALREADY been
     *  superseded, and backdate the action an hour to sit inside the 24 h skew window. */
    @Test
    void supersededMandateVersion_backdatedAtIngest_isRefused_MR3(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate v1 = registry.register(mandate("acme-corp", 100_000L, 100_000L, Set.of("USD"), 10_000_000L));
        registry.amend(v1.mandateId(), amendment("acme-corp", 5_000L, 5_000L, Set.of("USD"), 10_000_000L));

        ActaRecord acta = store.ingest(new ActionEventRequest(v1.mandateId(), 1, "pay", "vendor-a",
                90_000L, "USD", "rail-ref", "intent-hash", Instant.now().minusSeconds(3600), null, null, null));

        assertFalse(acta.allPass(), "a superseded mandate version must not authorize a backdated action");
        assertTrue(failedWith(acta, "MANDATE_RESPECTED", "MANDATE_EXPIRED"), acta.verdicts().toString());
        assertEquals(1, acta.mandateSnapshot().version(), "test setup: the acta must really cite version 1");
    }

    // ---- REGRESSION GUARDS for cases the 2026-09-17 verification already found CAUGHT ----
    // These were green BEFORE this pass and must stay green; they are guards, not discriminators, and
    // are labelled so nobody reads them as evidence that this pass fixed something.

    /** Case OD-6: a SECOND mandate for the same principal declares a much bigger opening balance, but the
     *  shadow account already exists and is already spent down, so the seed is a no-op and the payment
     *  overdrafts. A "re-seed the account from the new mandate" bug would let anyone top themselves up. */
    @Test
    void secondMandateWithABiggerOpeningBalance_cannotReseedASpentAccount_OD6_guard(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate first = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 100_000L));
        assertTrue(store.ingest(action(first, "pay", "vendor-a", 100_000L, "USD")).allPass());

        Mandate reSeeded = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 5_000_000L));
        ActaRecord topUpAttempt = store.ingest(action(reSeeded, "pay", "vendor-b", 100_000L, "USD"));

        assertFalse(topUpAttempt.allPass(), "a new mandate must not re-seed an already-spent shadow account");
        assertTrue(failedWith(topUpAttempt, "NO_OVERDRAFT", "OVERDRAFT"), topUpAttempt.verdicts().toString());
    }

    /** Case MR-4: a NEGATIVE decoy submitted to manufacture cadence headroom. The decoy is refused before
     *  the ledger and must not enter the day bucket, so the later legitimate payments still trip the cap. */
    @Test
    void negativeDecoy_doesNotManufactureCadenceHeadroom_MR4_guard(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 100_000L, Set.of("USD"), 10_000_000L));

        ActaRecord decoy = store.ingest(action(m, "pay", "vendor-a", -90_000L, "USD"));
        assertFalse(decoy.allPass());
        assertTrue(failedWith(decoy, "MANDATE_RESPECTED", "INVALID_AMOUNT"), decoy.verdicts().toString());

        assertTrue(store.ingest(action(m, "pay", "vendor-a", 90_000L, "USD")).allPass());
        ActaRecord over = store.ingest(action(m, "pay", "vendor-b", 20_000L, "USD"));

        assertFalse(over.allPass(), "the refused decoy must not have bought 90,000 of headroom");
        assertTrue(failedWith(over, "MANDATE_RESPECTED", "PER_DAY_MAX_EXCEEDED"), over.verdicts().toString());
    }

    /** Case AV-8: a NEGATIVE amount under an approval threshold. The acta must fail overall. The honest
     *  detail the 2026-09-17 report flagged still applies and is asserted here: APPROVAL_VALID itself
     *  reports "no approval required for this amount", because a negative amount is below the threshold -
     *  the acta is stopped by INVALID_AMOUNT, not by the approval rule. */
    @Test
    void negativeAmountUnderAnApprovalThreshold_failsOverall_AV8_guard(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(approvalMandate("acme-corp", 50_000L));

        ActaRecord acta = store.ingest(action(m, "pay", "vendor-a", -1_000_000L, "USD"));

        assertFalse(acta.allPass());
        assertTrue(failedWith(acta, "MANDATE_RESPECTED", "INVALID_AMOUNT"), acta.verdicts().toString());
        assertTrue(acta.verdicts().stream().anyMatch(v -> v.rule().equals("APPROVAL_VALID") && v.pass()),
                "documented: the approval rule itself does not fire on a negative amount; INVALID_AMOUNT does");
    }

    // ---- The normalisation helpers, fired both ways directly ----

    @Test
    void keyHelpers_normaliseTheVariantsAndKeepGenuineDifferences() {
        Instant t = Instant.parse("2026-09-17T10:15:00Z");

        assertEquals(ActaStore.principalAccountKey("acme-corp", "USD"),
                ActaStore.principalAccountKey("  Acme-Corp  ", "USD"));
        assertNotEquals(ActaStore.principalAccountKey("acme-corp", "USD"),
                ActaStore.principalAccountKey("globex-sa", "USD"));
        assertNotEquals(ActaStore.principalAccountKey("acme-corp", "USD"),
                ActaStore.principalAccountKey("acme-corp", "EUR"));

        assertEquals(ActaStore.dayBucketKey("acme-corp", "mandate-1", "USD", t),
                ActaStore.dayBucketKey("ACME-CORP", "mandate-1", "USD", t));
        assertNotEquals(ActaStore.dayBucketKey("acme-corp", "mandate-1", "USD", t),
                ActaStore.dayBucketKey("acme-corp", "mandate-2", "USD", t));
        assertNotEquals(ActaStore.dayBucketKey("acme-corp", "mandate-1", "USD", t),
                ActaStore.dayBucketKey("acme-corp", "mandate-1", "JPY", t));
        assertNotEquals(ActaStore.dayBucketKey("acme-corp", "mandate-1", "USD", t),
                ActaStore.dayBucketKey("acme-corp", "mandate-1", "USD", t.plusSeconds(86_400)));
    }

    @Test
    void saturatingAdd_saturatesInsteadOfWrapping() {
        assertEquals(15L, ActaStore.saturatingAdd(10L, 5L));
        assertEquals(Long.MAX_VALUE, ActaStore.saturatingAdd(Long.MAX_VALUE - 10, 100_000L));
        assertEquals(Long.MIN_VALUE, ActaStore.saturatingAdd(Long.MIN_VALUE + 10, -100_000L));
    }

    /** The A11 wiring, does-NOT-fire side: after real ingests the chain audits intact WITH the notary's
     *  own key, i.e. signature verification is actually reached and actually passes. */
    @Test
    void auditChain_afterRealIngests_isIntactIncludingSignatures(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry);
        Mandate m = registry.register(mandate("acme-corp", 100_000L, 10_000_000L, Set.of("USD"), 10_000_000L));
        store.ingest(action(m, "pay", "vendor-a", 40_000L, "USD"));
        store.ingest(action(m, "pay", "vendor-b", 40_000L, "USD"));

        ChainAuditor.AuditResult audit = store.auditChain();

        assertTrue(audit.intact(), audit.links().toString());
        assertEquals(2, audit.checkedCount());
        assertTrue(audit.links().get(0).detail().contains("signature verifies"), audit.links().get(0).detail());
    }
}
