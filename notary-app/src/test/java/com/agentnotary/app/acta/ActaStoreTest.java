package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Focused unit tests on {@link ActaStore} directly (no Spring context needed), covering ingest-time
 * behaviour that the pure {@code InvariantVerifier} tests cannot exercise on their own: which timestamp
 * feeds the per-day cadence bucket, and what happens to the ledger on a non-positive amount.
 */
class ActaStoreTest {

    private static MandateRequest mandateRequest() {
        return new MandateRequest("acme-corp", "agent-007", Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), 10_000L, 12_000L, Set.of("USD"), Set.of(), Set.of(),
                null, 100_000L);
    }

    private static ActionEventRequest actionAt(Mandate mandate, String counterparty, long amountMinor, Instant occurredAt) {
        return new ActionEventRequest(mandate.mandateId(), mandate.version(), "pay", counterparty, amountMinor,
                "USD", "rail-ref", "intent-hash", occurredAt, null, null, null);
    }

    /** ActaStore configured with a generous timestamp skew, so this test isolates the DAY-BUCKET fix
     *  (MR-1) from the SEPARATE timestamp-skew fix (MR-2, already covered on its own in
     *  {@code InvariantVerifierTest}) — otherwise a historical {@code occurredAt} far from real
     *  wall-clock "now" would fail TIMESTAMP_SKEW first and never reach the per-day check at all. */
    private static ActaStore newStoreWithGenerousSkew(Path keyDir, MandateRegistry registry) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, new LedgerBook(), new NotaryKeyManager(), "P365D");
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect MR-1). RED evidence captured pre-fix:
     * {@code mvn -pl notary-core,notary-app test
     * -Dtest=ActaStoreTest#perDayCadence_keyedByClientOccurredAt_PROVES_MR1_BUG_evadesLimitAcrossDeclaredDays
     * -Dsurefire.failIfNoSpecifiedTests=false} -> "Tests run: 1, Failures: 0" (two actions, real-time
     * adjacent, together 14,000 over a 12,000 per-day limit, evaded it via two different CLIENT-declared
     * "days"). Now GREEN: both submitted back-to-back (same real receivedAt-ish instant, different
     * client-declared occurredAt "days"), the SECOND one correctly fails PER_DAY_MAX_EXCEEDED because
     * the bucket key is the notary's OWN receive time, not the client's declared day.
     */
    @Test
    void perDayCadence_keyedByReceivedAt_correctlyCombinesActionsFromDifferentDeclaredDays_MR1_FIXED(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStoreWithGenerousSkew(keyDir, registry);
        Mandate mandate = registry.register(mandateRequest());

        Instant day1 = Instant.parse("2026-06-01T12:00:00Z");
        Instant day2 = Instant.parse("2026-06-05T12:00:00Z"); // a client-chosen, DIFFERENT declared day

        ActaRecord first = store.ingest(actionAt(mandate, "vendor-a", 7_000L, day1));
        ActaRecord second = store.ingest(actionAt(mandate, "vendor-b", 7_000L, day2));

        assertTrue(first.allPass(), first.verdicts().toString());
        assertFalse(second.allPass(), "7,000 + 7,000 = 14,000 real-time-adjacent USD, over the 12,000 "
                + "per-day limit, must be caught regardless of the two different CLIENT-declared 'days'");
        boolean perDayFailed = second.verdicts().stream()
                .anyMatch(v -> v.rule().equals("MANDATE_RESPECTED") && !v.pass() && v.detail().contains("PER_DAY_MAX_EXCEEDED"));
        assertTrue(perDayFailed, second.verdicts().toString());
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect OD-2 wiring): a non-positive amount must never reach
     * the ledger (it would flip which leg loses money — see InvariantVerifier's OD-1 fix), and the acta
     * must still be emitted, failing MANDATE_RESPECTED with INVALID_AMOUNT.
     */
    @Test
    void ingest_nonPositiveAmount_neverPostsToLedger_andFailsInvalidAmount(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStoreWithGenerousSkew(keyDir, registry);
        Mandate mandate = registry.register(mandateRequest());

        ActaRecord acta = store.ingest(actionAt(mandate, "vendor-a", -50_000L, Instant.parse("2026-06-01T12:00:00Z")));

        assertFalse(acta.allPass());
        assertEquals(List.of("MANDATE_RESPECTED"), acta.failingRules());
        assertEquals(acta.ledgerEffect().debitPreBalanceMinor(), acta.ledgerEffect().debitPostBalanceMinor(),
                "a rejected amount must not move the ledger");
        assertEquals(acta.ledgerEffect().creditPreBalanceMinor(), acta.ledgerEffect().creditPostBalanceMinor());

        // A SUBSEQUENT valid action must see the ORIGINAL, untouched opening balance.
        ActaRecord validAfter = store.ingest(actionAt(mandate, "vendor-a", 1_000L, Instant.parse("2026-06-01T12:05:00Z")));
        assertTrue(validAfter.allPass(), validAfter.verdicts().toString());
        assertEquals(100_000L, validAfter.ledgerEffect().debitPreBalanceMinor());
    }
}
