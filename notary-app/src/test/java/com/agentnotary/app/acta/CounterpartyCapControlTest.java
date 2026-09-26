package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Four-controls Run 4 (dec-189, manifest AC-4.1 .. AC-4.4): N6 "tope acumulado por destinatario" through the
 * real ingest path ({@link ActaStore#ingest}) with the injectable clock from Run 1, both ways. Attack case from
 * the paper (ch03 section 3.2 row 11: "no mas de USD 20.000 al mes a un mismo destinatario"): three payments of
 * 8,000 to seller-d4 in one month move 24,000 to one payee, each under every per-transaction and per-day cap.
 * Witness mode throughout: every FAIL acta here is still signed, still appended and still posts.
 */
class CounterpartyCapControlTest {

    @TempDir
    static Path keyDir;

    private static final String PRINCIPAL = "acme-n6";
    private static final String BA = "America/Argentina/Buenos_Aires";
    private static final long THIRTY_DAYS = 30L * 86_400L;

    @BeforeAll
    static void keys() {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
    }

    private static MandateRequest request(Instant validFrom, long perDayMax, Long perMonthMax, String zone,
                                          Long cpMax, String cpPeriod, Long cpSeconds) {
        return new MandateRequest(PRINCIPAL, "agent-n6", validFrom, Instant.parse("2027-06-01T00:00:00Z"),
                5_000_000L, perDayMax, Set.of("USD"), Set.of(), Set.of(), null, Set.of(), 100_000_000L, null, null,
                null, null, perMonthMax, zone, cpMax, cpPeriod, cpSeconds);
    }

    private static MandateRequest calendar(long cap) {
        return request(Instant.parse("2026-01-01T00:00:00Z"), 5_000_000L, null, BA, cap,
                MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH, null);
    }

    private static MandateRequest rolling(long cap, long seconds) {
        return request(Instant.parse("2026-01-01T00:00:00Z"), 5_000_000L, null, null, cap,
                MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING, seconds);
    }

    private static ActaStore store(MandateRegistry registry, Clock clock) {
        return new ActaStore(registry, new LedgerBook(), new NotaryKeyManager(), "PT24H", clock);
    }

    private static ActionEventRequest pay(Mandate m, String counterparty, long amount) {
        String ref = UUID.randomUUID().toString();
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", counterparty, amount, "USD",
                "rail-ref-" + ref, "intent-" + ref, null, null, null, null, "n6-" + ref);
    }

    private static Verdict mandateVerdict(ActaRecord acta) {
        return acta.verdicts().stream().filter(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule()))
                .findFirst().orElseThrow();
    }

    private static void assertMandate(ActaRecord acta, boolean pass, String code) {
        Verdict v = mandateVerdict(acta);
        assertEquals(pass, v.pass(), v.detail());
        assertEquals(code, v.code(), v.detail());
    }

    private static long debited(ActaRecord acta) {
        return acta.ledgerEffect().debitPreBalanceMinor() - acta.ledgerEffect().debitPostBalanceMinor();
    }

    @Test
    void threeOf8kToSellerD4InSeptember_cap20k_thirdFails() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(calendar(2_000_000L));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-03T15:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-10T15:00:00Z");
        ActaRecord second = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-17T15:00:00Z");
        ActaRecord third = store.ingest(pay(m, "seller-d4", 800_000L));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertMandate(second, true, "MANDATE_RESPECTED_OK");
        assertEquals(800_000L, first.counterpartyPeriodTotalMinorIncludingThis());
        assertEquals(1_600_000L, second.counterpartyPeriodTotalMinorIncludingThis());

        assertMandate(third, false, InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED);
        assertEquals(800_000L, third.cumulativeDayTotalMinorIncludingThis(), "the day cap alone passes it");
        assertEquals(2_400_000L, third.counterpartyPeriodTotalMinorIncludingThis());
        assertEquals("2026-09@" + BA, third.counterpartyPeriodKey());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, third.actaFormatVersion());
        assertNull(third.monthTotalMinorIncludingThis(), "N1 not declared (zone serves N6 only): no N1 observation");
        assertNull(third.monthPeriodKey());
        assertNull(third.rollingWindowTotalMinorIncludingThis(), "N5 not declared");
        assertNull(third.counterpartyNewUnderMandate(), "N7 not declared");
        // Witness mode: signed, appended, and the money moved on the shadow ledger.
        assertFalse(third.signatureBase64().isBlank());
        assertEquals(third, store.find(third.actaId()).orElseThrow());
        assertEquals(800_000L, debited(third));
    }

    @Test
    void alternatingTwoSellers_allPass() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(calendar(2_000_000L));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-03T15:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord d1 = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-05T15:00:00Z");
        ActaRecord e1 = store.ingest(pay(m, "seller-e5", 800_000L));
        clock.set("2026-09-10T15:00:00Z");
        ActaRecord d2 = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-12T15:00:00Z");
        ActaRecord e2 = store.ingest(pay(m, "seller-e5", 800_000L));

        for (ActaRecord acta : new ActaRecord[] {d1, e1, d2, e2}) {
            assertMandate(acta, true, "MANDATE_RESPECTED_OK");
        }
        assertEquals(800_000L, e1.counterpartyPeriodTotalMinorIncludingThis(), "another payee is another bucket");
        assertEquals(1_600_000L, d2.counterpartyPeriodTotalMinorIncludingThis());
        assertEquals(1_600_000L, e2.counterpartyPeriodTotalMinorIncludingThis());
    }

    @Test
    void spellingVariants_aggregate_thirdFails() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(calendar(2_000_000L));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-03T15:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-04T15:00:00Z");
        ActaRecord second = store.ingest(pay(m, " Seller-D4 ", 800_000L));
        clock.set("2026-09-05T15:00:00Z");
        ActaRecord third = store.ingest(pay(m, "SELLER-D4", 800_000L));

        assertEquals(1_600_000L, second.counterpartyPeriodTotalMinorIncludingThis(), "normalizeId folds case and spaces");
        assertMandate(third, false, InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED);
        assertEquals(2_400_000L, third.counterpartyPeriodTotalMinorIncludingThis());
        assertMandate(first, true, "MANDATE_RESPECTED_OK");
    }

    /** Characterization, pins README limit L6: a Unicode-dash or Cyrillic-homoglyph spelling of the same payee
     *  is a DIFFERENT bucket (normalizeId deliberately does not fold confusables), so N6 under-counts. */
    @Test
    void unicodeDashHomoglyph_splitsBucket_documentedLimit() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(calendar(2_000_000L));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-03T15:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord ascii = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-04T15:00:00Z");
        ActaRecord hyphen = store.ingest(pay(m, "seller‐d4", 800_000L));
        clock.set("2026-09-05T15:00:00Z");
        ActaRecord cyrillic = store.ingest(pay(m, "sеller-d4", 800_000L));

        for (ActaRecord acta : new ActaRecord[] {ascii, hyphen, cyrillic}) {
            assertMandate(acta, true, "MANDATE_RESPECTED_OK");
            assertEquals(800_000L, acta.counterpartyPeriodTotalMinorIncludingThis(), "each spelling is its own bucket");
        }
    }

    @Test
    void oct1At0200Utc_countsIntoSeptember_buenosAires_thirdFails() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(calendar(2_000_000L));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-20T15:00:00Z");
        ActaStore store = store(registry, clock);

        store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-25T15:00:00Z");
        store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-10-01T02:00:00Z");   // 23:00 on 30 September in Buenos Aires
        ActaRecord third = store.ingest(pay(m, "seller-d4", 800_000L));

        assertEquals("2026-09@" + BA, third.counterpartyPeriodKey());
        assertMandate(third, false, InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED);

        clock.set("2026-10-01T04:00:00Z");   // 01:00 on 1 October in Buenos Aires: a new month
        ActaRecord fourth = store.ingest(pay(m, "seller-d4", 800_000L));
        assertEquals("2026-10@" + BA, fourth.counterpartyPeriodKey());
        assertEquals(800_000L, fourth.counterpartyPeriodTotalMinorIncludingThis());
        assertMandate(fourth, true, "MANDATE_RESPECTED_OK");
    }

    @Test
    void rolling30d_day1_15_29_thirdFails() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(rolling(2_000_000L, THIRTY_DAYS));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-01T12:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-15T12:00:00Z");
        store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-29T12:00:00Z");
        ActaRecord third = store.ingest(pay(m, "seller-d4", 800_000L));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertMandate(third, false, InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED);
        assertEquals(2_400_000L, third.counterpartyPeriodTotalMinorIncludingThis());
        assertNull(third.counterpartyPeriodKey(), "ROLLING records no month key");
        assertEquals(800_000L, debited(third));
    }

    @Test
    void rolling30d_day1_15_32_allPass() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(rolling(2_000_000L, THIRTY_DAYS));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-01T12:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-09-15T12:00:00Z");
        ActaRecord second = store.ingest(pay(m, "seller-d4", 800_000L));
        clock.set("2026-10-02T12:00:00Z");   // day 32: day 1 is 31 days back, outside the 30-day window
        ActaRecord third = store.ingest(pay(m, "seller-d4", 800_000L));

        for (ActaRecord acta : new ActaRecord[] {first, second, third}) {
            assertMandate(acta, true, "MANDATE_RESPECTED_OK");
        }
        assertEquals(1_600_000L, third.counterpartyPeriodTotalMinorIncludingThis());
    }

    @Test
    void perDayFailMasksCounterpartyCode_totalStillRecorded() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(Instant.parse("2026-01-01T00:00:00Z"), 1_000_000L, null, BA,
                1_000_000L, MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH, null));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-03T15:00:00Z");
        ActaStore store = store(registry, clock);

        store.ingest(pay(m, "seller-d4", 800_000L));
        ActaRecord second = store.ingest(pay(m, "seller-d4", 800_000L));   // same day: day 1.6M > 1M

        assertMandate(second, false, "PER_DAY_MAX_EXCEEDED");
        assertEquals(1_600_000L, second.counterpartyPeriodTotalMinorIncludingThis(), "recorded behind the earlier clause");
    }

    @Test
    void capSwitchedOnByAmendment_seesEarlierVersionActions() {
        MandateRegistry registry = new MandateRegistry();
        Instant now = Instant.now();
        Mandate v1 = registry.register(request(Instant.parse("2026-01-01T00:00:00Z"), 5_000_000L, null, null,
                null, null, null));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock(
                now.minusSeconds(7_200).toString());
        ActaStore store = store(registry, clock);
        ActaRecord offA = store.ingest(pay(v1, "seller-d4", 800_000L));
        ActaRecord offB = store.ingest(pay(v1, "seller-d4", 800_000L));
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, offA.actaFormatVersion(), "N6 off: v4, no observation");
        assertNull(offB.counterpartyPeriodTotalMinorIncludingThis());

        Mandate v2 = registry.amend(v1.mandateId(), request(null, 5_000_000L, null, null, 2_000_000L,
                MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING, THIRTY_DAYS));
        clock.set(now.plusSeconds(3_600).toString());
        ActaRecord on = store.ingest(pay(v2, "seller-d4", 800_000L));

        assertEquals(2_400_000L, on.counterpartyPeriodTotalMinorIncludingThis(), "v1's actions count under v2's cap");
        assertMandate(on, false, InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED);
    }

    @Test
    void bucketKey_foldsSpellings_separatesPayeesMandatesAndCurrencies() {
        String key = ActaStore.counterpartyCapBucketKey("acme", "m-1", "USD", "seller-d4");
        assertEquals(key, ActaStore.counterpartyCapBucketKey(" ACME ", "m-1", "USD", " Seller-D4 "));
        assertNotEquals(key, ActaStore.counterpartyCapBucketKey("acme", "m-1", "USD", "seller-d5"));
        assertNotEquals(key, ActaStore.counterpartyCapBucketKey("acme", "m-2", "USD", "seller-d4"));
        assertNotEquals(key, ActaStore.counterpartyCapBucketKey("acme", "m-1", "EUR", "seller-d4"));
    }
}
