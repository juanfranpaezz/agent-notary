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
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Four-controls Run 3 (dec-189, manifest AC-3.1 .. AC-3.3): N1 "tope por periodo", calendar month only,
 * through the real ingest path ({@link ActaStore#ingest}) with the injectable clock from Run 1, both ways.
 * Attack case from the paper (ch03 section 3.4: "'Por mes' ... es lo que todo operador dice en voz alta"):
 * three days of 40,000 under a 50,000 daily cap move 120,000 in a month budgeted at 100,000. Witness mode
 * throughout: every FAIL acta here is still signed, still appended and still posts.
 */
class MonthCapControlTest {

    @TempDir
    static Path keyDir;

    private static final String PRINCIPAL = "acme-n1";
    private static final String BA = "America/Argentina/Buenos_Aires";

    @BeforeAll
    static void keys() {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
    }

    private static MandateRequest request(long perTransactionMax, long perDayMax, Long windowSeconds,
                                          Long windowMaxMinor, Long perMonthMax, String zone) {
        return new MandateRequest(PRINCIPAL, "agent-n1", Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), perTransactionMax, perDayMax, Set.of("USD"), Set.of(),
                Set.of(), null, Set.of(), 100_000_000L, null, windowSeconds, windowMaxMinor, null, perMonthMax, zone);
    }

    private static ActaStore store(MandateRegistry registry, Clock clock) {
        return new ActaStore(registry, new LedgerBook(), new NotaryKeyManager(), "PT24H", clock);
    }

    private static ActionEventRequest pay(Mandate m, long amount) {
        String ref = UUID.randomUUID().toString();
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", "seller-n1", amount, "USD",
                "rail-ref-" + ref, "intent-" + ref, null, null, null, null, "n1-" + ref);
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
    void threeDaysOf40kSameMonth_under50kDaily_thirdFailsPerMonthMax() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, null, null, 10_000_000L, BA));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-10T15:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, 4_000_000L));
        clock.set("2026-09-11T15:00:00Z");
        ActaRecord second = store.ingest(pay(m, 4_000_000L));
        clock.set("2026-09-12T15:00:00Z");
        ActaRecord third = store.ingest(pay(m, 4_000_000L));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertMandate(second, true, "MANDATE_RESPECTED_OK");
        assertEquals(4_000_000L, first.monthTotalMinorIncludingThis());
        assertEquals(8_000_000L, second.monthTotalMinorIncludingThis());

        assertMandate(third, false, InvariantVerifier.PER_MONTH_MAX_EXCEEDED);
        assertEquals(4_000_000L, third.cumulativeDayTotalMinorIncludingThis(), "the day cap alone passes it");
        assertEquals(12_000_000L, third.monthTotalMinorIncludingThis());
        assertEquals("2026-09@" + BA, third.monthPeriodKey());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, third.actaFormatVersion());
        assertNull(third.rollingWindowTotalMinorIncludingThis(), "N5 not declared: no N5 observation recorded");
        assertNull(third.counterpartyNewUnderMandate(), "N7 not declared: no N7 observation recorded");
        // Witness mode: signed, appended, and the money moved on the shadow ledger.
        assertFalse(third.signatureBase64().isBlank());
        assertEquals(third, store.find(third.actaId()).orElseThrow());
        assertEquals(4_000_000L, debited(third));
    }

    @Test
    void sameThreeAcrossTwoMonths_allPass() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, null, null, 10_000_000L, BA));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-29T15:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, 4_000_000L));
        clock.set("2026-09-30T15:00:00Z");
        ActaRecord second = store.ingest(pay(m, 4_000_000L));
        clock.set("2026-10-01T15:00:00Z");
        ActaRecord third = store.ingest(pay(m, 4_000_000L));

        for (ActaRecord acta : List.of(first, second, third)) {
            assertMandate(acta, true, "MANDATE_RESPECTED_OK");
        }
        assertEquals(8_000_000L, second.monthTotalMinorIncludingThis());
        assertEquals(4_000_000L, third.monthTotalMinorIncludingThis(), "October starts from zero");
        assertEquals("2026-09@" + BA, second.monthPeriodKey());
        assertEquals("2026-10@" + BA, third.monthPeriodKey());
    }

    @Test
    void oct1At0200Utc_countsIntoSeptember_buenosAiresZone() {
        // Buenos Aires mandate: 02:00 UTC on 1 October is 23:00 on 30 September there -> September.
        MandateRegistry registry = new MandateRegistry();
        Mandate ba = registry.register(request(10_000_000L, 20_000_000L, null, null, 10_000_000L, BA));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-20T15:00:00Z");
        ActaStore store = store(registry, clock);
        store.ingest(pay(ba, 8_000_000L));
        clock.set("2026-10-01T02:00:00Z");
        ActaRecord late = store.ingest(pay(ba, 4_000_000L));
        assertEquals("2026-09@" + BA, late.monthPeriodKey());
        assertEquals(12_000_000L, late.monthTotalMinorIncludingThis());
        assertMandate(late, false, InvariantVerifier.PER_MONTH_MAX_EXCEEDED);

        // The other way: the same two receive times under a UTC mandate fall in two different months.
        MandateRegistry utcRegistry = new MandateRegistry();
        Mandate utc = utcRegistry.register(request(10_000_000L, 20_000_000L, null, null, 10_000_000L, "UTC"));
        RollingWindowControlTest.MutableClock utcClock = new RollingWindowControlTest.MutableClock("2026-09-20T15:00:00Z");
        ActaStore utcStore = store(utcRegistry, utcClock);
        utcStore.ingest(pay(utc, 8_000_000L));
        utcClock.set("2026-10-01T02:00:00Z");
        ActaRecord utcLate = utcStore.ingest(pay(utc, 4_000_000L));
        assertEquals("2026-10@UTC", utcLate.monthPeriodKey());
        assertEquals(4_000_000L, utcLate.monthTotalMinorIncludingThis());
        assertMandate(utcLate, true, "MANDATE_RESPECTED_OK");
    }

    @Test
    void monthBoundarySplit_evadesMonthCap_documentedLimit_rollingCatchesIt() {
        // 80,000 at 22:00 on 30 Sep and 80,000 at 00:30 on 1 Oct (Buenos Aires time) against a 100,000 month.
        // Month cap alone: both pass - the documented limit (README "Limits of N1", manifest L7).
        MandateRegistry registry = new MandateRegistry();
        Mandate monthOnly = registry.register(request(10_000_000L, 20_000_000L, null, null, 10_000_000L, BA));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-10-01T01:00:00Z");
        ActaStore store = store(registry, clock);
        ActaRecord before = store.ingest(pay(monthOnly, 8_000_000L));
        clock.set("2026-10-01T03:30:00Z");
        ActaRecord after = store.ingest(pay(monthOnly, 8_000_000L));
        assertMandate(before, true, "MANDATE_RESPECTED_OK");
        assertMandate(after, true, "MANDATE_RESPECTED_OK");
        assertEquals("2026-09@" + BA, before.monthPeriodKey());
        assertEquals("2026-10@" + BA, after.monthPeriodKey());
        assertEquals(8_000_000L, after.monthTotalMinorIncludingThis());

        // Same mandate with a 24 h rolling window of 100,000 as well: N5 records the split.
        MandateRegistry both = new MandateRegistry();
        Mandate withRolling = both.register(request(10_000_000L, 20_000_000L, 86_400L, 10_000_000L, 10_000_000L, BA));
        RollingWindowControlTest.MutableClock clock2 = new RollingWindowControlTest.MutableClock("2026-10-01T01:00:00Z");
        ActaStore store2 = store(both, clock2);
        ActaRecord before2 = store2.ingest(pay(withRolling, 8_000_000L));
        clock2.set("2026-10-01T03:30:00Z");
        ActaRecord after2 = store2.ingest(pay(withRolling, 8_000_000L));
        assertMandate(before2, true, "MANDATE_RESPECTED_OK");
        assertMandate(after2, false, InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED);
        assertEquals(16_000_000L, after2.rollingWindowTotalMinorIncludingThis());
        assertEquals(8_000_000L, after2.monthTotalMinorIncludingThis(), "month total recorded behind the rolling code");
        assertEquals(8_000_000L, debited(after2));
    }

    @Test
    void capSwitchedOnByAmendmentMidMonth_countsEarlierVersionsActions() {
        // The registry stamps an amendment with the real clock and refuses a backdated validFrom, so v2 is
        // effective from the real "now" T: v1's action is received at T - 60 s (inside v1's window), v2's at
        // T + 60 s. Skipped (visible, not passed) in the 2 minutes around a month boundary in Buenos Aires.
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000_000L, 20_000_000L, null, null, null, null));
        MandateRequest v2Request = new MandateRequest(PRINCIPAL, "agent-n1", null,
                Instant.parse("2099-01-01T00:00:00Z"), 10_000_000L, 20_000_000L, Set.of("USD"), Set.of(), Set.of(),
                null, Set.of(), 100_000_000L, null, null, null, null, 10_000_000L, BA);
        Mandate v2 = registry.amend(v1.mandateId(), v2Request);
        Instant effective = v2.validFrom().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        Instant v1Time = effective.minusSeconds(60);
        Instant v2Time = effective.plusSeconds(60);
        org.junit.jupiter.api.Assumptions.assumeTrue(
                InvariantVerifier.monthPeriodKey(v1Time, BA).equals(InvariantVerifier.monthPeriodKey(v2Time, BA)),
                "within a minute of a month boundary in Buenos Aires");
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock(v1Time.toString());
        ActaStore store = store(registry, clock);
        ActaRecord v1Acta = store.ingest(pay(v1, 6_000_000L));
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, v1Acta.actaFormatVersion(), "control-free v1 stays v4");
        assertNull(v1Acta.monthTotalMinorIncludingThis());
        assertMandate(v1Acta, true, "MANDATE_RESPECTED_OK");

        clock.set(v2Time.toString());
        ActaRecord v2Acta = store.ingest(pay(v2, 5_000_000L));
        assertEquals(11_000_000L, v2Acta.monthTotalMinorIncludingThis(), "v1's September action counts");
        assertMandate(v2Acta, false, InvariantVerifier.PER_MONTH_MAX_EXCEEDED);
    }

    @Test
    void berlinOctoberHas31DaysPlusAnHour_firstHourEntryStillCountsInLastHour() {
        // October 2026 in Europe/Berlin runs from 2026-09-30T22:00Z to 2026-10-31T23:00Z (DST ends on 25 Oct):
        // 2,682,000 s, longer than 31 days. The first-hour entry must still be kept at the last hour.
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(10_000_000L, 20_000_000L, null, null, 10_000_000L, "Europe/Berlin"));
        RollingWindowControlTest.MutableClock clock = new RollingWindowControlTest.MutableClock("2026-09-30T22:00:00Z");
        ActaStore store = store(registry, clock);
        ActaRecord firstHour = store.ingest(pay(m, 6_000_000L));
        assertEquals("2026-10@Europe/Berlin", firstHour.monthPeriodKey());
        clock.set("2026-10-31T22:59:59Z");
        ActaRecord lastHour = store.ingest(pay(m, 5_000_000L));
        assertEquals("2026-10@Europe/Berlin", lastHour.monthPeriodKey());
        assertEquals(11_000_000L, lastHour.monthTotalMinorIncludingThis());
        assertMandate(lastHour, false, InvariantVerifier.PER_MONTH_MAX_EXCEEDED);
    }

    @Test
    void monthTotal_saturates_andFiltersByZoneMonth() {
        long sep30At23Ba = Instant.parse("2026-10-01T02:00:00Z").getEpochSecond();
        long oct1At12Ba = Instant.parse("2026-10-01T15:00:00Z").getEpochSecond();
        java.time.ZoneId ba = java.time.ZoneId.of(BA);
        List<long[]> entries = List.of(new long[] {sep30At23Ba, 7L}, new long[] {oct1At12Ba, 5L});
        assertEquals(7L, ActaStore.monthTotal(entries, sep30At23Ba, ba), "September in BA holds only the first");
        assertEquals(12L, ActaStore.monthTotal(entries, oct1At12Ba, ZoneOffset.UTC), "both are October in UTC");
        List<long[]> huge = List.of(new long[] {oct1At12Ba, Long.MAX_VALUE}, new long[] {oct1At12Ba, 1L});
        assertEquals(Long.MAX_VALUE, ActaStore.monthTotal(huge, oct1At12Ba, ba), "saturates instead of wrapping");
        assertNotEquals(Long.MIN_VALUE, ActaStore.monthTotal(huge, oct1At12Ba, ba));
    }
}
