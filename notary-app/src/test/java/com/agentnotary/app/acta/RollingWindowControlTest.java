package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Four-controls Run 2 (dec-189, manifest AC-2.1 .. AC-2.5): N5 "tope movil de velocidad" through the real
 * ingest path ({@link ActaStore#ingest}) with the injectable clock from Run 1, both ways, from the paper's
 * attack case (ch03 section 3.4: "USD 49.000 a las 23:50 y USD 49.000 a las 00:10 ... nuestro balde se
 * vacia a medianoche"). Witness mode throughout: every FAIL acta here is still signed and still posts.
 */
class RollingWindowControlTest {

    @TempDir
    static Path keyDir;

    private static final String PRINCIPAL = "acme-n5";

    @BeforeAll
    static void keys() {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
    }

    /** A clock a test moves by hand, so receive times are planted exactly (23:50, 00:10, ...). */
    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(String iso) {
            this.now = Instant.parse(iso);
        }

        void set(String iso) {
            now = Instant.parse(iso);
        }

        void advanceSeconds(long seconds) {
            now = now.plusSeconds(seconds);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private static MandateRequest request(long perTransactionMax, long perDayMax, long openingBalance,
                                          Long windowSeconds, Long windowMaxMinor, Integer windowMaxCount) {
        return new MandateRequest(PRINCIPAL, "agent-n5", Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), perTransactionMax, perDayMax, Set.of("USD"), Set.of(),
                Set.of(), null, Set.of(), openingBalance, null, windowSeconds, windowMaxMinor, windowMaxCount);
    }

    private static ActaStore store(MandateRegistry registry, Clock clock) {
        return new ActaStore(registry, new LedgerBook(), new NotaryKeyManager(), "PT24H", clock);
    }

    private static ActionEventRequest pay(Mandate m, String counterparty, long amount, Instant occurredAtOrNull) {
        String ref = UUID.randomUUID().toString();
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", counterparty, amount, "USD",
                "rail-ref-" + ref, "intent-" + ref, occurredAtOrNull, null, null, null, "n5-" + ref);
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
    void split49kAt2350And0010Utc_secondFailsRollingWindowMax_whileDayCapPasses() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, 100_000_000L, 86_400L, 5_000_000L, null));
        MutableClock clock = new MutableClock("2026-10-05T23:50:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-a", 4_900_000L, null));
        clock.set("2026-10-06T00:10:00Z");
        ActaRecord second = store.ingest(pay(m, "seller-a", 4_900_000L, null));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertEquals(4_900_000L, first.rollingWindowTotalMinorIncludingThis());
        assertEquals(1, first.rollingWindowCountIncludingThis());

        assertMandate(second, false, InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED);
        assertEquals(4_900_000L, second.cumulativeDayTotalMinorIncludingThis(), "the day cap alone passes it");
        assertEquals(9_800_000L, second.rollingWindowTotalMinorIncludingThis());
        assertEquals(2, second.rollingWindowCountIncludingThis());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, second.actaFormatVersion());
        assertNull(second.counterpartyNewUnderMandate(), "N7 not declared: no N7 observation recorded");
        // Witness mode: signed, appended, and the money moved on the shadow ledger.
        assertFalse(second.signatureBase64().isBlank());
        assertEquals(second, store.find(second.actaId()).orElseThrow());
        assertEquals(4_900_000L, debited(second));
    }

    @Test
    void same49kPair_86401sApart_bothPass() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, 100_000_000L, 86_400L, 5_000_000L, null));
        MutableClock clock = new MutableClock("2026-10-05T23:50:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-a", 4_900_000L, null));
        clock.advanceSeconds(86_401L);
        ActaRecord second = store.ingest(pay(m, "seller-a", 4_900_000L, null));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertMandate(second, true, "MANDATE_RESPECTED_OK");
        assertEquals(4_900_000L, second.rollingWindowTotalMinorIncludingThis());
        assertEquals(1, second.rollingWindowCountIncludingThis());
    }

    @Test
    void exactly86400sApart_windowEdgeExclusive_passes() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, 100_000_000L, 86_400L, 5_000_000L, null));
        MutableClock clock = new MutableClock("2026-10-05T23:50:00Z");
        ActaStore store = store(registry, clock);

        store.ingest(pay(m, "seller-a", 4_900_000L, null));
        clock.advanceSeconds(86_400L);
        ActaRecord second = store.ingest(pay(m, "seller-a", 4_900_000L, null));

        assertMandate(second, true, "MANDATE_RESPECTED_OK");
        assertEquals(4_900_000L, second.rollingWindowTotalMinorIncludingThis(),
                "an action exactly windowSeconds earlier is outside (now - W, now]");
        assertEquals(1, second.rollingWindowCountIncludingThis());
    }

    @Test
    void clientBackdatedOccurredAt_doesNotMoveWindow_stillFails() {
        // Window 3,600 s: the receive times are 20 min apart (inside), the claimed occurredAt values 23 h
        // apart (outside). Keyed by the notary clock the second FAILS; keyed by occurredAt it would pass.
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, 100_000_000L, 3_600L, 5_000_000L, null));
        MutableClock clock = new MutableClock("2026-10-05T23:50:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-a", 4_900_000L, Instant.parse("2026-10-05T01:10:00Z")));
        clock.set("2026-10-06T00:10:00Z");
        ActaRecord second = store.ingest(pay(m, "seller-a", 4_900_000L, Instant.parse("2026-10-06T00:10:00Z")));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertMandate(second, false, InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED);
        assertEquals(9_800_000L, second.rollingWindowTotalMinorIncludingThis());
    }

    @Test
    void fourPaymentsIn10Min_countCap3_fourthFailsRollingWindowCountExceeded() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(1_000_000L, 5_000_000L, 100_000_000L, 3_600L, null, 3));
        MutableClock clock = new MutableClock("2026-10-05T10:00:00Z");
        ActaStore store = store(registry, clock);

        long[] offsets = {0L, 120L, 180L, 300L};   // 10:00, 10:02, 10:05, 10:10
        List<ActaRecord> actas = new java.util.ArrayList<>();
        for (long offset : offsets) {
            clock.advanceSeconds(offset);
            actas.add(store.ingest(pay(m, "seller-" + actas.size(), 100L, null)));
        }
        for (int i = 0; i < 3; i++) {
            assertMandate(actas.get(i), true, "MANDATE_RESPECTED_OK");
            assertEquals(i + 1, actas.get(i).rollingWindowCountIncludingThis());
        }
        assertMandate(actas.get(3), false, InvariantVerifier.ROLLING_WINDOW_COUNT_EXCEEDED);
        assertEquals(4, actas.get(3).rollingWindowCountIncludingThis());
        assertEquals(400L, actas.get(3).rollingWindowTotalMinorIncludingThis(), "total recorded with no amount cap");
        assertEquals(100L, debited(actas.get(3)), "witness mode: the fourth payment posted");
    }

    @Test
    void fourPaymentsSpaced20Min_countCap3_window3600_allPass() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(1_000_000L, 5_000_000L, 100_000_000L, 3_600L, null, 3));
        MutableClock clock = new MutableClock("2026-10-05T10:00:00Z");
        ActaStore store = store(registry, clock);

        int[] expectedCounts = {1, 2, 3, 3};   // at 11:00 the 10:00 action sits exactly on the exclusive edge
        for (int i = 0; i < 4; i++) {
            if (i > 0) {
                clock.advanceSeconds(1_200L);
            }
            ActaRecord acta = store.ingest(pay(m, "seller-" + i, 100L, null));
            assertMandate(acta, true, "MANDATE_RESPECTED_OK");
            assertEquals(expectedCounts[i], acta.rollingWindowCountIncludingThis());
        }
    }

    @Test
    void controlFreeMandate_samePair_bothPass_documentsGap() {
        // The gap N5 closes: with only the calendar day cap, the 23:50 / 00:10 split passes twice.
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(5_000_000L, 5_000_000L, 100_000_000L, null, null, null));
        MutableClock clock = new MutableClock("2026-10-05T23:50:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-a", 4_900_000L, null));
        clock.set("2026-10-06T00:10:00Z");
        ActaRecord second = store.ingest(pay(m, "seller-a", 4_900_000L, null));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertMandate(second, true, "MANDATE_RESPECTED_OK");
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, second.actaFormatVersion());
        assertNull(second.rollingWindowTotalMinorIncludingThis());
        assertNull(second.rollingWindowCountIncludingThis());
    }

    @Test
    void rollingOverflow_saturates_failsCap() {
        // Unit level: the window sum saturates instead of wrapping negative (MR-5b convention).
        long[] sums = ActaStore.rollingWindowSums(List.of(new long[] {100L, Long.MAX_VALUE}, new long[] {101L, 5L}),
                101L, 10L);
        assertEquals(Long.MAX_VALUE, sums[0]);
        assertEquals(2L, sums[1]);

        // Through ingest: two amounts of 2^62 to two payees (so no ledger balance overflows) sum to 2^63,
        // which wraps to Long.MIN_VALUE unless saturated. perDayMax = Long.MAX_VALUE (the saturated day
        // total equals it and passes); rolling cap Long.MAX_VALUE - 1 must FAIL.
        long quarter = 1L << 62;
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(Long.MAX_VALUE, Long.MAX_VALUE, 0L, 86_400L, Long.MAX_VALUE - 1, null));
        MutableClock clock = new MutableClock("2026-10-05T12:00:00Z");
        ActaStore store = store(registry, clock);

        ActaRecord first = store.ingest(pay(m, "seller-a", quarter, null));
        clock.advanceSeconds(60L);
        ActaRecord second = store.ingest(pay(m, "seller-b", quarter, null));

        assertMandate(first, true, "MANDATE_RESPECTED_OK");
        assertEquals(Long.MAX_VALUE, second.rollingWindowTotalMinorIncludingThis());
        assertMandate(second, false, InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED);
    }
}
