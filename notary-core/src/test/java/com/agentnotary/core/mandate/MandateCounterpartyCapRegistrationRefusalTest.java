package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.model.MandateSnapshot;
import java.time.Instant;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Four-controls Run 4 (manifest AC-4.4, registration half): a malformed N6 per-counterparty cap is refused at
 * REGISTRATION (and at amendment) with {@link MandateRegistry#MANDATE_COUNTERPARTY_CAP_INVALID}; the period
 * must be stated explicitly (CALENDAR_MONTH or ROLLING). Input validation of the mandate; no payment is ever
 * refused by N6 (witness mode). Also pins that the zone relaxation added for N6 does not loosen N1.
 */
class MandateCounterpartyCapRegistrationRefusalTest {

    private static final String CAL = MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH;
    private static final String ROL = MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING;
    private static final String BA = "America/Argentina/Buenos_Aires";

    private static MandateRequest request(Instant validFrom, Long perMonthMax, String zone, Long cpMax,
                                          String cpPeriod, Long cpSeconds) {
        return new MandateRequest("acme-n6", "agent-n6", validFrom, Instant.parse("2027-06-01T00:00:00Z"),
                1_000_000L, 5_000_000L, Set.of("USD"), Set.of(), Set.of(), null, Set.of(), 10_000_000L, null, null,
                null, null, perMonthMax, zone, cpMax, cpPeriod, cpSeconds);
    }

    private static MandateRequest request(String zone, Long cpMax, String cpPeriod, Long cpSeconds) {
        return request(Instant.parse("2026-01-01T00:00:00Z"), null, zone, cpMax, cpPeriod, cpSeconds);
    }

    static Stream<Arguments> invalidCombinations() {
        String code = MandateRegistry.MANDATE_COUNTERPARTY_CAP_INVALID;
        return Stream.of(
                Arguments.of("cap without period", null, 2_000_000L, null, null, code),
                Arguments.of("period without cap", BA, null, CAL, null, code),
                Arguments.of("rolling seconds without cap", null, null, null, 3_600L, code),
                Arguments.of("zero cap", null, 0L, ROL, 3_600L, code),
                Arguments.of("negative cap", BA, -1L, CAL, null, code),
                Arguments.of("unknown period", null, 2_000_000L, "WEEKLY", null, code),
                Arguments.of("lower-case period", BA, 2_000_000L, "calendar_month", null, code),
                Arguments.of("calendar without zone", null, 2_000_000L, CAL, null, code),
                Arguments.of("calendar with unparseable zone", "Mars/Olympus_Mons", 2_000_000L, CAL, null, code),
                Arguments.of("calendar with rolling seconds", BA, 2_000_000L, CAL, 3_600L, code),
                Arguments.of("rolling without seconds", null, 2_000_000L, ROL, null, code),
                Arguments.of("rolling zero seconds", null, 2_000_000L, ROL, 0L, code),
                Arguments.of("rolling above 31 days", null, 2_000_000L, ROL, 2_678_401L, code),
                Arguments.of("rolling with a zone and no month cap", BA, 2_000_000L, ROL, 3_600L,
                        MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID),
                Arguments.of("zone alone, no N1 and no N6", BA, null, null, null,
                        MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidCombinations")
    void invalidCombination_refusedAtRegistration(String label, String zone, Long cpMax, String cpPeriod,
                                                  Long cpSeconds, String code) {
        MandateRegistry registry = new MandateRegistry();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.register(request(zone, cpMax, cpPeriod, cpSeconds)), label);
        assertTrue(e.getMessage().startsWith(code + ": "), e.getMessage());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidCombinations")
    void invalidCombination_refusedAtAmendment(String label, String zone, Long cpMax, String cpPeriod,
                                               Long cpSeconds, String code) {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null, null, null, null));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.amend(v1.mandateId(), request(null, null, zone, cpMax, cpPeriod, cpSeconds)), label);
        assertTrue(e.getMessage().startsWith(code + ": "), e.getMessage());
        assertEquals(1, registry.allVersions(v1.mandateId()).size(), "nothing was amended");
    }

    @Test
    void validCombinations_register_andReachTheSnapshot() {
        MandateRegistry registry = new MandateRegistry();

        MandateSnapshot calendar = registry.register(request(BA, 2_000_000L, CAL, null)).snapshot();
        assertEquals(2_000_000L, calendar.perCounterpartyMaxMinor());
        assertEquals(CAL, calendar.perCounterpartyPeriod());
        assertEquals(BA, calendar.capTimeZone());
        assertTrue(calendar.declaresCounterpartyCap() && calendar.declaresCounterpartyCalendarPeriod());
        assertFalse(calendar.declaresMonthCap(), "the zone serves N6 alone: N1 is off");
        assertTrue(calendar.declaresAnyControl());

        MandateSnapshot rolling = registry.register(request(null, 2_000_000L, ROL, 2_678_400L)).snapshot();
        assertTrue(rolling.declaresCounterpartyCap() && !rolling.declaresCounterpartyCalendarPeriod());
        assertEquals(2_678_400L, rolling.perCounterpartyRollingSeconds());

        MandateSnapshot both = registry.register(request(Instant.parse("2026-01-01T00:00:00Z"), 10_000_000L, BA,
                2_000_000L, CAL, null)).snapshot();
        assertTrue(both.declaresMonthCap() && both.declaresCounterpartyCap(), "N1 and N6 share the zone");

        Mandate off = registry.register(request(null, null, null, null));
        assertNull(off.perCounterpartyMaxMinor());
        assertFalse(off.snapshot().declaresCounterpartyCap() || off.snapshot().declaresAnyControl());

        Mandate amended = registry.amend(off.mandateId(), request(null, null, null, 1_000_000L, ROL, 86_400L));
        assertEquals(2, amended.version());
        assertEquals(1_000_000L, amended.snapshot().perCounterpartyMaxMinor());
        assertNull(registry.allVersions(off.mandateId()).get(0).perCounterpartyMaxMinor(), "v1 keeps its own (absent) cap");
    }
}
