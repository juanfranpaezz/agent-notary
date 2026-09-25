package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
 * Four-controls Run 3 (manifest AC-3.4, registration half): a malformed N1 month cap is refused at
 * REGISTRATION (and at amendment) with {@link MandateRegistry#MANDATE_CAP_TIMEZONE_INVALID} (zone problems,
 * the manifest's code) or {@link MandateRegistry#MANDATE_PER_MONTH_MAX_INVALID} (a cap at or below zero).
 * Input validation of the mandate; no payment is ever refused by N1 (witness mode).
 */
class MandateMonthCapRegistrationRefusalTest {

    private static MandateRequest request(Long perMonthMax, String zone) {
        return request(Instant.parse("2026-01-01T00:00:00Z"), perMonthMax, zone);
    }

    /** {@code validFrom = null} means "effective now": an amendment may not be backdated. */
    private static MandateRequest request(Instant validFrom, Long perMonthMax, String zone) {
        return new MandateRequest("acme-n1", "agent-n1", validFrom,
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, 5_000_000L, Set.of("USD"), Set.of(), Set.of(),
                null, Set.of(), 10_000_000L, null, null, null, null, perMonthMax, zone);
    }

    static Stream<Arguments> invalidCombinations() {
        return Stream.of(
                Arguments.of("month cap without zone", 10_000_000L, null, MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID),
                Arguments.of("zone without month cap", null, "UTC", MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID),
                Arguments.of("unknown region zone", 10_000_000L, "Mars/Olympus_Mons",
                        MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID),
                Arguments.of("blank zone", 10_000_000L, " ", MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID),
                Arguments.of("empty zone", 10_000_000L, "", MandateRegistry.MANDATE_CAP_TIMEZONE_INVALID),
                Arguments.of("zero month cap", 0L, "UTC", MandateRegistry.MANDATE_PER_MONTH_MAX_INVALID),
                Arguments.of("negative month cap", -1L, "America/Argentina/Buenos_Aires",
                        MandateRegistry.MANDATE_PER_MONTH_MAX_INVALID));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidCombinations")
    void invalidCombination_refusedAtRegistration(String label, Long perMonthMax, String zone, String code) {
        MandateRegistry registry = new MandateRegistry();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.register(request(perMonthMax, zone)), label);
        assertTrue(e.getMessage().startsWith(code + ": "), e.getMessage());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidCombinations")
    void invalidCombination_refusedAtAmendment(String label, Long perMonthMax, String zone, String code) {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null, null));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.amend(v1.mandateId(), request(perMonthMax, zone)), label);
        assertTrue(e.getMessage().startsWith(code + ": "), e.getMessage());
        assertEquals(1, registry.allVersions(v1.mandateId()).size(), "nothing was amended");
    }

    @Test
    void validCombinations_register_andReachTheSnapshot() {
        MandateRegistry registry = new MandateRegistry();
        Mandate ba = registry.register(request(10_000_000L, "America/Argentina/Buenos_Aires"));
        MandateSnapshot snapshot = ba.snapshot();
        assertEquals(10_000_000L, snapshot.perMonthMaxMinor());
        assertEquals("America/Argentina/Buenos_Aires", snapshot.capTimeZone());
        assertTrue(snapshot.declaresMonthCap());
        assertTrue(snapshot.declaresAnyControl());
        assertTrue(!snapshot.declaresRollingWindow() && snapshot.newCounterpartyRequiresApproval() == null);

        assertEquals("UTC", registry.register(request(1L, "UTC")).capTimeZone());
        assertEquals("+03:00", registry.register(request(1L, "+03:00")).capTimeZone(), "stored as declared");

        Mandate off = registry.register(request(null, null));
        assertNull(off.perMonthMaxMinor());
        assertTrue(!off.snapshot().declaresMonthCap() && !off.snapshot().declaresAnyControl());

        Mandate amended = registry.amend(off.mandateId(), request(null, 5_000_000L, "UTC"));
        assertEquals(2, amended.version());
        assertEquals(5_000_000L, amended.snapshot().perMonthMaxMinor());
        assertNull(registry.allVersions(off.mandateId()).get(0).perMonthMaxMinor(), "v1 keeps its own (absent) cap");
    }
}
