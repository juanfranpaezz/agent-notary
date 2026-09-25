package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
 * Four-controls Run 2 (manifest AC-2.6): a malformed N5 rolling window is refused at REGISTRATION (and at
 * amendment) with {@link MandateRegistry#MANDATE_ROLLING_WINDOW_INVALID}. This is input validation of the
 * mandate; no payment is ever refused by N5 (witness mode).
 */
class MandateRollingWindowRegistrationRefusalTest {

    private static MandateRequest request(Long seconds, Long maxMinor, Integer maxCount) {
        return new MandateRequest("acme-rw", "agent-rw", Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, 5_000_000L, Set.of("USD"), Set.of(), Set.of(),
                null, Set.of(), 10_000_000L, null, seconds, maxMinor, maxCount);
    }

    static Stream<Arguments> invalidCombinations() {
        return Stream.of(
                Arguments.of("window without any cap", 86_400L, null, null),
                Arguments.of("amount cap without window", null, 5_000_000L, null),
                Arguments.of("count cap without window", null, null, 3),
                Arguments.of("both caps without window", null, 5_000_000L, 3),
                Arguments.of("zero window", 0L, 5_000_000L, null),
                Arguments.of("negative window", -60L, 5_000_000L, null),
                Arguments.of("zero amount cap", 86_400L, 0L, null),
                Arguments.of("negative amount cap", 86_400L, -1L, null),
                Arguments.of("zero count cap", 86_400L, null, 0),
                Arguments.of("negative count cap", 86_400L, 5_000_000L, -3),
                Arguments.of("window one second over 31 days", 2_678_401L, 5_000_000L, null));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidCombinations")
    void invalidCombination_refusedAtRegistration(String label, Long seconds, Long maxMinor, Integer maxCount) {
        MandateRegistry registry = new MandateRegistry();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.register(request(seconds, maxMinor, maxCount)), label);
        assertTrue(e.getMessage().startsWith(MandateRegistry.MANDATE_ROLLING_WINDOW_INVALID + ": "), e.getMessage());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidCombinations")
    void invalidCombination_refusedAtAmendment(String label, Long seconds, Long maxMinor, Integer maxCount) {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null, null, null));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.amend(v1.mandateId(), request(seconds, maxMinor, maxCount)), label);
        assertTrue(e.getMessage().startsWith(MandateRegistry.MANDATE_ROLLING_WINDOW_INVALID + ": "), e.getMessage());
        assertEquals(1, registry.allVersions(v1.mandateId()).size(), "nothing was amended");
    }

    @Test
    void validCombinations_register_andReachTheSnapshot() {
        MandateRegistry registry = new MandateRegistry();
        Mandate both = registry.register(request(86_400L, 5_000_000L, 3));
        MandateSnapshot snapshot = both.snapshot();
        assertEquals(86_400L, snapshot.rollingWindowSeconds());
        assertEquals(5_000_000L, snapshot.rollingWindowMaxMinor());
        assertEquals(3, snapshot.rollingWindowMaxCount());
        assertTrue(snapshot.declaresRollingWindow());
        assertTrue(snapshot.declaresAnyControl());

        Mandate amountOnlyAtMaximum = registry.register(request(MandateRegistry.ROLLING_WINDOW_MAX_SECONDS, 1L, null));
        assertEquals(MandateRegistry.ROLLING_WINDOW_MAX_SECONDS, amountOnlyAtMaximum.rollingWindowSeconds());
        Mandate countOnly = registry.register(request(3_600L, null, 3));
        assertEquals(3, countOnly.rollingWindowMaxCount());

        Mandate off = registry.register(request(null, null, null));
        assertTrue(!off.snapshot().declaresRollingWindow() && !off.snapshot().declaresAnyControl());
    }
}
