package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Verifier 2026-10-06 action A1 (regression from 082df43): StrictIntegral called BigDecimal.toBigIntegerExact on the
 * parsed number before any size check, which materialises 10^exponent: a 13-character 1e100000000 in an integer field
 * pinned the verifier CPU for more than 240 s. The verifier CLI exists to read untrusted acta files, so one hostile
 * file froze it. An integer field now refuses, before any big-number conversion, a number that cannot be an integer of
 * at most 19 digits.
 */
class ActaJsonHugeExponentRefusalTest {

    /** The literal, not the ActaJson constant, so this test compiles (and runs red) against the pre-fix build. */
    private static final String TYPE_MISMATCH_CODE = "ACTA_JSON_TYPE_MISMATCH";
    /**
     * N4 (verifier 2026-10-12): the limit was 2 s and timed out ONCE under machine load. Measured baseline in that run:
     * case [1] took 3.066 s (the first ActaJson.fromJson of the JVM, class initialisation included) and cases [2]-[11]
     * about 10 ms each; the rerun passed. The regression this guards against (1e100000000 materialised as 10^exponent)
     * took more than 240 s, so 10 s still separates a refusal from that computation by more than 20x while tolerating a
     * loaded machine. What is asserted about the refusal itself (it throws, with the type-mismatch code) is unchanged.
     */
    private static final Duration FAST = Duration.ofSeconds(10);

    @ParameterizedTest(name = "{0} {1} <- {2}")
    @CsvSource(delimiter = '|', value = {
            "v5-payment|/event/amountMinor|1e100000000",
            "v5-payment|/event/amountMinor|-1e100000000",
            "v5-payment|/event/amountMinor|1E+100000000",
            "v5-payment|/event/amountMinor|70000e100000000",
            "v5-payment|/event/amountMinor|1e-100000000",
            "v5-payment|/event/amountMinor|1e10000000",
            "v5-payment|/mandateSnapshot/version|1e100000000",
            "v5-payment|/chainSeq|1e100000000",
            "v5-payment|/cumulativeDayTotalMinorIncludingThis|1e100000000",
            "v5-refusal|/refusal/attemptedAmountMinor|1e100000000",
            "v4-rail-approval|/approvalOrNull/mandateVersion|1e100000000",
    })
    void aHugeExponentInAnIntegerFieldIsRefusedFast(String doc, String pointer, String raw) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.signedDocs().get(doc), pointer, raw);
        assertTrue(json.contains(":" + raw), "plant applied: " + pointer + " <- " + raw);
        IllegalArgumentException e = assertTimeoutPreemptively(FAST,
                () -> assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json)),
                "fires: " + pointer + " <- " + raw + " must be refused in well under " + FAST + ", not computed");
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE), pointer + " <- " + raw + " -> " + e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"1e19", "9223372036854775808", "-9223372036854775809", "12345678901234567890e0", "5e-1"})
    void outOfRangeOrFractionalIntegersAreStillRefused(String raw) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), "/event/amountMinor", raw);
        IllegalArgumentException e = assertTimeoutPreemptively(FAST,
                () -> assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json)), raw);
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE), raw + " -> " + e.getMessage());
    }

    @Test
    void controlIntegersOfUpToNineteenDigitsStillParseAndAGenuineActaStillVerifies() throws Exception {
        ObjectNode pay = ActaParseHardeningFixtures.v5Payment();
        assertEquals(Long.MAX_VALUE, ActaJson.fromJson(ActaParseHardeningFixtures.withRaw(pay, "/event/amountMinor",
                "9223372036854775807")).event().amountMinor());
        assertEquals(Long.MAX_VALUE, ActaJson.fromJson(ActaParseHardeningFixtures.withRaw(pay, "/event/amountMinor",
                "9.223372036854775807e18")).event().amountMinor());
        assertEquals(Long.MIN_VALUE, ActaJson.fromJson(ActaParseHardeningFixtures.withRaw(pay, "/event/amountMinor",
                "-9223372036854775808")).event().amountMinor());
        assertEquals(1_000_000_000_000_000_000L, ActaJson.fromJson(ActaParseHardeningFixtures.withRaw(pay,
                "/event/amountMinor", "1e18")).event().amountMinor());
        for (String sameValue : new String[] {"70000", "7e4", "7E+4", "700000000e-4", "70000.000"}) {
            String json = ActaParseHardeningFixtures.withRaw(pay, "/event/amountMinor", sameValue);
            assertTrue(ActaParseHardeningFixtures.verifiesPass(json),
                    "does-not-fire: " + sameValue + " is the integer 70000 and the signed acta still verifies");
        }
    }

    /**
     * T-FZ-01 round 2 (verifier 2026-10-12, D2): an exponent beyond the int scale of a BigDecimal (1e-2147483648,
     * 1e2147483649) made the number reader throw a raw NumberFormatException, refused only as "Could not parse acta
     * JSON", with no code. It is now the named type mismatch, like every number that cannot be an exact integer of the
     * field. 100e2147483647 parses, but stripping its trailing zeros overflows the scale: also the named reason.
     */
    @ParameterizedTest
    @ValueSource(strings = {"100e2147483647", "1e-2147483648", "-1e-2147483648", "1e2147483649", "-1e2147483649",
            "1.5e-2147483647"})
    void anExponentBeyondTheDecimalScaleIsRefusedWithTheNamedReason(String raw) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), "/event/amountMinor", raw);
        IllegalArgumentException e = assertTimeoutPreemptively(FAST,
                () -> assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json)), raw);
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE) && e.getMessage().contains("amountMinor"),
                raw + " -> " + e.getMessage());
    }

    /** Control: a ZERO mantissa is the integer 0 whatever its exponent (as 0e-100000000 already is). */
    @ParameterizedTest
    @ValueSource(strings = {"0e-2147483648", "-0e-2147483648", "0e2147483649", "0.000e-2147483648"})
    void controlAZeroWrittenWithAnExponentBeyondTheDecimalScaleIsTheIntegerZero(String zero) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), "/event/amountMinor", zero);
        assertEquals(0L, ActaJson.fromJson(json).event().amountMinor(), "does-not-fire: " + zero);
    }
}
