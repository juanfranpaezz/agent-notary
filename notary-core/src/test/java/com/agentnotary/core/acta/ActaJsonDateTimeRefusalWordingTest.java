package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Verifier 2026-10-06 action A5: a malformed date-time STRING was refused with "has a JSON type the acta schema does
 * not allow", which is wrong for a string at a string position. It now gets its own code and wording that name RFC
 * 3339. An epoch number written as a string keeps the ACTA_JSON_TYPE_MISMATCH code (pinned by
 * ActaJsonStrictScalarTypesTest) with the date-time wording; a non-string keeps the type-mismatch wording.
 */
class ActaJsonDateTimeRefusalWordingTest {

    private static final String DATE_TIME_FORMAT_CODE = "ACTA_JSON_DATE_TIME_FORMAT";
    private static final String TYPE_MISMATCH_CODE = "ACTA_JSON_TYPE_MISMATCH";

    private static String refusal(String pointer, String raw) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), pointer, raw);
        return assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json), pointer + " <- " + raw)
                .getMessage();
    }

    @ParameterizedTest
    @ValueSource(strings = {"2026-10-06 12:00:00Z", "2026-10-06T12:00:00+0000", "2026-10-06T12:00:00-00:00",
            "not a date", "2026-13-45T99:00:00Z", ""})
    void aMalformedDateTimeStringIsRefusedWithDateTimeWording(String text) {
        String m = refusal("/notaryTimestamp", "\"" + text + "\"");
        assertTrue(m.startsWith(DATE_TIME_FORMAT_CODE), "fires: " + m);
        assertTrue(m.contains("RFC 3339") && m.contains("notaryTimestamp"), m);
        assertFalse(m.contains("has a JSON type"), m);
    }

    @Test
    void aNestedMalformedDateTimeNamesItsPath() {
        String m = refusal("/event/occurredAt", "\"2026-10-06 11:58:30Z\"");
        assertTrue(m.startsWith(DATE_TIME_FORMAT_CODE) && m.contains("event.occurredAt"), m);
    }

    @Test
    void anEpochNumberWrittenAsAStringKeepsItsCodeButGetsDateTimeWording() {
        String m = refusal("/notaryTimestamp", "\"1791223200\"");
        assertTrue(m.startsWith(TYPE_MISMATCH_CODE), m);
        assertTrue(m.contains("RFC 3339") && !m.contains("has a JSON type"), m);
    }

    @Test
    void controlANonStringAtADateTimePositionKeepsTheTypeWording() {
        String m = refusal("/notaryTimestamp", "1791223200");
        assertTrue(m.startsWith(TYPE_MISMATCH_CODE) && m.contains("has a JSON type"), "does-not-fire: " + m);
        String b = refusal("/event/occurredAt", "true");
        assertTrue(b.startsWith(TYPE_MISMATCH_CODE) && b.contains("has a JSON type"), "does-not-fire: " + b);
    }

    /**
     * T-FZ-01 round 2 (verifier 2026-10-12, D1): hour 24 and second 60 matched the old pattern (any two digits), and the
     * JDK reader then moved 24:00:00 to the next midnight and :60 to :59, so a respelled signed acta verified PASS while
     * the schema refused the file. Both are now refused with the date-time code, a genuine leap second included.
     */
    @ParameterizedTest
    @ValueSource(strings = {"2026-10-05T24:00:00Z", "2026-10-05T23:59:60Z", "2016-12-31T23:59:60Z",
            "2016-12-31T23:59:60+01:00", "2026-10-05T24:00:00+01:00", "2026-10-05T23:60:00Z"})
    void hour24AndSecond60AreRefusedWithDateTimeWording(String text) {
        String m = refusal("/notaryTimestamp", "\"" + text + "\"");
        assertTrue(m.startsWith(DATE_TIME_FORMAT_CODE), "fires: " + m);
        assertTrue(m.contains("RFC 3339") && m.contains("notaryTimestamp"), m);
        assertFalse(m.contains("has a JSON type"), m);
    }

    @Test
    void aNestedHour24NamesItsPath() {
        String m = refusal("/event/occurredAt", "\"2026-10-05T24:00:00Z\"");
        assertTrue(m.startsWith(DATE_TIME_FORMAT_CODE) && m.contains("event.occurredAt"), m);
    }

    @ParameterizedTest
    @ValueSource(strings = {"2026-10-05T23:59:59Z", "2026-10-05T00:00:00Z", "2026-10-05T23:59:59.999999999Z",
            "2026-10-05T20:59:59-03:00", "2026-10-06T00:59:59+01:00"})
    void controlTheLastSecondOfADayAndMidnightStillParseToTheirInstant(String text) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), "/notaryTimestamp",
                "\"" + text + "\"");
        assertEquals(java.time.OffsetDateTime.parse(text).toInstant(), ActaJson.fromJson(json).notaryTimestamp(),
                "does-not-fire: " + text);
    }
}
