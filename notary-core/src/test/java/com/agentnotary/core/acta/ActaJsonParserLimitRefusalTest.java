package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * T-FZ-01 round 3 (verifier 2026-10-12, D3): a number literal longer than the JSON parser's own limit (1000 digits) is
 * valid JSON, and the Java parser refused it as "Could not parse acta JSON: Number value length (1001) exceeds ..."
 * with no code, while the schema side threw. It is now the named type mismatch, like every number that cannot be an
 * exact integer of the field. JSON that is not JSON at all (12., a truncated file) is named too, with a new code of the
 * same family. The class guards the Java side; the agreement with the schema side is
 * {@code ActaVerifierProbeSetAgreementTest} (notary-app).
 */
class ActaJsonParserLimitRefusalTest {

    /** The literals, not the ActaJson constants, so this test compiles (and runs red) against the pre-fix build. */
    private static final String TYPE_MISMATCH_CODE = "ACTA_JSON_TYPE_MISMATCH";
    private static final String NOT_PARSEABLE_CODE = "ACTA_JSON_NOT_PARSEABLE";
    private static final Duration FAST = Duration.ofSeconds(10);

    private static String digits(int n) {
        return "1" + "0".repeat(n - 1);
    }

    static Stream<Arguments> numberLiteralsBeyondTheParserLimit() {
        return Stream.of(
                Arguments.of("1001-digit integer", "/event/amountMinor", digits(1001)),
                Arguments.of("negative 1001-digit integer", "/chainSeq", "-" + digits(1001)),
                Arguments.of("1001-digit integer in an int32 field", "/mandateSnapshot/version", digits(1001)),
                Arguments.of("1001-digit integer in a text field", "/event/currency", digits(1001)),
                Arguments.of("1010-char decimal worth int64-max", "/event/amountMinor",
                        "9223372036854775807." + "0".repeat(990)),
                Arguments.of("2000-char decimal", "/event/amountMinor", "0." + "0".repeat(1998) + "1"),
                Arguments.of("100000-digit integer (must be refused, not converted)", "/event/amountMinor",
                        digits(100_000)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("numberLiteralsBeyondTheParserLimit")
    void aNumberLiteralBeyondTheParserLimitIsRefusedWithTheNamedTypeMismatch(String label, String pointer, String raw) {
        String json = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), pointer, raw);
        IllegalArgumentException e = assertTimeoutPreemptively(FAST,
                () -> assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json)),
                "fires: " + label + " must be refused fast");
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE + ":"), label + " -> " + shown(e.getMessage()));
        assertTrue(e.getMessage().contains("1000"), "names the limit it hit: " + shown(e.getMessage()));
    }

    @Test
    void aLongNumberInAnUnknownPropertyIsNamedToo() {
        String json = ActaParseHardeningFixtures.v5Payment().toString()
                .replaceFirst("[{]", "{\"zzUnknown\":" + digits(1001) + ",");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json));
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE + ":"), shown(e.getMessage()));
    }

    @Test
    void controlsANumberAtTheLimitIsRefusedByRangeNotByTheParserLimitAndGenuineNumbersStillParse() throws Exception {
        String atTheLimit = ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(),
                "/event/amountMinor", digits(1000));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(atTheLimit));
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE + ":"), shown(e.getMessage()));
        assertFalse(e.getMessage().contains("Number value length"),
                "does-not-fire: 1000 digits is within the parser limit, so it is the range refusal: " + shown(e.getMessage()));
        assertEquals(Long.MAX_VALUE, ActaJson.fromJson(ActaParseHardeningFixtures.withRaw(
                ActaParseHardeningFixtures.v5Payment(), "/event/amountMinor", "9223372036854775807")).event().amountMinor());
        assertTrue(ActaParseHardeningFixtures.verifiesPass(ActaParseHardeningFixtures.withRaw(
                ActaParseHardeningFixtures.v5Payment(), "/event/amountMinor", "70000.000")),
                "does-not-fire: a genuine acta with a spelling of 70000 still verifies");
    }

    static Stream<Arguments> notJson() {
        String genuine = ActaParseHardeningFixtures.v5Payment().toString();
        return Stream.of(
                Arguments.of("12. (a decimal point with no digit)",
                        ActaParseHardeningFixtures.withRaw(ActaParseHardeningFixtures.v5Payment(), "/event/amountMinor", "12.")),
                Arguments.of("a truncated document", genuine.substring(0, 60)),
                Arguments.of("a trailing comma", genuine.substring(0, genuine.length() - 1) + ",}"),
                Arguments.of("single quotes", "{'actaFormatVersion':'agent-notary-acta/v5'}"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("notJson")
    void textThatIsNotJsonIsRefusedWithTheNamedNotParseableCode(String label, String json) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json));
        assertTrue(e.getMessage().startsWith(NOT_PARSEABLE_CODE + ":"), label + " -> " + shown(e.getMessage()));
    }

    @Test
    void controlTheDuplicateKeyRefusalKeepsItsOwnCode() {
        String json = ActaParseHardeningFixtures.v5Payment().toString().replaceFirst("[{]", "{\"chainSeq\":1,");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json));
        assertTrue(e.getMessage().startsWith("ACTA_JSON_DUPLICATE_KEY:"), shown(e.getMessage()));
    }

    private static String shown(String message) {
        return message.length() > 300 ? message.substring(0, 300) + "..." : message;
    }
}
