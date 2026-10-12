package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.Test;

/**
 * T-FZ-01 A1 (verifier 2026-10-06): the schema verdict on a number is defined over the EXACT decimal value
 * ({@link FidezSchemas#parse}). On the smallest integer property of the acta set (the rail confirmation amount,
 * int64-bounded) a number beyond int64, an exponent that is a fraction and an exponent far beyond the range are all
 * refused, and the int64 extremes and an integer spelled with a zero fraction are accepted.
 */
class FidezSchemasNumberBoundsTest {

    private static List<String> violations(String rawAmount) {
        return FidezSchemas.violations(FidezSchemas.RAIL_CONFIRMATION, "{\"railTransactionId\":\"rt-1\",\"amountMinor\":"
                + rawAmount + ",\"currency\":\"USD\",\"counterpartyId\":\"c-1\"}");
    }

    @Test
    void numbersBeyondTheInt64RangeOrNotIntegersAreRefusedAndTheExtremesAreAccepted() {
        List<String> failures = new java.util.ArrayList<>();
        for (String refused : List.of("1e19", "9223372036854775808", "-9223372036854775809", "1e100000000",
                "-1e100000000", "1e-100000000", "0.5", "1e400")) {
            List<String> v = violations(refused);
            System.out.println("NUMBER|" + refused + "|" + (v.isEmpty() ? "ACCEPT" : "REJECT") + "|" + v);
            if (v.isEmpty()) { failures.add("accepted: " + refused); }
        }
        for (String accepted : List.of("9223372036854775807", "-9223372036854775808", "0", "70000", "70000.0", "7e4",
                "7E+4")) {
            List<String> v = violations(accepted);
            System.out.println("NUMBER|" + accepted + "|" + (v.isEmpty() ? "ACCEPT" : "REJECT") + "|" + v);
            if (!v.isEmpty()) { failures.add("refused: " + accepted + " " + v); }
        }
        assertEquals(List.of(), failures);
    }

    /**
     * T-FZ-01 round 2 (verifier 2026-10-12, D2): 100e2147483647 threw ArithmeticException (Overflow) out of
     * violations(String) and parse, and 1e-2147483648 a raw NumberFormatException. Both are now the NAMED violation
     * of their class (beyond the range: maximum / minimum; a non-zero value too small to be an integer: integer
     * expected), through the String entry point AND the file entry point. A zero mantissa stays the integer 0.
     */
    @Test
    void anExponentBeyondTheDecimalScaleIsANamedViolationNotAThrow(@TempDir Path dir) throws Exception {
        String[][] refused = {
            {"100e2147483647", "must have a maximum value of 9223372036854775807"},
            {"1e2147483649", "must have a maximum value of 9223372036854775807"},
            {"-1e2147483649", "must have a minimum value of -9223372036854775808"},
            {"1e-2147483648", "integer expected"},
            {"-1e-2147483648", "integer expected"},
            {"1.5e-2147483647", "integer expected"}};
        List<String> failures = new ArrayList<>();
        int i = 0;
        for (String[] c : refused) {
            String body = "{\"railTransactionId\":\"rt-1\",\"amountMinor\":" + c[0]
                    + ",\"currency\":\"USD\",\"counterpartyId\":\"c-1\"}";
            Path file = dir.resolve("rail-" + (i++) + ".json");
            Files.writeString(file, body);
            List<String> v;
            List<String> fromFile;
            try {
                v = FidezSchemas.violations(FidezSchemas.RAIL_CONFIRMATION, body);
                fromFile = FidezSchemas.violationsInFile(FidezSchemas.RAIL_CONFIRMATION, file);
            } catch (RuntimeException e) {
                failures.add(c[0] + " threw " + e);
                System.out.println("NUMBER-D2|" + c[0] + "|THREW " + e);
                continue;
            }
            System.out.println("NUMBER-D2|" + c[0] + "|" + v + "|file=" + fromFile);
            if (v.size() != 1 || !v.get(0).startsWith("$.amountMinor: ") || !v.get(0).contains(c[1])) {
                failures.add(c[0] + " expected one violation at $.amountMinor naming '" + c[1] + "', got " + v);
            }
            if (!v.equals(fromFile)) {
                failures.add(c[0] + " string and file entry points differ: " + v + " vs " + fromFile);
            }
        }
        for (String zero : List.of("0e-2147483648", "-0e-2147483648", "0e2147483649")) {
            List<String> v = violations(zero);
            System.out.println("NUMBER-D2|" + zero + "|" + (v.isEmpty() ? "ACCEPT" : "REJECT") + "|" + v);
            if (!v.isEmpty()) {
                failures.add("does-not-fire: " + zero + " is the integer 0, got " + v);
            }
        }
        assertEquals(List.of(), failures);
    }

    /**
     * T-FZ-01 round 3 (verifier 2026-10-12, D3): a number literal longer than the parser's own limit (1000 digits) is
     * valid JSON, and the schema side threw UncheckedIOException (Not parseable JSON) from violations(String) and
     * violationsInFile instead of naming a violation. It is now the violation of the same family as any number beyond
     * the range (maximum / minimum at the field; a text field names its type), through both entry points.
     */
    @Test
    void aNumberLiteralBeyondTheParserLimitIsANamedViolationNotAThrow(@TempDir Path dir) throws Exception {
        String thousandAndOneDigits = "1" + "0".repeat(1000);
        String[][] refused = {
            {"amountMinor", thousandAndOneDigits, "must have a maximum value of 9223372036854775807"},
            {"amountMinor", "-" + thousandAndOneDigits, "must have a minimum value of -9223372036854775808"},
            {"amountMinor", "9223372036854775807." + "0".repeat(990), "must have a maximum value of 9223372036854775807"},
            {"amountMinor", "0." + "0".repeat(1998) + "1", "must have a maximum value of 9223372036854775807"},
            {"amountMinor", "1" + "0".repeat(99_999), "must have a maximum value of 9223372036854775807"},
            {"currency", thousandAndOneDigits, "string expected"},
            // a literal that is within the parser limit is the range keyword's, as before (the control of the pair)
            {"amountMinor", "1" + "0".repeat(999), "must have a maximum value of 9223372036854775807"}};
        List<String> failures = new ArrayList<>();
        int i = 0;
        for (String[] c : refused) {
            String body = "amountMinor".equals(c[0])
                    ? "{\"railTransactionId\":\"rt-1\",\"amountMinor\":" + c[1] + ",\"currency\":\"USD\",\"counterpartyId\":\"c-1\"}"
                    : "{\"railTransactionId\":\"rt-1\",\"amountMinor\":70000,\"currency\":" + c[1] + ",\"counterpartyId\":\"c-1\"}";
            Path file = dir.resolve("long-" + (i++) + ".json");
            Files.writeString(file, body);
            List<String> v;
            List<String> fromFile;
            try {
                v = FidezSchemas.violations(FidezSchemas.RAIL_CONFIRMATION, body);
                fromFile = FidezSchemas.violationsInFile(FidezSchemas.RAIL_CONFIRMATION, file);
            } catch (RuntimeException e) {
                failures.add(c[0] + " <- " + c[1].length() + " chars threw " + e);
                System.out.println("NUMBER-D3|" + c[0] + " <- " + c[1].length() + " chars|THREW " + e);
                continue;
            }
            System.out.println("NUMBER-D3|" + c[0] + " <- " + c[1].length() + " chars|" + v + "|file=" + fromFile);
            if (v.size() != 1 || !v.get(0).startsWith("$." + c[0] + ": ") || !v.get(0).contains(c[2])) {
                failures.add(c[0] + " <- " + c[1].length() + " chars expected one violation naming '" + c[2] + "', got " + v);
            }
            if (!v.equals(fromFile)) {
                failures.add(c[0] + " string and file entry points differ: " + v + " vs " + fromFile);
            }
        }
        assertEquals(List.of(), failures);
    }

    /** Controls for D3: numbers within the limit are untouched by the fallback (it runs only after a limit failure). */
    @Test
    void controlNumbersWithinTheParserLimitAreAcceptedAsBefore() {
        for (String accepted : List.of("9223372036854775807", "70000.000", "7E+4", "9223372036854775807." + "0".repeat(980),
                "0e-100000000")) {
            List<String> v = violations(accepted);
            System.out.println("NUMBER-D3-CONTROL|" + accepted.length() + " chars|" + (v.isEmpty() ? "ACCEPT" : "REJECT") + "|" + v);
            assertEquals(List.of(), v, "does-not-fire: " + accepted.length() + " chars");
        }
    }

    private static String withoutLocation(String violation) {
        return violation.replaceAll(" [(]line [0-9]+, column [0-9]+[)]", "");
    }

    /**
     * T-FZ-01 round 3 (verifier 2026-10-12, X01 `12.`): text that is not JSON threw from violations(String) and
     * violationsInFile. The two validation entry points now return ONE named violation at the document root; parse(String)
     * keeps throwing UncheckedIOException (FidezClient relies on it to name an unparseable response body), and a file that
     * cannot be READ still throws, because that is not a verdict on the document.
     */
    @Test
    void textThatIsNotJsonIsANamedViolationAndParseKeepsItsThrow(@TempDir Path dir) throws Exception {
        String[] notJson = {
            "{\"railTransactionId\":\"rt-1\",\"amountMinor\":12.,\"currency\":\"USD\",\"counterpartyId\":\"c-1\"}",
            "{\"railTransactionId\":\"rt-1\",\"amountMinor\":",
            "{'railTransactionId':'rt-1'}",
            "[".repeat(1001) + "]".repeat(1001)};
        int i = 0;
        for (String body : notJson) {
            Path file = dir.resolve("notjson-" + (i++) + ".json");
            Files.writeString(file, body);
            List<String> v = FidezSchemas.violations(FidezSchemas.RAIL_CONFIRMATION, body);
            System.out.println("NOT-JSON|" + (body.length() > 60 ? body.substring(0, 60) + "..." : body) + "|" + v);
            assertEquals(1, v.size(), "one violation: " + v);
            assertTrue(v.get(0).startsWith("$: not parseable JSON"), v.get(0));
            List<String> fromFile = FidezSchemas.violationsInFile(FidezSchemas.RAIL_CONFIRMATION, file);
            if (!body.startsWith("[")) {   // a reader limit (nesting depth) has no line and column, a syntax failure has
                assertTrue(fromFile.get(0).contains("(line 1, column "), "file entry point locates it: " + fromFile);
            }
            // the character reader (String) and the byte reader (file) count a column one apart: same reason, same place
            assertEquals(withoutLocation(v.get(0)), withoutLocation(fromFile.get(0)), "file entry point agrees");
            assertEquals(1, fromFile.size(), "one violation: " + fromFile);
            assertThrows(java.io.UncheckedIOException.class, () -> FidezSchemas.parse(body), "parse keeps its contract");
        }
        assertThrows(java.io.UncheckedIOException.class, () -> FidezSchemas.violationsInFile(
                FidezSchemas.RAIL_CONFIRMATION, dir.resolve("does-not-exist.json")), "an unreadable file is not a verdict");
    }
}
