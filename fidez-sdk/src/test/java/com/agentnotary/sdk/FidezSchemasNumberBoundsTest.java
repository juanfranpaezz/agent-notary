package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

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
}
