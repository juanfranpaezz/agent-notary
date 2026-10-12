package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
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
}
