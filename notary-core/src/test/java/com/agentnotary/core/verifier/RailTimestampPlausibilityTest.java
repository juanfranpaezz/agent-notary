package com.agentnotary.core.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.RailConfirmation;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TEST for open item O9 / defect RM-6: <b>the rail's own timestamp was carried on
 * every acta and never checked.</b>
 *
 * <p>Measured at {@code 464889a}: a rail confirmation stamped 60 days BEFORE the action it claims to
 * settle passed {@code RAIL_MATCH} and bought the acta evidence grade {@code ATTESTED}. That is not a
 * money-movement bypass, it is an evidence-quality one - the acta says "the rail corroborates this" about
 * a settlement that cannot correspond to the action - and {@code ATTESTED} is the grade a payouts partner
 * will actually look at.
 *
 * <p>The window is deliberately wide (7 days), because rails batch and back-date. This is a
 * gross-implausibility guard, not a latency budget: it separates "settled the next business day" from
 * "settled two months before the agent decided to pay".
 */
class RailTimestampPlausibilityTest {

    private static final Instant OCCURRED_AT = Instant.parse("2026-09-15T12:00:00Z");

    private static ActionEventCore action() {
        return new ActionEventCore("pay", "vendor-a", 4_000L, "USD", "rail-ref", "intent-hash", OCCURRED_AT);
    }

    private static RailConfirmation confirmation() {
        return new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
    }

    private static Verdict railMatchAt(Instant railTimestampOrNull) {
        return InvariantVerifier.railMatch(action(), confirmation(), true, railTimestampOrNull);
    }

    /** THE MEASURED CASE: 60 days before the action. */
    @Test
    void railStampLongBeforeTheAction_fails() {
        Verdict v = railMatchAt(OCCURRED_AT.minusSeconds(60L * 24 * 3600));

        assertFalse(v.pass(), "a settlement 60 days before the action must not corroborate it: " + v.detail());
        assertEquals("RAIL_TIMESTAMP_IMPLAUSIBLE", v.code());
        assertTrue(v.detail().contains("5184000s"), v.detail());
    }

    /** The other direction: a rail stamp far in the action's future is equally implausible. */
    @Test
    void railStampLongAfterTheAction_fails() {
        Verdict v = railMatchAt(OCCURRED_AT.plusSeconds(60L * 24 * 3600));
        assertFalse(v.pass(), v.detail());
        assertEquals("RAIL_TIMESTAMP_IMPLAUSIBLE", v.code());
    }

    /** THE DOES-NOT-FIRE SIDE, three ways: same minute, next business day, and the exact boundary. */
    @Test
    void plausibleRailTimestamps_pass() {
        assertTrue(railMatchAt(OCCURRED_AT.plusSeconds(90)).pass(), "same-minute settlement must pass");
        assertTrue(railMatchAt(OCCURRED_AT.plusSeconds(24 * 3600)).pass(), "next-day settlement must pass");
        assertTrue(railMatchAt(OCCURRED_AT.plusSeconds(InvariantVerifier.MAX_RAIL_TIMESTAMP_GAP_SECONDS)).pass(),
                "exactly at the boundary must pass - the refusal is for a gap GREATER than the maximum");
        assertFalse(railMatchAt(OCCURRED_AT.plusSeconds(
                InvariantVerifier.MAX_RAIL_TIMESTAMP_GAP_SECONDS + 1)).pass(), "one second past it must fail");
    }

    /** A rail that supplies NO timestamp is not a failure - most rails do not - but the verdict must SAY
     *  the settlement instant went unchecked rather than read as a performed check. */
    @Test
    void noRailTimestamp_passes_andTheVerdictSaysTheInstantIsUnchecked() {
        Verdict v = railMatchAt(null);
        assertTrue(v.pass(), v.detail());
        assertTrue(v.detail().contains("the rail supplied NO timestamp"), v.detail());
        assertTrue(v.detail().contains("UNCHECKED"), v.detail());
    }

    /** With a timestamp present and plausible, the verdict says so - so a reader can tell the two PASSes
     *  apart. */
    @Test
    void plausibleTimestamp_isNamedInThePassingVerdict() {
        Verdict v = railMatchAt(OCCURRED_AT.plusSeconds(60));
        assertTrue(v.pass(), v.detail());
        assertTrue(v.detail().contains("is plausible for an action at"), v.detail());
    }

    /** The timestamp check must not shadow the checks that came before it. */
    @Test
    void anAmountMismatchStillWins_evenWithAPlausibleTimestamp() {
        Verdict v = InvariantVerifier.railMatch(action(),
                new RailConfirmation("rail-tx-1", 9_999L, "USD", "vendor-a"), true, OCCURRED_AT);
        assertFalse(v.pass());
        assertEquals("RAIL_AMOUNT_MISMATCH", v.code());
    }
}
