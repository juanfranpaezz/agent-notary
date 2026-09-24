package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * Pins the TWO-PART condition behind the {@code ATTESTED} evidence grade.
 *
 * <p>The documented rule (README, "Evidence-grade labels") is that ATTESTED requires BOTH conjuncts
 * together: a rail confirmation actually arrived, AND invariant 5 {@code RAIL_MATCH} passed on it.
 * The reason the FIRST conjunct is load-bearing rather than redundant is asserted explicitly in
 * {@link #railMatchVerdictPassesWhenTheConfirmationIsAbsent()}: {@code railMatch} returns a PASSING
 * verdict ({@code RAIL_CONFIRMATION_ABSENT}) when there is no confirmation at all. So a grade
 * derived from {@code railMatch.pass()} ALONE would stamp ATTESTED on every acta that has no rail
 * evidence whatsoever - a record claiming independent corroboration it does not have.
 *
 * <p>These tests assert the CORRECT behaviour, not merely the current behaviour. They are a
 * regression guard against anyone "simplifying" the builder's condition to its second conjunct.
 */
class EvidenceGradeRailConjunctTest {

    private static BcMlDsaSigner signer() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        return new BcMlDsaSigner(keyPair);
    }

    private static ActaRecord buildWith(RailConfirmation railOrNull, boolean railTransactionFirstUse) {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        return ActaBuilder.build("acta-grade-conjunct", NOW, null, mandate, event, railOrNull, null,
                4_000L, ledgerEffect, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer(), true, railTransactionFirstUse);
    }

    private static Verdict railMatchVerdictOf(ActaRecord acta) {
        return acta.verdicts().stream()
                .filter(v -> InvariantVerifier.RAIL_MATCH.equals(v.rule()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no RAIL_MATCH verdict on the acta"));
    }

    /**
     * THE LOAD-BEARING PREMISE. An absent rail confirmation produces a PASSING RAIL_MATCH verdict.
     * If that ever becomes a FAIL, the presence conjunct stops being load-bearing and the rest of
     * this class stops proving anything - which is why it is asserted rather than assumed.
     */
    @Test
    void railMatchVerdictPassesWhenTheConfirmationIsAbsent() {
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        Verdict absent = InvariantVerifier.railMatch(event, null, true, null);

        assertTrue(absent.pass(),
                "premise of this test class: railMatch PASSES on an absent confirmation, so a grade derived "
                        + "from railMatch.pass() alone would read as corroborated. Got: " + absent);
        assertEquals("RAIL_CONFIRMATION_ABSENT", absent.code());
    }

    /**
     * THE REPRODUCTION. No rail confirmation at all, yet RAIL_MATCH passes. A grade taken from that
     * verdict alone would be ATTESTED here. The correct grade is DECLARED.
     */
    @Test
    void absentRailConfirmationMustNeverBeAttestedEvenThoughRailMatchPasses() {
        ActaRecord acta = buildWith(null, true);

        assertTrue(railMatchVerdictOf(acta).pass(),
                "setup check: this acta's RAIL_MATCH verdict must be PASS for this to be the real case");
        assertEquals("DECLARED", acta.evidenceGrade(),
                "an acta with NO rail confirmation claims independent corroboration it does not have if it is "
                        + "graded ATTESTED; verdicts were " + acta.verdicts());
    }

    /** A confirmation that contradicts the intent fails RAIL_MATCH, so it must not buy ATTESTED. */
    @Test
    void contradictingRailConfirmationFailsRailMatchAndMustNotBeAttested() {
        RailConfirmation contradicting = new RailConfirmation("rail-tx-9", 999_999L, "USD", "vendor-a");
        ActaRecord acta = buildWith(contradicting, true);

        assertFalse(railMatchVerdictOf(acta).pass(), "setup check: an amount mismatch must FAIL RAIL_MATCH");
        assertEquals("DECLARED", acta.evidenceGrade(), acta.verdicts().toString());
    }

    /** A matching confirmation is the ONE shape that earns the grade - the positive pole of this guard. */
    @Test
    void matchingRailConfirmationEarnsAttested() {
        RailConfirmation matching = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
        ActaRecord acta = buildWith(matching, true);

        assertTrue(railMatchVerdictOf(acta).pass(), acta.verdicts().toString());
        assertEquals("ATTESTED", acta.evidenceGrade(), acta.verdicts().toString());
    }

    /**
     * THE PROPERTY, over every rail shape the builder can be handed: ATTESTED holds if and only if
     * BOTH conjuncts hold. In particular no acta may carry ATTESTED together with a FAILED
     * RAIL_MATCH verdict - that pair is the self-contradicting record the grade exists to prevent.
     */
    @Test
    void attestedIfAndOnlyIfBothConjunctsOverEveryRailShape() {
        record Shape(String name, RailConfirmation rail, boolean firstUse) {
        }
        Shape[] shapes = {
                new Shape("absent", null, true),
                new Shape("blank transaction id", new RailConfirmation("", 4_000L, "USD", "vendor-a"), true),
                new Shape("amount mismatch", new RailConfirmation("rail-tx-2", 1L, "USD", "vendor-a"), true),
                new Shape("currency mismatch", new RailConfirmation("rail-tx-3", 4_000L, "EUR", "vendor-a"), true),
                new Shape("counterparty mismatch", new RailConfirmation("rail-tx-4", 4_000L, "USD", "vendor-z"), true),
                new Shape("replayed rail transaction", new RailConfirmation("rail-tx-5", 4_000L, "USD", "vendor-a"), false),
                new Shape("fully matching", new RailConfirmation("rail-tx-6", 4_000L, "USD", "vendor-a"), true),
        };

        for (Shape shape : shapes) {
            ActaRecord acta = buildWith(shape.rail(), shape.firstUse());
            boolean bothConjuncts = shape.rail() != null && railMatchVerdictOf(acta).pass();
            String expected = bothConjuncts ? "ATTESTED" : "DECLARED";

            assertEquals(expected, acta.evidenceGrade(),
                    "rail shape [" + shape.name() + "]: ATTESTED must hold iff a confirmation was present AND "
                            + "RAIL_MATCH passed. Verdicts: " + acta.verdicts());

            if ("ATTESTED".equals(acta.evidenceGrade())) {
                assertTrue(railMatchVerdictOf(acta).pass(),
                        "rail shape [" + shape.name() + "]: an ATTESTED acta carrying a FAILED RAIL_MATCH verdict "
                                + "is a record that contradicts itself");
                assertNotNull(acta.railConfirmationOrNull(),
                        "rail shape [" + shape.name() + "]: an ATTESTED acta with no railConfirmation on it claims "
                                + "corroboration that is not in the record");
            }
        }
    }
}
