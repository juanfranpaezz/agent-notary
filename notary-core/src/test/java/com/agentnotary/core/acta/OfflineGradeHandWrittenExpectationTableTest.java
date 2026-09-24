package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.BcMlDsaSigner;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * THE GAP THIS CLASS GUARDS (2026-09-22, action A2 of the independent verification of the same day).
 *
 * <p>Every other test of the evidence grade takes its EXPECTED value from the same code path it is
 * checking: it builds an acta with {@code ActaBuilder}, then asserts that
 * {@code ActaOfflineVerifier} re-derives whatever the builder sealed. That form can only ever detect
 * a DISAGREEMENT between the two sides. It is structurally blind to a regression that moves both
 * sides the same way - and both sides share {@code InvariantVerifier.railMatch}, which carries SIX of
 * the rule's seven conditions.
 *
 * <p>Measured, not argued: the verifier's mutant M9 deleted the replay conjunct from inside that
 * shared {@code railMatch}. An acta whose rail transaction had already settled another action was
 * then sealed ATTESTED, re-derived ATTESTED, {@code evidenceGradeOk=true}, {@code overallPass=true}.
 * Every builder-derived grade test stayed green.
 *
 * <p>So the table below is written BY HAND. The expected grade in each row is a literal string typed
 * from the published rule (README, "Evidence-grade labels" / EVIDENCE-GRADE-POLICY-v0 sec.1: ATTESTED
 * requires a rail confirmation that is PRESENT and that PASSES invariant 5 RAIL_MATCH), not read back
 * from any object the production code produced. Each row is asserted against BOTH sides independently:
 * <ul>
 *   <li>the grade {@code ActaBuilder} SEALED must equal the hand-written literal, and</li>
 *   <li>the grade {@code ActaOfflineVerifier} RE-DERIVED must equal the same hand-written literal.</li>
 * </ul>
 * An M9-shaped regression inside the shared {@code railMatch} moves both of those to ATTESTED on the
 * replay row while the literal still reads DECLARED, so this class goes RED where the builder-derived
 * tests stay green. That is the whole point of it; do not "simplify" a row by reading the expected
 * value off the acta.
 *
 * <p>The seven conditions of the rule are covered one per row, each row differing from the ATTESTED
 * row in exactly ONE condition, plus the all-satisfied row itself.
 */
class OfflineGradeHandWrittenExpectationTableTest {

    // ---- Hand-written literals. These are the expected ANSWERS, never read back from the code. ----
    private static final String EXPECT_ATTESTED = "ATTESTED";
    private static final String EXPECT_DECLARED = "DECLARED";

    private static final MandateSnapshot MANDATE = TestFixtures.mandate(10_000L, 25_000L);
    private static final ActionEventCore EVENT = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
    private static final LedgerEffect LEDGER = TestFixtures.ledgerEffect(100_000L, 4_000L);

    /** The rail confirmation that satisfies every condition: non-blank id, same amount, same currency,
     *  same counterparty as the intent. Each row below perturbs exactly one of them. */
    private static final RailConfirmation GOOD_RAIL = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");

    /** One row of the table. {@code expectedGrade} is typed by hand; nothing derives it. */
    private record Row(String conditionId, String label, RailConfirmation railOrNull, boolean railFirstUse,
                       Instant railTimestampOrNull, String expectedGrade) {
        @Override
        public String toString() {
            return conditionId + " " + label + " -> expect " + expectedGrade;
        }
    }

    private static Stream<Row> table() {
        return Stream.of(
                // Condition 1 - a rail confirmation is PRESENT. (This is the conjunct that IS duplicated
                // in ActaOfflineVerifier; railMatch itself PASSES when the confirmation is absent.)
                new Row("C1-presence", "no rail confirmation at all", null, true, null, EXPECT_DECLARED),
                // Condition 2 - the rail transaction id is non-blank.
                new Row("C2-blank-id", "rail confirmation with a blank transaction id",
                        new RailConfirmation("   ", 4_000L, "USD", "vendor-a"), true, null, EXPECT_DECLARED),
                // Condition 3 - the rail amount equals the intent amount.
                new Row("C3-amount", "rail says 9 999 minor, intent says 4 000",
                        new RailConfirmation("rail-tx-1", 9_999L, "USD", "vendor-a"), true, null, EXPECT_DECLARED),
                // Condition 4 - the rail currency equals the intent currency.
                new Row("C4-currency", "rail says EUR, intent says USD",
                        new RailConfirmation("rail-tx-1", 4_000L, "EUR", "vendor-a"), true, null, EXPECT_DECLARED),
                // Condition 5 - the rail counterparty equals the intent counterparty.
                new Row("C5-counterparty", "rail says vendor-zzz, intent says vendor-a",
                        new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-zzz"), true, null, EXPECT_DECLARED),
                // Condition 6 - the rail transaction has not already settled another acta. THIS IS THE M9
                // ROW: the conjunct lives inside the SHARED railMatch, so a regression there moves the
                // sealed grade and the re-derived grade together and only this hand-written literal
                // disagrees with them.
                new Row("C6-replay", "same good rail evidence, but the rail transaction was ALREADY USED",
                        GOOD_RAIL, false, null, EXPECT_DECLARED),
                // Condition 7 - the rail's own timestamp is plausible for the action it claims to settle.
                new Row("C7-timestamp", "rail stamps the settlement 8 days after the action (max 7)",
                        GOOD_RAIL, true, NOW.plus(Duration.ofDays(8)), EXPECT_DECLARED),
                // All seven satisfied - the ONLY shape that may be graded ATTESTED.
                new Row("C0-all-satisfied", "present, non-blank, same amount/currency/counterparty, unused, "
                        + "plausible timestamp", GOOD_RAIL, true, NOW.plus(Duration.ofMinutes(3)), EXPECT_ATTESTED));
    }

    private static ActaRecord acta(KeyPair keyPair, Row row) {
        return ActaBuilder.build("acta-grade-table", NOW, row.railTimestampOrNull(), MANDATE, EVENT,
                row.railOrNull(), null, 4_000L, LEDGER, 300L, ActaCanonical.GENESIS_HASH, 1L,
                new BcMlDsaSigner(keyPair), true, row.railFirstUse());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("table")
    void theGradeMatchesTheHandWrittenExpectation(Row row) {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = acta(keyPair, row);
        ActaOfflineVerifier.Outcome outcome =
                ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        // (a) The BUILDER's side, against the hand-written literal.
        assertEquals(row.expectedGrade(), acta.evidenceGrade(),
                "ActaBuilder sealed the wrong grade for " + row + " (expectation is hand-written from the "
                        + "published rule, NOT read back from the builder)");
        // (b) The VERIFIER's side, against the SAME hand-written literal.
        assertEquals(row.expectedGrade(), outcome.rederivedEvidenceGradeOrNull(),
                "ActaOfflineVerifier re-derived the wrong grade for " + row);
        // (c) And, only then, that the two sides agree - which is all the builder-derived tests can see.
        assertTrue(outcome.evidenceGradeOk(), outcome.evidenceGradeDetail());
    }

    /** Guards the table itself: a row silently dropped would quietly stop covering a condition. */
    @Test
    void theTableCoversAllSevenConditionsPlusTheAttestedCase() {
        List<String> ids = table().map(Row::conditionId).toList();
        assertEquals(List.of("C1-presence", "C2-blank-id", "C3-amount", "C4-currency", "C5-counterparty",
                "C6-replay", "C7-timestamp", "C0-all-satisfied"), ids,
                "the seven conditions of the grading rule, plus the all-satisfied case, must each keep a row");
        assertEquals(1L, table().filter(r -> EXPECT_ATTESTED.equals(r.expectedGrade())).count(),
                "exactly one row may expect ATTESTED");
    }

    /**
     * A3 (2026-09-22). The grade detail must say, in its own words, that
     * {@code railTransactionFirstUse} is a notary ASSERTION and an INPUT to this re-derivation, so the
     * sealed grade and the re-derived grade move in lockstep and a wrong value is invisible here. This
     * product's claim is that a third party need not trust the notary; wherever that is not true, the
     * record has to say so - the same pattern the signature report already follows (it proves message
     * integrity, not signer authenticity).
     */
    @Test
    void theGradeDetailAdmitsThatFirstUseIsAnInputAndMovesInLockstep() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Row attestedRow = table().filter(r -> "C0-all-satisfied".equals(r.conditionId())).findFirst().orElseThrow();
        ActaOfflineVerifier.Outcome pass =
                ActaOfflineVerifier.verify(acta(keyPair, attestedRow), keyPair.getPublic().getEncoded());
        Row replayRow = table().filter(r -> "C6-replay".equals(r.conditionId())).findFirst().orElseThrow();
        ActaOfflineVerifier.Outcome declared =
                ActaOfflineVerifier.verify(acta(keyPair, replayRow), keyPair.getPublic().getEncoded());

        for (ActaOfflineVerifier.Outcome outcome : List.of(pass, declared)) {
            String detail = outcome.evidenceGradeDetail();
            assertNotNull(detail);
            assertTrue(detail.contains("railTransactionFirstUse is an INPUT to this re-derivation"),
                    "the detail must say the boolean is an INPUT, not merely 'unverified': " + detail);
            assertTrue(detail.contains("LOCKSTEP"),
                    "the detail must say the sealed and re-derived grades move in lockstep on it: " + detail);
        }
    }
}
