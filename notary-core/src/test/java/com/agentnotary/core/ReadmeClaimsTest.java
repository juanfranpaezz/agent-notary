package com.agentnotary.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Doc-coherence guard for the README corrections the independent verification of 2026-09-17 required
 * (its ranked items 21 and 22). A README claim that the code does not honour is a defect of the same
 * family as a false PASS - it is the product telling a counterparty something untrue - so it gets a test
 * rather than a promise.
 *
 * <p><b>Correction, 2026-09-22 - this class used to check only ONE direction, and it was the wrong
 * one.</b> Every case here asserted the TEXT of {@code README.md}: that the document still SAYS the
 * corrected thing. That fires when someone edits the DOC, and stays green forever while the CODE drifts
 * away from what the doc claims - which is the direction that actually hurts, because the doc is the
 * thing a counterparty reads. The README is what should be checked AGAINST the code, not the thing that
 * certifies it.
 *
 * <p>So the class now has two halves, and the method names say which half each case is in:
 *
 * <ul>
 *   <li><b>{@code code_...} - anchored in the CODE.</b> These re-derive the claim from behaviour or from
 *       the declaration itself and fail when the code and the README disagree, whichever of the two
 *       moved: the ATTESTED grade gating (driven through {@link ActaBuilder}), the MR-3 "evaluated at the
 *       notary's receivedAt, never the client's occurredAt" fix (driven through
 *       {@link InvariantVerifier#mandateRespected}), the skew default the README quotes (read off the
 *       constant), and the {@code Mandate} field list the README enumerates by hand (read off the
 *       record's own components).</li>
 *   <li><b>{@code readme_...} - the document text only.</b> Kept exactly as they were. They prove the
 *       corrected WORDING is still present; they prove nothing about the code.</li>
 * </ul>
 *
 * <p><b>What stays PROSE, with nothing mechanical behind it.</b> Named here so the gap is visible
 * instead of implied by a green tick: (1) "the rail confirmation is CLIENT-SUPPLIED, in the same request
 * body" - a statement about where data comes from in deployment, not a value this module can observe;
 * (2) "a client that is wrong, or lying, about both halves produces an ATTESTED acta" - an argument
 * about the meaning of the grade; (3) "Anyone who can reach POST /api/mandates can register any mandate
 * in any principal's name" - an authorisation claim about a module this one does not depend on; (4) the
 * whole "READ THIS BEFORE USING THE WORD ATTESTED WITH ANYONE" paragraph, which is advice; (5) "there is
 * no migration path and deliberately so" - an intent. Those are checked by the {@code readme_...} cases
 * as TEXT and by nothing else.
 *
 * <p>The original three cases were RED at commit {@code bc953dd}.
 */
class ReadmeClaimsTest {

    private static String readme() {
        Path start = Path.of(System.getProperty("user.dir")).toAbsolutePath();
        for (Path dir = start; dir != null; dir = dir.getParent()) {
            Path candidate = dir.resolve("README.md");
            if (Files.isRegularFile(candidate)) {
                try {
                    String text = Files.readString(candidate, StandardCharsets.UTF_8);
                    if (text.contains("# Agent Notary")) {
                        return text;
                    }
                } catch (IOException e) {
                    fail("Found " + candidate + " but could not read it: " + e.getMessage());
                }
            }
        }
        return fail("Could not locate the Agent Notary README.md walking up from " + start);
    }

    // ================================================================= the code-anchored half

    /**
     * Item 21, anchored in behaviour. The README defines ATTESTED as "invariant 5 ({@code RAIL_MATCH})
     * actually PASSED ... not from the mere presence of a railConfirmation". This case drives
     * {@link ActaBuilder} four ways and asserts the GRADE IT STAMPS matches that sentence. If the code
     * ever goes back to grading on presence - the measured bc953dd defect - this goes red even though
     * the README still reads correctly.
     */
    @Test
    void code_attestedGrade_isGatedOnTheRailMatchVerdict_notOnMerePresence() {
        assertEquals("DECLARED", gradeStampedFor(null),
                "no rail confirmation at all must grade DECLARED");

        RailConfirmation matching = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");
        assertEquals("ATTESTED", gradeStampedFor(matching),
                "a rail confirmation that matches the intent must grade ATTESTED - if this is DECLARED the "
                        + "README's grade ladder is wrong in the other direction");

        RailConfirmation blankId = new RailConfirmation("", 4_000L, "USD", "vendor-a");
        assertEquals("DECLARED", gradeStampedFor(blankId),
                "a rail confirmation with a BLANK transaction id proves nothing and must not raise the "
                        + "grade; the README says the grade follows the RAIL_MATCH verdict, and RAIL_MATCH "
                        + "fails this one. Grading it ATTESTED is the exact bc953dd defect.");

        RailConfirmation contradicting = new RailConfirmation("rail-tx-2", 9_999L, "USD", "vendor-a");
        assertEquals("DECLARED", gradeStampedFor(contradicting),
                "a rail confirmation that CONTRADICTS the intent (amount " + contradicting.amountMinor()
                        + " vs 4000) must not grade ATTESTED; README: 'derived from that verdict, not from "
                        + "the mere presence of a railConfirmation object'");

        String readme = readme();
        assertTrue(readme.contains("**ATTESTED**"),
                "the code grades as documented but the README's evidence-grade section is gone, so nothing "
                        + "tells a counterparty what the grade means");
    }

    /**
     * Item 21's MR-3 half, anchored in behaviour. The README claims: "The mandate validity window is now
     * evaluated at the notary's own receivedAt, never the client-supplied occurredAt, so backdating
     * inside the skew window no longer resurrects a superseded version."
     *
     * <p>Driven both ways on one fixture: a mandate version CLOSED just before the notary received the
     * action must be refused even though the client stamped the action 12 h earlier, inside the 24 h
     * skew window - and the identical call with the window still open must pass, so the refusal cannot
     * be coming from something else in the fixture.
     */
    @Test
    void code_mandateWindow_isEvaluatedAtTheNotarysReceivedAt_notTheClientsOccurredAt() {
        Instant receivedAt = TestFixtures.NOW;
        Instant amendedAt = receivedAt.minusSeconds(60);
        Instant backdatedOccurredAt = receivedAt.minus(Duration.ofHours(12));

        MandateSnapshot superseded = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, TestFixtures.MANDATE_FROM, amendedAt.minusNanos(1));
        MandateSnapshot stillOpen = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, TestFixtures.MANDATE_FROM, TestFixtures.MANDATE_UNTIL);
        ActionEventCore backdated = TestFixtures.event("vendor-a", 4_000L, "USD", backdatedOccurredAt);

        Verdict onSuperseded = InvariantVerifier.mandateRespected(superseded, backdated, 4_000L, receivedAt,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, TestFixtures.ledgerEffect(100_000L, 4_000L));
        Verdict onStillOpen = InvariantVerifier.mandateRespected(stillOpen, backdated, 4_000L, receivedAt,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, TestFixtures.ledgerEffect(100_000L, 4_000L));

        assertTrue(onStillOpen.pass(),
                "CONTROL: the same backdated action against a mandate whose window is still open must PASS, "
                        + "otherwise the refusal below proves nothing about the window. Got: " + onStillOpen);
        assertFalse(onSuperseded.pass(),
                "an action stamped by the CLIENT at " + backdatedOccurredAt + " - inside the 24 h skew window "
                        + "- was accepted against a mandate version closed at " + amendedAt + ", i.e. before "
                        + "the notary received it at " + receivedAt + ". That is MR-3 reopened, and the "
                        + "README currently claims it is 'properly closed'. Got: " + onSuperseded);
    }

    /**
     * The README quotes the timestamp-skew default as a number of hours in two places. That number lives
     * in {@link InvariantVerifier#DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS}; when someone tightens or loosens
     * the constant, the README's parenthetical silently becomes a lie. Read off the constant, checked
     * against the document.
     */
    @Test
    void code_skewDefaultInTheReadme_matchesTheConstantTheCodeUses() {
        long hours = Duration.ofSeconds(InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS).toHours();
        String readme = readme();

        List<String> spellings = List.of("default " + hours + "h", "default " + hours + " h");
        boolean found = spellings.stream().anyMatch(readme::contains);
        assertTrue(found,
                "the code's default timestamp skew is " + hours + " h ("
                        + InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS + " s) but no spelling of "
                        + spellings + " appears in README.md. Either the constant moved and the README was "
                        + "not corrected, or the README stopped quoting the default at all - both leave a "
                        + "reader with a number the build does not use.");
    }

    /**
     * Item 22, anchored in the declaration itself. README Limits enumerates the {@code Mandate} record's
     * ENTIRE field list by hand to back the claim "no signature field at all". A hand-copied field list
     * rots the moment a field is added - measured on 2026-09-22, when {@code approverAllowList} was added
     * to the record and the README's list was left at fifteen names.
     *
     * <p>So the list is re-derived from {@link Mandate}'s own record components and compared, and the
     * no-signature claim is re-derived from the same source rather than read off the sentence.
     */
    @Test
    void code_mandateFieldListInTheReadme_matchesTheRecordItself() {
        List<String> actual = new ArrayList<>();
        for (RecordComponent component : Mandate.class.getRecordComponents()) {
            actual.add(component.getName());
        }

        for (String name : actual) {
            String lower = name.toLowerCase(java.util.Locale.ROOT);
            assertFalse(lower.contains("signature") || lower.contains("countersign") || lower.contains("signed"),
                    "README Limits claims 'Mandates are UNAUTHENTICATED: no principal signature, no notary "
                            + "countersignature' and that the record 'has no signature field at all', but "
                            + "Mandate now declares '" + name + "'. If mandates are now signed, that Limits "
                            + "entry is false and must be rewritten - and every downstream guarantee it "
                            + "qualifies changes with it.");
        }

        String flat = readme().replaceAll("\\s+", " ");
        String marker = "full field list is:";
        int at = flat.indexOf(marker);
        assertTrue(at >= 0,
                "README Limits must keep enumerating the Mandate field list it bases the 'no signature "
                        + "field at all' claim on; the phrase '" + marker + "' is gone");
        int close = flat.indexOf(')', at);
        assertTrue(close > at, "the enumerated Mandate field list in README Limits is not closed by ')'");
        List<String> documented = Arrays.stream(flat.substring(at + marker.length(), close).split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();

        assertEquals(actual, documented,
                "README Limits enumerates the Mandate record's fields by hand and its list no longer matches "
                        + "the record. Code declares " + actual.size() + ": " + actual + ". README documents "
                        + documented.size() + ": " + documented + ". The README is the side that must move.");
    }

    // ================================================================= the document-text half

    /**
     * Item 21, TEXT. Measured at bc953dd: the README said ATTESTED meant "a rail confirmation was
     * supplied and matches the intent", while {@code ActaBuilder} stamped ATTESTED on mere PRESENCE - so
     * a blank rail id, and a confirmation that outright contradicted the intent, were both graded
     * ATTESTED. This case proves the corrected WORDING is still there; the behaviour is
     * {@link #code_attestedGrade_isGatedOnTheRailMatchVerdict_notOnMerePresence()}.
     */
    @Test
    void readme_attestedDefinition_statesTheRailMatchGating() {
        String readme = readme();

        assertTrue(readme.contains("**ATTESTED**"), "the evidence-grade section must still exist");
        int attestedAt = readme.indexOf("**ATTESTED**");
        String attestedSection = readme.substring(attestedAt, Math.min(readme.length(), attestedAt + 1200));
        assertTrue(attestedSection.contains("RAIL_MATCH"),
                "the ATTESTED definition must name the verdict the grade is gated on");
        assertTrue(attestedSection.contains("actually PASSED") || attestedSection.contains("verdict"),
                "the ATTESTED definition must say the grade follows the VERDICT, not mere presence");
        assertTrue(attestedSection.contains("not from the mere presence"),
                "the ATTESTED definition must explicitly rule out the presence-only reading");
    }

    /** Item 21, second half, TEXT: the MR-3 fix claim must no longer read as fully closed without naming
     *  the backdating window that kept it exploitable. The behaviour is
     *  {@link #code_mandateWindow_isEvaluatedAtTheNotarysReceivedAt_notTheClientsOccurredAt()}. */
    @Test
    void readme_mr3Claim_namesTheBackdatingWindow() {
        String readme = readme();

        assertTrue(readme.contains("MR-3"), "the MR-3 entry must still exist");
        int mr3At = readme.indexOf("**MR-3");
        assertTrue(mr3At >= 0, "the MR-3 fix entry must still exist");
        String mr3Section = readme.substring(mr3At, Math.min(readme.length(), mr3At + 1600));
        assertTrue(mr3Section.contains("INCOMPLETE") || mr3Section.contains("still exploitable"),
                "the MR-3 claim must not read as fully closed as of 2026-09-15");
        assertTrue(mr3Section.contains("backdating window") || mr3Section.contains("24 h"),
                "the MR-3 claim must name the backdating window that kept it exploitable");
    }

    /**
     * Item 22, TEXT. ACTA-SPEC section 2 says a mandate is "signed by the principal (and countersigned by
     * the notary on registration)". Neither exists: the {@code Mandate} record has no signature field at
     * all. That was NOT disclosed anywhere in README Limits at bc953dd. The code side is
     * {@link #code_mandateFieldListInTheReadme_matchesTheRecordItself()}.
     */
    @Test
    void readme_limits_discloseThatMandatesAreUnauthenticated() {
        String readme = readme();

        int limitsAt = readme.indexOf("## Limits");
        assertTrue(limitsAt >= 0, "the Limits section must exist");
        String limits = readme.substring(limitsAt);
        assertTrue(limits.contains("no principal signature") || limits.contains("UNAUTHENTICATED"),
                "Limits must disclose that mandates carry no principal signature");
        assertTrue(limits.contains("countersignature") || limits.contains("countersigned"),
                "Limits must disclose that there is no notary countersignature on a mandate");
    }

    // ================================================================= helpers

    /** The grade {@link ActaBuilder} actually stamps for one rail confirmation, everything else fixed. */
    private static String gradeStampedFor(RailConfirmation railOrNull) {
        BcMlDsaSigner signer = new BcMlDsaSigner(BcMlDsaSigner.generateKeyPair());
        ActaRecord acta = ActaBuilder.build("acta-readme-claim", TestFixtures.NOW, null,
                TestFixtures.mandate(10_000L, 25_000L), TestFixtures.event("vendor-a", 4_000L, "USD",
                        TestFixtures.NOW), railOrNull, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
        return acta.evidenceGrade();
    }
}
