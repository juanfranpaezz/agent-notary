package com.agentnotary.core;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * Mechanical doc-coherence guard for the two README corrections the independent verification of
 * 2026-09-17 required (its ranked items 21 and 22). A README claim that the code does not honour is a
 * defect of the same family as a false PASS - it is the product telling a counterparty something
 * untrue - so it gets a test rather than a promise.
 *
 * <p>These tests assert the presence of the CORRECTED wording and the ABSENCE of the wording that was
 * measured wrong. They were RED at commit {@code bc953dd}.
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

    /**
     * Item 21. Measured at bc953dd: the README said ATTESTED meant "a rail confirmation was supplied and
     * matches the intent", while {@code ActaBuilder} stamped ATTESTED on mere PRESENCE - so a blank rail
     * id, and a confirmation that outright contradicted the intent, were both graded ATTESTED.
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

    /** Item 21, second half: the MR-3 fix claim must no longer read as fully closed without naming the
     *  backdating window that kept it exploitable. */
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
     * Item 22. ACTA-SPEC section 2 says a mandate is "signed by the principal (and countersigned by the
     * notary on registration)". Neither exists: the {@code Mandate} record has no signature field at all.
     * That was NOT disclosed anywhere in README Limits at bc953dd.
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
}
