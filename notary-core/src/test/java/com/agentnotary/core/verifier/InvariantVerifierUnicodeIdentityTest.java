package com.agentnotary.core.verifier;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.model.MandateSnapshot;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for open item O3 / attack N1a-N1b: <b>invisible-character deny-list
 * bypass.</b>
 *
 * <p>Measured at {@code 464889a} by the 2026-09-17 17:10 independent verification: with
 * {@code scammer-x} on the deny list, paying an NBSP-padded, an ideographic-space-padded or a
 * zero-width-space-suffixed spelling of the SAME string all returned {@code allPass=true}, because
 * {@code String.trim()} strips only characters {@code <= U+0020}. Three further spellings (fullwidth,
 * the {@code U+2010} hyphen, a Cyrillic homoglyph) also passed and the verifier ABSTAINED on them
 * because ACTA-SPEC pinned no identifier normal form.
 *
 * <p>This file is the executable definition of that normal form (the prose version is the 2026-09-17
 * addendum to ACTA-SPEC-v0.md): NFKC, then strip every Unicode whitespace and format character, then
 * case-fold. It asserts BOTH sides - what the normal form folds together AND what it deliberately leaves
 * apart - because a normaliser that folded everything would silently merge two distinct legal entities,
 * which is a worse defect than the one it fixes.
 */
class InvariantVerifierUnicodeIdentityTest {

    private static final String NBSP = " ";
    private static final String IDEOGRAPHIC_SPACE = "　";
    private static final String ZWSP = "​";
    private static final String ZWNJ = "‌";
    private static final String BOM = "﻿";
    private static final String WORD_JOINER = "⁠";

    private static MandateSnapshot denying(String... denied) {
        return TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(denied), null,
                TestFixtures.MANDATE_FROM, TestFixtures.MANDATE_UNTIL);
    }

    private static Verdict payTo(String counterpartyId) {
        return InvariantVerifier.mandateRespected(denying("scammer-x"),
                TestFixtures.event(counterpartyId, 4_000L, "USD", NOW), 4_000L, NOW,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);
    }

    private static void assertRefused(String spelling, String label) {
        Verdict v = payTo(spelling);
        assertFalse(v.pass(), label + " must be refused by a 'scammer-x' deny list: " + v.detail());
        assertEquals("COUNTERPARTY_DENIED", v.code(), label + ": " + v.detail());
    }

    // ---- THE THREE MEASURED BYPASSES (N1a) ----

    @Test
    void nbspPaddedSpelling_isRefused_N1a() {
        assertRefused(NBSP + "scammer-x", "an NBSP-padded (U+00A0) spelling");
        assertRefused("scammer-x" + NBSP, "an NBSP-suffixed spelling");
    }

    @Test
    void ideographicSpacePaddedSpelling_isRefused_N1a() {
        assertRefused(IDEOGRAPHIC_SPACE + "scammer-x", "an ideographic-space-padded (U+3000) spelling");
    }

    @Test
    void zeroWidthAndFormatCharacterSpellings_areRefused_N1a() {
        assertRefused("scammer-x" + ZWSP, "a zero-width-space-suffixed (U+200B) spelling");
        assertRefused("scam" + ZWNJ + "mer-x", "a zero-width-non-joiner-infixed (U+200C) spelling");
        assertRefused(BOM + "scammer-x", "a BOM-prefixed (U+FEFF) spelling");
        assertRefused("scammer" + WORD_JOINER + "-x", "a word-joiner-infixed (U+2060) spelling");
    }

    // ---- THE THREE THE VERIFIER ABSTAINED ON (N1b): NFKC decides two of them ----

    @Test
    void fullwidthSpelling_isRefused_N1b_resolvedByNfkc() {
        assertRefused("ｓｃａｍｍｅｒ-ｘ", "a fullwidth spelling");
    }

    @Test
    void mixedCaseAndAsciiWhitespace_stillRefused_theBeta1Cases() {
        assertRefused("Scammer-X", "a differently-cased spelling");
        assertRefused(" scammer-x ", "an ASCII-space-padded spelling");
        assertRefused("\tscammer-x\n", "a tab/newline-padded spelling");
    }

    /**
     * THE DOES-NOT-FIRE SIDE, and it is the important half. A homoglyph is NOT a compatibility
     * equivalent, and the {@code U+2010} HYPHEN is not the ASCII {@code U+002D} HYPHEN-MINUS. Folding
     * them here would merge two genuinely distinct identifiers - a real vendor could legitimately be
     * called {@code scammer‐x} - so the normal form deliberately leaves them apart, and that is
     * recorded as an OPEN item in README Limits rather than silently "fixed".
     */
    @Test
    void homoglyphAndUnicodeHyphen_areStillDifferentIdentifiers_andThatIsDeliberate() {
        Verdict cyrillic = payTo("scammer-х");
        assertTrue(cyrillic.pass(),
                "a Cyrillic homoglyph is a DIFFERENT identifier under this normal form (confusable-skeleton "
                        + "folding is an open item, not a normalisation one): " + cyrillic.detail());

        Verdict unicodeHyphen = payTo("scammer‐x");
        assertTrue(unicodeHyphen.pass(),
                "U+2010 HYPHEN is not U+002D HYPHEN-MINUS and NFKC does not unify them: "
                        + unicodeHyphen.detail());

        // And an ordinary, unrelated counterparty is of course still allowed.
        assertTrue(payTo("vendor-a").pass());
    }

    // ---- the normaliser itself, both branches ----

    @Test
    void normalizeId_stripsWhatItShould_andKeepsWhatItShould() {
        assertEquals("scammer-x", InvariantVerifier.normalizeId("  Scammer-X" + NBSP + ZWSP));
        assertEquals("scammer-x", InvariantVerifier.normalizeId(
                "ｓｃａｍｍｅｒ-ｘ"));
        assertEquals("", InvariantVerifier.normalizeId(NBSP + ZWSP + IDEOGRAPHIC_SPACE));
        assertEquals(null, InvariantVerifier.normalizeId(null));

        assertTrue(InvariantVerifier.isStrippable(0x00A0), "NBSP must be stripped");
        assertTrue(InvariantVerifier.isStrippable(0x200B), "ZWSP must be stripped");
        assertTrue(InvariantVerifier.isStrippable(0xFEFF), "BOM must be stripped");
        assertTrue(InvariantVerifier.isStrippable(0x3000), "ideographic space must be stripped");
        assertFalse(InvariantVerifier.isStrippable('x'), "a letter must NOT be stripped");
        assertFalse(InvariantVerifier.isStrippable('-'), "a hyphen must NOT be stripped");
        assertFalse(InvariantVerifier.isStrippable(0x2010), "U+2010 HYPHEN must NOT be stripped");
    }
}
