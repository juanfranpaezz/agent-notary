package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.security.KeyPair;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for the CRITICAL finding of the 2026-09-17 17:10 independent verification:
 * attacks N9 and N10, open items O1 and O2 - <b>the canonical encoding was not uniquely decodable, so two
 * semantically different actas produced one signature.</b>
 *
 * <p>What was measured at {@code 464889a}, on the SHIPPED {@code acta-verify.jar} under a correctly
 * PINNED key: an acta with {@code railReference="0xREALRAILTX|sha256:AAAA"} and
 * {@code agentIntentHash="sha256:BBBB"}, and a REWRITTEN copy with
 * {@code railReference="0xREALRAILTX"} and {@code agentIntentHash="sha256:AAAA|sha256:BBBB"}, produced
 * the IDENTICAL {@code coreHash} ({@code 497eaf8c...}), the identical sealed hash, and therefore the
 * identical signature - and the jar printed {@code OVERALL: PASS}, exit 0, on both files.
 *
 * <p>Each test below fires BOTH ways in one method: it first demonstrates, on a faithful replica of the
 * v2 joiner, that this exact input pair really WAS a collision (otherwise the test proves nothing about
 * the bug it claims to guard), and then asserts that the v3 encoding separates them.
 */
class ActaCanonicalCollisionTest {

    /** A faithful replica of how v2 joined the two fields under attack: raw values, unescaped, separated
     *  by a single '|'. This exists ONLY so the collision can be demonstrated rather than asserted. */
    private static String v2StyleJoin(String... values) {
        return String.join("|", values);
    }

    /** A faithful replica of how v2 rendered a Set INSIDE a pipe-delimited field: sorted, comma-joined. */
    private static String v2StyleSortedJoin(Set<String> values) {
        return values.stream().sorted().collect(Collectors.joining(","));
    }

    private static String v3Encode(String... values) {
        StringBuilder sb = new StringBuilder();
        for (String v : values) {
            ActaCanonical.field(sb, v);
        }
        return sb.toString();
    }

    private static String v3EncodeSet(Set<String> values) {
        StringBuilder sb = new StringBuilder();
        ActaCanonical.set(sb, values);
        return sb.toString();
    }

    private static final String RAIL_A = "0xREALRAILTX|sha256:AAAA";
    private static final String INTENT_A = "sha256:BBBB";
    private static final String RAIL_B = "0xREALRAILTX";
    private static final String INTENT_B = "sha256:AAAA|sha256:BBBB";

    // ---- N9: delimiter injection across two adjacent fields ----

    @Test
    void delimiterInjection_collidedBefore_isSeparatedNow() {
        // FIRES: under the v2 joiner these two DIFFERENT field pairs render to one identical string.
        assertEquals(v2StyleJoin(RAIL_A, INTENT_A), v2StyleJoin(RAIL_B, INTENT_B),
                "test premise: this input pair must really have collided under the v2 encoding, otherwise "
                        + "this test guards nothing");

        // DOES NOT FIRE: under v3 the same pair is two distinct byte strings.
        assertNotEquals(v3Encode(RAIL_A, INTENT_A), v3Encode(RAIL_B, INTENT_B));
        assertEquals("24:0xREALRAILTX|sha256:AAAA11:sha256:BBBB", v3Encode(RAIL_A, INTENT_A));
        assertEquals("12:0xREALRAILTX23:sha256:AAAA|sha256:BBBB", v3Encode(RAIL_B, INTENT_B));
    }

    /** The same attack through the REAL {@code canonicalFacts} entry point that the builder, the offline
     *  verifier and the chain auditor all share - not through a hand-built string. */
    @Test
    void injectionThroughRealCanonicalFacts_producesDifferentCoreHashes() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        String pinnedSalt = "a".repeat(64);

        String factsA = factsWith(mandate, RAIL_A, INTENT_A, pinnedSalt);
        String factsB = factsWith(mandate, RAIL_B, INTENT_B, pinnedSalt);

        assertNotEquals(factsA, factsB, "the two canonical facts strings must differ");
        assertNotEquals(ActaCanonical.coreHash(factsA), ActaCanonical.coreHash(factsB),
                "two semantically different actas must never share a coreHash");
    }

    /** End to end through {@code ActaBuilder} with a REAL ML-DSA signer: different acta, different sealed
     *  hash, different signature. This is the shape the shipped jar verifies. */
    @Test
    void injectionThroughRealBuilderAndSigner_producesDifferentSealedHashes() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        String pinnedSalt = "b".repeat(64);

        ActaRecord a = buildWith(signer, mandate, RAIL_A, INTENT_A, pinnedSalt);
        ActaRecord b = buildWith(signer, mandate, RAIL_B, INTENT_B, pinnedSalt);

        assertNotEquals(a.coreHash(), b.coreHash());
        assertNotEquals(a.hash(), b.hash());
        assertNotEquals(a.signatureBase64(), b.signatureBase64());

        // And the rewritten facts, dropped onto the OTHER acta's signature, must fail verification.
        ActaRecord forged = new ActaRecord(a.actaId(), a.notaryTimestamp(), a.railTimestampOrNull(),
                a.mandateSnapshot(), b.event(), a.railConfirmationOrNull(), a.approvalOrNull(),
                a.cumulativeDayTotalMinorIncludingThis(), a.ledgerEffect(), a.maxTimestampSkewSeconds(),
                a.verdicts(), a.previousHash(), a.coreHash(), a.hash(), a.signatureAlgorithm(),
                a.signatureBase64(), a.notaryPublicKeyBase64(), a.evidenceGrade(), a.chainSeq(),
                a.actaFormatVersion(), a.approvalFirstUse(), a.railTransactionFirstUse(),
                a.actaSalt(), a.evidenceSource(), a.bodyErasedAt(), a.clientActionRefOrNull());

        ActaOfflineVerifier.Outcome outcome =
                ActaOfflineVerifier.verify(forged, keyPair.getPublic().getEncoded());
        org.junit.jupiter.api.Assertions.assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("CORE_HASH_MISMATCH"), outcome.hashIntegrityDetail());

        // DOES-NOT-FIRE side: the untouched acta still verifies.
        assertTrue(ActaOfflineVerifier.verify(a, keyPair.getPublic().getEncoded()).overallPass());
    }

    // ---- N10: set-join collision ----

    @Test
    void setJoinCollision_collidedBefore_isSeparatedNow() {
        Set<String> twoEntries = Set.of("scammer-x", "vendor-z");
        Set<String> oneEntryWithAComma = Set.of("scammer-x,vendor-z");

        // FIRES: identical under the v2 comma-join.
        assertEquals(v2StyleSortedJoin(twoEntries), v2StyleSortedJoin(oneEntryWithAComma),
                "test premise: a two-element deny list and a one-element list containing a comma really "
                        + "did render identically under v2");

        // DOES NOT FIRE under v3 - the element COUNT is part of the encoding.
        assertNotEquals(v3EncodeSet(twoEntries), v3EncodeSet(oneEntryWithAComma));
        assertEquals("1:29:scammer-x8:vendor-z", v3EncodeSet(twoEntries));
        assertEquals("1:118:scammer-x,vendor-z", v3EncodeSet(oneEntryWithAComma));
    }

    @Test
    void denyListShape_changesTheCoreHash() {
        String pinnedSalt = "c".repeat(64);
        MandateSnapshot twoEntries = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("scammer-x", "vendor-z"), null, TestFixtures.MANDATE_FROM, TestFixtures.MANDATE_UNTIL);
        MandateSnapshot oneEntry = TestFixtures.mandate(10_000L, 25_000L, Set.of("USD"), Set.of(),
                Set.of("scammer-x,vendor-z"), null, TestFixtures.MANDATE_FROM, TestFixtures.MANDATE_UNTIL);

        assertNotEquals(ActaCanonical.coreHash(factsWith(twoEntries, RAIL_B, INTENT_A, pinnedSalt)),
                ActaCanonical.coreHash(factsWith(oneEntry, RAIL_B, INTENT_A, pinnedSalt)),
                "an acta must not be able to DISPLAY a deny list the principal never signed");
    }

    // ---- null vs empty string, the other classic ambiguity ----

    @Test
    void nullAndEmptyString_areDistinguishable() {
        assertNotEquals(v3Encode((String) null), v3Encode(""));
        assertEquals("~", v3Encode((String) null));
        assertEquals("0:", v3Encode(""));
    }

    // ---- A2: the sealed hash commits to a DIGEST, and refuses the raw verdict text ----

    @Test
    void sealedHash_takesTheVerdictDigest_andRefusesTheRawText() {
        List<Verdict> verdicts = List.of(
                Verdict.fail(InvariantVerifier.MANDATE_RESPECTED, "PER_TRANSACTION_MAX_EXCEEDED",
                        "PER_TRANSACTION_MAX_EXCEEDED: amount 15000 > limit 10000"));
        String text = ActaCanonical.canonicalVerdicts(verdicts);
        String digest = ActaCanonical.canonicalVerdictsDigest(verdicts);

        assertEquals(64, digest.length());
        assertEquals(ActaCanonical.sha256Hex(text), digest);
        assertTrue(text.contains("15000"), "the TEXT still carries the amount: " + text);
        org.junit.jupiter.api.Assertions.assertFalse(digest.contains("15000"),
                "the DIGEST must disclose no amount");

        // DOES NOT FIRE: a proper digest is accepted.
        assertEquals(64, ActaCanonical.sealedHash(ActaCanonical.GENESIS_HASH, "f".repeat(64), digest).length());
        // FIRES: passing the raw verdict text - i.e. silently rebuilding the v2 behaviour - is refused.
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ActaCanonical.sealedHash(ActaCanonical.GENESIS_HASH, "f".repeat(64), text));
        assertTrue(e.getMessage().contains("PRIVACY-DESIGN A2"), e.getMessage());
    }

    /**
     * THE TEST MUTANT M3 SHOULD HAVE FAILED (finding N2 of the 2026-09-17 21:45 fresh-context
     * verification). Removing {@code field(sb, canonicalVerdictsDigest)} from
     * {@link ActaCanonical#sealedHash} - i.e. structurally undoing PRIVACY-DESIGN A2 - left all 231 tests
     * green, because nothing observed that the digest is INSIDE the sealed hash. This does, field by
     * field, and it also pins the DOES-NOT-FIRE side: verdict ORDER does not change the hash (the
     * canonical form sorts by rule), so the test is not "any change at all moves the hash".
     */
    @Test
    void changingOneVerdict_changesTheSealedHash_M3Guard() {
        String prev = ActaCanonical.GENESIS_HASH;
        String core = "f".repeat(64);
        List<Verdict> original = List.of(
                Verdict.pass(InvariantVerifier.MONEY_CONSERVATION, "MONEY_CONSERVED",
                        "debit total == credit total == the declared amount == 4000"),
                Verdict.pass(InvariantVerifier.NO_OVERDRAFT, "NO_OVERDRAFT_OK", "both post-balances >= 0"),
                Verdict.fail(InvariantVerifier.MANDATE_RESPECTED, "PER_TRANSACTION_MAX_EXCEEDED",
                        "PER_TRANSACTION_MAX_EXCEEDED: amount 15000 > limit 10000"));
        String sealed = ActaCanonical.sealedHash(prev, core, ActaCanonical.canonicalVerdictsDigest(original));

        // FIRES against M3: the digest-free form (previousHash | coreHash alone, which is exactly what M3
        // reduces sealedHash to) must NOT be what sealedHash computes.
        String digestFree = ActaCanonical.sha256Hex(ActaCanonical.encodeField(prev) + ActaCanonical.encodeField(core));
        assertNotEquals(digestFree, sealed, "M3: the sealed hash must depend on the verdict digest");

        // FIRES against M3: each of the FOUR verdict fields, changed on ONE verdict, moves the sealed hash.
        Verdict v = original.get(2);
        assertNotEquals(sealed, sealedWith(prev, core, original, 2,
                new Verdict("SOME_OTHER_RULE", v.pass(), v.code(), v.detail())), "rule");
        assertNotEquals(sealed, sealedWith(prev, core, original, 2,
                new Verdict(v.rule(), !v.pass(), v.code(), v.detail())), "pass flag");
        assertNotEquals(sealed, sealedWith(prev, core, original, 2,
                new Verdict(v.rule(), v.pass(), "TOTALLY_FINE", v.detail())), "code");
        assertNotEquals(sealed, sealedWith(prev, core, original, 2,
                new Verdict(v.rule(), v.pass(), v.code(), v.detail() + " ")), "detail");
        // ... and so does REMOVING one.
        assertNotEquals(sealed, ActaCanonical.sealedHash(prev, core,
                ActaCanonical.canonicalVerdictsDigest(original.subList(0, 2))), "removed verdict");

        // DOES NOT FIRE: the same three verdicts in another order seal to the SAME hash.
        List<Verdict> reordered = List.of(original.get(2), original.get(0), original.get(1));
        assertEquals(sealed, ActaCanonical.sealedHash(prev, core, ActaCanonical.canonicalVerdictsDigest(reordered)),
                "verdict order must not matter: the canonical form sorts by rule");
    }

    private static String sealedWith(String prev, String core, List<Verdict> verdicts, int index, Verdict replacement) {
        List<Verdict> edited = new java.util.ArrayList<>(verdicts);
        edited.set(index, replacement);
        return ActaCanonical.sealedHash(prev, core, ActaCanonical.canonicalVerdictsDigest(edited));
    }

    // ---- A3: every verdict code is a value-free token ----

    @Test
    void everyVerdictCodeAcrossTheFixtureSet_isAValueFreeToken() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);

        // A passing acta and a failing one, so both PASS and FAIL codes are covered.
        ActaRecord passing = ActaBuilder.build("acta-pass", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
        ActaRecord failing = ActaBuilder.build("acta-fail", NOW, null, mandate,
                TestFixtures.event("vendor-a", 15_000L, "USD", NOW), null, null, 15_000L,
                TestFixtures.ledgerEffect(100_000L, 15_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);

        long passCodes = 0;
        long failCodes = 0;
        for (ActaRecord acta : List.of(passing, failing)) {
            for (Verdict v : acta.verdicts()) {
                assertTrue(Verdict.CODE_PATTERN.matcher(v.code()).matches(),
                        "verdict code must be a value-free token, got: " + v.code());
                org.junit.jupiter.api.Assertions.assertFalse(v.code().matches(".*\\d{3,}.*"),
                        "a verdict code must not carry an amount: " + v.code());
                if (v.pass()) {
                    passCodes++;
                } else {
                    failCodes++;
                }
            }
        }
        assertTrue(passCodes > 0 && failCodes > 0,
                "the fixture set must exercise BOTH pass and fail codes; saw " + passCodes + " / " + failCodes);

        // The detail still carries the numbers a human needs.
        String mandateDetail = failing.verdicts().stream()
                .filter(v -> v.rule().equals(InvariantVerifier.MANDATE_RESPECTED)).findFirst().orElseThrow().detail();
        assertTrue(mandateDetail.contains("15000"), mandateDetail);
        assertEquals("PER_TRANSACTION_MAX_EXCEEDED", failing.verdicts().stream()
                .filter(v -> v.rule().equals(InvariantVerifier.MANDATE_RESPECTED)).findFirst().orElseThrow().code());
    }

    /** {@code Verdict.deriveCode} must be shown to take BOTH branches, not just the token one. */
    @Test
    void verdictCodeDerivation_firesBothWays() {
        assertEquals("PER_DAY_MAX_EXCEEDED",
                Verdict.fail("R", "PER_DAY_MAX_EXCEEDED: day total 9 > limit 5").code());
        assertEquals(Verdict.CODE_FAILED, Verdict.fail("R", "something went wrong, no token here").code());
        assertEquals(Verdict.CODE_OK, Verdict.pass("R", "all good, no token here").code());
        assertThrows(IllegalArgumentException.class, () -> new Verdict("R", true, "not a token", "d"));
    }

    // ---- helpers ----

    private static String factsWith(MandateSnapshot mandate, String railReference, String agentIntentHash,
                                    String salt) {
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", railReference,
                agentIntentHash, NOW);
        return ActaCanonical.canonicalFacts("acta-1", NOW, null, mandate, event, null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                new ActaCanonical.SignedAttributes(ActaCanonical.ACTA_FORMAT_VERSION, "DECLARED", 1L,
                        "ML-DSA-65", true, true, salt, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, null));
    }

    private static ActaRecord buildWith(BcMlDsaSigner signer, MandateSnapshot mandate, String railReference,
                                        String agentIntentHash, String salt) {
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", railReference,
                agentIntentHash, NOW);
        return ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L,
                signer, true, true, salt, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
    }
}
