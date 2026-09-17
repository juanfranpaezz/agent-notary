package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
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
 * PERMANENT REGRESSION TESTS ported from the independent adversarial verification of 2026-09-17
 * (report: {@code meta/cache/_verifier-fidez-beta1-and-spikes-2026-09-17-1540.md}), findings A, C, D and
 * the RM-2 / evidence-grade rows. Every test in this class was RED at commit {@code bc953dd}.
 *
 * <p>The tamper is applied to the acta's JSON TEXT and read back through {@code ActaJson}, which is the
 * shape an attacker actually has: a signed file on disk. It deliberately does NOT construct a doctored
 * {@code ActaRecord} in memory, because that would not prove the on-disk attack.
 */
class ActaTamperAdversarialTest {

    private static ActaRecord buildPassingActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        return ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L, ledgerEffect,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    private static ActaOfflineVerifier.Outcome verifyTamperedJson(KeyPair keyPair, String regex, String replacement) {
        ActaRecord acta = buildPassingActa(keyPair);
        String json = ActaJson.toJson(acta);
        String tamperedJson = json.replaceFirst(regex, replacement);
        assertNotEquals(json, tamperedJson, "test setup: the tamper must actually change the file text");
        return ActaOfflineVerifier.verify(ActaJson.fromJson(tamperedJson), keyPair.getPublic().getEncoded());
    }

    /** The does-NOT-fire side of every tamper test below: an untouched acta still verifies clean. */
    @Test
    void untamperedActa_stillVerifiesClean() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = ActaJson.fromJson(ActaJson.toJson(buildPassingActa(keyPair)));

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertTrue(outcome.overallPass(), outcome.toString());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, acta.actaFormatVersion());
    }

    /**
     * Finding A, case 1. Measured at bc953dd against the REAL packaged {@code acta-verify.jar} on a real
     * demo-produced acta: {@code "evidenceGrade":"DECLARED"} edited to {@code "ATTESTED"} printed
     * {@code ... evidence grade ATTESTED} and {@code OVERALL: PASS}, exit code 0. A counterparty was
     * being told by the product's own tool that an unattested action had been rail-attested.
     */
    @Test
    void tamperedEvidenceGrade_isCaughtAsCoreHashMismatch() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();

        ActaOfflineVerifier.Outcome outcome = verifyTamperedJson(keyPair,
                "\"evidenceGrade\"\\s*:\\s*\"DECLARED\"", "\"evidenceGrade\" : \"ATTESTED\"");

        assertFalse(outcome.overallPass(), "an acta whose evidence grade was edited must not verify");
        assertFalse(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.hashIntegrityDetail().contains("CORE_HASH_MISMATCH"), outcome.hashIntegrityDetail());
    }

    /** Finding A, case 2. Measured at bc953dd: {@code "chainSeq":1} edited to {@code 7} printed
     *  {@code (chain seq 7 ...)} and {@code OVERALL: PASS}, exit 0 - a record shown at a chain position
     *  it never occupied. */
    @Test
    void tamperedChainSeq_isCaughtAsCoreHashMismatch() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();

        ActaOfflineVerifier.Outcome outcome = verifyTamperedJson(keyPair,
                "\"chainSeq\"\\s*:\\s*1", "\"chainSeq\" : 7");

        assertFalse(outcome.overallPass(), "an acta whose chain position was edited must not verify");
        assertTrue(outcome.hashIntegrityDetail().contains("CORE_HASH_MISMATCH"), outcome.hashIntegrityDetail());
    }

    /** Finding A, case 3. Measured at bc953dd: {@code "signatureAlgorithm":"ML-DSA-65"} edited to
     *  {@code "RSA-512"} still printed {@code OVERALL: PASS}, exit 0. */
    @Test
    void tamperedSignatureAlgorithm_isCaughtAsCoreHashMismatch() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();

        ActaOfflineVerifier.Outcome outcome = verifyTamperedJson(keyPair,
                "\"signatureAlgorithm\"\\s*:\\s*\"ML-DSA-65\"", "\"signatureAlgorithm\" : \"RSA-512\"");

        assertFalse(outcome.overallPass(), "an acta whose declared algorithm was edited must not verify");
        assertTrue(outcome.hashIntegrityDetail().contains("CORE_HASH_MISMATCH"), outcome.hashIntegrityDetail());
    }

    /**
     * FORMAT VERSIONING requirement of the 2026-09-17 hardening pass: because the signed facts changed,
     * an acta in the OLD (unversioned) shape must be refused with a stated reason, never silently
     * re-hashed under today's field list. Stripping the {@code actaFormatVersion} field from the JSON is
     * exactly what a pre-2026-09-17 acta looks like on disk.
     */
    @Test
    void actaWithoutFormatVersion_isRejectedWithAClearReason() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);
        String json = ActaJson.toJson(acta);
        String oldShapedJson = json.replaceFirst("\\s*\"actaFormatVersion\"\\s*:\\s*\"[^\"]*\",", "");
        assertNotEquals(json, oldShapedJson, "test setup: the format field must actually have been removed");

        ActaRecord oldActa = ActaJson.fromJson(oldShapedJson);
        assertEquals(null, oldActa.actaFormatVersion(), "test setup: the reloaded acta must declare no format");

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(oldActa, keyPair.getPublic().getEncoded());

        assertFalse(outcome.overallPass(), "an acta in the superseded format must not verify");
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());
        assertTrue(outcome.hashIntegrityDetail().contains("Re-notarize"), outcome.hashIntegrityDetail());
    }

    /**
     * Finding C (defect CC-6, the part that actually ships). Measured at bc953dd: the CHAIN_CONTINUITY
     * verdict STORED inside every acta - what {@code GET /api/actas/{id}} returns and what
     * {@code demo/output/acta*.json} contains - was built as {@code chainContinuity(prev, prev, null, null)},
     * a value compared to ITSELF, and read {@code [true, true, true]} over three consecutive actas. The
     * portable receipt carried a check that had never been performed.
     */
    @Test
    void storedChainVerdict_isMarkedUnverifiedAtCreation_notAsAPassedCheck() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);

        Verdict stored = acta.verdicts().stream()
                .filter(v -> v.rule().equals(InvariantVerifier.CHAIN_CONTINUITY)).findFirst().orElseThrow();

        assertTrue(stored.detail().startsWith("UNVERIFIED_AT_CREATION"), stored.detail());
        assertFalse(stored.detail().startsWith("linked to previous hash"),
                "the stored verdict must not read as a performed chain check: " + stored.detail());
    }

    /** Case RM-2. Measured at bc953dd: a rail confirmation with {@code railTransactionId = ""} PASSED
     *  {@code RAIL_MATCH} and raised the acta to {@code evidenceGrade=ATTESTED}. An empty placeholder
     *  proves nothing. */
    @Test
    void blankRailTransactionId_failsRailMatch_andDoesNotReachAttested() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        RailConfirmation blankRail = new RailConfirmation("", 4_000L, "USD", "vendor-a");

        ActaRecord acta = ActaBuilder.build("acta-rm2", NOW, null, mandate, event, blankRail, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        assertEquals("DECLARED", acta.evidenceGrade(), "a blank rail id must never buy an ATTESTED grade");
        assertFalse(acta.allPass(), acta.verdicts().toString());
        assertTrue(acta.verdicts().stream().anyMatch(v -> v.rule().equals(InvariantVerifier.RAIL_MATCH)
                && !v.pass() && v.detail().contains("RAIL_TRANSACTION_ID_MISSING")), acta.verdicts().toString());
    }

    /** The "evidence grade" row of the 2026-09-17 report. Measured at bc953dd: a rail confirmation that
     *  CONTRADICTED the intent still produced {@code evidenceGrade=ATTESTED} while {@code RAIL_MATCH}
     *  printed FAIL on the same acta - the README's own definition said ATTESTED meant "supplied AND
     *  matches the intent". */
    @Test
    void railConfirmationContradictingIntent_isNotAttested() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        RailConfirmation contradictingRail = new RailConfirmation("rail-tx-9", 9_999L, "USD", "vendor-a");

        ActaRecord acta = ActaBuilder.build("acta-grade", NOW, null, mandate, event, contradictingRail, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        assertEquals("DECLARED", acta.evidenceGrade(),
                "ATTESTED must be gated on the RAIL_MATCH verdict, not on mere presence of a confirmation");
        assertTrue(acta.verdicts().stream().anyMatch(v -> v.rule().equals(InvariantVerifier.RAIL_MATCH)
                && !v.pass() && v.detail().contains("RAIL_AMOUNT_MISMATCH")), acta.verdicts().toString());
    }

    /** The does-NOT-fire side of the two grade tests above: a genuinely matching rail confirmation DOES
     *  reach ATTESTED. Without this pair, "always DECLARED" would pass both tests above. */
    @Test
    void matchingRailConfirmation_doesReachAttested() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        RailConfirmation matchingRail = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");

        ActaRecord acta = ActaBuilder.build("acta-grade-ok", NOW, null, mandate, event, matchingRail, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        assertEquals("ATTESTED", acta.evidenceGrade(), acta.verdicts().toString());
        assertTrue(acta.allPass(), acta.verdicts().toString());
    }

    /**
     * REGRESSION GUARD for a case the 2026-09-17 verification already found CAUGHT (it was green before
     * this pass and must stay green): flipping a stored verdict's {@code "pass"} flag in the JSON. The
     * offline verifier ignores the stored verdicts and RE-DERIVES them, and the sealed hash covers the
     * originally-sealed verdict string, so both legs catch it.
     */
    @Test
    void flippedStoredVerdictFlag_stillReportsTheFailure_regressionGuard() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore overLimit = TestFixtures.event("vendor-c", 15_000L, "USD", NOW);
        ActaRecord failing = ActaBuilder.build("acta-flip", NOW, null, mandate, overLimit, null, null, 15_000L,
                TestFixtures.ledgerEffect(100_000L, 15_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);
        assertFalse(failing.allPass(), "test setup: this acta must genuinely fail");

        String flipped = ActaJson.toJson(failing).replaceFirst("\"pass\"\\s*:\\s*false", "\"pass\" : true");
        assertNotEquals(ActaJson.toJson(failing), flipped, "test setup: a pass flag must have been flipped");

        ActaOfflineVerifier.Outcome outcome =
                ActaOfflineVerifier.verify(ActaJson.fromJson(flipped), keyPair.getPublic().getEncoded());

        assertFalse(outcome.overallPass(), "flipping a stored verdict flag must not buy a PASS");
        assertTrue(outcome.recomputedVerdicts().stream().anyMatch(v -> v.rule().equals(InvariantVerifier.MANDATE_RESPECTED)
                && !v.pass() && v.detail().contains("PER_TRANSACTION_MAX_EXCEEDED")),
                outcome.recomputedVerdicts().toString());
    }

    /**
     * Case MC-8 / finding D, at the level of an assembled acta. Measured at bc953dd: an acta declaring
     * {@code amountMinor=100} while its {@code ledgerEffect} moved 100,000,000 verified
     * {@code OVERALL: PASS}, with MONEY_CONSERVATION printing "debit total == credit total == 100000000".
     */
    @Test
    void ledgerEffectMovingADifferentAmountThanDeclared_failsMoneyConservation() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(1_000_000_000L, 1_000_000_000L);
        ActionEventCore declaresOneHundred = TestFixtures.event("vendor-a", 100L, "USD", NOW);
        LedgerEffect movesAHundredMillion = TestFixtures.ledgerEffect(200_000_000L, 100_000_000L);

        ActaRecord acta = ActaBuilder.build("acta-mc8", NOW, null, mandate, declaresOneHundred, null, null, 100L,
                movesAHundredMillion, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        assertFalse(acta.allPass(), acta.verdicts().toString());
        assertTrue(acta.verdicts().stream().anyMatch(v -> v.rule().equals(InvariantVerifier.MONEY_CONSERVATION)
                        && !v.pass() && v.detail().contains("LEDGER_EFFECT_NOT_BOUND_TO_ACTION")),
                acta.verdicts().toString());
    }
}
