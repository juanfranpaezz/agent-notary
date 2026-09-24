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
import java.security.KeyPair;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * THE GAP THIS CLASS GUARDS (2026-09-22). {@code ActaOfflineVerifier} re-derived all six invariants
 * from the acta but never re-derived {@code evidenceGrade}. The grade was protected against TAMPERING
 * (it is inside the signed canonical facts, so editing it on a stored file fails as
 * {@code CORE_HASH_MISMATCH}) but NOT against the notary having sealed the WRONG grade in the first
 * place. The most load-bearing value on the receipt - the one an auditor or an insurer reads - was the
 * one value a third party had to take on the notary's word.
 *
 * <p><b>Every fixture here is a fully self-consistent acta.</b> The wrong grade is sealed IN, then the
 * core hash, the sealed hash and the ML-DSA signature are all recomputed around it, exactly as a
 * regression inside {@code ActaBuilder} would have produced them. That is the whole point: a tampered
 * file was already caught, a MIS-SEALED file was not. Each mis-sealed fixture below is asserted to pass
 * {@code hashIntegrityOk} and {@code signatureOk}, so the only thing that can fail it is the new check.
 *
 * <p>The two mis-sealed directions correspond to two real one-line regressions of
 * {@code ActaBuilder:113}:
 * <ul>
 *   <li>dropping the presence conjunct ({@code railMatch.pass()} alone) stamps ATTESTED on an acta with
 *       NO rail evidence, because {@code railMatch} PASSES when the confirmation is absent -
 *       {@link #misSealedAttestedWithNoRailEvidence_failsWithTheNamedToken()};</li>
 *   <li>dropping the verdict conjunct, or inverting it, seals the wrong grade on an acta that does
 *       carry rail evidence - {@link #misSealedDeclaredOnMatchingRailEvidence_failsToo()}.</li>
 * </ul>
 *
 * <p>{@link EvidenceGradeRailConjunctTest} (another author) pins the BUILDER's side of the same rule.
 * This class pins the VERIFIER's independent second implementation and the disagreement token.
 */
class OfflineEvidenceGradeRederivationTest {

    private static final MandateSnapshot MANDATE = TestFixtures.mandate(10_000L, 25_000L);
    private static final ActionEventCore EVENT = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
    private static final LedgerEffect LEDGER = TestFixtures.ledgerEffect(100_000L, 4_000L);
    private static final RailConfirmation MATCHING_RAIL = new RailConfirmation("rail-tx-1", 4_000L, "USD", "vendor-a");

    /** An honest acta straight from the builder. {@code railOrNull == null} -> DECLARED;
     *  {@code MATCHING_RAIL} -> ATTESTED. No stored fixture under {@code demo/output} is read or
     *  written: the ATTESTED case that does not exist anywhere in the repo is CONSTRUCTED here. */
    private static ActaRecord honestActa(KeyPair keyPair, RailConfirmation railOrNull,
                                         boolean railTransactionFirstUse) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        return ActaBuilder.build("acta-grade-rederive", NOW, railOrNull == null ? null : NOW, MANDATE, EVENT,
                railOrNull, null, 4_000L, LEDGER, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer, true, railTransactionFirstUse);
    }

    /**
     * Re-seals an acta around a DIFFERENT evidence grade: new canonical facts, new core hash, new sealed
     * hash over the SAME carried verdicts, new signature from the same notary key. The result is a file
     * that is internally perfect in every pre-existing respect - which is precisely what a grading-path
     * regression ships, and precisely what the offline path used to accept.
     */
    private static ActaRecord resealWithGrade(ActaRecord acta, String grade, KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        ActaCanonical.SignedAttributes attributes = new ActaCanonical.SignedAttributes(
                acta.actaFormatVersion(), grade, acta.chainSeq(), acta.signatureAlgorithm(),
                acta.approvalFirstUse(), acta.railTransactionFirstUse(), acta.actaSalt(),
                acta.evidenceSource(), acta.bodyErasedAt(), acta.clientActionRefOrNull());
        String facts = ActaCanonical.canonicalFacts(acta.actaId(), acta.notaryTimestamp(),
                acta.railTimestampOrNull(), acta.mandateSnapshot(), acta.event(), acta.railConfirmationOrNull(),
                acta.approvalOrNull(), acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(),
                acta.maxTimestampSkewSeconds(), attributes);
        String coreHash = ActaCanonical.coreHash(facts);
        String sealedHash = ActaCanonical.sealedHash(acta.previousHash(), coreHash,
                ActaCanonical.canonicalVerdictsDigest(acta.verdicts()));
        byte[] signature = signer.sign(ActaCanonical.signatureMessage(sealedHash));
        return new ActaRecord(acta.actaId(), acta.notaryTimestamp(), acta.railTimestampOrNull(),
                acta.mandateSnapshot(), acta.event(), acta.railConfirmationOrNull(), acta.approvalOrNull(),
                acta.cumulativeDayTotalMinorIncludingThis(), acta.ledgerEffect(), acta.maxTimestampSkewSeconds(),
                acta.verdicts(), acta.previousHash(), coreHash, sealedHash, acta.signatureAlgorithm(),
                Base64.getEncoder().encodeToString(signature), acta.notaryPublicKeyBase64(), grade,
                acta.chainSeq(), acta.actaFormatVersion(), acta.approvalFirstUse(),
                acta.railTransactionFirstUse(), acta.actaSalt(), acta.evidenceSource(), acta.bodyErasedAt(),
                acta.clientActionRefOrNull());
    }

    // ---------------------------------------------------------------------------------------------
    // DOES-NOT-FIRE SIDE: honest actas, both grades, must re-derive to what the notary sealed.
    // ---------------------------------------------------------------------------------------------

    @Test
    void honestDeclaredActa_rederivesToDeclared_andPasses() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = honestActa(keyPair, null, true);
        assertEquals("DECLARED", acta.evidenceGrade(), "test setup");

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertTrue(outcome.evidenceGradeOk(), outcome.evidenceGradeDetail());
        assertEquals("DECLARED", outcome.rederivedEvidenceGradeOrNull());
        assertTrue(outcome.overallPass(), outcome.toString());
    }

    /** The ATTESTED path does not exist in any stored acta in this repo (all three demo actas are
     *  DECLARED), so it is constructed here rather than by editing a fixture. */
    @Test
    void honestAttestedActa_rederivesToAttested_andPasses() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = honestActa(keyPair, MATCHING_RAIL, true);
        assertEquals("ATTESTED", acta.evidenceGrade(), "test setup: a matching rail confirmation grades ATTESTED");

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertTrue(outcome.evidenceGradeOk(), outcome.evidenceGradeDetail());
        assertEquals("ATTESTED", outcome.rederivedEvidenceGradeOrNull());
        assertTrue(outcome.overallPass(), outcome.toString());
    }

    /**
     * THE TRICKY LEGITIMATE COMBINATION, and the strongest does-not-fire case: a rail confirmation IS
     * present, but it has already settled another acta, so RAIL_MATCH fails and the builder correctly
     * seals DECLARED. A naive re-derivation keyed on the mere presence of a confirmation would raise a
     * false EVIDENCE_GRADE_MISMATCH here. The acta as a whole still fails (on RAIL_MATCH, as it should),
     * but the GRADE check must not be what fails it.
     */
    @Test
    void railPresentButReplayed_isCorrectlyDeclared_andTheGradeCheckDoesNotFire() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = honestActa(keyPair, MATCHING_RAIL, false);
        assertEquals("DECLARED", acta.evidenceGrade(), "a replayed rail transaction must not be ATTESTED");

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertTrue(outcome.evidenceGradeOk(), outcome.evidenceGradeDetail());
        assertFalse(outcome.overallPass(), "the acta still fails - on RAIL_MATCH, not on the grade");
        assertTrue(outcome.recomputedVerdicts().stream()
                        .anyMatch(v -> InvariantVerifier.RAIL_MATCH.equals(v.rule()) && !v.pass()),
                outcome.recomputedVerdicts().toString());
    }

    // ---------------------------------------------------------------------------------------------
    // FIRES SIDE: a mis-SEALED grade on an otherwise perfect acta.
    // ---------------------------------------------------------------------------------------------

    /**
     * THE RED CASE. Before this change every assertion below except the first two was false: the acta
     * hashed, the signature verified, and {@code overallPass} was TRUE on a receipt claiming independent
     * corroboration it does not have.
     */
    @Test
    void misSealedAttestedWithNoRailEvidence_failsWithTheNamedToken() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord misSealed = resealWithGrade(honestActa(keyPair, null, true), "ATTESTED", keyPair);
        assertEquals("ATTESTED", misSealed.evidenceGrade(), "test setup");

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(misSealed, keyPair.getPublic().getEncoded());

        // The file is perfect in every pre-existing respect - so the new check is the ONLY thing that
        // can catch it, and nothing here is riding on the old tamper detection.
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());

        assertFalse(outcome.evidenceGradeOk(), "a sealed ATTESTED with no rail evidence must not be accepted");
        assertEquals("DECLARED", outcome.rederivedEvidenceGradeOrNull());
        assertTrue(outcome.evidenceGradeDetail().contains("EVIDENCE_GRADE_MISMATCH"),
                outcome.evidenceGradeDetail());
        assertTrue(outcome.evidenceGradeDetail().contains("INDEPENDENT CORROBORATION"),
                "the overstating direction must be named: " + outcome.evidenceGradeDetail());
        assertFalse(outcome.overallPass(), "a grade disagreement is a FIRST-CLASS failure, not a warning");
    }

    /** The other direction: rail evidence that matches, sealed DECLARED. Less dangerous, still a defect,
     *  and still a failure rather than a footnote. */
    @Test
    void misSealedDeclaredOnMatchingRailEvidence_failsToo() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord misSealed = resealWithGrade(honestActa(keyPair, MATCHING_RAIL, true), "DECLARED", keyPair);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(misSealed, keyPair.getPublic().getEncoded());

        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertFalse(outcome.evidenceGradeOk(), outcome.evidenceGradeDetail());
        assertEquals("ATTESTED", outcome.rederivedEvidenceGradeOrNull());
        assertTrue(outcome.evidenceGradeDetail().contains("EVIDENCE_GRADE_MISMATCH"), outcome.evidenceGradeDetail());
        assertFalse(outcome.overallPass());
    }

    /** {@code SIGNED} is a grade no input path can emit (pinned by
     *  {@code ActaTamperAdversarialTest#noInputPathEmitsSigned}). Sealed IN rather than edited in, it
     *  survives the hash and the signature - and is now caught by name. */
    @Test
    void misSealedGradeThatNoInputPathCanEmit_fails() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord misSealed = resealWithGrade(honestActa(keyPair, MATCHING_RAIL, true), "SIGNED", keyPair);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(misSealed, keyPair.getPublic().getEncoded());

        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertFalse(outcome.evidenceGradeOk(), outcome.evidenceGradeDetail());
        assertTrue(outcome.evidenceGradeDetail().contains("cannot produce at all"), outcome.evidenceGradeDetail());
        assertFalse(outcome.overallPass());
        assertNotEquals("SIGNED", outcome.rederivedEvidenceGradeOrNull());
    }

    // ---------------------------------------------------------------------------------------------
    // The stated limit. A check that quietly over-claims is worse than no check.
    // ---------------------------------------------------------------------------------------------

    /** The PASS side must still say what it does NOT prove, in the same place the PASS is printed -
     *  the pattern the signature check already follows (integrity, never signer identity). */
    @Test
    void thePassSideDisclosesPreciselyWhatIsStillTakenOnTheNotarysWord() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(
                honestActa(keyPair, MATCHING_RAIL, true), keyPair.getPublic().getEncoded());

        String detail = outcome.evidenceGradeDetail();
        assertTrue(outcome.evidenceGradeOk(), detail);
        assertTrue(detail.contains("WHAT THIS DOES NOT PROVE"), detail);
        assertTrue(detail.contains("CLIENT_SUPPLIED"), detail);
        assertTrue(detail.contains("never that the rail told us"), detail);
        assertTrue(detail.contains("railTransactionFirstUse"),
                "the notary observations that stay unverifiable offline must be named: " + detail);
    }
}
