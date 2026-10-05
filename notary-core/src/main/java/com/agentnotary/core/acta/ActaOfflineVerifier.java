package com.agentnotary.core.acta;

import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.util.Base64;
import java.util.List;

/**
 * Re-derives an acta's six verdicts, hash and signature purely from the acta's OWN embedded data - no
 * live mandate registry, no ledger, no chain store. This is exactly what {@code acta-verify-cli} runs
 * offline, and it is deliberately kept in {@code notary-core} (not the CLI module) so the app's own
 * tests can run the identical re-verification logic the CLI ships.
 */
public final class ActaOfflineVerifier {

    /** {@code hashIntegrityOk}: the record's content (facts + the verdicts[] it CARRIES) has not been
     *  altered since it was sealed - since 2026-09-19 the carried array is what the sealed hash is
     *  recomputed over, and a carried array that differs from the re-derived one is reported as
     *  {@code STORED_VERDICTS_MISMATCH} (finding N1). {@code signatureOk}: the ML-DSA signature verifies
     *  under the supplied public key AND that key matches the one the acta itself declares (a mismatch is
     *  reported, not silently ignored). */
    public record Outcome(List<Verdict> recomputedVerdicts, boolean hashIntegrityOk, String hashIntegrityDetail,
                          boolean signatureOk, String signatureDetail, boolean evidenceGradeOk,
                          String rederivedEvidenceGradeOrNull, String evidenceGradeDetail, boolean overallPass) {
    }

    /** The two grades this build's rules can produce. Deliberately declared HERE rather than imported
     *  from the builder - see {@link #verify(ActaRecord, byte[], ActaRecord)} for why the grading rule
     *  is written out a second time on this side instead of being shared. */
    public static final String GRADE_ATTESTED = "ATTESTED";

    public static final String GRADE_DECLARED = "DECLARED";

    /** Raised INSTEAD of {@link #EVIDENCE_GRADE_MISMATCH_CODE} when the record's body has been erased
     *  ({@code bodyErasedAt != null}). See the erasure branch in
     *  {@link #verify(ActaRecord, byte[], ActaRecord)} for why a mismatch there would be a FALSE
     *  ACCUSATION against an honest, lawfully-erased record. */
    public static final String GRADE_NOT_RE_DERIVABLE_ERASED_CODE = "GRADE_NOT_RE_DERIVABLE_ERASED";

    /** The named, first-class failure raised when the grade the notary SEALED is not the grade this
     *  acta's own evidence re-derives to. It is not a warning and not a footnote: it drives
     *  {@code evidenceGradeOk=false}, {@code overallPass=false} and CLI exit code 1. */
    public static final String EVIDENCE_GRADE_MISMATCH_CODE = "EVIDENCE_GRADE_MISMATCH";

    /** Printed on the PASS side too. What is re-derived is that the grade FOLLOWS the rail evidence the
     *  acta carries, under the published rule - never that the rail evidence is itself genuine. Same
     *  shape as the CLI's TRUST_ANCHOR disclosure (a signature proves integrity, not signer identity).
     *
     *  <p><b>EXTENDED 2026-09-22 (action A3).</b> The second half now names the sharpest limit
     *  explicitly instead of leaving it implied: {@code railTransactionFirstUse} is not merely
     *  "unverified", it is an INPUT to this very re-derivation. The same boolean is fed to the builder's
     *  grading line and to the line below, so a wrong value moves the SEALED grade and the RE-DERIVED
     *  grade in lockstep, they agree, and this check reports PASS on a grade that is wrong. A third
     *  party reading this receipt has to know that, because the product's whole claim is that it need
     *  not trust the notary - and here it still must. */
    static final String GRADE_SCOPE_DISCLOSURE =
            "; WHAT THIS DOES NOT PROVE: only that the grade follows the rail evidence THIS ACTA CARRIES, "
                    + "under the published rule. It is not a check that the rail evidence is genuine - with "
                    + "evidenceSource=CLIENT_SUPPLIED the confirmation reached the notary in the same payload "
                    + "as the intent it corroborates, so ATTESTED means the client's two statements agree, "
                    + "never that the rail told us. The notary's own single-use observations "
                    + "(railTransactionFirstUse, approvalFirstUse) and its aggregate cumulativeDayTotal are "
                    + "still taken on the notary's word in a single-acta check. SHARPEST LIMIT, STATED "
                    + "PLAINLY: railTransactionFirstUse is an INPUT to this re-derivation, not an output "
                    + "of it - the notary asserts it about its own past, and the SAME asserted boolean "
                    + "feeds both the grade that was sealed and the grade re-derived here, so the two "
                    + "move in LOCKSTEP. A wrong or dishonest value produces a wrong ATTESTED and this "
                    + "check agrees with it; nothing on this page can catch that. The same holds for "
                    + "railTimestampOrNull and for the notary's self-declared maxTimestampSkewSeconds, "
                    + "which parameterise conditions the grade rides on. What WOULD catch a replayed "
                    + "rail transaction is walking the whole acta chain for a reused railTransactionId, "
                    + "which a single-acta check cannot do";

    private ActaOfflineVerifier() {
    }

    /** Single-acta form: only self-consistency of THIS record can be checked (see the chain-continuity
     *  note in {@link #verify(ActaRecord, byte[], ActaRecord)}). Prefer that overload when the previous
     *  acta is available. */
    public static Outcome verify(ActaRecord record, byte[] publicKeyX509OrNull) {
        return verify(record, publicKeyX509OrNull, null);
    }

    /**
     * @param previousActaOrNull the acta this one is claimed to follow, if available. FIXED 2026-09-15
     *        (adversarial review, defect CC-6): without a genuine second source, a single-acta check can
     *        only compare {@code record.previousHash()} to ITSELF - a tautology that can never fail, so a
     *        record built on a FORGED previousHash but internally re-sealed consistently around that
     *        forgery would wrongly pass. When {@code previousActaOrNull} is supplied, the expected
     *        previous hash comes from an INDEPENDENT source ({@code previousActaOrNull.hash()}), so a
     *        genuinely tampered/forged previous-hash pointer now fails as
     *        {@code CHAIN_PREVIOUS_HASH_MISMATCH}. When it is {@code null} (the caller has only one acta
     *        file), this degrades honestly to self-consistency only - real chain LINKAGE is unverified in
     *        that case (server-side, {@code ChainAuditor.audit()} still catches it by walking the whole
     *        stored log).
     *
     * <p><b>HARDENED 2026-09-17 (independent verification).</b> Three changes land here:
     * <ul>
     *   <li>The canonical facts are rebuilt through {@link ActaCanonical#canonicalFacts(ActaRecord)}, the
     *       SAME entry point the builder feeds, so {@code evidenceGrade}, {@code chainSeq},
     *       {@code signatureAlgorithm}, the format version and the two single-use observations are all
     *       inside the recomputed {@code coreHash} (finding A). Editing any of them on a stored file now
     *       fails as {@code CORE_HASH_MISMATCH}.</li>
     *   <li>An acta whose declared format is not this build's is REFUSED with a named reason rather than
     *       re-hashed under today's rules (see {@link ActaCanonical#formatRejectionReasonOrNull}).</li>
     *   <li>{@code MONEY_CONSERVATION} is re-derived in its action-bound form, and the two single-use
     *       observations recorded by the notary are fed back into {@code APPROVAL_VALID} /
     *       {@code RAIL_MATCH}, so a replayed approval or rail transaction stays visible offline.</li>
     * </ul>
     */
    public static Outcome verify(ActaRecord record, byte[] publicKeyX509OrNull, ActaRecord previousActaOrNull) {
        String formatRejection = ActaCanonical.formatRejectionReasonOrNull(record);
        if (formatRejection != null) {
            // Fail CLOSED and say why. Silently re-hashing an older acta under today's field list would
            // print PASS for a receipt whose signature never covered evidenceGrade/chainSeq/algorithm.
            return new Outcome(List.of(), false, formatRejection, false,
                    "signature not checked: " + formatRejection, false, null,
                    "evidence grade not re-derived: " + formatRejection, false);
        }

        // N3 (2026-09-19): the canonical form now REFUSES a string that is not well-formed UTF-16 (an
        // unpaired surrogate, which the UTF-8 encoder would silently turn into '?'). A stored acta that
        // carries one cannot be re-hashed honestly, so this fails CLOSED by name instead of throwing out
        // of verify() - the same shape as the format refusal above.
        String facts;
        String storedVerdictsDigest;
        try {
            facts = ActaCanonical.canonicalFacts(record);
            storedVerdictsDigest = ActaCanonical.canonicalVerdictsDigest(
                    record.verdicts() == null ? List.of() : record.verdicts());
        } catch (IllegalArgumentException malformed) {
            String reason = malformed.getMessage() == null ? ActaCanonical.MALFORMED_STRING_CODE : malformed.getMessage();
            return new Outcome(List.of(), false, reason, false, "signature not checked: " + reason, false, null,
                    "evidence grade not re-derived: " + reason, false);
        }
        String recomputedCoreHash = ActaCanonical.coreHash(facts);

        MandateSnapshot mandateOrNull = "UNKNOWN".equals(record.mandateSnapshot().mandateId()) ? null : record.mandateSnapshot();

        Verdict moneyConservation = InvariantVerifier.moneyConservation(
                record.ledgerEffect().debitTotalMinor(), record.ledgerEffect().creditTotalMinor(),
                record.event().amountMinor());
        Verdict noOverdraft = InvariantVerifier.noOverdraft(
                record.ledgerEffect().debitPostBalanceMinor(), record.ledgerEffect().creditPostBalanceMinor());
        // B09, 2026-09-22: the posting is supplied so the offline verifier can check the mandate is
        // bound to the principal whose money actually moved.
        Verdict mandateRespected = InvariantVerifier.mandateRespected(
                mandateOrNull, record.event(), record.cumulativeDayTotalMinorIncludingThis(),
                record.notaryTimestamp(), record.maxTimestampSkewSeconds(), record.ledgerEffect(),
                record.rollingWindowTotalMinorIncludingThis(), record.rollingWindowCountIncludingThis(),
                record.monthTotalMinorIncludingThis(), record.counterpartyPeriodTotalMinorIncludingThis(),
                record.refusal());
        Verdict approvalValid = InvariantVerifier.approvalPresentWhenRequired(
                record.mandateSnapshot(), record.event(), record.approvalOrNull(), record.approvalFirstUse(),
                record.notaryTimestamp(), Boolean.TRUE.equals(record.counterpartyNewUnderMandate()));
        Verdict railMatch = InvariantVerifier.railMatch(record.event(), record.railConfirmationOrNull(),
                record.railTransactionFirstUse(), record.railTimestampOrNull());

        // Reconstruct the SAME placeholder chain-continuity verdict ActaBuilder stored at CREATION time.
        // That exact value is what is baked into the originally-sealed hash, so we need it, unchanged, to
        // compare the re-derived set against the carried one below. It is never shown to the caller: the
        // displayed CHAIN_CONTINUITY verdict is the REAL, recomputed one further down.
        Verdict placeholderChainAtCreation = InvariantVerifier.chainUnverifiedAtCreation(record.previousHash());
        String rederivedVerdictsDigest = ActaCanonical.canonicalVerdictsDigest(List.of(
                moneyConservation, noOverdraft, mandateRespected, approvalValid, railMatch, placeholderChainAtCreation));

        // FIXED 2026-09-19 (fresh-context verification of 2026-09-17 21:45, finding N1 / attack V7 /
        // mutation survivor M3). Until this change the sealed hash was recomputed over the six RE-DERIVED
        // verdicts and record.verdicts() was never read, so the verdicts[] array the file CARRIES - the
        // array an acta displays, and what ActaRecord.allPass() ANDs - was covered by nothing on this
        // path. Measured on the packaged jar: a rewritten detail, a flipped pass flag and a rewritten
        // code each printed HASH_INTEGRITY PASS / SIGNATURE PASS / OVERALL: PASS, exit 0. And with the
        // verdict digest REMOVED from sealedHash altogether (mutant M3) all 231 tests still passed.
        //
        // Now: (1) the sealed hash is recomputed over the verdicts the file CARRIES, so the signature
        // gates that array (an edited array -> CHAIN_HASH_TAMPERED); and (2) the carried digest is
        // compared to the re-derived digest as its own named failure, STORED_VERDICTS_MISMATCH, so the
        // caller learns WHICH thing is wrong: the array is not what was sealed, or it was sealed as-is
        // but this build's rules no longer re-derive it. Both are integrity failures.
        boolean storedVerdictsMatchRederived = storedVerdictsDigest.equals(rederivedVerdictsDigest);
        String recomputedSealedHash = ActaCanonical.sealedHash(record.previousHash(), recomputedCoreHash,
                storedVerdictsDigest);

        // The REAL chain-continuity check: (a) does the record's own declared hash match what its own
        // content recomputes to (catches content/verdict tampering, always meaningful), and (b) - ONLY
        // when a real previous acta was supplied - does the declared previousHash match that PRIOR
        // record's ACTUAL hash (catches a forged/rewritten previousHash pointer; CC-6 fix). Without a
        // previous acta, expectedPreviousHash falls back to the record's own declared value, which is
        // HONEST self-consistency only, never claimed as full chain linkage (see hashIntegrityDetail).
        // For the very FIRST record of a chain (chainSeq == 1) the genesis hash is a fixed, independent
        // constant -- not self-referential -- so this specific case is fully, non-tautologically
        // verifiable even with no previous acta at hand.
        String expectedPreviousHash;
        if (previousActaOrNull != null) {
            expectedPreviousHash = previousActaOrNull.hash();
        } else if (record.chainSeq() == 1) {
            expectedPreviousHash = ActaCanonical.GENESIS_HASH;
        } else {
            expectedPreviousHash = record.previousHash();
        }
        Verdict chainContinuity = InvariantVerifier.chainContinuity(
                expectedPreviousHash, record.previousHash(), record.hash(), recomputedSealedHash);

        List<Verdict> displayedVerdicts = List.of(
                moneyConservation, noOverdraft, mandateRespected, approvalValid, railMatch, chainContinuity);

        // ---------------------------------------------------------------------------------------------
        // EVIDENCE GRADE RE-DERIVATION (added 2026-09-22).
        //
        // THE GAP THIS CLOSES. evidenceGrade sits inside the signed canonical facts, so nobody can EDIT
        // it on a stored file (that fails as CORE_HASH_MISMATCH). But nothing, anywhere on the offline
        // path, checked that the notary had sealed the RIGHT grade in the first place. So the single
        // most load-bearing value on the receipt - the one an auditor or an insurer actually reads - was
        // the one value a third party had to take on the notary's WORD, which is precisely the trust
        // this product sells the absence of. A regression in ActaBuilder's grading line would have
        // printed OVERALL: PASS to that third party with no complaint from this class.
        //
        // WHAT IS ACTUALLY DUPLICATED, AND WHAT IS SHARED (CORRECTED 2026-09-22, action A1).
        // The previous version of this comment said the grading rule was deliberately written out twice,
        // unshared, so that a regression could not move both sides together. An independent verification
        // MEASURED that claim and it is only PARTLY true. The honest breakdown:
        //   DUPLICATED - written a second time below, from the published definition (README,
        //     "Evidence-grade labels"): the ONE-LINE TERNARY only, i.e. the presence conjunct
        //     (railConfirmationOrNull != null) plus the polarity (which branch gets ATTESTED). That is
        //     ONE of the rule's seven conditions. A regression in ActaBuilder's ternary alone IS caught.
        //   SHARED, NOT DUPLICATED - InvariantVerifier.railMatch(...), the very same call the builder
        //     makes. It carries the other SIX conditions: non-blank railTransactionId, amount equality,
        //     currency equality, counterparty equality, railTransactionFirstUse (replay), rail-timestamp
        //     plausibility. A regression INSIDE railMatch moves the sealed grade and the re-derived
        //     grade together, they agree, and this check stays green on a grade that is wrong.
        // MEASURED, NOT ARGUED: mutant M9 disabled the replay conjunct inside the shared railMatch. An
        // acta whose rail transaction had already settled another action was then sealed ATTESTED,
        // re-derived ATTESTED, evidenceGradeOk=true, overallPass=true - INERT against exactly the class
        // of regression the duplication was written for. (M9 was still killed, but by the railMatch unit
        // tests, not by this check.) A comment that overstates a safety property is worse than no comment
        // at all, because it stops the next reader from looking.
        // WHAT ACTUALLY CATCHES A DRIFT is therefore not the duplication but tests that pin the rule to
        // fixtures. EvidenceGradeRailConjunctTest pins the builder side and
        // OfflineEvidenceGradeRederivationTest pins this side, but both take their expected GRADE from
        // ActaBuilder, so neither can see a grade that is wrong on BOTH sides at once. Measured under a
        // re-planted M9 (2026-09-22): EvidenceGradeRailConjunctTest stayed fully green 5/5, and
        // OfflineEvidenceGradeRederivationTest failed 1 of 7 - but on a RAIL_MATCH assertion, not on a
        // grade one; every grade expectation in it stayed green. OfflineGradeHandWrittenExpectationTable-
        // Test writes the expected grade for all seven conditions out BY HAND, so it fails ON THE GRADE
        // ITSELF (row C6-replay: expected DECLARED, both sides said ATTESTED) - proved red-then-green on
        // a scratch copy, 2026-09-22. Keep the one-line duplication - it is cheap and it does catch a
        // builder-only ternary regression - but do not read it as more than that.
        //
        // The first conjunct is load-bearing, not redundant: railMatch returns a PASSING verdict
        // (RAIL_CONFIRMATION_ABSENT) when there is no confirmation at all, so railMatch.pass() alone
        // would re-derive ATTESTED for every acta that carries no rail evidence whatsoever.
        // ERASURE MUST NOT PRODUCE A FALSE ACCUSATION (added 2026-09-22, action A4).
        // PRIVACY-DESIGN-v0 puts railConfirmationOrNull.railTransactionId in retention class R1 (BODY,
        // destroyed on erasure, together with the per-acta salt) and evidenceGrade in class R2
        // (RETAINED). So after a lawful erasure the record STILL SAYS "ATTESTED" while every input this
        // re-derivation needs is gone. Without the branch below, the rule would re-derive DECLARED from
        // an absent rail confirmation and this class would raise EVIDENCE_GRADE_MISMATCH - telling a
        // third party that the notary sealed a WRONG grade when in fact the evidence was lawfully
        // destroyed. That is a false accusation manufactured by the verifier itself, against an honest
        // record, and it is the worst failure mode available to a tool whose product is "you do not have
        // to take our word for it". An erased record therefore reports GRADE_NOT_RE_DERIVABLE_ERASED and
        // NEVER a mismatch in either direction, and reports the re-derived grade as null (absent) rather
        // than guessing one.
        // It still fails CLOSED, and that is not this check being pessimistic: the same erasure destroys
        // the per-acta salt, which is the FIRST element of the canonical facts, so coreHash cannot be
        // recomputed at all and HASH_INTEGRITY plus all six invariants are equally un-re-derivable. ALL
        // offline verification of an erased acta collapses, not just the grade; a green grade line would
        // be the one reassuring signal on a record that can no longer be verified in any respect. The
        // design question that follows - whether an erased record should carry a signed tombstone that
        // remains verifiable - is deliberately NOT answered here; it is an owner-level decision.
        String sealedGrade = record.evidenceGrade();
        String rederivedGrade;
        boolean evidenceGradeOk;
        String evidenceGradeDetail;
        if (record.bodyErasedAt() != null) {
            rederivedGrade = null;
            evidenceGradeOk = false;
            evidenceGradeDetail = GRADE_NOT_RE_DERIVABLE_ERASED_CODE + ": this record's body was erased at "
                    + record.bodyErasedAt() + ", so the rail evidence the grade rests on is gone and the "
                    + "sealed grade " + (sealedGrade == null ? "(null)" : "'" + sealedGrade + "'")
                    + " can NEITHER be confirmed NOR refuted from this record. THIS IS NOT A MISMATCH and "
                    + "must not be read as one: an erased record would trivially re-derive to DECLARED "
                    + "because the evidence was lawfully destroyed, not because the notary graded it "
                    + "wrongly. Wider consequence, stated plainly: the same erasure destroys the per-acta "
                    + "salt, so the core hash cannot be recomputed either - NO part of this acta can be "
                    + "verified offline any more, and the holder is back to the notary's word for "
                    + "everything on it, not just for the grade" + GRADE_SCOPE_DISCLOSURE;
        } else {
            rederivedGrade = (record.railConfirmationOrNull() != null && railMatch.pass())
                    ? GRADE_ATTESTED : GRADE_DECLARED;
            evidenceGradeOk = rederivedGrade.equals(sealedGrade);
            if (evidenceGradeOk) {
                evidenceGradeDetail = "grade " + rederivedGrade + " re-derived independently from this acta's "
                        + "own rail evidence and matches the sealed grade" + GRADE_SCOPE_DISCLOSURE;
            } else {
                String direction;
                if (GRADE_ATTESTED.equals(sealedGrade)) {
                    direction = "the acta claims INDEPENDENT CORROBORATION (ATTESTED) that its own rail evidence "
                            + "does not support - this is the overstating direction, the one an attacker or a "
                            + "regression wants; read this receipt as DECLARED at best";
                } else if (GRADE_DECLARED.equals(sealedGrade)) {
                    direction = "the acta understates itself: its own rail evidence re-derives to ATTESTED but it "
                            + "was sealed DECLARED. Less dangerous than the other direction, still a grading-path "
                            + "defect - the sealed grade and the rules disagree";
                } else {
                    direction = "the acta declares a grade this build's rules cannot produce at all (no input path "
                            + "emits anything but DECLARED or ATTESTED), so it was not sealed by these rules";
                }
                evidenceGradeDetail = EVIDENCE_GRADE_MISMATCH_CODE + ": sealed grade "
                        + (sealedGrade == null ? "(null)" : "'" + sealedGrade + "'")
                        + " but this acta's own facts re-derive to '" + rederivedGrade + "' (rail confirmation "
                        + (record.railConfirmationOrNull() != null ? "present" : "absent") + ", RAIL_MATCH "
                        + (railMatch.pass() ? "PASS" : "FAIL: " + railMatch.code()) + "); " + direction
                        + GRADE_SCOPE_DISCLOSURE;
            }
        }

        boolean coreHashOk = recomputedCoreHash.equals(record.coreHash());
        boolean hashIntegrityOk = coreHashOk && storedVerdictsMatchRederived && chainContinuity.pass();
        boolean chainLinkageIndependentlyVerified = previousActaOrNull != null || record.chainSeq() == 1;
        String hashIntegrityDetail;
        if (!coreHashOk) {
            hashIntegrityDetail = "CORE_HASH_MISMATCH: declared " + record.coreHash() + " recomputed " + recomputedCoreHash;
        } else if (!storedVerdictsMatchRederived) {
            hashIntegrityDetail = "STORED_VERDICTS_MISMATCH: the verdicts[] this acta carries (digest "
                    + storedVerdictsDigest + ") are not the verdicts its own facts re-derive to (digest "
                    + rederivedVerdictsDigest + "); "
                    + (chainContinuity.pass()
                            ? "the sealed hash over the carried array still recomputes, so the notary sealed "
                                    + "this array as-is but this build's rules no longer re-derive it - treat the "
                                    + "carried verdicts as unverified"
                            : "and the sealed hash over the carried array does NOT recompute "
                                    + "(CHAIN_HASH_TAMPERED), so the carried array is not what the notary signed");
        } else if (!chainLinkageIndependentlyVerified) {
            hashIntegrityDetail = "core hash recomputes: " + recomputedCoreHash + "; sealed hash recomputes: "
                    + chainContinuity.pass() + " (NO previous acta supplied -- chain LINKAGE to a real prior "
                    + "record was NOT verified, only this record's own internal self-consistency)";
        } else {
            String against = previousActaOrNull != null ? "the supplied previous acta's actual hash" : "the fixed genesis hash";
            hashIntegrityDetail = "core hash recomputes: " + recomputedCoreHash + "; sealed hash recomputes: "
                    + chainContinuity.pass() + "; previousHash verified against " + against;
        }

        boolean signatureOk;
        String signatureDetail;
        if (publicKeyX509OrNull == null) {
            signatureOk = false;
            signatureDetail = "no public key file supplied";
        } else {
            byte[] signatureBytes = Base64.getDecoder().decode(record.signatureBase64());
            boolean cryptoOk = BcMlDsaSigner.verifyStatic(ActaCanonical.signatureMessage(record.actaFormatVersion(), record.hash()),
                    signatureBytes, publicKeyX509OrNull);
            String declaredKey = record.notaryPublicKeyBase64();
            String suppliedKey = Base64.getEncoder().encodeToString(publicKeyX509OrNull);
            boolean keyMatchesDeclared = declaredKey.equals(suppliedKey);
            if (!cryptoOk) {
                signatureOk = false;
                signatureDetail = "SIGNATURE_INVALID: does not verify under the supplied public key";
            } else if (!keyMatchesDeclared) {
                signatureOk = false;
                signatureDetail = "PUBLIC_KEY_MISMATCH: signature verifies, but the acta's embedded public "
                        + "key differs from the supplied key file (do not trust the embedded key alone)";
            } else {
                signatureOk = true;
                signatureDetail = "signature verifies under the supplied public key";
            }
        }

        boolean overallPass = hashIntegrityOk && signatureOk && evidenceGradeOk
                && displayedVerdicts.stream().allMatch(Verdict::pass);
        return new Outcome(displayedVerdicts, hashIntegrityOk, hashIntegrityDetail, signatureOk, signatureDetail,
                evidenceGradeOk, rederivedGrade, evidenceGradeDetail, overallPass);
    }
}
