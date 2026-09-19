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
                          boolean signatureOk, String signatureDetail, boolean overallPass) {
    }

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
                    "signature not checked: " + formatRejection, false);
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
            return new Outcome(List.of(), false, reason, false, "signature not checked: " + reason, false);
        }
        String recomputedCoreHash = ActaCanonical.coreHash(facts);

        MandateSnapshot mandateOrNull = "UNKNOWN".equals(record.mandateSnapshot().mandateId()) ? null : record.mandateSnapshot();

        Verdict moneyConservation = InvariantVerifier.moneyConservation(
                record.ledgerEffect().debitTotalMinor(), record.ledgerEffect().creditTotalMinor(),
                record.event().amountMinor());
        Verdict noOverdraft = InvariantVerifier.noOverdraft(
                record.ledgerEffect().debitPostBalanceMinor(), record.ledgerEffect().creditPostBalanceMinor());
        Verdict mandateRespected = InvariantVerifier.mandateRespected(
                mandateOrNull, record.event(), record.cumulativeDayTotalMinorIncludingThis(),
                record.notaryTimestamp(), record.maxTimestampSkewSeconds());
        Verdict approvalValid = InvariantVerifier.approvalPresentWhenRequired(
                record.mandateSnapshot(), record.event(), record.approvalOrNull(), record.approvalFirstUse(),
                record.notaryTimestamp());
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
            boolean cryptoOk = BcMlDsaSigner.verifyStatic(ActaCanonical.signatureMessage(record.hash()),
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

        boolean overallPass = hashIntegrityOk && signatureOk && displayedVerdicts.stream().allMatch(Verdict::pass);
        return new Outcome(displayedVerdicts, hashIntegrityOk, hashIntegrityDetail, signatureOk, signatureDetail, overallPass);
    }
}
