package com.agentnotary.core.chain;

import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Walks the FULL stored chain and recomputes each link from scratch (pattern reused from LedgerMind's
 * {@code JournalChainer.verify()}, same author). Unlike {@code ActaOfflineVerifier} (which re-derives
 * JUDGMENT - the six invariants - from one isolated acta), this recomputes STORAGE integrity across
 * the whole log: it detects a rewritten {@code previousHash} pointer even when a single record's own
 * content hash is internally self-consistent, which a single-acta offline check cannot see.
 *
 * <p><b>FIXED 2026-09-17 (independent verification, "ChainAuditor" row).</b> The audit used to TRUST the
 * {@code coreHash} each record declared about itself: it recomputed only
 * {@code sealedHash(previousHash, r.coreHash(), verdicts)}. Measured on beta-1: a stored record whose
 * FACTS were rewritten while its declared {@code coreHash} was left untouched audited as
 * {@code intact=true, brokenAtSeq=null}. Harmless while the store was in-memory, a live hole the moment
 * Phase 1 persists to Postgres. The facts are now recomputed from the record itself, and the signature
 * is verified too whenever a public key is supplied ({@code ActaStore.auditChain()} supplies the
 * notary's own). The declared format version is checked first, so an acta from the older, weaker format
 * is refused by name rather than re-hashed under today's field list.
 */
public final class ChainAuditor {

    public record LinkResult(long chainSeq, boolean intact, String detail) {
    }

    /**
     * The three outcomes an audit can have (open item O6, ranked item 17 of the 2026-09-17 verification).
     *
     * <p>Until this change there were only two, and a ZERO-RECORD log reported the SAME answer as a
     * verified one: {@code intact=true, checkedCount=0}. "We audited the log and it is intact" is a true
     * sentence about an empty log and a dangerous one to put in front of a partner, because it is the
     * answer you also get when the log failed to load, when the wrong store was pointed at, or when every
     * record was deleted. {@link #EMPTY} is now its own state and {@code intact} is {@code false} for it -
     * an empty log is not evidence of anything.
     */
    public enum AuditState {
        /** No records at all: nothing was verified. {@code intact} is {@code false}. */
        EMPTY,
        /** Every record recomputed, linked and (when a key was supplied) verified. */
        INTACT,
        /** A specific link failed; {@code brokenAtSeq} names it. */
        BROKEN
    }

    /**
     * @param intact {@code true} only in {@link AuditState#INTACT}. An {@link AuditState#EMPTY} log is
     *        {@code false}, so an existing caller that reads this boolean gets the SAFE answer without
     *        knowing the enum exists.
     * @param expectedHeadSeq the chainSeq the log's head SHOULD carry if nothing was truncated, i.e. the
     *        number of records audited. Published so a caller that knows the true head (from a daily head
     *        publication) can compare - see the truncation note on {@link #audit(List, byte[])}.
     */
    public record AuditResult(AuditState state, boolean intact, long checkedCount, Long brokenAtSeq,
                              Long expectedHeadSeq, List<LinkResult> links) {
    }

    private ChainAuditor() {
    }

    /** Structure-only audit: recomputes each record's facts, core hash, sealed hash and chain link, but
     *  does NOT check signatures (no key supplied). Prefer {@link #audit(List, byte[])}. */
    public static AuditResult audit(List<ActaRecord> recordsInSeqOrder) {
        return audit(recordsInSeqOrder, null);
    }

    /**
     * <b>HARDENED 2026-09-17 20:25 (open item O6, attack N11).</b> Two holes closed:
     *
     * <ul>
     *   <li><b>Tail truncation was invisible.</b> Auditing a 3-record log with the LAST record dropped
     *       returned {@code intact=true, checked=2} on the hardened beta-1 tree: nothing checked that
     *       {@code chainSeq} ran 1, 2, 3 ... N without a gap, so silently deleting the NEWEST records -
     *       the ones an attacker would most want gone - passed the audit. Each record's {@code chainSeq}
     *       is now required to equal its 1-based position, so a gap, a repeat, a reorder or a missing
     *       head fails as {@code CHAIN_SEQ_NOT_CONTIGUOUS}. <b>Residual, stated:</b> dropping the tail of
     *       a log that nothing else has a head for is still invisible TO THIS FUNCTION - {@code 1..N-1}
     *       is contiguous. Only a PUBLISHED head closes that, which is why {@link AuditResult} now
     *       publishes {@code expectedHeadSeq} for a caller that holds one.</li>
     *   <li><b>An empty log audited as intact.</b> See {@link AuditState#EMPTY}.</li>
     * </ul>
     */
    public static AuditResult audit(List<ActaRecord> recordsInSeqOrder, byte[] publicKeyX509OrNull) {
        List<LinkResult> links = new ArrayList<>();
        if (recordsInSeqOrder == null || recordsInSeqOrder.isEmpty()) {
            return new AuditResult(AuditState.EMPTY, false, 0L, null, 0L, links);
        }

        String expectedPrev = ActaCanonical.GENESIS_HASH;
        long expectedSeq = 1L;
        for (ActaRecord r : recordsInSeqOrder) {
            // FIXED 2026-09-20 (open-list item R6 of the 2026-09-19 verification). A stored row
            // holding a string that is not well-formed UTF-16 made the canonical form throw
            // IllegalArgumentException (CANONICAL_STRING_MALFORMED) and that exception propagated
            // out of the audit. An audit is a REPORTING function: a caller asks it whether the
            // chain is intact, and a function that throws where it should answer BROKEN turns a
            // detectable bad row into a stack trace, and - in a loop over several chains - aborts
            // the whole audit at the first bad row. The ingest path refuses such a value today
            // (finding N3), so this covers a row written before that guard existed or written by
            // something other than this app, which is exactly what a persisted store will hand
            // back. The answer is BROKEN at this seq, naming the reason the canonical form gave.
            try {
                LinkResult link = checkOneRecord(r, expectedPrev, expectedSeq, publicKeyX509OrNull);
                links.add(link);
                if (!link.intact()) {
                    return broken(links, r.chainSeq(), recordsInSeqOrder.size());
                }
            } catch (IllegalArgumentException malformedRow) {
                links.add(new LinkResult(r.chainSeq(), false,
                        "RECORD_UNREADABLE: this stored record could not be re-canonicalised, so no "
                                + "statement can be made about its integrity: " + malformedRow.getMessage()));
                return broken(links, r.chainSeq(), recordsInSeqOrder.size());
            }
            expectedPrev = r.hash();
            expectedSeq++;
        }
        return new AuditResult(AuditState.INTACT, true, links.size(), null, (long) recordsInSeqOrder.size(), links);
    }

    /** One record's checks, in order. Returns a FAILING {@link LinkResult} for every defect it can
     *  name; throws only what the canonical form throws, which {@link #audit} turns into BROKEN. */
    private static LinkResult checkOneRecord(ActaRecord r, String expectedPrev, long expectedSeq,
                                             byte[] publicKeyX509OrNull) {
        String formatRejection = ActaCanonical.formatRejectionReasonOrNull(r);
        if (formatRejection != null) {
            return new LinkResult(r.chainSeq(), false, formatRejection);
        }

            // O6 / N11: the sequence must be contiguous from 1, checked BEFORE anything else about this
            // record, because a gap means a record is missing and no amount of per-record integrity says
            // anything about the records that are not there.
        if (r.chainSeq() != expectedSeq) {
            return new LinkResult(r.chainSeq(), false,
                    "CHAIN_SEQ_NOT_CONTIGUOUS: expected chainSeq " + expectedSeq + " at position "
                            + expectedSeq + " of the log but this record declares " + r.chainSeq()
                            + ". A chain whose sequence is not 1..N with no gaps has had records "
                            + "removed, reordered or inserted.");
        }

            // Recompute the FACTS, never trust the declared coreHash.
        String recomputedCoreHash = ActaCanonical.coreHash(ActaCanonical.canonicalFacts(r));
        if (!recomputedCoreHash.equals(r.coreHash())) {
            return new LinkResult(r.chainSeq(), false,
                    "RECORD_FACTS_TAMPERED: declared coreHash " + r.coreHash()
                            + " but this record's own facts recompute to " + recomputedCoreHash);
        }

        String verdictsDigest = ActaCanonical.canonicalVerdictsDigest(r.verdicts());
        String recomputedHash = ActaCanonical.sealedHash(r.previousHash(), recomputedCoreHash, verdictsDigest);
        Verdict v = InvariantVerifier.chainContinuity(expectedPrev, r.previousHash(), r.hash(), recomputedHash);
        if (!v.pass()) {
            return new LinkResult(r.chainSeq(), false, v.detail());
        }

        if (publicKeyX509OrNull != null) {
            boolean signatureOk;
            try {
                signatureOk = BcMlDsaSigner.verifyStatic(ActaCanonical.signatureMessage(r.actaFormatVersion(), r.hash()),
                        Base64.getDecoder().decode(r.signatureBase64()), publicKeyX509OrNull);
            } catch (RuntimeException e) {
                signatureOk = false;
            }
            if (!signatureOk) {
                return new LinkResult(r.chainSeq(), false,
                        "SIGNATURE_INVALID: the stored signature does not verify under the supplied "
                                + "notary public key");
            }
        }

        return new LinkResult(r.chainSeq(), true, v.detail()
                + "; facts recompute to the declared coreHash"
                + (publicKeyX509OrNull != null ? "; signature verifies" : "; signature NOT checked (no key supplied)"));
    }

    private static AuditResult broken(List<LinkResult> links, long brokenAtSeq, int totalRecords) {
        return new AuditResult(AuditState.BROKEN, false, links.size(), brokenAtSeq, (long) totalRecords, links);
    }
}
