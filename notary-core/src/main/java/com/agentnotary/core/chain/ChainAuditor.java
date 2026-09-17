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

    public record AuditResult(boolean intact, long checkedCount, Long brokenAtSeq, List<LinkResult> links) {
    }

    private ChainAuditor() {
    }

    /** Structure-only audit: recomputes each record's facts, core hash, sealed hash and chain link, but
     *  does NOT check signatures (no key supplied). Prefer {@link #audit(List, byte[])}. */
    public static AuditResult audit(List<ActaRecord> recordsInSeqOrder) {
        return audit(recordsInSeqOrder, null);
    }

    public static AuditResult audit(List<ActaRecord> recordsInSeqOrder, byte[] publicKeyX509OrNull) {
        String expectedPrev = ActaCanonical.GENESIS_HASH;
        List<LinkResult> links = new ArrayList<>();
        for (ActaRecord r : recordsInSeqOrder) {
            String formatRejection = ActaCanonical.formatRejectionReasonOrNull(r);
            if (formatRejection != null) {
                links.add(new LinkResult(r.chainSeq(), false, formatRejection));
                return new AuditResult(false, links.size(), r.chainSeq(), links);
            }

            // Recompute the FACTS, never trust the declared coreHash.
            String recomputedCoreHash = ActaCanonical.coreHash(ActaCanonical.canonicalFacts(r));
            if (!recomputedCoreHash.equals(r.coreHash())) {
                links.add(new LinkResult(r.chainSeq(), false,
                        "RECORD_FACTS_TAMPERED: declared coreHash " + r.coreHash()
                                + " but this record's own facts recompute to " + recomputedCoreHash));
                return new AuditResult(false, links.size(), r.chainSeq(), links);
            }

            String canonicalVerdicts = ActaCanonical.canonicalVerdicts(r.verdicts());
            String recomputedHash = ActaCanonical.sealedHash(r.previousHash(), recomputedCoreHash, canonicalVerdicts);
            Verdict v = InvariantVerifier.chainContinuity(expectedPrev, r.previousHash(), r.hash(), recomputedHash);
            if (!v.pass()) {
                links.add(new LinkResult(r.chainSeq(), false, v.detail()));
                return new AuditResult(false, links.size(), r.chainSeq(), links);
            }

            if (publicKeyX509OrNull != null) {
                boolean signatureOk;
                try {
                    signatureOk = BcMlDsaSigner.verifyStatic(ActaCanonical.signatureMessage(r.hash()),
                            Base64.getDecoder().decode(r.signatureBase64()), publicKeyX509OrNull);
                } catch (RuntimeException e) {
                    signatureOk = false;
                }
                if (!signatureOk) {
                    links.add(new LinkResult(r.chainSeq(), false,
                            "SIGNATURE_INVALID: the stored signature does not verify under the supplied "
                                    + "notary public key"));
                    return new AuditResult(false, links.size(), r.chainSeq(), links);
                }
            }

            links.add(new LinkResult(r.chainSeq(), true, v.detail()
                    + "; facts recompute to the declared coreHash"
                    + (publicKeyX509OrNull != null ? "; signature verifies" : "; signature NOT checked (no key supplied)")));
            expectedPrev = r.hash();
        }
        return new AuditResult(true, links.size(), null, links);
    }
}
