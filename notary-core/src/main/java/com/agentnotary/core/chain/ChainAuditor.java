package com.agentnotary.core.chain;

import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.util.ArrayList;
import java.util.List;

/**
 * Walks the FULL stored chain and recomputes each link from scratch (pattern reused from LedgerMind's
 * {@code JournalChainer.verify()}, same author). Unlike {@code ActaOfflineVerifier} (which re-derives
 * JUDGMENT — the six invariants — from one isolated acta), this recomputes STORAGE integrity across
 * the whole log: it detects a rewritten {@code previousHash} pointer even when a single record's own
 * content hash is internally self-consistent, which a single-acta offline check cannot see.
 */
public final class ChainAuditor {

    public record LinkResult(long chainSeq, boolean intact, String detail) {
    }

    public record AuditResult(boolean intact, long checkedCount, Long brokenAtSeq, List<LinkResult> links) {
    }

    private ChainAuditor() {
    }

    public static AuditResult audit(List<ActaRecord> recordsInSeqOrder) {
        String expectedPrev = ActaCanonical.GENESIS_HASH;
        List<LinkResult> links = new ArrayList<>();
        for (ActaRecord r : recordsInSeqOrder) {
            String canonicalVerdicts = ActaCanonical.canonicalVerdicts(r.verdicts());
            String recomputedHash = ActaCanonical.sealedHash(r.previousHash(), r.coreHash(), canonicalVerdicts);
            Verdict v = InvariantVerifier.chainContinuity(expectedPrev, r.previousHash(), r.hash(), recomputedHash);
            links.add(new LinkResult(r.chainSeq(), v.pass(), v.detail()));
            if (!v.pass()) {
                return new AuditResult(false, links.size(), r.chainSeq(), links);
            }
            expectedPrev = r.hash();
        }
        return new AuditResult(true, links.size(), null, links);
    }
}
