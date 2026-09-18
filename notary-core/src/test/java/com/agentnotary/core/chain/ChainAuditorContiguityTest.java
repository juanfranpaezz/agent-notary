package com.agentnotary.core.chain;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for open item O6 / attack N11 and ranked item 17: <b>a tail-truncated chain
 * audited as intact, and so did an empty one.</b>
 *
 * <p>Measured at {@code 464889a}: auditing a 3-record log with the LAST record dropped returned
 * {@code intact=true, checked=2}. Nothing required {@code chainSeq} to run 1..N without a gap, so
 * deleting the NEWEST records - the ones an attacker would most want gone, and the ones a partner is
 * least likely to have seen - passed the audit silently. Separately, an EMPTY log returned
 * {@code intact=true, checked=0}: "we audited the log and it is intact" is a true sentence about an empty
 * log and a dangerous one to say out loud, because it is also what you get when the store failed to load.
 */
class ChainAuditorContiguityTest {

    private static List<ActaRecord> threeChainedActas() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        long skew = InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS;

        ActaRecord a1 = ActaBuilder.build("acta-1", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), skew, ActaCanonical.GENESIS_HASH, 1L, signer);
        ActaRecord a2 = ActaBuilder.build("acta-2", NOW.plusSeconds(1), null, mandate,
                TestFixtures.event("vendor-b", 4_000L, "USD", NOW.plusSeconds(1)), null, null, 8_000L,
                TestFixtures.ledgerEffect(96_000L, 4_000L), skew, a1.hash(), 2L, signer);
        ActaRecord a3 = ActaBuilder.build("acta-3", NOW.plusSeconds(2), null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW.plusSeconds(2)), null, null, 12_000L,
                TestFixtures.ledgerEffect(92_000L, 4_000L), skew, a2.hash(), 3L, signer);
        return List.of(a1, a2, a3);
    }

    /** THE ATTACK (N11): drop the MIDDLE record. The remaining two are each internally perfect and each
     *  correctly signed; only the sequence gives it away. */
    @Test
    void aRecordDeletedFromTheMiddle_isDetectedAsNotContiguous_N11() {
        List<ActaRecord> real = threeChainedActas();
        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(real.get(0), real.get(2)));

        assertFalse(result.intact(), "a log with a hole in it is not intact");
        assertEquals(ChainAuditor.AuditState.BROKEN, result.state());
        assertEquals(3L, result.brokenAtSeq());
        assertTrue(result.links().get(1).detail().contains("CHAIN_SEQ_NOT_CONTIGUOUS"),
                result.links().get(1).detail());
    }

    /** Reordering is caught by the same rule. */
    @Test
    void recordsPresentedOutOfOrder_areDetected() {
        List<ActaRecord> real = threeChainedActas();
        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(real.get(1), real.get(0), real.get(2)));

        assertFalse(result.intact());
        assertEquals(2L, result.brokenAtSeq(), "the very first record must be chainSeq 1");
        assertTrue(result.links().get(0).detail().contains("CHAIN_SEQ_NOT_CONTIGUOUS"),
                result.links().get(0).detail());
    }

    /** A log that starts at 2 - i.e. the GENESIS record was deleted - is caught. */
    @Test
    void aLogMissingItsFirstRecord_isDetected() {
        List<ActaRecord> real = threeChainedActas();
        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(real.get(1), real.get(2)));

        assertFalse(result.intact());
        assertEquals(2L, result.brokenAtSeq());
    }

    /**
     * THE RESIDUAL, asserted rather than hidden: dropping the TAIL leaves {@code 1..N-1}, which IS
     * contiguous, so this function alone cannot see it. That is why {@link ChainAuditor.AuditResult}
     * publishes {@code expectedHeadSeq}: a caller holding an independently published head compares the
     * two. This test exists so the limit is written down in executable form, not so it passes.
     */
    @Test
    void aTailTruncatedLog_isStillNotDetectableWithoutAPublishedHead_documentedResidual() {
        List<ActaRecord> real = threeChainedActas();
        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(real.get(0), real.get(1)));

        assertTrue(result.intact(), "1..N-1 is contiguous; only a published head closes this");
        assertEquals(2L, result.expectedHeadSeq(),
                "the audit publishes the head it saw, so a caller holding the TRUE head (3) can compare "
                        + "and detect the truncation");
        assertEquals(3L, real.get(2).chainSeq(), "the truly published head would have been 3");
    }

    /** An EMPTY log gets its own state, and {@code intact} is FALSE, so a caller that reads only the
     *  boolean gets the safe answer. */
    @Test
    void anEmptyLog_returnsADistinctEmptyState_andIsNotIntact() {
        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of());

        assertEquals(ChainAuditor.AuditState.EMPTY, result.state());
        assertFalse(result.intact(), "an empty log is not evidence of anything");
        assertEquals(0L, result.checkedCount());
        assertEquals(0L, result.expectedHeadSeq());
        assertTrue(result.links().isEmpty());
    }

    /** THE DOES-NOT-FIRE SIDE: an honest, complete chain is INTACT, and the new checks do not fire. */
    @Test
    void anIntactChain_isIntact_withTheIntactState() {
        ChainAuditor.AuditResult result = ChainAuditor.audit(threeChainedActas());

        assertEquals(ChainAuditor.AuditState.INTACT, result.state());
        assertTrue(result.intact());
        assertEquals(3L, result.checkedCount());
        assertEquals(3L, result.expectedHeadSeq());
        assertTrue(result.links().stream().noneMatch(l -> l.detail().contains("CHAIN_SEQ_NOT_CONTIGUOUS")));
    }

    /** A single-record chain is the smallest honest case, and must still be INTACT rather than EMPTY. */
    @Test
    void aSingleRecordChain_isIntact() {
        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(threeChainedActas().get(0)));

        assertEquals(ChainAuditor.AuditState.INTACT, result.state());
        assertTrue(result.intact());
        assertEquals(1L, result.expectedHeadSeq());
    }
}
