package com.agentnotary.core.chain;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Fires the chain auditor BOTH ways on a REALISTIC, cumulative fixture (three chained actas, as the
 * real ActaStore produces them across a session) — not a synthetic single-record fixture — per the
 * instrument-fitness requirement: a full-chain check must be demonstrated firing both PASS and FAIL on
 * wiring that matches how it actually runs in the app (ActaStore.auditChain()).
 */
class ChainAuditorTest {

    private static List<ActaRecord> buildThreeChainedActas() {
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

    @Test
    void audit_intactChain_isIntact() {
        ChainAuditor.AuditResult result = ChainAuditor.audit(buildThreeChainedActas());

        assertTrue(result.intact());
        assertEquals(3, result.checkedCount());
        assertEquals(3, result.links().size());
    }

    @Test
    void audit_rewrittenPreviousHashOnMiddleRecord_detectsBreakAtThatSeq() {
        List<ActaRecord> real = buildThreeChainedActas();
        ActaRecord a1 = real.get(0);
        ActaRecord a2 = real.get(1);
        ActaRecord a3 = real.get(2);

        // Simulate an attacker rewriting the middle record's previousHash pointer to hide a deleted
        // record. The record's OWN content hash is still internally consistent (it was not re-sealed
        // with the forged pointer) -- exactly the case a single-acta offline check cannot see, and only
        // a full chain audit catches.
        ActaRecord tamperedA2 = new ActaRecord(a2.actaId(), a2.notaryTimestamp(), a2.railTimestampOrNull(),
                a2.mandateSnapshot(), a2.event(), a2.railConfirmationOrNull(), a2.approvalOrNull(),
                a2.cumulativeDayTotalMinorIncludingThis(), a2.ledgerEffect(), a2.maxTimestampSkewSeconds(),
                a2.verdicts(),
                "forged-previous-hash-0000000000000000000000000000000000000000000000000000000000",
                a2.coreHash(), a2.hash(), a2.signatureAlgorithm(), a2.signatureBase64(),
                a2.notaryPublicKeyBase64(), a2.evidenceGrade(), a2.chainSeq(),
                a2.actaFormatVersion(), a2.approvalFirstUse(), a2.railTransactionFirstUse(),
                // v3 (2026-09-17): four new record components, all passed through UNCHANGED, so this
                // fixture still differs from the real a2 in exactly one field (the previousHash pointer).
                a2.actaSalt(), a2.evidenceSource(), a2.bodyErasedAt(), a2.clientActionRefOrNull());

        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(a1, tamperedA2, a3));

        assertFalse(result.intact());
        assertEquals(2L, result.brokenAtSeq());
        assertTrue(result.links().get(1).detail().contains("CHAIN_PREVIOUS_HASH_MISMATCH"), result.links().get(1).detail());
    }
}
