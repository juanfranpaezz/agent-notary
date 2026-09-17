package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.NotarySigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

/**
 * Assembles one {@link ActaRecord}: runs the six invariants, seals and signs the hash, links it to the
 * chain head. Pure with respect to its inputs (all state — the chain head, the signer's key — is
 * supplied by the caller, not held here), so it is directly unit-testable without Spring.
 */
public final class ActaBuilder {

    private ActaBuilder() {
    }

    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer) {

        // Invariant 3/4 need a non-null MandateSnapshot to evaluate their sub-rules; when the mandate is
        // unknown, mandateRespected() itself reports MANDATE_VERSION_UNKNOWN — but the hash still needs a
        // stable snapshot to hash over. We use an explicit "absent" sentinel snapshot in that case so the
        // canonical facts string stays well-defined even for a rejected reference.
        MandateSnapshot mandateForFacts = mandateOrNull != null ? mandateOrNull : ActaBuilder.absentMandateSnapshot(event);

        String facts = ActaCanonical.canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandateForFacts,
                event, railOrNull, approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect,
                maxTimestampSkewSeconds);
        String coreHash = ActaCanonical.coreHash(facts);

        // notaryTimestamp doubles as receivedAt (see ActaRecord javadoc, MR-1/MR-2 fix): the notary's
        // OWN clock reading, never client-controlled, is what the TIMESTAMP_SKEW check compares
        // event.occurredAt() against.
        List<Verdict> verdicts = List.of(
                InvariantVerifier.moneyConservation(ledgerEffect.debitTotalMinor(), ledgerEffect.creditTotalMinor()),
                InvariantVerifier.noOverdraft(ledgerEffect.debitPostBalanceMinor(), ledgerEffect.creditPostBalanceMinor()),
                InvariantVerifier.mandateRespected(mandateOrNull, event, cumulativeDayTotalMinorIncludingThis,
                        notaryTimestamp, maxTimestampSkewSeconds),
                InvariantVerifier.approvalPresentWhenRequired(mandateOrNull, event, approvalOrNull),
                InvariantVerifier.railMatch(event, railOrNull),
                // At CREATION time expectedPreviousHash == declaredPreviousHash by construction and there
                // is no prior hash of THIS record to compare yet (declaredHashOrNull = null) -> always PASS.
                // See InvariantVerifier.chainContinuity javadoc for the other two call shapes. Non-
                // tautological verification of a rewritten previousHash pointer happens server-side via
                // ChainAuditor.audit() (walks the WHOLE log against its true predecessors) and offline via
                // ActaOfflineVerifier's pair-aware overload (CC-6 fix) — see both javadocs.
                InvariantVerifier.chainContinuity(previousHash, previousHash, null, null));

        String canonicalVerdicts = ActaCanonical.canonicalVerdicts(verdicts);
        String sealedHash = ActaCanonical.sealedHash(previousHash, coreHash, canonicalVerdicts);
        byte[] signature = signer.sign(ActaCanonical.signatureMessage(sealedHash));

        String evidenceGrade = railOrNull != null ? "ATTESTED" : "DECLARED";

        return new ActaRecord(actaId, notaryTimestamp, railTimestampOrNull, mandateForFacts, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                verdicts, previousHash, coreHash, sealedHash, signer.algorithm(),
                Base64.getEncoder().encodeToString(signature), signer.publicKeyBase64(), evidenceGrade, chainSeq);
    }

    private static MandateSnapshot absentMandateSnapshot(ActionEventCore event) {
        return new MandateSnapshot("UNKNOWN", 0, 0L, 0L, java.util.Set.of(), java.util.Set.of(), java.util.Set.of(),
                null, event.occurredAt(), event.occurredAt());
    }
}
