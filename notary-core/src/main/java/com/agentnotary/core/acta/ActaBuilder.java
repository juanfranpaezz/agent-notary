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
 * chain head. Pure with respect to its inputs (all state - the chain head, the signer's key - is
 * supplied by the caller, not held here), so it is directly unit-testable without Spring.
 *
 * <p><b>ORDER CHANGED 2026-09-17 (independent verification, findings A and RM-2).</b> The verdicts are
 * now computed BEFORE the canonical facts, because {@code evidenceGrade} is now DERIVED from the
 * {@code RAIL_MATCH} verdict and {@code evidenceGrade} is now INSIDE the signed facts. There is no
 * circularity: the six invariants are pure functions of the raw inputs and never needed the hash.
 */
public final class ActaBuilder {

    private ActaBuilder() {
    }

    /** Convenience overload for callers with no replay knowledge (unit tests, pure fixtures): treats the
     *  approval and the rail transaction as first uses. The ingest path ({@code ActaStore}) must use the
     *  full form so {@code APPROVAL_REPLAYED} / {@code RAIL_TRANSACTION_REPLAYED} can actually fire. */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, true, true);
    }

    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse) {

        // Invariant 3/4 need a non-null MandateSnapshot to evaluate their sub-rules; when the mandate is
        // unknown, mandateRespected() itself reports MANDATE_VERSION_UNKNOWN - but the hash still needs a
        // stable snapshot to hash over. We use an explicit "absent" sentinel snapshot in that case so the
        // canonical facts string stays well-defined even for a rejected reference.
        MandateSnapshot mandateForFacts = mandateOrNull != null ? mandateOrNull : ActaBuilder.absentMandateSnapshot(event);

        // notaryTimestamp doubles as receivedAt (see ActaRecord javadoc, MR-1/MR-2/MR-3 fixes): the
        // notary's OWN clock reading, never client-controlled, is what the TIMESTAMP_SKEW check compares
        // event.occurredAt() against AND what the mandate validity window is evaluated at.
        Verdict railMatch = InvariantVerifier.railMatch(event, railOrNull, railTransactionFirstUse);

        List<Verdict> verdicts = List.of(
                InvariantVerifier.moneyConservation(ledgerEffect.debitTotalMinor(), ledgerEffect.creditTotalMinor(),
                        event.amountMinor()),
                InvariantVerifier.noOverdraft(ledgerEffect.debitPostBalanceMinor(), ledgerEffect.creditPostBalanceMinor()),
                InvariantVerifier.mandateRespected(mandateOrNull, event, cumulativeDayTotalMinorIncludingThis,
                        notaryTimestamp, maxTimestampSkewSeconds),
                InvariantVerifier.approvalPresentWhenRequired(mandateOrNull, event, approvalOrNull, approvalFirstUse),
                railMatch,
                // CC-6 / finding C: the stored verdict is an explicit "not checked here" marker, never a
                // self-comparison dressed as a passed check. See InvariantVerifier.chainUnverifiedAtCreation.
                InvariantVerifier.chainUnverifiedAtCreation(previousHash));

        // RM-2 / "evidence grade" finding: ATTESTED is gated on the RAIL_MATCH VERDICT, not on the mere
        // PRESENCE of a rail confirmation. Beta-1 stamped ATTESTED on a confirmation with a blank
        // transaction id, and on one that outright CONTRADICTED the intent while RAIL_MATCH failed.
        String evidenceGrade = (railOrNull != null && railMatch.pass()) ? "ATTESTED" : "DECLARED";

        ActaCanonical.SignedAttributes attributes = new ActaCanonical.SignedAttributes(
                ActaCanonical.ACTA_FORMAT_VERSION, evidenceGrade, chainSeq, signer.algorithm(),
                approvalFirstUse, railTransactionFirstUse);

        String facts = ActaCanonical.canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandateForFacts,
                event, railOrNull, approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect,
                maxTimestampSkewSeconds, attributes);
        String coreHash = ActaCanonical.coreHash(facts);

        String canonicalVerdicts = ActaCanonical.canonicalVerdicts(verdicts);
        String sealedHash = ActaCanonical.sealedHash(previousHash, coreHash, canonicalVerdicts);
        byte[] signature = signer.sign(ActaCanonical.signatureMessage(sealedHash));

        return new ActaRecord(actaId, notaryTimestamp, railTimestampOrNull, mandateForFacts, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                verdicts, previousHash, coreHash, sealedHash, signer.algorithm(),
                Base64.getEncoder().encodeToString(signature), signer.publicKeyBase64(), evidenceGrade, chainSeq,
                ActaCanonical.ACTA_FORMAT_VERSION, approvalFirstUse, railTransactionFirstUse);
    }

    private static MandateSnapshot absentMandateSnapshot(ActionEventCore event) {
        return new MandateSnapshot("UNKNOWN", 0, 0L, 0L, java.util.Set.of(), java.util.Set.of(), java.util.Set.of(),
                null, event.occurredAt(), event.occurredAt());
    }
}
