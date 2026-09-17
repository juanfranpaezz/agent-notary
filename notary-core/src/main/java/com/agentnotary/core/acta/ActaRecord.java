package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.verifier.Verdict;
import java.time.Instant;
import java.util.List;

/**
 * The acta: the record plus verdicts plus signature (ACTA-SPEC-v0.md section 5) — a portable signed
 * receipt any third party can verify offline with the notary's public key.
 *
 * <p>{@code notaryTimestamp} doubles as {@code receivedAt} for MR-1/MR-2 (adversarial review
 * 2026-09-15): it is the notary's OWN clock reading at ingest time, never client-controlled, and is
 * what {@code ActaStore} keys the per-day cadence bucket by and what
 * {@link com.agentnotary.core.verifier.InvariantVerifier#mandateRespected} compares
 * {@code event.occurredAt()} against for the {@code TIMESTAMP_SKEW} check (allowed skew:
 * {@link #maxTimestampSkewSeconds()}, embedded here so an offline verifier can re-run that exact check).
 */
public record ActaRecord(
        String actaId,
        Instant notaryTimestamp,
        Instant railTimestampOrNull,
        MandateSnapshot mandateSnapshot,
        ActionEventCore event,
        RailConfirmation railConfirmationOrNull,
        HumanApproval approvalOrNull,
        long cumulativeDayTotalMinorIncludingThis,
        LedgerEffect ledgerEffect,
        long maxTimestampSkewSeconds,
        List<Verdict> verdicts,
        String previousHash,
        String coreHash,
        String hash,
        String signatureAlgorithm,
        String signatureBase64,
        String notaryPublicKeyBase64,
        String evidenceGrade,
        long chainSeq) {

    public boolean allPass() {
        return verdicts.stream().allMatch(Verdict::pass);
    }

    public List<String> failingRules() {
        return verdicts.stream().filter(v -> !v.pass()).map(Verdict::rule).toList();
    }
}
