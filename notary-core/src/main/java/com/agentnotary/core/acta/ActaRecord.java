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
 * The acta: the record plus verdicts plus signature (ACTA-SPEC-v0.md section 5) - a portable signed
 * receipt any third party can verify offline with the notary's public key.
 *
 * <p>{@code notaryTimestamp} doubles as {@code receivedAt} for MR-1/MR-2 (adversarial review
 * 2026-09-15): it is the notary's OWN clock reading at ingest time, never client-controlled, and is
 * what {@code ActaStore} keys the per-day cadence bucket by and what
 * {@link com.agentnotary.core.verifier.InvariantVerifier#mandateRespected} compares
 * {@code event.occurredAt()} against for the {@code TIMESTAMP_SKEW} check (allowed skew:
 * {@link #maxTimestampSkewSeconds()}, embedded here so an offline verifier can re-run that exact check).
 * Since 2026-09-17 the notary's own {@code receivedAt} is ALSO what the mandate validity window is
 * checked against (defect MR-3 / finding B), not the client-supplied {@code occurredAt}.
 *
 * <p>THREE FIELDS ADDED 2026-09-17 (independent verification 2026-09-17):
 * <ul>
 *   <li>{@code actaFormatVersion} - the wire/hash format this record was sealed in. Present so an acta
 *       from the older, weaker format is REFUSED with a reason instead of silently re-hashed
 *       (see {@link ActaCanonical#formatRejectionReasonOrNull}).</li>
 *   <li>{@code approvalFirstUse} - the notary's own observation that this approval id had not been seen
 *       before (defect AV-2: one approval object authorised five payments).</li>
 *   <li>{@code railTransactionFirstUse} - the notary's own observation that this rail transaction id had
 *       not been seen before (defects CC-1 and RM-3: the same rail transaction settled two actions).</li>
 * </ul>
 * All three are inside the signed canonical facts, so none of them can be edited on a stored file.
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
        long chainSeq,
        String actaFormatVersion,
        boolean approvalFirstUse,
        boolean railTransactionFirstUse) {

    public boolean allPass() {
        return verdicts.stream().allMatch(Verdict::pass);
    }

    public List<String> failingRules() {
        return verdicts.stream().filter(v -> !v.pass()).map(Verdict::rule).toList();
    }
}
