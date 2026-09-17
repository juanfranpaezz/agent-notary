package com.agentnotary.app.ingest;

import java.time.Instant;

/** The HTTP-facing shape of a submitted action event (ACTA-SPEC-v0.md section 3). Witness mode only. */
public record ActionEventRequest(
        String mandateId,
        int mandateVersion,
        String actionType,
        String counterpartyId,
        long amountMinor,
        String currency,
        String railReference,
        String agentIntentHash,
        Instant occurredAt,
        Instant railTimestamp,
        RailConfirmationRequest railConfirmation,
        HumanApprovalRequest humanApproval) {

    public record RailConfirmationRequest(String railTransactionId, long amountMinor, String currency, String counterpartyId) {
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect AV-1): an approval must declare WHICH action it was
     * actually issued for (mandateId/mandateVersion/counterpartyId/amountMinor/currency), independent of
     * whatever the top-level {@link ActionEventRequest} fields say — {@code ActaStore} compares the two,
     * so an approval genuinely obtained for a different action fails {@code APPROVAL_MISMATCH} instead
     * of being silently trusted just because it is PRESENT.
     */
    public record HumanApprovalRequest(String approverId, Instant approvedAt, Instant validUntil,
                                       String mandateId, int mandateVersion, String counterpartyId,
                                       long amountMinor, String currency) {
    }
}
