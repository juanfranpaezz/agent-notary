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
     *
     * <p>HARDENED 2026-09-17 (independent verification, defect AV-2): an approval must now also carry a
     * non-blank, SINGLE-USE {@code approvalId}. The notary refuses a second action that presents an
     * approval id it has already witnessed ({@code APPROVAL_REPLAYED}); beta-1 let one approval object
     * authorise five separate 1,000,000 payments.
     */
    public record HumanApprovalRequest(String approvalId, String approverId, Instant approvedAt, Instant validUntil,
                                       String mandateId, int mandateVersion, String counterpartyId,
                                       long amountMinor, String currency) {
    }
}
